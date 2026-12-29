import { invoke } from '@tauri-apps/api/core';
import type RFB from '../third_party/novnc/dist/novnc/core/rfb.js';
import { codeOf, desktop, type RemotePacing } from './bridge';

type Session = Awaited<ReturnType<typeof desktop.openScreen>> & {
  control_allowed?: boolean;
  clipboard_allowed?: boolean;
};
type Bridge = Awaited<ReturnType<typeof desktop.start>>;

export type RemoteSessionMode = 'view' | 'control';

export const MAX_CLIPBOARD_TEXT_BYTES = 65_536;

export interface EffectiveSessionPolicy {
  mode: RemoteSessionMode;
  clipboard: boolean;
}

export interface ViewerOptions {
  passwordAttempt?: string;
  preset?: RemotePacing;
  mode?: RemoteSessionMode;
  clipboard?: boolean;
  onHostVerified?: () => void;
  onSessionReady?: (policy: EffectiveSessionPolicy) => void;
  onCaptureChange?: (captured: boolean) => void;
}

export interface ViewerHandle {
  stop: () => void;
  setPacing: (preset: RemotePacing) => void;
  setCapture?: (captured: boolean) => Promise<boolean>;
  sendClipboard?: (text: string) => Promise<number>;
  readClipboard?: () => Promise<string>;
}

const utf8Encoder = new TextEncoder();

export function validateClipboardText(text: string): number {
  if (typeof text !== 'string' || text.length === 0) {
    throw { code: 'INVALID_INPUT', message: 'Clipboard text must not be empty.', retryable: false };
  }
  if (text.includes('\0')) {
    throw { code: 'INVALID_INPUT', message: 'Clipboard text must not contain NUL bytes.', retryable: false };
  }
  const byteLength = utf8Encoder.encode(text).byteLength;
  if (byteLength === 0) {
    throw { code: 'INVALID_INPUT', message: 'Clipboard text must not be empty.', retryable: false };
  }
  if (byteLength > MAX_CLIPBOARD_TEXT_BYTES) {
    throw { code: 'INPUT_TOO_LARGE', message: 'Clipboard text exceeds 65,536 bytes.', retryable: false };
  }
  return byteLength;
}

export function validateBridge(bridge: Bridge, session: Session): boolean {
  return bridge.session_id === session.session_id && bridge.single_use === true
    && Number.isInteger(bridge.port) && bridge.port >= 1 && bridge.port <= 65535
    && /^ws:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/rfb\?token=[A-Za-z0-9_-]{43}$/.test(bridge.ws_url)
    && bridge.ws_url.startsWith('ws://127.0.0.1:' + bridge.port + '/');
}

function normalizePacing(preset: RemotePacing | undefined): RemotePacing {
  return preset === 'smooth' || preset === 'low' ? preset : 'balanced';
}

// Reset the visible surface and the offscreen buffer held by pinned noVNC
// before releasing the renderer. Removal alone can retain a decoded frame.
function wipe(screen: HTMLElement, rfb?: RFB) {
  const surfaces = [rfb?._canvas, rfb?._display?._backbuffer, ...screen.querySelectorAll('canvas')];
  if (rfb?._display?._renderQ) rfb._display._renderQ.length = 0;
  if (rfb) rfb._url = null;
  for (const canvas of surfaces) {
    if (canvas) canvas.width = canvas.height = 0;
  }
  try { rfb?.disconnect(); } catch { /* The peer may have already closed. */ }
  screen.replaceChildren();
}

// The token stays on this one-shot call path, outside React state and URLs
// used for navigation. Every late response after cancellation is torn down.
export function openViewer(
  screen: HTMLElement, target: string,
  notify: (status: 'connected' | 'closed' | 'failed', error?: unknown, transportLost?: Promise<boolean>) => void,
  options: ViewerOptions = {},
): ViewerHandle {
  const requestedMode: RemoteSessionMode = options.mode === 'control' ? 'control' : 'view';
  // Clipboard is never requested or enabled on view-only sessions.
  const requestedClipboard = requestedMode === 'control' && options.clipboard === true;
  let effectiveMode: RemoteSessionMode = 'view';
  let clipboardGranted = false;
  let captured = false;
  let captureEpoch = 0;
  let closed = false;
  let session: Session | undefined;
  let rfb: RFB | undefined;
  let timer: number | undefined;
  let sleepWatch: number | undefined;
  let lastTick = Date.now();
  let requestedPreset = normalizePacing(options.preset);
  // Rust RemoteManager::connect() starts every session as Balanced. Avoid an
  // unnecessary IPC call on the default path; non-default presets sync through
  // the existing remote_quality command below.
  let remotePreset: RemotePacing | undefined = 'balanced';
  let rendererPreset: RemotePacing | undefined;
  let pacingSync: Promise<void> | null = null;

  let passwordAttempt = options.passwordAttempt;
  const closeNative = () => {
    if (passwordAttempt) {
      void desktop.cancelPassword(passwordAttempt).catch(() => undefined);
      passwordAttempt = undefined;
    }
    const id = session?.session_id;
    const wasCaptured = captured;
    captured = false;
    clipboardGranted = false;
    effectiveMode = 'view';
    session = undefined;
    if (id && wasCaptured) {
      void invoke('remote_set_capture', { session_id: id, captured: false }).catch(() => undefined);
    }
    if (id) return desktop.closeScreen(id)
      .then(outcome => outcome?.session_id === id && outcome.transport_lost === true)
      .catch(() => false);
  };
  const flushInput = () => {
    if (!rfb) return;
    // The pinned renderer gates key-up before ungrab in its viewOnly setter.
    // Flush the drag and held keys while forwarding is still open.
    if (rfb._mouseButtonMask) {
      rfb._handleMouseButton?.(rfb._mousePos?.x ?? 0, rfb._mousePos?.y ?? 0, 0);
    }
    rfb._keyboard?.ungrab();
    rfb.viewOnly = true;
    rfb.focusOnClick = false;
  };
  const shutdown = (status?: 'closed' | 'failed', error?: unknown, rendererEnded = false) => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    clearInterval(sleepWatch);
    window.removeEventListener('pagehide', end);
    window.removeEventListener('blur', releaseCapture);
    window.removeEventListener('keydown', releaseShortcut, true);
    window.removeEventListener('offline', onOffline);
    document.removeEventListener('visibilitychange', visibility);
    // stop() covers Disconnect, changing computers and leaving this route.
    // Never wait for another round trip or delay clearing a rejected screen.
    if (!status && captured) {
      try { flushInput(); } catch { /* Socket already closed. */ }
    }
    wipe(screen, rfb);
    rfb = undefined;
    rendererPreset = undefined;
    const transportLost = closeNative();
    void unlisten.then(remove => remove()).catch(() => undefined);
    if (rendererEnded) notify('closed', undefined, transportLost);
    else if (status) notify(status, error);
  };
  const end = () => shutdown('closed');
  const fail = () => shutdown('failed');
  const visibility = () => { if (document.hidden) end(); };
  const onOffline = () => shutdown('failed', { code: 'NETWORK_OFFLINE' });
  const releaseCapture = () => {
    captureEpoch++;
    if (closed || !captured || !session) return;
    try {
      flushInput();
    } catch {
      shutdown('failed', { code: 'TRANSPORT_LOST' });
      return;
    }
    captured = false;
    options.onCaptureChange?.(false);
    void invoke('remote_set_capture', { session_id: session.session_id, captured: false }).catch(() => undefined);
  };
  const releaseShortcut = (event: KeyboardEvent) => {
    if (!captured || event.code !== 'ControlRight') return;
    event.preventDefault();
    event.stopPropagation();
    releaseCapture();
  };
  const unlisten = desktop.onDisconnect(id => { if (id === session?.session_id) end(); });
  window.addEventListener('pagehide', end);
  window.addEventListener('blur', releaseCapture);
  window.addEventListener('keydown', releaseShortcut, true);
  window.addEventListener('offline', onOffline);
  document.addEventListener('visibilitychange', visibility);
  sleepWatch = window.setInterval(() => {
    const now = Date.now();
    if (now - lastTick > 15_000) {
      shutdown('closed', { code: 'SLEEP_PAUSED' });
      return;
    }
    lastTick = now;
  }, 2_000);
  // IPC watchdogs backstop Rust's own deadlines. Each real handoff starts
  // a fresh budget. Neither pointer activity nor retries can renew a timer.
  const watchStage = (ms: number) => {
    clearTimeout(timer);
    timer = window.setTimeout(() => shutdown('failed', { code: 'TIMEOUT' }), ms);
  };
  watchStage(26_000); // SSH authentication and channel setup

  // Serialize remote_quality updates and coalesce bursts to the latest user
  // selection. Only apply a preset to the renderer after Rust accepted the same
  // preset, so fast clicks and teardown cannot leave the two sides divergent.
  const syncPacing = (): Promise<void> => {
    if (closed) return Promise.resolve();
    if (pacingSync) return pacingSync;
    pacingSync = (async () => {
      while (!closed && session) {
        const activeSession = session;
        const preset = requestedPreset;
        if (remotePreset !== preset) {
          try {
            await desktop.setQuality(activeSession.session_id, preset);
          } catch (err) {
            if (closed || session !== activeSession) return;
            if (requestedPreset !== preset) continue;
            shutdown('failed', err);
            return;
          }
          if (closed || session !== activeSession) return;
          remotePreset = preset;
        }
        if (closed) return;
        if (requestedPreset !== preset) continue;
        if (rfb && rendererPreset !== preset) {
          rfb.setRequestPacing(preset);
          rendererPreset = preset;
        }
        break;
      }
    })()
      .catch(err => { if (!closed) shutdown('failed', err); })
      .finally(() => {
        pacingSync = null;
        if (!closed && session && (remotePreset !== requestedPreset || (rfb && rendererPreset !== requestedPreset))) {
          void syncPacing();
        }
      });
    return pacingSync;
  };

  async function start() {
    await unlisten;
    if (closed) return;
    if (document.hidden) return end();
    const [{ default: Renderer }, logging] = await Promise.all([
      import('../third_party/novnc/dist/novnc/core/rfb.js'),
      import('../third_party/novnc/dist/novnc/core/util/logging.js'),
    ]);
    if (closed) return;
    logging.initLogging('none');
    session = requestedMode === 'control'
      ? await invoke<Session>('remote_connect', { target_id: target, mode: 'control' })
      : await desktop.openScreen(target);
    if (closed) return closeNative();
    if (session.target_id !== target || !session.host_key_verified) return fail();
    if (requestedMode === 'view') {
      if (session.effective_mode !== 'view') return fail();
    } else if (session.effective_mode !== 'control' && session.effective_mode !== 'view') {
      return fail();
    }
    effectiveMode = requestedMode === 'control' && session.effective_mode === 'control' ? 'control' : 'view';
    clipboardGranted = effectiveMode === 'control' && requestedClipboard && session.clipboard_allowed === true;
    watchStage(24_000); // Upstream VncAuth through ServerInit
    options.onHostVerified?.();
    await syncPacing();
    if (closed) return;
    const activeSession = session;
    if (!activeSession) return fail();
    const handshake = passwordAttempt
      ? desktop.start(activeSession.session_id, passwordAttempt)
      : desktop.start(activeSession.session_id);
    const bridge = await handshake.catch(err => {
      // SSH and VncAuth share AUTH_REJECTED. Only a rejection during RFB
      // startup can be repaired by entering the desktop password again.
      const code = codeOf(err);
      if (code === 'AUTH_REJECTED') {
        const limited = (err as { details?: { reason?: string } })?.details?.reason === 'too_many_auth_failures';
        throw { code: limited ? 'DESKTOP_PASSWORD_LIMIT' : 'DESKTOP_PASSWORD_REJECTED' };
      }
      if (code === 'CREDENTIAL_MISSING') throw { code: 'CREDENTIAL_REQUIRED' };
      throw err;
    });
    passwordAttempt = undefined;
    if (closed) return;
    if (!validateBridge(bridge, activeSession)) return fail();
    watchStage(6_000); // Local WebSocket only. No upstream frame deadline here.
    const initialPreset = requestedPreset;
    const instance = new Renderer(screen, bridge.ws_url, {
      shared: false,
      ownmeshClipboardGranted: clipboardGranted,
      ownmeshPacingPreset: initialPreset,
    });
    rfb = instance;
    rendererPreset = initialPreset;
    void syncPacing();
    // Always start view-only until explicit capture is granted while focused.
    instance.viewOnly = true;
    instance.focusOnClick = false;
    instance.resizeSession = false;
    instance.scaleViewport = true;
    // A renderer disconnect alone cannot distinguish a revoked channel from
    // a lost SSH connection. Clear it immediately and consult native teardown.
    instance.addEventListener('disconnect', () => shutdown('closed', undefined, true));
    instance.addEventListener('securityfailure', fail);
    instance.addEventListener('credentialsrequired', fail);
    instance.addEventListener('connect', () => {
      if (closed) return;
      clearTimeout(timer);
      instance._url = null;
      options.onSessionReady?.({ mode: effectiveMode, clipboard: clipboardGranted });
      notify('connected');
    });
  }
  void start().catch(err => shutdown('failed', err));

  const setPacing = (preset: RemotePacing) => {
    if (closed) return;
    if (preset !== 'smooth' && preset !== 'balanced' && preset !== 'low') return;
    if (requestedPreset === preset) return;
    requestedPreset = preset;
    void syncPacing();
  };

  const setCapture = async (nextCaptured: boolean): Promise<boolean> => {
    if (closed || !session) {
      throw { code: 'SESSION_NOT_FOUND', message: 'No active session.', retryable: false };
    }
    if (!nextCaptured || document.hidden || !document.hasFocus()) {
      releaseCapture();
      return false;
    }
    if (effectiveMode !== 'control') {
      throw { code: 'GRANT_DENIED', message: 'Input capture requires control mode.', retryable: false };
    }
    if (captured) return true;
    const activeSession = session;
    const epoch = ++captureEpoch;
    const res = await invoke<{ captured: boolean }>('remote_set_capture', {
      session_id: activeSession.session_id,
      captured: true,
    });
    const granted = res?.captured === true;
    if (closed || session !== activeSession || epoch !== captureEpoch || document.hidden || !document.hasFocus()) {
      if (granted) {
        void invoke('remote_set_capture', { session_id: activeSession.session_id, captured: false }).catch(() => undefined);
      }
      return false;
    }
    captured = granted;
    if (rfb && captured) {
      rfb.viewOnly = false;
      rfb.focusOnClick = true;
      rfb.focus({ preventScroll: true });
    }
    options.onCaptureChange?.(captured);
    return captured;
  };

  const sendClipboard = async (text: string): Promise<number> => {
    if (closed || !session) {
      throw { code: 'SESSION_NOT_FOUND', message: 'No active session.', retryable: false };
    }
    if (effectiveMode !== 'control' || !clipboardGranted) {
      throw { code: 'GRANT_DENIED', message: 'Clipboard access is not granted.', retryable: false };
    }
    const expectedBytes = validateClipboardText(text);
    const res = await invoke<{ session_id: string; bytes: number }>('remote_send_clipboard', {
      session_id: session.session_id,
      text,
    });
    return typeof res?.bytes === 'number' ? res.bytes : expectedBytes;
  };

  const readClipboard = async (): Promise<string> => {
    if (closed || !session) {
      throw { code: 'SESSION_NOT_FOUND', message: 'No active session.', retryable: false };
    }
    if (effectiveMode !== 'control' || !clipboardGranted) {
      throw { code: 'GRANT_DENIED', message: 'Clipboard access is not granted.', retryable: false };
    }
    const res = await invoke<{ session_id: string; text: string }>('remote_read_clipboard', {
      session_id: session.session_id,
    });
    validateClipboardText(res.text);
    return res.text;
  };

  return { stop: () => shutdown(), setPacing, setCapture, sendClipboard, readClipboard };
}
