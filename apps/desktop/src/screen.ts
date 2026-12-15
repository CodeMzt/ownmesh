import type RFB from '../third_party/novnc/dist/novnc/core/rfb.js';
import { desktop } from './bridge';

type Session = Awaited<ReturnType<typeof desktop.openScreen>>;
type Bridge = Awaited<ReturnType<typeof desktop.start>>;

export function validateBridge(bridge: Bridge, session: Session): boolean {
  return bridge.session_id === session.session_id && bridge.single_use === true
    && Number.isInteger(bridge.port) && bridge.port >= 1 && bridge.port <= 65535
    && /^ws:\/\/127\.0\.0\.1:[1-9]\d{0,4}\/rfb\?token=[A-Za-z0-9_-]{43}$/.test(bridge.ws_url)
    && bridge.ws_url.startsWith('ws://127.0.0.1:' + bridge.port + '/');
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
  notify: (status: 'connected' | 'closed' | 'failed', error?: unknown) => void,
) {
  let closed = false;
  let session: Session | undefined;
  let rfb: RFB | undefined;
  let timer: number | undefined;
  const closeNative = () => {
    const id = session?.session_id;
    session = undefined;
    if (id) void desktop.closeScreen(id).catch(() => undefined);
  };
  const shutdown = (status?: 'closed' | 'failed', error?: unknown) => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    window.removeEventListener('pagehide', end);
    document.removeEventListener('visibilitychange', visibility);
    wipe(screen, rfb);
    rfb = undefined;
    closeNative();
    void unlisten.then(remove => remove()).catch(() => undefined);
    if (status) notify(status, error);
  };
  const end = () => shutdown('closed');
  const fail = () => shutdown('failed');
  const visibility = () => { if (document.hidden) end(); };
  const unlisten = desktop.onDisconnect(id => { if (id === session?.session_id) end(); });
  window.addEventListener('pagehide', end);
  document.addEventListener('visibilitychange', visibility);
  timer = window.setTimeout(fail, 35_000);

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
    session = await desktop.openScreen(target);
    if (closed) return closeNative();
    if (session.target_id !== target || session.effective_mode !== 'view' || !session.host_key_verified) return fail();
    const bridge = await desktop.start(session.session_id);
    if (closed) return;
    if (!validateBridge(bridge, session)) return fail();
    const instance = new Renderer(screen, bridge.ws_url, {
      shared: false, ownmeshClipboardGranted: false, ownmeshPacingPreset: 'balanced',
    });
    rfb = instance;
    instance.viewOnly = true;
    instance.focusOnClick = false;
    instance.resizeSession = false;
    instance.scaleViewport = true;
    instance.addEventListener('disconnect', end);
    instance.addEventListener('securityfailure', fail);
    instance.addEventListener('credentialsrequired', fail);
    instance.addEventListener('connect', () => {
      if (closed) return;
      clearTimeout(timer);
      instance._url = null;
      notify('connected');
    });
  }
  void start().catch(err => shutdown('failed', err));
  return () => shutdown();
}
