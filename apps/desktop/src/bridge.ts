import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { problemToApiError } from '@/api/errors';
import { requiresDeviceKey, validDeviceKey } from '@/api/client';
import { normalizeDeviceAction } from '@/api/normalize';
import type { OwnMeshApi } from '@/api/endpoints';
import type { DeviceActionResponse, ProblemDetails } from '@/api/types';

export interface Target {
  target_id: string;
  name: string;
  grant: { remote: 'deny' | 'view' | 'control'; files: 'deny' | 'read' | 'write'; clipboard?: boolean };
  revoked: boolean;
  certificate_valid_now: boolean;
  certificate: { certificate_id: string; revision: number; not_after: string };
}
export interface Inventory {
  verified: boolean;
  expires: string;
  revoked_targets: string[];
  targets: Target[];
  sessions_ended: { session_id: string }[];
}
export interface FileEntry {
  name: string;
  directory: boolean;
  size_bytes: string | null;
  modified_unix_s: number | null;
}
export interface FileSession { session_id: string; remote_root_id: string; target_id: string; read_only: boolean }
interface DesktopSession {
  session_id: string;
  effective_mode: string;
  target_id: string;
  host_key_verified: boolean;
  control_allowed?: boolean;
  clipboard_allowed?: boolean;
}
interface Bridge { session_id: string; ws_url: string; port: number; single_use: boolean }
export type RemotePacing = 'smooth' | 'balanced' | 'low';
export interface RemoteQualityOutcome {
  session_id: string;
  preset: string;
  requested_updates_per_s: number;
  interval_ms: number;
  continuous_updates: boolean;
  enforced_by: string;
}
export interface FirstDevicePreview {
  fingerprint: string;
  instance_id: string;
  origin: string;
  portal_origin: string;
  device: { id: string; name: string; kind: string };
  expires: string;
  isolated?: boolean;
}
export interface FirstDeviceStatus {
  phase: 'waiting_for_network' | 'ready';
  origin: string;
  isolated?: boolean;
  reconnect?: boolean;
  network_joined?: boolean;
  can_replace?: boolean;
}
interface State {
  configured: boolean;
  instance_id?: string | null;
  origin?: string | null;
  session: {
    authenticated: boolean;
    fresh?: boolean;
    fresh_until?: string | null;
    auth_method?: string | null;
    device?: unknown;
    totp_required?: boolean;
    session?: { expires_at?: string } | null;
  };
  fail_closed?: unknown;
}
interface ProblemInfo { code: string; retryable?: boolean; retry_after_s?: number; recovery?: string }
interface Outcome { status: number; ok: boolean; idempotent_replayed?: boolean; body?: unknown; problem?: ProblemInfo | null }

export type Pairing = 'first' | 'login' | 'ssh' | 'both';

export const desktop = {
  state: () => invoke<State>('session_state'),
  firstDeviceStatus: () => invoke<FirstDeviceStatus | null>('first_device_status'),
  firstDevicePick: () => invoke<FirstDevicePreview | null>('first_device_pick'),
  firstDeviceConfirm: (fingerprint: string) =>
    invoke<FirstDeviceStatus>('first_device_confirm', { fingerprint }),
  firstDeviceCancel: () => invoke<void>('first_device_cancel'),
  firstDeviceResume: () => invoke<FirstDeviceStatus>('first_device_resume'),
  deviceKeyNeeded: () => invoke<Pairing | null>('device_key_needed'),
  registerKey: (action: Pairing) => invoke<void>('device_key_register', { action }),
  loginWithDeviceKey: async (onEngineLoss?: () => void): Promise<'signed-in' | 'unavailable' | 'vault-unavailable'> => {
    try {
      await invoke<void>('device_key_login');
      return 'signed-in';
    } catch (err) {
      switch (codeOf(err)) {
        case 'NETWORK_ENGINE_UNAVAILABLE':
          onEngineLoss?.();
          throw nativeCommandFailure(err);
        case 'DEVICE_KEY_MISSING': case 'DEVICE_STATE_INVALID': case 'SIGNER_ERROR': return 'unavailable';
        case 'VAULT_UNAVAILABLE': return 'vault-unavailable';
        case 'SOURCE_NOT_ENROLLED': throw problemToApiError(403, { code: 'source_not_enrolled' });
        case 'RATE_LIMITED': {
          const seconds = (err as { details?: { retry_after_s?: number } }).details?.retry_after_s;
          throw problemToApiError(429, { code: 'rate_limited', retry_after_s: seconds });
        }
        default: throw nativeCommandFailure(err);
      }
    }
  },
  inventory: () => invoke<Inventory>('inventory_fetch_verified'),
  openFiles: (target_id: string) => invoke<FileSession>('files_connect', { target_id }),
  pickUpload: () => invoke<{ root_id: string; name: string; file: string } | null>('files_pick_upload'),
  list: ({ session_id, remote_root_id }: FileSession, path: string) =>
    invoke<FileEntry[]>('files_list', { session_id, root_id: remote_root_id, path }),
  closeFiles: (session_id: string) => invoke<void>('files_disconnect', { session_id }),
  openScreen: (target_id: string) => invoke<DesktopSession>('remote_connect', { target_id, mode: 'view' }),
  start: (session_id: string, attempt_id?: string) =>
    invoke<Bridge>('remote_start_rfb', attempt_id ? { session_id, attempt_id } : { session_id }),
  setQuality: (session_id: string, preset: RemotePacing) =>
    invoke<RemoteQualityOutcome>('remote_quality', { session_id, preset }),
  closeScreen: (session_id: string) =>
    invoke<{ session_id: string; transport_lost: boolean } | void>('remote_disconnect', { session_id }),
  promptPassword: (target_id: string, remember: boolean) =>
    invoke<{ target_id: string; attempt_id: string | null }>('remote_store_password', { target_id, remember }),
  cancelPassword: (attempt_id: string) => invoke<void>('remote_cancel_password', { attempt_id }),
  forgetPassword: (target_id: string) =>
    invoke<{ target_id: string; cleared: boolean }>('remote_forget_password', { target_id }),
  onDisconnect: (handler: (session_id: string) => void) =>
    listen<{ session_id: string }>('remote-session-ended', ({ payload }) => handler(payload.session_id)),
  onExpiry: (handler: () => void) => listen('auth-state-expired', handler),
};

export function codeOf(err: unknown): string {
  if (!err || typeof err !== 'object' || !('code' in err) || typeof err.code !== 'string') return '';
  return err.code;
}

function problemBody(problem: ProblemInfo | null | undefined) {
  return {
    code: problem?.code ?? 'unavailable',
    retryable: !!problem?.retryable,
    ...(typeof problem?.retry_after_s === 'number' ? { retry_after_s: problem.retry_after_s } : {}),
    ...(problem?.recovery ? { recovery: problem.recovery } : {}),
  };
}

function problemResponse(status: number, problem: ProblemInfo) {
  return Response.json(problemBody(problem), {
    status, headers: { 'Content-Type': 'application/problem+json' },
  });
}

function jsonObjectBody(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    && Object.keys(value).length > 0;
}

function nativeCommandFailure(err: unknown) {
  switch (codeOf(err)) {
    case 'SESSION_INVALID':
      return problemToApiError(401, { code: 'session_invalid', retryable: false });
    case 'INVALID_INPUT':
      return problemToApiError(400, { code: 'invalid_request', retryable: false });
    case 'INPUT_TOO_LARGE':
      return problemToApiError(413, { code: 'payload_too_large', retryable: false });
    default:
      // The command may have failed before sending or after a reply arrived;
      // keep the retryable classification so the UI retains the same key.
      return problemToApiError(503, { code: 'unavailable', retryable: true });
  }
}

// Keep the native file chooser outside HTTP timeouts. Only a delivery
// receipt returns to the UI, never the selected path, locator or document.
export function nativeActions(action: OwnMeshApi['devices']['action']): typeof action {
  return async (id, body, key, signal) => {
    if (body.action !== 'enroll' && body.action !== 'rotate-token') return action(id, body, key, signal);
    if (!validDeviceKey(key)) throw problemToApiError(400, { code: 'invalid_request' });
    signal?.throwIfAborted();
    let result: Outcome;
    try {
      result = await invoke<Outcome>('save_device_bundle', {
        target_id: id, action: body.action, idempotency_key: key,
      });
    } catch (err) {
      throw nativeCommandFailure(err);
    }
    if (!result.ok) throw problemToApiError(result.status, (result.problem ?? null) as ProblemDetails | null);
    const value = (result.body as { delivery?: unknown } | undefined)?.delivery;
    // A replay carries no one-time secret. Leave `nativeDelivery` absent: the
    // shared write hook then releases the key, and the next explicit action
    // uses a fresh key to request a replacement that invalidates the old one.
    if (result.idempotent_replayed || value === 'replayed') {
      return normalizeDeviceAction({ ok: true, replay_secret_omitted: true });
    }
    const nativeDelivery: DeviceActionResponse['nativeDelivery'] =
      value === 'saved' || value === 'cancelled' || value === 'unsafe_destination' || value === 'delivery_failed'
        ? value : 'unknown';
    return { ...normalizeDeviceAction({ ok: nativeDelivery === 'saved' }), nativeDelivery };
  };
}

// No native fetch fallback. Rust validates the route again and supplies the
// actual origin, cookie and CSRF. Only JSON bodies from fixed routes cross IPC.
export const desktopFetch = async (input: RequestInfo | URL, init: RequestInit = {}, onEngineLoss?: () => void) => {
  const method = (init.method ?? 'GET').toUpperCase();
  if (typeof input !== 'string' || !input.startsWith('/api/v1/') || input.length > 6400) return blocked();
  const route = input.slice(8);
  const req = method + ' ' + route;
  init.signal?.throwIfAborted();
  try {
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : undefined;
    let outcome: Outcome;
    let deviceWrite = false;
    if (req === 'GET session') {
      // Rust-built whitelist view only: cookie, CSRF and the session id never
      // cross IPC. Keep the local snapshot so reload/restore does not add a
      // network round trip or change the Web console boot behaviour.
      const { session } = await desktop.state();
      return Response.json({ ...session, https: true });
    } else if (req === 'POST session' || req === 'POST session/step-up') {
      if (typeof body?.password !== 'string') return blocked();
      outcome = await invoke<Outcome>(req.endsWith('step-up') ? 'auth_step_up' : 'auth_login', {
        password: body.password, code: body.code ?? null,
      });
    } else if (req === 'DELETE session') {
      await invoke('auth_logout');
      return new Response(null, { status: 204 });
    } else {
      if (!(input.length <= 512 && allowed(req)) && !hostConfigAllowed(req)) return blocked();
      if (req.endsWith('/actions') && ['enroll', 'rotate-token'].includes(body?.action)) return blocked();
      const idempotency_key = new Headers(init.headers).get('Idempotency-Key');
      deviceWrite = requiresDeviceKey(method, '/' + route);
      if (deviceWrite ? !validDeviceKey(idempotency_key) : idempotency_key !== null) {
        return problemResponse(400, { code: 'invalid_request', retryable: false });
      }
      outcome = await invoke<Outcome>('api_request', {
        request: { method, path: input, body, idempotency_key },
      });
    }
    init.signal?.throwIfAborted();
    if (!outcome.ok) {
      const status = outcome.status >= 400 && outcome.status <= 599 ? outcome.status : 502;
      return problemResponse(status, outcome.problem ?? { code: 'unavailable', retryable: status >= 500 });
    }
    // Device writes must return a JSON object. An empty 2xx cannot confirm
    // whether the server committed a one-time action; keep the key retryable.
    if (deviceWrite && (outcome.status === 204 || !jsonObjectBody(outcome.body))) {
      return problemResponse(502, { code: 'unavailable', retryable: true });
    }
    if (outcome.status === 204) return new Response(null, { status: 204 });
    return Response.json(outcome.body ?? null, {
      status: outcome.status, headers: outcome.idempotent_replayed ? { 'Idempotent-Replayed': 'true' } : {},
    });
  } catch (err) {
    init.signal?.throwIfAborted();
    if (req === 'POST session' && codeOf(err) === 'NETWORK_ENGINE_UNAVAILABLE') onEngineLoss?.();
    return codeOf(err) === 'SESSION_INVALID'
      ? problemResponse(401, { code: 'session_invalid', retryable: false })
      : problemResponse(503, { code: 'unavailable', retryable: true });
  }
};

// Host folders may exceed the ordinary 512-byte path limit after form encoding.
function hostConfigAllowed(req: string) {
  const match = /^GET devices\/(?!\.{1,2}\/)[\w.-]{1,64}\/host-agent-config\?(.+)$/.exec(req);
  if (!match) return false;
  const params = new URLSearchParams(match[1]);
  const platform = params.get('platform');
  const files_root = params.get('files_root');
  if ((platform !== 'windows' && platform !== 'linux') || !files_root || [...files_root].length > 512 ||
      [...files_root].some(ch => ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127)) return false;
  const canonical = new URLSearchParams({ platform, files_root }).toString();
  return match[1] === canonical || match[1] === canonical + '&resolve_internal=1';
}

function allowed(req: string) {
  return /^(?:GET (?:overview|devices|access|capabilities|sessions|trusted-devices|restore\/status)|POST devices)$/.test(req)
    || /^(?:GET|PATCH|DELETE) devices\/[\w-]{1,64}$/.test(req)
    || /^POST devices\/[\w-]{1,64}\/actions$/.test(req)
    || /^DELETE (?:sessions|trusted-devices)\/[\w-]{1,128}$/.test(req)
    || /^(?:PUT|DELETE) access\/rules\/[\w-]{1,64}\/[\w-]{1,64}$/.test(req)
    || req === 'GET traffic?range=live'
    || /^GET traffic\?range=(?:5m|24h|7d|30d)(?:&source=(?:hy2|socks))?(?:&device=[\w-]{1,64})?$/.test(req);
}
function blocked() {
  return Response.json({ code: 'forbidden' }, { status: 403 });
}
