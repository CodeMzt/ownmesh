import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { problemToApiError } from '@/api/errors';
import { normalizeDeviceAction } from '@/api/normalize';
import type { OwnMeshApi } from '@/api/endpoints';
import type { DeviceActionResponse, ProblemDetails } from '@/api/types';

export interface Target {
  target_id: string;
  name: string;
  grant: { remote: 'deny' | 'view' | 'control'; files: 'deny' | 'read' | 'write' };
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
interface DesktopSession { session_id: string; effective_mode: string; target_id: string; host_key_verified: boolean }
interface Bridge { session_id: string; ws_url: string; port: number; single_use: boolean }
interface State { configured: boolean; session: { authenticated: boolean }; fail_closed?: unknown }
interface Outcome { status: number; ok: boolean; body?: unknown; problem?: { code: string; retryable?: boolean } }

export const desktop = {
  state: () => invoke<State>('session_state'),
  inventory: () => invoke<Inventory>('inventory_fetch_verified'),
  openFiles: (target_id: string) => invoke<FileSession>('files_connect', { target_id }),
  list: ({ session_id, remote_root_id }: FileSession, path: string) =>
    invoke<FileEntry[]>('files_list', { session_id, root_id: remote_root_id, path }),
  closeFiles: (session_id: string) => invoke<void>('files_disconnect', { session_id }),
  openScreen: (target_id: string) => invoke<DesktopSession>('remote_connect', { target_id, mode: 'view' }),
  start: (session_id: string) => invoke<Bridge>('remote_start_rfb', { session_id }),
  closeScreen: (session_id: string) => invoke<void>('remote_disconnect', { session_id }),
  onDisconnect: (handler: (session_id: string) => void) =>
    listen<{ session_id: string }>('remote-session-ended', ({ payload }) => handler(payload.session_id)),
  onExpiry: (handler: () => void) => listen('auth-state-expired', handler),
};

export function codeOf(err: unknown): string {
  if (!err || typeof err !== 'object' || !('code' in err) || typeof err.code !== 'string') return '';
  return err.code;
}

// Keep the native file chooser outside HTTP timeouts. Only a delivery
// receipt returns to the UI, never the selected path, locator or document.
export function nativeActions(action: OwnMeshApi['devices']['action']): typeof action {
  return async (id, body, key, signal) => {
    if (body.action !== 'enroll' && body.action !== 'rotate-token') return action(id, body, key, signal);
    signal?.throwIfAborted();
    const result = await invoke<Outcome>('save_device_bundle', {
      target_id: id, action: body.action, idempotency_key: key,
    }).catch(() => null);
    if (result && !result.ok) throw problemToApiError(result.status, (result.problem ?? null) as ProblemDetails | null);
    const value = (result?.body as { delivery?: unknown } | undefined)?.delivery;
    const nativeDelivery: DeviceActionResponse['nativeDelivery'] =
      value === 'saved' || value === 'cancelled' || value === 'unsafe_destination' || value === 'delivery_failed'
        ? value : 'unknown';
    return { ...normalizeDeviceAction({ ok: nativeDelivery === 'saved' }), nativeDelivery };
  };
}

// No native fetch fallback. Rust validates the route again and supplies the
// actual origin, cookie and CSRF. Only JSON bodies from fixed routes cross IPC.
export const desktopFetch: typeof fetch = async (input, init = {}) => {
  const method = init.method ?? 'GET';
  if (typeof input !== 'string' || !input.startsWith('/api/v1/') || input.length > 512) return blocked();
  const route = input.slice(8);
  const req = method + ' ' + route;
  init.signal?.throwIfAborted();
  try {
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : undefined;
    let outcome: Outcome;
    if (req === 'GET session') {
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
      if (!allowed(req)) return blocked();
      if (req.endsWith('/actions') && ['enroll', 'rotate-token'].includes(body?.action)) return blocked();
      outcome = await invoke<Outcome>('api_request', {
        request: { method, path: input, body, idempotency_key: new Headers(init.headers).get('Idempotency-Key') },
      });
    }
    init.signal?.throwIfAborted();
    if (outcome.status === 204) return new Response(null, { status: 204 });
    if (!outcome.ok) {
      return Response.json({ code: outcome.problem?.code ?? 'unavailable', retryable: !!outcome.problem?.retryable },
        { status: outcome.status, headers: { 'Content-Type': 'application/problem+json' } });
    }
    return Response.json(outcome.body ?? null, { status: outcome.status });
  } catch (err) {
    init.signal?.throwIfAborted();
    return codeOf(err) === 'SESSION_INVALID'
      ? Response.json({ code: 'session_invalid' }, { status: 401 })
      : Response.json({ code: 'unavailable', retryable: true }, { status: 503 });
  }
};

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
