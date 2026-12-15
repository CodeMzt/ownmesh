import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '@/app/App';
import { I18nProvider } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { createRuntime, RuntimeProvider, type Runtime } from '@/app/providers/runtime';
import { createLiveTrafficStore } from '@/stores/liveTraffic';
import { createThemeStore } from '@/stores/theme';
import { desktop, desktopFetch, nativeActions } from './bridge';

const native = vi.hoisted(() => ({
  invoke: vi.fn<(command: string, args?: unknown) => Promise<unknown>>(),
  listen: vi.fn<(event: string, handler: (event: unknown) => void) => Promise<() => void>>(),
}));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));

const RUST_COOKIE = 'mesh_admin_session=rust-cookie-sentinel';
const RUST_CSRF = 'rust-csrf-sentinel';
const DEVICE_ID = 'dev-laptop';
const DEVICE_NAME = 'studio-laptop';
const DEVICE_TITLE = 'Studio laptop';

interface SessionView {
  authenticated: boolean;
  fresh: boolean;
  fresh_until: string | null;
  auth_method: string | null;
  device: Record<string, unknown> | null;
  totp_required: boolean;
}

interface ApiRequest {
  method: string;
  path: string;
  body: unknown;
  idempotency_key: string | null;
}

interface MockRust {
  cookie: string;
  csrf: string;
  sessionId: string;
  sessionExpiresAt: string;
  session: SessionView;
  deviceStatus: string;
  actionPlan: Array<'fresh_login_required' | 'ok'>;
  stepUpPlan: Array<'step_up_failed' | 'rate_limited' | 'ok' | 'session_invalid'>;
  loginRequests: Array<{ password: string; code: string | null }>;
  actionRequests: ApiRequest[];
  stepUpRequests: Array<{ password: string; code: string | null }>;
  emittedEvents: Array<{ event: string; payload: unknown }>;
}

const iso = (offsetMs = 0) => new Date(Date.now() + offsetMs).toISOString();

function deviceRaw(status = 'active') {
  return {
    id: DEVICE_ID,
    name: DEVICE_NAME,
    kind: 'client',
    platform: 'linux',
    status,
    presentation: { title: DEVICE_TITLE, model: 'ThinkPad', order: 1 },
    addresses: ['100.64.0.11'],
    online: status === 'active',
    manageable: true,
    source_eligible: status === 'active',
    target_eligible: false,
    can_change_egress: status === 'active',
    egress_pref: 'hy2',
    created_at: iso(-600_000),
    updated_at: iso(),
  };
}

function problemOutcome(
  status: number,
  code: string,
  retryable: boolean,
  retryAfterS: number | null,
  sessionExpired: boolean,
) {
  return {
    status,
    ok: false,
    body: null,
    problem: {
      code,
      status,
      retryable,
      ...(retryAfterS !== null ? { retry_after_s: retryAfterS } : {}),
    },
    idempotent_replayed: false,
    session_expired: sessionExpired,
  };
}

function setupMockIpc(options: {
  actionPlan?: MockRust['actionPlan'];
  stepUpPlan?: MockRust['stepUpPlan'];
  totpRequired?: boolean;
  authenticated?: boolean;
  authMethod?: string;
} = {}) {
  const listeners = new Map<string, Array<(event: unknown) => void>>();
  const ipcCalls: Array<{ command: string; args: unknown }> = [];
  const authenticated = options.authenticated ?? true;
  const state: MockRust = {
    cookie: RUST_COOKIE,
    csrf: RUST_CSRF,
    sessionId: 'sess-rust-private-sentinel',
    sessionExpiresAt: iso(28800_000),
    session: {
      authenticated,
      fresh: false,
      fresh_until: null,
      auth_method: options.authMethod ?? 'trusted_key',
      device: authenticated ? { id: 'dev-phone-a', name: 'phone-a', kind: 'client' } : null,
      totp_required: options.totpRequired ?? true,
    },
    deviceStatus: 'active',
    actionPlan: [...(options.actionPlan ?? ['fresh_login_required', 'ok'])],
    stepUpPlan: [...(options.stepUpPlan ?? ['step_up_failed', 'rate_limited', 'ok'])],
    loginRequests: [],
    actionRequests: [],
    stepUpRequests: [],
    emittedEvents: [],
  };

  const emit = (event: string, payload: unknown) => {
    state.emittedEvents.push({ event, payload });
    for (const handler of listeners.get(event) ?? []) handler({ event, payload });
  };
  const anonymousSession = (): SessionView => ({
    authenticated: false,
    fresh: false,
    fresh_until: null,
    auth_method: null,
    device: null,
    totp_required: state.session.totp_required,
  });
  const ok = (body: unknown) => ({
    status: 200,
    ok: true,
    body,
    problem: null,
    idempotent_replayed: false,
    session_expired: false,
  });

  native.invoke.mockReset();
  native.invoke.mockImplementation(async (command, args) => {
    ipcCalls.push({ command, args });
    if (command === 'session_state') {
      return {
        configured: true,
        instance_id: 'inst-fresh',
        origin: 'https://admin.example.test',
        fail_closed: null,
        session: state.session.authenticated
          ? {
              authenticated: true,
              fresh: state.session.fresh,
              fresh_until: state.session.fresh_until,
              auth_method: state.session.auth_method,
              device: state.session.device,
              totp_required: state.session.totp_required,
              session: { expires_at: state.sessionExpiresAt },
            }
          : {
              authenticated: false,
              fresh: false,
              fresh_until: null,
              auth_method: null,
              device: null,
            },
        remote_sessions: [],
      };
    }
    if (command === 'auth_login') {
      const request = args as { password: string; code: string | null };
      state.loginRequests.push(request);
      const passwordOk = request.password === 'correct-password';
      const codeOk = !state.session.totp_required || request.code === '123456';
      if (!passwordOk || !codeOk) {
        return problemOutcome(401, 'invalid_credentials', false, null, false);
      }
      state.session.authenticated = true;
      state.session.fresh = true;
      state.session.fresh_until = iso(300_000);
      state.session.device = { id: 'dev-phone-a', name: 'phone-a', kind: 'client' };
      return ok({
        authenticated: true,
        device: state.session.device,
        expires_at: state.sessionExpiresAt,
        fresh: true,
        fresh_until: state.session.fresh_until,
        totp_required: state.session.totp_required,
        session: { expires_at: state.sessionExpiresAt },
      });
    }
    if (command === 'auth_step_up') {
      const request = args as { password: string; code: string | null };
      state.stepUpRequests.push(request);
      const mode = state.stepUpPlan.shift() ?? 'ok';
      if (mode === 'step_up_failed') {
        return problemOutcome(403, 'step_up_failed', true, null, false);
      }
      if (mode === 'rate_limited') {
        return problemOutcome(429, 'rate_limited', true, 1, false);
      }
      if (mode === 'session_invalid') {
        state.session = anonymousSession();
        emit('auth-state-expired', { reason: 'session_invalid' });
        return problemOutcome(401, 'session_invalid', false, null, true);
      }
      state.session.fresh = true;
      state.session.fresh_until = iso(300_000);
      return ok({ fresh: true, fresh_until: state.session.fresh_until });
    }
    if (command === 'api_request') {
      const req = (args as { request: ApiRequest }).request;
      if (req.method === 'GET' && req.path === '/api/v1/devices') {
        return ok({
          devices: [deviceRaw(state.deviceStatus)],
          inventory: { revision: 1, stale: false },
          activity: [],
        });
      }
      if (req.method === 'GET' && req.path === '/api/v1/overview') {
        return ok({
          collected_at: iso(),
          services: [],
          egress: { phase: 'active' },
          traffic: { available: false },
          inventory: { revision: 1, stale: false, counts: { pending: 0, active: 1, disabled: 0, revoked: 0 } },
          activity: [],
        });
      }
      if (req.method === 'GET' && req.path === '/api/v1/restore/status') {
        return ok({ quarantined: false });
      }
      if (req.method === 'GET' && req.path === '/api/v1/traffic?range=live') {
        return ok({
          range: 'live',
          generated_at: iso(),
          stale: true,
          current: { upload_bps: 0, download_bps: 0, at: iso() },
        });
      }
      if (req.method === 'POST' && req.path === `/api/v1/devices/${DEVICE_ID}/actions`) {
        state.actionRequests.push(req);
        const mode = state.actionPlan.shift() ?? 'ok';
        if (mode === 'fresh_login_required') {
          return problemOutcome(403, 'fresh_login_required', true, null, false);
        }
        state.deviceStatus = 'revoked';
        return ok({
          ok: true,
          device: deviceRaw('revoked'),
          cleanup_pending: true,
        });
      }
      throw new Error(`unhandled api_request: ${req.method} ${req.path}`);
    }
    throw new Error(`unhandled IPC command: ${command}`);
  });
  native.listen.mockReset();
  native.listen.mockImplementation(async (event, handler) => {
    const list = listeners.get(event) ?? [];
    list.push(handler);
    listeners.set(event, list);
    return () => {
      const current = listeners.get(event) ?? [];
      const index = current.indexOf(handler);
      if (index >= 0) current.splice(index, 1);
    };
  });
  return { state, ipcCalls, emit };
}

const disposers: Array<() => void | Promise<void>> = [];

function makeRuntime(): Runtime {
  const liveTraffic = createLiveTrafficStore({
    transport: { fetchLive: (signal) => runtime.api.traffic.live(signal) },
  });
  const runtime: Runtime = createRuntime({ fetchImpl: desktopFetch, liveTraffic });
  runtime.api.devices.action = nativeActions(runtime.api.devices.action);
  return runtime;
}

async function renderDesktop() {
  window.history.replaceState(null, '', `/devices?device=${DEVICE_ID}`);
  const runtime = makeRuntime();
  const unlisten = await desktop.onExpiry(() => {
    runtime.liveTraffic.stop();
    runtime.queryClient.clear();
    runtime.authStore.expire('session_expired');
  });
  disposers.push(() => {
    unlisten();
    runtime.liveTraffic.stop();
  });
  const themeStore = createThemeStore('light');
  render(
    <I18nProvider initialLocale="en">
      <ThemeProvider store={themeStore}>
        <RuntimeProvider runtime={runtime}>
          <App />
        </RuntimeProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
  return runtime;
}

async function openRevokeDialog() {
  const drawer = await screen.findByRole('dialog', { name: DEVICE_TITLE });
  fireEvent.click(within(drawer).getByRole('button', { name: 'Revoke device' }));
  const confirm = await screen.findByRole('dialog', { name: /^Revoke / });
  const draft = within(confirm).getByLabelText(`Type ${DEVICE_NAME} to confirm`) as HTMLInputElement;
  fireEvent.change(draft, { target: { value: DEVICE_NAME } });
  expect(draft.value).toBe(DEVICE_NAME);
  return confirm;
}

function assertNoRustSecretLeak(state: MockRust, ipcCalls: Array<{ command: string; args: unknown }>, runtime: Runtime) {
  expect(state.cookie).toBe(RUST_COOKIE);
  expect(state.csrf).toBe(RUST_CSRF);
  expect(runtime.authStore.getState().csrf).toBeNull();
  if (runtime.authStore.getState().status === 'authenticated') {
    expect(runtime.authStore.getState().session?.session).toBeNull();
    expect(runtime.authStore.getState().session?.totpRequired).toBe(state.session.totp_required);
  } else {
    expect(runtime.authStore.getState().session).toBeNull();
  }
  const serialized = JSON.stringify(ipcCalls);
  expect(serialized).not.toContain(RUST_COOKIE);
  expect(serialized).not.toContain(RUST_CSRF);
  expect(serialized).not.toContain(state.sessionId);
  expect(serialized).not.toContain('mesh_admin_session');
  expect(document.body.innerHTML).not.toContain(RUST_COOKIE);
  expect(document.body.textContent ?? '').not.toContain(RUST_CSRF);
  expect(document.body.innerHTML).not.toContain(state.sessionId);
  for (const call of ipcCalls) {
    if (call.command === 'auth_step_up' || call.command === 'auth_login') {
      expect(Object.keys(call.args as Record<string, unknown>).sort()).toEqual(['code', 'password']);
    }
    if (call.command === 'api_request') {
      const request = (call.args as { request: Record<string, unknown> }).request;
      expect(Object.keys(request).sort()).toEqual(['body', 'idempotency_key', 'method', 'path']);
    }
  }
}

beforeEach(() => {
  native.invoke.mockReset();
  native.listen.mockReset();
});

afterEach(async () => {
  cleanup();
  for (const dispose of disposers.splice(0)) await dispose();
});

describe('Desktop G2-13 Fresh / step-up integration', () => {
  it('reads GET /session from the Rust safe session_state view and supports the legacy shape', async () => {
    native.invoke.mockResolvedValueOnce({
      configured: true,
      instance_id: 'inst-fresh',
      origin: 'https://admin.example.test',
      fail_closed: null,
      session: {
        authenticated: true,
        fresh: false,
        fresh_until: null,
        auth_method: 'trusted_key',
        device: { id: DEVICE_ID, name: DEVICE_NAME, kind: 'client' },
        totp_required: true,
        session: { expires_at: '2030-01-01T00:00:00Z' },
      },
      remote_sessions: [],
    });
    const response = await desktopFetch('/api/v1/session');
    expect(native.invoke).toHaveBeenCalledWith('session_state');
    const body = (await response.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      authenticated: true,
      fresh: false,
      fresh_until: null,
      auth_method: 'trusted_key',
      totp_required: true,
      https: true,
      session: { expires_at: '2030-01-01T00:00:00Z' },
    });
    expect('csrf' in body).toBe(false);
    expect('session_id' in body).toBe(false);
    expect('cookie' in body).toBe(false);
    expect(JSON.stringify(body)).not.toContain(RUST_CSRF);
    expect(JSON.stringify(body)).not.toContain('mesh_admin_session');

    // Older Rust session views without the new fields still pass through; the
    // Web normalizer keeps its existing defaults.
    native.invoke.mockResolvedValueOnce({
      configured: true,
      session: {
        authenticated: true,
        fresh: false,
        fresh_until: null,
      },
      remote_sessions: [],
    });
    const legacy = (await (await desktopFetch('/api/v1/session')).json()) as Record<string, unknown>;
    expect(legacy).toMatchObject({ authenticated: true, fresh: false, fresh_until: null, https: true });
    expect('totp_required' in legacy).toBe(false);
  });

  it('opens step-up on 403 Fresh, keeps draft/session on 403/429, retries once with one idempotency key, and never exposes Rust cookie/CSRF', async () => {
    const { state, ipcCalls } = setupMockIpc({
      actionPlan: ['fresh_login_required', 'ok'],
      stepUpPlan: ['step_up_failed', 'rate_limited', 'ok'],
    });
    const runtime = await renderDesktop();
    const confirm = await openRevokeDialog();
    expect(state.actionRequests).toHaveLength(0);

    fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke device' }));
    const stepUp = await screen.findByTestId('stepup-dialog');
    await waitFor(() => expect(state.actionRequests).toHaveLength(1));
    expect(state.actionRequests[0].body).toEqual({
      action: 'revoke',
      confirmation: DEVICE_NAME,
    });
    const key = state.actionRequests[0].idempotency_key;
    expect(key).toMatch(/^[A-Za-z0-9_-]{8,128}$/);
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.fresh).toBe(false);
    expect(runtime.authStore.getState().session?.totpRequired).toBe(true);
    expect(runtime.authStore.getState().csrf).toBeNull();
    expect((screen.getByLabelText(`Type ${DEVICE_NAME} to confirm`) as HTMLInputElement).value).toBe(DEVICE_NAME);
    expect(state.emittedEvents).toHaveLength(0);
    expect(within(stepUp).getByLabelText('Verification code')).toBeTruthy();

    // 403 step_up_failed: inline error, password cleared, draft/session/key preserved.
    const password = within(stepUp).getByLabelText('Admin password') as HTMLInputElement;
    const code = within(stepUp).getByLabelText('Verification code') as HTMLInputElement;
    fireEvent.change(password, { target: { value: 'wrong-password' } });
    fireEvent.change(code, { target: { value: '000000' } });
    fireEvent.click(within(stepUp).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(state.stepUpRequests).toHaveLength(1));
    expect(state.stepUpRequests[0]).toEqual({ password: 'wrong-password', code: '000000' });
    await waitFor(() =>
      expect(within(stepUp).getByText(/That password or code didn't work\. Try again\./)).toBeTruthy(),
    );
    expect((within(stepUp).getByLabelText('Admin password') as HTMLInputElement).value).toBe('');
    expect((within(stepUp).getByLabelText('Verification code') as HTMLInputElement).value).toBe('');
    expect(state.actionRequests).toHaveLength(1);
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().csrf).toBeNull();
    expect(screen.queryByTestId('stepup-dialog')).toBe(stepUp);
    expect((screen.getByLabelText(`Type ${DEVICE_NAME} to confirm`) as HTMLInputElement).value).toBe(DEVICE_NAME);
    expect(state.emittedEvents).toHaveLength(0);

    // 429 rate_limited: inline + countdown, still no retry, no expiry, draft/session preserved.
    fireEvent.change(within(stepUp).getByLabelText('Admin password'), {
      target: { value: 'correct-password' },
    });
    fireEvent.change(within(stepUp).getByLabelText('Verification code'), {
      target: { value: '123456' },
    });
    fireEvent.click(within(stepUp).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(state.stepUpRequests).toHaveLength(2));
    expect(state.stepUpRequests[1]).toEqual({ password: 'correct-password', code: '123456' });
    await waitFor(() => expect(within(stepUp).getByText(/Too many attempts\./)).toBeTruthy());
    expect((within(stepUp).getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(true);
    expect(state.actionRequests).toHaveLength(1);
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.fresh).toBe(false);
    expect((screen.getByLabelText(`Type ${DEVICE_NAME} to confirm`) as HTMLInputElement).value).toBe(DEVICE_NAME);
    expect(state.emittedEvents).toHaveLength(0);

    // Countdown ends, retry succeeds, original action retries exactly once with same key/body.
    await waitFor(
      () => expect((within(stepUp).getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(false),
      { timeout: 3000 },
    );
    fireEvent.click(within(stepUp).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(state.stepUpRequests).toHaveLength(3));
    expect(state.stepUpRequests[2]).toEqual({ password: 'correct-password', code: '123456' });
    await waitFor(() => expect(state.actionRequests).toHaveLength(2));
    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).toBeNull());
    await waitFor(() => expect(screen.queryByRole('dialog', { name: /^Revoke / })).toBeNull());
    expect(state.actionRequests[1].idempotency_key).toBe(key);
    expect(state.actionRequests[1].body).toEqual(state.actionRequests[0].body);
    expect(state.actionRequests).toHaveLength(2);
    expect(state.emittedEvents).toHaveLength(0);
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
    expect(runtime.authStore.getState().session?.totpRequired).toBe(true);
    expect(state.stepUpRequests.map((request) => request.password)).toEqual([
      'wrong-password',
      'correct-password',
      'correct-password',
    ]);
    expect(state.stepUpRequests.map((request) => request.code)).toEqual(['000000', '123456', '123456']);
    assertNoRustSecretLeak(state, ipcCalls, runtime);
  });

  it('forwards the login code and hydrates totp_required from GET /session before Fresh step-up', async () => {
    const { state, ipcCalls } = setupMockIpc({
      authenticated: false,
      totpRequired: true,
      actionPlan: ['fresh_login_required', 'ok'],
      stepUpPlan: ['ok'],
    });
    const runtime = await renderDesktop();
    expect(await screen.findByRole('heading', { level: 2, name: 'Welcome back' })).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Admin password'), { target: { value: 'correct-password' } });
    fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '123456' } });
    fireEvent.click(screen.getByTestId('login-submit'));

    await waitFor(() => expect(state.loginRequests).toHaveLength(1));
    expect(state.loginRequests[0]).toEqual({ password: 'correct-password', code: '123456' });
    await waitFor(() => expect(window.location.pathname).toBe('/devices'));
    await waitFor(() => expect(runtime.authStore.getState().status).toBe('authenticated'));
    expect(runtime.authStore.getState().session?.totpRequired).toBe(true);
    expect(runtime.authStore.getState().csrf).toBeNull();

    const confirm = await openRevokeDialog();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke device' }));
    const stepUp = await screen.findByTestId('stepup-dialog');
    await waitFor(() => expect(state.actionRequests).toHaveLength(1));
    expect(within(stepUp).getByLabelText('Verification code')).toBeTruthy();
    fireEvent.change(within(stepUp).getByLabelText('Admin password'), {
      target: { value: 'correct-password' },
    });
    fireEvent.change(within(stepUp).getByLabelText('Verification code'), {
      target: { value: '654321' },
    });
    fireEvent.click(within(stepUp).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(state.stepUpRequests).toHaveLength(1));
    expect(state.stepUpRequests[0]).toEqual({ password: 'correct-password', code: '654321' });
    await waitFor(() => expect(state.actionRequests).toHaveLength(2));
    expect(state.actionRequests[1].idempotency_key).toBe(state.actionRequests[0].idempotency_key);
    expect(state.actionRequests[1].body).toEqual(state.actionRequests[0].body);
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
    assertNoRustSecretLeak(state, ipcCalls, runtime);
  });

  it('expires globally only on 401 session_invalid from step-up and drops the pending action without retry', async () => {
    const { state, ipcCalls } = setupMockIpc({
      actionPlan: ['fresh_login_required', 'ok'],
      stepUpPlan: ['session_invalid'],
      totpRequired: false,
    });
    const runtime = await renderDesktop();
    expect(native.listen).toHaveBeenCalledWith('auth-state-expired', expect.any(Function));
    const confirm = await openRevokeDialog();
    fireEvent.click(within(confirm).getByRole('button', { name: 'Revoke device' }));
    const stepUp = await screen.findByTestId('stepup-dialog');
    await waitFor(() => expect(state.actionRequests).toHaveLength(1));
    expect(within(stepUp).queryByLabelText('Verification code')).toBeNull();
    expect(runtime.authStore.getState().session?.totpRequired).toBe(false);

    fireEvent.change(within(stepUp).getByLabelText('Admin password'), {
      target: { value: 'correct-password' },
    });
    fireEvent.click(within(stepUp).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(state.stepUpRequests).toHaveLength(1));
    expect(state.stepUpRequests[0]).toEqual({ password: 'correct-password', code: null });

    await waitFor(() => expect(state.emittedEvents).toHaveLength(1));
    expect(state.emittedEvents[0]).toMatchObject({
      event: 'auth-state-expired',
      payload: { reason: 'session_invalid' },
    });
    await waitFor(() => expect(window.location.pathname).toBe('/login'));
    expect(await screen.findByRole('heading', { level: 2, name: 'Welcome back' })).toBeTruthy();
    expect(
      await screen.findByText('Your session ended. Sign in again to continue.'),
    ).toBeTruthy();
    expect(screen.queryByTestId('stepup-dialog')).toBeNull();
    expect(screen.queryByRole('dialog', { name: /^Revoke / })).toBeNull();
    expect(state.actionRequests).toHaveLength(1);
    expect(runtime.authStore.getState()).toMatchObject({
      status: 'anonymous',
      csrf: null,
      notice: 'session_expired',
    });
    assertNoRustSecretLeak(state, ipcCalls, runtime);
  });
});
