import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { RouterProvider } from '@/app/router';
import { ApiClient } from '@/api/client';
import { OwnMeshApi } from '@/api/endpoints';
import Devices from './Devices';
import { desktop, desktopFetch, nativeActions, type FileSession, type Inventory } from './bridge';
import { openViewer, validateBridge } from './screen';

const native = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));

function inventory(): Inventory {
  const expires = new Date(Date.now() + 60_000).toISOString();
  return {
    verified: true, expires, revoked_targets: [], sessions_ended: [], targets: [{
      target_id: 'dev_target', name: 'work-pc', revoked: false, certificate_valid_now: true,
      certificate: { revision: 1, certificate_id: 'cert', not_after: expires },
      grant: { remote: 'deny', files: 'read' },
    }],
  };
}
const session: FileSession = { remote_root_id: 'remote', session_id: 'session', target_id: 'dev_target', read_only: true };
function show(path = '/files') {
  window.history.replaceState({}, '', path);
  return render(<I18nProvider initialLocale="en"><RouterProvider><Devices /></RouterProvider></I18nProvider>);
}

beforeEach(() => {
  native.invoke.mockReset();
  native.listen.mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'inventory').mockResolvedValue(inventory());
  vi.spyOn(desktop, 'deviceKeyNeeded').mockResolvedValue(null);
});
afterEach(cleanup);

it('uses only scoped native IPC and rejects absolute and ambiguous requests', async () => {
  const fetch = vi.spyOn(window, 'fetch');
  for (const input of ['https://untrusted.invalid/api/v1/session', '/api/v1/devices/../sessions', '/api/v1/traffic?range=live&url=x', '/api/v1/bootstrap/x']) {
    expect((await desktopFetch(input)).status).toBe(403);
  }
  for (const action of ['enroll', 'rotate-token']) {
    expect((await desktopFetch('/api/v1/devices/dev_test/actions', {
      method: 'POST', body: JSON.stringify({ action }),
    })).status).toBe(403);
  }
  expect(native.invoke).not.toHaveBeenCalled();
  native.invoke.mockResolvedValueOnce({ status: 200, ok: true, body: { ready: true } });
  await desktopFetch('/api/v1/devices', { headers: { Authorization: 'unused' } });
  expect(native.invoke).toHaveBeenCalledWith('api_request', {
    request: { method: 'GET', path: '/api/v1/devices', body: undefined, idempotency_key: null },
  });
  expect(fetch).not.toHaveBeenCalled();
});

it('passes the host setup wizard’s encoded folder through IPC without allowing extra parameters', async () => {
  const api = new OwnMeshApi(new ApiClient({ fetchImpl: desktopFetch }));
  const config = { target_id: 'dev_target', initial_pins: {} };
  const folder = 'D:\\共享 & Reports';
  const path = '/api/v1/devices/dev_target/host-agent-config?platform=windows&files_root=D%3A%5C%E5%85%B1%E4%BA%AB+%26+Reports&resolve_internal=1';
  for (const input of [
    path + '&files_root=other', path + '#fragment', path.replace('dev_target', '..'),
    path + '&resolve_internal=1', path.replace('resolve_internal=1', 'resolve_internal=2'),
  ]) {
    expect((await desktopFetch(input)).status).toBe(403);
  }
  expect((await desktopFetch(path, { method: 'POST' })).status).toBe(403);
  expect(native.invoke).not.toHaveBeenCalled();
  native.invoke.mockResolvedValueOnce({ status: 200, ok: true, body: config });
  await expect(api.devices.hostAgentConfig('dev_target', { platform: 'windows', filesRoot: folder })).resolves.toEqual(config);
  expect(native.invoke).toHaveBeenCalledWith('api_request', {
    request: { method: 'GET', path, body: undefined, idempotency_key: null },
  });
});

it('routes enrollment exclusively to the native save dialog and only returns status', async () => {
  const fallback = vi.fn();
  const action = nativeActions(fallback);
  for (const delivery of ['saved', 'cancelled', 'unsafe_destination', 'delivery_failed', 'unknown']) {
    native.invoke.mockResolvedValueOnce({ status: 200, ok: true, body: { delivery, path: 'excluded', bundle: 'excluded' } });
    const result = await action('dev_target', { action: 'enroll' }, 'test-idem');
    expect(result.nativeDelivery).toBe(delivery);
    expect(result.bundle).toBeNull();
    expect(JSON.stringify(result)).not.toContain('excluded');
    expect(native.invoke).toHaveBeenLastCalledWith('save_device_bundle', {
      target_id: 'dev_target', action: 'enroll', idempotency_key: 'test-idem',
    });
  }
  native.invoke.mockResolvedValueOnce({ status: 204, ok: true, body: null });
  const empty = await action('dev_target', { action: 'enroll' }, 'test-idem');
  expect(empty.nativeDelivery).toBe('unknown');
  expect(empty.replaySecretOmitted).toBe(false);
  expect(empty.bundle).toBeNull();
  native.invoke.mockResolvedValueOnce({ status: 403, ok: false, problem: { code: 'fresh_login_required' } });
  await expect(action('dev_target', { action: 'rotate-token' }, 'test-idem')).rejects.toMatchObject({ code: 'fresh_login_required' });
  expect(fallback).not.toHaveBeenCalled();
  await action('dev_target', { action: 'disable' }, 'test-idem');
  expect(fallback).toHaveBeenCalledOnce();
});

it('rejects unkeyed device writes and protects native exports from replay', async () => {
  const action = nativeActions(vi.fn());
  for (const key of ['short', 'unsafe/key', 'z'.repeat(129), undefined]) {
    await expect(action('dev_target', { action: 'enroll' }, key as unknown as string)).rejects.toMatchObject({ code: 'invalid_request' });
  }
  for (const [method, path] of [['POST', '/devices'], ['POST', '/devices/dev_target/actions'], ['DELETE', '/devices/dev_target']]) {
    expect((await desktopFetch('/api/v1' + path, { method })).status).toBe(400);
    expect((await desktopFetch('/api/v1' + path, { method, headers: { 'Idempotency-Key': 'unsafe/key' } })).status).toBe(400);
  }
  expect((await desktopFetch('/api/v1/sessions/sess_1', { method: 'DELETE', headers: { 'Idempotency-Key': 'intent-test' } })).status).toBe(400);
  expect((await desktopFetch('/api/v1/devices', { headers: { 'Idempotency-Key': 'intent-test' } })).status).toBe(400);
  expect(native.invoke).not.toHaveBeenCalled();
  for (const value of [
    { body: { delivery: 'saved' }, idempotent_replayed: true },
    { body: { delivery: 'replayed' } },
  ]) {
    native.invoke.mockResolvedValueOnce({ status: 200, ok: true, ...value });
    const result = await action('dev_target', { action: 'rotate-token' }, 'intent-test');
    expect(result.replaySecretOmitted).toBe(true);
    expect(result.bundle).toBeNull();
    expect(result.device).toBeNull();
    expect(result.nativeDelivery).toBeUndefined();
    expect(result.raw).toEqual({ ok: true, replay_secret_omitted: true });
  }
  native.invoke.mockResolvedValueOnce({ status: 201, ok: true, body: { id: 'dev_target' }, idempotent_replayed: true });
  const response = await desktopFetch('/api/v1/devices', { method: 'post', headers: { 'idempotency-key': 'intent-test' } });
  expect(response.status).toBe(201);
  expect(response.headers.get('Idempotent-Replayed')).toBe('true');
  expect(native.invoke).toHaveBeenLastCalledWith('api_request', {
    request: { method: 'POST', path: '/api/v1/devices', body: undefined, idempotency_key: 'intent-test' },
  });
  native.invoke.mockResolvedValueOnce({ status: 202, ok: true, body: { id: 'dev_target', status: 'revoked' }, idempotent_replayed: false });
  const deleted = await desktopFetch('/api/v1/devices/dev_target', { method: 'DELETE', headers: { 'Idempotency-Key': 'intent-test' } });
  expect(deleted.status).toBe(202);
  expect(deleted.headers.get('Idempotent-Replayed')).toBeNull();
});

it('preserves idempotency retry metadata and error statuses through the proxy', async () => {
  native.invoke.mockResolvedValueOnce({
    status: 409, ok: false,
    problem: { code: 'idempotency_in_progress', retryable: true, retry_after_s: 1 },
  });
  const pending = await desktopFetch('/api/v1/devices/dev_target/actions', {
    method: 'POST', body: JSON.stringify({ action: 'recheck' }), headers: { 'Idempotency-Key': 'intent-test' },
  });
  expect(pending.status).toBe(409);
  expect(pending.headers.get('Content-Type')).toBe('application/problem+json');
  expect(await pending.json()).toEqual({ code: 'idempotency_in_progress', retryable: true, retry_after_s: 1 });

  native.invoke.mockResolvedValueOnce({
    status: 409, ok: false,
    problem: { code: 'idempotency_conflict', retryable: false, recovery: 'rotate-token' },
  });
  const conflict = await desktopFetch('/api/v1/devices/dev_target/actions', {
    method: 'POST', body: JSON.stringify({ action: 'recheck' }), headers: { 'Idempotency-Key': 'intent-test' },
  });
  expect(conflict.status).toBe(409);
  expect(await conflict.json()).toEqual({ code: 'idempotency_conflict', retryable: false, recovery: 'rotate-token' });

  native.invoke.mockResolvedValueOnce({
    status: 200, ok: false, problem: { code: 'invalid_response', retryable: false },
  });
  const malformed = await desktopFetch('/api/v1/devices', {
    method: 'POST', body: '{}', headers: { 'Idempotency-Key': 'intent-test' },
  });
  expect(malformed.status).toBe(502);
  expect(await malformed.json()).toEqual({ code: 'invalid_response', retryable: false });
});

it('treats empty device-write 2xx as unconfirmed and preserves generic 204', async () => {
  for (const [method, path, body] of [
    ['POST', '/api/v1/devices', '{"name":"pc","kind":"client"}'],
    ['POST', '/api/v1/devices/dev_target/actions', '{"action":"recheck"}'],
    ['DELETE', '/api/v1/devices/dev_target', undefined],
  ] as const) {
    for (const outcome of [
      { status: 200, ok: true, body: null },
      { status: 200, ok: true },
      { status: 204, ok: true, body: null },
      { status: 200, ok: true, body: {} },
    ]) {
      native.invoke.mockResolvedValueOnce(outcome);
      const result = await desktopFetch(path, {
        method, body, headers: { 'Idempotency-Key': 'intent-test' },
      });
      expect(result.ok).toBe(false);
      expect(result.status).toBe(502);
      expect(result.headers.get('Content-Type')).toBe('application/problem+json');
      expect(await result.json()).toEqual({ code: 'unavailable', retryable: true });
    }
  }
  native.invoke.mockResolvedValueOnce({ status: 204, ok: true, body: null });
  const gone = await desktopFetch('/api/v1/sessions/sess_1', { method: 'DELETE' });
  expect(gone.status).toBe(204);
  native.invoke.mockResolvedValueOnce({
    status: 204, ok: false, problem: { code: 'unavailable', retryable: true },
  });
  const failed = await desktopFetch('/api/v1/sessions/sess_1', { method: 'DELETE' });
  expect(failed.status).toBe(502);
  expect(await failed.json()).toEqual({ code: 'unavailable', retryable: true });
});

it('maps failed native enrollment commands instead of reporting an unconfirmed delivery', async () => {
  const action = nativeActions(vi.fn());
  for (const [error, expected] of [
    [{ code: 'INVALID_INPUT', message: 'bad' }, { status: 400, code: 'invalid_request' }],
    [{ code: 'INPUT_TOO_LARGE', message: 'large' }, { status: 413, code: 'payload_too_large' }],
    [{ code: 'SESSION_INVALID', message: 'expired' }, { status: 401, code: 'session_invalid' }],
    [{ code: 'FILES_BUSY', message: 'busy' }, { status: 503, code: 'unavailable', retryable: true }],
    [{ code: 'TRUST_FAIL_CLOSED', message: 'blocked' }, { status: 503, code: 'unavailable', retryable: true }],
    [new Error('ipc failed'), { status: 503, code: 'unavailable', retryable: true }],
  ] as const) {
    native.invoke.mockRejectedValueOnce(error);
    await expect(action('dev_target', { action: 'enroll' }, 'intent-test')).rejects.toMatchObject(expected);
  }
  native.invoke.mockResolvedValueOnce({
    status: 409, ok: false,
    problem: { code: 'idempotency_in_progress', retryable: true, retry_after_s: 1 },
  });
  await expect(action('dev_target', { action: 'enroll' }, 'intent-test')).rejects.toMatchObject({
    status: 409, code: 'idempotency_in_progress', retryable: true, retryAfterS: 1,
  });
  native.invoke.mockResolvedValueOnce({
    status: 409, ok: false,
    problem: { code: 'idempotency_conflict', retryable: false },
  });
  await expect(action('dev_target', { action: 'rotate-token' }, 'intent-test')).rejects.toMatchObject({
    status: 409, code: 'idempotency_conflict', retryable: false,
  });
});

it('keeps the release CSP local and loads the desktop build only', () => {
  const config = JSON.parse(readFileSync('src-tauri/tauri.conf.json', 'utf8'));
  expect(config.build.frontendDist).toBe('../dist');
  expect(config.app.withGlobalTauri).toBe(false);
  const directives = config.app.security.csp.split(';').map((s: string) => s.trim());
  expect(directives).toContain("script-src 'self'");
  expect(directives).toContain("connect-src 'self' ipc: http://ipc.localhost ws://127.0.0.1:*");
  expect(directives).toContain("frame-src 'none'");
  expect(config.app.security.assetProtocol.enable).toBe(false);
});

it('keeps denied screens closed even when the same target allows file reads', async () => {
  show('/remote');
  expect(await screen.findByText(/No access/)).toBeTruthy();
  expect(screen.queryByText('View screen')).toBeNull();
  expect(native.invoke).not.toHaveBeenCalled();
});

it.each(['TRANSPORT_TIMEOUT', 'TRANSPORT_LOST', 'INVENTORY_UNAVAILABLE'])('keeps files on %s but removes private names on withdrawal', async (code) => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(session);
  vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  const list = vi.spyOn(desktop, 'list').mockResolvedValueOnce([
    { name: 'Folder', directory: true, size_bytes: null, modified_unix_s: null },
  ]).mockResolvedValueOnce([{ name: 'example.txt', directory: false, size_bytes: '1', modified_unix_s: 1 }]);
  show();
  const browse = await screen.findByText('Browse files');
  expect(list).not.toHaveBeenCalled();
  fireEvent.click(browse);
  fireEvent.click(await screen.findByText('Folder'));
  expect(await screen.findByText('example.txt')).toBeTruthy();
  expect(list).toHaveBeenLastCalledWith(session, 'Folder');
  // A temporary refresh failure shouldn't throw away a still-valid session.
  vi.spyOn(desktop, 'firstDeviceStatus').mockResolvedValue({
    phase: 'ready', origin: 'https://admin.example.test', isolated: true, reconnect: false,
  });
  vi.mocked(desktop.inventory).mockRejectedValueOnce({ code });
  fireEvent.click(screen.getByText('Refresh devices'));
  await screen.findByText(/refresh.*failed/i);
  expect(screen.getByText('example.txt')).toBeTruthy();
  expect(desktop.closeFiles).not.toHaveBeenCalled();
  const revoked = inventory();
  revoked.revoked_targets = ['dev_target'];
  vi.mocked(desktop.inventory).mockResolvedValue(revoked);
  fireEvent.click(screen.getByText('Refresh devices'));
  await waitFor(() => expect(screen.queryByText('example.txt')).toBeNull());
  expect(desktop.closeFiles).toHaveBeenCalledWith(session.session_id);
});

it('keeps the certificate cutoff while a file window is minimized', async () => {
  vi.useFakeTimers();
  try {
    const fresh = inventory();
    fresh.targets[0].certificate.not_after = new Date(Date.now() + 1200).toISOString();
    vi.mocked(desktop.inventory).mockResolvedValue(fresh);
    vi.spyOn(desktop, 'openFiles').mockResolvedValue(session);
    vi.spyOn(desktop, 'list').mockResolvedValue([]);
    const close = vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
    await act(async () => { show(); });
    await act(async () => { fireEvent.click(screen.getByText('Browse files')); });
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    fireEvent(document, new Event('visibilitychange'));
    expect(screen.getByText('Empty folder')).toBeTruthy();
    expect(close).not.toHaveBeenCalled();
    await act(async () => { await vi.advanceTimersByTimeAsync(1200); });
    expect(close).toHaveBeenCalledExactlyOnceWith(session.session_id);
    expect(screen.queryByText('Disconnect')).toBeNull();
  } finally {
    vi.useRealTimers();
  }
});

it('does not move keyboard focus back if the user moved on while connecting', async () => {
  const { promise, resolve } = deferred<FileSession>();
  vi.spyOn(desktop, 'openFiles').mockReturnValue(promise);
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  show();
  const browse = await screen.findByText('Browse files');
  browse.focus();
  fireEvent.click(browse);
  const back = screen.getByRole('link', { name: 'Back to my computers' });
  back.focus();
  await act(async () => resolve(session));
  expect(screen.getByText('Empty folder')).toBeTruthy();
  expect(document.activeElement).toBe(back);
});

it('closes a late native session after cancellation without listing anything', async () => {
  const { promise, resolve } = deferred<FileSession>();
  vi.spyOn(desktop, 'openFiles').mockReturnValue(promise);
  vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  const list = vi.spyOn(desktop, 'list');
  show();
  fireEvent.click(await screen.findByText('Browse files'));
  expect(await screen.findByText(/Loading directory/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(screen.getByText('Browse files')).toBeTruthy();
  await act(async () => resolve(session));
  expect(list).not.toHaveBeenCalled();
  expect(desktop.closeFiles).toHaveBeenCalledWith(session.session_id);
});

function deferred<T>() {
  let resolve!: (arg: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

it('never renders server details or a rejected file name', async () => {
  vi.spyOn(desktop, 'openFiles').mockRejectedValue({ code: 'GRANT_DENIED', details: 'private-details' });
  show();
  fireEvent.click(await screen.findByText('Browse files'));
  expect((await screen.findByRole('alert')).textContent).toContain('Access denied');
  expect(document.body.textContent).not.toContain('private-details');
});

it('binds the renderer to the exact Rust loopback address, session and single-use route', () => {
  const active = { session_id: 's', target_id: 'd', effective_mode: 'view', host_key_verified: true };
  const endpoint = { ws_url: 'ws://127.0.0.1:4321/rfb?token=' + 'a'.repeat(43), session_id: 's', single_use: true, port: 4321 };
  expect(validateBridge(endpoint, active)).toBe(true);
  for (const change of [{ session_id: 'mismatch' }, { port: 1234 }, { single_use: false },
    { ws_url: endpoint.ws_url.replace('127.0.0.1', 'localhost') }, { ws_url: endpoint.ws_url + '#fragment' }]) {
    expect(validateBridge({ ...endpoint, ...change }, active)).toBe(false);
  }
});

it('clears visible pixels immediately on teardown, including during lazy loading', async () => {
  const holder = document.createElement('div');
  const canvas = document.createElement('canvas');
  holder.append(canvas);
  const viewer = openViewer(holder, 'dev_target', vi.fn());
  viewer.stop();
  expect(canvas.width + canvas.height).toBe(0);
  expect(holder.childElementCount).toBe(0);
});

it('forwards remote quality presets only through the scoped remote_quality command', async () => {
  native.invoke.mockResolvedValueOnce({
    session_id: 'session', preset: 'low', requested_updates_per_s: 15,
    interval_ms: 66.66666666666667, continuous_updates: false, enforced_by: 'test',
  });
  await desktop.setQuality('session', 'low');
  expect(native.invoke).toHaveBeenCalledWith('remote_quality', { session_id: 'session', preset: 'low' });
});
