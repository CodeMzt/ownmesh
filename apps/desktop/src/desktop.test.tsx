import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { RouterProvider } from '@/app/router';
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
  native.invoke.mockResolvedValueOnce({ status: 403, ok: false, problem: { code: 'fresh_login_required' } });
  await expect(action('dev_target', { action: 'rotate-token' }, 'test-idem')).rejects.toMatchObject({ code: 'fresh_login_required' });
  expect(fallback).not.toHaveBeenCalled();
  await action('dev_target', { action: 'disable' }, 'test-idem');
  expect(fallback).toHaveBeenCalledOnce();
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

it('browses only on request and removes private names on inventory withdrawal', async () => {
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
  const revoked = inventory();
  revoked.revoked_targets = ['dev_target'];
  vi.mocked(desktop.inventory).mockResolvedValue(revoked);
  fireEvent.click(screen.getByText('Refresh devices'));
  await waitFor(() => expect(screen.queryByText('example.txt')).toBeNull());
  expect(desktop.closeFiles).toHaveBeenCalledWith(session.session_id);
});

it('closes a late native session after cancellation without listing anything', async () => {
  const { promise, resolve } = deferred<FileSession>();
  vi.spyOn(desktop, 'openFiles').mockReturnValue(promise);
  vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  const list = vi.spyOn(desktop, 'list');
  show();
  fireEvent.click(await screen.findByText('Browse files'));
  expect(await screen.findByText(/Loading directory/)).toBeTruthy();
  fireEvent.click(screen.getByText('Disconnect'));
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
  const stop = openViewer(holder, 'dev_target', vi.fn());
  stop();
  expect(canvas.width + canvas.height).toBe(0);
  expect(holder.childElementCount).toBe(0);
});
