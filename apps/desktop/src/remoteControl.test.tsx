import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { RouterProvider } from '@/app/router';
import Devices from './Devices';
import { desktop, type Inventory, type Target } from './bridge';
import { MAX_CLIPBOARD_TEXT_BYTES, openViewer, validateClipboardText } from './screen';

const native = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));

const rfbMocks = vi.hoisted(() => {
  class FakeRfb extends EventTarget {
    static instances: FakeRfb[] = [];
    options: { shared: boolean; ownmeshClipboardGranted: boolean; ownmeshPacingPreset: string };
    viewOnly = false;
    scaleViewport = false;
    resizeSession = false;
    focusOnClick = false;
    _url: string | null;
    constructor(_el: HTMLElement, url: string, options: {
      shared: boolean; ownmeshClipboardGranted: boolean; ownmeshPacingPreset: string;
    }) {
      super();
      this.options = options;
      this._url = url;
      FakeRfb.instances.push(this);
      queueMicrotask(() => this.dispatchEvent(new Event('connect')));
    }
    disconnect() {}
    setClipboardGranted() {}
    get clipboardGranted() { return this.options.ownmeshClipboardGranted; }
    clipboardPasteFrom() {}
    setRequestPacing() {}
    get requestPacingPreset() { return this.options.ownmeshPacingPreset; }
    get requestedUpdatesPerSecond() { return 30; }
  }
  return { FakeRfb, instances: FakeRfb.instances };
});

vi.mock('../third_party/novnc/dist/novnc/core/rfb.js', () => ({ default: rfbMocks.FakeRfb }));
vi.mock('../third_party/novnc/dist/novnc/core/util/logging.js', () => ({ initLogging: vi.fn() }));

function makeInventory(remote: 'deny' | 'view' | 'control', clipboard?: boolean): Inventory {
  const expires = new Date(Date.now() + 60_000).toISOString();
  const grant = (clipboard === undefined
    ? { remote, files: 'deny' }
    : { remote, files: 'deny', clipboard }) as Target['grant'];
  return {
    verified: true,
    expires,
    revoked_targets: [],
    sessions_ended: [],
    targets: [{
      target_id: 'dev_target',
      name: 'work-pc',
      revoked: false,
      certificate_valid_now: true,
      certificate: { revision: 1, certificate_id: 'cert', not_after: expires },
      grant,
    }],
  };
}

function showRemote() {
  window.history.replaceState({}, '', '/remote');
  return render(
    <I18nProvider initialLocale="en">
      <RouterProvider><Devices /></RouterProvider>
    </I18nProvider>,
  );
}

beforeEach(() => {
  rfbMocks.instances.length = 0;
  native.invoke.mockReset();
  native.listen.mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'onDisconnect').mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'closeScreen').mockResolvedValue();
  vi.spyOn(desktop, 'deviceKeyNeeded').mockResolvedValue(false);
  vi.spyOn(desktop, 'start').mockResolvedValue({
    session_id: 'sess_1',
    single_use: true,
    port: 4321,
    ws_url: 'ws://127.0.0.1:4321/rfb?token=' + 'a'.repeat(43),
  });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it('keeps View screen first in .desk-bar, treats missing clipboard as false, and makes no mount system/capture calls', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  showRemote();
  const viewBtn = await screen.findByRole('button', { name: 'View screen' });
  expect(document.querySelector('.desk-bar button')).toBe(viewBtn);
  expect(screen.queryByRole('button', { name: 'Control' })).toBeNull();
  expect(screen.queryByTestId('remote-clipboard')).toBeNull();
  expect(native.invoke).not.toHaveBeenCalledWith('network_status', expect.anything());
  expect(native.invoke).not.toHaveBeenCalledWith('updater_check', expect.anything());
  expect(native.invoke).not.toHaveBeenCalledWith('remote_set_capture', expect.anything());
});

it('never enables viewOnly=false or clipboard on view sessions even when clipboard option is passed', async () => {
  vi.spyOn(desktop, 'openScreen').mockResolvedValue({
    session_id: 'sess_1',
    target_id: 'dev_target',
    effective_mode: 'view',
    host_key_verified: true,
  });
  const holder = document.createElement('div');
  const viewer = openViewer(holder, 'dev_target', vi.fn(), { mode: 'view', clipboard: true });
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);
  expect(rfbMocks.instances[0].options.ownmeshClipboardGranted).toBe(false);
  viewer.stop();
});

it('keeps View screen before Control when remote=control and gates clipboard controls on explicit clipboard=true', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control', false));
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'remote_connect') {
      return {
        session_id: 'sess_1',
        target_id: 'dev_target',
        effective_mode: 'control',
        control_allowed: true,
        clipboard_allowed: false,
        host_key_verified: true,
      };
    }
    if (cmd === 'remote_set_capture') {
      return { session_id: 'sess_1', captured: true, effective_mode: 'control' };
    }
    return undefined;
  });
  showRemote();
  const viewBtn = await screen.findByRole('button', { name: 'View screen' });
  const ctrlBtn = await screen.findByRole('button', { name: 'Control' });
  expect(document.querySelector('.desk-bar button')).toBe(viewBtn);
  expect(viewBtn.compareDocumentPosition(ctrlBtn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

  fireEvent.click(ctrlBtn);
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));
  expect(rfbMocks.instances[0].viewOnly).toBe(false);
  expect(rfbMocks.instances[0].focusOnClick).toBe(true);
  expect(rfbMocks.instances[0].options.ownmeshClipboardGranted).toBe(false);
  expect(screen.queryByTestId('remote-clipboard')).toBeNull();

  const captureBtn = await screen.findByRole('button', { name: 'Capture input' });
  await act(async () => { fireEvent.click(captureBtn); });
  expect(native.invoke).toHaveBeenCalledWith('remote_set_capture', {
    session_id: 'sess_1',
    captured: true,
  });
  expect(await screen.findByRole('button', { name: 'Release input' })).toBeTruthy();
});

it('exposes manual clipboard send/read only on control+clipboard and clears it on disconnect', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control', true));
  native.invoke.mockImplementation(async (cmd: string, args?: { text?: string }) => {
    if (cmd === 'remote_connect') {
      return {
        session_id: 'sess_1',
        target_id: 'dev_target',
        effective_mode: 'control',
        control_allowed: true,
        clipboard_allowed: true,
        host_key_verified: true,
      };
    }
    if (cmd === 'remote_send_clipboard') {
      return { session_id: 'sess_1', bytes: new TextEncoder().encode(args?.text ?? '').byteLength };
    }
    if (cmd === 'remote_read_clipboard') {
      return { session_id: 'sess_1', text: 'remote-text' };
    }
    return undefined;
  });

  showRemote();
  const ctrlBtn = await screen.findByRole('button', { name: 'Control' });
  // No automatic clipboard calls before connecting.
  expect(native.invoke).not.toHaveBeenCalledWith('remote_read_clipboard', expect.anything());
  fireEvent.click(ctrlBtn);
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));
  expect(rfbMocks.instances[0].options.ownmeshClipboardGranted).toBe(true);

  const panel = await screen.findByTestId('remote-clipboard');
  expect(panel).toBeTruthy();
  expect(native.invoke).not.toHaveBeenCalledWith('remote_read_clipboard', expect.anything());

  const input = screen.getByLabelText('Text to send to remote clipboard');
  fireEvent.change(input, { target: { value: 'hello' } });
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Send clipboard' })); });
  expect(native.invoke).toHaveBeenCalledWith('remote_send_clipboard', {
    session_id: 'sess_1',
    text: 'hello',
  });

  await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Read clipboard' })); });
  expect(native.invoke).toHaveBeenCalledWith('remote_read_clipboard', { session_id: 'sess_1' });
  expect((await screen.findByTestId('remote-clipboard-value')).textContent).toBe('remote-text');

  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  expect(screen.queryByTestId('remote-clipboard')).toBeNull();
  expect(document.body.textContent).not.toContain('remote-text');
});

it('downgrades gracefully to view-only and disables clipboard when server rejects control/clipboard', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control', true));
  native.invoke.mockResolvedValueOnce({
    session_id: 'sess_1',
    target_id: 'dev_target',
    effective_mode: 'view',
    control_allowed: false,
    clipboard_allowed: false,
    host_key_verified: true,
  });
  const holder = document.createElement('div');
  const viewer = openViewer(holder, 'dev_target', vi.fn(), { mode: 'control', clipboard: true });
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);
  expect(rfbMocks.instances[0].options.ownmeshClipboardGranted).toBe(false);
  viewer.stop();
});

it('validates clipboard text length and forbids empty or NUL payloads', () => {
  expect(validateClipboardText('ok')).toBe(2);
  expect(validateClipboardText('a'.repeat(MAX_CLIPBOARD_TEXT_BYTES))).toBe(MAX_CLIPBOARD_TEXT_BYTES);
  expect(() => validateClipboardText('')).toThrow();
  expect(() => validateClipboardText('a\0b')).toThrow();
  expect(() => validateClipboardText('a'.repeat(MAX_CLIPBOARD_TEXT_BYTES + 1))).toThrow();
});

it('prompts via native Rust command on CREDENTIAL_REQUIRED without rendering a WebView password input', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  vi.spyOn(desktop, 'start').mockRejectedValue({ code: 'CREDENTIAL_REQUIRED' });
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'remote_connect') {
      return { session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true };
    }
    if (cmd === 'remote_store_password') {
      return { target_id: 'dev_target', saved: true };
    }
    return undefined;
  });
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  const promptBtn = await screen.findByRole('button', { name: 'Enter desktop password' });
  expect(document.querySelector('input[type="password"]')).toBeNull();
  await act(async () => { fireEvent.click(promptBtn); });
  expect(native.invoke).toHaveBeenCalledWith('remote_store_password', { target_id: 'dev_target' });
  expect(screen.queryByRole('button', { name: 'Enter desktop password' })).toBeNull();
});

it('registers the local device key only after user click and supports retry after error', async () => {
  const inv = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  vi.spyOn(desktop, 'deviceKeyNeeded').mockResolvedValue(true);
  const reg = vi.spyOn(desktop, 'registerKey')
    .mockRejectedValueOnce({ code: 'FRESH_LOGIN_REQUIRED' })
    .mockResolvedValueOnce();
  showRemote();
  const pairBtn = await screen.findByRole('button', { name: 'Pair this computer' });
  expect(reg).not.toHaveBeenCalled();

  await act(async () => { fireEvent.click(pairBtn); });
  expect(reg).toHaveBeenCalledTimes(1);
  expect(await screen.findByText('Sign in again to pair this computer.')).toBeTruthy();

  const callsBeforeRetry = inv.mock.calls.length;
  await act(async () => { fireEvent.click(pairBtn); });
  expect(reg).toHaveBeenCalledTimes(2);
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Pair this computer' })).toBeNull());
  expect(inv.mock.calls.length).toBeGreaterThan(callsBeforeRetry);
});
