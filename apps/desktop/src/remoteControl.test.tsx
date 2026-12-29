import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { RouterProvider } from '@/app/router';
import Devices, { errorText } from './Devices';
import { desktop, type Inventory, type Target } from './bridge';
import { MAX_CLIPBOARD_TEXT_BYTES, openViewer, validateClipboardText } from './screen';

const native = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn(), stepUp: vi.fn() }));
vi.mock('@/app/providers/runtime', () => ({ useRuntime: () => ({ stepUpManager: { request: native.stepUp } }) }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));

const rfbMocks = vi.hoisted(() => {
  class FakeRfb extends EventTarget {
    static instances: FakeRfb[] = [];
    options: { shared: boolean; ownmeshClipboardGranted: boolean; ownmeshPacingPreset: string };
    viewOnly = false;
    focus = vi.fn();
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
  native.stepUp.mockReset();
  native.listen.mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'onDisconnect').mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'closeScreen').mockResolvedValue();
  vi.spyOn(desktop, 'deviceKeyNeeded').mockResolvedValue(null);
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

it('renews the watchdog after SSH, never by resending the password', async () => {
  vi.useFakeTimers();
  const notify = vi.fn();
  const verified = vi.fn();
  const open = vi.spyOn(desktop, 'openScreen').mockImplementation(async () => {
    await new Promise(resolve => setTimeout(resolve, 19_000));
    return { session_id: 'sess_1', target_id: 'dev_target', host_key_verified: true, effective_mode: 'view' };
  });
  vi.mocked(desktop.start).mockImplementationOnce(async session_id => {
    await new Promise(resolve => setTimeout(resolve, 18_000));
    return { session_id, port: 4321, ws_url: 'ws://127.0.0.1:4321/rfb?token=' + 'a'.repeat(43), single_use: true };
  });
  const viewer = openViewer(document.createElement('div'), 'dev_target', notify, {
    passwordAttempt: 'one-use', onHostVerified: verified,
  });
  try {
    await vi.waitFor(() => expect(open).toHaveBeenCalledOnce());
    await vi.advanceTimersByTimeAsync(20_000);
    expect(verified).toHaveBeenCalledOnce();
    expect(notify).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(18_000);
    expect(notify).toHaveBeenCalledExactlyOnceWith('connected');
    expect(desktop.start).toHaveBeenCalledExactlyOnceWith('sess_1', 'one-use');
    await vi.advanceTimersByTimeAsync(30_000);
    expect(desktop.closeScreen).not.toHaveBeenCalled();
  } finally {
    viewer.stop();
    vi.useRealTimers();
  }
});

it('closes a cancelled late SSH result without starting RFB or clearing its replacement', async () => {
  const session = { session_id: 'sess_1', target_id: 'dev_target', host_key_verified: true, effective_mode: 'view' };
  let finish!: (value: typeof session) => void;
  const open = vi.spyOn(desktop, 'openScreen').mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
    .mockResolvedValue(session);
  const oldStatus = vi.fn();
  const status = vi.fn();
  const surface = document.createElement('div');
  native.invoke.mockResolvedValueOnce(undefined);
  const previous = openViewer(surface, 'dev_target', oldStatus, { passwordAttempt: 'one-use' });
  await waitFor(() => expect(open).toHaveBeenCalledOnce());
  previous.stop();
  expect(native.invoke).toHaveBeenCalledWith('remote_cancel_password', { attempt_id: 'one-use' });
  const current = openViewer(surface, 'dev_target', status);
  try {
    await waitFor(() => expect(status).toHaveBeenCalledWith('connected'));
    surface.append(document.createElement('canvas'));
    finish({ ...session, session_id: 'old' });
    await waitFor(() => expect(desktop.closeScreen).toHaveBeenCalledExactlyOnceWith('old'));
    expect(desktop.start).toHaveBeenCalledExactlyOnceWith('sess_1');
    expect(oldStatus).not.toHaveBeenCalled();
    expect(surface.querySelector('canvas')).toBeTruthy();
  } finally {
    current.stop();
  }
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
  native.invoke.mockImplementation(async (cmd: string, args?: { captured?: boolean }) => {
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
      return { session_id: 'sess_1', captured: args?.captured, effective_mode: 'control' };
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
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);
  expect(rfbMocks.instances[0].options.ownmeshClipboardGranted).toBe(false);
  expect(screen.queryByTestId('remote-clipboard')).toBeNull();

  const captureBtn = await screen.findByRole('button', { name: 'Capture input' });
  await act(async () => { fireEvent.click(captureBtn); });
  expect(native.invoke).toHaveBeenCalledWith('remote_set_capture', {
    session_id: 'sess_1',
    captured: true,
  });
  expect(rfbMocks.instances[0].viewOnly).toBe(false);
  expect(rfbMocks.instances[0].focusOnClick).toBe(true);
  const renderer = rfbMocks.instances[0];
  expect(renderer.focus).toHaveBeenCalledWith({ preventScroll: true });
  const mouse = vi.fn(() => renderer.viewOnly);
  const keyboard = vi.fn(() => renderer.viewOnly);
  Object.assign(renderer, {
    _mouseButtonMask: 1, _mousePos: { x: 270, y: 135 },
    _handleMouseButton: mouse, _keyboard: { ungrab: keyboard },
  });
  fireEvent.click(await screen.findByRole('button', { name: 'Release input' }));
  expect(mouse).toHaveBeenCalledWith(270, 135, 0);
  expect(mouse).toHaveReturnedWith(false);
  expect(keyboard).toHaveReturnedWith(false);
  expect(renderer.viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);
  fireEvent.click(await screen.findByRole('button', { name: 'Capture input' }));
  await waitFor(() => expect(rfbMocks.instances[0].viewOnly).toBe(false));
  expect(rfbMocks.instances[0].focusOnClick).toBe(true);
  expect(screen.getByText('Controlling')).toBeTruthy();
  fireEvent.keyDown(window, { code: 'ControlRight' });
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  fireEvent.click(screen.getByRole('button', { name: 'Capture input' }));
  await waitFor(() => expect(renderer.viewOnly).toBe(false));
  mouse.mockClear();
  keyboard.mockClear();
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  expect(mouse).toHaveReturnedWith(false);
  expect(keyboard).toHaveReturnedWith(false);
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

  expect(screen.queryByTestId('remote-clipboard')).toBeNull();
  fireEvent.click(await screen.findByRole('button', { name: 'Clipboard' }));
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

  let finishRead!: (result: { session_id: string; text: string }) => void;
  native.invoke.mockImplementationOnce(() => new Promise(resolve => { finishRead = resolve; }));
  fireEvent.click(screen.getByRole('button', { name: 'Read clipboard' }));
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  expect(screen.queryByTestId('remote-clipboard')).toBeNull();
  expect(document.body.textContent).not.toContain('remote-text');
  fireEvent.click(await screen.findByRole('button', { name: 'Control' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Clipboard' }));
  await screen.findByTestId('remote-clipboard');
  await act(async () => finishRead({ session_id: 'sess_1', text: 'stale clipboard' }));
  expect(screen.queryByTestId('remote-clipboard-value')).toBeNull();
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

function preparePasswordPrompt(code: string) {
  const inventory = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control'));
  vi.mocked(desktop.start).mockRejectedValueOnce({ code });
  native.invoke.mockImplementation(async (cmd: string, args?: { mode?: string }) => {
    if (cmd === 'remote_connect') {
      return { session_id: 'sess_1', target_id: 'dev_target', effective_mode: args?.mode, host_key_verified: true };
    }
    if (cmd === 'remote_forget_password') return { target_id: 'dev_target', cleared: true };
    if (cmd === 'remote_store_password') {
      return { target_id: 'dev_target', attempt_id: 'attempt-1' };
    }
    return undefined;
  });
  showRemote();
  return inventory;
}

it.each([
  ['CREDENTIAL_REQUIRED', 'View screen', 'view'],
  ['CREDENTIAL_MISSING', 'View screen', 'view'],
  ['AUTH_REJECTED', 'Control', 'control'],
])('prompts natively for RFB %s and retries the selected mode with a single-use attempt', async (code, button, mode) => {
  preparePasswordPrompt(code);
  fireEvent.click(await screen.findByRole('button', { name: button }));
  const promptBtn = await screen.findByRole('button', { name: 'Enter desktop password' });
  expect(screen.getByText(code === 'AUTH_REJECTED' ? /rejected the desktop password/ : /No desktop password is saved/)).toBeTruthy();
  expect(document.querySelector('input[type="password"]')).toBeNull();
  expect(native.invoke).not.toHaveBeenCalledWith('remote_store_password', expect.anything());
  const remember = screen.getByRole<HTMLInputElement>('checkbox', { name: 'Remember after connecting' });
  expect(remember.checked).toBe(false);
  if (mode === 'control') fireEvent.click(remember);
  await act(async () => { fireEvent.click(promptBtn); });
  expect(native.invoke).toHaveBeenCalledWith('remote_store_password', {
    target_id: 'dev_target', remember: mode === 'control',
  });
  await waitFor(() => expect(desktop.start).toHaveBeenLastCalledWith('sess_1', 'attempt-1'));
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));
  expect(native.invoke.mock.calls.filter(([cmd]) => cmd === 'remote_connect')).toEqual([
    ['remote_connect', { target_id: 'dev_target', mode }],
    ['remote_connect', { target_id: 'dev_target', mode }],
  ]);
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);
  expect(Boolean(screen.queryByRole('button', { name: 'Capture input' }))).toBe(mode === 'control');
  expect(screen.queryByRole('button', { name: 'Enter desktop password' })).toBeNull();
});

it('does not retry a lost session that used an unsaved one-time password', async () => {
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  const inventory = preparePasswordPrompt('CREDENTIAL_REQUIRED');
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Enter desktop password' }));
  await screen.findByRole('button', { name: 'Disconnect' });
  vi.mocked(desktop.closeScreen).mockResolvedValue({ session_id: 'sess_1', transport_lost: true });
  await act(async () => { rfbMocks.instances[0].dispatchEvent(new Event('disconnect')); });
  expect(screen.getByText(/Disconnected. Screen cleared/)).toBeTruthy();
  expect(inventory).toHaveBeenCalledOnce();
  expect(desktop.start).toHaveBeenCalledTimes(2);
  expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
});

it('forgets only this target through the native vault after confirmation', async () => {
  preparePasswordPrompt('CREDENTIAL_REQUIRED');
  fireEvent.click(await screen.findByRole('button', { name: 'More connection options' }));
  fireEvent.click(screen.getByRole('menuitem', { name: 'Forget desktop password' }));
  expect(screen.getByRole('dialog').textContent).toContain('work-pc');
  expect(native.invoke).not.toHaveBeenCalledWith('remote_forget_password', expect.anything());
  fireEvent.click(screen.getByRole('button', { name: 'Forget' }));
  expect(await screen.findByText(/Desktop password forgotten/)).toBeTruthy();
  expect(native.invoke).toHaveBeenCalledWith('remote_forget_password', { target_id: 'dev_target' });
  expect(desktop.start).not.toHaveBeenCalled();
  expect(document.querySelector('input[type="password"]')).toBeNull();
});

it('discards the one-time attempt if the new SSH session fails before RFB', async () => {
  preparePasswordPrompt('CREDENTIAL_REQUIRED');
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  const prompt = await screen.findByRole('button', { name: 'Enter desktop password' });
  vi.spyOn(desktop, 'openScreen').mockRejectedValueOnce({ code: 'TRANSPORT_LOST' });
  fireEvent.click(prompt);
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('remote_cancel_password', { attempt_id: 'attempt-1' }));
  expect(desktop.start).toHaveBeenCalledTimes(1);
});

it('lets a user cancel forgetting from connection options and reports a locked vault without claiming success', async () => {
  preparePasswordPrompt('CREDENTIAL_REQUIRED');
  const open = async () => {
    fireEvent.click(await screen.findByRole('button', { name: 'More connection options' }));
    fireEvent.click(screen.getByRole('menuitem', { name: 'Forget desktop password' }));
  };
  await open();
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(native.invoke).not.toHaveBeenCalledWith('remote_forget_password', expect.anything());
  vi.spyOn(desktop, 'forgetPassword').mockRejectedValue({ code: 'VAULT_UNAVAILABLE' });
  await open();
  fireEvent.click(screen.getByRole('button', { name: 'Forget' }));
  expect(await screen.findByText(/system vault is unavailable/)).toBeTruthy();
  expect(screen.queryByText(/Desktop password forgotten/)).toBeNull();
  expect(desktop.start).not.toHaveBeenCalled();
});

it('keeps cancellation safe and requires another click after a rejected retry', async () => {
  preparePasswordPrompt('CREDENTIAL_REQUIRED');
  const store = vi.spyOn(desktop, 'promptPassword').mockResolvedValueOnce({ target_id: 'dev_target', attempt_id: null });
  vi.mocked(desktop.start).mockRejectedValueOnce({ code: 'AUTH_REJECTED' });
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Enter desktop password' }));
  expect(await screen.findByText(/entry cancelled/)).toBeTruthy();
  expect(desktop.start).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole('button', { name: 'Enter desktop password' }));
  expect(await screen.findByText(/rejected the desktop password/)).toBeTruthy();
  expect(desktop.start).toHaveBeenCalledTimes(2);
  expect(store).toHaveBeenCalledTimes(2);
  expect(rfbMocks.instances).toHaveLength(0);
});

it('ignores a late save when the selected target loses control access', async () => {
  const inventory = preparePasswordPrompt('CREDENTIAL_REQUIRED');
  let finish!: () => void;
  vi.spyOn(desktop, 'promptPassword').mockImplementation(() => new Promise(resolve => {
    finish = () => resolve({ target_id: 'dev_target', attempt_id: 'attempt-1' });
  }));
  fireEvent.click(await screen.findByRole('button', { name: 'Control' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Enter desktop password' }));
  inventory.mockResolvedValue(makeInventory('view'));
  fireEvent.click(screen.getByRole('button', { name: 'Refresh devices' }));
  await screen.findByRole('button', { name: 'View screen' });
  expect(screen.queryByRole('button', { name: 'Control' })).toBeNull();
  await act(async () => { finish(); });
  expect(native.invoke).toHaveBeenCalledWith('remote_cancel_password', { attempt_id: 'attempt-1' });
  expect(desktop.start).toHaveBeenCalledTimes(1);
  expect(native.invoke.mock.calls.filter(([cmd]) => cmd === 'remote_connect')).toHaveLength(1);
});

it.each([
  ['CREDENTIAL_REQUIRED', '尚未保存', 'No desktop password is saved'],
  ['DESKTOP_PASSWORD_REJECTED', '拒绝了桌面密码', 'rejected the desktop'],
  ['VAULT_UNAVAILABLE', '系统凭据库不可用', 'system vault is unavailable'],
  ['DEVICE_KEY_MISSING', '尚未配对', 'Pair this computer'],
])('distinguishes %s in both locales', (code, zh, en) => {
  expect(errorText({ code }, true)).toContain(zh);
  expect(errorText({ code }, false)).toContain(en);
});

it('does not ask for a desktop password when SSH rejects the device key', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  vi.spyOn(desktop, 'openScreen').mockRejectedValue({ code: 'AUTH_REJECTED' });
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  expect(await screen.findByText(/SSH key/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Enter desktop password' })).toBeNull();
});

it('pairs only after a click, leaves Fresh cancellation untouched and retries once after consent', async () => {
  const inv = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  vi.mocked(desktop.deviceKeyNeeded).mockResolvedValue('first');
  const reg = vi.spyOn(desktop, 'registerKey')
    .mockRejectedValueOnce({ code: 'FRESH_LOGIN_REQUIRED' })
    .mockRejectedValueOnce({ code: 'FRESH_LOGIN_REQUIRED' })
    .mockResolvedValueOnce();
  native.stepUp.mockResolvedValueOnce(false).mockResolvedValueOnce(true);
  showRemote();
  const pairBtn = await screen.findByRole('button', { name: 'Pair this computer' });
  expect(reg).not.toHaveBeenCalled();

  await act(async () => { fireEvent.click(pairBtn); });
  expect(reg).toHaveBeenCalledTimes(1);
  expect(native.stepUp).toHaveBeenCalledTimes(1);

  const callsBeforeRetry = inv.mock.calls.length;
  await act(async () => { fireEvent.click(pairBtn); });
  expect(reg.mock.calls).toEqual([['first'], ['first'], ['first']]);
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Pair this computer' })).toBeNull());
  expect(inv.mock.calls.length).toBeGreaterThan(callsBeforeRetry);
});

it('only checks status on refresh, preserves the approved scope and stops at a conflict or lost response', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  vi.mocked(desktop.deviceKeyNeeded).mockResolvedValueOnce('ssh').mockResolvedValueOnce('login')
    .mockResolvedValueOnce('both').mockRejectedValueOnce({ code: 'TIMEOUT' });
  const reg = vi.spyOn(desktop, 'registerKey')
    .mockRejectedValueOnce({ code: 'FRESH_LOGIN_REQUIRED' })
    .mockRejectedValueOnce({ code: 'DEVICE_STATE_INVALID', details: { reason: 'duplicate_key' } })
    .mockRejectedValueOnce({ code: 'DEVICE_STATE_INVALID', details: { reason: 'registration_unconfirmed' } });
  native.stepUp.mockResolvedValueOnce(true);
  showRemote();
  const refresh = await screen.findByRole('button', { name: 'Refresh devices' });
  const ssh = await screen.findByRole('button', { name: 'Restore remote access' });
  expect(reg).not.toHaveBeenCalled();
  fireEvent.click(ssh);
  expect(await screen.findByText(/server update/)).toBeTruthy();
  expect(reg.mock.calls).toEqual([['ssh'], ['ssh']]);
  expect(screen.queryByRole('button', { name: /Restore|Pair again/ })).toBeNull();

  fireEvent.click(refresh);
  fireEvent.click(await screen.findByRole('button', { name: 'Restore sign-in' }));
  expect(await screen.findByText(/could not be confirmed/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Restore|Pair again/ })).toBeNull();
  fireEvent.click(refresh);
  expect(await screen.findByRole('button', { name: 'Pair again' })).toBeTruthy();
  fireEvent.click(refresh);
  expect(await screen.findByText(/Could not check pairing/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: /Restore|Pair again/ })).toBeNull();
  expect(reg.mock.calls).toEqual([['ssh'], ['ssh'], ['login']]);
  expect(native.stepUp).toHaveBeenCalledTimes(1);
});

it('separates clipboard status and value in zh-CN and clears clipboard when grant revokes clipboard', async () => {
  const longText = '回传测试-42-' + 'X'.repeat(120);
  const inv = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control', true));
  native.invoke.mockImplementation(async (cmd: string) => {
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
    if (cmd === 'remote_read_clipboard') {
      return { session_id: 'sess_1', text: longText };
    }
    return undefined;
  });
  window.history.replaceState({}, '', '/remote');
  render(
    <I18nProvider initialLocale="zh-CN">
      <RouterProvider><Devices /></RouterProvider>
    </I18nProvider>,
  );
  fireEvent.click(await screen.findByRole('button', { name: '控制' }));
  fireEvent.click(await screen.findByRole('button', { name: '剪贴板' }));
  await screen.findByTestId('remote-clipboard');
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: '读取剪贴板' })); });

  const status = await screen.findByText('已从远端读取剪贴板。');
  const value = await screen.findByTestId('remote-clipboard-value');
  expect(value.textContent).toBe(longText);
  expect(status.className).toBe('desk-clipboard__status');
  expect(value.className).toBe('desk-clipboard__value');
  expect(status.compareDocumentPosition(value) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

  inv.mockResolvedValue(makeInventory('control', false));
  fireEvent.click(screen.getByRole('button', { name: '刷新设备' }));
  await waitFor(() => expect(screen.queryByTestId('remote-clipboard')).toBeNull());
  expect(document.body.textContent).not.toContain('回传测试-42-');
});

it('releases input on blur and reconnects once after a verified online refresh without recapturing', async () => {
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control', false));
  const restore = vi.spyOn(desktop, 'openScreen').mockResolvedValue({
    session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true,
  });
  native.invoke.mockImplementation(async (cmd: string, args?: { captured?: boolean }) => {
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
      return { session_id: 'sess_1', captured: args?.captured, effective_mode: 'control' };
    }
    return undefined;
  });
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'Control' }));
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));

  await act(async () => { fireEvent.click(await screen.findByRole('button', { name: 'Capture input' })); });
  expect(await screen.findByRole('button', { name: 'Release input' })).toBeTruthy();

  await act(async () => { window.dispatchEvent(new Event('blur')); });
  expect(await screen.findByRole('button', { name: 'Capture input' })).toBeTruthy();
  expect(native.invoke).toHaveBeenLastCalledWith('remote_set_capture', {
    session_id: 'sess_1',
    captured: false,
  });

  await act(async () => { window.dispatchEvent(new Event('offline')); });
  expect(await screen.findByText(/Reconnecting once/)).toBeTruthy();
  expect(desktop.closeScreen).toHaveBeenCalledWith('sess_1');
  let deliver!: (inventory: Inventory) => void;
  vi.mocked(desktop.inventory).mockReturnValueOnce(new Promise(resolve => { deliver = resolve; }));
  await act(async () => { window.dispatchEvent(new Event('online')); });
  expect(rfbMocks.instances).toHaveLength(1);
  await act(async () => { deliver(makeInventory('control', false)); });
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(2));
  expect(restore).toHaveBeenCalledExactlyOnceWith('dev_target');
  expect(rfbMocks.instances[1].viewOnly).toBe(true);
  expect(screen.queryByRole('button', { name: 'Capture input' })).toBeNull();
  await act(async () => { window.dispatchEvent(new Event('online')); });
  expect(rfbMocks.instances).toHaveLength(2);
  fireEvent.click(screen.getByRole('button', { name: 'Switch to control' }));
  await screen.findByRole('button', { name: 'Capture input' });
  expect(rfbMocks.instances).toHaveLength(3);
  expect(rfbMocks.instances[2].viewOnly).toBe(true);
  expect(native.invoke).toHaveBeenLastCalledWith('remote_connect', { target_id: 'dev_target', mode: 'control' });
});

it.each(['online first', 'slow verification', 'channel only', 'replaced link'])('shares an online read with SSH loss recovery (%s)', async scenario => {
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  const inventory = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  const open = vi.spyOn(desktop, 'openScreen').mockResolvedValue({
    session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true,
  });
  let confirm!: (value: { session_id: string; transport_lost: boolean }) => void;
  vi.mocked(desktop.closeScreen).mockReturnValueOnce(new Promise(resolve => { confirm = resolve; }));
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  await screen.findByRole('button', { name: 'Disconnect' });
  vi.useFakeTimers();
  try {
    await act(async () => { rfbMocks.instances[0].dispatchEvent(new Event('disconnect')); });
    let deliver!: (inventory: Inventory) => void;
    const replaced = scenario === 'replaced link';
    if (replaced) {
      await act(async () => { window.dispatchEvent(new Event('online')); });
      await act(async () => { window.dispatchEvent(new Event('offline')); });
    }
    if (scenario === 'slow verification' || replaced) {
      inventory.mockReturnValueOnce(new Promise(resolve => { deliver = resolve; }));
    }
    await act(async () => { window.dispatchEvent(new Event('online')); });
    expect(open).toHaveBeenCalledOnce();
    const lost = scenario !== 'channel only';
    await act(async () => { confirm({ session_id: 'sess_1', transport_lost: lost }); });
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    if (scenario === 'slow verification' || replaced) {
      expect(open).toHaveBeenCalledOnce();
      await act(async () => { deliver(makeInventory(replaced ? 'deny' : 'view')); });
    }
    expect(inventory).toHaveBeenCalledTimes(replaced ? 3 : 2);
    expect(open).toHaveBeenCalledTimes(lost && !replaced ? 2 : 1);
  } finally {
    vi.useRealTimers();
  }
});

it.each(['cancel', 'revoke'])('does not reopen a desktop after %s during a network change', async reason => {
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  const inventory = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  const connect = vi.spyOn(desktop, 'openScreen').mockResolvedValue({
    session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true,
    control_allowed: false, clipboard_allowed: false,
  });
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  await screen.findByRole('button', { name: 'Disconnect' });
  await act(async () => { window.dispatchEvent(new Event('offline')); });
  if (reason === 'cancel') fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
  else inventory.mockResolvedValue(makeInventory('deny'));
  await act(async () => { window.dispatchEvent(new Event('online')); });
  expect(connect).toHaveBeenCalledTimes(1);
  expect(screen.queryByText(/Reconnecting once/)).toBeNull();
});

it.each(['restore', 'revoke', 'late'])('rechecks an SSH loss after inventory renewal, view-only once (%s)', async outcome => {
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  const intervals = vi.spyOn(window, 'setInterval');
  const renewed = makeInventory('control', true);
  const first = { ...renewed, expires: new Date(Date.now() + 20_000).toISOString() };
  const inventory = vi.spyOn(desktop, 'inventory').mockResolvedValueOnce(first).mockResolvedValue(renewed);
  const open = vi.spyOn(desktop, 'openScreen').mockResolvedValue({
    session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true,
  });
  vi.mocked(desktop.closeScreen).mockResolvedValue({ session_id: 'sess_1', transport_lost: true });
  native.invoke.mockResolvedValue({
    session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'control', host_key_verified: true,
    control_allowed: true, clipboard_allowed: true,
  });
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'Control' }));
  await screen.findByRole('button', { name: 'Capture input' });
  const poll = intervals.mock.calls.find(([, ms]) => ms === 15_000)?.[0];
  if (typeof poll !== 'function') throw new Error('missing inventory poll');
  vi.useFakeTimers();
  try {
    // The poll renews the inventory before expiry. The same session then
    // loses its transport after the original inventory would have expired.
    vi.setSystemTime(Date.now() + 15_000);
    await act(async () => { poll(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
    let deliver!: (inventory: Inventory) => void;
    inventory.mockReturnValueOnce(new Promise(resolve => { deliver = resolve; }));
    await act(async () => { rfbMocks.instances[0].dispatchEvent(new Event('disconnect')); });
    expect(desktop.closeScreen).toHaveBeenCalledExactlyOnceWith('sess_1');
    expect(open).not.toHaveBeenCalled();
    await act(async () => { await vi.advanceTimersByTimeAsync(1999); });
    expect(inventory).toHaveBeenCalledTimes(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    await act(async () => { poll(); });
    expect(inventory).toHaveBeenCalledTimes(3);
    expect(open).not.toHaveBeenCalled();
    if (outcome === 'late') await act(async () => { await vi.advanceTimersByTimeAsync(3001); });
    await act(async () => { deliver(outcome === 'revoke' ? makeInventory('deny') : renewed); });
    if (outcome !== 'restore') {
      expect(open).not.toHaveBeenCalled();
      expect(rfbMocks.instances).toHaveLength(1);
      return;
    }
    expect(open).toHaveBeenCalledExactlyOnceWith('dev_target');
    expect(rfbMocks.instances[1].viewOnly).toBe(true);
    expect(rfbMocks.instances[1].options.ownmeshClipboardGranted).toBe(false);
    expect(screen.queryByRole('button', { name: 'Capture input' })).toBeNull();
    await act(async () => { rfbMocks.instances[1].dispatchEvent(new Event('disconnect')); });
    await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
    expect(open).toHaveBeenCalledTimes(1);
    expect(inventory).toHaveBeenCalledTimes(3);
  } finally {
    vi.useRealTimers();
  }
});

it.each(['channel-only', 'cancel', 'revoke'])('does not restore a desktop after %s on renderer disconnect', async reason => {
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  const inventory = vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('view'));
  const open = vi.spyOn(desktop, 'openScreen').mockResolvedValue({
    session_id: 'sess_1', target_id: 'dev_target', effective_mode: 'view', host_key_verified: true,
  });
  vi.mocked(desktop.closeScreen).mockResolvedValue({ session_id: 'sess_1', transport_lost: reason !== 'channel-only' });
  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  await screen.findByRole('button', { name: 'Disconnect' });
  vi.useFakeTimers();
  try {
    await act(async () => { rfbMocks.instances[0].dispatchEvent(new Event('disconnect')); });
    if (reason === 'cancel') fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    if (reason === 'revoke') inventory.mockResolvedValue(makeInventory('deny'));
    await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
    expect(inventory).toHaveBeenCalledTimes(reason === 'revoke' ? 2 : 1);
    expect(open).toHaveBeenCalledTimes(1);
  } finally {
    vi.useRealTimers();
  }
});

it('recovers safely when window blurs while setCapture(true) is in flight', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(makeInventory('control', false));
  let focused = true;
  vi.spyOn(document, 'hasFocus').mockImplementation(() => focused);
  let resolveCapture!: (val: { session_id: string; captured: boolean; effective_mode: string }) => void;
  native.invoke.mockImplementation(async (cmd: string, args?: { captured?: boolean }) => {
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
    if (cmd === 'remote_set_capture' && args?.captured === true) {
      return new Promise(resolve => { resolveCapture = resolve; });
    }
    if (cmd === 'remote_set_capture' && args?.captured === false) {
      return { session_id: 'sess_1', captured: false, effective_mode: 'control' };
    }
    return undefined;
  });

  showRemote();
  fireEvent.click(await screen.findByRole('button', { name: 'Control' }));
  await waitFor(() => expect(rfbMocks.instances).toHaveLength(1));
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);

  const captureBtn = await screen.findByRole('button', { name: 'Capture input' });
  fireEvent.click(captureBtn);
  await waitFor(() => expect(resolveCapture).toBeDefined());

  // Blur happens before remote_set_capture(true) resolves.
  focused = false;
  window.dispatchEvent(new Event('blur'));
  await act(async () => {
    resolveCapture({ session_id: 'sess_1', captured: true, effective_mode: 'control' });
  });

  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('remote_set_capture', {
    session_id: 'sess_1',
    captured: false,
  }));
  expect(rfbMocks.instances[0].viewOnly).toBe(true);
  expect(rfbMocks.instances[0].focusOnClick).toBe(false);
  expect(screen.getByRole('button', { name: 'Capture input' })).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Release input' })).toBeNull();
});
