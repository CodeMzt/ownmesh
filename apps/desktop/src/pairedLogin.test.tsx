import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { I18nProvider } from '@/i18n';
import { Root } from './main';

const invoke = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/core', () => ({ invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => undefined }));

afterEach(() => {
  cleanup();
  invoke.mockReset();
  history.replaceState(null, '', '/');
});

function startPaired(authenticated = false) {
  let paired = { instance_id: 'local-1', origin: 'https://admin.example.test' };
  let online = false;
  let finish!: () => void;
  let stop!: (error: { code: string }) => void;
  let joined = false;
  const pending = new Promise<void>((resolve, reject) => { finish = resolve; stop = reject; });
  invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'session_state') return { ...paired, configured: true, fail_closed: null, session: { authenticated } };
    if (cmd === 'first_device_status') {
      return { origin: paired.origin, isolated: true, reconnect: !online, network_joined: joined, phase: online ? 'ready' : 'waiting_for_network' };
    }
    if (cmd === 'first_device_resume') {
      await pending;
      online = true;
      return { phase: 'ready', isolated: true, origin: paired.origin };
    }
    if (cmd === 'first_device_cancel') return stop({ code: 'CANCELLED' });
    if (cmd === 'api_request') return { status: 200, ok: true, body: { quarantined: false } };
    throw new Error('unexpected');
  });
  render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  return {
    finish,
    replace: () => { paired = { ...paired, instance_id: 'local-2' }; finish(); },
    reject: () => stop({ code: 'NETWORK_SERVICE_RESPONSE_INVALID' }),
    timeout: () => { joined = true; stop({ code: 'TRANSPORT_TIMEOUT' }); },
  };
}

it('lets a paired computer prepare sign-in during a slow resume without sending or queuing it', async () => {
  const { finish } = startPaired();
  const password = await screen.findByLabelText<HTMLInputElement>(/Admin password/i);
  expect(password.autocomplete).toBe('off');
  expect(document.activeElement).not.toBe(password);
  expect(screen.getByTestId<HTMLButtonElement>('device-key-signin').disabled).toBe(true);
  expect(screen.getByTestId<HTMLButtonElement>('login-submit').disabled).toBe(true);
  fireEvent.change(password, { target: { value: 'local-draft' } });
  fireEvent.submit(screen.getByTestId('login-form'));
  expect(invoke).not.toHaveBeenCalledWith('api_request', expect.anything());
  finish();
  await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>('login-submit').disabled).toBe(false));
  expect(screen.getByLabelText<HTMLInputElement>(/Admin password/i).value).toBe('local-draft');
  expect(screen.getByTestId<HTMLButtonElement>('device-key-signin').disabled).toBe(false);
  expect(invoke.mock.calls.filter(([cmd]) => cmd === 'first_device_resume')).toHaveLength(1);
  expect(invoke.mock.calls.filter(([cmd]) => cmd === 'api_request' || cmd === 'auth_login' || cmd === 'device_key_login'))
    .toMatchObject([['api_request', { request: { method: 'GET', path: '/api/v1/restore/status' } }]]);
});

it('drops the local draft if the paired instance changes, even at the same origin', async () => {
  const { replace } = startPaired();
  const password = await screen.findByLabelText<HTMLInputElement>(/Admin password/i);
  fireEvent.change(password, { target: { value: 'local-draft' } });
  replace();
  await waitFor(() => expect(screen.getByTestId<HTMLButtonElement>('login-submit').disabled).toBe(false));
  expect(screen.getByLabelText<HTMLInputElement>(/Admin password/i).value).toBe('');
});

it.each(['cancel', 'reject'])('discards the pending form and offers a manual retry on %s', async outcome => {
  const { reject } = startPaired();
  fireEvent.change(await screen.findByLabelText(/Admin password/i), { target: { value: 'local-draft' } });
  if (outcome === 'cancel') fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  else reject();
  expect(await screen.findByRole('button', { name: 'Reconnect network' })).toBeTruthy();
  expect(screen.queryByTestId('login-form')).toBeNull();
  expect(invoke.mock.calls.some(([cmd]) => ['api_request', 'auth_login', 'device_key_login'].includes(cmd))).toBe(false);
});

it('distinguishes a service timeout from a failed join without automatically retrying', async () => {
  const { timeout } = startPaired();
  await screen.findByRole('button', { name: 'Cancel' });
  timeout();
  expect(await screen.findByText(/service timed out.*still connected/)).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Reconnect network' })).toBeTruthy();
  expect(invoke.mock.calls.filter(([cmd]) => cmd === 'first_device_resume')).toHaveLength(1);
});

it('does not mount a second login screen while a signed-in session reconnects', async () => {
  startPaired(true);
  expect(await screen.findByRole('button', { name: 'Cancel' })).toBeTruthy();
  expect(screen.queryByTestId('login-form')).toBeNull();
  expect(invoke.mock.calls.filter(([cmd]) => cmd === 'session_state')).toHaveLength(1);
});
