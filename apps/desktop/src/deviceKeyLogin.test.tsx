import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type {} from 'vitest/jsdom';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { RuntimeProvider, createRuntime } from '@/app/providers/runtime';
import { I18nProvider } from '@/i18n';
import LoginPage from '@/pages/LoginPage';
import { desktop, desktopFetch } from './bridge';
import { Root } from './main';

const native = vi.hoisted(() => ({ invoke: vi.fn(), browserKey: vi.fn(), browserSign: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => undefined }));
vi.mock('@/app/App', () => import('@/pages/LoginPage'));
vi.mock('@/platform/deviceKey', () => ({ readDeviceKeyMetadata: native.browserKey, signChallenge: native.browserSign }));
vi.mock('@/api/queries', () => ({ useRestoreStatusQuery: () => ({ data: { quarantined: false } }) }));

function showLogin(installed = true) {
  const runtime = createRuntime({ fetchImpl: desktopFetch });
  if (installed) runtime.nativeDeviceLogin = desktop.loginWithDeviceKey;
  vi.spyOn(runtime.liveTraffic, 'start').mockImplementation(() => {});
  render(<I18nProvider initialLocale="en"><ThemeProvider>
    <RuntimeProvider runtime={runtime}><LoginPage /></RuntimeProvider>
  </ThemeProvider></I18nProvider>);
  return runtime.authStore;
}

beforeEach(() => { vi.resetAllMocks(); });
afterEach(cleanup);

it.each([
  ['https://admin.example.test', false],
  ['http://127.0.0.1:8080', true],
  [null, true],
])('uses the native session origin %s for the WebView cookie warning', async (origin, warn) => {
  const url = window.location.href;
  jsdom.reconfigure({ url: 'http://tauri.localhost/' });
  try {
    native.invoke.mockImplementation(async (cmd: string) => {
      if (cmd === 'first_device_status') return { phase: 'ready', origin: 'https://admin.example.test' };
      if (cmd === 'session_state') return { configured: true, origin, session: { authenticated: false } };
      throw new Error('unexpected');
    });
    render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
    await screen.findByTestId('login-submit');
    expect(!!screen.queryByText(/Browsers may reject the session cookie/)).toBe(warn);
  } finally {
    jsdom.reconfigure({ url });
  }
});

it.each(['auth_login', 'device_key_login'])('recovers the network after %s loses its helper without replaying sign-in', async command => {
  const origin = 'https://admin.example.test';
  let online = false;
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'session_state') return { configured: true, origin, session: { authenticated: false } };
    if (cmd === 'first_device_status') {
      return { phase: online ? 'ready' : 'waiting_for_network', isolated: true, reconnect: !online, origin };
    }
    if (cmd === 'first_device_resume') {
      online = true;
      return { phase: 'ready', isolated: true, origin };
    }
    if (cmd === command) {
      online = false;
      throw { code: 'NETWORK_ENGINE_UNAVAILABLE' };
    }
    throw new Error('unexpected');
  });
  render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  await screen.findByTestId('login-submit');
  if (command === 'auth_login') {
    fireEvent.change(screen.getByLabelText(/Admin password/i), { target: { value: 'demo-input' } });
    fireEvent.click(screen.getByTestId('login-submit'));
  } else {
    fireEvent.click(screen.getByTestId('device-key-signin'));
  }
  fireEvent.click(await screen.findByRole('button', { name: 'Reconnect network' }));
  expect((await screen.findByLabelText(/Admin password/i) as HTMLInputElement).value).toBe('');
  expect(native.invoke.mock.calls.filter(([cmd]) => cmd === 'auth_login' || cmd === 'device_key_login')).toHaveLength(1);
});

it('keeps a rejected password on the login screen without restarting the network', async () => {
  const origin = 'https://admin.example.test';
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'session_state') return { configured: true, origin, session: { authenticated: false } };
    if (cmd === 'first_device_status') return { phase: 'ready', isolated: true, origin };
    if (cmd === 'auth_login') return { status: 401, ok: false, problem: { code: 'invalid_credentials' } };
    throw new Error('unexpected');
  });
  render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  fireEvent.change(await screen.findByLabelText(/Admin password/i), { target: { value: 'demo-input' } });
  fireEvent.click(screen.getByTestId('login-submit'));
  expect(await screen.findByTestId('login-error')).toBeTruthy();
  expect(native.invoke.mock.calls.map(([cmd]) => cmd)).toEqual(['first_device_status', 'session_state', 'auth_login']);
});

it('uses only an explicit native action and the sanitized session view on a paired computer', async () => {
  native.invoke.mockResolvedValueOnce(undefined).mockResolvedValueOnce({
    session: { authenticated: true, fresh: false, fresh_until: null, totp_required: true },
  });
  const auth = showLogin();
  const button = screen.getByRole('button', { name: 'Sign in with this computer' });
  expect(native.invoke).not.toHaveBeenCalled();
  fireEvent.click(button);
  await waitFor(() => expect(auth.getState().status).toBe('authenticated'));
  expect(auth.getState().session).toMatchObject({ fresh: false, freshUntil: null, csrf: null, totpRequired: true });
  expect(native.invoke.mock.calls).toEqual([['device_key_login'], ['session_state']]);
  expect(native.browserKey).not.toHaveBeenCalled();
  expect(native.browserSign).not.toHaveBeenCalled();
});

it.each([
  ['DEVICE_KEY_MISSING', 'Sign in with your admin password'],
  ['VAULT_UNAVAILABLE', 'Unlock the system vault'],
])('keeps password login available after %s without consulting browser storage', async (code, message) => {
  native.invoke.mockRejectedValueOnce({ code });
  const auth = showLogin();
  fireEvent.click(screen.getByTestId('device-key-signin'));
  expect((await screen.findByTestId('login-error')).textContent).toContain(message);
  expect((screen.getByTestId('login-submit') as HTMLButtonElement).disabled).toBe(false);
  expect(auth.getState().status).not.toBe('authenticated');
  expect(native.invoke.mock.calls).toEqual([['device_key_login']]);
  expect(native.browserKey).not.toHaveBeenCalled();
});

it('respects challenge rate limits without submitting the password or another proof', async () => {
  native.invoke.mockRejectedValueOnce({ code: 'RATE_LIMITED', details: { retry_after_s: 12 } });
  showLogin();
  fireEvent.click(screen.getByTestId('device-key-signin'));
  expect((await screen.findByTestId('login-error')).textContent).toBeTruthy();
  expect((screen.getByTestId('device-key-signin') as HTMLButtonElement).disabled).toBe(true);
  expect(native.invoke.mock.calls).toEqual([['device_key_login']]);
});

it('shows only available sign-in methods on an unregistered browser', () => {
  native.browserKey.mockReturnValue(null);
  showLogin(false);
  expect(screen.getByTestId('login-submit')).toBeTruthy();
  expect(screen.queryByRole('separator')).toBeNull();
  expect(screen.queryByTestId('device-key-signin')).toBeNull();
  expect(native.invoke).not.toHaveBeenCalled();
});
