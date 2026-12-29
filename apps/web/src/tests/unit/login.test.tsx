import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type {} from 'vitest/jsdom';
import { I18nProvider } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { createRuntime, RuntimeProvider } from '@/app/providers/runtime';
import LoginPage from '@/pages/LoginPage';

afterEach(cleanup);

function makeFetch(sessionChecks: Array<{ authenticated: boolean }>) {
  let checkIdx = 0;
  return vi.fn<typeof fetch>(async (input, init) => {
    const url = String(input);
    if (url === '/api/v1/restore/status') {
      return new Response(JSON.stringify({ quarantined: false }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url === '/api/v1/session' && (init?.method ?? 'GET') === 'POST') {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url === '/api/v1/session') {
      const next = sessionChecks[Math.min(checkIdx, sessionChecks.length - 1)];
      checkIdx += 1;
      return new Response(
        JSON.stringify(
          next.authenticated
            ? { authenticated: true, csrf: 'csrf-1', device: { id: 'd1', name: 'pc' }, totp_required: false, https: true, fresh: true }
            : { authenticated: false, totp_required: false, https: true },
        ),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
  });
}

describe('LoginPage unauthenticated session recheck', () => {
  it('retains the HTTP warning in a browser even on the Tauri hostname', () => {
    const url = window.location.href;
    jsdom.reconfigure({ url: 'http://tauri.localhost/' });
    try {
      const runtime = createRuntime({ fetchImpl: makeFetch([]) });
      render(
        <I18nProvider initialLocale="en"><ThemeProvider>
          <RuntimeProvider runtime={runtime}><LoginPage /></RuntimeProvider>
        </ThemeProvider></I18nProvider>,
      );
      expect(screen.getByText(/Browsers may reject the session cookie/)).toBeTruthy();
    } finally {
      jsdom.reconfigure({ url });
    }
  });

  it('re-enables password login with clear message and allows retry when session check returns unauthenticated', async () => {
    const runtime = createRuntime({
      fetchImpl: makeFetch([{ authenticated: false }, { authenticated: true }]),
    });
    render(
      <I18nProvider initialLocale="zh-CN">
        <ThemeProvider>
          <RuntimeProvider runtime={runtime}>
            <LoginPage />
          </RuntimeProvider>
        </ThemeProvider>
      </I18nProvider>,
    );

    const passwordInput = (await screen.findByLabelText(/管理密码/)) as HTMLInputElement;
    const submitBtn = screen.getByTestId('login-submit') as HTMLButtonElement;
    fireEvent.change(passwordInput, { target: { value: 'pw-test' } });
    fireEvent.click(submitBtn);

    expect((await screen.findByTestId('login-error')).textContent).toBe('登录会话已结束，请重新登录。');
    await waitFor(() => expect(submitBtn.disabled).toBe(false));
    expect(passwordInput.value).toBe('pw-test');
    expect(runtime.authStore.getState().status).toBe('anonymous');

    fireEvent.click(submitBtn);
    await waitFor(() => expect(runtime.authStore.getState().status).toBe('authenticated'));
  });

  it('re-enables device-key login with clear message and allows retry when session check returns unauthenticated', async () => {
    const nativeDeviceLogin = vi.fn().mockResolvedValue('signed-in' as const);
    const runtime = createRuntime({
      fetchImpl: makeFetch([{ authenticated: false }, { authenticated: true }]),
    });
    runtime.nativeDeviceLogin = nativeDeviceLogin;
    render(
      <I18nProvider initialLocale="en">
        <ThemeProvider>
          <RuntimeProvider runtime={runtime}>
            <LoginPage />
          </RuntimeProvider>
        </ThemeProvider>
      </I18nProvider>,
    );

    const keyBtn = screen.getByTestId('device-key-signin') as HTMLButtonElement;
    fireEvent.click(keyBtn);

    expect((await screen.findByTestId('login-error')).textContent).toBe('Your session has ended. Sign in again.');
    await waitFor(() => expect(keyBtn.disabled).toBe(false));
    expect(runtime.authStore.getState().status).toBe('anonymous');

    fireEvent.click(keyBtn);
    await waitFor(() => expect(runtime.authStore.getState().status).toBe('authenticated'));
    expect(nativeDeviceLogin).toHaveBeenCalledTimes(2);
  });
});
