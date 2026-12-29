import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import App from '@/app/App';
import { I18nProvider } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { createRuntime, RuntimeProvider } from '@/app/providers/runtime';
import { createThemeStore } from '@/stores/theme';
import { createMockBackend, type MockBackend, type MockOptions } from '../fixtures/mockBackend';

async function renderApp(backend: MockBackend, url: string) {
  window.history.replaceState(null, '', url);
  const runtime = createRuntime({ fetchImpl: backend.fetchImpl });
  const themeStore = createThemeStore('light');
  const user = userEvent.setup();
  const utils = render(
    <I18nProvider initialLocale="en">
      <ThemeProvider store={themeStore}>
        <RuntimeProvider runtime={runtime}>
          <App />
        </RuntimeProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
  return { user, runtime, ...utils };
}

function makeBackend(options: MockOptions = {}): MockBackend {
  return createMockBackend(options);
}

async function fillStepUp(
  user: ReturnType<typeof userEvent.setup>,
  layer: HTMLElement,
  password = 'correct-password',
) {
  await user.type(within(layer).getByLabelText('Admin password'), password);
}

describe('Fresh draft and session preservation through step-up', () => {
  it('keeps a typed revoke confirmation across 403 step_up_failed, cancellation, and retry with one idempotency key', async () => {
    const backend = makeBackend({ authenticated: true, fresh: false, totpRequired: false });
    const { user, runtime } = await renderApp(backend, '/devices?device=dev-laptop');

    const drawer = await screen.findByRole('dialog', { name: 'Studio laptop' });
    await user.click(within(drawer).getByText('Manage device'));
    await user.click(within(drawer).getByRole('button', { name: 'Revoke device' }));
    const revokeDialog = await screen.findByRole('dialog', { name: 'Revoke “Studio laptop”?' });
    const field = within(revokeDialog).getByLabelText('Type studio-laptop to confirm');
    await user.type(field, 'studio-laptop');
    const revokeButton = within(revokeDialog).getByRole('button', { name: 'Revoke device' });
    expect(revokeButton).toBeEnabled();

    backend.state.failNextStepUp = 'step_up_failed';
    await user.click(revokeButton);
    const layer = await screen.findByTestId('stepup-dialog');
    await fillStepUp(user, layer);
    await user.click(within(layer).getByRole('button', { name: 'Verify' }));
    expect(await within(layer).findByText("That password or code didn't work. Try again.")).toBeInTheDocument();

    const revokeCalls = () =>
      backend.state.calls.filter((call) => call.path === '/api/v1/devices/dev-laptop/actions' && call.body?.action === 'revoke');
    // 403 step_up_failed stays inline: no logout, no action retry, draft and confirmation survive.
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(revokeCalls()).toHaveLength(1);
    expect(screen.getByRole('dialog', { name: 'Revoke “Studio laptop”?' })).toBeInTheDocument();
    expect(field).toHaveValue('studio-laptop');
    // The pending action dialog stays locked while the modal step-up layer owns the interaction.
    expect(revokeButton).toBeDisabled();

    await user.click(within(layer).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(revokeCalls()).toHaveLength(1);
    expect(field).toHaveValue('studio-laptop');
    expect(within(revokeDialog).getByRole('button', { name: 'Revoke device' })).toBeEnabled();
    expect(backend.state.devices.find((device) => device.id === 'dev-laptop')?.status).toBe('active');

    await user.click(within(revokeDialog).getByRole('button', { name: 'Revoke device' }));
    const retryLayer = await screen.findByTestId('stepup-dialog');
    await fillStepUp(user, retryLayer);
    await user.click(within(retryLayer).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke “Studio laptop”?' })).not.toBeInTheDocument());

    expect(backend.state.devices.find((device) => device.id === 'dev-laptop')?.status).toBe('revoked');
    const calls = revokeCalls();
    expect(calls).toHaveLength(3);
    expect(new Set(calls.map((call) => call.headers['idempotency-key'])).size).toBe(1);
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
  });

  it('keeps reset-enrollment recovery confirmation through step-up cancellation and 429, then completes after cooldown', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true, totpRequired: false });
    const { user, runtime } = await renderApp(backend, '/devices?device=dev-disabled');

    const drawer = await screen.findByRole('dialog', { name: 'Disabled PC' });
    await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
    const enableConfirm = await screen.findByRole('dialog', { name: 'Enable “Disabled PC”?' });
    await user.click(within(enableConfirm).getByRole('button', { name: 'Enable' }));
    const resetDialog = await screen.findByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' });
    expect(within(resetDialog).getByText('Enabling failed because the network node or its addresses are no longer valid.')).toBeInTheDocument();
    expect(backend.state.devices.find((device) => device.id === 'dev-disabled')?.status).toBe('disabled');

    const resetCalls = () =>
      backend.state.calls.filter((call) => call.path === '/api/v1/devices/dev-disabled/actions' && call.body?.action === 'reset-enrollment');
    backend.state.fresh = false;

    await user.click(within(resetDialog).getByRole('button', { name: 'Reset enrollment' }));
    const cancelLayer = await screen.findByTestId('stepup-dialog');
    await user.click(within(cancelLayer).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(screen.getByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' })).toBeInTheDocument();
    expect(within(resetDialog).getByText('Enabling failed because the network node or its addresses are no longer valid.')).toBeInTheDocument();
    expect(resetCalls()).toHaveLength(1);
    expect(backend.state.devices.find((device) => device.id === 'dev-disabled')?.status).toBe('disabled');

    backend.state.failNextStepUp = 'rate_limited';
    await user.click(within(resetDialog).getByRole('button', { name: 'Reset enrollment' }));
    const layer = await screen.findByTestId('stepup-dialog');
    await fillStepUp(user, layer);
    await user.click(within(layer).getByRole('button', { name: 'Verify' }));
    expect(await within(layer).findByText(/Too many attempts\. Wait a moment and try again\./)).toBeInTheDocument();
    expect(within(layer).getByRole('button', { name: 'Verify' })).toBeDisabled();
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.session?.id).toBe('sess-current');
    expect(screen.getByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' })).toBeInTheDocument();
    expect(resetCalls()).toHaveLength(2);

    await waitFor(() => expect(within(layer).getByRole('button', { name: 'Verify' })).toBeEnabled(), { timeout: 4000 });
    await user.click(within(layer).getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' })).not.toBeInTheDocument());
    await waitFor(() => expect(backend.state.devices.find((device) => device.id === 'dev-disabled')?.status).toBe('pending'));
    const calls = resetCalls();
    expect(calls).toHaveLength(3);
    expect(new Set(calls.map((call) => call.headers['idempotency-key'])).size).toBe(1);
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
    const drawerAfter = screen.getByRole('dialog', { name: 'Disabled PC' });
    await waitFor(() => expect(within(drawerAfter).getByRole('button', { name: 'Create enrollment bundle' })).toBeInTheDocument());
    expect(within(drawerAfter).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
  }, 25000);

  it('reuses the enable step-up Fresh state for recovery reset-enrollment without a second prompt', async () => {
    const backend = makeBackend({ authenticated: true, fresh: false, totpRequired: false });
    const { user, runtime } = await renderApp(backend, '/devices?device=dev-disabled');

    const drawer = await screen.findByRole('dialog', { name: 'Disabled PC' });
    await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
    const enableConfirm = await screen.findByRole('dialog', { name: 'Enable “Disabled PC”?' });
    await user.click(within(enableConfirm).getByRole('button', { name: 'Enable' }));
    const layer = await screen.findByTestId('stepup-dialog');
    await fillStepUp(user, layer);
    await user.click(within(layer).getByRole('button', { name: 'Verify' }));

    const resetDialog = await screen.findByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' });
    expect(within(resetDialog).getByText('Enabling failed because the network node or its addresses are no longer valid.')).toBeInTheDocument();
    expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument();
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
    expect(backend.state.devices.find((device) => device.id === 'dev-disabled')?.status).toBe('disabled');

    await user.click(within(resetDialog).getByRole('button', { name: 'Reset enrollment' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' })).not.toBeInTheDocument());
    await waitFor(() => expect(backend.state.devices.find((device) => device.id === 'dev-disabled')?.status).toBe('pending'));
    expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument();
    const drawerAfter = screen.getByRole('dialog', { name: 'Disabled PC' });
    await waitFor(() => expect(within(drawerAfter).getByRole('button', { name: 'Create enrollment bundle' })).toBeInTheDocument());
    expect(within(drawerAfter).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
  });

  it('logs out and drops the pending reset action when step-up itself returns 401 session_invalid', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true, totpRequired: false });
    const { user, runtime } = await renderApp(backend, '/devices?device=dev-disabled');

    const drawer = await screen.findByRole('dialog', { name: 'Disabled PC' });
    await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
    const enableConfirm = await screen.findByRole('dialog', { name: 'Enable “Disabled PC”?' });
    await user.click(within(enableConfirm).getByRole('button', { name: 'Enable' }));
    const resetDialog = await screen.findByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' });
    const resetCalls = () =>
      backend.state.calls.filter((call) => call.path === '/api/v1/devices/dev-disabled/actions' && call.body?.action === 'reset-enrollment');

    backend.state.fresh = false;
    await user.click(within(resetDialog).getByRole('button', { name: 'Reset enrollment' }));
    const layer = await screen.findByTestId('stepup-dialog');
    backend.state.authenticated = false;
    await fillStepUp(user, layer);
    await user.click(within(layer).getByRole('button', { name: 'Verify' }));

    expect(await screen.findByRole('heading', { level: 2, name: 'Welcome back' })).toBeInTheDocument();
    expect(await screen.findByText('Your session ended. Sign in again to continue.')).toBeInTheDocument();
    expect(runtime.authStore.getState()).toMatchObject({ status: 'anonymous', csrf: null, notice: 'session_expired' });
    expect(window.location.pathname).toBe('/login');
    expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' })).not.toBeInTheDocument();
    expect(resetCalls()).toHaveLength(1);
    expect(backend.state.devices.find((device) => device.id === 'dev-disabled')?.status).toBe('disabled');
  });
});
