import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '@/app/App';
import { I18nProvider, ensureCatalog } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { createRuntime, RuntimeProvider } from '@/app/providers/runtime';
import { createThemeStore } from '@/stores/theme';
import { bootstrapFingerprint, buildLocator } from '@/lib/locator';
import { createMockBackend, type MockBackend, type MockOptions } from '../fixtures/mockBackend';

beforeEach(() => {
  // userEvent.setup() installs a spec-compliant clipboard stub (writeText/readText).
});

async function readClipboard(): Promise<string> {
  return navigator.clipboard.readText();
}

afterEach(() => {
  vi.useRealTimers();
});

async function renderApp(backend: MockBackend, opts: { locale?: 'en' | 'zh-CN'; url?: string } = {}) {
  if (opts.locale === 'zh-CN') await ensureCatalog('zh-CN');
  window.history.replaceState(null, '', opts.url ?? '/overview');
  const runtime = createRuntime({ fetchImpl: backend.fetchImpl });
  const themeStore = createThemeStore('light');
  const user = userEvent.setup();
  const utils = render(
    <I18nProvider initialLocale={opts.locale ?? 'en'}>
      <ThemeProvider store={themeStore}>
        <RuntimeProvider runtime={runtime}>
          <App />
        </RuntimeProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
  return { user, runtime, themeStore, ...utils };
}

function makeBackend(options: MockOptions = {}): MockBackend {
  return createMockBackend(options);
}

async function openDeviceDrawer(user: ReturnType<typeof userEvent.setup>, name: string) {
  const button = await screen.findByRole('button', { name: `Open details for ${name}` });
  await user.click(button);
  return await screen.findByRole('dialog', { name });
}

async function fillAndVerifyStepUp(
  user: ReturnType<typeof userEvent.setup>,
  opts: { password?: string; code?: string } = {},
) {
  const layer = await screen.findByTestId('stepup-dialog');
  const passwordInput = within(layer).getByLabelText('Admin password');
  if (opts.password !== undefined) await user.type(passwordInput, opts.password);
  if (opts.code !== undefined) await user.type(within(layer).getByLabelText('Verification code'), opts.code);
  await user.click(within(layer).getByRole('button', { name: 'Verify' }));
  return layer;
}

describe('sign-in and overview', () => {
  it('replaces a hung read and resumes SSE once per network change for the same session', async () => {
    const backend = makeBackend({ authenticated: true });
    const runtime = createRuntime({ fetchImpl: backend.fetchImpl });
    const stream = vi.spyOn(runtime.api.trafficStream, 'open');
    const session = await runtime.api.session.get();
    runtime.authStore.setSession(session);
    const view = render(<RuntimeProvider runtime={runtime}>{null}</RuntimeProvider>);
    await waitFor(() => expect(runtime.liveTraffic.getState().source).toBe('sse'));
    const key = ['devices'];
    const id = JSON.stringify(key);
    const client = runtime.queryClient;
    client.snapshotOf(key);
    const leave = client.subscribe(id, () => undefined);
    let complete!: (data: string) => void;
    const pending = new Promise<string>(resolve => { complete = resolve; });
    const queryFn = vi.fn(async () => 'current').mockReturnValueOnce(pending);
    client.activate(id, () => ({ queryFn, staleTime: 30000, retry: () => false }), { queryKey: key });
    const online = () => window.dispatchEvent(new Event('online'));
    const offline = () => window.dispatchEvent(new Event('offline'));
    online();
    expect(stream).toHaveBeenCalledTimes(1);
    offline();
    online();
    online();
    await waitFor(() => expect(client.snapshotOf(key).data).toBe('current'));
    expect(stream).toHaveBeenCalledTimes(2);
    expect(stream.mock.calls[0][0]?.signal?.aborted).toBe(true);
    expect(stream.mock.calls[1][0]?.lastEventId).toBe('1');
    complete('obsolete');
    await pending;
    expect(client.snapshotOf(key).data).toBe('current');
    offline();
    act(() => runtime.authStore.setSession({ ...session, session: { id: 'other', expiresAt: null } }));
    online();
    expect(stream).toHaveBeenCalledTimes(2);
    leave();
    view.unmount();
  });

  it('signs in with password, keeps wrong-credential errors inline, returns to returnTo and renders the orbit overview', async () => {
    const backend = makeBackend({ authenticated: false, totpRequired: false });
    const { user } = await renderApp(backend, { url: '/devices' });

    // Unauthenticated deep link → /login?returnTo=/devices with the brand hero.
    expect(await screen.findByRole('heading', { level: 2, name: 'Welcome back' })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/login');
    expect(screen.getByRole('heading', { level: 1, name: 'Your private network' })).toBeInTheDocument();

    const form = screen.getByTestId('login-form');
    await user.type(within(form).getByLabelText('Admin password'), 'wrong-password');
    await user.click(screen.getByTestId('login-submit'));
    expect(await screen.findByTestId('login-error')).toHaveTextContent("That password didn't work. Try again.");
    expect(backend.state.authenticated).toBe(false);
    expect(window.location.pathname).toBe('/login');
    // Never surfaces raw server problem detail.
    expect(screen.queryByText(/SECRET SERVER DETAIL/)).not.toBeInTheDocument();

    await user.type(within(form).getByLabelText('Admin password'), 'correct-password');
    await user.click(screen.getByTestId('login-submit'));
    // returnTo is honoured → devices page.
    expect(await screen.findByRole('heading', { level: 1, name: 'Devices' })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/devices');
    expect(backend.state.authenticated).toBe(true);

    // Navigate to Overview via the capsule nav.
    await user.click(screen.getByTestId('nav-overview'));
    expect(await screen.findByRole('heading', { level: 1, name: 'Overview' })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/overview');

    const deviceList = await screen.findByRole('radiogroup', { name: 'My devices' });
    const targets = within(deviceList).getAllByRole('radio');
    expect(targets).toHaveLength(6);
    expect(targets.filter((target) => target.tabIndex === 0)).toHaveLength(1);
    await user.click(targets[0]);
    await user.keyboard('{ArrowDown}');
    expect(targets[1]).toHaveFocus();
    expect(targets[1]).toHaveAttribute('aria-checked', 'true');
    await user.tab();
    expect(deviceList.contains(document.activeElement)).toBe(false);
    await user.click(within(deviceList).getByRole('radio', { name: /Studio laptop/ }));
    expect(within(screen.getByRole('region', { name: 'Studio laptop' })).getByRole('link', { name: 'Permissions' })).toHaveAttribute('href', '/permissions?source=studio-laptop');
    await user.click(screen.getByRole('button', { name: /Theme · Lines/ }));
    await user.click(screen.getByRole('menuitemradio', { name: 'Focus' }));
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(within(deviceList).getByRole('radio', { name: /Studio laptop/ })).toHaveAttribute('aria-checked', 'true');
    await user.click(screen.getByRole('radio', { name: /Network map/ }));
    expect(await screen.findByTestId('orbit-node-studio-laptop')).toBeInTheDocument();
    expect(screen.getByTestId('orbit-node-media-server')).toBeInTheDocument();
    expect(screen.getByTestId('orbit-node-disabled-pc')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /Network map of 6 devices/ })).toBeInTheDocument();
    expect(screen.getByText('Headscale')).toBeInTheDocument();
    expect(screen.getByText('Egress is registered and serving traffic.')).toBeInTheDocument();
    // Live traffic card uses the live snapshot (16,800 B/s → 16.4 KB/s).
    expect(await screen.findByTestId('overview-download-rate')).toHaveTextContent('16.4 KB/s');
    expect(screen.getByTestId('overview-upload-rate')).toHaveTextContent('2.34 KB/s');
    expect(screen.getByTestId('orbit-node-studio-laptop')).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getAllByText(/3 online/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByRole('link', { name: /Manage devices|Review permissions|Inspect traffic/ })).toHaveLength(3);

    // Select a node → detail card shows address, capabilities and deep link.
    await user.click(screen.getByTestId('orbit-node-studio-laptop'));
    expect(await screen.findByRole('heading', { level: 2, name: 'Studio laptop' })).toBeInTheDocument();
    expect(screen.getByText('100.64.0.11')).toBeInTheDocument();
    const details = screen.getByRole('link', { name: /Open details/ });
    await user.click(details);
    expect(await screen.findByRole('dialog', { name: 'Studio laptop' })).toBeInTheDocument();
    expect(window.location.search).toContain('device=dev-laptop');
  });

  it('shows Chinese catalogs on demand (zh-CN) with the same screens', async () => {
    const backend = makeBackend({ authenticated: false });
    const { user } = await renderApp(backend, { locale: 'zh-CN', url: '/login' });
    expect(await screen.findByRole('heading', { level: 2, name: '欢迎回来' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('管理密码'), 'correct-password');
    await user.click(screen.getByTestId('login-submit'));
    expect(await screen.findByRole('heading', { level: 1, name: '概览' })).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: /管理设备/ })).toBeInTheDocument();
    expect(screen.getByTestId('nav-devices')).toHaveTextContent('设备');
    expect(document.documentElement.lang).toBe('zh-CN');
  });
});

describe('step-up verification flow', () => {
  it('opens step-up for a Fresh action, keeps the typed confirmation on 403 step_up_failed, and retries exactly once', async () => {
    const backend = makeBackend({ authenticated: true, fresh: false, totpRequired: true });
    const { user, runtime } = await renderApp(backend, { url: '/devices' });

    await screen.findByRole('heading', { level: 1, name: 'Devices' });
    const table = await screen.findByRole('table', { name: 'Devices' });
    expect(within(table).getByText('Studio laptop')).toBeInTheDocument();
    expect(within(table).getByText('Media server')).toBeInTheDocument();
    expect(within(table).getByText('Travel proxy')).toBeInTheDocument();

    const drawer = await openDeviceDrawer(user, 'Studio laptop');
    await user.click(within(drawer).getByText('Manage device'));
    await user.click(within(drawer).getByRole('button', { name: 'Disable' }));
    const confirm = await screen.findByRole('dialog', { name: 'Disable “Studio laptop”?' });
    backend.state.failNextStepUp = 'step_up_failed';
    await user.click(within(confirm).getByRole('button', { name: 'Disable' }));

    // Step-up dialog appears over the untouched confirmation dialog.
    const layer = await fillAndVerifyStepUp(user, { password: 'wrong-password', code: '654321' });
    expect(await within(layer).findByText("That password or code didn't work. Try again.")).toBeInTheDocument();
    expect(screen.getByTestId('stepup-dialog')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'Disable “Studio laptop”?' })).toBeInTheDocument();
    // Session is still authenticated; password cleared and focus returns to it.
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(within(layer).getByLabelText('Admin password')).toHaveValue('');
    // Only the first (rejected) disable attempt was sent — no retry yet.
    expect(backend.state.calls.filter((c) => c.path === '/api/v1/devices/dev-laptop/actions' && c.body?.action === 'disable')).toHaveLength(1);

    // Successful step-up (fresh:false session keeps the code field visible).
    await user.type(within(layer).getByLabelText('Admin password'), 'correct-password');
    await user.type(within(layer).getByLabelText('Verification code'), '654321');
    await user.click(within(layer).getByRole('button', { name: 'Verify' }));

    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Disable “Studio laptop”?' })).not.toBeInTheDocument());
    expect(backend.state.devices.find((d) => d.id === 'dev-laptop')?.status).toBe('disabled');
    expect(backend.state.calls.filter((c) => c.path === '/api/v1/devices/dev-laptop/actions' && c.body?.action === 'disable')).toHaveLength(2);
    const retryKeys = backend.state.calls.filter((c) => c.body?.action === 'disable').map(c => c.headers['idempotency-key']);
    expect(new Set(retryKeys).size).toBe(1);
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
    expect(await screen.findByTestId('toast')).toHaveTextContent('Device disabled');
    // Drawer reflects the new state (Enabled action available, no Enroll while disabled).
    await waitFor(() => expect(within(screen.getByRole('dialog', { name: 'Studio laptop' })).getByRole('button', { name: 'Enable' })).toBeInTheDocument());
    expect(within(screen.getByRole('dialog', { name: 'Studio laptop' })).queryByRole('button', { name: 'Create enrollment bundle' })).not.toBeInTheDocument();
  });

  it('keeps 429 rate_limited inline in the dialog, disables Verify and never expires the session', async () => {
    const backend = makeBackend({ authenticated: true, fresh: false, totpRequired: false });
    backend.state.failNextStepUp = 'rate_limited';
    const { user, runtime } = await renderApp(backend, { url: '/devices?device=dev-tablet' });
    const drawer = await screen.findByRole('dialog', { name: 'Old tablet' });
    expect(within(drawer).queryByRole('heading', { name: 'Remote access' })).not.toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: 'Create enrollment bundle' }));
    const confirm = await screen.findByRole('dialog', { name: 'Create enrollment bundle for “Old tablet”?' });
    await user.click(within(confirm).getByRole('button', { name: 'Create enrollment bundle' }));

    const layer = await fillAndVerifyStepUp(user, { password: 'correct-password' });
    expect(await within(layer).findByText(/Too many attempts\. Wait a moment and try again\./)).toBeInTheDocument();
    expect(within(layer).getByRole('button', { name: 'Verify' })).toBeDisabled();
    expect(runtime.authStore.getState().status).toBe('authenticated');
    expect(runtime.authStore.getState().session?.session?.id).toBe('sess-current');
    expect(screen.getByRole('dialog', { name: 'Create enrollment bundle for “Old tablet”?' })).toBeInTheDocument();
    expect(within(layer).queryByLabelText('Verification code')).not.toBeInTheDocument();
    expect(layer).not.toHaveTextContent(/and verification code/i);
  });

  it('expires to sign-in with a notice when any endpoint returns 401 session_invalid', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user, runtime } = await renderApp(backend, { url: '/devices?device=dev-laptop' });
    const drawer = await screen.findByRole('dialog', { name: 'Studio laptop' });
    await user.click(within(drawer).getByText('Manage device'));
    await user.click(within(drawer).getByRole('button', { name: 'Disable' }));
    const confirm = await screen.findByRole('dialog', { name: 'Disable “Studio laptop”?' });
    backend.state.authenticated = false; // server-side session expiry
    await user.click(within(confirm).getByRole('button', { name: 'Disable' }));
    expect(await screen.findByRole('heading', { level: 2, name: 'Welcome back' })).toBeInTheDocument();
    expect(await screen.findByText('Your session ended. Sign in again to continue.')).toBeInTheDocument();
    expect(runtime.authStore.getState()).toMatchObject({ status: 'anonymous', csrf: null, notice: 'session_expired' });
    expect(window.location.pathname).toBe('/login');
  });
});

describe('device lifecycle, bundle panel and recovery', () => {
  it('handles enable 409 recovery → reset enrollment → pending → enroll bundle with locator QR, fingerprint and close confirmation', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user } = await renderApp(backend, { url: '/devices?device=dev-disabled' });

    const drawer = await screen.findByRole('dialog', { name: 'Disabled PC' });
    // Reset enrollment is only offered after the server returns the recovery hint.
    expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
    const enableConfirm = await screen.findByRole('dialog', { name: 'Enable “Disabled PC”?' });
    await user.click(within(enableConfirm).getByRole('button', { name: 'Enable' }));

    // Server answers 409 device_state_invalid with recovery=reset-enrollment → Reset confirmation replaces Enable.
    const resetConfirm = await screen.findByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' });
    expect(within(resetConfirm).getByText('Enabling failed because the network node or its addresses are no longer valid.')).toBeInTheDocument();
    await user.click(within(resetConfirm).getByRole('button', { name: 'Reset enrollment' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Reset enrollment for “Disabled PC”?' })).not.toBeInTheDocument());
    await waitFor(() => expect(backend.state.devices.find((d) => d.id === 'dev-disabled')?.status).toBe('pending'));

    // Drawer now offers Enroll (never Offers Enroll while disabled).
    const drawerAfter = screen.getByRole('dialog', { name: 'Disabled PC' });
    await waitFor(() => expect(within(drawerAfter).getByRole('button', { name: 'Create enrollment bundle' })).toBeInTheDocument());
    expect(within(drawerAfter).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
    await user.click(within(drawerAfter).getByRole('button', { name: 'Create enrollment bundle' }));
    const enrollConfirm = await screen.findByRole('dialog', { name: 'Create enrollment bundle for “Disabled PC”?' });
    await user.click(within(enrollConfirm).getByRole('button', { name: 'Create enrollment bundle' }));

    // One-time bundle panel.
    const panel = await screen.findByTestId('bundle-panel');
    const locator = within(panel).getByTestId('bundle-locator').textContent ?? '';
    expect(locator.startsWith('ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=')).toBe(true);
    // QR encodes only the locator and is labelled for screen readers.
    expect(within(panel).getByRole('img', { name: 'Scan this code on your device' })).toBeInTheDocument();
    expect(within(panel).getByText(/Enrollment only\. The QR encodes just the setup link, never the bundle or token\./)).toBeInTheDocument();
    const fingerprint = within(panel).getByTestId('bundle-fingerprint').textContent ?? '';
    expect(fingerprint).toMatch(/^[0-9A-F]{4}(-[0-9A-F]{4}){7}$/);
    // The subscription token is never rendered, even though it exists in the JSON bundle.
    expect(panel.textContent).not.toContain('TTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTTT1');

    // Copy JSON → clipboard contains the full bundle (token lives only in the downloaded/copied file).
    await user.click(within(panel).getByRole('button', { name: 'Copy bundle JSON' }));
    await waitFor(async () => expect(await readClipboard()).toContain('bootstrap_id'));
    const copied = JSON.parse(await readClipboard());
    expect(copied.bootstrap_id).toMatch(/^[0-9a-f]{32}$/);
    expect(copied.purpose).toBe('enroll');
    expect(await screen.findByTestId('toast')).toHaveTextContent('Bundle JSON copied');

    // QR can be hidden/shown; reauth-only notice is absent for enroll bundles.
    await user.click(within(panel).getByRole('button', { name: 'Hide QR' }));
    expect(within(panel).queryByRole('img', { name: 'Scan this code on your device' })).not.toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: 'Show QR' }));
    expect(within(panel).getByRole('img', { name: 'Scan this code on your device' })).toBeInTheDocument();

    // Closing requires confirmation.
    await user.click(within(panel).getByTestId('bundle-done'));
    expect(within(panel).getByText('Close without saving?')).toBeInTheDocument();
    expect(within(panel).getByText("You won't see this bundle again. Download or copy it before closing.")).toBeInTheDocument();
    await user.click(within(panel).getByRole('button', { name: 'Keep it open' }));
    expect(within(panel).getByTestId('bundle-done')).toBeInTheDocument();
    await user.click(within(panel).getByTestId('bundle-done'));
    await user.click(within(panel).getByTestId('bundle-close-confirm'));
    await waitFor(() => expect(screen.queryByTestId('bundle-panel')).not.toBeInTheDocument());
  });

  it('enables a proxy-only device directly (no Headscale/Reset) and produces a reauth bundle without QR', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    backend.state.devices.push({ ...backend.state.devices[2], id: 'dev-proxy-disabled', name: 'proxy-spare', status: 'disabled', presentation: { title: 'Spare proxy' } });
    const { user } = await renderApp(backend, { url: '/devices?device=dev-proxy-disabled' });
    const drawer = await screen.findByRole('dialog', { name: 'Spare proxy' });
    expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
    await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
    const confirm = await screen.findByRole('dialog', { name: 'Enable “Spare proxy”?' });
    await user.click(within(confirm).getByRole('button', { name: 'Enable' }));

    const next = await screen.findByRole('dialog', { name: 'Device enabled' });
    expect(within(next).getByText('Enabled. Next, create a re-authorization bundle for this device.')).toBeInTheDocument();
    await user.click(within(next).getByRole('button', { name: 'Create reauthorization bundle' }));

    const panel = await screen.findByTestId('bundle-panel');
    expect(within(panel).getByText('Re-authorization bundles are delivered by setup link or JSON file; they don\'t use a QR code.')).toBeInTheDocument();
    expect(within(panel).queryByRole('img', { name: 'Scan this code on your device' })).not.toBeInTheDocument();
    expect(within(panel).getByText('Re-authorization')).toBeInTheDocument();
    const copied2 = within(panel).getByRole('button', { name: 'Copy bundle JSON' });
    await user.click(copied2);
    await waitFor(async () => expect(await readClipboard()).toContain('"reauth"'));
    const bundle = JSON.parse(await readClipboard());
    expect(bundle.purpose).toBe('reauth');
    expect(bundle.membership_key).toBeUndefined();
    expect(backend.state.devices.find((d) => d.id === 'dev-proxy-disabled')?.status).toBe('active');
  });

  it('keeps an uncertain enrollment key until a replay, then requires explicit replacement', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user, runtime } = await renderApp(backend, { url: '/devices?device=dev-tablet' });
    const drawer = await screen.findByRole('dialog', { name: 'Old tablet' });
    const keys: string[] = [];
    let reads = 0;
    runtime.apiClient.setFetchImpl(async (input, init) => {
      if (input === '/api/v1/devices') reads++;
      if (input === '/api/v1/devices/dev-tablet/actions') {
        keys.push(new Headers(init?.headers).get('Idempotency-Key') ?? '');
        if (keys.length === 1) throw new Error('connection closed');
        if (keys.length === 2) return Response.json({ code: 'idempotency_in_progress' }, { status: 409 });
        if (keys.length === 3) return Response.json({ ok: true, replay_secret_omitted: true }, { headers: { 'Idempotent-Replayed': 'true' } });
        if (keys.length === 4) return Response.json({ code: 'idempotency_conflict' }, { status: 409 });
      }
      return backend.fetchImpl(input, init);
    });
    await user.click(within(drawer).getByRole('button', { name: 'Create enrollment bundle' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create enrollment bundle for “Old tablet”?' });
    const submit = () => user.click(within(dialog).getByRole('button', { name: 'Create enrollment bundle' }));
    await submit();
    await submit();
    expect(await within(dialog).findByText(/still being processed/)).toBeInTheDocument();
    await submit();
    expect(await within(dialog).findByText(/This retry returned no bundle/)).toBeInTheDocument();
    expect(screen.queryByTestId('bundle-panel')).not.toBeInTheDocument();
    expect(keys[0]).toMatch(/^[A-Za-z0-9_-]{8,128}$/);
    expect(new Set(keys).size).toBe(1);
    const before = reads;
    await user.click(within(dialog).getByRole('button', { name: 'Issue replacement' }));
    expect(await within(dialog).findByText(/conflicts with an earlier change/)).toBeInTheDocument();
    await waitFor(() => expect(reads).toBeGreaterThan(before));
    expect(keys[3]).not.toBe(keys[2]);
    await submit();
    expect(keys[4]).not.toBe(keys[3]);
  });

  it.each(['/devices?add=1', '/onboarding'])('keeps the new managed computer selected after enrollment from %s', async (url) => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user } = await renderApp(backend, { url });
    if (url === '/onboarding') await user.click(await screen.findByTestId('onboarding-add'));
    const form = within(await screen.findByTestId('add-device-dialog'));
    await user.type(form.getByLabelText('Device name (identifier)'), 'office-host');
    await user.selectOptions(form.getByRole('combobox', { name: 'Kind' }), 'target');
    await user.click(form.getByTestId('add-device-submit'));
    const panel = within(await screen.findByTestId('bundle-panel'));
    expect(panel.getByRole('button', { name: 'Download bundle' })).toBeVisible();
    expect(panel.queryByTestId('bundle-locator')).toBeNull();
    expect(panel.queryByRole('img', { name: 'Scan this code on your device' })).toBeNull();
    const fp = panel.getByTestId('bundle-fingerprint').textContent ?? '';
    expect(fp).toMatch(/^[0-9a-f]{8}( [0-9a-f]{8}){7}$/);
    await user.click(panel.getByRole('button', { name: 'Copy bundle JSON' }));
    expect(bootstrapFingerprint(JSON.parse(await readClipboard()))).toBe(fp.replaceAll(' ', ''));
    await user.click(panel.getByRole('button', { name: 'Show QR' }));
    expect(panel.getByRole('img', { name: 'Scan this code on your device' })).toBeVisible();
    await user.click(panel.getByTestId('bundle-done'));
    expect(panel.getByText('Close without saving?')).toBeVisible();
    const host = backend.state.devices.find(d => d.name === 'office-host')!;
    if (url === '/onboarding') host.status = 'active';
    await user.click(panel.getByTestId('bundle-close-confirm'));
    const drawer = within(await screen.findByRole('dialog', { name: 'office-host' }));
    expect(window.location.pathname).toBe('/devices');
    expect(window.location.search).toBe('?device=' + host.id);
    if (url !== '/onboarding') {
      const refresh = drawer.getByRole('button', { name: 'Refresh' });
      await waitFor(() => expect(refresh).toBeEnabled());
      host.status = 'active';
      await user.click(refresh);
    }
    await user.click(await drawer.findByRole('button', { name: 'Set up remote access' }));
    expect(await screen.findByTestId('host-setup-dialog')).toBeVisible();
    expect(backend.state.enrolledSequence).toBe(1);
  });

  it('opens only the saved host after a native delivery receipt, without exposing a bundle', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { runtime, user } = await renderApp(backend, { url: '/devices?add=1' });
    const save = vi.spyOn(runtime.api.devices, 'action').mockResolvedValue({
      ok: true, nativeDelivery: 'saved', device: null, bundle: null, credentialEpoch: null,
      subscriptionRev: null, cleanupPending: false, raw: { ok: true },
    });
    const form = within(await screen.findByTestId('add-device-dialog'));
    await user.type(form.getByLabelText('Device name (identifier)'), 'saved-host');
    await user.selectOptions(form.getByRole('combobox', { name: 'Kind' }), 'target');
    await user.click(form.getByTestId('add-device-submit'));
    const drawer = within(await screen.findByRole('dialog', { name: 'saved-host' }));
    expect(drawer.getByRole('button', { name: 'Refresh' })).toBeVisible();
    expect(screen.queryByTestId('bundle-panel')).toBeNull();
    expect(save).toHaveBeenCalledOnce();
  });

  it('keeps the add-device enrollment key across a failure and offers replacement only after replay', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user, runtime } = await renderApp(backend, { url: '/devices?add=1' });
    const dialog = await screen.findByRole('dialog', { name: 'Add a device' });
    await user.type(within(dialog).getByLabelText('Device name (identifier)'), 'new-tablet');
    const keys: string[] = [];
    const baseFetch = backend.fetchImpl;
    runtime.apiClient.setFetchImpl(async (input, init) => {
      const path = typeof input === 'string' ? input : input instanceof URL ? input.pathname : input.url;
      if (path === '/api/v1/devices/dev-new-1/actions') {
        const key = new Headers(init?.headers).get('Idempotency-Key') ?? '';
        keys.push(key);
        if (keys.length === 1) throw new Error('connection closed');
        if (keys.length === 2) {
          return Response.json(
            { ok: true, replay_secret_omitted: true },
            { headers: { 'Idempotent-Replayed': 'true' } },
          );
        }
      }
      return baseFetch(input, init);
    });

    await user.click(within(dialog).getByRole('button', { name: 'Create and get bundle' }));
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Create enrollment bundle' })).toBeEnabled());
    expect(screen.queryByTestId('bundle-panel')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Create enrollment bundle' }));
    expect(await within(dialog).findByText(/This retry returned no bundle/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Issue replacement' })).toBeInTheDocument();
    expect(screen.queryByTestId('bundle-panel')).not.toBeInTheDocument();
    expect(keys).toHaveLength(2);
    expect(keys[0]).toMatch(/^[A-Za-z0-9_-]{8,128}$/);
    expect(keys[1]).toBe(keys[0]);

    await user.click(within(dialog).getByRole('button', { name: 'Issue replacement' }));
    expect(await screen.findByTestId('bundle-panel')).toBeInTheDocument();
    expect(keys).toHaveLength(3);
    expect(keys[2]).not.toBe(keys[1]);
  });

  it('ignores a repeated confirmation click while the enrollment request is in flight', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user, runtime } = await renderApp(backend, { url: '/devices?device=dev-tablet' });
    const drawer = await screen.findByRole('dialog', { name: 'Old tablet' });
    await user.click(within(drawer).getByRole('button', { name: 'Create enrollment bundle' }));
    const dialog = await screen.findByRole('dialog', { name: 'Create enrollment bundle for “Old tablet”?' });
    let calls = 0;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const baseFetch = backend.fetchImpl;
    runtime.apiClient.setFetchImpl(async (input, init) => {
      if (input === '/api/v1/devices/dev-tablet/actions') {
        calls += 1;
        const response = await baseFetch(input, init);
        await gate;
        return response;
      }
      return baseFetch(input, init);
    });
    const confirm = within(dialog).getByRole('button', { name: 'Create enrollment bundle' });
    const firstClick = user.click(confirm);
    await waitFor(() => expect(calls).toBe(1));
    expect(confirm).toBeDisabled();
    await user.click(confirm);
    expect(calls).toBe(1);
    release();
    await firstClick;
    expect(await screen.findByTestId('bundle-panel')).toBeInTheDocument();
    expect(calls).toBe(1);
  });

  it('requires typing the exact device identifier to revoke and shows the terminal state afterwards', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user } = await renderApp(backend, { url: '/devices?device=dev-laptop' });
    const drawer = await screen.findByRole('dialog', { name: 'Studio laptop' });
    await user.click(within(drawer).getByText('Manage device'));
    await user.click(within(drawer).getByRole('button', { name: 'Revoke device' }));
    const confirm = await screen.findByRole('dialog', { name: 'Revoke “Studio laptop”?' });
    const revokeButton = within(confirm).getByRole('button', { name: 'Revoke device' });
    expect(revokeButton).toBeDisabled();
    const field = within(confirm).getByLabelText('Type studio-laptop to confirm');
    await user.type(field, 'Studio-laptop');
    expect(within(confirm).getByText('The name doesn\'t match. Type studio-laptop exactly.')).toBeInTheDocument();
    expect(revokeButton).toBeDisabled();
    await user.clear(field);
    await user.type(field, 'studio-laptop');
    await waitFor(() => {
      expect(field).toHaveValue('studio-laptop');
      expect(revokeButton).toBeEnabled();
    });
    await user.click(revokeButton);
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke “Studio laptop”?' })).not.toBeInTheDocument());
    expect(await screen.findByTestId('toast')).toHaveTextContent('Device revoked');
    const revokeCall = backend.state.calls.find((c) => c.path === '/api/v1/devices/dev-laptop/actions' && c.body?.action === 'revoke');
    expect(revokeCall?.body?.confirmation).toBe('studio-laptop');
    expect(revokeCall?.headers['idempotency-key']).toMatch(/^[A-Za-z0-9_-]{8,}$/);
    expect(revokeCall?.headers['x-csrf-token']).toBe(backend.CSRF);
    const drawerAfter = screen.getByRole('dialog', { name: 'Studio laptop' });
    await waitFor(() => expect(within(drawerAfter).getByText(/This device is revoked\. This is permanent/)).toBeInTheDocument());
    expect(within(drawerAfter).queryByRole('button', { name: 'Revoke device' })).not.toBeInTheDocument();
  });
});

describe('permissions editor', () => {
  it('links clipboard to remote=control, locks pickers while dirty, saves via step-up and refreshes the matrix', async () => {
    const backend = makeBackend({ authenticated: true, fresh: false, totpRequired: false });
    const { user, runtime } = await renderApp(backend, { url: '/permissions' });
    await screen.findByRole('heading', { level: 1, name: 'Permissions' });

    // Default pair: first eligible source → first eligible target (studio-laptop → media-server).
    await waitFor(() => expect(screen.getByRole('radio', { name: 'View only' })).toHaveAttribute('aria-checked', 'true'));
    expect(screen.getByRole('radio', { name: 'Read only' })).toHaveAttribute('aria-checked', 'true');
    const clipboard = screen.getByRole('checkbox', { name: 'Clipboard sharing' });
    expect(clipboard).not.toBeChecked();
    expect(clipboard).toBeDisabled();

    // Remote=control unlocks clipboard but does not auto-enable it.
    await user.click(screen.getByRole('radio', { name: 'Can control' }));
    expect(clipboard).toBeEnabled();
    expect(clipboard).not.toBeChecked();
    await user.click(clipboard);
    expect(clipboard).toBeChecked();
    // Moving away from control forces clipboard off and disables it; returning does not restore it.
    await user.click(screen.getByRole('radio', { name: 'View only' }));
    expect(clipboard).toBeDisabled();
    expect(clipboard).not.toBeChecked();
    await user.click(screen.getByRole('radio', { name: 'Can control' }));
    expect(clipboard).toBeEnabled();
    expect(clipboard).not.toBeChecked();
    await user.click(clipboard);
    await user.click(screen.getByRole('radio', { name: 'Read and write' }));
    expect(screen.getByText('Unsaved changes', { selector: '.om-pill__label' })).toBeInTheDocument();

    // Pickers lock while dirty.
    const sourceSelect = screen.getByLabelText('Source device');
    expect(sourceSelect).toBeDisabled();
    expect(screen.getByLabelText('Target device')).toBeDisabled();

    await user.click(screen.getByTestId('perm-save'));
    await fillAndVerifyStepUp(user, { password: 'correct-password' });
    await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
    expect(await screen.findByTestId('toast')).toHaveTextContent('Permission saved');
    const rule = backend.state.rules.find((r) => r.source === 'studio-laptop' && r.target === 'media-server');
    expect(rule).toMatchObject({ remote: 'control', files: 'write', clipboard: true });
    // Two PUT attempts were sent (403 fresh_login_required, then the single retry with the same body).
    const puts = backend.state.calls.filter((c) => c.method === 'PUT');
    expect(puts).toHaveLength(2);
    expect(puts[0].body).toEqual(puts[1].body);
    expect(runtime.authStore.getState().session?.fresh).toBe(true);
    await waitFor(() => expect(screen.getByLabelText('Source device')).toBeEnabled());
    expect(screen.getByRole('region', { name: 'Saved permissions' })).toBeInTheDocument();
    expect(screen.getAllByText('Clipboard sharing').length).toBeGreaterThanOrEqual(2);
  });
});

describe('traffic page', () => {
  it('breaks lines at gaps, offers an accessible table, reports totals and degrades unsupported filters gracefully', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true, trafficHasGap: true, rejectTrafficFilters: true });
    const { user } = await renderApp(backend, { url: '/traffic' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Traffic' })).toBeInTheDocument();
    expect(await screen.findByRole('slider', { name: /Traffic rate chart/ })).toBeInTheDocument();
    // Totals come from exact observed bytes.
    expect(screen.getByTestId('traffic-total-download')).toHaveTextContent('8 KB');
    expect(screen.getByTestId('traffic-total-upload')).toHaveTextContent('2 KB');
    // Live rates via polling snapshot (16800 B/s → 16.4 KB/s; 2400 B/s → 2.34 KB/s).
    expect(await screen.findByTestId('traffic-live-download')).toHaveTextContent('16.4 KB/s');
    expect(screen.getByTestId('traffic-live-upload')).toHaveTextContent('2.34 KB/s');
    // Gaps break the download line into two segments.
    const line = document.querySelector('path.rc__line--download');
    expect((line?.getAttribute('d') ?? '').match(/M/g)).toHaveLength(2);
    expect(screen.getByText(/Some intervals have no samples and are shown as gaps, not zero/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Show data table' }));
    const table = screen.getByRole('table');
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(11);
    expect(within(rows[5]).getAllByText('No sample').length).toBe(2);
    await user.click(screen.getByRole('button', { name: 'Hide data table' }));

    // Device usage list with share meter.
    expect(screen.getByText('Device usage')).toBeInTheDocument();
    expect(screen.getAllByRole('progressbar').length).toBeGreaterThanOrEqual(2);

    // Unsupported source filter → graceful fallback to unfiltered data with a visible notice.
    const sourceSelect = screen.getByLabelText('Source');
    await user.selectOptions(sourceSelect, 'hy2');
    expect(await screen.findByText("This server doesn't support source or device filters yet. Showing all data instead.")).toBeInTheDocument();
    expect(document.querySelector('path.rc__line--download')).not.toBeNull();
    expect(backend.state.calls.some((c) => c.path === '/api/v1/traffic' && c.query.get('source') === 'hy2')).toBe(true);

    // Range switch fetches the new bucket and keeps the chart populated.
    await user.click(screen.getByRole('radio', { name: '24 h' }));
    await waitFor(() => expect(backend.state.calls.some((c) => c.path === '/api/v1/traffic' && c.query.get('range') === '24h')).toBe(true));
    expect(screen.getByRole('slider', { name: /Traffic rate chart/ })).toBeInTheDocument();
  });
});

describe('security page', () => {
  it('removes the sign-in shortcut only when the matching server key is revoked', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const key = backend.state.trusted[0];
    backend.state.trusted = [
      { ...key, kind: 'admin_login' },
      { ...key, kind: 'ssh_access', id: 'remote-key' },
    ];
    localStorage.setItem('ownmesh.deviceKey', JSON.stringify({
      deviceId: 'browser-local', registrationId: key.id, publicKey: 'A'.repeat(87), label: key.label,
    }));
    const { user } = await renderApp(backend, { url: '/security#trusted' });
    const revoke = async (label: string) => {
      const row = (await screen.findByText(label)).closest('li')!;
      await user.click(within(row).getByRole('button', { name: 'Revoke access' }));
      await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Revoke access' }));
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    };
    const local = await screen.findByText('This browser');
    expect(local.closest('li')).toHaveTextContent('Account sign-in');
    await revoke('Remote desktop and files');
    expect(localStorage.getItem('ownmesh.deviceKey')).not.toBeNull();
    await revoke('Account sign-in');
    expect(localStorage.getItem('ownmesh.deviceKey')).toBeNull();
    expect(await screen.findByTestId('register-browser')).toBeInTheDocument();
  });

  it('allows clearing a legacy local key without revoking a server key or using a label match', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    localStorage.setItem('ownmesh.deviceKey', JSON.stringify({
      deviceId: 'old-browser', publicKey: 'A'.repeat(87), label: backend.state.trusted[0].label,
    }));
    const { user } = await renderApp(backend, { url: '/security#trusted' });
    const clear = await screen.findByRole('button', { name: 'Remove local sign-in' });
    await user.click(clear);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    expect(localStorage.getItem('ownmesh.deviceKey')).not.toBeNull();
    await user.click(clear);
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove local sign-in' }));
    expect(await screen.findByTestId('register-browser')).toBeInTheDocument();
    expect(backend.state.calls.filter((c) => c.method === 'DELETE')).toHaveLength(0);
  });

  it.each(['en', 'zh-CN'] as const)('distinguishes same-label sign-in and remote keys before revoking just one (%s)', async (locale) => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const original = backend.state.trusted[0];
    backend.state.trusted = [
      { ...original, kind: 'admin_login' },
      { ...original, id: 'key-2', kind: 'ssh_access' },
    ];
    const { user } = await renderApp(backend, { locale, url: '/security#trusted' });
    const zh = locale === 'zh-CN';
    const revoke = zh ? '撤销授权' : 'Revoke access';
    const openKey = async (label: string) => {
      const row = (await screen.findByText(label)).closest('li')!;
      expect(row).toHaveTextContent('Work laptop');
      await user.click(within(row).getByRole('button', { name: revoke }));
      return screen.findByRole('dialog');
    };
    const login = await openKey(zh ? '账号登录' : 'Account sign-in');
    expect(login).toHaveTextContent(zh ? '登录会话将立即结束' : 'signed in with this key will end immediately');
    await user.click(within(login).getByRole('button', { name: zh ? '取消' : 'Cancel' }));
    expect(backend.state.calls.filter((c) => c.method === 'DELETE')).toHaveLength(0);

    const remote = await openKey(zh ? '远控和文件' : 'Remote desktop and files');
    expect(remote).toHaveTextContent(zh ? '重新登录无法恢复' : 'Signing in again will not restore');
    expect(remote).toHaveTextContent(zh ? '登录密钥不受影响' : 'sign-in key is unaffected');
    await user.click(within(remote).getByRole('button', { name: revoke }));
    await waitFor(() => expect(backend.state.trusted.map((k) => k.id)).toEqual([original.id]));
    expect(backend.state.calls.filter((c) => c.method === 'DELETE').map((c) => c.path))
      .toEqual(['/api/v1/trusted-devices/key-2']);
  });

  it('signs out other sessions (no step-up), revokes a trusted device via step-up, and shows honest admin/audit states', async () => {
    const backend = makeBackend({ authenticated: true, fresh: false, totpRequired: false });
    const { user } = await renderApp(backend, { url: '/security' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Security' })).toBeInTheDocument();

    // Active sessions: current row highlighted, other session can be signed out without step-up.
    const otherRow = (await screen.findByText('media-server')).closest('li');
    expect(otherRow).not.toBeNull();
    await user.click(within(otherRow as HTMLElement).getByRole('button', { name: 'Sign out this session' }));
    expect(await screen.findByTestId('toast')).toHaveTextContent('Session signed out');
    await waitFor(() => expect(screen.queryByText('media-server')).not.toBeInTheDocument());
    expect(backend.state.sessions.map((s) => s.id)).toEqual(['sess-current']);
    expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument();

    // Trusted devices tab.
    await user.click(screen.getByRole('tab', { name: /Trusted devices/ }));
    const trustedPanel = await screen.findByRole('tabpanel');
    expect(within(trustedPanel).getByText('Work laptop')).toBeInTheDocument();
    await user.click(within(trustedPanel).getByRole('button', { name: 'Revoke access' }));
    const confirm = await screen.findByRole('dialog', { name: 'Revoke trusted device “Work laptop”?' });
    expect(within(confirm).getByText(/Every session authorized by this key ends immediately/)).toBeInTheDocument();
    await user.click(within(confirm).getByRole('button', { name: 'Revoke access' }));
    // Fresh required → step-up keeps the confirmation and retries once.
    await fillAndVerifyStepUp(user, { password: 'correct-password' });
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke trusted device “Work laptop”?' })).not.toBeInTheDocument());
    expect(backend.state.trusted).toHaveLength(0);
    expect(await screen.findByText('No trusted devices yet.')).toBeInTheDocument();
    // This browser already has a device key registered in jsdom? If so the info notice shows; otherwise the register form.
    expect(screen.getByRole('heading', { name: 'Register this browser as a trusted device' })).toBeInTheDocument();

    // Admin & audit tab: no fake password/TOTP forms; audit summary comes from real overview activity.
    await user.click(screen.getByRole('tab', { name: 'Admin & audit' }));
    const accountPanel = await screen.findByRole('tabpanel');
    expect(within(accountPanel).getByText(/Changing the admin password or verification codes isn't available through the console API yet/)).toBeInTheDocument();
    expect(within(accountPanel).queryByLabelText(/new password/i)).not.toBeInTheDocument();
    expect(await within(accountPanel).findByText('Renamed device')).toBeInTheDocument();
    expect(within(accountPanel).getByText('Created enrollment bundle')).toBeInTheDocument();
    expect(within(accountPanel).getByText('2 events')).toBeInTheDocument();
  });

  it('renders an explicit unavailable state for audit when the overview feed is empty (no invented logs)', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true, activity: [] });
    const { user } = await renderApp(backend, { url: '/security#account' });
    await user.click(await screen.findByRole('tab', { name: 'Admin & audit' }));
    const panel = await screen.findByRole('tabpanel');
    expect(await within(panel).findByText("Audit events aren't available from this server. No audit log is shown until the control plane exposes an audit endpoint.")).toBeInTheDocument();
    expect(within(panel).getByText('The console does not invent audit entries.')).toBeInTheDocument();
  });
});

describe('settings page', () => {
  it('shows instance discovery + egress status, switches theme/language, and renders about + diagnostics', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const { user, themeStore } = await renderApp(backend, { url: '/settings' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Settings' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Appearance' })).toHaveAttribute('aria-selected', 'true');
    await user.click(screen.getByRole('tab', { name: 'Instance' }));
    expect(await screen.findByText('inst_example')).not.toBeVisible();
    await user.click(screen.getByText('Advanced'));
    expect(screen.getByText('inst_example')).toBeVisible();
    expect(screen.getByText('https://mesh.example.test')).toBeInTheDocument();
    expect(screen.getByText('https://hs.example.test')).toBeInTheDocument();
    expect(screen.getByText('ta_k0')).toBeInTheDocument();
    expect(await screen.findByText('Egress is registered and serving traffic.')).toBeInTheDocument();

    // Appearance tab: theme + language.
    await user.click(screen.getByRole('tab', { name: 'Appearance' }));
    const appearance = await screen.findByRole('tabpanel');
    await user.click(within(appearance).getByRole('radio', { name: 'Focus' }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(themeStore.getState()).toEqual({ preference: 'dark', resolved: 'dark' });
    expect(localStorage.getItem('ownmesh.theme')).toBe('dark');
    await user.click(within(appearance).getByRole('radio', { name: '简体中文' }));
    expect(await screen.findByRole('heading', { level: 1, name: '设置' })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe('zh-CN');
    // Switch back to English for the remaining assertions.
    const appearanceZh = screen.getByRole('tabpanel');
    await user.click(within(appearanceZh).getByRole('radio', { name: 'English' }));
    expect(await screen.findByRole('heading', { level: 1, name: 'Settings' })).toBeInTheDocument();

    // About + diagnostics.
    await user.click(screen.getByRole('tab', { name: /About/ }));
    const about = await screen.findByRole('tabpanel');
    expect(within(about).getByText('OwnMesh · self-hosted private mesh')).toBeInTheDocument();
    expect(within(about).getByText('GPL-3.0-or-later')).toBeInTheDocument();
    expect(within(about).getByText('v1.0.0')).toBeInTheDocument();
    expect(within(about).getByText('No recent errors.')).toBeInTheDocument();
    await user.click(within(about).getByRole('button', { name: 'Copy diagnostics' }));
    await waitFor(async () => expect(await readClipboard()).toContain('"ownmesh-web"'));
    const diagnostics = JSON.parse(await readClipboard());
    expect(diagnostics).toMatchObject({ app: 'ownmesh-web', version: '1.0.0', theme: 'dark', locale: 'en' });
    expect(diagnostics.session).toMatchObject({ authenticated: true, fresh: true });
    expect(diagnostics.lastSync).toEqual(expect.any(String));
    expect(backend.state.calls.some((c) => c.path === '/api/v1/sessions')).toBe(false);
    expect(JSON.stringify(diagnostics)).not.toContain('100.64.0.11');
  });
});

describe('onboarding page', () => {
  it('lists the join steps, validates setup links locally and maps 404 / fingerprint mismatch / success', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });

    // Fetch the portal bundle up-front to compute its real fingerprint for the locator.
    const bundleResponse = await backend.fetchImpl(`https://mesh.example.test/api/v1/bootstrap/${backend.state.portalBundleId}`);
    const bundleJson = (await bundleResponse.json()) as Record<string, unknown>;
    const fingerprint = bootstrapFingerprint(bundleJson);
    const locator = buildLocator('https://mesh.example.test', backend.state.portalBundleId, fingerprint);

    const { user } = await renderApp(backend, { url: '/onboarding' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Setup guide' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'How a device joins' })).toBeInTheDocument();
    expect(screen.getAllByRole('listitem').length).toBeGreaterThanOrEqual(7);
    expect(screen.getByText('Bundle expired')).toBeInTheDocument();
    expect(screen.getByText('Bundle already used')).toBeInTheDocument();
    expect(screen.getByText('Fingerprint mismatch')).toBeInTheDocument();

    const input = screen.getByLabelText('Setup link (locator)');
    const reviewButton = screen.getByRole('button', { name: 'Review setup link' });

    // Invalid locator → local rejection, no network call.
    await user.type(input, 'ownmesh://join/v1?b=legacy');
    await user.click(reviewButton);
    expect(await screen.findByText("This setup link isn't valid. Check that it was copied completely.")).toBeInTheDocument();
    const bootstrapCallsBefore = backend.state.calls.filter((c) => c.path.startsWith('/api/v1/bootstrap/')).length;

    // Valid-format but unknown bundle → uniform 404 → neutral guidance.
    const unknownId = 'f'.repeat(32);
    const unknownLocator = buildLocator('https://mesh.example.test', unknownId, 'a'.repeat(64));
    await user.clear(input);
    await user.type(input, unknownLocator);
    await user.click(reviewButton);
    const confirm1 = await screen.findByRole('dialog', { name: 'Fetch this bundle?' });
    expect(within(confirm1).getByText('OwnMesh will contact mesh.example.test after you continue.')).toBeInTheDocument();
    await user.click(within(confirm1).getByRole('button', { name: 'Fetch bundle' }));
    expect(await screen.findByTestId('lookup-error')).toHaveTextContent(
      'Bundle unavailable — it may have expired, been used, or been replaced. Ask the operator for a new bundle.',
    );
    expect(backend.state.calls.filter((c) => c.path.startsWith('/api/v1/bootstrap/')).length).toBe(bootstrapCallsBefore + 1);

    // Fingerprint mismatch: the fetched bundle differs from the locator's fingerprint → stop, change nothing.
    backend.state.tamperPortalBundle = true;
    await user.clear(input);
    await user.type(input, locator);
    await user.click(reviewButton);
    const confirm2 = await screen.findByRole('dialog', { name: 'Fetch this bundle?' });
    await user.click(within(confirm2).getByRole('button', { name: 'Fetch bundle' }));
    expect(await screen.findByTestId('lookup-error')).toHaveTextContent("Fingerprint mismatch — do not continue. The fetched bundle doesn't match this setup link.");

    // Genuine bundle → verified success state (fetching never consumes it).
    backend.state.tamperPortalBundle = false;
    await user.click(reviewButton);
    const confirm3 = await screen.findByRole('dialog', { name: 'Fetch this bundle?' });
    await user.click(within(confirm3).getByRole('button', { name: 'Fetch bundle' }));
    expect(await screen.findByText('Bundle fetched')).toBeInTheDocument();
    expect(screen.getByText('The fetched bundle matches the fingerprint in the setup link.')).toBeInTheDocument();
  });
});

describe('static states, quarantine and boot failures', () => {
  it('renders not-found and desktop-only pages for authenticated routes', async () => {
    const backend = makeBackend({ authenticated: true, fresh: true });
    const first = await renderApp(backend, { url: '/does-not-exist' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Page not found' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Back to overview' })).toHaveAttribute('href', '/overview');
    first.unmount();

    await renderApp(backend, { url: '/remote/dev-laptop' });
    expect(await screen.findByRole('heading', { level: 1, name: 'Available in the desktop app' })).toBeInTheDocument();
    expect(screen.getByText(/The web console doesn't load them\./)).toBeInTheDocument();
  });

  it('blocks sign-in and explains restore quarantine when restore/status reports quarantined', async () => {
    const backend = makeBackend({ authenticated: false, fresh: false });
    backend.state.quarantined = true;
    await renderApp(backend, { url: '/login' });
    expect(await screen.findByText(/Restored instance in quarantine/)).toBeInTheDocument();
    expect(screen.queryByTestId('login-form')).not.toBeInTheDocument();
  });

  it('shows a recoverable boot error card when the control plane is unreachable, and recovers on Retry', async () => {
    let fail = true;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
      if (String(input).includes('/api/v1/session') && fail) throw new TypeError('Failed to fetch');
      if (String(input).includes('/api/v1/restore/status')) {
        return new Response(JSON.stringify({ quarantined: false }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(
        JSON.stringify({ authenticated: false, totp_required: false, https: true, fresh: false, fresh_until: null, session: null }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    });
    window.history.replaceState(null, '', '/login');
    const runtime = createRuntime({ fetchImpl: fetchImpl as unknown as typeof fetch });
    const user = userEvent.setup();
    render(
      <I18nProvider initialLocale="en">
        <ThemeProvider store={createThemeStore('light')}>
          <RuntimeProvider runtime={runtime}>
            <App />
          </RuntimeProvider>
        </ThemeProvider>
      </I18nProvider>,
    );
    expect(await screen.findByRole('heading', { level: 1, name: "Can't reach the control plane" })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent("Can't reach the control plane. Check that the VPN is connected, then try again.");
    expect(screen.queryByText(/Failed to fetch/)).not.toBeInTheDocument();
    fail = false;
    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByRole('heading', { level: 2, name: 'Welcome back' })).toBeInTheDocument();
  });
});
