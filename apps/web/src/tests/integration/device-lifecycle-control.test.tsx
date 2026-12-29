/// <reference types="node" />
import { spawn, type ChildProcessByStdio } from 'node:child_process';
import { once } from 'node:events';
import { createInterface, type Interface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { I18nProvider } from '@/i18n';
import { createRuntime, RuntimeProvider, type Runtime } from '@/app/providers/runtime';
import { RouterProvider } from '@/app/router';
import DevicesPage from '@/pages/DevicesPage';

const python = process.env.OWNMESH_CONTROL_PYTHON;

describe.skipIf(!python)('device lifecycle UI against the real control plane', () => {
  let server: ChildProcessByStdio<Writable, Readable, null>;
  let lines: Interface;
  let closed: Promise<[number | null, NodeJS.Signals | null]>;
  let nextLine: () => Promise<string>;
  let password = '';
  let origin = '';

  beforeAll(async () => {
    password = crypto.randomUUID();
    server = spawn(python!, ['-B', 'scripts/inventory-fixture.py'], {
      stdio: ['pipe', 'pipe', 'inherit'],
      windowsHide: true,
    });
    closed = once(server, 'close') as Promise<[number | null, NodeJS.Signals | null]>;
    lines = createInterface({ input: server.stdout });
    const queued: string[] = [];
    const waiters: Array<(line: string) => void> = [];
    lines.on('line', (line) => {
      const waiter = waiters.shift();
      if (waiter) waiter(line);
      else queued.push(line);
    });
    nextLine = () => {
      const line = queued.shift();
      if (line !== undefined) return Promise.resolve(line);
      return new Promise<string>((resolve) => waiters.push(resolve));
    };

    server.stdin.write(password + '\n');
    const ready = await nextLine();
    const match = /^ready (\d+)$/.exec(ready);
    if (!match) throw new Error('Control-plane fixture did not start');
    origin = `http://127.0.0.1:${match[1]}`;
  }, 30000);

  afterAll(async () => {
    lines?.close();
    server?.stdin.end();
    if (closed) {
      const [code] = await closed;
      expect(code).toBe(0);
    }
  }, 30000);

  async function expireFresh(): Promise<void> {
    server.stdin.write('expire-fresh\n');
    expect(await nextLine()).toBe('ok');
  }

  async function renderDevices(deviceName: string) {
    let cookie = '';
    const fetchImpl: typeof fetch = async (input, init) => {
      const path = String(input);
      if (!path.startsWith('/api/v1/')) throw new Error('Unexpected fixture origin');
      const headers = new Headers(init?.headers);
      headers.set('Origin', 'https://admin.example.test');
      if (cookie) headers.set('Cookie', cookie);
      const response = await fetch(origin + path, { ...init, headers });
      const session = response.headers.get('set-cookie');
      if (session) cookie = session.split(';')[0];
      return response;
    };
    const runtime = createRuntime({ fetchImpl });
    runtime.authStore.setSession(await runtime.api.session.login({ password }));
    window.history.replaceState(null, '', `/devices?device=${encodeURIComponent(deviceName)}`);
    const user = userEvent.setup();
    const view = render(
      <I18nProvider initialLocale="en">
        <RuntimeProvider runtime={runtime}>
          <RouterProvider>
            <DevicesPage />
          </RouterProvider>
        </RuntimeProvider>
      </I18nProvider>,
    );
    return { user, runtime, view };
  }

  function closeRuntime(runtime: Runtime, view: ReturnType<typeof render>) {
    view.unmount();
    runtime.liveTraffic.stop();
  }

  async function closeBundle(panel: HTMLElement, user: ReturnType<typeof userEvent.setup>) {
    await user.click(within(panel).getByTestId('bundle-done'));
    await user.click(within(panel).getByTestId('bundle-close-confirm'));
    await waitFor(() => expect(screen.queryByTestId('bundle-panel')).not.toBeInTheDocument());
  }

  it('keeps proxy-only disabled UI free of premature Reset and supports Fresh cancel/retry, reopen, and reauth', async () => {
    const { user, runtime, view } = await renderDevices('proxy-spare');
    try {
      let drawer = await screen.findByRole('dialog', { name: 'proxy-spare' });
      await user.click(within(drawer).getByText('Manage device'));
      expect(within(drawer).getByRole('button', { name: 'Disable' })).toBeInTheDocument();
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();

      await expireFresh();
      await user.click(within(drawer).getByRole('button', { name: 'Disable' }));
      let confirm = await screen.findByRole('dialog', { name: 'Disable “proxy-spare”?' });
      await user.click(within(confirm).getByRole('button', { name: 'Disable' }));
      const stepup = await screen.findByTestId('stepup-dialog');
      expect((await runtime.api.devices.get('proxy-spare')).status).toBe('active');
      await user.click(within(stepup).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByTestId('stepup-dialog')).not.toBeInTheDocument());
      expect(screen.getByRole('dialog', { name: 'Disable “proxy-spare”?' })).toBeInTheDocument();

      confirm = screen.getByRole('dialog', { name: 'Disable “proxy-spare”?' });
      await user.click(within(confirm).getByRole('button', { name: 'Disable' }));
      const retryStepup = await screen.findByTestId('stepup-dialog');
      await user.type(within(retryStepup).getByLabelText('Admin password'), password);
      await user.click(within(retryStepup).getByRole('button', { name: 'Verify' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Disable “proxy-spare”?' })).not.toBeInTheDocument());
      expect((await runtime.api.devices.get('proxy-spare')).status).toBe('disabled');

      drawer = screen.getByRole('dialog', { name: 'proxy-spare' });
      await waitFor(() => expect(within(drawer).getByRole('button', { name: 'Enable' })).toBeInTheDocument());
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();

      await user.click(within(drawer).getByRole('button', { name: 'Close device details' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'proxy-spare' })).not.toBeInTheDocument());
      await user.click(await screen.findByRole('button', { name: 'Open details for proxy-spare' }));
      drawer = await screen.findByRole('dialog', { name: 'proxy-spare' });
      expect(within(drawer).getByRole('button', { name: 'Enable' })).toBeInTheDocument();
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();

      await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
      const enableConfirm = await screen.findByRole('dialog', { name: 'Enable “proxy-spare”?' });
      await user.click(within(enableConfirm).getByRole('button', { name: 'Enable' }));
      const next = await screen.findByRole('dialog', { name: 'Device enabled' });
      await user.click(within(next).getByRole('button', { name: 'Create reauthorization bundle' }));
      const panel = await screen.findByTestId('bundle-panel');
      expect(within(panel).getByText('Re-authorization')).toBeInTheDocument();
      expect(within(panel).getByText(/Re-authorization bundles are delivered by setup link/)).toBeInTheDocument();
      expect(within(panel).queryByRole('img', { name: 'Scan this code on your device' })).not.toBeInTheDocument();
      await closeBundle(panel, user);
      await waitFor(async () => expect((await runtime.api.devices.get('proxy-spare')).status).toBe('active'));
    } finally {
      closeRuntime(runtime, view);
    }
  }, 30000);

  it('enables a valid-node overlay directly without Reset recovery and issues a reauth bundle', async () => {
    const { user, runtime, view } = await renderDevices('overlay-ready');
    try {
      const drawer = await screen.findByRole('dialog', { name: 'overlay-ready' });
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
      await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
      const confirm = await screen.findByRole('dialog', { name: 'Enable “overlay-ready”?' });
      await user.click(within(confirm).getByRole('button', { name: 'Enable' }));
      const next = await screen.findByRole('dialog', { name: 'Device enabled' });
      expect(screen.queryByRole('dialog', { name: /Reset enrollment/ })).not.toBeInTheDocument();
      await user.click(within(next).getByRole('button', { name: 'Create reauthorization bundle' }));
      const panel = await screen.findByTestId('bundle-panel');
      expect(within(panel).getByText('Re-authorization')).toBeInTheDocument();
      expect(within(panel).queryByRole('img', { name: 'Scan this code on your device' })).not.toBeInTheDocument();
      await closeBundle(panel, user);
      await waitFor(async () => expect((await runtime.api.devices.get('overlay-ready')).status).toBe('active'));
    } finally {
      closeRuntime(runtime, view);
    }
  }, 30000);

  it('shows Reset enrollment only after a real 409 recovery, then supports cancel/retry, reset to pending, reopen, and enroll', async () => {
    const { user, runtime, view } = await renderDevices('overlay-recover');
    try {
      let drawer = await screen.findByRole('dialog', { name: 'overlay-recover' });
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();
      await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
      const enableConfirm = await screen.findByRole('dialog', { name: 'Enable “overlay-recover”?' });
      await user.click(within(enableConfirm).getByRole('button', { name: 'Enable' }));

      let resetConfirm = await screen.findByRole('dialog', { name: 'Reset enrollment for “overlay-recover”?' });
      expect(within(resetConfirm).getByText('Enabling failed because the network node or its addresses are no longer valid.')).toBeInTheDocument();
      expect((await runtime.api.devices.get('overlay-recover')).status).toBe('disabled');
      await user.click(within(resetConfirm).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: /Reset enrollment/ })).not.toBeInTheDocument());
      drawer = screen.getByRole('dialog', { name: 'overlay-recover' });
      expect(within(drawer).getByRole('button', { name: 'Enable' })).toBeInTheDocument();
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();

      await user.click(within(drawer).getByRole('button', { name: 'Enable' }));
      const retryConfirm = await screen.findByRole('dialog', { name: 'Enable “overlay-recover”?' });
      await user.click(within(retryConfirm).getByRole('button', { name: 'Enable' }));
      resetConfirm = await screen.findByRole('dialog', { name: 'Reset enrollment for “overlay-recover”?' });
      await user.click(within(resetConfirm).getByRole('button', { name: 'Reset enrollment' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: /Reset enrollment/ })).not.toBeInTheDocument());
      await waitFor(async () => expect((await runtime.api.devices.get('overlay-recover')).status).toBe('pending'));

      drawer = screen.getByRole('dialog', { name: 'overlay-recover' });
      await waitFor(() => expect(within(drawer).getByRole('button', { name: 'Create enrollment bundle' })).toBeInTheDocument());
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();

      await user.click(within(drawer).getByRole('button', { name: 'Close device details' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'overlay-recover' })).not.toBeInTheDocument());
      await user.click(await screen.findByRole('button', { name: 'Open details for overlay-recover' }));
      drawer = await screen.findByRole('dialog', { name: 'overlay-recover' });
      expect(within(drawer).getByRole('button', { name: 'Create enrollment bundle' })).toBeInTheDocument();
      expect(within(drawer).queryByRole('button', { name: 'Reset enrollment' })).not.toBeInTheDocument();

      await user.click(within(drawer).getByRole('button', { name: 'Create enrollment bundle' }));
      const enrollConfirm = await screen.findByRole('dialog', { name: 'Create enrollment bundle for “overlay-recover”?' });
      await user.click(within(enrollConfirm).getByRole('button', { name: 'Create enrollment bundle' }));
      const panel = await screen.findByTestId('bundle-panel');
      expect(within(panel).getByTestId('bundle-locator').textContent).toMatch(/^ownmesh:\/\/join\/v1\?/);
      expect(within(panel).getByRole('img', { name: 'Scan this code on your device' })).toBeInTheDocument();
      expect(within(panel).getByTestId('bundle-fingerprint').textContent).toMatch(/^[0-9A-F]{4}(-[0-9A-F]{4}){7}$/);
      await closeBundle(panel, user);
      expect((await runtime.api.devices.get('overlay-recover')).status).toBe('pending');
    } finally {
      closeRuntime(runtime, view);
    }
  }, 30000);

  it('revokes through the UI into a terminal state with no recovery or lifecycle actions', async () => {
    const { user, runtime, view } = await renderDevices('revoke-me');
    try {
      let drawer = await screen.findByRole('dialog', { name: 'revoke-me' });
      await user.click(within(drawer).getByText('Manage device'));
      expect(within(drawer).getByRole('button', { name: 'Disable' })).toBeInTheDocument();
      await user.click(within(drawer).getByRole('button', { name: 'Revoke device' }));
      const revokeDialog = await screen.findByRole('dialog', { name: 'Revoke “revoke-me”?' });
      await user.type(within(revokeDialog).getByRole('textbox'), 'revoke-me');
      await user.click(within(revokeDialog).getByRole('button', { name: 'Revoke device' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Revoke “revoke-me”?' })).not.toBeInTheDocument());
      await waitFor(async () => expect((await runtime.api.devices.get('revoke-me')).status).toBe('revoked'));

      drawer = await screen.findByRole('dialog', { name: 'revoke-me' });
      await waitFor(() => expect(within(drawer).getByText('This device is revoked. This is permanent; create a new device for a new identity.')).toBeInTheDocument());
      expect(within(drawer).queryByText('Lifecycle')).not.toBeInTheDocument();
      for (const name of [
        'Enable',
        'Disable',
        'Reset enrollment',
        'Create enrollment bundle',
        'Create reauthorization bundle',
        'Rotate token',
        'Rotate credential',
        'Revoke device',
      ]) {
        expect(within(drawer).queryByRole('button', { name })).not.toBeInTheDocument();
      }

      await user.click(within(drawer).getByRole('button', { name: 'Close device details' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'revoke-me' })).not.toBeInTheDocument());
      expect(screen.queryByRole('button', { name: 'Open details for revoke-me' })).not.toBeInTheDocument();
      expect((await runtime.api.devices.list()).devices.some((device) => device.name === 'revoke-me')).toBe(false);
    } finally {
      closeRuntime(runtime, view);
    }
  }, 30000);
});
