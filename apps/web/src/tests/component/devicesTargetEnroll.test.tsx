import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { createMockBackend } from '../fixtures/mockBackend';
import { I18nProvider } from '@/i18n';
import { createRuntime, RuntimeProvider } from '@/app/providers/runtime';
import { RouterProvider } from '@/app/router';
import { downloadJsonFile } from '@/components/BundlePanel';
import DevicesPage from '@/pages/DevicesPage';
import PermissionsPage from '@/pages/PermissionsPage';

const VALID_FP = 'SHA256:' + 'A'.repeat(43) + '=';
const ROTATED_FP = 'SHA256:' + 'B'.repeat(43) + '=';
const NO_PAD_FP = 'SHA256:' + 'A'.repeat(43);

function makeHostConfig(id: string, name: string, platform: string, filesRoot: string) {
  const stateDir = platform === 'linux' ? '/var/lib/ownmesh/host-agent' : 'C:\\ProgramData\\OwnMesh\\host-agent';
  return {
    listen: '100.64.0.20:22380',
    host_key_path: platform === 'linux' ? `${stateDir}/host_key` : `${stateDir}\\host_key`,
    state_dir: stateDir,
    policy_keys_file: platform === 'linux' ? `${stateDir}/policy-keys.json` : `${stateDir}\\policy-keys.json`,
    internal_origin: 'https://admin.example.test',
    target_id: id,
    target_name: name,
    vnc_backend: 'tcp://127.0.0.1:5900',
    files_root: filesRoot,
    initial_pins: {
      host_policy_keys: [{ kid: 'hp_k0', public: 'A'.repeat(43) }],
      password_ticket_keys: [{ kid: 'pt_k0', public: 'B'.repeat(43) }],
    },
  };
}

describe('DevicesPage simplified drawer, table, and HostSetupDialog', () => {
  it('refreshes the available exit when the server changes during a selection', async () => {
    const backend = createMockBackend({ authenticated: true });
    const fetchImpl: typeof fetch = async (input, init) => {
      if (String(input).endsWith('/dev-laptop/actions') && init?.method === 'POST') {
        backend.state.devices[0]!.can_change_egress = false;
        return Response.json({ code: 'device_state_invalid', title: 'Unavailable', status: 409 }, {
          status: 409, headers: { 'content-type': 'application/problem+json' },
        });
      }
      return backend.fetchImpl(input, init);
    };
    const runtime = createRuntime({ fetchImpl });
    runtime.authStore.setSession({
      authenticated: true,
      csrf: backend.CSRF,
      device: { id: 'admin', name: 'admin' },
      totpRequired: false,
      https: true,
      fresh: true,
      freshUntil: '2099-01-01T00:00:00Z',
      session: { id: 's1', expiresAt: '2099-01-01T01:00:00Z' },
    });
    window.history.replaceState(null, '', '/devices?device=dev-laptop');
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

    try {
      const advanced = await screen.findByTestId('device-advanced-details');
      await user.click(advanced.querySelector('summary')!);
      const details = within(advanced);
      await user.click(await details.findByRole('button', { name: 'Mesh SOCKS5' }));
      await waitFor(() => expect(details.queryByRole('button', { name: 'Mesh SOCKS5' })).toBeNull());
      expect(details.getByText('Hysteria 2')).toBeVisible();
    } finally {
      view.unmount();
      runtime.liveTraffic.stop();
    }
  });

  it('hides Last seen column when no device has a value, guides two-step host setup, links to Permissions, and preserves transport on host key rotation', async () => {
    const actions: Array<{ action: string; transport?: string; ssh_host_fingerprint?: string }> = [];
    const configRequests: Array<{ platform: string | null; filesRoot: string | null; resolve: string | null }> = [];
    const deviceState = {
      id: 'dev_win',
      name: 'win-box',
      kind: 'target',
      platform: 'harmony',
      status: 'active',
      online: true,
      addresses: ['100.64.0.20'],
      presentation: { title: 'Win Box' },
      source_eligible: true,
      target_eligible: true,
      manageable: true,
      transport: 'linux-ssh',
      ssh_fingerprint: NO_PAD_FP + '=',
      target_identity: { device_id: 'dev_win', revision: 0, certificate_id: 'a'.repeat(32) },
    };

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === '/api/v1/devices') {
        return new Response(JSON.stringify({ devices: [deviceState], inventory: { revision: 1, stale: false }, activity: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === '/api/v1/restore/status') {
        return new Response(JSON.stringify({ quarantined: false }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.startsWith('/api/v1/devices/dev_win/host-agent-config')) {
        const parsed = new URL(url, 'https://admin.example.test');
        const platform = parsed.searchParams.get('platform');
        const filesRoot = parsed.searchParams.get('files_root');
        configRequests.push({ platform, filesRoot, resolve: parsed.searchParams.get('resolve_internal') });
        return new Response(JSON.stringify({
          ...makeHostConfig('dev_win', 'win-box', platform ?? 'linux', filesRoot ?? ''),
          ...(platform === 'linux' ? { internal_address: '100.64.0.2' } : {}),
        }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url === '/api/v1/devices/dev_win/actions' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        actions.push(body);
        const nextRev = (deviceState.target_identity.revision ?? 0) + 1;
        deviceState.target_identity = { device_id: 'dev_win', revision: nextRev, certificate_id: 'b'.repeat(32) };
        deviceState.transport = body.transport;
        deviceState.ssh_fingerprint = body.ssh_host_fingerprint;
        return new Response(JSON.stringify({
          ok: true,
          certificate: { revision: nextRev },
          target: { device_id: 'dev_win', transport: body.transport, ssh_host_fingerprint: body.ssh_host_fingerprint },
        }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
    };

    const runtime = createRuntime({ fetchImpl });
    runtime.authStore.setSession({
      authenticated: true,
      csrf: 'csrf-1',
      device: { id: 'admin', name: 'admin' },
      totpRequired: false,
      https: true,
      fresh: true,
      freshUntil: '2099-01-01T00:00:00Z',
      session: { id: 's1', expiresAt: '2099-01-01T01:00:00Z' },
    });
    window.history.replaceState(null, '', '/devices?device=dev_win');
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

    try {
      // Table hides Last seen column when no device has a lastSeen value.
      const table = await screen.findByRole('table', { name: 'Devices' });
      expect(within(table).queryByRole('columnheader', { name: 'Last seen' })).not.toBeInTheDocument();

      const drawer = await screen.findByRole('dialog', { name: 'Win Box' });
      expect(within(drawer).getAllByText('HarmonyOS').length).toBeGreaterThanOrEqual(1);
      expect(within(drawer).getByText('Not set up for remote desktop or file access yet.')).toBeInTheDocument();
      expect(within(drawer).queryByRole('button', { name: 'Replace host key' })).not.toBeInTheDocument();

      // Daily actions precede two independent disclosures. No destructive
      // controls, IDs or addresses should compete with the setup button.
      const advanced = within(drawer).getByTestId('device-advanced-details');
      const management = within(drawer).getByTestId('device-management');
      expect(advanced).not.toHaveAttribute('open');
      expect(management).not.toHaveAttribute('open');
      expect(within(management).getByText('Disable')).not.toBeVisible();
      expect(within(management).getByText('Revoke device')).not.toBeVisible();
      expect(within(advanced).getByText('win-box')).not.toBeVisible();
      expect(within(advanced).getByText('100.64.0.20')).not.toBeVisible();

      // Launch guided two-step HostSetupDialog.
      await user.click(within(drawer).getByRole('button', { name: 'Set up remote access' }));
      const setupDialog = await screen.findByTestId('host-setup-dialog');
      expect(within(setupDialog).getByTestId('host-setup-step')).toHaveTextContent('Step 1 of 2');
      // An example path should never implicitly publish a folder on the host.
      const newFolder = within(setupDialog).getByRole('textbox', { name: /Shared folder/ });
      expect(newFolder).toHaveValue('');
      expect(newFolder).toHaveAttribute('placeholder', '/home/user/OwnMesh');
      expect(within(setupDialog).getByTestId('host-config-download')).toBeDisabled();
      await user.type(newFolder, '/home/user/shared');
      await user.click(within(setupDialog).getByTestId('host-config-download'));
      await waitFor(() => expect(configRequests).toEqual([{ platform: 'linux', filesRoot: '/home/user/shared', resolve: '1' }]));
      await user.click(await within(setupDialog).findByRole('button', { name: 'Copy JSON' }));
      expect(JSON.parse(await navigator.clipboard.readText())).toMatchObject({
        target_id: 'dev_win', files_root: '/home/user/shared', internal_address: '100.64.0.2',
      });

      // Advance to Step 2 and validate fingerprint format before submitting.
      await user.click(within(setupDialog).getByTestId('host-setup-next'));
      expect(within(setupDialog).getByTestId('host-setup-step')).toHaveTextContent('Step 2 of 2');
      expect(within(setupDialog).getByTestId('host-launcher-cmd')).toHaveTextContent('./start-ownmesh');
      await user.click(within(setupDialog).getByRole('checkbox', { name: /clipboard/ }));
      expect(within(setupDialog).getByTestId('host-launcher-cmd')).toHaveTextContent('./start-ownmesh -clipboard');
      // Defaulted to Linux because existing transport was linux-ssh on non-windows/linux platform.
      expect(within(setupDialog).getByTestId('host-fingerprint-cmd')).toHaveTextContent(
        'ownmesh-host-agent -config /etc/ownmesh/host-agent.json -print-fingerprint',
      );

      const fpInput = within(setupDialog).getByLabelText(/Computer SSH fingerprint/);
      await user.type(fpInput, NO_PAD_FP);
      await user.click(within(setupDialog).getByTestId('host-form-submit'));
      expect(within(setupDialog).getByText('Enter a fingerprint in the form SHA256:<base64>.')).toBeInTheDocument();
      expect(actions).toHaveLength(0);

      await user.clear(fpInput);
      await user.type(fpInput, 'ssh_host_fingerprint=' + VALID_FP);
      await user.click(within(setupDialog).getByTestId('host-form-submit'));
      await waitFor(() => expect(actions).toHaveLength(1));
      expect(actions[0]).toEqual({
        action: 'enroll-target',
        transport: 'linux-ssh',
        ssh_host_fingerprint: VALID_FP,
      });

      // After enrollment, dialog shows a direct link to Permissions for this target.
      const permLink = await within(setupDialog).findByTestId('host-setup-permissions-link');
      expect(permLink).toHaveAttribute('href', '/permissions?target=win-box');
      expect(within(setupDialog).getByText(/Press Enter in the launcher window/)).toBeVisible();
      await user.click(within(setupDialog).getByText('Manual system installation'));
      const start = within(setupDialog).getByTestId('host-start-cmd');
      expect(start.textContent).toMatch(/ -clipboard$/);
      await user.click(within(setupDialog).getByRole('checkbox', { name: /clipboard/ }));
      expect(start.textContent).toBe('/usr/local/bin/ownmesh-host-agent -config /etc/ownmesh/host-agent.json');
      await user.click(within(setupDialog).getByRole('button', { name: 'Done' }));
      await waitFor(() => expect(screen.queryByTestId('host-setup-dialog')).not.toBeInTheDocument());

      // Routine permissions stay visible. Configuration and key management require deliberate expansion.
      await waitFor(() => expect(within(drawer).getByTestId('device-host-status')).toHaveTextContent('Remote access is set up.'));
      expect(within(drawer).getByRole('link', { name: 'Permissions' })).toBeVisible();
      expect(within(drawer).getByText('Replace host key')).not.toBeVisible();
      expect(within(drawer).getByText('Download host config')).not.toBeVisible();
      await user.click(within(advanced).getByText('Advanced'));
      await user.click(within(drawer).getByRole('button', { name: 'Download host config' }));
      const configDialog = await screen.findByTestId('host-setup-dialog');
      // The control plane has no copy of the host's existing files_root.
      const folder = within(configDialog).getByRole('textbox', { name: /Shared folder/ });
      const download = within(configDialog).getByTestId('host-config-download');
      expect(folder).toHaveValue('');
      expect(download).toBeDisabled();
      await user.type(folder, '/srv/shared');
      await user.click(within(configDialog).getByRole('radio', { name: 'Windows' }));
      expect(folder).toHaveValue('');
      expect(folder).toHaveAttribute('placeholder', 'D:\\Share\\OwnMesh');
      expect(within(configDialog).getByText(/double-click Start-OwnMesh.cmd/)).toBeVisible();
      expect(download).toBeDisabled();
      expect(configRequests).toHaveLength(1);
      await user.type(folder, 'D:\\ProjectShare');
      await user.click(download);
      await waitFor(() => expect(configRequests[1]).toEqual({ platform: 'windows', filesRoot: 'D:\\ProjectShare', resolve: '1' }));
      await user.click(await within(configDialog).findByRole('button', { name: 'Copy JSON' }));
      expect(JSON.parse(await navigator.clipboard.readText())).not.toHaveProperty('internal_address');
      expect(within(configDialog).getByTestId('host-start-cmd').textContent).toBe(
        "& 'C:\\Program Files\\OwnMesh\\host-agent\\host-agent.exe' -config 'C:\\ProgramData\\OwnMesh\\host-agent.json'",
      );
      await user.click(within(configDialog).getByRole('checkbox', { name: /clipboard/ }));
      expect(within(configDialog).getByTestId('host-launcher-cmd')).toHaveTextContent('.\\Start-OwnMesh.cmd -clipboard');
      expect(within(configDialog).getByTestId('host-fingerprint-cmd')).toHaveTextContent('-print-fingerprint');
      await user.click(within(configDialog).getByRole('button', { name: 'Done' }));
      await waitFor(() => expect(screen.queryByTestId('host-setup-dialog')).not.toBeInTheDocument());
      expect(within(drawer).getByRole('button', { name: 'Replace host key' })).toBeInTheDocument();

      // Rotate host key preserves existing transport ('linux-ssh') without asking the user to pick transport.
      await user.click(within(drawer).getByRole('button', { name: 'Replace host key' }));
      const rotateDialog = await screen.findByTestId('host-setup-dialog');
      const rotateInput = within(rotateDialog).getByLabelText(/Computer SSH fingerprint/);
      await user.type(rotateInput, ROTATED_FP);
      await user.click(within(rotateDialog).getByTestId('host-form-submit'));
      await waitFor(() => expect(actions).toHaveLength(2));
      expect(actions[1]).toEqual({
        action: 'rotate-host-key',
        transport: 'linux-ssh',
        ssh_host_fingerprint: ROTATED_FP,
      });
    } finally {
      view.unmount();
      runtime.liveTraffic.stop();
    }
  });

  it('leaves the clipboard untouched when the browser cannot start a download', async () => {
    userEvent.setup();
    await navigator.clipboard.writeText('current text');
    const origCreate = URL.createObjectURL;
    Object.defineProperty(URL, 'createObjectURL', { value: undefined, configurable: true });
    try {
      expect(downloadJsonFile('setup.json', { value: 'sample' })).toBe(false);
      expect(await navigator.clipboard.readText()).toBe('current text');
    } finally {
      Object.defineProperty(URL, 'createObjectURL', { value: origCreate, configurable: true });
    }
  });

  it('fills remote control, clipboard, and read/write files in PermissionsPage via the personal quick-grant preset', async () => {
    const savedCalls: Array<{ method: string; url: string; body: unknown }> = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url === '/api/v1/devices') {
        return new Response(JSON.stringify({
          devices: [
            { id: 'd1', name: 'my-phone', kind: 'client', platform: 'android', status: 'active', online: true, addresses: ['100.64.0.10'], source_eligible: true, target_eligible: false },
            { id: 'd2', name: 'work-pc', kind: 'target', platform: 'windows', status: 'active', online: true, addresses: ['100.64.0.20'], source_eligible: true, target_eligible: true, target_identity: { device_id: 'd2', revision: 1 } },
          ],
          inventory: { revision: 1, stale: false },
          activity: [],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url === '/api/v1/access') {
        return new Response(JSON.stringify({ policy_revision: 1, rules: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url === '/api/v1/restore/status') {
        return new Response(JSON.stringify({ quarantined: false }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url.startsWith('/api/v1/access/rules/') && init?.method === 'PUT') {
        savedCalls.push({ method: 'PUT', url, body: JSON.parse(String(init.body)) });
        return new Response(JSON.stringify({ ok: true, policy_revision: 2 }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
    };

    const runtime = createRuntime({ fetchImpl });
    runtime.authStore.setSession({
      authenticated: true,
      csrf: 'csrf-1',
      device: { id: 'admin', name: 'admin' },
      totpRequired: false,
      https: true,
      fresh: true,
      freshUntil: '2099-01-01T00:00:00Z',
      session: { id: 's1', expiresAt: '2099-01-01T01:00:00Z' },
    });
    window.history.replaceState(null, '', '/permissions?source=my-phone&target=work-pc');
    const user = userEvent.setup();
    const view = render(
      <I18nProvider initialLocale="en">
        <RuntimeProvider runtime={runtime}>
          <RouterProvider>
            <PermissionsPage />
          </RouterProvider>
        </RuntimeProvider>
      </I18nProvider>,
    );

    try {
      const quickBtn = await screen.findByTestId('perm-quick-control');
      await user.click(quickBtn);
      // Clicking the quick-grant preset only updates the draft — nothing is saved yet.
      expect(savedCalls).toHaveLength(0);
      expect(screen.getByRole('radio', { name: 'Can control' })).toHaveAttribute('aria-checked', 'true');
      expect(screen.getByRole('radio', { name: 'Read and write' })).toHaveAttribute('aria-checked', 'true');
      expect(screen.getByRole('checkbox', { name: 'Clipboard sharing' })).toBeChecked();
      expect(quickBtn).toBeDisabled();

      // User can still adjust an option before saving.
      await user.click(screen.getByRole('radio', { name: 'Read only' }));
      expect(quickBtn).toBeEnabled();
      await user.click(screen.getByTestId('perm-save'));
      await waitFor(() => expect(savedCalls).toHaveLength(1));
      expect(savedCalls[0]).toEqual({
        method: 'PUT',
        url: '/api/v1/access/rules/my-phone/work-pc',
        body: { remote: 'control', files: 'read', clipboard: true },
      });
    } finally {
      view.unmount();
      runtime.liveTraffic.stop();
      vi.restoreAllMocks();
    }
  });

  function openPermissions(query: string) {
    const fetchImpl: typeof fetch = async (input) => {
      const url = String(input);
      if (url === '/api/v1/devices') {
        return new Response(JSON.stringify({
          devices: [
            { id: 'd1', name: 'alpha-host', kind: 'target', platform: 'windows', status: 'active', online: true, addresses: ['100.64.0.10'], source_eligible: true, target_eligible: true, target_identity: { device_id: 'd1', revision: 1 } },
            { id: 'd3', name: 'alpha-tablet', kind: 'client', status: 'active', source_eligible: true, target_eligible: false },
            { id: 'd2', name: 'beta-phone', kind: 'client', platform: 'android', status: 'active', online: true, addresses: ['100.64.0.20'], source_eligible: true, target_eligible: false },
          ],
          inventory: { revision: 1, stale: false },
          activity: [],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url === '/api/v1/access') {
        return new Response(JSON.stringify({ policy_revision: 1, rules: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url === '/api/v1/restore/status') {
        return new Response(JSON.stringify({ quarantined: false }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
    };

    const runtime = createRuntime({ fetchImpl });
    runtime.authStore.setSession({
      authenticated: true,
      csrf: 'csrf-1',
      device: { id: 'd2', name: 'beta-phone' },
      totpRequired: false,
      https: true,
      fresh: true,
      freshUntil: '2099-01-01T00:00:00Z',
      session: { id: 's1', expiresAt: '2099-01-01T01:00:00Z' },
    });
    window.history.replaceState(null, '', '/permissions?' + query);
    const view = render(
      <I18nProvider initialLocale="en">
        <RuntimeProvider runtime={runtime}>
          <RouterProvider>
            <PermissionsPage />
          </RouterProvider>
        </RuntimeProvider>
      </I18nProvider>,
    );

    return () => {
      view.unmount();
      runtime.liveTraffic.stop();
    };
  }

  it('keeps the requested host and prefers the signed-in phone over another eligible device', async () => {
    const close = openPermissions('target=alpha-host');
    try {
      await waitFor(() => {
        const params = new URLSearchParams(window.location.search);
        expect(params.get('source')).toBe('beta-phone');
        expect(params.get('target')).toBe('alpha-host');
      });
      expect(screen.getByText('beta-phone → alpha-host')).toBeInTheDocument();
      await userEvent.selectOptions(screen.getAllByRole('combobox')[0], 'alpha-tablet');
      expect(await screen.findByText('alpha-tablet → alpha-host')).toBeInTheDocument();
    } finally {
      close();
    }
  });

  it.each(['target=alpha-tablet', 'source=removed&target=alpha-host'])(
    'never redirects a stale or ineligible device link to another pair (%s)',
    async (query) => {
      const close = openPermissions(query);
      try {
        expect(await screen.findByText('The selected device is unavailable for this permission.')).toBeInTheDocument();
        expect(window.location.search).toBe('?' + query);
        expect(screen.queryByTestId('perm-quick-control')).not.toBeInTheDocument();
        expect(screen.queryByTestId('perm-save')).not.toBeInTheDocument();
      } finally {
        close();
      }
    },
  );
});
