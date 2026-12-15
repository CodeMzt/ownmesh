/// <reference types="node" />
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { render, screen, waitFor } from '@testing-library/react';
import { expect, it } from 'vitest';
import { createRuntime, RuntimeProvider } from '@/app/providers/runtime';
import { RouterProvider } from '@/app/router';
import { I18nProvider } from '@/i18n';
import TrafficPage from '@/pages/TrafficPage';

const python = process.env.OWNMESH_CONTROL_PYTHON;

it.skipIf(!python)('renders empty, then live SSE and observed traffic from the control plane', async () => {
  const server = spawn(python!, ['-B', 'scripts/traffic-fixture.py'], {
    stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true,
  });
  const closed = once(server, 'close');
  const password = crypto.randomUUID();
  server.stdin.write(password + '\n');
  const lines = createInterface({ input: server.stdout });
  try {
    let origin = '';
    for await (const line of lines) {
      const match = /^ready (\d+)$/.exec(line);
      if (match) {
        origin = `http://127.0.0.1:${match[1]}`;
        break;
      }
    }
    if (!origin) throw new Error('Control-plane fixture did not start');
    let cookie = '';
    let streamOpen = false;
    let replayCount = 0;
    let dropNextActionResponse = false;
    const runtime = createRuntime({
      fetchImpl: async (path, init) => {
        if (!String(path).startsWith('/api/v1/')) throw new Error('Unexpected fixture origin');
        const headers = new Headers(init?.headers);
        headers.set('Origin', 'https://admin.example.test');
        if (cookie) headers.set('Cookie', cookie);
        const response = await fetch(origin + path, { ...init, headers });
        if (response.headers.get('Idempotent-Replayed') === 'true') replayCount++;
        if (dropNextActionResponse && String(path).endsWith('/actions')) {
          dropNextActionResponse = false;
          await response.text();
          return new Response(null, { status: 204 });
        }
        const session = response.headers.get('set-cookie');
        if (session) cookie = session.split(';')[0];
        if (path === '/api/v1/traffic/stream' && response.ok) streamOpen = true;
        return response;
      },
    });
    runtime.authStore.setSession(await runtime.api.session.login({ password }));
    // Exercise real HTTP headers and the browser adapter on the same private
    // fixture. Never print or compare entire enrollment responses.
    const devices = runtime.api.devices;
    const draft = { name: 'tablet', kind: 'client' as const, platform: 'android' };
    const created = await devices.create(draft, 'wire-create');
    expect((await devices.create(draft, 'wire-create')).id).toBe(created.id);
    let conflict = false;
    try {
      await devices.create({ ...draft, name: 'other' }, 'wire-create');
    } catch (error) {
      conflict = (error as { code?: string }).code === 'idempotency_conflict';
    }
    expect(conflict).toBe(true);
    expect(Boolean((await devices.action(created.id, { action: 'enroll' }, 'wire-enroll')).bundle)).toBe(true);
    const replay = await devices.action(created.id, { action: 'enroll' }, 'wire-enroll');
    expect(replay.replaySecretOmitted).toBe(true);
    expect(replay.bundle === null).toBe(true);
    const rotate = () => devices.action('phone-a', { action: 'rotate-token' }, 'wire-rotate');
    expect(Boolean((await rotate()).bundle)).toBe(true);
    expect((await rotate()).replaySecretOmitted).toBe(true);
    expect((await devices.remove(created.id, 'wire-remove')).status).toBe('revoked');
    expect((await devices.remove(created.id, 'wire-remove')).status).toBe('revoked');
    const emptyDevice = await devices.create({ name: 'empty-tablet', kind: 'client', platform: 'android' }, 'wire-empty-create');
    dropNextActionResponse = true;
    await expect(devices.action(emptyDevice.id, { action: 'enroll' }, 'wire-empty-enroll'))
      .rejects.toMatchObject({ code: 'invalid_response' });
    const emptyReplay = await devices.action(emptyDevice.id, { action: 'enroll' }, 'wire-empty-enroll');
    expect(emptyReplay.replaySecretOmitted).toBe(true);
    expect(emptyReplay.bundle).toBeNull();
    expect(replayCount).toBe(5);
    const view = render(
      <I18nProvider initialLocale="en">
        <RuntimeProvider runtime={runtime}>
          <RouterProvider><TrafficPage /></RouterProvider>
        </RuntimeProvider>
      </I18nProvider>,
    );
    try {
      await screen.findByText('No traffic recorded yet');
      await waitFor(() => expect(streamOpen).toBe(true));
      await waitFor(() => expect(runtime.liveTraffic.getState().errorCode).toBe('traffic_unavailable'));
      expect(screen.getByTestId('traffic-live-download')).toHaveTextContent('—');
      server.stdin.write('sample\n');
      await waitFor(() => expect(runtime.liveTraffic.getState().source).toBe('sse'));
      await waitFor(() => expect(screen.getByTestId('traffic-live-download')).toHaveTextContent('4 KB/s'));
      expect(screen.getByTestId('traffic-live-upload')).toHaveTextContent('1 KB/s');
      await waitFor(() => expect(screen.getByTestId('traffic-total-download')).toHaveTextContent('8 KB'));
      expect(screen.getByTestId('traffic-total-upload')).toHaveTextContent('2 KB');
      const overview = await runtime.api.overview.get();
      expect(overview.traffic).toMatchObject({ available: true, range: '5m', uploadBytes: 2048, downloadBytes: 8192 });
      const history = await runtime.api.traffic.history({ range: '5m', device: 'phone-a', source: 'hy2' });
      expect(history.points.some((p) => p.gap && p.downloadBps === null)).toBe(true);
      expect(history.points.find((p) => !p.gap)?.uploadBps).toBe(1024);
      // Revoke the session without calling the Web sign-out handler. The live
      // server must close this stream and tell the UI to drop its credentials.
      await runtime.api.session.logout();
      server.stdin.write('wake\n');
      await waitFor(() => expect(runtime.authStore.getState().status).toBe('anonymous'));
      expect(runtime.authStore.getState().csrf).toBeNull();
      expect(runtime.liveTraffic.getState()).toMatchObject({ source: 'idle', current: null });
    } finally {
      view.unmount();
    }
  } finally {
    lines.close();
    server.stdin.end();
    const [code] = await closed;
    expect(code).toBe(0);
  }
}, 30000);
