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
    const runtime = createRuntime({
      fetchImpl: async (path, init) => {
        if (!String(path).startsWith('/api/v1/')) throw new Error('Unexpected fixture origin');
        const headers = new Headers(init?.headers);
        headers.set('Origin', 'https://admin.example.test');
        if (cookie) headers.set('Cookie', cookie);
        const response = await fetch(origin + path, { ...init, headers });
        const session = response.headers.get('set-cookie');
        if (session) cookie = session.split(';')[0];
        if (path === '/api/v1/traffic/stream' && response.ok) streamOpen = true;
        return response;
      },
    });
    runtime.authStore.setSession(await runtime.api.session.login({ password }));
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
