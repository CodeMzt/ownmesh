// @vitest-environment jsdom
// @vitest-environment-options {"url":"http://console.example.test:8443/routes?source=1#start"}

// jsdom cannot start its Vitest environment at tauri://localhost (opaque origin blocks
// localStorage/History); tauri-origin URL resolution is covered by the pure function
// tests above, while RouterProvider/Link/Redirect/preload integration runs here.

import { useEffect } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  Link,
  RouterProvider,
  preloadRoute,
  resolveInternalLocation,
  safeReturnTo,
  useRouter,
} from './router';

const lazyPages = vi.hoisted(() => ({
  devices: vi.fn(() => ({ default: () => null })),
  traffic: vi.fn(() => ({ default: () => null })),
}));

vi.mock('@/pages/DevicesPage', () => lazyPages.devices());
vi.mock('@/pages/TrafficPage', () => lazyPages.traffic());

const TAURI_BASE = 'tauri://localhost/routes?source=1#start';

function Probe() {
  const { location } = useRouter();
  return (
    <div data-testid="location">
      {location.pathname}|{location.search}|{location.hash}
    </div>
  );
}

function Redirect({ to, replace = true }: { to: string; replace?: boolean }) {
  const { navigate } = useRouter();
  useEffect(() => {
    navigate(to, { replace });
  }, [navigate, replace, to]);
  return null;
}

function BaseNavigation() {
  const { navigate } = useRouter();
  const targets = [
    'https://evil.example/remote',
    '//evil.example/remote',
    '/\\evil.example/remote',
    '/a/..//evil',
    '/foo\nbar',
    'javascript:alert(1)',
  ];
  return (
    <>
      <Probe />
      {targets.map((to, index) => (
        <button key={index} data-testid={`goto-${index}`} type="button" onClick={() => navigate(to)}>
          goto {index}
        </button>
      ))}
    </>
  );
}

describe('resolveInternalLocation', () => {
  it('accepts internal navigation when tauri location.origin is null', () => {
    expect(new URL(TAURI_BASE).origin).toBe('null');
    expect(resolveInternalLocation('/remote', TAURI_BASE)).toEqual({
      pathname: '/remote',
      search: '',
      hash: '',
    });
    expect(resolveInternalLocation('/devices?device=a&tab=2#section', TAURI_BASE)).toEqual({
      pathname: '/devices',
      search: '?device=a&tab=2',
      hash: '#section',
    });
    expect(resolveInternalLocation('/devices/', TAURI_BASE)).toEqual({
      pathname: '/devices',
      search: '',
      hash: '',
    });
    expect(resolveInternalLocation('#tab', TAURI_BASE)).toEqual({
      pathname: '/routes',
      search: '?source=1',
      hash: '#tab',
    });
    expect(resolveInternalLocation('?tab=2', TAURI_BASE)).toEqual({
      pathname: '/routes',
      search: '?tab=2',
      hash: '',
    });
    expect(resolveInternalLocation('tauri://localhost/remote?x=1#h', TAURI_BASE)).toEqual({
      pathname: '/remote',
      search: '?x=1',
      hash: '#h',
    });
    expect(resolveInternalLocation('/remote?next=https://evil.example/x#//keep', TAURI_BASE)).toEqual({
      pathname: '/remote',
      search: '?next=https://evil.example/x',
      hash: '#//keep',
    });
  });

  it('requires the same protocol, hostname and port without credentials', () => {
    const web = 'https://console.example.test:8443/current?x=1#h';
    expect(resolveInternalLocation('/devices?x=1#h', web)).toEqual({
      pathname: '/devices',
      search: '?x=1',
      hash: '#h',
    });
    expect(resolveInternalLocation('https://console.example.test:8443/devices', web)).toEqual({
      pathname: '/devices',
      search: '',
      hash: '',
    });
    for (const target of [
      'http://console.example.test:8443/devices',
      'https://console.example.test/devices',
      'https://console.example.test:8444/devices',
      'https://evil.example/devices',
      'https://user:pass@console.example.test:8443/devices',
      'https://@console.example.test:8443/devices',
      'tauri://localhost/remote',
      'javascript:alert(1)',
      'data:text/html,hi',
    ]) {
      expect(resolveInternalLocation(target, web), target).toBeNull();
    }
    expect(resolveInternalLocation('/remote', 'not a url')).toBeNull();
  });

  it('rejects backslashes, control characters, protocol-relative and normalized double-slash targets', () => {
    for (const target of [
      '//evil.example/x',
      '//localhost/remote',
      '/\\evil.example/x',
      '/foo\\bar',
      '/foo\nbar',
      '/foo\r\nbar',
      '/foo\tbar',
      '/foo\u0000bar',
      '/a/..//evil',
      '/%2e%2e//evil',
      '/foo/../../..//evil',
      '/.//evil',
      'tauri://evil.example/remote',
      'tauri://localhost:1234/remote',
      'tauri://user:pass@localhost/remote',
      'tauri://@localhost/remote',
    ]) {
      expect(resolveInternalLocation(target, TAURI_BASE), target).toBeNull();
    }
  });
});

describe('safeReturnTo', () => {
  it('keeps legal internal query and hash routes', () => {
    expect(safeReturnTo('/devices?device=dev-1#details')).toBe('/devices?device=dev-1#details');
    expect(safeReturnTo('/settings#security')).toBe('/settings#security');
    expect(safeReturnTo('/devices/')).toBe('/devices/');
    expect(safeReturnTo('/overview')).toBe('/overview');
  });

  it('rejects login loops, external URLs and unsafe normalized paths', () => {
    for (const candidate of [
      null,
      undefined,
      '',
      '/login',
      '/login?returnTo=%2Fdevices',
      '/login/',
      '/devices/../login',
      'https://evil.example/x',
      '//evil.example/x',
      '/\\evil.example/x',
      '/foo\\bar',
      '/foo\nbar',
      '/foo?x=\t',
      '/foo#x\r',
      '/a/..//evil',
      '/%2e%2e//evil',
      'javascript:alert(1)',
      'relative/path',
    ]) {
      expect(safeReturnTo(candidate), String(candidate)).toBe('/overview');
    }
  });
});

describe('RouterProvider and Link integration', () => {
  beforeEach(() => {
    vi.spyOn(window.history, 'pushState').mockImplementation(() => undefined);
    vi.spyOn(window.history, 'replaceState').mockImplementation(() => undefined);
  });

  it('uses the test document origin and initial route', () => {
    expect(window.location.href).toBe('http://console.example.test:8443/routes?source=1#start');
  });

  it('navigates Links and router navigate calls while preserving query and hash', () => {
    const pushState = vi.mocked(window.history.pushState);
    render(
      <RouterProvider>
        <Probe />
        <Link to="/devices?device=a&tab=2#section">Devices</Link>
      </RouterProvider>,
    );
    expect(screen.getByTestId('location')).toHaveTextContent('/routes|?source=1|#start');
    const link = screen.getByRole('link', { name: 'Devices' });
    expect(link).toHaveAttribute('href', '/devices?device=a&tab=2#section');
    fireEvent.click(link);
    expect(pushState).toHaveBeenCalledWith(null, '', '/devices?device=a&tab=2#section');
    expect(screen.getByTestId('location')).toHaveTextContent('/devices|?device=a&tab=2|#section');
  });

  it('supports redirects via replaceState with query and hash', () => {
    const replaceState = vi.mocked(window.history.replaceState);
    render(
      <RouterProvider>
        <Probe />
        <Redirect to="/login?returnTo=%2Fremote#form" />
      </RouterProvider>,
    );
    expect(replaceState).toHaveBeenCalledWith(null, '', '/login?returnTo=%2Fremote#form');
    expect(screen.getByTestId('location')).toHaveTextContent('/login|?returnTo=%2Fremote|#form');
  });

  it('keeps in-memory routing when the WebView rejects history updates', () => {
    vi.mocked(window.history.pushState).mockImplementation(() => {
      throw new DOMException('history rejected', 'SecurityError');
    });
    render(
      <RouterProvider>
        <Probe />
        <Link to="/remote#tab">Remote</Link>
      </RouterProvider>,
    );
    fireEvent.click(screen.getByRole('link', { name: 'Remote' }));
    expect(screen.getByTestId('location')).toHaveTextContent('/remote||#tab');
  });

  it('rejects external and unsafe navigate targets without changing history or route state', () => {
    const pushState = vi.mocked(window.history.pushState);
    render(
      <RouterProvider>
        <BaseNavigation />
      </RouterProvider>,
    );
    for (let index = 0; index < 6; index += 1) {
      fireEvent.click(screen.getByTestId(`goto-${index}`));
    }
    expect(pushState).not.toHaveBeenCalled();
    expect(screen.getByTestId('location')).toHaveTextContent('/routes|?source=1|#start');
  });

  it('preloads legal route chunks with query and hash and ignores unsafe or external targets', async () => {
    preloadRoute('https://evil.example/devices');
    preloadRoute('//evil.example/devices');
    preloadRoute('/a/..//devices');
    expect(lazyPages.devices).not.toHaveBeenCalled();

    preloadRoute('/devices?device=a#tab');
    await waitFor(() => expect(lazyPages.devices).toHaveBeenCalledTimes(1));
  });

  it('lazy-preloads the target route on Link hover', async () => {
    render(
      <RouterProvider>
        <Link to="/traffic?range=5m#live">Traffic</Link>
      </RouterProvider>,
    );
    fireEvent.pointerEnter(screen.getByRole('link', { name: 'Traffic' }));
    await waitFor(() => expect(lazyPages.traffic).toHaveBeenCalledTimes(1));
  });
});
