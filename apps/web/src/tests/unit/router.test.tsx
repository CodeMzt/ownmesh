import { render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { createRuntime, RuntimeProvider } from '@/app/providers/runtime';
import App from '@/app/App';
import { Suspense } from 'react';
import { preloadRoute, routeElement, safeReturnTo } from '@/app/router';

vi.mock('@/pages/OverviewPage', () => ({ default: () => <h1>overview-page</h1> }));
vi.mock('@/pages/NotFoundPage', () => ({ default: () => <h1>not-found-page</h1> }));
vi.mock('@/pages/LoginPage', () => ({ default: () => <h1>login-page</h1> }));

function mount(path: string, authenticated: boolean) {
  window.history.replaceState(null, '', path);
  const fetchImpl: typeof fetch = async (input) => {
    if (String(input) === '/api/v1/session') {
      return new Response(
        JSON.stringify(
          authenticated
            ? { authenticated: true, csrf: 'c', device: { id: 'd1', name: 'pc' }, totp_required: false, https: true, fresh: false }
            : { authenticated: false, totp_required: false, https: true },
        ),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const runtime = createRuntime({ fetchImpl });
  const view = render(
    <I18nProvider initialLocale="en">
      <ThemeProvider>
        <RuntimeProvider runtime={runtime}>
          <App />
        </RuntimeProvider>
      </ThemeProvider>
    </I18nProvider>,
  );
  return () => {
    view.unmount();
    runtime.liveTraffic.stop();
  };
}

describe('root and index.html routing', () => {
  it('renders a preloaded page without a skeleton even on the first visit', async () => {
    await preloadRoute('/overview');
    const page = render(<Suspense fallback="loading">{routeElement('/overview')}</Suspense>);
    expect(screen.getByText('overview-page')).toBeInTheDocument();
    page.unmount();
  });

  it('maps /, /index.html, and /login to /overview in safeReturnTo while keeping safe targets', () => {
    expect(safeReturnTo('/')).toBe('/overview');
    expect(safeReturnTo('/index.html')).toBe('/overview');
    expect(safeReturnTo('/index.html?x=1')).toBe('/overview');
    expect(safeReturnTo('/login')).toBe('/overview');
    expect(safeReturnTo('/devices?q=box')).toBe('/devices?q=box');
    expect(safeReturnTo('//evil.example')).toBe('/overview');
  });

  it.each(['/', '/index.html'])('redirects authenticated %s to /overview', async (path) => {
    const unmount = mount(path, true);
    try {
      expect(await screen.findByText('overview-page')).toBeInTheDocument();
      expect(window.location.pathname).toBe('/overview');
    } finally {
      unmount();
    }
  });

  it('redirects unauthenticated /index.html to /login?returnTo=%2Foverview and preserves 404', async () => {
    let unmount = mount('/index.html', false);
    try {
      expect(await screen.findByText('login-page')).toBeInTheDocument();
      await waitFor(() => expect(window.location.search).toBe('?returnTo=%2Foverview'));
    } finally {
      unmount();
    }
    unmount = mount('/no-such-page', true);
    try {
      expect(await screen.findByText('not-found-page')).toBeInTheDocument();
    } finally {
      unmount();
    }
  });
});
