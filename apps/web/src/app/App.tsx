import { Component, lazy, Suspense, useEffect, useState, type ErrorInfo, type ReactNode } from 'react';
import { isAbortError, isApiError } from '@/api/errors';
import { BrandMark } from '@/components/Brand';
import { Notice } from '@/components/ui/Alert';
import { Button } from '@/components/ui/Button';
import { ErrorState } from '@/components/ui/States';
import { Skeleton, SkeletonRows } from '@/components/ui/Skeleton';
import { useT } from '@/i18n';
import { AppShell } from '@/app/layout/AppShell';
import { useAuthState, useAuthStoreInstance, useRuntime } from '@/app/providers/runtime';
import { RouterProvider, safeReturnTo, useRouter } from '@/app/router';

// Route-level code splitting: every page is a lazy chunk; remote/files are never loaded on Web.
const LoginPage = lazy(() => import('@/pages/LoginPage'));
const OverviewPage = lazy(() => import('@/pages/OverviewPage'));
const DevicesPage = lazy(() => import('@/pages/DevicesPage'));
const PermissionsPage = lazy(() => import('@/pages/PermissionsPage'));
const TrafficPage = lazy(() => import('@/pages/TrafficPage'));
const SecurityPage = lazy(() => import('@/pages/SecurityPage'));
const SettingsPage = lazy(() => import('@/pages/SettingsPage'));
const OnboardingPage = lazy(() => import('@/pages/OnboardingPage'));
const NotFoundPage = lazy(() => import('@/pages/NotFoundPage'));
const DesktopOnlyPage = lazy(() => import('@/pages/DesktopOnlyPage'));

function Redirect({ to, replace = true }: { to: string; replace?: boolean }) {
  const { navigate } = useRouter();
  useEffect(() => {
    navigate(to, { replace });
  }, [to, replace, navigate]);
  return null;
}

function BootSplash() {
  const t = useT();
  return (
    <div className="om-boot" aria-busy="true" aria-live="polite">
      <BrandMark size={44} className="om-boot__mark" />
      <p className="om-boot__text">{t('common.loadingNetwork')}</p>
      <Skeleton className="om-skel--line om-skel--w40" />
    </div>
  );
}

function RouteFallback() {
  const t = useT();
  return (
    <div className="om-routefallback" aria-busy="true" aria-live="polite">
      <span className="om-sr-only">{t('common.loading')}</span>
      <Skeleton className="om-skel--title" />
      <Skeleton className="om-skel--line om-skel--w60" />
      <div className="om-routefallback__cards">
        <Skeleton className="om-skel--card" />
        <Skeleton className="om-skel--card" />
      </div>
      <SkeletonRows rows={3} />
    </div>
  );
}

class RouteErrorBoundary extends Component<{ children: ReactNode; fallback: (reset: () => void) => ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // Redacted diagnostics: error name + component stack only, never payloads or tokens.
    console.error('[ownmesh] render error:', error.name, info.componentStack?.slice(0, 240));
  }

  render(): ReactNode {
    if (this.state.failed) return this.props.fallback(() => this.setState({ failed: false }));
    return this.props.children;
  }
}

function BoundaryFallback({ reset }: { reset: () => void }) {
  const t = useT();
  return (
    <div className="om-boundary" role="alert">
      <Notice tone="danger" title={t('errors.generic')}>
        {t('errors.generic')}
      </Notice>
      <div className="om-boundary__actions">
        <Button
          icon="refresh"
          onClick={() => {
            reset();
            window.location.reload();
          }}
        >
          {t('common.retry')}
        </Button>
      </div>
    </div>
  );
}

function renderRoute(pathname: string): ReactNode {
  switch (pathname) {
    case '/overview':
      return <OverviewPage />;
    case '/devices':
      return <DevicesPage />;
    case '/permissions':
      return <PermissionsPage />;
    case '/traffic':
      return <TrafficPage />;
    case '/security':
      return <SecurityPage />;
    case '/settings':
      return <SettingsPage />;
    case '/onboarding':
      return <OnboardingPage />;
    default:
      if (pathname === '/remote' || pathname.startsWith('/remote/') || pathname === '/files' || pathname.startsWith('/files/')) {
        return <DesktopOnlyPage />;
      }
      return <NotFoundPage />;
  }
}

function AppContent() {
  const { location } = useRouter();
  const { api } = useRuntime();
  const t = useT();
  const authStore = useAuthStoreInstance();
  const auth = useAuthState();
  const [bootPhase, setBootPhase] = useState<'loading' | 'ready' | 'error'>('loading');
  const [bootError, setBootError] = useState<unknown>(null);
  const [bootNonce, setBootNonce] = useState(0);

  // Session bootstrap: GET /api/v1/session drives the auth store (08 §3, §4.4).
  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setBootPhase('loading');
    api.session
      .get(controller.signal)
      .then((session) => {
        if (cancelled) return;
        authStore.setSession(session);
        setBootPhase('ready');
      })
      .catch((error: unknown) => {
        if (cancelled || isAbortError(error)) return;
        if (isApiError(error) && (error.status === 401 || error.code === 'restore_quarantined')) {
          // Restore quarantine blocks session creation; the login page explains the banner.
          authStore.setSession({
            authenticated: false,
            csrf: null,
            device: null,
            totpRequired: false,
            https: window.location.protocol === 'https:',
            fresh: false,
            freshUntil: null,
            session: null,
          });
          setBootPhase('ready');
          return;
        }
        setBootError(error);
        setBootPhase('error');
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [api, authStore, bootNonce]);

  const pathname = location.pathname;
  const authenticated = auth.status === 'authenticated' && auth.session?.authenticated === true;

  // Move focus to the page <h1> after route changes for screen-reader announcement (07 §5.1).
  useEffect(() => {
    if (bootPhase !== 'ready' || !authenticated || pathname === '/login') return undefined;
    const focusAtNavigation = document.activeElement;
    const timer = window.setTimeout(() => {
      // A deep link can open a drawer before the lazy page finishes rendering.
      // Never move focus out of a dialog or interrupt an interaction in progress.
      if (document.querySelector('[aria-modal="true"]') || document.activeElement !== focusAtNavigation) return;
      document.querySelector<HTMLElement>('main h1')?.focus({ preventScroll: true });
    }, 80);
    return () => window.clearTimeout(timer);
  }, [pathname, bootPhase, authenticated]);

  if (bootPhase === 'loading') return <BootSplash />;
  if (bootPhase === 'error') {
    return (
      <div className="om-boot om-boot--error">
        <BrandMark size={40} className="om-boot__mark" />
        <div className="om-boot__card">
          <h1 className="om-boot__title">{t('errors.bootTitle')}</h1>
          <ErrorState error={bootError} onRetry={() => setBootNonce((n) => n + 1)} />
        </div>
      </div>
    );
  }

  if (!authenticated) {
    if (pathname !== '/login') {
      const returnTo = `${location.pathname}${location.search}${location.hash}`;
      return <Redirect to={`/login?returnTo=${encodeURIComponent(safeReturnTo(returnTo))}`} />;
    }
    return (
      <RouteErrorBoundary fallback={(reset) => <BoundaryFallback reset={reset} />}>
        <Suspense fallback={<BootSplash />}>
          <LoginPage />
        </Suspense>
      </RouteErrorBoundary>
    );
  }

  if (pathname === '/login') {
    const params = new URLSearchParams(location.search);
    return <Redirect to={safeReturnTo(params.get('returnTo'))} replace />;
  }

  return (
    <AppShell>
      <RouteErrorBoundary key={pathname} fallback={(reset) => <BoundaryFallback reset={reset} />}>
        <Suspense fallback={<RouteFallback />}>
          <div className="om-route" key={pathname}>
            {renderRoute(pathname)}
          </div>
        </Suspense>
      </RouteErrorBoundary>
    </AppShell>
  );
}

export default function App() {
  return (
    <RouterProvider>
      <AppContent />
    </RouterProvider>
  );
}
