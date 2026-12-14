import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type AnchorHTMLAttributes,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
} from 'react';

// Lightweight history router (no runtime dependency). Route components are lazy-loaded in
// App.tsx; this module only tracks location + provides <Link> and preload helpers.

export interface RouterLocation {
  pathname: string;
  search: string;
  hash: string;
}

export interface RouterValue {
  location: RouterLocation;
  navigate: (to: string, options?: { replace?: boolean }) => void;
}

function normalizePathname(pathname: string): string {
  if (!pathname) return '/';
  const trimmed = pathname.replace(/\/+$/, '');
  return trimmed === '' ? '/' : trimmed;
}

function readWindowLocation(): RouterLocation {
  if (typeof window === 'undefined') return { pathname: '/', search: '', hash: '' };
  return {
    pathname: normalizePathname(window.location.pathname),
    search: window.location.search,
    hash: window.location.hash,
  };
}

/** Validate a post-login return path: same-origin internal paths only (07 §1.2). */
export function safeReturnTo(candidate: string | null | undefined): string {
  if (!candidate) return '/overview';
  if (!candidate.startsWith('/') || candidate.startsWith('//') || candidate.startsWith('/\\')) return '/overview';
  if (/[\r\n\t]/.test(candidate)) return '/overview';
  const path = candidate.split('?')[0].split('#')[0].replace(/\/+$/, '') || '/';
  if (path === '/login') return '/overview';
  if (!/^\/[A-Za-z0-9\-._~/%]*$/.test(candidate.split('?')[0].split('#')[0])) return '/overview';
  return candidate;
}

/** Build a query string from params, skipping null/undefined/empty values. */
export function buildSearch(params: Record<string, string | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined && value !== '') search.set(key, value);
  }
  const s = search.toString();
  return s ? `?${s}` : '';
}

export function routeLoaders() {
  return {
    '/login': () => import('@/pages/LoginPage'),
    '/overview': () => import('@/pages/OverviewPage'),
    '/devices': () => import('@/pages/DevicesPage'),
    '/permissions': () => import('@/pages/PermissionsPage'),
    '/traffic': () => import('@/pages/TrafficPage'),
    '/security': () => import('@/pages/SecurityPage'),
    '/settings': () => import('@/pages/SettingsPage'),
    '/onboarding': () => import('@/pages/OnboardingPage'),
  };
}

const loaderCache = routeLoaders();

/** Preload a route chunk on nav hover/focus intent (08 §3). Never called for desktop-only routes. */
export function preloadRoute(path: string): void {
  const key = normalizePathname(path.split('?')[0]);
  const loader = (loaderCache as Record<string, (() => Promise<unknown>) | undefined>)[key];
  if (loader) void loader().catch(() => undefined);
}

const RouterContext = createContext<RouterValue | null>(null);

export function RouterProvider({ children }: { children: ReactNode }) {
  const [location, setLocation] = useState<RouterLocation>(() => readWindowLocation());

  useEffect(() => {
    const onPop = () => setLocation(readWindowLocation());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((to: string, options?: { replace?: boolean }) => {
    const url = new URL(to, window.location.origin);
    if (url.origin !== window.location.origin) return; // external URLs are never navigated by the console
    const next = `${normalizePathname(url.pathname)}${url.search}${url.hash}`;
    const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (next !== current) {
      if (options?.replace) window.history.replaceState(null, '', next);
      else window.history.pushState(null, '', next);
    }
    setLocation({ pathname: normalizePathname(url.pathname), search: url.search, hash: url.hash });
  }, []);

  const value = useMemo<RouterValue>(() => ({ location, navigate }), [location, navigate]);
  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterValue {
  const ctx = useContext(RouterContext);
  if (!ctx) throw new Error('useRouter must be used inside <RouterProvider>');
  return ctx;
}

export function useSearchParams(): URLSearchParams {
  const { location } = useRouter();
  return useMemo(() => new URLSearchParams(location.search), [location.search]);
}

export interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> {
  to: string;
  replace?: boolean;
  /** Set false to skip route-chunk preload on hover/focus. */
  preload?: boolean;
}

export function Link({ to, replace = false, preload = true, onClick, onPointerEnter, onFocus, children, ...rest }: LinkProps) {
  const { navigate } = useRouter();
  const handleClick = (event: ReactMouseEvent<HTMLAnchorElement>) => {
    onClick?.(event);
    if (event.defaultPrevented) return;
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (rest.target === '_blank' || rest.download) return;
    event.preventDefault();
    navigate(to, { replace });
  };
  return (
    <a
      href={to}
      {...rest}
      onClick={handleClick}
      onPointerEnter={(event) => {
        if (preload) preloadRoute(to);
        onPointerEnter?.(event);
      }}
      onFocus={(event) => {
        if (preload) preloadRoute(to);
        onFocus?.(event);
      }}
    >
      {children}
    </a>
  );
}
