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

function containsControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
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

/**
 * Resolve and validate an internal navigation target against the document URL.
 *
 * Tauri's packaged desktop origin is `tauri://localhost` on Linux, where
 * `window.location.origin` is the opaque string `"null"`. Never use that value as a
 * trust decision; compare the parsed protocol, hostname, port, and reject credentials.
 */
export function resolveInternalLocation(to: string, baseHref: string): RouterLocation | null {
  if (typeof to !== 'string' || typeof baseHref !== 'string' || !baseHref) return null;
  if (containsControlCharacter(to) || to.includes('\\')) return null;
  if (to.trimStart().startsWith('//')) return null;

  let base: URL;
  let url: URL;
  try {
    base = new URL(baseHref);
    url = new URL(to, base);
  } catch {
    return null;
  }

  // Credentials are never valid for internal console navigation, including empty
  // userinfo syntax in an explicit authority (`https://@host/...`).
  if (url.username !== '' || url.password !== '') return null;
  const trimmed = to.trimStart();
  const explicitScheme = /^[A-Za-z][A-Za-z0-9+.-]*:/.exec(trimmed);
  if (explicitScheme) {
    const afterScheme = trimmed.slice(explicitScheme[0].length);
    if (afterScheme.startsWith('//')) {
      const authority = afterScheme.slice(2).split(/[/?#]/, 1)[0];
      if (authority.includes('@')) return null;
    }
  }

  if (
    url.protocol !== base.protocol
    || url.hostname !== base.hostname
    || url.port !== base.port
  ) {
    return null;
  }

  // Reject protocol-relative paths that survived parsing and paths whose dot-segment
  // normalization produces an authority-like `//` prefix.
  if (!url.pathname.startsWith('/') || url.pathname.startsWith('//')) return null;
  const pathname = normalizePathname(url.pathname);
  if (!pathname.startsWith('/') || pathname.startsWith('//')) return null;
  return { pathname, search: url.search, hash: url.hash };
}

/** Validate a post-login return path: same-origin internal paths only (07 §1.2). */
export function safeReturnTo(candidate: string | null | undefined): string {
  if (!candidate) return '/overview';
  if (containsControlCharacter(candidate) || candidate.includes('\\')) return '/overview';
  if (!candidate.startsWith('/') || candidate.startsWith('//')) return '/overview';
  const rawPath = candidate.split('?')[0].split('#')[0];
  if (!/^\/[A-Za-z0-9\-._~/%]*$/.test(rawPath)) return '/overview';
  const resolved = resolveInternalLocation(candidate, 'https://ownmesh.invalid/');
  if (!resolved || resolved.pathname === '/login') return '/overview';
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
  if (typeof window === 'undefined') return;
  const resolved = resolveInternalLocation(path, window.location.href);
  if (!resolved) return;
  const loader = (loaderCache as Record<string, (() => Promise<unknown>) | undefined>)[resolved.pathname];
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
    const resolved = resolveInternalLocation(to, window.location.href);
    if (!resolved) return; // external or unsafe URLs are never navigated by the console
    const next = `${resolved.pathname}${resolved.search}${resolved.hash}`;
    const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (next !== current) {
      try {
        if (options?.replace) window.history.replaceState(null, '', next);
        else window.history.pushState(null, '', next);
      } catch {
        // Some embedded custom-scheme WebViews reject history updates; keep the
        // validated in-memory route active instead of breaking navigation.
      }
    }
    setLocation(resolved);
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
