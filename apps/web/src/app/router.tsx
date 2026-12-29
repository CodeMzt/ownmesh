import {
  createContext,
  lazy,
  type ComponentType,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type AnchorHTMLAttributes,
  type MouseEvent as ReactMouseEvent,
  type ReactNode,
} from 'react';

// The router owns the route imports so preloading and rendering share the same page.

export interface RouterLocation {
  pathname: string;
  search: string;
  hash: string;
  /** Only the current in-app navigation, never serialized to a URL or history. */
  intent?: string;
}

type NavigateOptions = { replace?: boolean; intent?: string };

// There is one desktop workspace per WebView. React owns the ref lifetime.
export const desktopLeaveGuard = __BUILD_TARGET__ === 'desktop'
  ? { current: null as ((proceed: () => void) => boolean) | null }
  : undefined;

export interface RouterValue {
  location: RouterLocation;
  navigate: (to: string, options?: NavigateOptions) => void;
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
  if (!resolved || resolved.pathname === '/login' || resolved.pathname === '/' || resolved.pathname === '/index.html') return '/overview';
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

const loaders = new Map(Object.entries(routeLoaders()));
const pages = new Map<string, ComponentType>();

// Cache component types only. Mounting a fresh lazy wrapper for a completed
// preload would flash the route skeleton even though its code was already here.
export function routeElement(path: string) {
  const load = loaders.get(path);
  if (!load) return null;
  let Page = pages.get(path);
  if (!Page) {
    Page = lazy(load);
    pages.set(path, Page);
  }
  return <Page />;
}

export async function preloadRoute(path: string): Promise<void> {
  if (typeof window === 'undefined') return;
  const key = resolveInternalLocation(path, window.location.href)?.pathname;
  if (!key || pages.has(key)) return;
  const load = loaders.get(key);
  if (!load) return;
  try {
    const module = await load();
    // If navigation raced the preload, keep the type already mounted.
    if (!pages.has(key)) pages.set(key, module.default);
  } catch {
    // The route boundary handles an actual navigation failure.
  }
}

const RouterContext = createContext<RouterValue | null>(null);

export function RouterProvider({ children }: { children: ReactNode }) {
  const [location, setLocation] = useState<RouterLocation>(() => readWindowLocation());
  const previous = __BUILD_TARGET__ === 'desktop' ? location : null;

  useEffect(() => {
    const onPop = __BUILD_TARGET__ === 'desktop' ? () => {
      const target = readWindowLocation();
      if (previous && previous.pathname !== target.pathname && desktopLeaveGuard?.current) {
        // Back already moved to the destination. Keep that entry intact so
        // cancelling and pressing Back again still offers the same choice.
        let restored = false;
        if (desktopLeaveGuard.current(() => {
          setLocation(target);
          if (restored) window.history.back();
        })) {
          try {
            window.history.pushState(null, '', previous.pathname + previous.search + previous.hash);
            restored = true;
          } catch { /* Custom-scheme WebViews may only support in-memory navigation. */ }
          return;
        }
      }
      setLocation(target);
    } : () => setLocation(readWindowLocation());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, [previous]);

  const navigate = useCallback(function go(to: string, options?: NavigateOptions, confirmed = false) {
    const resolved = resolveInternalLocation(to, window.location.href);
    if (!resolved) return; // external or unsafe URLs are never navigated by the console
    // Authentication loss must never wait for a workspace confirmation.
    if (__BUILD_TARGET__ === 'desktop' && !confirmed && resolved.pathname !== '/login'
      && desktopLeaveGuard?.current?.(() => go(to, options, true))) return;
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
    if (options?.intent) resolved.intent = options.intent;
    setLocation(last => last.pathname === resolved.pathname && last.search === resolved.search
      && last.hash === resolved.hash && last.intent === resolved.intent ? last : resolved);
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
