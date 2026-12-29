export type ThemePreference = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'ownmesh.theme';

export function isThemePreference(value: unknown): value is ThemePreference {
  return value === 'system' || value === 'light' || value === 'dark';
}

export function resolveTheme(preference: ThemePreference, systemPrefersDark: boolean): ResolvedTheme {
  if (preference === 'system') return systemPrefersDark ? 'dark' : 'light';
  return preference;
}

export function readStoredTheme(): ThemePreference {
  try {
    const value = localStorage.getItem(THEME_STORAGE_KEY);
    return isThemePreference(value) ? value : 'system';
  } catch {
    return 'system';
  }
}

function systemPrefersDark(): boolean {
  try {
    return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches;
  } catch {
    return false;
  }
}

function applyThemeToDocument(theme: ResolvedTheme): void {
  if (typeof document === 'undefined') return;
  document.documentElement.setAttribute('data-theme', theme);
}

export interface ThemeState {
  preference: ThemePreference;
  resolved: ResolvedTheme;
}

/**
 * Theme preference (system | light | dark), persisted per app in localStorage and applied
 * as `data-theme` on <html>. `system` follows OS changes live and syncs across tabs.
 */
export class ThemeStore {
  private preference: ThemePreference;
  private resolved: ResolvedTheme;
  private state: ThemeState;
  private listeners = new Set<() => void>();
  private media: MediaQueryList | null = null;
  private disposeFns: Array<() => void> = [];

  constructor(initialPreference?: ThemePreference) {
    this.preference = initialPreference ?? readStoredTheme();
    this.resolved = resolveTheme(this.preference, systemPrefersDark());
    this.state = { preference: this.preference, resolved: this.resolved };
    applyThemeToDocument(this.resolved);
  }

  // Subscribe only while mounted. StrictMode can create a discarded store and
  // unsubscribe/re-subscribe the active one without another constructor call.
  private watch(): void {
    if (typeof window !== 'undefined') {
      try {
        this.media = window.matchMedia('(prefers-color-scheme: dark)');
        this.recompute(false);
        const onMedia = () => this.recompute(false);
        if (typeof this.media.addEventListener === 'function') {
          this.media.addEventListener('change', onMedia);
          this.disposeFns.push(() => this.media?.removeEventListener('change', onMedia));
        } else if (typeof this.media.addListener === 'function') {
          this.media.addListener(onMedia);
          this.disposeFns.push(() => this.media?.removeListener(onMedia));
        }
      } catch {
        this.media = null;
      }
      const onStorage = (event: StorageEvent) => {
        if (event.key !== THEME_STORAGE_KEY && event.key !== null) return;
        this.preference = isThemePreference(event.newValue) ? event.newValue : 'system';
        this.recompute(true);
      };
      window.addEventListener('storage', onStorage);
      this.disposeFns.push(() => window.removeEventListener('storage', onStorage));
    }
  }

  getState = (): ThemeState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    if (!this.listeners.size) this.watch();
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
      if (!this.listeners.size) this.dispose();
    };
  };

  private emit(): void {
    for (const l of this.listeners) l();
  }

  private recompute(force: boolean): void {
    const nextResolved = resolveTheme(this.preference, this.media ? this.media.matches : systemPrefersDark());
    const changed = nextResolved !== this.resolved;
    this.resolved = nextResolved;
    this.state = { preference: this.preference, resolved: this.resolved };
    applyThemeToDocument(this.resolved);
    if (changed || force) this.emit();
  }

  setPreference = (preference: ThemePreference): void => {
    this.preference = preference;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, preference);
    } catch {
      /* preference applies to this tab only */
    }
    this.recompute(true);
  };

  dispose(): void {
    for (const fn of this.disposeFns) fn();
    this.disposeFns = [];
    this.media = null;
  }
}

export function createThemeStore(initial?: ThemePreference): ThemeStore {
  return new ThemeStore(initial);
}
