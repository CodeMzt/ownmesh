import { createContext, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from 'react';
import { createThemeStore, type ResolvedTheme, type ThemePreference, type ThemeStore } from '@/stores/theme';

interface ThemeContextValue {
  preference: ThemePreference;
  resolved: ResolvedTheme;
  setPreference: (preference: ThemePreference) => void;
  store: ThemeStore;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function ThemeProvider({ children, store: provided }: { children: ReactNode; store?: ThemeStore }) {
  const [store] = useState<ThemeStore>(() => provided ?? createThemeStore());
  const state = useSyncExternalStore(store.subscribe, store.getState, store.getState);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    try {
      const mq = window.matchMedia('(prefers-reduced-transparency: reduce)');
      const apply = () => {
        if (mq.matches) document.documentElement.setAttribute('data-reduced-transparency', 'true');
        else document.documentElement.removeAttribute('data-reduced-transparency');
      };
      apply();
      mq.addEventListener?.('change', apply);
      return () => mq.removeEventListener?.('change', apply);
    } catch {
      return undefined;
    }
  }, []);

  useEffect(() => () => store.dispose(), [store]);

  return (
    <ThemeContext.Provider value={{ preference: state.preference, resolved: state.resolved, setPreference: store.setPreference, store }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used inside <ThemeProvider>');
  return ctx;
}
