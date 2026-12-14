import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import en from './catalogs/en.json';
import { logicalKeyOf, PLACEHOLDER_GLOBAL, PLURAL_SUFFIX, type Catalog } from './parity';

export type Locale = 'en' | 'zh-CN';
export const LOCALES: readonly Locale[] = ['en', 'zh-CN'] as const;
export const LOCALE_STORAGE_KEY = 'ownmesh.locale';

// English ships in the entry chunk; Simplified Chinese is a lazy catalog chunk loaded on
// demand (before first render when it is the detected locale, or on language switch).
const catalogs: Partial<Record<Locale, Catalog>> = { en };

export async function ensureCatalog(locale: Locale): Promise<void> {
  if (locale === 'en' || catalogs[locale]) return;
  if (locale === 'zh-CN') {
    const mod = await import('./catalogs/zh-CN.json');
    catalogs['zh-CN'] = mod.default as Catalog;
  }
}

export function getCatalog(locale: Locale): Catalog {
  return catalogs[locale] ?? en;
}

/** Test helper: registers a catalog for a locale without dynamic import. */
export function registerCatalog(locale: Locale, catalog: Catalog): void {
  catalogs[locale] = catalog;
}

export function isLocale(value: unknown): value is Locale {
  return value === 'en' || value === 'zh-CN';
}

/** Resolution order: stored preference → navigator.languages (zh* → zh-CN) → en. */
export function detectLocale(stored?: string | null, navigatorLanguages?: readonly string[]): Locale {
  if (isLocale(stored)) return stored;
  const langs = navigatorLanguages ?? (typeof navigator !== 'undefined' ? navigator.languages ?? [navigator.language] : []);
  for (const lang of langs) {
    if (typeof lang === 'string' && lang.toLowerCase().startsWith('zh')) return 'zh-CN';
    if (typeof lang === 'string' && lang.toLowerCase().startsWith('en')) return 'en';
  }
  return 'en';
}

export function readStoredLocale(): Locale | null {
  try {
    const v = localStorage.getItem(LOCALE_STORAGE_KEY);
    return isLocale(v) ? v : null;
  } catch {
    return null;
  }
}

export function pluralCategory(locale: Locale, count: number): Intl.LDMLPluralRule {
  return new Intl.PluralRules(locale).select(count);
}

export function interpolate(template: string, params?: Record<string, string | number>): string {
  if (!params) return template;
  return template.replace(PLACEHOLDER_GLOBAL, (match, name: string) => {
    const value = params[name];
    return value === undefined || value === null ? match : String(value);
  });
}

/**
 * Resolve a logical key. Plural messages (called with a numeric `count` param) resolve via
 * Intl.PluralRules with `_other` fallback → English `_one`/`_other`, Chinese `_other` only.
 * Missing keys return the key itself and warn in dev builds.
 */
export function translate(
  locale: Locale,
  key: string,
  params?: Record<string, string | number>,
  catalog: Catalog = getCatalog(locale),
): string {
  const hasCount = params !== undefined && typeof params.count === 'number';
  let template: string | undefined;
  if (hasCount || PLURAL_SUFFIX.test(key)) {
    const base = logicalKeyOf(key);
    const cat = hasCount ? pluralCategory(locale, params!.count as number) : null;
    template =
      (cat ? catalog[`${base}_${cat}`] : undefined) ??
      catalog[`${base}_other`] ??
      (cat === 'other' || cat === null ? catalog[base] : undefined);
  }
  if (template === undefined) template = catalog[key];
  if (template === undefined) {
    if (import.meta.env.DEV) console.warn(`[i18n] missing message "${key}" for ${locale}`);
    return key;
  }
  return interpolate(template, params);
}

export type Translator = (key: string, params?: Record<string, string | number>) => string;

export function createTranslator(locale: Locale, catalog: Catalog = getCatalog(locale)): Translator {
  return (key, params) => translate(locale, key, params, catalog);
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: Translator;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children, initialLocale }: { children: ReactNode; initialLocale?: Locale }) {
  const [locale, setLocaleState] = useState<Locale>(() => initialLocale ?? detectLocale(readStoredLocale()));
  const [catalogVersion, setCatalogVersion] = useState(0);

  useEffect(() => {
    document.documentElement.setAttribute('lang', locale);
    let active = true;
    if (locale !== 'en' && !catalogs[locale]) {
      void ensureCatalog(locale)
        .then(() => {
          if (active) setCatalogVersion((v) => v + 1);
        })
        .catch(() => undefined);
    }
    return () => {
      active = false;
    };
  }, [locale]);

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === LOCALE_STORAGE_KEY && isLocale(event.newValue)) {
        void ensureCatalog(event.newValue).finally(() => setLocaleState(event.newValue as Locale));
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  const setLocale = useCallback((next: Locale) => {
    if (!isLocale(next)) return;
    const apply = () => {
      setLocaleState(next);
      try {
        localStorage.setItem(LOCALE_STORAGE_KEY, next);
      } catch {
        /* storage unavailable (private mode) — preference applies to this tab only */
      }
      setCatalogVersion((v) => v + 1);
    };
    if (next === 'en' || catalogs[next]) {
      apply();
      return;
    }
    void ensureCatalog(next).then(apply, () => undefined);
  }, []);

  const value = useMemo<I18nContextValue>(
    () => ({ locale, setLocale, t: createTranslator(locale) }),
    // catalogVersion invalidates the translator once the lazy catalog arrives.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [locale, setLocale, catalogVersion],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('useI18n must be used inside <I18nProvider>');
  return ctx;
}

export function useT(): Translator {
  return useI18n().t;
}
