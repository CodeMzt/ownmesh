// SPDX-License-Identifier: GPL-3.0-or-later
// Runtime i18n: resolves the active catalog from generated i18n/catalog.ts
// (sourced from contracts/i18n + apps/harmony/i18n extras). Server prose is never
// rendered; problem codes map to catalog keys. Language defaults to the system
// language and can be overridden to English or Simplified Chinese in Settings.

import { i18n } from '@kit.LocalizationKit';
import { CATALOG_EN, CATALOG_ZH } from '../i18n/catalog';

export type LanguageMode = 'system' | 'en' | 'zh-CN';
export type ResolvedLanguage = 'en' | 'zh-CN';

export type TextParams = Record<string, string>;

export function systemLanguage(): ResolvedLanguage {
  try {
    const lang: string = i18n.System.getSystemLanguage();
    if (lang.toLowerCase().startsWith('zh')) {
      return 'zh-CN';
    }
  } catch (e) {
    // Fall through to English when the system locale cannot be read.
  }
  return 'en';
}

export function resolveLanguage(mode: LanguageMode): ResolvedLanguage {
  if (mode === 'en' || mode === 'zh-CN') {
    return mode;
  }
  return systemLanguage();
}

export function interpolate(template: string, params?: TextParams): string {
  if (params === undefined || params === null) {
    return template;
  }
  let out = template;
  const keys: string[] = Object.keys(params);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    out = out.split('{' + key + '}').join(params[key]);
  }
  return out;
}

export function translate(lang: ResolvedLanguage, key: string, params?: TextParams): string {
  const catalog: Map<string, string> = lang === 'zh-CN' ? CATALOG_ZH : CATALOG_EN;
  let template: string | undefined = catalog.get(key);
  if (template === undefined) {
    template = CATALOG_EN.get(key);
  }
  if (template === undefined) {
    return key;
  }
  return interpolate(template, params);
}

// Plural families exist as base_one / base_other in the generated catalog.
// English uses one/other; Simplified Chinese uses other only.
export function translatePlural(lang: ResolvedLanguage, baseKey: string, count: number, params?: TextParams): string {
  const catalog: Map<string, string> = lang === 'zh-CN' ? CATALOG_ZH : CATALOG_EN;
  let suffix = '_other';
  if (lang === 'en' && count === 1) {
    suffix = '_one';
  }
  let template: string | undefined = catalog.get(baseKey + suffix);
  if (template === undefined) {
    template = catalog.get(baseKey + '_other');
  }
  if (template === undefined) {
    template = CATALOG_EN.get(baseKey + suffix);
  }
  if (template === undefined) {
    template = CATALOG_EN.get(baseKey + '_other');
  }
  if (template === undefined) {
    return baseKey;
  }
  const merged: TextParams = {};
  if (params !== undefined && params !== null) {
    const keys: string[] = Object.keys(params);
    for (let i = 0; i < keys.length; i++) {
      merged[keys[i]] = params[keys[i]];
    }
  }
  merged['count'] = count.toString();
  return interpolate(template, merged);
}

export function catalogSize(): number {
  return CATALOG_EN.size;
}
