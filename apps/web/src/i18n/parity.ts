// Logical-key + placeholder + plural-category parity checker (contracts/i18n/README.md,
// docs/design/06 §9, 08 §5, 12 §4). Mirrors scripts/merge-i18n.mjs so the same rules are
// exercised by unit tests against the merged catalogs.

export const PLURAL_SUFFIX = /_(zero|one|two|few|many|other)$/;
export const PLACEHOLDER_GLOBAL = /\{([^{}]*)\}/g;
const HTML_TAG = /<\/?(?:a|b|i|em|strong|span|div|p|br|img|script|style|code|small|ul|ol|li|h[1-6])\b[^>]*>/i;
const PRINTF_OR_TEMPLATE = /%[sd]|\$\{/;

export type Catalog = Record<string, string>;

export interface LogicalGroup {
  /** suffix (one/other/...) or null for non-plural messages */
  variants: Map<string | null, string>;
  keys: string[];
}

export function logicalKeyOf(key: string): string {
  return key.replace(PLURAL_SUFFIX, '');
}

export function placeholdersOf(value: string): string[] {
  return [...value.matchAll(PLACEHOLDER_GLOBAL)].map((m) => m[1]);
}

export function groupCatalog(catalog: Catalog): Map<string, LogicalGroup> {
  const groups = new Map<string, LogicalGroup>();
  for (const [key, value] of Object.entries(catalog)) {
    const dot = key.lastIndexOf('.');
    const leaf = dot >= 0 ? key.slice(dot + 1) : key;
    const suffix = leaf.match(PLURAL_SUFFIX)?.[1] ?? null;
    const logical = logicalKeyOf(key);
    let group = groups.get(logical);
    if (!group) {
      group = { variants: new Map(), keys: [] };
      groups.set(logical, group);
    }
    group.variants.set(suffix, value);
    group.keys.push(key);
  }
  return groups;
}

export function placeholdersForGroup(group: LogicalGroup): string[] {
  const set = new Set<string>();
  for (const value of group.variants.values()) for (const p of placeholdersOf(value)) set.add(p);
  return [...set].sort();
}

export function validateCatalog(catalog: Catalog, locale: string): string[] {
  const errors: string[] = [];
  const categories = [...new Intl.PluralRules(locale).resolvedOptions().pluralCategories].sort().join(',');
  for (const [key, value] of Object.entries(catalog)) {
    if (typeof value !== 'string' || value.trim() === '') {
      errors.push(`${locale}: "${key}" must be a non-empty string`);
      continue;
    }
    if (HTML_TAG.test(value)) errors.push(`${locale}: "${key}" must not contain HTML markup`);
    if (PRINTF_OR_TEMPLATE.test(value)) errors.push(`${locale}: "${key}" uses positional/printf placeholders`);
    const seen = new Set<string>();
    for (const p of placeholdersOf(value)) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(p)) errors.push(`${locale}: "${key}" has an invalid placeholder {${p}}`);
      if (seen.has(p)) errors.push(`${locale}: "${key}" repeats placeholder {${p}}`);
      seen.add(p);
    }
    if (/[{}]/.test(value.replace(PLACEHOLDER_GLOBAL, ''))) errors.push(`${locale}: "${key}" has an unbalanced brace`);
  }
  for (const [logical, group] of groupCatalog(catalog)) {
    const suffixes = [...group.variants.keys()].filter((s): s is string => s !== null).sort();
    if (suffixes.length === 0) continue;
    if (group.variants.has(null)) errors.push(`${locale}: "${logical}" mixes a base key and plural variants`);
    if (suffixes.join(',') !== categories) {
      errors.push(`${locale}: plural key "${logical}" uses [${suffixes.join(', ')}] but locale requires [${categories}]`);
    }
    const sets = [...group.variants.values()].map((v) => [...new Set(placeholdersOf(v))].sort().join(','));
    if (new Set(sets).size > 1) errors.push(`${locale}: plural variants of "${logical}" must share the same placeholders`);
  }
  return errors;
}

export function checkParity(en: Catalog, zh: Catalog): string[] {
  const errors = [...validateCatalog(en, 'en'), ...validateCatalog(zh, 'zh-CN')];
  const enGroups = groupCatalog(en);
  const zhGroups = groupCatalog(zh);
  for (const logical of enGroups.keys()) {
    if (!zhGroups.has(logical)) errors.push(`parity: logical key "${logical}" is missing in zh-CN`);
  }
  for (const logical of zhGroups.keys()) {
    if (!enGroups.has(logical)) errors.push(`parity: logical key "${logical}" is missing in en`);
  }
  for (const [logical, group] of enGroups) {
    const other = zhGroups.get(logical);
    if (!other) continue;
    const a = placeholdersForGroup(group).join(',');
    const b = placeholdersForGroup(other).join(',');
    if (a !== b) errors.push(`parity: placeholders for "${logical}" differ (en: [${a}], zh-CN: [${b}])`);
  }
  return errors;
}

/** Returns catalog values containing any of the forbidden glossary terms for that locale. */
export function findForbiddenTerms(catalog: Catalog, forbidden: string[]): Array<{ key: string; term: string }> {
  const hits: Array<{ key: string; term: string }> = [];
  for (const [key, value] of Object.entries(catalog)) {
    for (const term of forbidden) {
      if (term && value.toLowerCase().includes(term.toLowerCase())) hits.push({ key, term });
    }
  }
  return hits;
}
