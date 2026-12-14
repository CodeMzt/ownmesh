#!/usr/bin/env node
// Merges the contract UI catalogs (contracts/i18n/{en,zh-CN}.json) with the web console's
// extension catalogs (src/i18n/web/{en,zh-CN}.json) into src/i18n/catalogs/*.json and
// validates the logical-key + placeholder + plural-category parity contract
// (contracts/i18n/README.md, docs/design/06 §9, 08 §5, 12 §4).
//
// Usage: node scripts/merge-i18n.mjs [--check]
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const repoRoot = resolve(webRoot, '..', '..');
const contractDir = resolve(repoRoot, 'contracts', 'i18n');
const webDir = resolve(webRoot, 'src', 'i18n', 'web');
const outDir = resolve(webRoot, 'src', 'i18n', 'catalogs');

const LOCALES = [
  { id: 'en', contract: 'en.json', web: 'en.json', pluralCategories: ['one', 'other'] },
  { id: 'zh-CN', contract: 'zh-CN.json', web: 'zh-CN.json', pluralCategories: ['other'] },
];
const PLURAL_SUFFIX = /_(zero|one|two|few|many|other)$/;
const PLACEHOLDER = /\{([^{}]*)\}/g;
const ALLOWED_NAMESPACES = new Set([
  'nav', 'auth', 'devices', 'permissions', 'traffic', 'security', 'errors', 'stepUp', 'quarantine',
  'bundle', 'onboarding', 'transfer', 'common', 'overview', 'settings', 'audit', 'onboarding', 'errors',
]);

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function loadLocale(loc) {
  const contractPath = resolve(contractDir, loc.contract);
  const webPath = resolve(webDir, loc.web);
  const base = readJson(contractPath);
  const ext = existsSync(webPath) ? readJson(webPath) : {};
  const merged = { ...base, ...ext };
  const outPath = resolve(outDir, loc.contract);
  return { ...loc, outPath, sourcePaths: [contractPath, webPath], merged };
}

function logicalKeyOf(key) {
  return key.replace(PLURAL_SUFFIX, '');
}

function placeholdersOf(value) {
  const out = [];
  for (const m of value.matchAll(PLACEHOLDER)) out.push(m[1]);
  return out;
}

function validateCatalog(loc, errors) {
  const keys = Object.keys(loc.merged).sort();
  const groups = new Map();
  for (const key of keys) {
    const value = loc.merged[key];
    if (typeof value !== 'string' || value.trim() === '') {
      errors.push(`${loc.id}: "${key}" must be a non-empty string`);
      continue;
    }
    const ns = key.split('.')[0];
    if (!key.includes('.') || !ALLOWED_NAMESPACES.has(ns)) {
      errors.push(`${loc.id}: "${key}" has an unknown namespace`);
    }
    if (/<\/?(?:a|b|i|em|strong|span|div|p|br|img|script|style|code|small|ul|ol|li|h[1-6])\b[^>]*>/i.test(value)) {
      errors.push(`${loc.id}: "${key}" must not contain HTML markup`);
    }
    const start = key.lastIndexOf('.') + 1;
    const leaf = key.slice(start);
    const suffix = leaf.match(PLURAL_SUFFIX)?.[1] ?? null;
    const logical = logicalKeyOf(key);
    if (!groups.has(logical)) groups.set(logical, { variants: new Map(), keys: new Set() });
    const g = groups.get(logical);
    if (g.keys.has(key)) errors.push(`${loc.id}: duplicate logical key "${key}"`);
    g.keys.add(key);
    g.variants.set(suffix, value);
    const ph = placeholdersOf(value);
    const seen = new Set();
    for (const p of ph) {
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(p)) errors.push(`${loc.id}: "${key}" has an invalid placeholder {${p}}`);
      if (seen.has(p)) errors.push(`${loc.id}: "${key}" repeats placeholder {${p}}`);
      seen.add(p);
    }
    const stripped = value.replace(PLACEHOLDER, '');
    if (/[{}]/.test(stripped)) errors.push(`${loc.id}: "${key}" has an unbalanced brace`);
    if (/%[sd]|\$\{/.test(value)) errors.push(`${loc.id}: "${key}" uses positional/printf placeholders`);
  }
  // Validate plural categories.
  for (const [logical, g] of groups) {
    const hasPlural = [...g.variants.keys()].some((s) => s !== null);
    if (!hasPlural) continue;
    const actual = [...g.variants.keys()].filter((s) => s !== null).sort();
    const expected = [...loc.pluralCategories].sort();
    if (actual.join(',') !== expected.join(',')) {
      errors.push(
        `${loc.id}: plural key "${logical}" uses [${actual.join(', ')}] but locale requires [${expected.join(', ')}]`,
      );
    }
    if (g.variants.has(null)) {
      errors.push(`${loc.id}: "${logical}" mixes a base key and plural variants`);
    }
    const sets = [...g.variants.values()].map((v) => [...new Set(placeholdersOf(v))].sort().join(','));
    if (new Set(sets).size > 1) {
      errors.push(`${loc.id}: plural variants of "${logical}" must share the same placeholders`);
    }
  }
  // Glossary forbidden terms.
  const glossary = readJson(resolve(contractDir, 'glossary.json'));
  for (const term of glossary.terms) {
    for (const forbidden of term.forbidden ?? []) {
      if (!forbidden) continue;
      const needle = forbidden.toLowerCase();
      for (const key of keys) {
        if (String(loc.merged[key]).toLowerCase().includes(needle)) {
          errors.push(`${loc.id}: "${key}" contains forbidden glossary term "${forbidden}" (concept: ${term.concept})`);
        }
      }
    }
  }
  return { keys, groups };
}

function validateParity(results, errors) {
  const [en, zh] = results;
  // Parity is evaluated on logical keys (plural suffixes stripped), never on concrete keys:
  // en has _one/_other while zh-CN has only _other for the same logical key.
  const enLogical = new Set(en.groups.keys());
  const zhLogical = new Set(zh.groups.keys());
  for (const k of enLogical) if (!zhLogical.has(k)) errors.push(`parity: logical key "${k}" exists in en but is missing in zh-CN`);
  for (const k of zhLogical) if (!enLogical.has(k)) errors.push(`parity: logical key "${k}" exists in zh-CN but is missing in en`);
  for (const [logical, g] of en.groups) {
    const z = zh.groups.get(logical);
    if (!z) continue;
    const ph = (group) => {
      const set = new Set();
      for (const v of group.variants.values()) for (const p of placeholdersOf(v)) set.add(p);
      return [...set].sort().join(',');
    };
    if (ph(g) !== ph(z)) errors.push(`parity: placeholders for "${logical}" differ (en: [${ph(g)}], zh-CN: [${ph(z)}])`);
  }
}

export function buildCatalogs() {
  const errors = [];
  const results = LOCALES.map((base) => {
    const loc = loadLocale(base);
    const analysis = validateCatalog(loc, errors);
    return { ...loc, ...analysis };
  });
  validateParity(results, errors);
  return { results, errors };
}

function main() {
  const check = process.argv.includes('--check');
  const { results, errors } = buildCatalogs();

  if (errors.length) {
    console.error(`[merge-i18n] ${errors.length} catalog error(s):`);
    for (const e of errors) console.error('  - ' + e);
    process.exit(1);
  }

  let changed = false;
  for (const loc of results) {
    const sorted = Object.fromEntries(Object.entries(loc.merged).sort(([a], [b]) => a.localeCompare(b)));
    const content =
      '{\n' + Object.entries(sorted).map(([k, v]) => `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`).join(',\n') + '\n}\n';
    if (check) {
      const existing = existsSync(loc.outPath) ? readFileSync(loc.outPath, 'utf8') : '';
      if (existing !== content) {
        console.error(`[merge-i18n] ${loc.outPath} is out of date; run npm run generate:i18n`);
        process.exit(1);
      }
    } else {
      mkdirSync(outDir, { recursive: true });
      const existing = existsSync(loc.outPath) ? readFileSync(loc.outPath, 'utf8') : '';
      if (existing !== content) {
        writeFileSync(loc.outPath, content, 'utf8');
        changed = true;
      }
    }
  }

  if (check) {
    console.log('[merge-i18n] catalogs are in sync with contracts + web extension');
  } else {
    const total = results[0].keys.length;
    console.log(
      `[merge-i18n] merged ${total} messages × ${results.length} locales ` +
        `(contract + web extension), logical parity OK${changed ? '' : ' (unchanged)'}`,
    );
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
