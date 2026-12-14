#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Generates HarmonyOS string/plural resources and the runtime ArkTS catalog from
// contracts/i18n/{en,zh-CN}.json plus apps/harmony/i18n/extra-*.json.
// Usage: node tools/gen-i18n.mjs [--check]
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(here, '..');
const repoRoot = resolve(appRoot, '..', '..');
const check = process.argv.includes('--check');

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8').replace(/^\uFEFF/, ''));
}

const sources = [
  { name: 'contracts/en', en: readJson(join(repoRoot, 'contracts/i18n/en.json')), zh: readJson(join(repoRoot, 'contracts/i18n/zh-CN.json')) },
  { name: 'app/extra', en: readJson(join(appRoot, 'i18n/extra-en.json')), zh: readJson(join(appRoot, 'i18n/extra-zh-CN.json')) },
];

function placeholders(text) {
  return [...text.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((m) => m[1]).sort().join(',');
}

function logicalKeys(obj) {
  // Collapse plural families: foo_one / foo_other -> foo
  const keys = new Set();
  const plurals = new Map();
  for (const key of Object.keys(obj)) {
    const m = key.match(/^(.*)_(one|other|zero|two|few|many)$/);
    if (m) {
      if (!plurals.has(m[1])) plurals.set(m[1], new Map());
      plurals.get(m[1]).set(m[2], obj[key]);
    } else {
      keys.add(key);
    }
  }
  return { keys, plurals };
}

const enMerged = new Map();
const zhMerged = new Map();
const enPlurals = new Map();
const zhPlurals = new Map();
const problems = [];

function add(source, lang, obj, merged, plurals) {
  const { keys, plurals: localPlurals } = logicalKeys(obj);
  for (const key of keys) {
    if (merged.has(key)) problems.push(`duplicate key ${key} (${source}/${lang})`);
    merged.set(key, obj[key]);
  }
  for (const [base, forms] of localPlurals) {
    if (plurals.has(base)) problems.push(`duplicate plural ${base} (${source}/${lang})`);
    plurals.set(base, forms);
  }
}

for (const src of sources) {
  add(src.name, 'en', src.en, enMerged, enPlurals);
  add(src.name, 'zh', src.zh, zhMerged, zhPlurals);
}

// Parity checks: logical string keys, plural families, placeholder sets.
for (const key of enMerged.keys()) {
  if (!zhMerged.has(key)) problems.push(`missing zh-CN key ${key}`);
  else if (placeholders(enMerged.get(key)) !== placeholders(zhMerged.get(key))) {
    problems.push(`placeholder mismatch for ${key}: en={${placeholders(enMerged.get(key))}} zh={${placeholders(zhMerged.get(key))}}`);
  }
}
for (const key of zhMerged.keys()) if (!enMerged.has(key)) problems.push(`missing en key ${key}`);
for (const base of enPlurals.keys()) {
  const en = enPlurals.get(base);
  const zh = zhPlurals.get(base);
  if (!en.has('one') || !en.has('other')) problems.push(`en plural ${base} needs _one and _other`);
  if (!zh) problems.push(`missing zh-CN plural ${base}`);
  else {
    if (!zh.has('other')) problems.push(`zh-CN plural ${base} needs _other`);
    for (const form of en.keys()) {
      if (zh.has(form) && placeholders(en.get(form)) !== placeholders(zh.get(form))) {
        problems.push(`plural placeholder mismatch for ${base}_${form}`);
      }
    }
    const enOther = en.get('other');
    const zhOther = zh.get('other');
    if (enOther !== undefined && zhOther !== undefined && placeholders(enOther) !== placeholders(zhOther)) {
      problems.push(`plural placeholder mismatch for ${base} (other)`);
    }
  }
}
for (const base of zhPlurals.keys()) if (!enPlurals.has(base)) problems.push(`missing en plural ${base}`);

const requiredResourceNames = ['module_desc', 'EntryAbility_desc', 'EntryAbility_label', 'vpn_ability_desc', 'permission_camera_reason'];
for (const name of requiredResourceNames) {
  if (!enMerged.has(name) || !zhMerged.has(name)) problems.push(`required system resource key missing: ${name}`);
}

if (problems.length > 0) {
  console.error('i18n generation failed:');
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}

function resourceName(key) {
  // Dots are not allowed in HarmonyOS resource names; case is preserved so static
  // references such as $string:EntryAbility_desc keep working.
  return key.replace(/\./g, '_');
}

function toResourceValue(text, plural) {
  let i = 0;
  return text.replace(/\{[A-Za-z0-9_]+\}/g, () => (plural ? '%d' : '%s'));
}

function buildStringJson(map, pluralBases) {
  const names = new Set();
  const out = [];
  for (const [key, value] of [...map.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (pluralBases.has(key)) continue;
    const name = resourceName(key);
    if (names.has(name)) throw new Error(`resource name collision: ${name}`);
    names.add(name);
    out.push({ name, value: toResourceValue(value, false) });
  }
  return JSON.stringify({ string: out }, null, 2) + '\n';
}

function buildPluralJson(plurals, lang) {
  const order = ['zero', 'one', 'two', 'few', 'many', 'other'];
  const out = [];
  for (const [base, forms] of [...plurals.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const values = [];
    for (const q of order) {
      const text = lang === 'zh' && q !== 'other' ? forms.get('other') : forms.get(q);
      if (text === undefined) continue;
      if (lang === 'zh' && q !== 'other') continue;
      values.push({ quantity: q, value: toResourceValue(text, true) });
    }
    out.push({ name: resourceName(base), value: values });
  }
  return JSON.stringify({ plural: out }, null, 2) + '\n';
}

function escapeTs(text) {
  return text.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\r/g, '\\r').replace(/\n/g, '\\n');
}

function buildCatalogTs() {
  const lines = [];
  lines.push('// SPDX-License-Identifier: GPL-3.0-or-later');
  lines.push('// GENERATED by tools/gen-i18n.mjs from contracts/i18n and i18n/extra-*.json. Do not edit by hand.');
  lines.push('');
  lines.push('function buildEn(): Map<string, string> {');
  lines.push('  const m: Map<string, string> = new Map();');
  for (const [key, value] of [...enMerged.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(`  m.set('${escapeTs(key)}', '${escapeTs(value)}');`);
  }
  for (const [base, forms] of [...enPlurals.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    for (const [q, value] of forms) lines.push(`  m.set('${escapeTs(base)}_${q}', '${escapeTs(value)}');`);
  }
  lines.push('  return m;');
  lines.push('}');
  lines.push('');
  lines.push('function buildZh(): Map<string, string> {');
  lines.push('  const m: Map<string, string> = new Map();');
  for (const [key, value] of [...zhMerged.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(`  m.set('${escapeTs(key)}', '${escapeTs(value)}');`);
  }
  for (const [base, forms] of [...zhPlurals.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    for (const [q, value] of forms) lines.push(`  m.set('${escapeTs(base)}_${q}', '${escapeTs(value)}');`);
  }
  lines.push('  return m;');
  lines.push('}');
  lines.push('');
  lines.push(`export const CATALOG_EN: Map<string, string> = buildEn();`);
  lines.push(`export const CATALOG_ZH: Map<string, string> = buildZh();`);
  lines.push(`export const CATALOG_LOGICAL_KEYS: number = ${enMerged.size + enPlurals.size};`);
  lines.push(`export const CATALOG_PLURAL_FAMILIES: number = ${enPlurals.size};`);
  lines.push('');
  return lines.join('\n');
}

const outputs = [
  { path: join(appRoot, 'entry/src/main/resources/base/element/string.json'), content: buildStringJson(enMerged, enPlurals) },
  { path: join(appRoot, 'entry/src/main/resources/en_US/element/string.json'), content: buildStringJson(enMerged, enPlurals) },
  { path: join(appRoot, 'entry/src/main/resources/zh_CN/element/string.json'), content: buildStringJson(zhMerged, zhPlurals) },
  { path: join(appRoot, 'entry/src/main/resources/base/element/plural.json'), content: buildPluralJson(enPlurals, 'en') },
  { path: join(appRoot, 'entry/src/main/resources/en_US/element/plural.json'), content: buildPluralJson(enPlurals, 'en') },
  { path: join(appRoot, 'entry/src/main/resources/zh_CN/element/plural.json'), content: buildPluralJson(zhPlurals, 'zh') },
  { path: join(appRoot, 'entry/src/main/ets/i18n/catalog.ts'), content: buildCatalogTs() },
];

let drift = 0;
for (const out of outputs) {
  const current = existsSync(out.path) ? readFileSync(out.path, 'utf8') : null;
  const same = current === out.content;
  if (check) {
    if (!same) {
      drift++;
      console.error(`drift: ${out.path.replace(appRoot + '\\', '').replace(appRoot + '/', '')}`);
    }
  } else if (!same) {
    mkdirSync(dirname(out.path), { recursive: true });
    writeFileSync(out.path, out.content, 'utf8');
    console.log(`wrote ${out.path.replace(appRoot, '.')}`);
  }
}
if (check) {
  if (drift > 0) {
    console.error(`i18n drift: ${drift} generated file(s) are stale. Run: node tools/gen-i18n.mjs`);
    process.exit(1);
  }
  console.log(`i18n check ok: ${enMerged.size} logical strings, ${enPlurals.size} plural families, ${outputs.length} generated files current`);
} else {
  console.log(`i18n generated: ${enMerged.size} logical strings, ${enPlurals.size} plural families`);
}
