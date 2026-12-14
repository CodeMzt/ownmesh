#!/usr/bin/env node
// Verifies that committed generated artifacts in apps/web stay in sync with the contracts:
//  - i18n catalogs (via merge-i18n --check)
//  - src/styles/tokens.css against contracts/design/tokens.json (light/dark semantic values)
//  - src/assets/brand/* copies against design/brand/*
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const repoRoot = resolve(webRoot, '..', '..');
const problems = [];

try {
  execFileSync(process.execPath, [resolve(here, 'merge-i18n.mjs'), '--check'], { stdio: 'inherit' });
} catch {
  problems.push('i18n catalogs are out of sync');
}

const tokens = JSON.parse(readFileSync(resolve(repoRoot, 'contracts', 'design', 'tokens.json'), 'utf8'));
const css = readFileSync(resolve(webRoot, 'src', 'styles', 'tokens.css'), 'utf8');
const kebab = (name) => name.replace(/\./g, '-').replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
const lightBlock = css.slice(css.indexOf(':root {'), css.indexOf(':root[data-theme="dark"]'));
const darkBlock = css.slice(css.indexOf(':root[data-theme="dark"]'), css.indexOf('@media (max-width:'));
if (!css.includes(`design tokens v${tokens.version}`)) problems.push('tokens.css version marker is stale');
for (const [name, def] of Object.entries(tokens.color.semantic)) {
  const v = `--om-${kebab(name)}:`;
  if (!lightBlock.includes(`${v} ${def.light};`)) problems.push(`tokens.css light value mismatch for ${name}`);
  if (!darkBlock.includes(`${v} ${def.dark};`)) problems.push(`tokens.css dark value mismatch for ${name}`);
}
const brandFiles = ['ownmesh-mark.svg', 'ownmesh-mark-dark.svg', 'ownmesh-wordmark.svg', 'ownmesh-wordmark-dark.svg', 'ownmesh-wordmark-only.svg', 'ownmesh-wordmark-only-dark.svg'];
for (const file of brandFiles) {
  const src = resolve(repoRoot, 'design', 'brand', file);
  const dst = resolve(webRoot, 'src', 'assets', 'brand', file);
  if (!existsSync(dst) || readFileSync(src, 'utf8') !== readFileSync(dst, 'utf8')) {
    problems.push(`brand copy out of sync: ${file}`);
  }
}
const version = JSON.parse(readFileSync(resolve(repoRoot, 'contracts', 'version.json'), 'utf8'));
const pkg = JSON.parse(readFileSync(resolve(webRoot, 'package.json'), 'utf8'));
if (pkg.version !== version.version) problems.push(`package.json version (${pkg.version}) != contracts/version.json (${version.version})`);

if (problems.length) {
  console.error(`[verify-sync] ${problems.length} problem(s):`);
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}
console.log('[verify-sync] tokens.css, brand assets, i18n catalogs, and versions are in sync');
