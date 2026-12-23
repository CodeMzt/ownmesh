#!/usr/bin/env node
// Post-build bundle gate (docs/design/11 §4.1, 08 §7):
//  - Web first-load JS (gzip) <= 110 KiB, first-load CSS (gzip) <= 16 KiB
//  - no @tauri-apps imports, no remote/files route chunks, no external asset/font requests
// Writes dist/bundle-report.json with real measured numbers.
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const dist = resolve(webRoot, 'dist');
const KiB = 1024;
const BUDGET_JS = 110 * KiB;
const BUDGET_CSS = 16 * KiB;

if (!existsSync(join(dist, 'index.html'))) {
  console.error('[check-bundle] dist/index.html not found; run vite build first');
  process.exit(1);
}

const manifestPath = join(dist, '.vite', 'manifest.json');
if (!existsSync(manifestPath)) {
  console.error('[check-bundle] dist/.vite/manifest.json not found (build.manifest must be enabled)');
  process.exit(1);
}
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
const gzipSize = (file) => gzipSync(readFileSync(join(dist, file)), { level: 9 }).length;
const rawSize = (file) => statSync(join(dist, file)).size;

const entryKey = Object.keys(manifest).find((k) => manifest[k].isEntry);
if (!entryKey) {
  console.error('[check-bundle] no entry chunk in manifest');
  process.exit(1);
}

const initialJs = new Set();
const initialCss = new Set();
const visit = (key) => {
  const chunk = manifest[key];
  if (!chunk) return;
  if (chunk.file && chunk.file.endsWith('.js') && !initialJs.has(chunk.file)) {
    initialJs.add(chunk.file);
    for (const imp of chunk.imports ?? []) visit(imp);
  }
  for (const css of chunk.css ?? []) initialCss.add(css);
};
visit(entryKey);
// This blocking, same-origin script runs before Vite's module graph.
initialJs.add('assets/preferences.js');

const sumGzip = (files) => [...files].reduce((n, f) => n + gzipSize(f), 0);
const sumRaw = (files) => [...files].reduce((n, f) => n + rawSize(f), 0);

const initialJsGzip = sumGzip(initialJs);
const initialCssGzip = sumGzip(initialCss);
const initialJsRaw = sumRaw(initialJs);
const initialCssRaw = sumRaw(initialCss);

const lazyChunks = Object.entries(manifest)
  .filter(([, c]) => c.file && c.file.endsWith('.js') && !initialJs.has(c.file))
  .map(([key, c]) => ({ key, file: c.file, raw: rawSize(c.file), gzip: gzipSize(c.file), dynamicImports: c.dynamicImports ?? [] }))
  .sort((a, b) => b.gzip - a.gzip);

// Asset scans ------------------------------------------------------------------------------
const allFiles = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else allFiles.push(p);
  }
};
walk(dist);
const textFiles = allFiles.filter((f) => /\.(js|css|html|json)$/.test(f) && !f.endsWith('.map'));
const problems = [];

for (const file of allFiles) {
  const rel = relative(dist, file).replace(/\\/g, '/');
  if (/^assets\/(?:remote|files|novnc)[^/]*\.(js|css)$/i.test(rel)) {
    problems.push(`desktop-only chunk present in web build: ${rel}`);
  }
  if (rel.endsWith('.js') && /@tauri-apps|__TAURI__/.test(readFileSync(file, 'utf8'))) {
    problems.push(`desktop bridge string found in web bundle: ${rel}`);
  }
  if (rel.endsWith('.css')) {
    const css = readFileSync(file, 'utf8');
    if (/url\(\s*['"]?https?:\/\//i.test(css) || /@import\s+(?:url\()?['"]?https?:\/\//i.test(css)) {
      problems.push(`external asset/font request in CSS: ${rel}`);
    }
    if (/@font-face/i.test(css)) problems.push(`@font-face found in CSS (system fonts only): ${rel}`);
  }
}
const html = readFileSync(join(dist, 'index.html'), 'utf8');
if (/<script\b(?![^>]*\bsrc=)[^>]*>/i.test(html)) problems.push('inline script blocked by the console CSP');
if (/(?:src|href)=["']https?:\/\//i.test(html)) problems.push('external src/href in index.html');
if (/fonts\.googleapis|fonts\.gstatic|cdn\./i.test(textFiles.map((f) => readFileSync(f, 'utf8')).join('\n'))) {
  problems.push('external font/CDN reference found in dist');
}

if (initialJsGzip > BUDGET_JS) problems.push(`first-load JS ${(initialJsGzip / KiB).toFixed(1)} KiB gzip exceeds ${BUDGET_JS / KiB} KiB`);
if (initialCssGzip > BUDGET_CSS) problems.push(`first-load CSS ${(initialCssGzip / KiB).toFixed(1)} KiB gzip exceeds ${BUDGET_CSS / KiB} KiB`);

const report = {
  generatedAt: new Date().toISOString(),
  budgets: { firstLoadJsGzipKiB: BUDGET_JS / KiB, firstLoadCssGzipKiB: BUDGET_CSS / KiB },
  firstLoad: {
    jsFiles: [...initialJs],
    cssFiles: [...initialCss],
    jsRawBytes: initialJsRaw,
    jsGzipBytes: initialJsGzip,
    jsGzipKiB: +(initialJsGzip / KiB).toFixed(2),
    cssRawBytes: initialCssRaw,
    cssGzipBytes: initialCssGzip,
    cssGzipKiB: +(initialCssGzip / KiB).toFixed(2),
  },
  lazyChunks: lazyChunks.map((c) => ({ ...c, gzipKiB: +(c.gzip / KiB).toFixed(2), rawKiB: +(c.raw / KiB).toFixed(2) })),
  problems,
};
writeFileSync(join(dist, 'bundle-report.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');

const line = (label, g, r) => `  ${label.padEnd(16)} ${(g / KiB).toFixed(2).padStart(7)} KiB gzip   ${(r / KiB).toFixed(2).padStart(8)} KiB raw`;
console.log('[check-bundle] OwnMesh web bundle report');
console.log(line('first-load JS', initialJsGzip, initialJsRaw) + `   (budget ${BUDGET_JS / KiB} KiB)`);
console.log(line('first-load CSS', initialCssGzip, initialCssRaw) + `   (budget ${BUDGET_CSS / KiB} KiB)`);
console.log(`  initial JS chunks: ${[...initialJs].join(', ')}`);
console.log(`  initial CSS files: ${[...initialCss].join(', ') || '(none)'}`);
console.log('  lazy route chunks (gzip):');
for (const c of lazyChunks.slice(0, 20)) console.log(`    ${c.key.padEnd(42)} ${(c.gzip / KiB).toFixed(2).padStart(6)} KiB`);
if (problems.length) {
  console.error(`[check-bundle] ${problems.length} problem(s):`);
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}
console.log('[check-bundle] PASS — budgets and web-only bundle assertions satisfied');
