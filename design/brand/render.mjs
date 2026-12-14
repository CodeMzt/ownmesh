#!/usr/bin/env node
/**
 * OwnMesh brand-asset renderer.
 *
 * Renders the brand sheet, light/dark preview pages, social previews and
 * 1024 px app-icon PNGs with the local Microsoft Edge via playwright-core,
 * then validates that every SVG is self-contained (no external assets, no
 * embedded fonts, no <text>).
 *
 * Usage:
 *   node render.mjs
 *
 * Environment overrides (all optional):
 *   EDGE_PATH         Full path to msedge.exe / chrome.exe
 *   PLAYWRIGHT_CORE   Path to the playwright-core module directory
 *   CHROMIUM_PATH     Alias for EDGE_PATH
 *
 * playwright-core is resolved from PLAYWRIGHT_CORE, a local node_modules install,
 * or NODE_PATH; the browser is discovered from common Edge/Chrome locations.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const SHOTS = path.join(HERE, 'shots');
fs.mkdirSync(SHOTS, { recursive: true });

/* ----------------------------- locate tools ----------------------------- */
function loadPlaywright() {
  const candidates = [
    process.env.PLAYWRIGHT_CORE,
    'playwright-core',
    require.resolve('playwright-core')
  ].filter(Boolean);
  for (const c of candidates) {
    try { return require(c); } catch { /* try next */ }
  }
  throw new Error('playwright-core not found. Set PLAYWRIGHT_CORE to its module directory.');
}

function findBrowser() {
  const candidates = [
    process.env.EDGE_PATH,
    process.env.CHROMIUM_PATH,
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Google/Chrome/Application/chrome.exe'
  ].filter(Boolean);
  const hit = candidates.find((p) => fs.existsSync(p));
  if (!hit) throw new Error('No Edge/Chrome executable found. Set EDGE_PATH.');
  return hit;
}

const fileUrl = (p, query = '') => pathToFileURL(p).href + query;

/* --------------------------- validate SVG sources ------------------------ */
function validateSvgs() {
  const files = fs.readdirSync(HERE).filter((f) => /^ownmesh-.*\.svg$/.test(f)).sort();
  const problems = [];
  for (const f of files) {
    const s = fs.readFileSync(path.join(HERE, f), 'utf8');
    const stripped = s.replace(/xmlns="http:\/\/www\.w3\.org\/2000\/svg"/g, '');
    if (/https?:\/\//i.test(stripped)) problems.push(`${f}: external URL`);
    if (/<image\b|<script\b|@font-face|data:image|<!ENTITY/i.test(s)) problems.push(`${f}: embedded raster/font/script`);
    if (/<text\b|<tspan\b/i.test(s)) problems.push(`${f}: contains live <text>`);
    if (!/viewBox="0 0 \d+(\.\d+)? \d+(\.\d+)?/.test(s)) problems.push(`${f}: missing viewBox`);
  }
  if (problems.length) throw new Error('SVG validation failed:\n  ' + problems.join('\n  '));
  console.log(`SVG validation OK — ${files.length} files, all self-contained with outlined type.`);
  return files;
}

/* -------------------------------- render -------------------------------- */
async function main() {
  validateSvgs();
  const { chromium } = loadPlaywright();
  const executablePath = findBrowser();
  console.log(`Browser: ${executablePath}`);

  const browser = await chromium.launch({
    executablePath,
    headless: true,
    args: ['--force-color-profile=srgb', '--disable-lcd-text', '--hide-scrollbars']
  });
  const errors = [];
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    deviceScaleFactor: 1,
    colorScheme: 'light',
    reducedMotion: 'no-preference'
  });
  const page = await context.newPage();
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push('console: ' + m.text()); });
  page.on('requestfailed', (r) => errors.push('requestfailed: ' + r.url()));

  async function audit(label) {
    const info = await page.evaluate(() => {
      const broken = [...document.images].filter((i) => !i.complete || i.naturalWidth === 0).map((i) => i.getAttribute('src'));
      return { broken, w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight };
    });
    if (info.broken.length) throw new Error(`${label}: broken images: ${info.broken.join(', ')}`);
    return info;
  }

  /* 1 — brand sheet (1440 wide, full height) */
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.goto(fileUrl(path.join(HERE, 'brand-sheet.html')));
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(450);
  const sheet = await audit('brand-sheet');
  if (sheet.w > 1440) throw new Error(`brand-sheet: horizontal overflow (${sheet.w}px)`);
  await page.screenshot({ path: path.join(SHOTS, 'brand-sheet.png'), fullPage: true });
  await page.screenshot({ path: path.join(HERE, 'brand-sheet.png'), fullPage: true });
  console.log(`brand-sheet.png          1440 × ${sheet.h}`);

  /* 2 — preview light / dark (1440 × 900) */
  for (const theme of ['light', 'dark']) {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(fileUrl(path.join(HERE, 'preview.html'), `?theme=${theme}`));
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(350);
    const info = await audit('preview-' + theme);
    if (info.w > 1440 || info.h > 900) throw new Error(`preview-${theme}: overflow ${info.w}×${info.h}`);
    await page.screenshot({ path: path.join(SHOTS, `preview-${theme}.png`), fullPage: false });
    console.log(`shots/preview-${theme}.png  1440 × 900`);
  }

  /* 3 — social preview 1200 × 630 */
  await page.setViewportSize({ width: 1200, height: 630 });
  await page.goto(fileUrl(path.join(HERE, 'ownmesh-social.svg')));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(SHOTS, 'social-preview.png'), fullPage: false });
  console.log('shots/social-preview.png 1200 × 630');

  /* 4 — GitHub's recommended 1280 × 640 (centre-cropped from the same card) */
  const dataUri = (file) => 'data:image/svg+xml;base64,' + fs.readFileSync(path.join(HERE, file)).toString('base64');
  await page.setViewportSize({ width: 1280, height: 640 });
  await page.goto('about:blank');
  await page.setContent(`<!doctype html><html><body style="margin:0;background:#0F0F10">
    <div style="width:1280px;height:640px;overflow:hidden"><img src="${dataUri('ownmesh-social.svg')}" style="display:block;width:1280px;height:672px;margin-top:-16px"></div>
  </body></html>`);
  await page.waitForFunction(() => [...document.images].every((i) => i.complete && i.naturalWidth > 0));
  await page.waitForTimeout(200);
  await page.screenshot({ path: path.join(SHOTS, 'social-preview-1280x640.png'), fullPage: false });
  console.log('shots/social-preview-1280x640.png 1280 × 640 (GitHub social preview)');

  /* 5 — app icon PNG exports with transparent corners */
  await page.setViewportSize({ width: 1024, height: 1024 });
  for (const [variant, file] of [['light', 'ownmesh-app-icon.svg'], ['dark', 'ownmesh-app-icon-dark.svg']]) {
    await page.setContent(`<!doctype html><html><body style="margin:0;background:transparent">
      <img src="${dataUri(file)}" style="display:block;width:1024px;height:1024px">
    </body></html>`);
    await page.waitForFunction(() => [...document.images].every((i) => i.complete && i.naturalWidth > 0));
    await page.waitForTimeout(150);
    await page.screenshot({ path: path.join(SHOTS, `app-icon-${variant}-1024.png`), omitBackground: true, fullPage: false });
    console.log(`shots/app-icon-${variant}-1024.png 1024 × 1024 (transparent corners)`);
  }

  /* 6 — adaptive icon layers (HarmonyOS / Android) at 1024 px */
  const layers = [
    ['ownmesh-icon-foreground.svg', 'adaptive-foreground.png'],
    ['ownmesh-icon-foreground-dark.svg', 'adaptive-foreground-dark.png'],
    ['ownmesh-icon-background.svg', 'adaptive-background.png'],
    ['ownmesh-icon-background-dark.svg', 'adaptive-background-dark.png'],
    ['ownmesh-icon-monochrome.svg', 'adaptive-monochrome.png']
  ];
  for (const [svg, png] of layers) {
    const transparent = svg.includes('foreground') || svg.includes('monochrome');
    await page.setContent(`<!doctype html><html><body style="margin:0;background:${transparent ? 'transparent' : '#FAF9F6'}">
      <img src="${dataUri(svg)}" style="display:block;width:1024px;height:1024px">
    </body></html>`);
    await page.waitForFunction(() => [...document.images].every((i) => i.complete && i.naturalWidth > 0));
    await page.waitForTimeout(120);
    await page.screenshot({ path: path.join(SHOTS, png), omitBackground: transparent, fullPage: false });
    console.log(`shots/${png} 1024 × 1024`);
  }

  await browser.close();
  if (errors.length) throw new Error('Rendering reported errors:\n  ' + errors.join('\n  '));
  console.log('\nAll renders complete — no console errors, no broken images.');
}

main().catch((err) => { console.error('\nFAILED:', err.message); process.exit(1); });
