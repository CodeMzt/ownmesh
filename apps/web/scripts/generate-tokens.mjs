#!/usr/bin/env node
// Generates src/styles/tokens.css from contracts/design/tokens.json and copies the
// brand SVGs from design/brand/ into src/assets/brand/ and public/brand/.
// Feature CSS must never contain raw hex colors or pixel font sizes; everything is
// expressed through the generated --om-* custom properties.
import { mkdirSync, readFileSync, writeFileSync, copyFileSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const repoRoot = resolve(webRoot, '..', '..');
const tokensPath = resolve(repoRoot, 'contracts', 'design', 'tokens.json');
const versionPath = resolve(repoRoot, 'contracts', 'version.json');
const outPath = resolve(webRoot, 'src', 'styles', 'tokens.css');

const tokens = JSON.parse(readFileSync(tokensPath, 'utf8'));
const version = existsSync(versionPath) ? JSON.parse(readFileSync(versionPath, 'utf8')) : null;

const kebab = (name) =>
  name
    .replace(/\./g, '-')
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .toLowerCase();

const semantic = tokens.color.semantic;
const component = tokens.color.component;
const glass = tokens.glass;
const shadow = tokens.shadow;
const typography = tokens.typography;
const spacing = tokens.spacing;
const radius = tokens.radius;
const sizing = tokens.sizing;
const motion = tokens.motion;
const breakpoints = tokens.breakpoints;

/** Resolve a component token reference like "surface.inverse" to its CSS variable. */
function refToVar(ref) {
  if (ref in semantic) return `var(--om-${kebab(ref)})`;
  throw new Error(`Unknown component token reference: ${ref}`);
}

const lines = [];
const push = (...xs) => lines.push(...xs);

push('/* ==========================================================================');
push(' * OwnMesh design tokens — GENERATED FILE, DO NOT EDIT.');
push(' * Source: contracts/design/tokens.json' + (version ? ` (design tokens v${version.design_tokens_version ?? tokens.version})` : ''));
push(' * Regenerate: npm run generate:tokens (apps/web/scripts/generate-tokens.mjs)');
push(' * Layers: contracts/design/tokens.json -> CSS custom properties (--om-*).');
push(' * Feature CSS must consume these variables only (no raw hex, no px font sizes).');
push(' * ========================================================================== */');
push('');

push(':root {');
push('  color-scheme: light;');
push('');
push('  /* ---- color.semantic (light; first theme in tokens.json.themes) ---- */');
for (const [name, def] of Object.entries(semantic)) {
  push(`  --om-${kebab(name)}: ${def.light};`);
}
push('');
push('  /* ---- color.component (references semantic tokens) ---- */');
for (const [name, ref] of Object.entries(component)) {
  push(`  --om-${kebab(name)}: ${refToVar(ref)};`);
}
push('');
push('  /* ---- glass (light) ---- */');
for (const [name, def] of Object.entries(glass)) {
  if (typeof def !== 'object') continue;
  const v = def.light;
  const base = kebab(name);
  push(`  --om-${base}-bg: ${v.color};`);
  if (v.blurPx) push(`  --om-${base}-blur: ${v.blurPx}px;`);
  if (v.saturatePercent) push(`  --om-${base}-saturate: ${v.saturatePercent}%;`);
  if (v.insetTopPx) push(`  --om-${base}-inset: ${v.insetTopPx}px;`);
}
push('');
push('  /* ---- shadow (light) ---- */');
for (const [name, def] of Object.entries(shadow)) {
  push(`  --om-${kebab(name)}: ${def.light};`);
}
push('');
push('  /* ---- typography ---- */');
push(`  --om-font-family: ${typography.fontFamily.web};`);
push('  --om-font-mono: ui-monospace, "SF Mono", "Cascadia Mono", "Roboto Mono", "Noto Sans Mono", monospace;');
const num = (value, fallback) => {
  if (typeof value === 'number') return value;
  const m = String(value).match(/\d+(\.\d+)?/g);
  if (!m) return fallback;
  if (m.length === 1) return Number(m[0]);
  return Math.round((Number(m[0]) + Number(m[1])) / 2);
};
for (const [name, style] of Object.entries(typography.styles)) {
  const size = num(style.desktopPx, 14);
  const weight = style.weight === 650 ? 650 : style.weight;
  const lh = style.lineHeight;
  const tracking = style.tracking === '0' ? '0' : style.tracking;
  push(`  --om-text-${kebab(name)}-size: ${size}px;`);
  push(`  --om-text-${kebab(name)}-weight: ${weight};`);
  push(`  --om-text-${kebab(name)}-line-height: ${lh};`);
  push(`  --om-text-${kebab(name)}-tracking: ${tracking};`);
}
push('');

push('  /* ---- spacing (4 px base) ---- */');
for (const [step, px] of Object.entries(spacing.scale)) {
  push(`  --om-space-${step}: ${px}px;`);
}
push('');

push('  /* ---- radius ---- */');
for (const [name, value] of Object.entries(radius)) {
  if (typeof value !== 'number') continue;
  push(`  --om-radius-${kebab(name)}: ${name === 'pill' ? '999px' : `${num(value, value)}px`};`);
}
push('');

push('  /* ---- sizing.controls / touch / focus / navigation ---- */');
push(`  --om-control-compact: ${sizing.controls.desktopPointerCompactPx}px;`);
push(`  --om-control-tool: ${sizing.controls.desktopStandardToolPx}px;`);
push(`  --om-control-field: ${sizing.controls.fieldDesktopHeightPx}px;`);
push(`  --om-control-button-min: ${sizing.controls.buttonMinWidthDesktopPx}px;`);
push(`  --om-segmented-h: ${sizing.controls.segmentedHeightDesktopPx}px;`);
push(`  --om-switch-w: ${sizing.controls.switchTrackWidthPx}px;`);
push(`  --om-switch-h: ${sizing.controls.switchTrackHeightPx}px;`);
push(`  --om-switch-thumb: ${sizing.controls.switchThumbPx}px;`);
push(`  --om-touch-min: ${sizing.touch.minHitAreaPx}px;`);
push(`  --om-row-min: ${sizing.touch.listRowMinHeightPx}px;`);
push(`  --om-tabbar-item-h: ${sizing.touch.bottomTabItemHeightPx.split('-')[1] ?? '56'}px;` .replace('56px', '56px'));
push(`  --om-focus-width: ${sizing.focus.outlineWidthPx}px;`);
push(`  --om-focus-offset: ${sizing.focus.outlineOffsetPx}px;`);
push(`  --om-focus-halo: ${sizing.focus.softHaloWidthPx}px;`);
push(`  --om-nav-height: 60px;`);
push(`  --om-status-pill-h: ${tokens.components?.statusPill?.heightPx ?? 24}px;`);
push(`  --om-notice-radius: ${tokens.components?.notice?.radiusPx ?? 12}px;`);
push(`  --om-dialog-radius: ${tokens.components?.sheetDialog?.radiusPx ?? 12}px;`);
push(`  --om-dialog-max-w: 480px;`);
push(`  --om-content-max-w: 1280px;`);
push(`  --om-icon-chip: 40px;`);
push('');

push('  /* ---- motion ---- */');
push('  --om-motion-instant: 70ms;');
push('  --om-motion-fast: 140ms;');
push('  --om-motion-base: 210ms;');
push('  --om-motion-slow: 290ms;');
push(`  --om-ease-fast: ${motion.tokens['motion.fast'].easing};`);
push(`  --om-ease-base: ${motion.tokens['motion.base'].easing};`);
push(`  --om-ease-slow: ${motion.tokens['motion.slow'].easing};`);
push('');

push('  /* ---- stacking order (feature CSS must use these, never raw z-index) ---- */');
push('  --om-z-base: 0;');
push('  --om-z-sticky: 10;');
push('  --om-z-nav: 30;');
push('  --om-z-overlay: 50;');
push('  --om-z-dialog: 70;');
push('  --om-z-stepup: 90;');
push('  --om-z-toast: 110;');
push('  --om-z-skip: 120;');
push('}');
push('');

/* -------------------------------------------------------------------------- */
/* Dark theme                                                                  */
/* -------------------------------------------------------------------------- */
push(':root[data-theme="dark"] {');
push('  color-scheme: dark;');
for (const [name, def] of Object.entries(semantic)) {
  push(`  --om-${kebab(name)}: ${def.dark};`);
}
for (const [name, def] of Object.entries(glass)) {
  if (typeof def !== 'object') continue;
  const v = def.dark;
  const base = kebab(name);
  push(`  --om-${base}-bg: ${v.color};`);
  if (v.blurPx) push(`  --om-${base}-blur: ${v.blurPx}px;`);
  if (v.saturatePercent) push(`  --om-${base}-saturate: ${v.saturatePercent}%;`);
  if (v.insetTopPx) push(`  --om-${base}-inset: ${v.insetTopPx}px;`);
}
for (const [name, def] of Object.entries(shadow)) {
  push(`  --om-${kebab(name)}: ${def.dark};`);
}
push('}');
push('');

/* -------------------------------------------------------------------------- */
/* Compact typography / control sizing                                         */
/* -------------------------------------------------------------------------- */
const mobileNum = (value, fallback) => {
  const m = String(value).match(/\d+(\.\d+)?/g);
  if (!m) return fallback;
  if (m.length === 1) return Number(m[0]);
  return Math.round((Number(m[0]) + Number(m[1])) / 2);
};
push(`@media (max-width: ${breakpoints.compact.maxPx}px) {`);
push('  :root {');
for (const [name, style] of Object.entries(typography.styles)) {
  const size = mobileNum(style.mobilePx, num(style.desktopPx, 14));
  push(`    --om-text-${kebab(name)}-size: ${size}px;`);
}
push(`    --om-control-field: ${num(sizing.controls.fieldMobileHeightPx, 48)}px;`);
push('    --om-segmented-h: 38px;');
push('  }');
push('}');
push('');

/* -------------------------------------------------------------------------- */
/* Glass fallbacks: no backdrop-filter, reduced transparency                   */
/* -------------------------------------------------------------------------- */
const fallbackSelectors = ':root, :root[data-theme="dark"]';
push('/* Glass falls back to solid surfaces when blur is unsupported or transparency is reduced. */');
push('@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px))) {');
push(`  ${fallbackSelectors} {`);
push('    --om-glass-nav-bg: var(--om-surface-card);');
push('    --om-glass-float-bg: var(--om-surface-card);');
push('  }');
push('}');
push('@media (prefers-reduced-transparency: reduce) {');
push(`  ${fallbackSelectors} {`);
push('    --om-glass-nav-bg: var(--om-surface-card);');
push('    --om-glass-float-bg: var(--om-surface-elevated);');
push('  }');
push('}');
push(':root[data-reduced-transparency="true"] {');
push('  --om-glass-nav-bg: var(--om-surface-card);');
push('  --om-glass-float-bg: var(--om-surface-elevated);');
push('}');
push('');

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, lines.join('\n'), 'utf8');

/* -------------------------------------------------------------------------- */
/* Brand assets: copy the canonical SVGs from design/brand/                   */
/* -------------------------------------------------------------------------- */
const brandDir = resolve(repoRoot, 'design', 'brand');
const brandFiles = [
  'ownmesh-mark.svg',
  'ownmesh-mark-dark.svg',
  'ownmesh-wordmark.svg',
  'ownmesh-wordmark-dark.svg',
  'ownmesh-wordmark-only.svg',
  'ownmesh-wordmark-only-dark.svg',
];
const assetOut = resolve(webRoot, 'src', 'assets', 'brand');
const publicOut = resolve(webRoot, 'public', 'brand');
mkdirSync(assetOut, { recursive: true });
mkdirSync(publicOut, { recursive: true });
for (const file of brandFiles) {
  const src = resolve(brandDir, file);
  if (!existsSync(src)) throw new Error(`Missing brand asset: ${src}`);
  copyFileSync(src, resolve(assetOut, file));
}
for (const file of ['ownmesh-favicon.svg', 'ownmesh-mark.svg', 'ownmesh-mark-dark.svg', 'ownmesh-app-icon.svg']) {
  const src = resolve(brandDir, file);
  if (existsSync(src)) copyFileSync(src, resolve(publicOut, file));
}

console.log(
  `[generate-tokens] wrote ${lines.length} lines from tokens.json v${tokens.version} and copied ${brandFiles.length} brand SVGs`,
);
