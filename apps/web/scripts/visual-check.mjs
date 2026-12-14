#!/usr/bin/env node
/* global window, document -- identifiers inside browser page.evaluate callbacks */
// Local visual self-check: serves the production build together with a synthetic
// in-process mock of GET /api/v1/* (including a live SSE stream), drives headless Microsoft
// Edge through playwright-core, and writes light/dark + zh-CN + compact screenshots and a
// report to apps/web/screenshots/. This is a visual QA aid only — not the real backend and
// not an end-to-end proof against the control plane.
//
// Usage: node scripts/visual-check.mjs   (after `npm run build`)
// Env: PLAYWRIGHT_CORE_PATH (optional path to a local playwright-core module)
//      EDGE_PATH (default Edge install path on Windows)
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const webRoot = resolve(here, '..');
const dist = resolve(webRoot, 'dist');
const outDir = resolve(webRoot, 'screenshots');
if (!existsSync(join(dist, 'index.html'))) {
  console.error('[visual-check] dist/index.html missing; run npm run build first');
  process.exit(1);
}
mkdirSync(outDir, { recursive: true });

const pwPath = process.env.PLAYWRIGHT_CORE_PATH ?? 'playwright-core';
const edgePath =
  process.env.EDGE_PATH ??
  ['C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe', 'C:/Program Files/Microsoft/Edge/Application/msedge.exe'].find((p) => existsSync(p));
if (!existsSync(pwPath)) {
  console.error(`[visual-check] playwright-core not found at ${pwPath}; skipping visual check`);
  process.exit(2);
}
if (!edgePath) {
  console.error('[visual-check] Microsoft Edge not found; skipping visual check');
  process.exit(2);
}
const require = createRequire(import.meta.url);
const { chromium } = require(pwPath);

/* ------------------------------------------------------------------------- */
/* Synthetic mock control plane                                               */
/* ------------------------------------------------------------------------- */
const NOW = Date.now();
const iso = (ms) => new Date(ms).toISOString();
const mockState = { authenticated: false, fresh: true };

const devices = [
  { id: 'dev-laptop', name: 'studio-laptop', kind: 'client', platform: 'windows', status: 'active', presentation: { title: 'Studio laptop', model: 'ThinkPad X1', order: 1 }, online: true, addresses: { ipv4: '100.64.0.11' }, last_seen: iso(NOW - 40_000), source_eligible: true, target_eligible: false, manageable: true, can_change_egress: true, egress_pref: 'hy2', access: { remote: 'control', files: 'write', clipboard: true }, created_at: iso(NOW - 86400_000 * 12) },
  { id: 'dev-server', name: 'media-server', kind: 'target', platform: 'linux', status: 'active', presentation: { title: 'Media server', model: 'OptiPlex 7010', order: 2 }, online: true, addresses: ['100.64.0.12'], last_seen: iso(NOW - 25_000), source_eligible: true, target_eligible: true, manageable: true, can_change_egress: true, egress_pref: 'mesh-socks', ssh_fingerprint: 'SHA256:cb1c0a5d5f1e3a7b9d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b', target_identity: { transport: 'linux-ssh', ssh_host_fingerprint: 'SHA256:cb1c0a5d5f1e3a7b9d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b', addresses: ['100.64.0.12'], certificate: { revision: 3, certificate_id: 'c0ffee0123456789abcdef0123456789' } }, created_at: iso(NOW - 86400_000 * 30) },
  { id: 'dev-proxy', name: 'travel-router', kind: 'proxy_only', platform: 'other', status: 'active', presentation: { title: 'Travel proxy', order: 3 }, online: true, addresses: [], last_seen: iso(NOW - 90_000), source_eligible: false, target_eligible: false, manageable: true },
  { id: 'dev-tablet', name: 'old-tablet', kind: 'client', platform: 'android', status: 'pending', presentation: { title: 'Old tablet', order: 4 }, online: false, addresses: [], last_seen: null, source_eligible: false, target_eligible: false, manageable: true },
  { id: 'dev-disabled', name: 'disabled-pc', kind: 'client', platform: 'windows', status: 'disabled', presentation: { title: 'Disabled PC', order: 5 }, online: false, addresses: [], last_seen: iso(NOW - 86400_000 * 3), source_eligible: false, target_eligible: false, manageable: true },
  { id: 'dev-revoked', name: 'retired-nas', kind: 'target', platform: 'linux', status: 'revoked', presentation: { title: 'Retired NAS', order: 6 }, online: false, addresses: [], last_seen: iso(NOW - 86400_000 * 9), source_eligible: false, target_eligible: false, manageable: false },
];

const rules = [
  { source: 'studio-laptop', target: 'media-server', source_id: 'dev-laptop', target_id: 'dev-server', remote: 'control', files: 'write', clipboard: true },
  { source: 'media-server', target: 'media-server', source_id: 'dev-server', target_id: 'dev-server', remote: 'deny', files: 'deny', clipboard: false },
].slice(0, 1);

const overview = {
  collected_at: iso(NOW - 4000),
  services: [
    { id: 'headscale', status: 'ok' },
    { id: 'egress', status: 'active' },
    { id: 'traffic_collector', status: 'ok' },
    { id: 'database', status: 'ok' },
  ],
  egress: { phase: 'active', registered_at: iso(NOW - 86400_000 * 14), metrics_url: 'https://100.64.0.3:9100/metrics', selected_pin: 'sha256:9c1f…a71e' },
  traffic: { available: true, source: 'hy2', range: 'live', upload_bytes: 188416, download_bytes: 1949696, stale: false, at: iso(NOW) },
  inventory: { revision: 9, stale: false, counts: { pending: 1, active: 3, disabled: 1, revoked: 1 } },
  activity: [
    { id: 'ev-1', at: iso(NOW - 3600_000), action: 'rename', device_name: 'studio-laptop', actor: 'owner' },
    { id: 'ev-2', at: iso(NOW - 7200_000), action: 'enroll', device_name: 'media-server', actor: 'owner' },
    { id: 'ev-3', at: iso(NOW - 9000_000), action: 'set-access', device_name: 'studio-laptop', actor: 'owner' },
  ],
};

function trafficPayload(range, source, device) {
  const count = 48;
  const now = Date.now();
  const stepMs = range === '30d' ? 86400_000 : range === '7d' ? 3600_000 * 3 : range === '24h' ? 1800_000 : 6000;
  const points = [];
  for (let i = 0; i < count; i++) {
    const at = iso(now - (count - 1 - i) * stepMs);
    if (i >= 19 && i <= 21) {
      points.push(null);
      continue;
    }
    if (i === count - 1) {
      points.push({ at, upload_bps: null, download_bps: null });
      continue;
    }
    const wave = 0.5 + 0.5 * Math.sin((i / count) * Math.PI * 2.2 - 0.6);
    const spike = i > 30 ? 1.25 : 1;
    const down = Math.round((260_000 + wave * 1_580_000 + (i % 5) * 52_000) * spike);
    const up = Math.round(46_000 + wave * 160_000 + (i % 4) * 9_000);
    points.push({ at, upload_bps: up, download_bps: down });
  }
  return {
    range,
    source: source ?? 'all',
    device: device ?? null,
    generated_at: iso(now),
    stale: false,
    interval: `${stepMs / 1000}s`,
    total: { upload_bytes: 641_728_512, download_bytes: 5_176_770_560 },
    devices: [
      { device: 'studio-laptop', upload_bytes: 398_458_880, download_bytes: 3_328_149_504 },
      { device: 'media-server', upload_bytes: 243_269_632, download_bytes: 1_848_621_056 },
    ],
    points,
  };
}

function json(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon' };

const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  const p = url.pathname;
  if (p.startsWith('/api/v1/')) {
    if (p === '/api/v1/session') {
      if (!mockState.authenticated) return json(res, 200, { authenticated: false, totp_required: false, https: true, fresh: false, fresh_until: null, session: null });
      return json(res, 200, {
        authenticated: true,
        csrf: 'csrf-visual',
        device: { id: 'dev-laptop', name: 'studio-laptop', kind: 'client' },
        totp_required: false,
        https: true,
        fresh: mockState.fresh,
        fresh_until: mockState.fresh ? iso(Date.now() + 300_000) : null,
        session: { id: 'sess-current', expires_at: iso(Date.now() + 8 * 3600_000) },
      });
    }
    if (p === '/api/v1/restore/status') return json(res, 200, { quarantined: false });
    if (p === '/api/v1/well-known/mesh') {
      return json(res, 200, {
        instance_id: 'inst_example',
        api_base: '/api/v1',
        contract_version: '1.0.0',
        min_client_version: '1.0.0',
        origin: 'https://admin.example.test',
        portal_origin: 'https://mesh.example.test',
        internal_origin: 'https://internal.example.test',
        headscale_url: 'https://hs.example.test',
        updated_at: iso(NOW - 600_000),
        authority_keys: [
          { kid: 'ta_k0', purpose: 'target-authority', status: 'active', not_before: '2025-01-01T00:00:00Z', not_after: '2027-01-01T00:00:00Z' },
          { kid: 'ta_k1', purpose: 'target-authority', status: 'next', not_before: '2026-01-01T00:00:00Z', not_after: '2028-01-01T00:00:00Z' },
        ],
      });
    }
    if (!mockState.authenticated) return json(res, 401, { type: 'urn:ownmesh:problem:session_invalid', code: 'session_invalid', status: 401, title: 'Session invalid' });
    if (p === '/api/v1/overview') return json(res, 200, overview);
    if (p === '/api/v1/devices') return json(res, 200, { devices, activity: overview.activity, inventory: { revision: 9, stale: false } });
    if (p === '/api/v1/access') {
      return json(res, 200, {
        sources: devices.filter((d) => d.source_eligible).map((d) => ({ id: d.id, name: d.name, title: d.presentation.title, kind: d.kind })),
        targets: devices.filter((d) => d.target_eligible).map((d) => ({ id: d.id, name: d.name, title: d.presentation.title, kind: d.kind })),
        rules,
        policy_revision: 11,
      });
    }
    if (p === '/api/v1/sessions') {
      return json(res, 200, {
        sessions: [
          { id: 'sess-current', address: '100.64.0.11', device: 'studio-laptop', device_id: 'dev-laptop', kind: 'client', created_at: iso(NOW - 7200_000), last_used_at: iso(NOW - 20_000), fresh: true, fresh_until: iso(NOW + 280_000), current: true },
          { id: 'sess-other', address: '100.64.0.12', device: 'media-server', device_id: 'dev-server', kind: 'target', created_at: iso(NOW - 86400_000), last_used_at: iso(NOW - 3600_000), fresh: false, fresh_until: null, current: false },
        ],
        totp_enabled: true,
        https: true,
      });
    }
    if (p === '/api/v1/trusted-devices') {
      return json(res, 200, { keys: [{ id: 'key-1', device: 'studio-laptop', device_id: 'dev-laptop', kind: 'client', label: 'Work laptop — Edge', created_at: iso(NOW - 86400_000 * 20), last_used_at: iso(NOW - 5400_000) }], limit: 8 });
    }
    if (p === '/api/v1/traffic/stream') {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
      let tick = 0;
      const send = () => {
        tick += 1;
        const up = 176_000 + Math.round(Math.sin(tick / 2) * 26_000);
        const down = 1_880_000 + Math.round(Math.cos(tick / 2.4) * 260_000);
        res.write(`id: ${tick}\nevent: traffic\ndata: ${JSON.stringify({ current: { upload_bps: up, download_bps: down, at: iso(Date.now()) }, stale: false })}\n\n`);
      };
      send();
      const timer = setInterval(send, 2000);
      req.on('close', () => clearInterval(timer));
      return undefined;
    }
    if (p === '/api/v1/traffic') {
      const range = url.searchParams.get('range') ?? '5m';
      if (range === 'live') {
        return json(res, 200, { range: 'live', generated_at: iso(Date.now()), stale: false, current: { upload_bps: 188_416, download_bps: 1_949_696, at: iso(Date.now()) } });
      }
      return json(res, 200, trafficPayload(range, url.searchParams.get('source'), url.searchParams.get('device')));
    }
    return json(res, 404, { type: 'urn:ownmesh:problem:not_found', code: 'not_found', status: 404, title: 'Not Found' });
  }

  // Static files + SPA fallback.
  let rel = normalize(decodeURIComponent(p)).replace(/^([/\\])+/, '');
  if (rel === '' || rel === '/') rel = 'index.html';
  let file = resolve(dist, rel);
  if (!file.startsWith(dist)) return res.writeHead(403).end();
  if (!existsSync(file) || statSync(file).isDirectory()) file = join(dist, 'index.html');
  res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' });
  res.end(readFileSync(file));
});

await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;
const browser = await chromium.launch({ executablePath: edgePath, headless: true });
const report = { generatedAt: new Date().toISOString(), baseUrl: base, screenshots: [], issues: [], overflow: [] };

async function newContext({ width, height, theme, locale, mobile = false }) {
  const context = await browser.newContext({
    viewport: { width, height },
    deviceScaleFactor: mobile ? 2 : 1,
    isMobile: mobile,
    hasTouch: mobile,
    locale: locale === 'zh-CN' ? 'zh-CN' : 'en-US',
    colorScheme: theme,
  });
  await context.addInitScript(
    ({ theme, locale }) => {
      try {
        localStorage.setItem('ownmesh.theme', theme);
        localStorage.setItem('ownmesh.locale', locale);
      } catch {
        /* ignore */
      }
    },
    { theme, locale },
  );
  return context;
}

async function shoot(page, name, { waitFor, overflowCheck = true, settle = 500 } = {}) {
  if (waitFor) {
    try {
      await page.waitForSelector(waitFor, { timeout: 8000 });
    } catch {
      report.issues.push(`${name}: selector ${waitFor} not found`);
    }
  }
  await page.waitForTimeout(settle);
  const file = join(outDir, `${name}.png`);
  await page.screenshot({ path: file, fullPage: false });
  if (overflowCheck) {
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (overflow > 1) report.overflow.push({ name, overflowPx: overflow });
  }
  let heading = '';
  try {
    heading = await page.locator('h1').first().innerText({ timeout: 1000 });
  } catch {
    heading = '';
  }
  report.screenshots.push({ name, heading, file: `screenshots/${name}.png` });
}

async function runDesktopSuite({ prefix, theme, locale, pages, viewport }) {
  const context = await newContext({ ...viewport, theme, locale });
  const page = await context.newPage();
  page.on('pageerror', (err) => report.issues.push(`${prefix}: pageerror ${err.message}`));
  page.on('console', (msg) => {
    if (msg.type() === 'error') report.issues.push(`${prefix}: console ${msg.text().slice(0, 200)}`);
  });

  mockState.authenticated = false;
  await page.goto(`${base}/login`, { waitUntil: 'domcontentloaded' });
  await shoot(page, `${prefix}-login`, { waitFor: '[data-testid="login-form"]' });

  mockState.authenticated = true;
  mockState.fresh = true;
  for (const item of pages) {
    await page.goto(`${base}${item.path}`, { waitUntil: 'domcontentloaded' });
    if (item.before) await item.before(page);
    await shoot(page, `${prefix}-${item.name}`, { waitFor: item.waitFor, settle: item.settle ?? 650 });
    if (item.after) await item.after(page);
  }
  await context.close();
}

try {
  // Desktop light (EN): every page.
  await runDesktopSuite({
    prefix: 'desktop-light',
    theme: 'light',
    locale: 'en',
    viewport: { width: 1440, height: 940 },
    pages: [
      { name: 'overview', path: '/overview', waitFor: '[data-testid="orbit-node-studio-laptop"]', before: async (page) => page.click('[data-testid="orbit-node-studio-laptop"]') },
      { name: 'devices', path: '/devices', waitFor: 'table' },
      { name: 'devices-detail', path: '/devices?device=dev-server', waitFor: '[data-testid="device-drawer"]', settle: 700, after: async (page) => page.keyboard.press('Escape') },
      { name: 'permissions', path: '/permissions', waitFor: '[role="radio"]' },
      { name: 'traffic', path: '/traffic', waitFor: 'path.rc__line--download', settle: 900 },
      { name: 'security', path: '/security', waitFor: 'text=Active sessions' },
      { name: 'security-trusted', path: '/security#trusted', waitFor: 'text=Work laptop — Edge' },
      { name: 'security-account', path: '/security#account', waitFor: 'text=Audit summary', settle: 900 },
      { name: 'settings', path: '/settings', waitFor: 'text=inst_example' },
      { name: 'settings-about', path: '/settings#about', waitFor: 'text=GPL-3.0-or-later' },
      { name: 'onboarding', path: '/onboarding', waitFor: 'text=How a device joins' },
    ],
  });

  // Desktop dark (EN): key screens.
  await runDesktopSuite({
    prefix: 'desktop-dark',
    theme: 'dark',
    locale: 'en',
    viewport: { width: 1440, height: 940 },
    pages: [
      { name: 'overview', path: '/overview', waitFor: '[data-testid="orbit-node-studio-laptop"]', before: async (page) => page.click('[data-testid="orbit-node-studio-laptop"]') },
      { name: 'devices', path: '/devices', waitFor: 'table' },
      { name: 'permissions', path: '/permissions', waitFor: '[role="radio"]' },
      { name: 'traffic', path: '/traffic', waitFor: 'path.rc__line--download', settle: 900 },
      { name: 'security', path: '/security', waitFor: 'text=Active sessions' },
      { name: 'onboarding', path: '/onboarding', waitFor: 'text=How a device joins' },
      { name: 'settings', path: '/settings', waitFor: 'text=inst_example' },
    ],
  });

  // Desktop light zh-CN: login, overview, devices, traffic.
  await runDesktopSuite({
    prefix: 'desktop-zh',
    theme: 'light',
    locale: 'zh-CN',
    viewport: { width: 1440, height: 940 },
    pages: [
      { name: 'overview', path: '/overview', waitFor: '[data-testid="orbit-node-studio-laptop"]' },
      { name: 'devices', path: '/devices', waitFor: 'table' },
      { name: 'traffic', path: '/traffic', waitFor: 'path.rc__line--download', settle: 900 },
    ],
  });

  // Compact light 390×844 (EN): all primary pages + drawer, with overflow checks.
  await runDesktopSuite({
    prefix: 'compact-light',
    theme: 'light',
    locale: 'en',
    viewport: { width: 390, height: 844 },
    pages: [
      { name: 'overview', path: '/overview', waitFor: '[data-testid="orbit-node-studio-laptop"]' },
      { name: 'devices', path: '/devices', waitFor: '.dev-row' },
      { name: 'devices-detail', path: '/devices?device=dev-server', waitFor: '[data-testid="device-drawer"]', settle: 700, after: async (page) => page.keyboard.press('Escape') },
      { name: 'permissions', path: '/permissions', waitFor: '[role="radio"]' },
      { name: 'traffic', path: '/traffic', waitFor: 'path.rc__line--download', settle: 900 },
      { name: 'security', path: '/security', waitFor: 'text=Active sessions' },
      { name: 'onboarding', path: '/onboarding', waitFor: 'text=How a device joins' },
      { name: 'settings', path: '/settings', waitFor: 'text=inst_example' },
    ],
  });

  // Compact dark 360×800 (EN): login + overview + traffic.
  await runDesktopSuite({
    prefix: 'compact-dark',
    theme: 'dark',
    locale: 'en',
    viewport: { width: 360, height: 800 },
    pages: [
      { name: 'overview', path: '/overview', waitFor: '[data-testid="orbit-node-studio-laptop"]' },
      { name: 'traffic', path: '/traffic', waitFor: 'path.rc__line--download', settle: 900 },
    ],
  });
} finally {
  await browser.close();
  server.close();
}

writeFileSync(join(outDir, 'visual-report.json'), JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(`[visual-check] wrote ${report.screenshots.length} screenshots to screenshots/`);
if (report.issues.length || report.overflow.length) {
  console.error(`[visual-check] issues: ${report.issues.length}, overflow: ${report.overflow.length}`);
  for (const i of report.issues.slice(0, 12)) console.error('  - ' + i);
  for (const o of report.overflow.slice(0, 12)) console.error(`  - overflow ${o.name}: ${o.overflowPx}px`);
  process.exitCode = 1;
} else {
  console.log('[visual-check] no console/page errors and no horizontal overflow detected');
}
