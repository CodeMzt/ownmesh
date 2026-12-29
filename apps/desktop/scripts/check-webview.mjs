#!/usr/bin/env node
// Exercise the production renderer against a loopback RFB fixture under the
// release CSP. Native IPC is simulated. No real desktop, credentials or files.
import { chromium } from 'playwright-core';
import { WebSocketServer } from 'ws';
import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import { extname } from 'node:path';
import assert from 'node:assert/strict';

const root = new URL('../dist/', import.meta.url);
const csp = JSON.parse(readFileSync(new URL('../src-tauri/tauri.conf.json', import.meta.url))).app.security.csp;
const executablePath = process.env.EDGE_PATH ?? [
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe', '/usr/bin/chromium', '/usr/bin/google-chrome',
].find(existsSync);
if (!executablePath) throw new Error('Set EDGE_PATH to a local Chromium browser');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
const server = createServer((req, res) => {
  const name = req.url === '/files' ? 'index.html' :
    /^\/assets\/[a-zA-Z0-9._-]+\.(?:js|css|svg)$/.test(req.url) ? req.url.slice(1) : null;
  if (!name || !existsSync(new URL(name, root))) return res.writeHead(404).end();
  res.writeHead(200, {
    'Content-Type': types[extname(name)] + '; charset=utf-8',
    'Content-Security-Policy': csp, 'Cache-Control': 'no-store',
  }).end(readFileSync(new URL(name, root)));
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const port = server.address().port;
const origin = 'http://127.0.0.1:' + port;
const path = '/rfb?token=' + randomBytes(32).toString('base64url');
const ws = new WebSocketServer({ server, maxPayload: 4096 });
let accepted = false, badWire = false, sentFrame = false;
const wire = [];
ws.on('connection', (socket, req) => {
  if (accepted || req.headers.origin !== origin || req.url !== path) return socket.terminate();
  accepted = true;
  socket.send(Buffer.from('RFB 003.008\n'));
  let stage = 0;
  let pending = Buffer.alloc(0);
  const fail = () => { badWire = true; socket.terminate(); };
  socket.on('error', () => {});
  socket.on('message', data => {
    wire.push([stage, data.length, data[0]]);
    pending = Buffer.concat([pending, data]);
    if (pending.length > 4096) return fail();
    while (pending.length) {
      const type = pending[0];
      if (stage === 3 && type === 2 && pending.length < 4) return;
      const length = stage === 0 ? 12 : stage < 3 ? 1 :
        type === 0 ? 20 : type === 2 ? 4 + 4 * pending.readUInt16BE(2) : type === 3 ? 10 : 0;
      if (!length) return fail();
      if (pending.length < length) return;
      const message = pending.subarray(0, length);
      pending = pending.subarray(length);
      if (stage === 0) {
        if (message.toString() !== 'RFB 003.008\n') return fail();
        socket.send(Buffer.from([1, 1]));
        stage++;
      } else if (stage === 1) {
        if (type !== 1) return fail();
        socket.send(Buffer.alloc(4));
        stage++;
      } else if (stage === 2) {
        const init = Buffer.alloc(28);
        init.writeUInt16BE(640, 0);
        init.writeUInt16BE(480, 2);
        Buffer.from([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]).copy(init, 4);
        init.writeUInt32BE(4, 20);
        init.write('test', 24);
        socket.send(init);
        stage++;
      } else if (type === 3 && !sentFrame) {
        const update = Buffer.alloc(16 + 16);
        update.writeUInt16BE(1, 2);
        update.writeUInt16BE(2, 8);
        update.writeUInt16BE(2, 10);
        update.fill(Buffer.from([16, 32, 48, 0]), 16);
        socket.send(update);
        sentFrame = true;
      }
    }
  });
});

let browser, page;
try {
  browser = await chromium.launch({ executablePath, headless: true, chromiumSandbox: true });
  page = await browser.newPage({ viewport: { width: 840, height: 580 }, locale: 'en-US' });
  page.setDefaultTimeout(7500);
  await page.route('**/*', route => route.request().url().startsWith(origin + '/') ? route.continue() : route.abort());
  const violations = [];
  page.on('pageerror', err => violations.push(err.name));
  await page.addInitScript(({ port, url }) => {
    const handlers = new Map();
    let handler = 0;
    window.__violations = 0;
    window.__requests = [];
    window.__revoked = false;
    document.addEventListener('securitypolicyviolation', () => window.__violations++);
    window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
    window.__TAURI_INTERNALS__ = {
      transformCallback(fn) { handlers.set(++handler, fn); return handler; },
      unregisterCallback(id) { handlers.delete(id); },
      async invoke(cmd, args) {
        window.__requests.push(cmd);
        const expires = new Date(Date.now() + 300_000).toISOString();
        if (cmd === 'first_device_status') return null;
        if (cmd === 'device_key_needed') return null;
        if (cmd === 'session_state') return { configured: true, session: { authenticated: true, fresh: true } };
        if (cmd === 'plugin:event|listen') return args.handler;
        if (cmd === 'plugin:event|unlisten' || cmd === 'files_disconnect' || cmd === 'remote_disconnect') return;
        if (cmd === 'api_request') return { status: 200, ok: true, body: {} };
        if (cmd === 'inventory_fetch_verified') return {
          verified: true, expires, revoked_targets: window.__revoked ? ['dev_a'] : [], sessions_ended: [],
          targets: [{ target_id: 'dev_a', name: 'office-pc', certificate_valid_now: true,
            certificate: { certificate_id: 'c', revision: 1, not_after: expires },
            grant: { files: 'read', remote: 'view' }, revoked: false }],
        };
        if (cmd === 'files_connect') return { target_id: 'dev_a', session_id: 'files_a', remote_root_id: 'remote_a', read_only: true };
        if (cmd === 'files_list' && args.root_id === 'remote_a' && args.session_id === 'files_a') return [
          { directory: true, name: 'Documents', size_bytes: null, modified_unix_s: null },
          { directory: false, name: 'example.txt', size_bytes: '1048', modified_unix_s: 1782028800 },
        ];
        if (cmd === 'remote_connect' && args.mode === 'view') return {
          target_id: 'dev_a', session_id: 'view_a', effective_mode: 'view', host_key_verified: true,
        };
        if (cmd === 'remote_start_rfb') return { session_id: 'view_a', ws_url: url, port, single_use: true };
        throw new Error('Unexpected test IPC');
      },
    };
  }, { port, url: 'ws://127.0.0.1:' + port + path });
  await page.goto(origin + '/files');
  await page.getByText('Browse files', { exact: true }).click();
  await page.getByText('example.txt', { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.__requests.some(s => s.startsWith('remote_'))), false);
  await page.getByRole('button', { name: 'Remote desktop' }).click();
  assert.equal(new URL(page.url()).pathname, '/remote/dev_a');
  await page.getByText('View screen', { exact: true }).click();
  await page.waitForFunction(() => {
    const canvas = document.querySelector('.desk-display canvas');
    if (!canvas || !canvas.width) return false;
    const pixel = canvas.getContext('2d').getImageData(0, 0, 1, 1).data;
    return pixel[0] === 48 && pixel[1] === 32 && pixel[2] === 16;
  });
  assert.ok(accepted && sentFrame);
  await page.waitForFunction(() => {
    const frame = document.querySelector('.desk-display canvas')?.getBoundingClientRect();
    return frame && frame.width > 0 && frame.height > 0 &&
      frame.top >= 0 && frame.bottom <= innerHeight && frame.left >= 0 && frame.right <= innerWidth;
  });
  await page.locator('.desk-display canvas').click();
  await page.keyboard.press('a');
  await page.evaluate(() => {
    window.__frame = document.querySelector('.desk-display canvas');
    window.__revoked = true;
  });
  await page.getByText('Refresh devices', { exact: true }).click();
  await page.locator('.desk-display canvas').waitFor({ state: 'detached' });
  assert.equal(await page.evaluate(() => window.__frame.width + window.__frame.height), 0);
  assert.equal(await page.evaluate(() => window.__violations), 0);
  assert.equal(await page.evaluate(() => window.__requests.includes('files_disconnect') && window.__requests.includes('remote_disconnect')), true);
  assert.equal((await page.content()).includes(path), false);
  assert.equal(badWire, false);
  assert.deepEqual(violations, []);
  console.log('PASS: production bundle, release CSP, read-only directory, noVNC pixel, input disabled, withdrawal clears frame');
} catch (error) {
  // Browser connection errors can include URLs. Never echo raw errors.
  console.error('Renderer test failed:', error.name, 'connected:', accepted, 'frame sent:', sentFrame, 'wire rejected:', badWire,
    'wire types:', wire.slice(0, 12), 'CSP:', await page?.evaluate(() => window.__violations).catch(() => 'unknown'));
  process.exitCode = 1;
} finally {
  await browser?.close();
  for (const socket of ws.clients) socket.terminate();
  ws.close();
  server.close();
}
