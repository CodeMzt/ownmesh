// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import test from 'node:test';

const read = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');
const src = read('tools/vpn-napi/VpnPlatform.ets');
const code = read('entry/src/main/ets/services/Json.ets').replaceAll('export ', '') +
  src.slice(src.indexOf('function isValidIpv4('), src.indexOf('function isValidIpv6(')) +
  src.slice(src.indexOf('async function physicalAddresses('), src.indexOf('export class VpnPlatform'));
const configure = new Function('connection', stripTypeScriptTypes(code) + '\nreturn platformConfig')({
  getConnectionProperties: async () => ({ dnses: [] }),
});

const portal = 'mesh.example.test';
const admin = { domain: ['admin.example.test', 'internal.example.test'], action: 'route', server: 'overlay-hosts' };

async function config({ host = portal, control = 'hs.example.test', exit = 'exit.example.test', useExit = true } = {}) {
  const calls = [];
  const handle = { async getAddressesByName(name) {
    calls.push(name);
    return [{ address: '2001:db8::1' }, { address: '203.0.113.' + calls.length }];
  } };
  const raw = JSON.stringify({
    endpoints: [{ control_url: 'https://' + control }],
    outbounds: [{ tag: 'direct' }, { type: 'hysteria2', server: exit }],
    dns: { servers: [{ tag: 'bootstrap-dns' }, { tag: 'tunnel-dns' }], rules: [admin], final: 'tunnel-dns' },
    route: { rules: [{ port: 53, action: 'hijack-dns' }], final: 'egress' },
  });
  const { dns, route } = JSON.parse(await configure(raw, handle, useExit, 'https://' + host + ':8443'));
  return { dns, route, calls };
}

test('exit DNS uses the same physical answer as the exact portal TCP, port and TLS name exception', async () => {
  const { dns, route, calls } = await config({ exit: portal });
  assert.deepEqual(dns.rules, [admin, { domain: [portal], action: 'route', server: 'physical-control' }]);
  assert.equal(dns.final, 'tunnel-dns');
  assert.deepEqual(calls, ['hs.example.test', portal]);
  assert.deepEqual(dns.servers.find(s => s.tag === 'physical-control').predefined[portal], ['203.0.113.2']);
  const dest = { ip_cidr: ['203.0.113.2/32'], network: 'tcp', port: 8443 };
  assert.deepEqual(route.rules.at(-2), { ...dest, action: 'sniff', sniffer: ['tls'] });
  assert.deepEqual(route.rules.at(-1), { type: 'logical', mode: 'and', rules: [dest, { domain: [portal] }],
    action: 'route', outbound: 'direct' });
  assert.equal(route.final, 'egress');
  assert.deepEqual((await config({ control: portal, exit: portal })).calls, [portal]);
});

test('mesh-only and IP-literal portals add no DNS or TLS-name exception', async () => {
  for (const mode of [{ useExit: false }, { host: '203.0.113.9' }]) {
    const { dns, route, calls } = await config(mode);
    assert.deepEqual(dns.rules, [admin]);
    assert.equal(route.rules.length, 1);
    assert.deepEqual(calls, mode.useExit === false ? ['hs.example.test'] : ['hs.example.test', 'exit.example.test']);
  }
});
