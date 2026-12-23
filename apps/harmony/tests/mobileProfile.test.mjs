// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { prepareMobileProfile, PROFILE_MAX_BYTES } from '../entry/src/main/ets/core/mobileProfile.ts';
import { checkLocalProfile } from '../tools/kernel-check/kernelCheck.ts';

// Synthetic contract values only. Signature verification is upstream of this pure function.
const id = 'dev_test';
const control = '100.73.6.2';
const mesh = ['100.73.6.0/24', 'fd7a:115c:a1e0:100::/56'];
const dual = ['100.73.6.24/32', 'fd7a:115c:a1e0:123::8/128'];
const names = ['admin.example.test', 'internal.example.test'];
const path = '/app/private/files';
const bundle = {
  instance_id: 'example', device: { id, kind: 'client' }, headscale_url: 'https://hs.example.test',
  origin: 'https://' + names[0], internal_origin: 'https://' + names[1],
  membership_key: 'join-only-test', dns_rules: names.map(name => ({ name, address: control })),
};

function candidate(mode = 'final', exit = false) {
  const join = mode !== 'final';
  const addresses = join ? ['169.254.8.7/32'] : dual.slice();
  const mtu = 1280;
  const endpoint = {
    type: 'tailscale', tag: 'overlay', control_url: bundle.headscale_url,
    state_directory: 'mesh/' + id, domain_resolver: 'bootstrap-dns',
  };
  if (mode === 'join') endpoint.auth_key = bundle.membership_key;
  const tun = { type: 'tun', tag: 'tun', stack: 'gvisor', address: addresses, mtu, auto_route: !join, strict_route: !join };
  const resolver = { type: 'udp', tag: 'bootstrap-dns', server: '9.9.9.9', server_port: 53 };
  const dns = { servers: [resolver], rules: [], final: exit ? 'tunnel-dns' : 'bootstrap-dns' };
  const route = { rules: [], final: exit ? 'egress' : 'direct' };
  const outbounds = [{ type: 'direct', tag: 'direct' }];
  if (!join) {
    route.default_domain_resolver = dns.final;
    tun.route_address = ['0.0.0.0/0', '::/0'];
    tun.dns_address = [control];
    dns.servers.push({ type: 'hosts', tag: 'overlay-hosts', predefined: { [names[0]]: [control], [names[1]]: [control] } });
    dns.rules.push({ domain: names.slice(), action: 'route', server: 'overlay-hosts' });
    route.rules = [
      { port: 53, action: 'hijack-dns' },
      { ip_cidr: mesh.slice(), action: 'route', outbound: 'overlay' },
      { ip_cidr: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'], action: 'route', outbound: 'direct' },
      { ip_cidr: [
        '0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '192.0.0.0/24',
        '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4',
        '240.0.0.0/4', '::/128', '::1/128', '2001:db8::/32', 'fe80::/10', 'ff00::/8',
      ], action: 'reject' },
    ];
  }
  if (exit) {
    dns.servers.push({ ...resolver, tag: 'tunnel-dns', detour: 'egress' });
    const server = 'egress.example.test';
    const password = 'A'.repeat(43);
    outbounds.push(
      { type: 'hysteria2', tag: 'egress-hy2', server, server_port: 4443, password: id + ':' + password,
        domain_resolver: 'bootstrap-dns',
        tls: { enabled: true, server_name: server, certificate_public_key_sha256: ['+'.repeat(42) + 'A='] } },
      { type: 'socks', tag: 'egress-socks', server: '100.73.6.15', server_port: 2080, version: '5',
        username: id, password, detour: 'overlay' },
      { type: 'selector', tag: 'egress', outbounds: ['egress-hy2', 'egress-socks'], default: 'egress-hy2' },
    );
  }
  return {
    profile: {
      schema_version: 1, kind: 'mobile', device_id: id, phase: join ? 'join' : 'final',
      egress_available: exit, refresh_interval_seconds: 3600,
      vpn: { ipv4_cidr: addresses.slice(0, 1), ipv6_cidr: addresses.slice(1), dns4: join ? [] : [control], dns6: [], mtu },
    },
    endpoints: [endpoint], inbounds: [tun], dns, outbounds, route,
  };
}

function prepare(profile, expected = 'final', trust = bundle, filesDir = path, adopted = []) {
  return prepareMobileProfile(typeof profile === 'string' ? profile : JSON.stringify(profile),
    JSON.stringify(trust), expected, filesDir, adopted);
}

function rejected(value) {
  assert.equal(value.ok, false);
  assert.equal(value.code, 'profile_invalid');
  assert.equal(value.kernelJson.length, 0);
}

test('mobile profile materialization strips metadata and binds the persistent directory to the signed identity', () => {
  const first = prepare(candidate('join'), 'join');
  const next = prepare(candidate('poll'), 'poll');
  const final = prepare(candidate(), 'poll', bundle, path, dual.map(a => a.split('/')[0]));
  assert.ok(first.ok && next.ok && final.ok);
  assert.equal(next.kernelJson.length, 0);
  const join = JSON.parse(first.kernelJson);
  const config = JSON.parse(final.kernelJson);
  assert.deepEqual(Object.keys(join).sort(), ['dns', 'endpoints', 'inbounds', 'outbounds', 'route']);
  assert.equal(join.endpoints[0].state_directory, config.endpoints[0].state_directory);
  assert.match(config.endpoints[0].state_directory, /^\/app\/private\/files\/mesh\/[0-9a-f]{64}$/);
  assert.ok(!final.kernelJson.includes(bundle.membership_key));
  assert.ok(!final.egressAvailable);
  const other = JSON.parse(prepare(candidate(), 'final', { ...bundle, instance_id: 'another' }).kernelJson);
  assert.notEqual(config.endpoints[0].state_directory, other.endpoints[0].state_directory);
  rejected(prepare(candidate(), 'final', bundle, '/app/../unsafe'));
  rejected(prepare(candidate(), 'final', bundle, path, ['100.73.6.19']));
});

test('mobile profile parsing rejects duplicate fields, wrong scalar types, and mixed legacy envelopes', () => {
  const raw = JSON.stringify(candidate());
  rejected(prepare(raw.replace('"phase":', '"p\\u0068ase":"join","phase":')));
  rejected(prepare(raw.replace('3600', '3600.0')));
  rejected(prepare(raw.replace('"schema_version":1', '"schema_version":true')));
  rejected(prepare(' '.repeat(PROFILE_MAX_BYTES) + raw));
  rejected(prepare('['.repeat(50) + ']'.repeat(50)));
  rejected(prepare({ ...candidate(), phase: 'join' }));
  rejected(prepare({ ...candidate().profile, ...candidate() }));
  rejected(prepare({ ...candidate(), profile: undefined }));
  rejected(prepare(candidate(), 'final', { ...bundle, device: { ...bundle.device, kind: 'proxy_only' } }));
});

test('first join, waiting and final cannot exchange credentials or state paths', () => {
  rejected(prepare(candidate('poll'), 'join'));
  rejected(prepare(candidate('join'), 'poll'));
  rejected(prepare(candidate('join'), 'final'));
  rejected(prepare(candidate(), 'join'));
  for (const change of [
    c => c.endpoints[0].state_directory = '../../outside',
    c => c.endpoints[0].auth_key = 'other',
    c => c.endpoints[0].control_url = bundle.origin,
    c => c.endpoints[0].system_interface = true,
    c => c.inbounds[0].route_address = ['0.0.0.0/0'],
    c => c.inbounds[0].auto_route = true,
    c => c.inbounds[0].address = c.profile.vpn.ipv4_cidr = ['100.73.6.24/32'],
    c => c.profile.device_id = 'another',
    c => c.profile.vpn.mtu = 1279,
    c => c.dns.servers[0].server = '127.0.0.1',
    c => c.dns.servers[0].server = '192.88.99.1',
    c => c.dns.servers[0].detour = 'overlay',
  ]) {
    const profile = candidate('join');
    change(profile);
    rejected(prepare(profile, 'join'));
  }
});

test('join accepts an auth_key within the signed bundle membership_key limit', () => {
  const key256 = 'K'.repeat(256);
  const okProfile = candidate('join');
  okProfile.endpoints[0].auth_key = key256;
  const ok = prepare(okProfile, 'join', { ...bundle, membership_key: key256 });
  assert.ok(ok.ok);
  assert.equal(JSON.parse(ok.kernelJson).endpoints[0].auth_key, key256);

  const mismatchProfile = candidate('join');
  mismatchProfile.endpoints[0].auth_key = 'L'.repeat(256);
  rejected(prepare(mismatchProfile, 'join', { ...bundle, membership_key: key256 }));

  const key257 = 'K'.repeat(257);
  const tooLongProfile = candidate('join');
  tooLongProfile.endpoints[0].auth_key = key257;
  rejected(prepare(tooLongProfile, 'join', { ...bundle, membership_key: key257 }));
});

test('offline checker forwards only the prepared, final overlay bytes and fails closed', async () => {
  const profile = prepare(candidate());
  let forwarded = false;
  assert.equal(await checkLocalProfile(profile, async () => raw => {
    forwarded = raw === profile.kernelJson && JSON.parse(raw).inbounds[0].stack === 'gvisor';
    return true;
  }), true);
  assert.ok(forwarded);
  for (const load of [
    async () => { throw new Error('unavailable module'); },
    async () => undefined,
    async () => () => { throw new Error('private diagnostic'); },
    async () => () => null,
    async () => () => 1,
    async () => () => false,
  ]) assert.equal(await checkLocalProfile(profile, load), false);
  for (const invalid of [
    prepare(candidate('join'), 'join'), prepare(candidate('final', true)),
    { ...profile, kernelJson: '' }, { ...profile, kernelJson: 'a'.repeat(PROFILE_MAX_BYTES + 1) },
    { ...profile, ok: false },
  ]) {
    let loaded = false;
    const ok = await checkLocalProfile(invalid, async () => {
      loaded = true;
      return () => true;
    });
    assert.equal(ok, false);
    assert.equal(loaded, false);
  }
});

test('single-host TUN addresses require an explicit gVisor stack in each phase', () => {
  for (const phase of ['join', 'final']) {
    for (const stack of [undefined, 'mixed', 'system']) {
      const input = candidate(phase);
      input.inbounds[0].stack = stack;
      rejected(prepare(input, phase));
    }
  }
});

test('final profiles enforce signed hosts, assigned prefixes, route order and overlay-only behavior', () => {
  const v4 = candidate();
  v4.profile.vpn.ipv6_cidr = [];
  v4.inbounds[0].address.pop();
  v4.inbounds[0].route_address.pop();
  assert.ok(prepare(v4).ok);
  rejected(prepare(candidate(), 'final', { ...bundle, dns_rules: [] }));
  for (const change of [
    c => c.endpoints[0].auth_key = 'forbidden',
    c => c.inbounds.push({ type: 'mixed' }),
    c => c.endpoints.push({ type: 'tailscale' }),
    c => c.outbounds.push({ type: 'socks', tag: 'other' }),
    c => c.route.rules.reverse(),
    c => delete c.route.default_domain_resolver,
    c => c.route.rules[1].ip_cidr[0] = '100.64.0.0/10',
    c => c.route.rules[1].ip_cidr[1] = 'fd7a:115c:a1e0:200::/56',
    c => c.route.rules[3].ip_cidr.pop(),
    c => c.inbounds[0].route_address.pop(),
    c => c.inbounds[0].address[0] = c.profile.vpn.ipv4_cidr[0] = '100.73.5.2/32',
    c => c.inbounds[0].address[0] = c.profile.vpn.ipv4_cidr[0] = '100.73.6.255/32',
    c => c.inbounds[0].address[1] = c.profile.vpn.ipv6_cidr[0] = 'fd7a:115c:a1e0:::8/128',
    c => c.dns.servers[1].predefined[names[0]] = ['100.73.6.19'],
    c => c.dns.rules = [],
    c => c.profile.egress_available = true,
  ]) {
    const profile = candidate();
    change(profile);
    rejected(prepare(profile));
  }
});

test('IPv4-only mesh validates control, device and SOCKS ownership independently of signed DNS equality', () => {
  const profile = candidate('final', true);
  profile.profile.vpn.ipv6_cidr = [];
  profile.inbounds[0].address.pop();
  profile.inbounds[0].route_address.pop();
  profile.route.rules[1].ip_cidr.pop();
  assert.ok(prepare(profile, 'final', bundle, path, ['100.73.6.24']).ok);
  rejected(prepare(profile, 'final', bundle, path, ['100.73.6.27']));
  for (const invalid of ['100.73.5.9', '100.73.6.0', '100.73.6.255', 'fd7a:115c:a1e0:123::1']) {
    const wrongHost = structuredClone(profile);
    wrongHost.outbounds[2].server = invalid;
    rejected(prepare(wrongHost));
    const wrongDevice = structuredClone(profile);
    wrongDevice.inbounds[0].address[0] = wrongDevice.profile.vpn.ipv4_cidr[0] = invalid + '/32';
    rejected(prepare(wrongDevice));
    const wrongControl = structuredClone(profile);
    wrongControl.profile.vpn.dns4[0] = wrongControl.inbounds[0].dns_address[0] = invalid;
    for (const name of names) wrongControl.dns.servers[1].predefined[name] = [invalid];
    const dns_rules = names.map(name => ({ name, address: invalid }));
    rejected(prepare(wrongControl, 'final', { ...bundle, dns_rules }));
  }
  const mixed = candidate();
  mixed.route.rules[1].ip_cidr.pop();
  rejected(prepare(mixed));
  const swapped = candidate();
  swapped.route.rules[1].ip_cidr.reverse();
  rejected(prepare(swapped));
  const wrongFamily = structuredClone(profile);
  wrongFamily.route.rules[1].ip_cidr.push('100.73.5.0/24');
  rejected(prepare(wrongFamily));
});

test('active egress enforces verified TLS, canonical SPKI pins, credential binding, selectors and SOCKS detour', () => {
  const good = candidate('final', true);
  good.outbounds[1].tls.certificate_public_key_sha256.push('/'.repeat(42) + 'A=');
  assert.ok(prepare(good).egressAvailable);
  for (const change of [
    c => c.outbounds[1].tls.insecure = true,
    c => c.outbounds[1].tls.disable_sni = true,
    c => c.outbounds[1].tls.server_name = 'other.example.test',
    c => c.outbounds[1].tls.certificate_public_key_sha256 = ['A'.repeat(43)],
    c => c.outbounds[1].tls.certificate_public_key_sha256 = ['A'.repeat(42) + 'B='],
    c => c.outbounds[1].tls.certificate_public_key_sha256 = ['A'.repeat(43) + '='].concat(['A'.repeat(43) + '=']),
    c => c.outbounds[1].server = c.outbounds[1].tls.server_name = '100.73.6.8',
    c => c.outbounds[1].server = c.outbounds[1].tls.server_name = names[0],
    c => c.outbounds[2].password = 'another',
    c => c.outbounds[2].username = 'another',
    c => c.outbounds[2].detour = 'direct',
    c => c.outbounds[2].server = '10.0.0.1',
    c => c.outbounds[2].server = '100.73.6.24',
    c => c.outbounds[3].default = 'direct',
    c => c.outbounds[3].outbounds = ['egress-socks'],
    c => c.route.final = 'direct',
    c => c.dns.final = 'bootstrap-dns',
    c => c.route.default_domain_resolver = 'bootstrap-dns',
  ]) {
    const profile = candidate('final', true);
    change(profile);
    rejected(prepare(profile));
  }
});
