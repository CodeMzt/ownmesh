// SPDX-License-Identifier: GPL-3.0-or-later
// The v1 mobile subscription is a small, closed template. Only the validated
// native sections reach the VPN kernel. A poll response never restarts join.
import { canonicalJson } from './canonicalJson';
import { sha256Hex, utf8ByteLength } from './sha256';

export const PROFILE_MAX_BYTES = 262144;

export interface MobileProfile {
  ok: boolean;
  code: string;
  phase: string;
  egressAvailable: boolean;
  kernelJson: string;
  refreshIntervalMs: number;
}

type Dict = Record<string, unknown>;
const ID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const CREDENTIAL = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
const SPKI = /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$/;
const DIRECT = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'];
const REJECT = [
  '0.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '192.0.0.0/24',
  '192.0.2.0/24', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4',
  '240.0.0.0/4', '::/128', '::1/128', '2001:db8::/32', 'fe80::/10', 'ff00::/8',
];

function check(valid: boolean): void {
  if (!valid) throw new Error('invalid_profile');
}

function object(value: unknown): Dict {
  check(value !== null && typeof value === 'object' && !Array.isArray(value));
  return value as Dict;
}

function text(value: unknown): string {
  check(typeof value === 'string' && value.length > 0);
  return value as string;
}

function list(value: unknown, min: number, max: number): unknown[] {
  check(Array.isArray(value) && value.length >= min && value.length <= max);
  return value as unknown[];
}

function integer(value: unknown, min: number, max: number): number {
  check(typeof value === 'number' && Number.isSafeInteger(value) && value >= min && value <= max);
  return value as number;
}

function same(value: unknown, expected: unknown): void {
  const a = canonicalJson(value);
  const b = canonicalJson(expected);
  check(a.ok && b.ok && a.value === b.value);
}

// JSON.parse silently accepts duplicate keys. Inspect the original tokens first,
// including escaped property names, and bound nesting before parsing a document.
function parse(raw: string): Dict {
  check(raw.length <= PROFILE_MAX_BYTES && utf8ByteLength(raw) <= PROFILE_MAX_BYTES);
  const stack: Set<string>[] = [];
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch === '{' || ch === '[') {
      check(stack.length < 20);
      stack.push(new Set<string>());
    } else if (ch === '}' || ch === ']') {
      check(stack.pop() !== undefined);
    } else if (ch === '"') {
      const start = i++;
      while (i < raw.length && raw[i] !== '"') {
        if (raw[i] === '\\') i++;
        i++;
      }
      check(i < raw.length);
      let next = i + 1;
      while (next < raw.length && /\s/.test(raw[next])) next++;
      if (raw[next] === ':') {
        const key: string = JSON.parse(raw.slice(start, i + 1));
        const scope = stack[stack.length - 1];
        check(!scope.has(key));
        scope.add(key);
      }
    } else if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const start = i;
      while (i + 1 < raw.length && /[0-9+eE.-]/.test(raw[i + 1])) i++;
      check(/^(0|[1-9][0-9]*)$/.test(raw.slice(start, i + 1)));
    }
  }
  return object(JSON.parse(raw));
}

function ipv4(address: string): number {
  const parts = address.split('.');
  check(parts.length === 4);
  let result = 0;
  for (const part of parts) {
    check(/^(0|[1-9][0-9]{0,2})$/.test(part) && Number(part) < 256);
    result = result * 256 + Number(part);
  }
  return result;
}

function ipv6(address: string): string {
  const halves = address.split('::');
  check(halves.length <= 2);
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  check(halves.length === 1 ? missing === 0 : missing > 0);
  const words = head.concat(Array<string>(missing).fill('0'), tail);
  check(words.every((word: string) => /^[a-f0-9]{1,4}$/.test(word)));
  return words.map((word: string) => word.padStart(4, '0')).join('');
}

function withinIPv6(address: string, cidr: string): boolean {
  const parts = cidr.split('/');
  check(parts.length === 2 && /^[1-9][0-9]$/.test(parts[1]));
  const prefix = Number(parts[1]);
  check(prefix >= 48 && prefix <= 64);
  const network = ipv6(parts[0]);
  check(network.startsWith('fd7a115ca1e0') && /^0+$/.test(network.slice(16)));
  const span = Math.pow(2, 64 - prefix);
  const base = parseInt(network.slice(12, 16), 16);
  const value = ipv6(address);
  return base % span === 0 && value.startsWith('fd7a115ca1e0') &&
    Math.floor(parseInt(value.slice(12, 16), 16) / span) === base / span;
}

function withinIPv4(address: string, cidr: string): boolean {
  const parts = cidr.split('/');
  check(parts.length === 2 && /^[1-9][0-9]$/.test(parts[1]));
  const prefix = Number(parts[1]);
  check(prefix >= 16 && prefix <= 24);
  const base = ipv4(parts[0]);
  check(Math.floor(base / 4194304) === Math.floor(ipv4('100.64.0.0') / 4194304));
  const span = Math.pow(2, 32 - prefix);
  const value = ipv4(address);
  return base % span === 0 && value > base && value < base + span - 1;
}

function checkOutbounds(root: Dict, bundle: Dict, address: string, mesh: string, enabled: boolean): void {
  const device = text(object(bundle.device).id);
  const outbounds = list(root.outbounds, enabled ? 3 : 1, enabled ? 4 : 1);
  same(outbounds[0], { tag: 'direct', type: 'direct' });
  if (!enabled) return;
  const tags: string[] = [];
  const secrets: string[] = [];
  let selector: Dict | undefined;
  for (let index = 1; index < outbounds.length; index++) {
    const item = object(outbounds[index]);
    const port = item.type === 'selector' ? 0 : integer(item.server_port, 1, 65535);
    if (item.type === 'selector') {
      check(selector === undefined);
      selector = item;
      continue;
    }
    const server = text(item.server);
    const password = text(item.password);
    const tag = text(item.tag);
    check(!tags.includes(tag));
    tags.push(tag);
    if (tag === 'egress-hy2') {
      check(server !== host(bundle.origin) && server !== host(bundle.internal_origin));
      check(server.length <= 253 && server.includes('.') && /[a-z]/.test(server.slice(server.lastIndexOf('.') + 1)) &&
        server.split('.').every((part: string) => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(part)));
      check(password.startsWith(device + ':'));
      secrets.push(password.slice(device.length + 1));
      const tls = object(item.tls);
      const pins = list(tls.certificate_public_key_sha256, 1, 2);
      check(pins.every((pin: unknown) => SPKI.test(text(pin))) && new Set(pins).size === pins.length);
      same(item, {
        type: 'hysteria2', tag, server, server_port: port, password, domain_resolver: 'bootstrap-dns',
        tls: { enabled: true, server_name: server, certificate_public_key_sha256: pins },
      });
    } else {
      check(tag === 'egress-socks' && server !== address && withinIPv4(server, mesh));
      secrets.push(password);
      same(item, {
        type: 'socks', tag, server, server_port: port, version: '5', username: device, password, detour: 'overlay',
      });
    }
  }
  check(secrets.length > 0 && CREDENTIAL.test(secrets[0]) && new Set(secrets).size === 1);
  if (!selector) throw new Error('missing_selector');
  const refs = list(selector.outbounds, tags.length, tags.length);
  same(refs.slice().sort(), tags.sort());
  check(tags.includes(text(selector.default)));
  same(selector, { type: 'selector', tag: 'egress', outbounds: refs, default: selector.default });
}

function host(origin: unknown): string {
  const match = /^https:\/\/([a-z0-9.-]+)(?::[0-9]+)?$/.exec(text(origin));
  if (!match) throw new Error('bad_origin');
  return match[1];
}

function checkDns(root: Dict, bundle: Dict, control: string, enabled: boolean): void {
  const dns = object(root.dns);
  const resolver = text(object(list(dns.servers, 1, 3)[0]).server);
  const numeric = ipv4(resolver);
  for (const cidr of DIRECT.concat(REJECT, ['192.88.99.0/24'])) {
    if (cidr.includes(':')) continue;
    const parts = cidr.split('/');
    const span = Math.pow(2, 32 - Number(parts[1]));
    check(Math.floor(numeric / span) !== ipv4(parts[0]) / span);
  }
  const servers: Dict[] = [{ type: 'udp', tag: 'bootstrap-dns', server: resolver, server_port: 53 }];
  const rules: Dict[] = [];
  if (control) {
    const names = [host(bundle.origin), host(bundle.internal_origin)];
    const signed = list(bundle.dns_rules, 2, 32);
    const predefined: Dict = {};
    for (const name of names) {
      const found = signed.filter((record: unknown) => object(record).name === name);
      check(found.length === 1 && object(found[0]).address === control);
      predefined[name] = [control];
    }
    servers.push({ type: 'hosts', tag: 'overlay-hosts', predefined });
    const domains = list(object(list(dns.rules, 1, 1)[0]).domain, 2, 2);
    same(domains.slice().sort(), names.sort());
    rules.push({ domain: domains, action: 'route', server: 'overlay-hosts' });
  }
  if (enabled) servers.push({ type: 'udp', tag: 'tunnel-dns', server: resolver, server_port: 53, detour: 'egress' });
  same(dns, { servers, rules, final: enabled ? 'tunnel-dns' : 'bootstrap-dns' });
}

// signedBundleJson must come from the native-verified bootstrap. Never pass the
// result to the UI, store in Preferences, or log the JSON (it contains secrets).
export function prepareMobileProfile(
  raw: string, signedBundleJson: string, expected: string, filesDir: string, adopted: string[] = [],
): MobileProfile {
  try {
    const bundle = parse(signedBundleJson);
    const device = object(bundle.device);
    const id = text(device.id);
    const instance = text(bundle.instance_id);
    check(ID.test(id) && !id.endsWith('.') && ID.test(instance) && (device.kind === 'client' || device.kind === 'target'));
    const root = parse(raw);
    same(Object.keys(root).sort(), ['dns', 'endpoints', 'inbounds', 'outbounds', 'profile', 'route']);
    const p = object(root.profile);
    const phase = text(p.phase);
    const join = phase === 'join';
    check((join || phase === 'final') && (expected === 'poll' || expected === phase));
    check(typeof p.egress_available === 'boolean' && !(join && p.egress_available));
    const enabled = p.egress_available === true;
    const vpn = object(p.vpn);
    const v4 = list(vpn.ipv4_cidr, 1, 1);
    const v6 = list(vpn.ipv6_cidr, 0, join ? 0 : 1);
    const address = text(v4[0]).split('/')[0];
    check(v4[0] === address + '/32');
    const addresses = v4.concat(v6);
    const mtu = integer(vpn.mtu, 1280, 1500);
    const dns4 = list(vpn.dns4, join ? 0 : 1, join ? 0 : 1);
    const control = join ? '' : text(dns4[0]);
    const refreshSeconds = integer(p.refresh_interval_seconds, 900, 86400);
    same(p, {
      schema_version: 1, kind: 'mobile', device_id: id, phase, egress_available: enabled,
      refresh_interval_seconds: refreshSeconds,
      vpn: { ipv4_cidr: v4, ipv6_cidr: v6, dns4, dns6: [], mtu },
    });
    const endpoint: Dict = {
      type: 'tailscale', tag: 'overlay', control_url: text(bundle.headscale_url),
      state_directory: 'mesh/' + id, domain_resolver: 'bootstrap-dns',
    };
    host(bundle.headscale_url);
    if (join && expected === 'join') {
      endpoint.auth_key = text(bundle.membership_key);
      check(/^[!-~]{8,256}$/.test(text(endpoint.auth_key)));
    }
    same(root.endpoints, [endpoint]);
    const tun: Dict = {
      type: 'tun', tag: 'tun', stack: 'gvisor', address: addresses, mtu, auto_route: !join, strict_route: !join,
    };
    let mesh = '';
    if (join) {
      check(Math.floor(ipv4(address) / 65536) === Math.floor(ipv4('169.254.0.0') / 65536));
      check(address !== '169.254.0.0' && address !== '169.254.255.255');
      same(root.route, { rules: [], final: 'direct' });
    } else {
      const rules = list(object(root.route).rules, 4, 4);
      const networks = list(object(rules[1]).ip_cidr, 1, 2);
      mesh = text(networks[0]);
      check(withinIPv4(address, mesh) && withinIPv4(control, mesh) && control !== address);
      const actual = [address];
      const defaults = ['0.0.0.0/0'];
      if (v6.length) {
        const address6 = text(v6[0]).split('/')[0];
        check(networks.length === 2 && v6[0] === address6 + '/128' && withinIPv6(address6, text(networks[1])));
        check(ipv6(address6) !== ipv6(text(networks[1]).split('/')[0]));
        actual.push(address6);
        defaults.push('::/0');
      } else if (networks.length === 2) {
        const subnet = text(networks[1]);
        check(withinIPv6(subnet.split('/')[0], subnet));
      }
      if (adopted.length) same(actual.sort(), adopted.slice().sort());
      tun.route_address = defaults;
      tun.dns_address = dns4;
      same(root.route, {
        default_domain_resolver: enabled ? 'tunnel-dns' : 'bootstrap-dns',
        rules: [
          { port: 53, action: 'hijack-dns' },
          { ip_cidr: networks, action: 'route', outbound: 'overlay' },
          { ip_cidr: DIRECT, action: 'route', outbound: 'direct' },
          { ip_cidr: REJECT, action: 'reject' },
        ],
        final: enabled ? 'egress' : 'direct',
      });
    }
    same(root.inbounds, [tun]);
    checkDns(root, bundle, control, enabled);
    checkOutbounds(root, bundle, address, mesh, enabled);
    check(filesDir.startsWith('/') && filesDir.slice(1).split('/').every((part: string) =>
      part !== '' && part !== '.' && part !== '..' && !/[\\\x00-\x1f]/.test(part)));
    endpoint.state_directory = filesDir + '/mesh/' + sha256Hex('OwnMesh mesh state v1\n' + instance + '\n' + id);
    const kernelJson = expected === 'poll' && join ? '' : JSON.stringify({
      dns: root.dns, endpoints: [endpoint], inbounds: [tun], outbounds: root.outbounds, route: root.route,
    });
    return { ok: true, code: 'ok', phase, egressAvailable: enabled, kernelJson, refreshIntervalMs: refreshSeconds * 1000 };
  } catch {
    return { ok: false, code: 'profile_invalid', phase: '', egressAvailable: false, kernelJson: '', refreshIntervalMs: 0 };
  }
}
