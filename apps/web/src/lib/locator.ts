// ownmesh://join/v1 locator grammar + bootstrap fingerprint (contracts/bootstrap/locator.md,
// docs/design/04 鎼?.2). Pure functions: no network, no storage. Shared by the bundle panel,
// onboarding lookup, and tests.

const UNRESERVED = /^[A-Za-z0-9\-._~]$/;
const HEX = '0123456789abcdef';
const encoder = new TextEncoder();

/** Canonical RFC 3986 percent-encoding with uppercase hex digits. */
export function encodeLocatorOrigin(origin: string): string {
  let out = '';
  for (const byte of encoder.encode(origin)) {
    const ch = String.fromCharCode(byte);
    if (UNRESERVED.test(ch)) out += ch;
    else out += '%' + HEX[byte >> 4].toUpperCase() + HEX[byte & 15].toUpperCase();
  }
  return out;
}

/* ------------------------------------------------------------------------- */
/* SHA-256 (small, synchronous, dependency-free)                              */
/* ------------------------------------------------------------------------- */
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Hex(input: string | Uint8Array): string {
  const data = typeof input === 'string' ? encoder.encode(input) : input;
  const bitLen = data.length * 8;
  const padded = new Uint8Array(((data.length + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padded.length - 4, bitLen >>> 0, false);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0;
    h[1] = (h[1] + b) >>> 0;
    h[2] = (h[2] + c) >>> 0;
    h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0;
    h[5] = (h[5] + f) >>> 0;
    h[6] = (h[6] + g) >>> 0;
    h[7] = (h[7] + hh) >>> 0;
  }
  return [...h].map((n) => n.toString(16).padStart(8, '0')).join('');
}

/** Canonical JSON (RFC 8785-style: sorted keys, no whitespace) for bundle fingerprinting. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v === undefined ? null : v)).join(',') + ']';
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(obj[k])).join(',') + '}';
  }
  return 'null';
}

/** Full 64-hex fingerprint: SHA-256("OwnMesh bootstrap v1\n" || canonical_json(bundle)). */
export function bootstrapFingerprint(bundle: unknown): string {
  return sha256Hex('OwnMesh bootstrap v1\n' + canonicalJson(bundle));
}

function isLoopback(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1';
}

/** Validate a decoded origin: canonical https origin, or the dev loopback http exception. */
export function isCanonicalPortalOrigin(origin: string): boolean {
  if (typeof origin !== 'string' || origin.length === 0 || origin !== origin.trim()) return false;
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.username || url.password) return false;
  if (url.pathname !== '/' || url.search || url.hash) return false;
  if (url.origin !== origin) return false;
  if (url.protocol === 'https:') return true;
  return url.protocol === 'http:' && isLoopback(url.hostname);
}

export interface ParsedLocator {
  ok: true;
  locator: string;
  portalOrigin: string;
  portalHost: string;
  bootstrapId: string;
  fingerprint: string;
}

export interface LocatorError {
  ok: false;
  reason: 'format' | 'origin' | 'encoding' | 'length';
}

export function buildLocator(portalOrigin: string, bootstrapId: string, fingerprint: string): string {
  return `ownmesh://join/v1?s=${encodeLocatorOrigin(portalOrigin)}&b=${bootstrapId}&f=${fingerprint}`;
}

/** Strict parser for the locator wire format. Never makes a network request. */
export function parseLocator(input: string): ParsedLocator | LocatorError {
  if (typeof input !== 'string' || input.length === 0 || input.length > 512) return { ok: false, reason: 'length' };
  if (!/^[\x21-\x7e]+$/.test(input)) return { ok: false, reason: 'format' };
  const prefix = 'ownmesh://join/v1?s=';
  if (!input.startsWith(prefix)) return { ok: false, reason: 'format' };
  const rest = input.slice(prefix.length);
  const ampB = rest.indexOf('&b=');
  if (ampB <= 0) return { ok: false, reason: 'format' };
  const sParam = rest.slice(0, ampB);
  const afterB = rest.slice(ampB + 3);
  const m = /^([0-9a-f]{32})&f=([0-9a-f]{64})$/.exec(afterB);
  if (!m) return { ok: false, reason: 'format' };
  // s-param grammar: 1*(unreserved / %XX-uppercase)
  if (!/^(?:[A-Za-z0-9\-._~]|%[0-9A-F]{2})+$/.test(sParam)) return { ok: false, reason: 'encoding' };
  let decoded: string;
  try {
    decoded = sParam.replace(/%([0-9A-F]{2})/g, (_all, hex: string) => String.fromCharCode(parseInt(hex, 16)));
  } catch {
    return { ok: false, reason: 'encoding' };
  }
  // Reject non-ASCII percent-decoded bytes (only ASCII origins are canonical).
  if (/[^\x20-\x7e]/.test(decoded)) return { ok: false, reason: 'encoding' };
  if (encodeLocatorOrigin(decoded) !== sParam) return { ok: false, reason: 'encoding' };
  if (!isCanonicalPortalOrigin(decoded)) return { ok: false, reason: 'origin' };
  let portalHost: string;
  try {
    portalHost = new URL(decoded).host;
  } catch {
    return { ok: false, reason: 'origin' };
  }
  return { ok: true, locator: input, portalOrigin: decoded, portalHost, bootstrapId: m[1], fingerprint: m[2] };
}

/** Display helper for a locator's host without exposing the capability. */
export function locatorHostLabel(parsed: ParsedLocator): string {
  return parsed.portalHost;
}
