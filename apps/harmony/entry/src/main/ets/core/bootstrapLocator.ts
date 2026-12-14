// SPDX-License-Identifier: GPL-3.0-or-later
// OwnMesh bootstrap locator v1 parser and canonicalizer.
// Grammar: ownmesh://join/v1?s=<pct-encoded canonical portal_origin>&b=<32 hex>&f=<64 hex>
// Pure logic shared by onboarding review UI and Node tests; no network access here.

export interface ParsedLocator {
  s: string;
  b: string;
  f: string;
  portalHost: string;
  fingerprintSummary: string;
  bytes: number;
  locator: string;
}

export interface LocatorParseResult {
  valid: boolean;
  error: string;
  locator: ParsedLocator | null;
}

const LOCATOR_PREFIX = 'ownmesh://join/v1?';
const MAX_LOCATOR_BYTES = 512;
const HTTPS_ORIGIN = /^https:\/\/[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[1-9][0-9]{0,4})?$/;
const LOOPBACK_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(:[1-9][0-9]{0,4})?$/;
const BOOTSTRAP_ID = /^[0-9a-f]{32}$/;
const FINGERPRINT = /^[0-9a-f]{64}$/;

export function isCanonicalPortalOrigin(origin: string): boolean {
  return HTTPS_ORIGIN.test(origin) || LOOPBACK_ORIGIN.test(origin);
}

export function isAscii(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}

export function asciiBytes(text: string): number {
  return text.length;
}

function isUnreserved(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || (code >= 0x30 && code <= 0x39) ||
    code === 0x2d || code === 0x2e || code === 0x5f || code === 0x7e;
}

function isUpperHex(code: number): boolean {
  return (code >= 0x30 && code <= 0x39) || (code >= 0x41 && code <= 0x46);
}

function hexValue(code: number): number {
  if (code >= 0x30 && code <= 0x39) {
    return code - 0x30;
  }
  return code - 0x41 + 10;
}

function percentEncodeCanonical(decoded: string): string {
  let out = '';
  for (let i = 0; i < decoded.length; i++) {
    const code = decoded.charCodeAt(i);
    if (isUnreserved(code)) {
      out += decoded.charAt(i);
    } else {
      out += '%' + code.toString(16).toUpperCase().padStart(2, '0');
    }
  }
  return out;
}

// Decodes an s-parameter once, requiring canonical uppercase percent-encoding.
function decodeCanonicalS(raw: string): string | null {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code === 0x25) {
      if (i + 2 >= raw.length) {
        return null;
      }
      const hi = raw.charCodeAt(i + 1);
      const lo = raw.charCodeAt(i + 2);
      if (!isUpperHex(hi) || !isUpperHex(lo)) {
        return null;
      }
      const byte = (hexValue(hi) << 4) | hexValue(lo);
      out += String.fromCharCode(byte);
      i += 2;
    } else if (isUnreserved(code)) {
      out += raw.charAt(i);
    } else {
      return null;
    }
  }
  return out;
}

export function formatFingerprintSummary(fingerprintHex: string): string {
  const hex = fingerprintHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    return '';
  }
  const first16Bytes = hex.substring(0, 32).toUpperCase();
  const groups: string[] = [];
  for (let i = 0; i < first16Bytes.length; i += 4) {
    groups.push(first16Bytes.substring(i, i + 4));
  }
  return groups.join('-');
}

export function extractPortalHost(origin: string): string {
  if (!isCanonicalPortalOrigin(origin)) {
    return '';
  }
  const afterScheme = origin.substring(origin.indexOf('://') + 3);
  const slash = afterScheme.indexOf('/');
  const authority = slash >= 0 ? afterScheme.substring(0, slash) : afterScheme;
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    return end >= 0 ? authority.substring(0, end + 1) : '';
  }
  const colon = authority.indexOf(':');
  return colon >= 0 ? authority.substring(0, colon) : authority;
}

export function buildLocator(portalOrigin: string, bootstrapId: string, fingerprint: string): string {
  return LOCATOR_PREFIX + 's=' + percentEncodeCanonical(portalOrigin) + '&b=' + bootstrapId + '&f=' + fingerprint;
}

export function parseLocator(input: string): LocatorParseResult {
  function fail(error: string): LocatorParseResult {
    return { valid: false, error, locator: null };
  }
  if (typeof input !== 'string' || input.length === 0) {
    return fail('empty');
  }
  if (!isAscii(input)) {
    return fail('not_ascii');
  }
  if (input.length > MAX_LOCATOR_BYTES) {
    return fail('too_large');
  }
  if (!input.startsWith(LOCATOR_PREFIX)) {
    return fail('bad_prefix');
  }
  if (input.indexOf('#') >= 0 || input.indexOf('?', LOCATOR_PREFIX.length) >= 0) {
    return fail('bad_characters');
  }
  const query = input.substring(LOCATOR_PREFIX.length);
  const parts = query.split('&');
  if (parts.length !== 3) {
    return fail('wrong_param_order');
  }
  if (!parts[0].startsWith('s=') || !parts[1].startsWith('b=') || !parts[2].startsWith('f=')) {
    return fail('wrong_param_order');
  }
  const sRaw = parts[0].substring(2);
  const b = parts[1].substring(2);
  const f = parts[2].substring(2);
  if (sRaw.length === 0 || b.length === 0 || f.length === 0) {
    return fail('missing_parameter');
  }
  const sDecoded = decodeCanonicalS(sRaw);
  if (sDecoded === null) {
    return fail('non_canonical_encoding');
  }
  if (percentEncodeCanonical(sDecoded) !== sRaw) {
    return fail('non_canonical_encoding');
  }
  if (!isCanonicalPortalOrigin(sDecoded)) {
    return fail('invalid_portal_origin');
  }
  if (!BOOTSTRAP_ID.test(b)) {
    return fail('invalid_bootstrap_id');
  }
  if (!FINGERPRINT.test(f)) {
    return fail('invalid_fingerprint');
  }
  return {
    valid: true,
    error: '',
    locator: {
      s: sDecoded,
      b: b,
      f: f,
      portalHost: extractPortalHost(sDecoded),
      fingerprintSummary: formatFingerprintSummary(f),
      bytes: input.length,
      locator: input,
    },
  };
}
