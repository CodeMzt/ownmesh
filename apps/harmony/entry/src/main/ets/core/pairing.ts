// SPDX-License-Identifier: GPL-3.0-or-later
// Pure P-256 pairing protocol helpers aligned with services/control-plane/app/services/auth.py.
// Handles strict challenge binding validation, X.509 SPKI DER -> uncompressed point
// extraction, and ASN.1 DER ECDSA -> raw 64-byte IEEE P1363 (r||s) conversion.

import { sha256HexBytes } from './sha256';

export const PAIRING_KEY_ALIAS: string = 'ownmesh.pairing.login.p256.v1';
export const SSH_KEY_ALIAS: string = 'ownmesh.pairing.ssh.p256.v1';

const B64URL_ALPHABET: string = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const NONCE_RE: RegExp = /^[A-Za-z0-9_-]{43}$/;
const POINT_B64_RE: RegExp = /^[A-Za-z0-9_-]{87}$/;
const SIG_B64_RE: RegExp = /^[A-Za-z0-9_-]{86}$/;

// Fixed DER SubjectPublicKeyInfo header for id-ecPublicKey (1.2.840.10045.2.1)
// with prime256v1/secp256r1 (1.2.840.10045.3.1.7) and 65-byte uncompressed point.
const P256_SPKI_PREFIX: number[] = [
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
  0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
  0x42, 0x00, 0x04,
];

// secp256r1 curve order n (big-endian 32 bytes).
const P256_ORDER: number[] = [
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
  0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

export interface ChallengeCheck {
  ok: boolean;
  code: string;
  expectedMessage: string;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let out: string = '';
  let i: number = 0;
  while (i < bytes.length) {
    const a: number = bytes[i];
    const hasB: boolean = i + 1 < bytes.length;
    const hasC: boolean = i + 2 < bytes.length;
    const b: number = hasB ? bytes[i + 1] : 0;
    const c: number = hasC ? bytes[i + 2] : 0;
    const triple: number = (a << 16) | (b << 8) | c;
    out += B64URL_ALPHABET.charAt((triple >> 18) & 0x3f);
    out += B64URL_ALPHABET.charAt((triple >> 12) & 0x3f);
    if (hasB) {
      out += B64URL_ALPHABET.charAt((triple >> 6) & 0x3f);
    }
    if (hasC) {
      out += B64URL_ALPHABET.charAt(triple & 0x3f);
    }
    i += 3;
  }
  return out;
}

function isValidScalar(bytes32: Uint8Array, offset: number): boolean {
  let nonZero: boolean = false;
  for (let i = 0; i < 32; i++) {
    if (bytes32[offset + i] !== 0) {
      nonZero = true;
      break;
    }
  }
  if (!nonZero) {
    return false;
  }
  for (let i = 0; i < 32; i++) {
    const v: number = bytes32[offset + i];
    const n: number = P256_ORDER[i];
    if (v < n) {
      return true;
    }
    if (v > n) {
      return false;
    }
  }
  return false;
}

// Extracts the uncompressed 65-byte P-256 point (0x04 || X || Y) from a 91-byte
// X.509 SPKI DER buffer (HUKS exportKeyItem output) or a raw 65-byte point.
function parseP256Point(input: Uint8Array): Uint8Array | null {
  if (input.length === 91) {
    for (let i = 0; i < P256_SPKI_PREFIX.length; i++) {
      if (input[i] !== P256_SPKI_PREFIX[i]) {
        return null;
      }
    }
    return input.subarray(26, 91);
  }
  return input.length === 65 && input[0] === 0x04 ? input : null;
}

export interface PairingDigests {
  login: string;
  ssh: string;
}

export function pairingPointDigest(input: Uint8Array): string | null {
  const point = parseP256Point(input);
  return point === null ? null : sha256HexBytes(Array.from(point));
}

export function parseP256PublicKeyPointB64Url(input: Uint8Array): string | null {
  const point = parseP256Point(input);
  if (point === null) return null;
  const encoded: string = base64UrlEncode(point);
  return POINT_B64_RE.test(encoded) ? encoded : null;
}

function readDerInt(der: Uint8Array, offset: number, out: Uint8Array, outOffset: number): number {
  if (offset + 2 > der.length || der[offset] !== 0x02) {
    return -1;
  }
  const len: number = der[offset + 1];
  if (len <= 0 || len > 33 || offset + 2 + len > der.length) {
    return -1;
  }
  const start: number = offset + 2;
  const first: number = der[start];
  // Reject negative integers and non-minimal leading zero bytes.
  if ((first & 0x80) !== 0) {
    return -1;
  }
  if (len > 1 && first === 0x00 && (der[start + 1] & 0x80) === 0) {
    return -1;
  }
  let valStart: number = start;
  let valLen: number = len;
  if (first === 0x00) {
    valStart = start + 1;
    valLen = len - 1;
  }
  if (valLen <= 0 || valLen > 32) {
    return -1;
  }
  const pad: number = 32 - valLen;
  for (let i = 0; i < pad; i++) {
    out[outOffset + i] = 0;
  }
  for (let i = 0; i < valLen; i++) {
    out[outOffset + pad + i] = der[valStart + i];
  }
  if (!isValidScalar(out, outOffset)) {
    return -1;
  }
  return start + len;
}

// Converts an ASN.1 DER ECDSA-SHA256 P-256 signature to raw 64-byte IEEE P1363 (r||s).
export function derSignatureToRawP1363(der: Uint8Array): Uint8Array | null {
  if (der.length < 8 || der.length > 72 || der[0] !== 0x30) {
    return null;
  }
  const seqLen: number = der[1];
  if ((seqLen & 0x80) !== 0 || seqLen + 2 !== der.length) {
    return null;
  }
  const raw: Uint8Array = new Uint8Array(64);
  const next: number = readDerInt(der, 2, raw, 0);
  if (next < 0) {
    return null;
  }
  const end: number = readDerInt(der, next, raw, 32);
  if (end !== der.length) {
    return null;
  }
  return raw;
}

// Encodes either an ASN.1 DER ECDSA signature or an already-raw 64-byte r||s
// signature into the 86-character base64url wire form required by auth.py.
export function encodeRawP1363Signature(sig: Uint8Array): string | null {
  let raw: Uint8Array | null = null;
  if (sig.length === 64) {
    if (!isValidScalar(sig, 0) || !isValidScalar(sig, 32)) {
      return null;
    }
    raw = sig;
  } else {
    raw = derSignatureToRawP1363(sig);
  }
  if (raw === null) {
    return null;
  }
  const encoded: string = base64UrlEncode(raw);
  return SIG_B64_RE.test(encoded) ? encoded : null;
}

function hasWhitespaceOrControl(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code: number = value.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function buildPairingMessage(
  origin: string,
  purpose: string,
  deviceId: string,
  nonce: string,
  sshPublic: string | null,
): string | null {
  if (origin.length === 0 || !origin.startsWith('https://') || origin.endsWith('/') || hasWhitespaceOrControl(origin)) {
    return null;
  }
  if (purpose !== 'login' && purpose !== 'register') {
    return null;
  }
  if (deviceId.length === 0 || hasWhitespaceOrControl(deviceId)) {
    return null;
  }
  if (!NONCE_RE.test(nonce)) {
    return null;
  }
  const base: string = 'OwnMesh v1\n' + origin + '\n' + purpose + '\n' + deviceId + '\n' + nonce;
  if (purpose === 'register') {
    // A login-only repair does not replace the device's existing SSH key.
    if (sshPublic === null) return base;
    if (!POINT_B64_RE.test(sshPublic)) {
      return null;
    }
    return base + '\nssh-p256:' + sshPublic;
  }
  if (sshPublic !== null && sshPublic.length > 0) {
    return null;
  }
  return base;
}

export function verifyPairingChallenge(
  origin: string,
  purpose: string,
  deviceId: string,
  sshPublic: string | null,
  nonce: string,
  message: string,
  expiresAt: string,
  nowMs: number,
): ChallengeCheck {
  const expected: string | null = buildPairingMessage(origin, purpose, deviceId, nonce, sshPublic);
  if (expected === null) {
    return { ok: false, code: 'challenge_invalid', expectedMessage: '' };
  }
  if (expiresAt.length > 0) {
    const expMs: number = Date.parse(expiresAt);
    if (Number.isNaN(expMs) || expMs <= nowMs) {
      return { ok: false, code: 'challenge_invalid', expectedMessage: '' };
    }
  }
  if (message !== expected) {
    return { ok: false, code: 'challenge_invalid', expectedMessage: '' };
  }
  return { ok: true, code: 'ok', expectedMessage: expected };
}

export function sanitizePairingLabel(label: string): string {
  let out: string = '';
  for (let i = 0; i < label.length && out.length < 64; i++) {
    const code: number = label.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      out += label.charAt(i);
    }
  }
  return out;
}

export function isValidP256PointB64Url(value: string): boolean {
  return POINT_B64_RE.test(value);
}
