// SPDX-License-Identifier: GPL-3.0-or-later
// Pure framing and bounds helpers for single-use cross-process VPN profile handoff.
import { utf8Encode } from './sha256';

export const VPN_HANDOFF_TTL_MS: number = 60000;
export const VPN_HANDOFF_MAX_CLOCK_SKEW_MS: number = 5000;
export const VPN_HANDOFF_MAX_PROFILE_BYTES: number = 262144;
export const VPN_HANDOFF_MAX_BUNDLE_BYTES: number = 8192;
export const VPN_HANDOFF_KEY_BYTES: number = 32;
export const VPN_HANDOFF_IV_BYTES: number = 12;
export const VPN_HANDOFF_TAG_BYTES: number = 16;
export const VPN_HANDOFF_HEADER_BYTES: number = 4 + 1 + VPN_HANDOFF_IV_BYTES + VPN_HANDOFF_TAG_BYTES;
export const VPN_HANDOFF_MAX_BLOB_BYTES: number = VPN_HANDOFF_HEADER_BYTES + VPN_HANDOFF_MAX_PROFILE_BYTES + VPN_HANDOFF_MAX_BUNDLE_BYTES + 4096;

const MAGIC: number[] = [0x4f, 0x4d, 0x56, 0x31]; // "OMV1"
const PHASE_JOIN: number = 1;
const PHASE_FINAL: number = 2;
const HEX_DIGITS: string = '0123456789abcdef';
const HEX64_RE: RegExp = /^[0-9a-f]{64}$/;

export interface HandoffPaths {
  dir: string;
  finalPath: string;
  tmpPath: string;
}

export interface UnpackedHandoff {
  phase: string;
  iv: Uint8Array;
  tag: Uint8Array;
  ciphertext: Uint8Array;
}

export function isValidGeneration(generation: number): boolean {
  return Number.isSafeInteger(generation) && generation > 0;
}

export function isValidPhase(phase: string): boolean {
  return phase === 'join' || phase === 'final';
}

export function isValidFingerprint(value: string): boolean {
  return HEX64_RE.test(value);
}

export function handoffKeyAlias(generation: number): string {
  return 'vpn_handoff_key_v1_' + generation.toString();
}

export function handoffPaths(filesDir: string, generation: number): HandoffPaths {
  const base: string = filesDir.endsWith('/') ? filesDir.substring(0, filesDir.length - 1) : filesDir;
  const dir: string = base + '/vpn-handoff';
  const stem: string = dir + '/req-' + generation.toString();
  return { dir: dir, finalPath: stem + '.bin', tmpPath: stem + '.tmp' };
}

export function handoffAad(generation: number, phase: string): Uint8Array {
  return new Uint8Array(utf8Encode('ownmesh-vpn-handoff-v1\n' + generation.toString() + '\n' + phase));
}

export function packHandoffBlob(phase: string, iv: Uint8Array, tag: Uint8Array, ciphertext: Uint8Array): Uint8Array | null {
  const phaseByte: number = phase === 'join' ? PHASE_JOIN : (phase === 'final' ? PHASE_FINAL : 0);
  if (phaseByte === 0 || iv.length !== VPN_HANDOFF_IV_BYTES || tag.length !== VPN_HANDOFF_TAG_BYTES || ciphertext.length === 0) {
    return null;
  }
  const total: number = VPN_HANDOFF_HEADER_BYTES + ciphertext.length;
  if (total > VPN_HANDOFF_MAX_BLOB_BYTES) {
    return null;
  }
  const out: Uint8Array = new Uint8Array(total);
  out[0] = MAGIC[0];
  out[1] = MAGIC[1];
  out[2] = MAGIC[2];
  out[3] = MAGIC[3];
  out[4] = phaseByte;
  out.set(iv, 5);
  out.set(tag, 5 + VPN_HANDOFF_IV_BYTES);
  out.set(ciphertext, VPN_HANDOFF_HEADER_BYTES);
  return out;
}

export function unpackHandoffBlob(blob: Uint8Array): UnpackedHandoff | null {
  if (blob.length <= VPN_HANDOFF_HEADER_BYTES || blob.length > VPN_HANDOFF_MAX_BLOB_BYTES) {
    return null;
  }
  for (let i = 0; i < MAGIC.length; i++) {
    if (blob[i] !== MAGIC[i]) {
      return null;
    }
  }
  const phaseByte: number = blob[4];
  const phase: string = phaseByte === PHASE_JOIN ? 'join' : (phaseByte === PHASE_FINAL ? 'final' : '');
  if (phase.length === 0) {
    return null;
  }
  const ivStart: number = 5;
  const tagStart: number = ivStart + VPN_HANDOFF_IV_BYTES;
  const iv: Uint8Array = blob.slice(ivStart, tagStart);
  const tag: Uint8Array = blob.slice(tagStart, VPN_HANDOFF_HEADER_BYTES);
  const ciphertext: Uint8Array = blob.slice(VPN_HANDOFF_HEADER_BYTES);
  return { phase: phase, iv: iv, tag: tag, ciphertext: ciphertext };
}

export function bytesToHex(bytes: Uint8Array): string {
  let out: string = '';
  for (let i = 0; i < bytes.length; i++) {
    const v: number = bytes[i];
    out += HEX_DIGITS.charAt((v >> 4) & 0x0f);
    out += HEX_DIGITS.charAt(v & 0x0f);
  }
  return out;
}

function hexVal(code: number): number {
  if (code >= 48 && code <= 57) {
    return code - 48;
  }
  if (code >= 97 && code <= 102) {
    return code - 87;
  }
  return -1;
}

export function hexToBytes(hex: string, expectedBytes: number): Uint8Array | null {
  if (hex.length !== expectedBytes * 2) {
    return null;
  }
  const out: Uint8Array = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) {
    const hi: number = hexVal(hex.charCodeAt(i * 2));
    const lo: number = hexVal(hex.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) {
      out.fill(0);
      return null;
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

export function wipeBytes(bytes: Uint8Array): void {
  bytes.fill(0);
}
