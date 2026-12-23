// SPDX-License-Identifier: GPL-3.0-or-later
// Single-use encrypted IPC handoff between UI and VPN extension processes (SDK 24+).
// Want carries only the non-secret `generation`; rawProfile and bundleJson are never
// written to disk in plaintext. An ephemeral AES-256-GCM key lives in Asset Store
// (secureStore), ciphertext sits under <filesDir>/vpn-handoff/req-<gen>.bin, and
// consumption/cleanup removes only the addressed generation to prevent replay.

import { cryptoFramework } from '@kit.CryptoArchitectureKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import { secureStore } from './SecureStore';
import { parseJsonObject, jsonNum, jsonStr, jsonBool } from './Json';
import { utf8ByteLength, utf8Encode } from '../core/sha256';
import {
  VPN_HANDOFF_TTL_MS,
  VPN_HANDOFF_MAX_CLOCK_SKEW_MS,
  VPN_HANDOFF_MAX_PROFILE_BYTES,
  VPN_HANDOFF_MAX_BUNDLE_BYTES,
  VPN_HANDOFF_KEY_BYTES,
  VPN_HANDOFF_IV_BYTES,
  VPN_HANDOFF_TAG_BYTES,
  VPN_HANDOFF_HEADER_BYTES,
  VPN_HANDOFF_MAX_BLOB_BYTES,
  isValidGeneration,
  isValidPhase,
  isValidFingerprint,
  handoffKeyAlias,
  handoffPaths,
  handoffAad,
  packHandoffBlob,
  unpackHandoffBlob,
  bytesToHex,
  hexToBytes,
  wipeBytes,
} from '../core/vpnHandoff';

const CIPHER_ALG: string = 'AES256|GCM|NoPadding';
const SYM_KEY_ALG: string = 'AES256';

export interface VpnRequest {
  generation: number;
  phase: string;
  useExit: boolean;
  rawProfile: string;
  bundleJson: string;
  fingerprint: string;
}

interface VpnEnvelope {
  v: number;
  generation: number;
  phase: string;
  useExit: boolean;
  createdAtMs: number;
  rawProfile: string;
  bundleJson: string;
  fingerprint: string;
}

function gcmParams(iv: Uint8Array, aad: Uint8Array, authTag: Uint8Array): cryptoFramework.GcmParamsSpec {
  return {
    algName: 'GcmParamsSpec',
    iv: { data: iv },
    aad: { data: aad },
    authTag: { data: authTag },
  };
}

function ensureDir(dir: string): void {
  if (!fs.accessSync(dir)) {
    fs.mkdirSync(dir, true);
  }
}

function unlinkQuiet(path: string): void {
  try {
    fs.unlinkSync(path);
  } catch (e) {
    // Missing or already removed.
  }
}

function writeAtomic(tmpPath: string, finalPath: string, data: Uint8Array): void {
  let file: fs.File | null = null;
  try {
    file = fs.openSync(tmpPath, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
    const buffer = new ArrayBuffer(data.length);
    new Uint8Array(buffer).set(data);
    if (fs.writeSync(file.fd, buffer) !== data.length) throw new Error('short write');
    fs.closeSync(file);
    file = null;
    fs.renameSync(tmpPath, finalPath);
  } catch (e) {
    if (file !== null) {
      try {
        fs.closeSync(file);
      } catch (closeErr) {
        // Best-effort close.
      }
    }
    unlinkQuiet(tmpPath);
    throw new Error('handoff_write_failed');
  }
}

function readBounded(path: string): Uint8Array | null {
  let file: fs.File | null = null;
  try {
    if (!fs.accessSync(path)) {
      return null;
    }
    file = fs.openSync(path, fs.OpenMode.READ_ONLY);
    const stat: fs.Stat = fs.statSync(file.fd);
    if (stat.size <= VPN_HANDOFF_HEADER_BYTES || stat.size > VPN_HANDOFF_MAX_BLOB_BYTES) {
      return null;
    }
    const buffer: ArrayBuffer = new ArrayBuffer(stat.size);
    const readLen: number = fs.readSync(file.fd, buffer);
    if (readLen !== stat.size) {
      return null;
    }
    return new Uint8Array(buffer, 0, readLen);
  } catch (e) {
    return null;
  } finally {
    if (file !== null) {
      try {
        fs.closeSync(file);
      } catch (closeErr) {
        // Best-effort close.
      }
    }
  }
}

async function importAesKey(rawKey: Uint8Array): Promise<cryptoFramework.SymKey> {
  const gen: cryptoFramework.SymKeyGenerator = cryptoFramework.createSymKeyGenerator(SYM_KEY_ALG);
  return gen.convertKey({ data: rawKey });
}

// A system-launched VPN extension may receive a Want without parameters.
// This pointer is published last. It selects only the encrypted, authenticated
// request whose generation and age are also checked by takeVpnRequest.
export function pendingVpnGeneration(filesDir: string): number {
  try {
    const path: string = handoffPaths(filesDir, 1).dir + '/pending';
    const text: string = fs.readTextSync(path, { length: 17 });
    if (!/^[1-9][0-9]{0,15}$/.test(text)) return 0;
    const gen: number = Number(text);
    return isValidGeneration(gen) ? gen : 0;
  } catch (_) {
    return 0;
  }
}

export async function clearVpnRequest(filesDir: string, generation: number): Promise<void> {
  if (filesDir.length === 0 || !isValidGeneration(generation)) {
    return;
  }
  const paths = handoffPaths(filesDir, generation);
  unlinkQuiet(paths.tmpPath);
  unlinkQuiet(paths.finalPath);
  if (pendingVpnGeneration(filesDir) === generation) unlinkQuiet(paths.dir + '/pending');
  await secureStore.removeSecret(handoffKeyAlias(generation));
}

export async function stageVpnRequest(filesDir: string, req: VpnRequest): Promise<boolean> {
  if (filesDir.length === 0 || !isValidGeneration(req.generation) || !isValidPhase(req.phase) ||
    !isValidFingerprint(req.fingerprint)) {
    return false;
  }
  const profileBytes: number = utf8ByteLength(req.rawProfile);
  const bundleBytes: number = utf8ByteLength(req.bundleJson);
  if (profileBytes <= 0 || profileBytes > VPN_HANDOFF_MAX_PROFILE_BYTES ||
    bundleBytes <= 0 || bundleBytes > VPN_HANDOFF_MAX_BUNDLE_BYTES) {
    return false;
  }
  const paths = handoffPaths(filesDir, req.generation);
  try {
    if (fs.accessSync(paths.finalPath)) {
      return false;
    }
  } catch (e) {
    // Treat access errors as absent; writeAtomic will fail closed if unwritable.
  }
  let keyBytes: Uint8Array | null = null;
  let ivBytes: Uint8Array | null = null;
  let plainBytes: Uint8Array | null = null;
  let keyStored: boolean = false;
  try {
    const rng: cryptoFramework.Random = cryptoFramework.createRandom();
    keyBytes = (await rng.generateRandom(VPN_HANDOFF_KEY_BYTES)).data;
    ivBytes = (await rng.generateRandom(VPN_HANDOFF_IV_BYTES)).data;
    const envelope: VpnEnvelope = {
      v: 1,
      generation: req.generation,
      phase: req.phase,
      useExit: req.phase === 'final' && req.useExit,
      createdAtMs: Date.now(),
      rawProfile: req.rawProfile,
      bundleJson: req.bundleJson,
      fingerprint: req.fingerprint,
    };
    plainBytes = new Uint8Array(utf8Encode(JSON.stringify(envelope)));
    const aad: Uint8Array = handoffAad(req.generation, req.phase);
    const symKey: cryptoFramework.SymKey = await importAesKey(keyBytes);
    const cipher: cryptoFramework.Cipher = cryptoFramework.createCipher(CIPHER_ALG);
    await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, symKey, gcmParams(ivBytes, aad, new Uint8Array(VPN_HANDOFF_TAG_BYTES)));
    const input: cryptoFramework.DataBlob = { data: plainBytes };
    const sealed: cryptoFramework.DataBlob | null = await cipher.doFinal(input);
    if (sealed === null) return false;
    const combined: Uint8Array = sealed.data;
    if (combined.length <= VPN_HANDOFF_TAG_BYTES) {
      return false;
    }
    const ctEnd: number = combined.length - VPN_HANDOFF_TAG_BYTES;
    const ciphertext: Uint8Array = combined.subarray(0, ctEnd);
    const authTag: Uint8Array = combined.subarray(ctEnd, combined.length);
    const blob: Uint8Array | null = packHandoffBlob(req.phase, ivBytes, authTag, ciphertext);
    if (blob === null) {
      return false;
    }
    ensureDir(paths.dir);
    keyStored = await secureStore.putSecret(handoffKeyAlias(req.generation), bytesToHex(keyBytes));
    if (!keyStored) {
      return false;
    }
    const previous: number = pendingVpnGeneration(filesDir);
    writeAtomic(paths.tmpPath, paths.finalPath, blob);
    writeAtomic(paths.dir + '/pending.tmp', paths.dir + '/pending', new Uint8Array(utf8Encode(req.generation.toString())));
    if (previous > 0 && previous !== req.generation) await clearVpnRequest(filesDir, previous);
    return true;
  } catch (e) {
    if (keyStored) {
      await clearVpnRequest(filesDir, req.generation);
    } else {
      unlinkQuiet(paths.tmpPath);
    }
    return false;
  } finally {
    if (keyBytes !== null) { wipeBytes(keyBytes); }
    if (ivBytes !== null) { wipeBytes(ivBytes); }
    if (plainBytes !== null) { wipeBytes(plainBytes); }
  }
}

export async function takeVpnRequest(filesDir: string, generation: number): Promise<VpnRequest | null> {
  if (filesDir.length === 0 || !isValidGeneration(generation)) {
    return null;
  }
  const paths = handoffPaths(filesDir, generation);
  const alias: string = handoffKeyAlias(generation);
  let keyBytes: Uint8Array | null = null;
  let plainBytes: Uint8Array | null = null;
  let ivBytes: Uint8Array | null = null;
  try {
    const blob: Uint8Array | null = readBounded(paths.finalPath);
    const keyHex: string | null = await secureStore.getSecret(alias);
    if (blob === null || keyHex === null) {
      return null;
    }
    keyBytes = hexToBytes(keyHex, VPN_HANDOFF_KEY_BYTES);
    if (keyBytes === null) {
      return null;
    }
    const unpacked = unpackHandoffBlob(blob);
    if (unpacked === null) {
      return null;
    }
    ivBytes = unpacked.iv;
    const aad: Uint8Array = handoffAad(generation, unpacked.phase);
    const symKey: cryptoFramework.SymKey = await importAesKey(keyBytes);
    const cipher: cryptoFramework.Cipher = cryptoFramework.createCipher(CIPHER_ALG);
    await cipher.init(cryptoFramework.CryptoMode.DECRYPT_MODE, symKey, gcmParams(ivBytes, aad, unpacked.tag));
    const decrypted: cryptoFramework.DataBlob | null = await cipher.doFinal({ data: unpacked.ciphertext });
    if (decrypted === null || decrypted.data.length === 0) {
      return null;
    }
    plainBytes = decrypted.data;
    const decoder: util.TextDecoder = util.TextDecoder.create('utf-8', { ignoreBOM: true });
    const text: string = decoder.decodeToString(plainBytes);
    const obj = parseJsonObject(text);
    if (obj === null) {
      return null;
    }
    const v: number = jsonNum(obj, 'v', 0);
    const gen: number = jsonNum(obj, 'generation', 0);
    const phase: string = jsonStr(obj, 'phase', '');
    const createdAtMs: number = jsonNum(obj, 'createdAtMs', 0);
    const rawProfile: string = jsonStr(obj, 'rawProfile', '');
    const bundleJson: string = jsonStr(obj, 'bundleJson', '');
    const fingerprint: string = jsonStr(obj, 'fingerprint', '');
    const now: number = Date.now();
    if (v !== 1 || gen !== generation || phase !== unpacked.phase || !isValidPhase(phase) ||
      !isValidFingerprint(fingerprint)) {
      return null;
    }
    if (!Number.isSafeInteger(createdAtMs) || createdAtMs <= 0 ||
      createdAtMs > now + VPN_HANDOFF_MAX_CLOCK_SKEW_MS || now - createdAtMs > VPN_HANDOFF_TTL_MS) {
      return null;
    }
    const profileBytes: number = utf8ByteLength(rawProfile);
    const bundleBytes: number = utf8ByteLength(bundleJson);
    if (profileBytes <= 0 || profileBytes > VPN_HANDOFF_MAX_PROFILE_BYTES ||
      bundleBytes <= 0 || bundleBytes > VPN_HANDOFF_MAX_BUNDLE_BYTES) {
      return null;
    }
    return {
      generation: gen,
      phase: phase,
      useExit: phase === 'final' && jsonBool(obj, 'useExit', false),
      rawProfile: rawProfile,
      bundleJson: bundleJson,
      fingerprint: fingerprint,
    };
  } catch (e) {
    return null;
  } finally {
    if (keyBytes !== null) {
      wipeBytes(keyBytes);
    }
    if (ivBytes !== null) {
      wipeBytes(ivBytes);
    }
    if (plainBytes !== null) {
      wipeBytes(plainBytes);
    }
    // Single-use consume: always purge only this generation's ciphertext and key.
    await clearVpnRequest(filesDir, generation);
  }
}
