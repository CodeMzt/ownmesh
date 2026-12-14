// Web trusted-device keys (08 §4.4): WebCrypto ECDSA P-256. The private CryptoKey is
// non-extractable and stored in IndexedDB (origin-scoped); public metadata lives in
// localStorage. Signing uses the canonical challenge message from POST /pairing/challenge;
// WebCrypto ECDSA signatures are raw r||s (64 bytes), encoded base64url without padding.

const DB_NAME = 'ownmesh-device-keys';
const STORE = 'keys';
const META_KEY = 'ownmesh.deviceKey';

export interface DeviceKeyMetadata {
  deviceId: string;
  /** base64url of the uncompressed 65-byte P-256 public point. */
  publicKey: string;
  label: string;
  createdAt: number;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function isDeviceKeySupported(): boolean {
  try {
    return (
      typeof crypto !== 'undefined' &&
      typeof crypto.subtle !== 'undefined' &&
      typeof indexedDB !== 'undefined' &&
      typeof crypto.subtle.generateKey === 'function'
    );
  } catch {
    return false;
  }
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('indexeddb_open_failed'));
  });
}

async function idbPut(key: string, value: CryptoKey): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('indexeddb_put_failed'));
  });
  db.close();
}

async function idbGet(key: string): Promise<CryptoKey | null> {
  const db = await openDb();
  const value = await new Promise<CryptoKey | null>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readonly');
    const request = tx.objectStore(STORE).get(key);
    request.onsuccess = () => resolve((request.result as CryptoKey | undefined) ?? null);
    request.onerror = () => reject(request.error ?? new Error('indexeddb_get_failed'));
  });
  db.close();
  return value;
}

async function idbDelete(key: string): Promise<void> {
  const db = await openDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(STORE, 'readwrite');
    tx.objectStore(STORE).delete(key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('indexeddb_delete_failed'));
  });
  db.close();
}

export function readDeviceKeyMetadata(): DeviceKeyMetadata | null {
  try {
    const raw = localStorage.getItem(META_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<DeviceKeyMetadata>;
    if (
      typeof parsed.deviceId !== 'string' ||
      typeof parsed.publicKey !== 'string' ||
      parsed.deviceId.length === 0 ||
      !/^[A-Za-z0-9_-]{80,}$/.test(parsed.publicKey)
    ) {
      return null;
    }
    return {
      deviceId: parsed.deviceId,
      publicKey: parsed.publicKey,
      label: typeof parsed.label === 'string' ? parsed.label : '',
      createdAt: typeof parsed.createdAt === 'number' ? parsed.createdAt : 0,
    };
  } catch {
    return null;
  }
}

/**
 * Generates a fresh P-256 key pair for `deviceId`. The private key is re-imported as
 * non-extractable before being stored in IndexedDB; the public point is exported raw.
 */
export async function createDeviceKey(deviceId: string, label: string): Promise<DeviceKeyMetadata> {
  if (!isDeviceKeySupported()) throw new Error('device_key_unsupported');
  const algorithm: EcKeyGenParams = { name: 'ECDSA', namedCurve: 'P-256' };
  const temporary = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify']);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey('raw', temporary.publicKey));
  if (publicRaw.length !== 65) throw new Error('device_key_invalid_public_point');
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', temporary.privateKey);
  const nonExtractable = await crypto.subtle.importKey('pkcs8', pkcs8, algorithm, false, ['sign']);
  // Best-effort scrub of the temporary PKCS#8 buffer.
  new Uint8Array(pkcs8).fill(0);
  await idbPut(deviceId, nonExtractable);
  const metadata: DeviceKeyMetadata = {
    deviceId,
    publicKey: base64UrlEncode(publicRaw),
    label,
    createdAt: Date.now(),
  };
  try {
    localStorage.setItem(META_KEY, JSON.stringify(metadata));
  } catch {
    /* metadata persistence unavailable: key stays usable for this page session */
  }
  return metadata;
}

/** Signs the exact challenge message bytes and returns the raw r||s signature as base64url. */
export async function signChallenge(deviceId: string, message: string): Promise<string> {
  const key = await idbGet(deviceId);
  if (!key) throw new Error('device_key_missing');
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(message));
  return base64UrlEncode(new Uint8Array(signature));
}

export async function deleteDeviceKey(deviceId?: string): Promise<void> {
  const meta = readDeviceKeyMetadata();
  const id = deviceId ?? meta?.deviceId;
  if (id) {
    try {
      await idbDelete(id);
    } catch {
      /* ignore: the metadata below is still cleared */
    }
  }
  try {
    localStorage.removeItem(META_KEY);
  } catch {
    /* ignore */
  }
}
