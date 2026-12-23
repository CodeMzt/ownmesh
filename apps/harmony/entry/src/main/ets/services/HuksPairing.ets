// SPDX-License-Identifier: GPL-3.0-or-later
// HUKS P-256 non-exportable sign-only key provider for device pairing.
// Uses two independent aliases (admin_login and ssh_access); private keys never
// leave HUKS and only uncompressed public points plus raw P1363 signatures cross
// the service boundary.

import { huks } from '@kit.UniversalKeystoreKit';
import { util } from '@kit.ArkTS';
import {
  PAIRING_KEY_ALIAS,
  SSH_KEY_ALIAS,
  parseP256PublicKeyPointB64Url,
  encodeRawP1363Signature,
} from '../core/pairing';

export interface PairingPublicKeys {
  ok: boolean;
  code: string;
  loginPublic: string;
  sshPublic: string;
}

export interface PairingKeyResult {
  ok: boolean;
  code: string;
  publicPoint: string;
}

export interface PairingSignResult {
  ok: boolean;
  code: string;
  signature: string;
}

function storageProps(): huks.HuksParam[] {
  return [
    {
      tag: huks.HuksTag.HUKS_TAG_AUTH_STORAGE_LEVEL,
      value: huks.HuksAuthStorageLevel.HUKS_AUTH_STORAGE_LEVEL_CE,
    },
  ];
}

function keyGenOptions(): huks.HuksOptions {
  return {
    properties: [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_ECC },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_ECC_KEY_SIZE_256 },
      { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_SIGN },
      { tag: huks.HuksTag.HUKS_TAG_DIGEST, value: huks.HuksKeyDigest.HUKS_DIGEST_SHA256 },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
      { tag: huks.HuksTag.HUKS_TAG_KEY_GENERATE_TYPE, value: huks.HuksKeyGenerateType.HUKS_KEY_GENERATE_TYPE_DEFAULT },
      { tag: huks.HuksTag.HUKS_TAG_AUTH_STORAGE_LEVEL, value: huks.HuksAuthStorageLevel.HUKS_AUTH_STORAGE_LEVEL_CE },
    ],
  };
}

function signInitOptions(): huks.HuksOptions {
  return {
    properties: [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_ECC },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_ECC_KEY_SIZE_256 },
      { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_SIGN },
      { tag: huks.HuksTag.HUKS_TAG_DIGEST, value: huks.HuksKeyDigest.HUKS_DIGEST_SHA256 },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
      { tag: huks.HuksTag.HUKS_TAG_AUTH_STORAGE_LEVEL, value: huks.HuksAuthStorageLevel.HUKS_AUTH_STORAGE_LEVEL_CE },
    ],
  };
}

async function keyExists(alias: string): Promise<boolean> {
  const opts: huks.HuksOptions = { properties: storageProps() };
  // isKeyItemExist rejects a missing alias (12000011), preventing first registration.
  return huks.hasKeyItem(alias, opts);
}

async function ensureAlias(alias: string): Promise<boolean> {
  const exists: boolean = await keyExists(alias);
  if (!exists) {
    await huks.generateKeyItem(alias, keyGenOptions());
  }
  return true;
}

async function exportPublicPoint(alias: string): Promise<string | null> {
  const opts: huks.HuksOptions = { properties: storageProps() };
  const exported: huks.HuksReturnResult = await huks.exportKeyItem(alias, opts);
  if (exported.outData === undefined) {
    return null;
  }
  return parseP256PublicKeyPointB64Url(exported.outData);
}

function encodeAscii(message: string): Uint8Array {
  const encoder: util.TextEncoder = new util.TextEncoder();
  return encoder.encodeInto(message);
}

export async function ensurePairingKeys(): Promise<PairingPublicKeys> {
  try {
    await ensureAlias(PAIRING_KEY_ALIAS);
    await ensureAlias(SSH_KEY_ALIAS);
    const loginPublic: string | null = await exportPublicPoint(PAIRING_KEY_ALIAS);
    const sshPublic: string | null = await exportPublicPoint(SSH_KEY_ALIAS);
    if (loginPublic === null || sshPublic === null) {
      return { ok: false, code: 'huks_export_failed', loginPublic: '', sshPublic: '' };
    }
    if (loginPublic === sshPublic) {
      return { ok: false, code: 'duplicate_key', loginPublic: '', sshPublic: '' };
    }
    return { ok: true, code: 'ok', loginPublic: loginPublic, sshPublic: sshPublic };
  } catch (e) {
    return { ok: false, code: 'huks_unavailable', loginPublic: '', sshPublic: '' };
  }
}

export async function getExistingLoginKey(): Promise<PairingKeyResult> {
  try {
    const exists: boolean = await keyExists(PAIRING_KEY_ALIAS);
    if (!exists) {
      return { ok: false, code: 'pairing_key_missing', publicPoint: '' };
    }
    const point: string | null = await exportPublicPoint(PAIRING_KEY_ALIAS);
    if (point === null) {
      return { ok: false, code: 'huks_export_failed', publicPoint: '' };
    }
    return { ok: true, code: 'ok', publicPoint: point };
  } catch (e) {
    return { ok: false, code: 'huks_unavailable', publicPoint: '' };
  }
}

export async function signWithLoginKey(message: string): Promise<PairingSignResult> {
  let handle: number = -1;
  try {
    const initResult: huks.HuksSessionHandle = await huks.initSession(PAIRING_KEY_ALIAS, signInitOptions());
    handle = initResult.handle;
    const data: Uint8Array = encodeAscii(message);
    const updateOpts: huks.HuksOptions = { properties: storageProps(), inData: data };
    await huks.updateSession(handle, updateOpts);
    const finishOpts: huks.HuksOptions = { properties: storageProps() };
    const finished: huks.HuksReturnResult = await huks.finishSession(handle, finishOpts);
    handle = -1;
    if (finished.outData === undefined) {
      return { ok: false, code: 'huks_sign_failed', signature: '' };
    }
    const encoded: string | null = encodeRawP1363Signature(finished.outData);
    if (encoded === null) {
      return { ok: false, code: 'huks_sign_failed', signature: '' };
    }
    return { ok: true, code: 'ok', signature: encoded };
  } catch (e) {
    if (handle >= 0) {
      try {
        await huks.abortSession(handle, { properties: storageProps() });
      } catch (abortErr) {
        // Best-effort abort cleanup.
      }
    }
    return { ok: false, code: 'huks_sign_failed', signature: '' };
  }
}
