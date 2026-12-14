// SPDX-License-Identifier: GPL-3.0-or-later
// Trust state and signature-verification boundary (docs/design/09 §1.3, §2.3, §3.6).
// Pinned trust anchors, the subscription token, and the rendered-profile pointer are
// stored in the Asset Store (device-first-unlocked, never synced). Cryptographic
// verification of the bootstrap bundle signature and signed inventory is delegated
// to packages/remote-go/internal/trust through the native bridge; when that module
// is not linked, verification fails closed and nothing is stored.
// PreviewTrustVerifier is a synthetic design-review stand-in used only while
// Preview data is enabled; it reports preview=true and is labelled in the UI.

import { BootstrapBundleView, BundleValidation } from '../core/bundleRules';
import { getNativeBridge, BridgeResult } from './NativeBridge';
import { SecureStore, secureStore } from './SecureStore';
import { ThemeMode } from './ThemeService';
import { LanguageMode } from './I18n';
import { JsonObject, parseJsonObject, jsonStr, jsonObjArr, jsonObj, jsonHas } from './Json';

export const TRUST_STATE_ALIAS: string = 'trust_state_v1';
export const SUBSCRIPTION_TOKEN_ALIAS: string = 'subscription_token_v1';

export interface TrustedAuthorityKey {
  kid: string;
  purpose: string;
  publicKey: string;
  notBefore: string;
  notAfter: string;
  status: string;
}

export interface TrustedKeyRef {
  kid: string;
  purpose: string;
  publicKey: string;
  notBefore: string;
  notAfter: string;
}

export interface TrustState {
  schema: number;
  instanceId: string;
  origin: string;
  portalOrigin: string;
  internalOrigin: string;
  headscaleUrl: string;
  subscriptionUrl: string;
  deviceId: string;
  deviceName: string;
  deviceKind: string;
  authorityKeys: TrustedAuthorityKey[];
  hostPolicyKeys: TrustedKeyRef[];
  passwordTicketKeys: TrustedKeyRef[];
  verifiedAtMs: number;
}

export interface TrustVerdict {
  ok: boolean;
  code: string;
  signerKid: string;
  preview: boolean;
}

export function trustStateFromBundle(view: BootstrapBundleView, verifiedAtMs: number): TrustState {
  const authority: TrustedAuthorityKey[] = [];
  for (let i = 0; i < view.authorityKeys.length; i++) {
    const k = view.authorityKeys[i];
    authority.push({
      kid: k.kid,
      purpose: k.purpose,
      publicKey: k.publicKey,
      notBefore: k.notBefore,
      notAfter: k.notAfter,
      status: k.status,
    });
  }
  const host: TrustedKeyRef[] = [];
  for (let i = 0; i < view.hostPolicyKeys.length; i++) {
    const k = view.hostPolicyKeys[i];
    host.push({ kid: k.kid, purpose: k.purpose, publicKey: k.publicKey, notBefore: k.notBefore, notAfter: k.notAfter });
  }
  const ticket: TrustedKeyRef[] = [];
  for (let i = 0; i < view.passwordTicketKeys.length; i++) {
    const k = view.passwordTicketKeys[i];
    ticket.push({ kid: k.kid, purpose: k.purpose, publicKey: k.publicKey, notBefore: k.notBefore, notAfter: k.notAfter });
  }
  return {
    schema: 1,
    instanceId: view.instanceId,
    origin: view.origin,
    portalOrigin: view.portalOrigin,
    internalOrigin: view.internalOrigin,
    headscaleUrl: view.headscaleUrl,
    subscriptionUrl: view.subscriptionUrl,
    deviceId: view.deviceId,
    deviceName: view.deviceName,
    deviceKind: view.deviceKind,
    authorityKeys: authority,
    hostPolicyKeys: host,
    passwordTicketKeys: ticket,
    verifiedAtMs: verifiedAtMs,
  };
}

export function serializeTrustState(state: TrustState): string {
  return JSON.stringify(state);
}

function parseAuthorityKeys(arr: JsonObject[]): TrustedAuthorityKey[] {
  const out: TrustedAuthorityKey[] = [];
  for (let i = 0; i < arr.length; i++) {
    const k = arr[i];
    out.push({
      kid: jsonStr(k, 'kid', ''),
      purpose: jsonStr(k, 'purpose', ''),
      publicKey: jsonStr(k, 'publicKey', ''),
      notBefore: jsonStr(k, 'notBefore', ''),
      notAfter: jsonStr(k, 'notAfter', ''),
      status: jsonStr(k, 'status', ''),
    });
  }
  return out;
}

function parseKeyRefs(arr: JsonObject[]): TrustedKeyRef[] {
  const out: TrustedKeyRef[] = [];
  for (let i = 0; i < arr.length; i++) {
    const k = arr[i];
    out.push({
      kid: jsonStr(k, 'kid', ''),
      purpose: jsonStr(k, 'purpose', ''),
      publicKey: jsonStr(k, 'publicKey', ''),
      notBefore: jsonStr(k, 'notBefore', ''),
      notAfter: jsonStr(k, 'notAfter', ''),
    });
  }
  return out;
}

export function parseTrustState(raw: string): TrustState | null {
  const obj = parseJsonObject(raw);
  if (obj === null) {
    return null;
  }
  const instanceId = jsonStr(obj, 'instanceId', '');
  const deviceId = jsonStr(obj, 'deviceId', '');
  const origin = jsonStr(obj, 'origin', '');
  if (instanceId.length === 0 || deviceId.length === 0 || origin.length === 0) {
    return null;
  }
  return {
    schema: 1,
    instanceId: instanceId,
    origin: origin,
    portalOrigin: jsonStr(obj, 'portalOrigin', ''),
    internalOrigin: jsonStr(obj, 'internalOrigin', ''),
    headscaleUrl: jsonStr(obj, 'headscaleUrl', ''),
    subscriptionUrl: jsonStr(obj, 'subscriptionUrl', ''),
    deviceId: deviceId,
    deviceName: jsonStr(obj, 'deviceName', ''),
    deviceKind: jsonStr(obj, 'deviceKind', ''),
    authorityKeys: parseAuthorityKeys(jsonObjArr(obj, 'authorityKeys')),
    hostPolicyKeys: parseKeyRefs(jsonObjArr(obj, 'hostPolicyKeys')),
    passwordTicketKeys: parseKeyRefs(jsonObjArr(obj, 'passwordTicketKeys')),
    verifiedAtMs: Date.now(),
  };
}

// Preview-only stand-in for design review. It performs no cryptography and the UI
// marks every state that depends on it as Preview/simulated.
class PreviewTrustVerifier {
  verifyBundle(validation: BundleValidation, view: BootstrapBundleView): TrustVerdict {
    for (let i = 0; i < view.authorityKeys.length; i++) {
      const status = view.authorityKeys[i].status;
      if (status === 'active' || status === 'retiring') {
        return { ok: true, code: 'preview_simulated', signerKid: view.authorityKeys[i].kid, preview: true };
      }
    }
    return { ok: false, code: 'no_signing_authority', signerKid: '', preview: true };
  }
}

const previewVerifier: PreviewTrustVerifier = new PreviewTrustVerifier();

export class TrustService {
  private store: SecureStore;

  constructor(store: SecureStore) {
    this.store = store;
  }

  async loadTrustState(): Promise<TrustState | null> {
    const raw = await this.store.getSecret(TRUST_STATE_ALIAS);
    if (raw === null) {
      return null;
    }
    return parseTrustState(raw);
  }

  async saveTrustState(state: TrustState, token: string): Promise<boolean> {
    // Secrets are written to the Asset Store only; on any failure the caller must
    // treat onboarding as failed and keep the previous state untouched where possible.
    const trustOk = await this.store.putSecret(TRUST_STATE_ALIAS, serializeTrustState(state));
    if (!trustOk) {
      return false;
    }
    const tokenOk = await this.store.putSecret(SUBSCRIPTION_TOKEN_ALIAS, token);
    return tokenOk;
  }

  async loadSubscriptionToken(): Promise<string | null> {
    return this.store.getSecret(SUBSCRIPTION_TOKEN_ALIAS);
  }

  async clear(): Promise<boolean> {
    const a = await this.store.removeSecret(TRUST_STATE_ALIAS);
    const b = await this.store.removeSecret(SUBSCRIPTION_TOKEN_ALIAS);
    return a && b;
  }

  // Real path: fail closed unless the native Go trust module verifies the signature.
  verifyBundleWithNative(validation: BundleValidation): TrustVerdict {
    if (!validation.ok) {
      return { ok: false, code: 'bootstrap_invalid', signerKid: '', preview: false };
    }
    const bridge = getNativeBridge();
    if (!bridge.info().linked) {
      return { ok: false, code: 'native_not_linked', signerKid: '', preview: false };
    }
    const result: BridgeResult = bridge.trust().verifyBundle(validation.rawJson, validation.fingerprint, Date.now());
    if (!result.ok) {
      return { ok: false, code: result.code, signerKid: '', preview: false };
    }
    const payload = parseJsonObject(result.payload);
    const signerKid = jsonStr(payload, 'signer_kid', '');
    // The signer must be an included active or retiring authority key (defense in depth).
    if (validation.bundle !== null && signerKid.length > 0) {
      let eligible = false;
      const keys = validation.bundle.authorityKeys;
      for (let i = 0; i < keys.length; i++) {
        if (keys[i].kid === signerKid && (keys[i].status === 'active' || keys[i].status === 'retiring')) {
          eligible = true;
        }
      }
      if (!eligible) {
        return { ok: false, code: 'signer_not_eligible', signerKid: signerKid, preview: false };
      }
    }
    return { ok: true, code: 'ok', signerKid: signerKid, preview: false };
  }

  verifyBundleForMode(validation: BundleValidation, previewMode: boolean): TrustVerdict {
    if (previewMode) {
      if (!validation.ok || validation.bundle === null) {
        return { ok: false, code: 'bootstrap_invalid', signerKid: '', preview: true };
      }
      return previewVerifier.verifyBundle(validation, validation.bundle);
    }
    return this.verifyBundleWithNative(validation);
  }
}

export const trustService: TrustService = new TrustService(secureStore);

// UI preference holders used by the store.
export interface UiPreferenceSnapshot {
  themeMode: ThemeMode;
  languageMode: LanguageMode;
  previewMode: boolean;
}

export function parsePreviewFlag(value: string): boolean {
  return value === 'on';
}
