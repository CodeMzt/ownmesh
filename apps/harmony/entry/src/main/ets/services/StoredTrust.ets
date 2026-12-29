// SPDX-License-Identifier: GPL-3.0-or-later
// Shared with the VPN extension. Never load the bootstrap verifier in that process.
import { BootstrapBundleView } from '../core/bundleRules';
import { SecureStore } from './SecureStore';
import { JsonObject, parseJsonObject, jsonStr, jsonNum, jsonObjArr, jsonHas } from './Json';
import { sha256Hex, utf8ByteLength } from '../core/sha256';
import { ConfirmedProfile, ProfilePointer, profilePointer, validConfirmedProfile } from './ConfirmedProfile';

export const TRUST_STATE_ALIAS: string = 'trust_state_v1';
export const SUBSCRIPTION_TOKEN_ALIAS: string = 'subscription_token_v1';
const TRUST_CHUNK_PREFIX: string = 'trust_state_v1_p';
const PROFILE_HEAD: string = 'confirmed_final_v1';
const ASSET_MAX_SECRET_BYTES: number = 1024;
const TRUST_MAX_BYTES: number = 8192;
const TRUST_MAX_CHUNKS: number = 8;
const TOKEN_RE: RegExp = /^[A-Za-z0-9_-]{43}$/;
const DNS_MAX_RULES: number = 32;

export interface TrustedDnsRule {
  name: string;
  address: string;
}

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
  dnsRules?: TrustedDnsRule[];
  verifiedAtMs: number;
}

interface BindingDeviceRef {
  id: string;
  kind: string;
}

interface FinalProfileBindingObj {
  instance_id: string;
  device: BindingDeviceRef;
  origin: string;
  portal_origin: string;
  internal_origin: string;
  headscale_url: string;
  dns_rules: TrustedDnsRule[];
}

interface ChunkManifest {
  schema: number;
  chunked: number;
}

function parseDnsRulesArray(arr: JsonObject[]): TrustedDnsRule[] | undefined {
  if (arr.length === 0 || arr.length > DNS_MAX_RULES) {
    return undefined;
  }
  const out: TrustedDnsRule[] = [];
  for (let i = 0; i < arr.length; i++) {
    const name: string = jsonStr(arr[i], 'name', '');
    const address: string = jsonStr(arr[i], 'address', '');
    if (name.length === 0 || address.length === 0) {
      return undefined;
    }
    out.push({ name: name, address: address });
  }
  return out;
}

function extractDnsRulesFromBundle(verifiedBundleJson: string): TrustedDnsRule[] | undefined {
  if (verifiedBundleJson.length === 0 || utf8ByteLength(verifiedBundleJson) > TRUST_MAX_BYTES) {
    return undefined;
  }
  const obj = parseJsonObject(verifiedBundleJson);
  if (obj === null || !jsonHas(obj, 'dns_rules')) {
    return undefined;
  }
  return parseDnsRulesArray(jsonObjArr(obj, 'dns_rules'));
}

function isHttpsOrigin(value: string): boolean {
  return value.startsWith('https://') && !value.endsWith('/') && value.indexOf(' ') < 0 && value.indexOf('\n') < 0;
}

function subscriptionMatchesPortal(portalOrigin: string, subscriptionUrl: string, token: string): boolean {
  if (!isHttpsOrigin(portalOrigin) || !TOKEN_RE.test(token)) {
    return false;
  }
  return subscriptionUrl === portalOrigin + '/sub/' + token;
}

// Builds the non-secret signed-anchor subset accepted by prepareMobileProfile for final
// profile validation after restart (no credentials, tokens, or raw bootstrap bundle).
export function finalProfileBinding(state: TrustState): string {
  if (state.instanceId.length === 0 || state.deviceId.length === 0 ||
    (state.deviceKind !== 'client' && state.deviceKind !== 'target') ||
    !isHttpsOrigin(state.origin) || !isHttpsOrigin(state.portalOrigin) || !isHttpsOrigin(state.internalOrigin) || !isHttpsOrigin(state.headscaleUrl)) {
    return '';
  }
  if (state.dnsRules === undefined || state.dnsRules.length < 2 || state.dnsRules.length > DNS_MAX_RULES) {
    return '';
  }
  const rules: TrustedDnsRule[] = [];
  for (let i = 0; i < state.dnsRules.length; i++) {
    const r: TrustedDnsRule = state.dnsRules[i];
    if (r.name.length === 0 || r.address.length === 0) {
      return '';
    }
    rules.push({ name: r.name, address: r.address });
  }
  const binding: FinalProfileBindingObj = {
    instance_id: state.instanceId,
    device: { id: state.deviceId, kind: state.deviceKind },
    origin: state.origin,
    portal_origin: state.portalOrigin,
    internal_origin: state.internalOrigin,
    headscale_url: state.headscaleUrl,
    dns_rules: rules,
  };
  return JSON.stringify(binding);
}

export function trustStateFromBundle(view: BootstrapBundleView, verifiedAtMs: number,
  verifiedBundleJson: string = ''): TrustState {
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
  const dnsRules: TrustedDnsRule[] | undefined = extractDnsRulesFromBundle(verifiedBundleJson);
  const state: TrustState = {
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
  if (dnsRules !== undefined) {
    state.dnsRules = dnsRules;
  }
  return state;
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
  if (obj === null || jsonNum(obj, 'schema', 0) !== 1) {
    return null;
  }
  const instanceId = jsonStr(obj, 'instanceId', '');
  const deviceId = jsonStr(obj, 'deviceId', '');
  const origin = jsonStr(obj, 'origin', '');
  const verifiedAtMs = jsonNum(obj, 'verifiedAtMs', 0);
  if (instanceId.length === 0 || deviceId.length === 0 || origin.length === 0 ||
    !Number.isSafeInteger(verifiedAtMs) || verifiedAtMs <= 0) {
    return null;
  }
  const state: TrustState = {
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
    verifiedAtMs: verifiedAtMs,
  };
  if (jsonHas(obj, 'dnsRules')) {
    const dnsRules = parseDnsRulesArray(jsonObjArr(obj, 'dnsRules'));
    if (dnsRules === undefined) {
      return null;
    }
    state.dnsRules = dnsRules;
  }
  return state;
}

function splitUtf8Chunks(text: string): string[] | null {
  const totalBytes: number = utf8ByteLength(text);
  if (totalBytes <= 0 || totalBytes > TRUST_MAX_BYTES) {
    return null;
  }
  if (totalBytes <= ASSET_MAX_SECRET_BYTES) {
    return [text];
  }
  const chunks: string[] = [];
  let start: number = 0;
  let bytes: number = 0;
  for (let i = 0; i < text.length; i++) {
    const chLen: number = text.codePointAt(i)! > 0xffff ? 4 : utf8ByteLength(text.charAt(i));
    if (bytes + chLen > ASSET_MAX_SECRET_BYTES) {
      chunks.push(text.substring(start, i));
      start = i;
      bytes = 0;
    }
    bytes += chLen;
    if (chLen === 4) i++;
  }
  if (start < text.length) {
    chunks.push(text.substring(start));
  }
  return chunks.length <= TRUST_MAX_CHUNKS ? chunks : null;
}

function parseChunkCount(raw: string): number {
  const obj = parseJsonObject(raw);
  if (obj === null || jsonNum(obj, 'schema', 0) !== 1 || !jsonHas(obj, 'chunked')) {
    return 0;
  }
  const count: number = jsonNum(obj, 'chunked', 0);
  return Number.isSafeInteger(count) && count >= 1 && count <= TRUST_MAX_CHUNKS ? count : -1;
}

export class StoredTrust {
  private store: SecureStore;
  private changes: Promise<boolean> = Promise.resolve(true);
  private clearedAtMs: number = 0;

  constructor(store: SecureStore) {
    this.store = store;
  }

  // A late write must not republish a profile after forget, revocation or
  // replacement. The VPN extension reads trust only. The UI is the sole writer.
  private enqueue(change: () => Promise<boolean>): Promise<boolean> {
    this.changes = this.changes.then(change).catch((): boolean => false);
    return this.changes;
  }

  private async restoreValue(alias: string, previous: string | null): Promise<void> {
    if (previous === null) {
      await this.store.removeSecret(alias);
    } else {
      await this.store.putSecret(alias, previous);
    }
  }

  private async removeChunks(fromIndex: number, prefix: string = TRUST_CHUNK_PREFIX,
    count: number = TRUST_MAX_CHUNKS): Promise<boolean> {
    let ok: boolean = true;
    for (let i = fromIndex; i < count; i++) {
      if (!(await this.store.removeSecret(prefix + i.toString()))) {
        ok = false;
      }
    }
    return ok;
  }

  async loadTrustState(): Promise<TrustState | null> {
    const raw = await this.store.getSecret(TRUST_STATE_ALIAS);
    if (raw === null) {
      return null;
    }
    const count: number = parseChunkCount(raw);
    if (count < 0) {
      return null;
    }
    if (count === 0) {
      return parseTrustState(raw);
    }
    let joined: string = '';
    for (let i = 0; i < count; i++) {
      const part = await this.store.getSecret(TRUST_CHUNK_PREFIX + i.toString());
      if (part === null) {
        return null;
      }
      joined += part;
    }
    return parseTrustState(joined);
  }

  saveTrustState(state: TrustState, token: string): Promise<boolean> {
    return this.enqueue(() => this.commitTrustState(state, token));
  }

  private async commitTrustState(state: TrustState, token: string): Promise<boolean> {
    if (!subscriptionMatchesPortal(state.portalOrigin, state.subscriptionUrl, token)) {
      return false;
    }
    const serialized: string = serializeTrustState(state);
    const chunks: string[] | null = splitUtf8Chunks(serialized);
    if (chunks === null) {
      return false;
    }
    // If invalidation fails, do not commit a new pairing and report failure
    // after the trust record has already changed.
    if (!await this.purgeProfile()) return false;
    const prevTrust = await this.store.getSecret(TRUST_STATE_ALIAS);
    const prevToken = await this.store.getSecret(SUBSCRIPTION_TOKEN_ALIAS);
    const prevChunks: (string | null)[] = [];
    for (let i = 0; i < chunks.length; i++) {
      prevChunks.push(await this.store.getSecret(TRUST_CHUNK_PREFIX + i.toString()));
    }
    const rollbackChunks = async (written: number): Promise<void> => {
      for (let i = 0; i < written; i++) {
        await this.restoreValue(TRUST_CHUNK_PREFIX + i.toString(), prevChunks[i]);
      }
    };
    const isChunked: boolean = chunks.length > 1;
    let writtenChunks: number = 0;
    if (isChunked) {
      for (let i = 0; i < chunks.length; i++) {
        if (!(await this.store.putSecret(TRUST_CHUNK_PREFIX + i.toString(), chunks[i]))) {
          await rollbackChunks(writtenChunks + 1);
          return false;
        }
        writtenChunks++;
      }
    }
    if (!(await this.store.putSecret(SUBSCRIPTION_TOKEN_ALIAS, token))) {
      await this.restoreValue(SUBSCRIPTION_TOKEN_ALIAS, prevToken);
      await rollbackChunks(writtenChunks);
      return false;
    }
    const manifest: ChunkManifest = { schema: 1, chunked: chunks.length };
    const headValue: string = isChunked ? JSON.stringify(manifest) : serialized;
    if (!(await this.store.putSecret(TRUST_STATE_ALIAS, headValue))) {
      await this.restoreValue(SUBSCRIPTION_TOKEN_ALIAS, prevToken);
      await rollbackChunks(writtenChunks);
      await this.restoreValue(TRUST_STATE_ALIAS, prevTrust);
      return false;
    }
    await this.removeChunks(isChunked ? chunks.length : 0);
    return true;
  }

  async loadSubscriptionToken(): Promise<string | null> {
    const state = await this.loadTrustState();
    const token = await this.store.getSecret(SUBSCRIPTION_TOKEN_ALIAS);
    if (state === null || token === null ||
      !subscriptionMatchesPortal(state.portalOrigin, state.subscriptionUrl, token)) {
      return null;
    }
    return token;
  }

  private async profileOwner(state: TrustState): Promise<string> {
    const current = await this.loadTrustState();
    const token = await this.store.getSecret(SUBSCRIPTION_TOKEN_ALIAS);
    if (!current || !token || !subscriptionMatchesPortal(state.portalOrigin, state.subscriptionUrl, token)) return '';
    // Includes the instance, device, signed anchors, subscription and the
    // verification time of this pairing. The pointer contains only the digest.
    const saved = serializeTrustState(current);
    return saved === serializeTrustState(state) ? sha256Hex(saved) : '';
  }

  async loadConfirmedProfile(state: TrustState): Promise<ConfirmedProfile | null> {
    const current = this.changes;
    await current;
    const head = await this.store.getSecret(PROFILE_HEAD);
    const ptr = profilePointer(head, TRUST_MAX_CHUNKS);
    if (!ptr || ptr.checkedAtMs <= this.clearedAtMs || !ptr.owner || ptr.owner !== await this.profileOwner(state)) return null;
    let raw = '';
    for (let i = 0; i < ptr.count; i++) {
      const part = await this.store.getSecret(PROFILE_HEAD + ptr.slot + i.toString());
      if (!part) return null;
      raw += part;
    }
    if (current !== this.changes || sha256Hex(raw) !== ptr.digest) return null;
    const profile: ConfirmedProfile = { rawJson: raw, etag: ptr.etag, checkedAtMs: ptr.checkedAtMs };
    return validConfirmedProfile(profile, finalProfileBinding(state)) ? profile : null;
  }

  saveConfirmedProfile(state: TrustState, profile: ConfirmedProfile): Promise<boolean> {
    return this.enqueue(async (): Promise<boolean> => {
      const chunks = splitUtf8Chunks(profile.rawJson);
      if (!chunks || profile.checkedAtMs <= this.clearedAtMs ||
        !validConfirmedProfile(profile, finalProfileBinding(state))) return false;
      const owner = await this.profileOwner(state);
      if (!owner) return false;
      const old = profilePointer(await this.store.getSecret(PROFILE_HEAD), TRUST_MAX_CHUNKS);
      if (old && old.owner === owner && old.checkedAtMs > profile.checkedAtMs) return false;
      const slot = old?.slot === 'a' ? 'b' : 'a';
      const prefix = PROFILE_HEAD + slot;
      // Write the inactive slot first. Readers only ever follow the committed
      // pointer, even if the process dies halfway through a multi-asset write.
      for (let i = 0; i < chunks.length; i++) {
        if (!await this.store.putSecret(prefix + i.toString(), chunks[i])) {
          await this.removeChunks(0, prefix, i);
          return false;
        }
      }
      const ptr: ProfilePointer = {
        slot: slot, count: chunks.length, owner: owner, digest: sha256Hex(profile.rawJson),
        etag: profile.etag, checkedAtMs: profile.checkedAtMs,
      };
      if (!await this.store.putSecret(PROFILE_HEAD, JSON.stringify(ptr))) {
        await this.removeChunks(0, prefix, chunks.length);
        return false;
      }
      if (old) await this.removeChunks(0, PROFILE_HEAD + old.slot, old.count);
      return true;
    });
  }

  private async purgeProfile(): Promise<boolean> {
    const head = await this.store.removeSecret(PROFILE_HEAD);
    const a = await this.removeChunks(0, PROFILE_HEAD + 'a');
    const b = await this.removeChunks(0, PROFILE_HEAD + 'b');
    return head && a && b;
  }

  clearConfirmedProfile(): Promise<boolean> {
    const clearedAtMs = Date.now();
    return this.enqueue(() => {
      // A delayed confirmation can arrive after the clear finished, even when
      // the pairing itself remains in place. Require a newer online check.
      this.clearedAtMs = clearedAtMs;
      return this.purgeProfile();
    });
  }

  clear(): Promise<boolean> {
    const clearedAtMs = Date.now();
    return this.enqueue(async (): Promise<boolean> => {
      this.clearedAtMs = clearedAtMs;
      const a = await this.store.removeSecret(TRUST_STATE_ALIAS);
      const b = await this.store.removeSecret(SUBSCRIPTION_TOKEN_ALIAS);
      const c = await this.removeChunks(0);
      const profile = await this.purgeProfile();
      return a && b && c && profile;
    });
  }
}
