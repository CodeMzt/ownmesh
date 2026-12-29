// SPDX-License-Identifier: GPL-3.0-or-later
// Control-plane API v1 view models and defensive parsers (docs/design/02 §4.2).
// contracts/api/openapi.json is not exported yet (contracts/api/README.md); these
// parsers follow the 02 field names and ignore unknown response fields. Security
// decisions never use these display models: they use the verified signed inventory.

import { Grant, normalizeGrant, denyGrant } from '../core/grants';
import { DeviceFacts, DeviceAction } from '../core/devices';
import { PairingDigests } from '../core/pairing';
import { JsonObject, jsonStr, jsonNum, jsonBool, jsonObj, jsonObjArr, jsonStrArr } from './Json';

export interface SessionView {
  authenticated: boolean;
  csrf: string;
  deviceName: string;
  deviceId: string;
  fresh: boolean;
  freshUntilMs: number;
  sessionId: string;
  expiresAtMs: number;
  totpRequired: boolean;
  https: boolean;
}

export function emptySession(): SessionView {
  return {
    authenticated: false,
    csrf: '',
    deviceName: '',
    deviceId: '',
    fresh: false,
    freshUntilMs: 0,
    sessionId: '',
    expiresAtMs: 0,
    totpRequired: false,
    https: true,
  };
}

export interface DeviceRecord extends DeviceFacts {
  displayTitle: string;
  sourceEligible: boolean;
  targetEligible: boolean;
  access: Grant;
  model: string;
}

export function emptyDevice(): DeviceRecord {
  return {
    id: '',
    name: '',
    kind: 'client',
    status: 'pending',
    managed: false,
    online: false,
    stale: false,
    lastSeenSec: null,
    ipv4: '',
    ipv6: '',
    addressConflict: false,
    isSelf: false,
    displayTitle: '',
    sourceEligible: false,
    targetEligible: false,
    access: denyGrant(),
    model: '',
  };
}

export interface DevicesPayload {
  devices: DeviceRecord[];
  inventoryRevision: number;
  inventoryStale: boolean;
}

export interface CreateDeviceRequest {
  name: string;
  kind: string;
  platform: string;
}

export interface ActionFields {
  displayTitle: string;
  confirmation: string;
  egressPref: string;
  transport: string;
  sshHostFingerprint: string;
}

export function emptyActionFields(): ActionFields {
  return { displayTitle: '', confirmation: '', egressPref: '', transport: '', sshHostFingerprint: '' };
}

export interface ServiceStatus {
  id: string;
  status: string;
}

export interface OverviewRecord {
  collectedAtMs: number;
  egressPhase: string;
  services: ServiceStatus[];
  trafficAvailable: boolean;
  trafficStale: boolean;
  trafficAtMs: number;
  uploadBps: number | null;
  downloadBps: number | null;
  uploadBytes: number | null;
  downloadBytes: number | null;
  inventoryRevision: number;
  inventoryStale: boolean;
  countsPending: number;
  countsActive: number;
  countsDisabled: number;
  countsRevoked: number;
}

export interface AccessRuleRecord {
  source: string;
  target: string;
  sourceId: string;
  targetId: string;
  grant: Grant;
}

export interface AccessMatrixRecord {
  rules: AccessRuleRecord[];
  policyRevision: number;
  loaded: boolean;
}

export interface TrustedKeyRecord {
  id: string;
  device: string;
  deviceId: string;
  kind: string;
  publicPointSha256?: string;
  label: string;
  createdAtMs: number;
  lastUsedAtMs: number;
}

export interface TrustedKeysPayload {
  keys: TrustedKeyRecord[];
  limit: number;
}

export interface SessionRecord {
  id: string;
  address: string;
  device: string;
  deviceId: string;
  kind: string;
  createdAtMs: number;
  lastUsedAtMs: number;
  fresh: boolean;
  freshUntilMs: number;
  current: boolean;
}

export interface SessionsPayload {
  sessions: SessionRecord[];
  totpEnabled: boolean;
  https: boolean;
}

export interface BundlePayload {
  rawJson: string;
  locator: string;
  bootstrapId: string;
  expires: string;
  fingerprint: string;
  purpose: string;
}

export interface DeviceActionOutcome {
  device: DeviceRecord | null;
  bundle: BundlePayload | null;
  credentialEpoch: number;
  subscriptionRev: number;
  replayed: boolean;
  replaySecretOmitted: boolean;
}

export interface InventoryRaw {
  rawJson: string;
  etag: string;
}

function parseTimeMs(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
}

export function parseGrant(json: JsonObject | null): Grant {
  if (json === null) {
    return denyGrant();
  }
  return normalizeGrant(jsonStr(json, 'remote', 'deny'), jsonStr(json, 'files', 'deny'), jsonBool(json, 'clipboard', false));
}

export function parseSession(json: JsonObject | null): SessionView {
  const s = emptySession();
  if (json === null) {
    return s;
  }
  const session = jsonObj(json, 'session');
  const device = jsonObj(json, 'device');
  // GET /api/v1/session returns session:{id, expires_at}; POST /api/v1/session
  // returns the legacy top-level expires_at. Prefer the nested contract field
  // and keep top-level fallback for existing login/session callers.
  const sessionExpiresAtMs = parseTimeMs(jsonStr(session, 'expires_at', ''));
  const topExpiresAtMs = parseTimeMs(jsonStr(json, 'expires_at', ''));
  return {
    authenticated: jsonBool(json, 'authenticated', false),
    csrf: jsonStr(json, 'csrf', ''),
    deviceName: jsonStr(device, 'name', ''),
    deviceId: jsonStr(device, 'id', ''),
    fresh: jsonBool(json, 'fresh', false),
    freshUntilMs: parseTimeMs(jsonStr(json, 'fresh_until', '')),
    sessionId: jsonStr(session, 'id', ''),
    expiresAtMs: sessionExpiresAtMs > 0 ? sessionExpiresAtMs : topExpiresAtMs,
    totpRequired: jsonBool(json, 'totp_required', false),
    https: jsonBool(json, 'https', true),
  };
}

function parseAddresses(device: JsonObject): string[] {
  const out: string[] = [];
  const addresses = device['addresses'];
  if (addresses !== undefined && addresses !== null && typeof addresses === 'object') {
    if (Array.isArray(addresses)) {
      const arr = addresses as Object[];
      for (let i = 0; i < arr.length; i++) {
        const item = arr[i];
        if (typeof item === 'string') {
          out.push(item as string);
        } else if (item !== null && typeof item === 'object') {
          const entry = item as JsonObject;
          const addr = jsonStr(entry, 'address', '');
          if (addr.length > 0) {
            out.push(addr);
          }
        }
      }
    } else {
      const obj = addresses as JsonObject;
      const v4 = jsonStr(obj, 'ipv4', '');
      const v6 = jsonStr(obj, 'ipv6', '');
      if (v4.length > 0) {
        out.push(v4);
      }
      if (v6.length > 0) {
        out.push(v6);
      }
    }
  }
  return out;
}

export function parseDevice(json: JsonObject, selfId: string, inventoryStale: boolean): DeviceRecord {
  const base = emptyDevice();
  const presentation = jsonObj(json, 'presentation');
  const addresses = parseAddresses(json);
  let ipv4 = '';
  let ipv6 = '';
  for (let i = 0; i < addresses.length; i++) {
    if (addresses[i].indexOf(':') >= 0) {
      if (ipv6.length === 0) {
        ipv6 = addresses[i];
      }
    } else if (ipv4.length === 0) {
      ipv4 = addresses[i];
    }
  }
  const id = jsonStr(json, 'id', '');
  const lastSeen = parseTimeMs(jsonStr(json, 'last_seen', ''));
  const online = jsonBool(json, 'online', false);
  const device = base;
  device.id = id;
  device.name = jsonStr(json, 'name', '');
  device.displayTitle = jsonStr(presentation, 'title', '');
  device.model = jsonStr(presentation, 'model', '');
  device.kind = jsonStr(json, 'kind', 'client');
  device.status = jsonStr(json, 'status', 'pending');
  device.managed = jsonBool(json, 'managed', false) || jsonBool(json, 'target_eligible', false);
  device.sourceEligible = jsonBool(json, 'source_eligible', false);
  device.targetEligible = jsonBool(json, 'target_eligible', false);
  device.online = online;
  // A device is shown stale when the server flags the list stale or the device is
  // not online while the inventory prefetch aged out; never shown as live.
  device.stale = inventoryStale && online;
  device.lastSeenSec = lastSeen > 0 ? Math.floor(lastSeen / 1000) : null;
  device.ipv4 = ipv4;
  device.ipv6 = ipv6;
  device.addressConflict = jsonBool(json, 'address_conflict', false);
  device.isSelf = selfId.length > 0 && id === selfId;
  device.access = parseGrant(jsonObj(json, 'access'));
  return device;
}

export function parseDevicesPayload(json: JsonObject | null, selfId: string): DevicesPayload {
  const inventory = jsonObj(json, 'inventory');
  const inventoryStale = jsonBool(inventory, 'stale', false);
  const devices: DeviceRecord[] = [];
  const raw = jsonObjArr(json, 'devices');
  for (let i = 0; i < raw.length; i++) {
    devices.push(parseDevice(raw[i], selfId, inventoryStale));
  }
  return { devices: devices, inventoryRevision: jsonNum(inventory, 'revision', 0), inventoryStale: inventoryStale };
}

export function parseOverview(json: JsonObject | null): OverviewRecord {
  const egress = jsonObj(json, 'egress');
  const traffic = jsonObj(json, 'traffic');
  const inventory = jsonObj(json, 'inventory');
  const counts = jsonObj(inventory, 'counts');
  const services: ServiceStatus[] = [];
  const rawServices = jsonObjArr(json, 'services');
  for (let i = 0; i < rawServices.length; i++) {
    services.push({ id: jsonStr(rawServices[i], 'id', ''), status: jsonStr(rawServices[i], 'status', 'unknown') });
  }
  const hasRates = traffic !== null && jsonBool(traffic, 'available', false) && !jsonBool(traffic, 'stale', true);
  return {
    collectedAtMs: parseTimeMs(jsonStr(json, 'collected_at', '')),
    egressPhase: jsonStr(egress, 'phase', ''),
    services: services,
    trafficAvailable: jsonBool(traffic, 'available', false),
    trafficStale: jsonBool(traffic, 'stale', true),
    trafficAtMs: parseTimeMs(jsonStr(traffic, 'at', '')),
    uploadBps: hasRates && traffic !== null && typeof traffic['upload_bps'] === 'number' ? traffic['upload_bps'] as number : null,
    downloadBps: hasRates && traffic !== null && typeof traffic['download_bps'] === 'number' ? traffic['download_bps'] as number : null,
    uploadBytes: traffic !== null && typeof traffic['upload_bytes'] === 'number' ? traffic['upload_bytes'] as number : null,
    downloadBytes: traffic !== null && typeof traffic['download_bytes'] === 'number' ? traffic['download_bytes'] as number : null,
    inventoryRevision: jsonNum(inventory, 'revision', 0),
    inventoryStale: jsonBool(inventory, 'stale', false),
    countsPending: jsonNum(counts, 'pending', 0),
    countsActive: jsonNum(counts, 'active', 0),
    countsDisabled: jsonNum(counts, 'disabled', 0),
    countsRevoked: jsonNum(counts, 'revoked', 0),
  };
}

export function parseAccessMatrix(json: JsonObject | null): AccessMatrixRecord {
  const rules: AccessRuleRecord[] = [];
  const rawRules = jsonObjArr(json, 'rules');
  for (let i = 0; i < rawRules.length; i++) {
    const rule = rawRules[i];
    rules.push({
      source: jsonStr(rule, 'source', ''),
      target: jsonStr(rule, 'target', ''),
      sourceId: jsonStr(rule, 'source_id', ''),
      targetId: jsonStr(rule, 'target_id', ''),
      grant: parseGrant(rule),
    });
  }
  return { rules: rules, policyRevision: jsonNum(json, 'policy_revision', 0), loaded: json !== null };
}

export interface PairingBinding {
  missing: string;
  loginId: string;
  sshId: string;
}

// The device may also have browser logins. This only selects the UI action.
// Replacing an alias always requires a separate signed pairing exchange.
export function pairingBinding(keys: TrustedKeyRecord[], deviceId: string, local: PairingDigests | null): PairingBinding | null {
  if (!deviceId) return null;
  const legacy = keys.length === 0 || keys[0].publicPointSha256 === undefined;
  const ids = new Set<string>();
  const digests = new Set<string>();
  let login = '';
  let ssh = '';
  for (const key of keys) {
    if (!key.id || key.id.trim() !== key.id || key.deviceId !== deviceId || ids.has(key.id)) return null;
    ids.add(key.id);
    if (key.kind !== 'admin_login' && key.kind !== 'ssh_access') return null;
    const point = key.publicPointSha256;
    if (legacy) {
      if (point !== undefined) return null;
    } else {
      if (local === null || point === undefined || !/^[0-9a-f]{64}$/.test(point) || digests.has(point)) return null;
      digests.add(point);
      if (key.kind === 'ssh_access') {
        if (point !== local.ssh) return null;
      } else {
        if (point === local.ssh) return null;
        if (point !== local.login) continue;
      }
    }
    if (key.kind === 'admin_login') {
      if (login) return null;
      login = key.id;
    } else {
      if (ssh) return null;
      ssh = key.id;
    }
  }
  const missing = login ? (ssh ? '' : 'ssh_access') : (ssh ? 'admin_login' : 'both');
  return { missing: missing, loginId: legacy ? '' : login, sshId: legacy ? '' : ssh };
}

export function parseTrustedKeys(json: JsonObject | null): TrustedKeysPayload | null {
  if (json === null) return null;
  const entries = json['keys'];
  if (!Array.isArray(entries)) return null;
  const keys: TrustedKeyRecord[] = [];
  const raw = jsonObjArr(json, 'keys');
  if (raw.length !== entries.length) return null;
  for (let i = 0; i < raw.length; i++) {
    const k = raw[i];
    keys.push({
      id: jsonStr(k, 'id', ''),
      device: jsonStr(k, 'device', ''),
      deviceId: jsonStr(k, 'device_id', ''),
      kind: jsonStr(k, 'kind', ''),
      publicPointSha256: k['public_point_sha256'] === undefined ? undefined : jsonStr(k, 'public_point_sha256', ''),
      label: jsonStr(k, 'label', ''),
      createdAtMs: parseTimeMs(jsonStr(k, 'created_at', '')),
      lastUsedAtMs: parseTimeMs(jsonStr(k, 'last_used_at', '')),
    });
  }
  return { keys: keys, limit: jsonNum(json, 'limit', 0) };
}

export function parseSessions(json: JsonObject | null): SessionsPayload {
  const sessions: SessionRecord[] = [];
  const raw = jsonObjArr(json, 'sessions');
  for (let i = 0; i < raw.length; i++) {
    const s = raw[i];
    sessions.push({
      id: jsonStr(s, 'id', ''),
      address: jsonStr(s, 'address', ''),
      device: jsonStr(s, 'device', ''),
      deviceId: jsonStr(s, 'device_id', ''),
      kind: jsonStr(s, 'kind', 'device'),
      createdAtMs: parseTimeMs(jsonStr(s, 'created_at', '')),
      lastUsedAtMs: parseTimeMs(jsonStr(s, 'last_used_at', '')),
      fresh: jsonBool(s, 'fresh', false),
      freshUntilMs: parseTimeMs(jsonStr(s, 'fresh_until', '')),
      current: jsonBool(s, 'current', false),
    });
  }
  return { sessions: sessions, totpEnabled: jsonBool(json, 'totp_enabled', false), https: jsonBool(json, 'https', true) };
}

export function actionLabelKey(action: DeviceAction): string {
  switch (action) {
    case 'enroll':
      return 'devices.issueBundle';
    case 'disable':
      return 'devices.disable';
    case 'enable':
      return 'devices.enable';
    case 'revoke':
      return 'devices.revoke';
    case 'reset-enrollment':
      return 'devices.resetEnrollment';
    case 'rotate-token':
      return 'devices.rotateToken';
    case 'rotate-credential':
      return 'devices.rotateCredential';
    case 'recheck':
      return 'devices.recheck';
    case 'rename':
      return 'devices.rename';
    case 'set-egress':
      return 'overview.egressTitle';
    case 'enroll-target':
      return 'devices.enroll';
    case 'rotate-host-key':
      return 'devices.rotateCredential';
    default:
      return 'devices.issueBundle';
  }
}

export function deviceDisplayName(device: DeviceRecord): string {
  return device.displayTitle.length > 0 ? device.displayTitle : device.name;
}

export function parseStringArray(json: JsonObject, key: string): string[] {
  return jsonStrArr(json, key);
}

export interface PairingChallengeRecord {
  nonce: string;
  message: string;
  expiresAt: string;
}

export interface PairedKeyRecord {
  id: string;
  kind: string;
  sshKeyId: string;
}

export function parsePairingChallenge(json: JsonObject | null): PairingChallengeRecord | null {
  if (json === null) {
    return null;
  }
  const nonce = jsonStr(json, 'nonce', '');
  const message = jsonStr(json, 'message', '');
  const expiresAt = jsonStr(json, 'expires_at', '');
  if (nonce.length === 0 || message.length === 0) {
    return null;
  }
  return { nonce: nonce, message: message, expiresAt: expiresAt };
}

export function parsePairedKey(json: JsonObject | null): PairedKeyRecord | null {
  if (json === null) {
    return null;
  }
  const id = jsonStr(json, 'id', '');
  const kind = jsonStr(json, 'kind', '');
  if (id.length === 0 || kind !== 'admin_login') {
    return null;
  }
  return { id: id, kind: kind, sshKeyId: jsonStr(json, 'ssh_key_id', '') };
}
