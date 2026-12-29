// Tolerant normalizers: map documented API v1 responses (docs/design/02 §4.2, §7.2, §7.3)
// onto the console's view models. Missing/unknown fields degrade to safe defaults rather
// than inventing data: booleans default to false, numbers to null, arrays to [].
import { buildLocator, bootstrapFingerprint, parseLocator } from '@/lib/locator';
import type {
  AccessGrant,
  AccessMatrix,
  AccessParty,
  AccessRule,
  AccessRuleSaveResponse,
  ActivityItem,
  AuthorityKeyInfo,
  Bundle,
  BundleEnvelope,
  DeviceActionResponse,
  DeviceListResult,
  InstanceInfo,
  NormalizedDevice,
  Overview,
  OverviewService,
  RestoreStatus,
  SessionInfo,
  SessionRow,
  SessionsResponse,
  TargetInfo,
  TrafficDeviceUsage,
  TrafficHistory,
  TrafficLive,
  TrafficPoint,
  TrustedDeviceKey,
  TrustedDevicesResponse,
} from './types';

type Obj = Record<string, unknown>;

export function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asObj(v: unknown): Obj {
  return isObj(v) ? v : {};
}

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

function firstStr(obj: Obj, ...keys: string[]): string | null {
  for (const k of keys) {
    const s = str(obj[k]);
    if (s !== null) return s;
  }
  return null;
}

function num(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v);
  return null;
}

function firstNum(objs: Obj[], ...keys: string[]): number | null {
  for (const obj of objs) {
    for (const k of keys) {
      const n = num(obj[k]);
      if (n !== null) return n;
    }
  }
  return null;
}

function bool(v: unknown): boolean | null {
  return typeof v === 'boolean' ? v : null;
}

/** ISO-8601 timestamp or null. Numeric epoch seconds/ms are converted to ISO. */
export function timestamp(v: unknown): string | null {
  if (typeof v === 'number' && Number.isFinite(v)) {
    const ms = v > 1e12 ? v : v * 1000;
    return new Date(ms).toISOString();
  }
  if (typeof v !== 'string' || v.trim() === '') return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : v;
}

function epochMs(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v > 1e12 ? v : v * 1000;
  if (typeof v === 'string' && v.trim() !== '') {
    const t = Date.parse(v);
    return Number.isNaN(t) ? null : t;
  }
  return null;
}

function objList(v: unknown): Obj[] {
  if (Array.isArray(v)) return v.filter(isObj);
  return [];
}

/* ------------------------------------------------------------------------- */
/* Session                                                                    */
/* ------------------------------------------------------------------------- */
export function normalizeSession(raw: unknown): SessionInfo {
  const o = asObj(raw);
  const authenticated = o.authenticated === true;
  const sess = asObj(o.session);
  const device = isObj(o.device) ? o.device : null;
  const fresh = authenticated && o.fresh === true;
  return {
    authenticated,
    csrf: authenticated ? firstStr(o, 'csrf', 'csrf_token') : null,
    device,
    totpRequired: o.totp_required === true || o.totp_enabled === true,
    https: o.https === true,
    fresh,
    freshUntil: authenticated ? timestamp(o.fresh_until) : null,
    session: authenticated && (str(sess.id) || str(o.session_id))
      ? { id: (str(sess.id) ?? str(o.session_id)) as string, expiresAt: timestamp(sess.expires_at ?? o.expires_at) }
      : null,
  };
}

/* ------------------------------------------------------------------------- */
/* Activity                                                                   */
/* ------------------------------------------------------------------------- */
export function normalizeActivity(raw: unknown): ActivityItem[] {
  const list = Array.isArray(raw) ? raw : isObj(raw) && Array.isArray(raw.activity) ? raw.activity : [];
  return list.filter(isObj).map((o) => {
    const device = isObj(o.device) ? o.device : null;
    return {
      id: firstStr(o, 'id', 'event_id'),
      at: timestamp(o.at ?? o.created_at ?? o.ts ?? o.time),
      action: firstStr(o, 'action', 'event', 'type', 'kind') ?? 'other',
      actor: firstStr(o, 'actor', 'actor_name', 'by') ?? (device ? null : str(o.actor_id)),
      device: firstStr(o, 'device_name', 'device') ?? (device ? firstStr(device, 'name', 'title') : null),
      deviceId: firstStr(o, 'device_id') ?? (device ? firstStr(device, 'id') : null),
      summary: firstStr(o, 'summary', 'message'),
      raw: o,
    };
  });
}

/* ------------------------------------------------------------------------- */
/* Devices                                                                    */
/* ------------------------------------------------------------------------- */
export function extractAddresses(v: unknown): string[] {
  if (typeof v === 'string' && v.trim() !== '') return [v.trim()];
  if (Array.isArray(v)) {
    const out: string[] = [];
    for (const item of v) {
      if (typeof item === 'string' && item.trim() !== '') out.push(item.trim());
      else if (isObj(item)) {
        const s = firstStr(item, 'address', 'ip', 'value', 'addr');
        if (s) out.push(s);
      }
    }
    return out;
  }
  if (isObj(v)) {
    const out: string[] = [];
    for (const key of ['ipv4', 'ipv6', 'ipv4s', 'ipv6s', 'addresses', 'all', 'values']) {
      if (v[key] !== undefined) out.push(...extractAddresses(v[key]));
    }
    if (out.length === 0) {
      for (const value of Object.values(v)) {
        if (typeof value === 'string' && /\d+\.\d+\.\d+\.\d+|:/.test(value)) out.push(value);
      }
    }
    return [...new Set(out)];
  }
  return [];
}

function normalizeGrant(v: unknown): AccessGrant | null {
  if (!isObj(v)) return null;
  const remote = firstStr(v, 'remote') ?? 'deny';
  const files = firstStr(v, 'files') ?? 'deny';
  return { remote, files, clipboard: v.clipboard === true };
}

function extractTargetInfo(o: Obj): TargetInfo | null {
  const scopes: Obj[] = [];
  for (const key of ['targets', 'target', 'target_identity', 'host', 'managed_host']) {
    const v = o[key];
    if (isObj(v)) scopes.push(v);
    else if (Array.isArray(v) && v.length > 0 && isObj(v[0])) scopes.push(v[0]);
  }
  const certs: Obj[] = [];
  for (const scope of scopes) {
    for (const key of ['certificate', 'target_certificate', 'cert']) {
      if (isObj(scope[key])) certs.push(scope[key]);
    }
    if (Array.isArray(scope.certificates) && scope.certificates.length > 0) {
      const last = scope.certificates[scope.certificates.length - 1];
      if (isObj(last)) certs.push(last);
    }
    const doc = asObj(asObj(scope.certificate).document);
    if (Object.keys(doc).length > 0) certs.push(doc);
  }
  for (const key of ['certificate', 'target_certificate']) {
    if (isObj(o[key])) certs.push(o[key]);
  }
  const all = [...certs, ...scopes];
  const transport = firstStr(asObj(scopes[0]), 'transport') ?? firstStr(o, 'transport');
  const sshFingerprint =
    firstStr(o, 'ssh_fingerprint', 'ssh_host_fingerprint') ??
    firstStr(asObj(scopes[0]), 'ssh_host_fingerprint', 'ssh_fingerprint') ??
    firstStr(asObj(scopes[1]), 'ssh_host_fingerprint', 'ssh_fingerprint');
  const revision = firstNum(all, 'revision', 'certificate_revision');
  const certificateId = firstStr(asObj(certs[0]), 'certificate_id', 'id') ?? firstStr(asObj(scopes[0]), 'certificate_id');
  const addresses = extractAddresses(asObj(scopes[0]).addresses);
  if (
    transport === null &&
    sshFingerprint === null &&
    revision === null &&
    certificateId === null &&
    addresses.length === 0
  ) {
    return null;
  }
  return { transport, sshFingerprint, certificateRevision: revision, certificateId, addresses };
}

export function normalizeDevice(raw: unknown): NormalizedDevice {
  const o = asObj(raw);
  const presentation = asObj(o.presentation);
  const id = firstStr(o, 'id', 'device_id', 'name') ?? '';
  const name = firstStr(o, 'name', 'device') ?? id;
  const kind = firstStr(o, 'kind', 'device_kind') ?? 'client';
  const statusRaw = firstStr(o, 'status');
  const status = statusRaw ?? (o.enabled === false ? 'disabled' : 'active');
  const target = extractTargetInfo(o);
  const active = status === 'active';
  const sourceEligibleRaw = bool(o.source_eligible);
  const targetEligibleRaw = bool(o.target_eligible);
  const sshFingerprint = firstStr(o, 'ssh_fingerprint', 'ssh_host_fingerprint') ?? target?.sshFingerprint ?? null;
  return {
    id,
    name,
    kind,
    platform: firstStr(o, 'platform', 'os'),
    status,
    title: firstStr(presentation, 'title') ?? firstStr(o, 'display_title', 'title') ?? name,
    model: firstStr(presentation, 'model') ?? firstStr(o, 'display_model', 'model'),
    online: o.online === true,
    addresses: extractAddresses(o.addresses ?? o.addresses_adopted ?? o.adopted_addresses),
    lastSeen: timestamp(o.last_seen ?? o.last_seen_at),
    egress: o.egress ?? null,
    egressPref: firstStr(o, 'egress_pref') ?? (isObj(o.egress) ? firstStr(o.egress, 'pref', 'preference', 'mode') : null),
    egressUsage: o.egress_usage ?? null,
    manageable: o.manageable === true,
    sourceEligible: sourceEligibleRaw ?? (active && (kind === 'client' || kind === 'target')),
    targetEligible: targetEligibleRaw ?? (active && (kind === 'client' || kind === 'target') && target !== null),
    canChangeEgress: o.can_change_egress === true,
    access: normalizeGrant(o.access),
    sshFingerprint,
    target,
    createdAt: timestamp(o.created_at),
    raw: o,
  };
}

export function normalizeDeviceList(raw: unknown): DeviceListResult {
  const o = Array.isArray(raw) ? { devices: raw } : asObj(raw);
  const list = Array.isArray(o.devices) ? o.devices : [];
  const inv = asObj(o.inventory);
  return {
    devices: list.filter(isObj).map(normalizeDevice),
    activity: normalizeActivity(o.activity),
    inventory: { revision: (inv.revision as string | number | undefined) ?? null, stale: inv.stale === true },
  };
}

/* ------------------------------------------------------------------------- */
/* Bundles + device actions                                                   */
/* ------------------------------------------------------------------------- */
export function normalizeBundle(raw: unknown): Bundle | null {
  if (!isObj(raw)) return null;
  const bootstrapId = firstStr(raw, 'bootstrap_id');
  if (!bootstrapId) return null;
  const dev = asObj(raw.device);
  const strictIdOk = /^[0-9a-f]{32}$/.test(bootstrapId);
  if (!strictIdOk) return null;
  return {
    v: num(raw.v),
    purpose: firstStr(raw, 'purpose') ?? 'enroll',
    bootstrapId,
    instanceId: firstStr(raw, 'instance_id'),
    origin: firstStr(raw, 'origin'),
    portalOrigin: firstStr(raw, 'portal_origin'),
    internalOrigin: firstStr(raw, 'internal_origin'),
    headscaleUrl: firstStr(raw, 'headscale_url'),
    subscriptionUrl: firstStr(raw, 'subscription_url'),
    device: { id: firstStr(dev, 'id'), name: firstStr(dev, 'name'), kind: firstStr(dev, 'kind') },
    issuedAt: timestamp(raw.issued_at),
    expires: timestamp(raw.expires),
    raw,
  };
}

/** Extracts {bundle, locator, fingerprint} from an enroll / rotate-token response. */
export function normalizeBundleEnvelope(responseRaw: unknown): BundleEnvelope | null {
  const o = asObj(responseRaw);
  const bundleRaw = isObj(o.bundle) ? o.bundle : isObj(o.bootstrap_bundle) ? o.bootstrap_bundle : null;
  if (!bundleRaw) return null;
  const bundle = normalizeBundle(bundleRaw);
  if (!bundle) return null;
  const fingerprintRaw =
    str(o.bundle_fingerprint) ?? str(o.fingerprint) ?? str(bundleRaw.fingerprint) ?? bootstrapFingerprint(bundleRaw);
  const fingerprint = /^[0-9a-f]{64}$/i.test(fingerprintRaw) ? fingerprintRaw.toLowerCase() : bootstrapFingerprint(bundleRaw);
  let locator = str(o.locator) ?? str(o.bundle_locator) ?? str(bundleRaw.locator);
  if (locator) {
    const parsed = parseLocator(locator);
    if (!parsed.ok) locator = null;
  }
  if (!locator && bundle.portalOrigin && bundle.bootstrapId) {
    const candidate = buildLocator(bundle.portalOrigin, bundle.bootstrapId, fingerprint);
    if (parseLocator(candidate).ok) locator = candidate;
  }
  return { bundle, locator, fingerprint, raw: o };
}

export function normalizeDeviceAction(raw: unknown, replayedSecret = false): DeviceActionResponse {
  const o = asObj(raw);
  const omitted = replayedSecret || ('replay_secret_omitted' in o && o.replay_secret_omitted !== false);
  const dev = isObj(o.device) ? normalizeDevice(o.device) : null;
  return {
    ok: o.ok !== false,
    device: dev,
    replaySecretOmitted: omitted,
    bundle: omitted ? null : normalizeBundleEnvelope(o),
    credentialEpoch: num(o.credential_epoch),
    subscriptionRev: (o.subscription_rev as string | number | undefined) ?? null,
    cleanupPending: o.cleanup_pending === true,
    raw: omitted ? { ok: o.ok !== false, replay_secret_omitted: true } : o,
  };
}

/** A 2xx action result is only settled when it carries a contract shape or an
 * explicit replay marker. Empty/default-normalized objects must keep their key. */
export function isConfirmedDeviceAction(result: DeviceActionResponse, action: string | null): boolean {
  if (result.ok !== true || result.raw.ok !== true) return false;
  if (result.replaySecretOmitted === true) return true;
  if (action === 'enroll' || action === 'rotate-token') return result.bundle !== null;
  if (
    result.bundle !== null
    || (result.device !== null && result.device.id.length > 0)
    || result.credentialEpoch !== null
    || result.subscriptionRev !== null
    || result.cleanupPending
  ) {
    return true;
  }
  const raw = result.raw;
  return isObj(raw.certificate) || isObj(raw.target) || isObj(raw.observed) || typeof raw.changed === 'boolean';
}

/* ------------------------------------------------------------------------- */
/* Overview                                                                   */
/* ------------------------------------------------------------------------- */
function normalizeEgressPhase(v: unknown): 'pending' | 'active' | 'degraded' | 'unknown' {
  return v === 'pending' || v === 'active' || v === 'degraded' ? v : 'unknown';
}

export function normalizeOverview(raw: unknown): Overview {
  const o = asObj(raw);
  const services: OverviewService[] = objList(o.services)
    .map((s) => ({ id: firstStr(s, 'id', 'name') ?? 'unknown', status: firstStr(s, 'status', 'state') ?? 'unknown' }))
    .filter((s) => s.id !== 'unknown' || s.status !== 'unknown');
  const eg = asObj(o.egress);
  const phase = normalizeEgressPhase(eg.phase);
  const tr = isObj(o.traffic) ? o.traffic : null;
  const inv = asObj(o.inventory);
  const counts = asObj(inv.counts);
  return {
    collectedAt: timestamp(o.collected_at),
    services,
    egress: {
      phase,
      registeredAt: timestamp(eg.registered_at),
      metricsUrl: str(eg.metrics_url),
      selectedPin: str(eg.selected_pin),
      available: bool(eg.egress_available) ?? (phase === 'active' || phase === 'degraded'),
    },
    traffic: tr
      ? {
          available: tr.available === true,
          source: str(tr.source),
          range: str(tr.range),
          uploadBytes: num(tr.upload_bytes),
          downloadBytes: num(tr.download_bytes),
          stale: tr.stale === true,
          at: timestamp(tr.at),
        }
      : null,
    inventory: {
      revision: (inv.revision as string | number | undefined) ?? null,
      stale: inv.stale === true,
      counts: {
        pending: num(counts.pending) ?? 0,
        active: num(counts.active) ?? 0,
        disabled: num(counts.disabled) ?? 0,
        revoked: num(counts.revoked) ?? 0,
      },
    },
    activity: normalizeActivity(o.activity),
    raw: o,
  };
}

/* ------------------------------------------------------------------------- */
/* Access / permissions                                                       */
/* ------------------------------------------------------------------------- */
function normalizeParty(v: unknown): AccessParty | null {
  if (typeof v === 'string' && v.trim() !== '') return { id: null, name: v.trim(), title: null, kind: null };
  if (!isObj(v)) return null;
  const name = firstStr(v, 'name', 'device', 'source', 'target', 'id');
  if (!name) return null;
  return {
    id: firstStr(v, 'id', 'device_id', 'source_id', 'target_id'),
    name,
    title: firstStr(v, 'title', 'display_title', 'presentation_title'),
    kind: firstStr(v, 'kind'),
  };
}

function normalizeParties(v: unknown): AccessParty[] {
  if (Array.isArray(v)) return v.map(normalizeParty).filter((p): p is AccessParty => p !== null);
  if (isObj(v)) {
    // Map keyed by name/id → {id, name, ...}
    return Object.entries(v)
      .map(([key, val]) => {
        if (typeof val === 'string') return { id: null, name: val, title: null, kind: null };
        if (isObj(val)) {
          const party = normalizeParty(val);
          return party ? { ...party, name: party.name || key } : null;
        }
        return null;
      })
      .filter((p): p is AccessParty => p !== null);
  }
  return [];
}

export function normalizeAccessRule(v: unknown): AccessRule | null {
  if (!isObj(v)) return null;
  const source = firstStr(v, 'source', 'source_name');
  const target = firstStr(v, 'target', 'target_name');
  if (!source || !target) return null;
  const remote = firstStr(v, 'remote') ?? 'deny';
  return {
    source,
    target,
    sourceId: firstStr(v, 'source_id'),
    targetId: firstStr(v, 'target_id'),
    remote,
    files: firstStr(v, 'files') ?? 'deny',
    clipboard: v.clipboard === true,
  };
}

export function normalizeAccess(raw: unknown): AccessMatrix {
  const o = asObj(raw);
  const rules = (Array.isArray(o.rules) ? o.rules : []).map(normalizeAccessRule).filter((r): r is AccessRule => r !== null);
  return {
    sources: normalizeParties(o.sources),
    targets: normalizeParties(o.targets),
    rules,
    policyRevision: (o.policy_revision as string | number | undefined) ?? null,
  };
}

export function normalizeAccessRuleSave(raw: unknown): AccessRuleSaveResponse {
  const o = asObj(raw);
  return {
    rule: normalizeAccessRule(o.rule),
    policyRevision: (o.policy_revision as string | number | undefined) ?? null,
    inventoryRevision: (o.inventory_revision as string | number | undefined) ?? null,
  };
}

/* ------------------------------------------------------------------------- */
/* Sessions / trusted devices                                                 */
/* ------------------------------------------------------------------------- */
export function normalizeSessionRow(v: unknown): SessionRow | null {
  if (!isObj(v)) return null;
  const id = firstStr(v, 'id', 'session_id');
  if (!id) return null;
  const dev = isObj(v.device) ? v.device : null;
  return {
    id,
    address: firstStr(v, 'address', 'source_address', 'ip'),
    device: firstStr(v, 'device', 'device_name') ?? (dev ? firstStr(dev, 'name') : null),
    deviceId: firstStr(v, 'device_id') ?? (dev ? firstStr(dev, 'id') : null),
    kind: firstStr(v, 'kind') ?? (dev ? firstStr(dev, 'kind') : null),
    createdAt: timestamp(v.created_at),
    lastUsedAt: timestamp(v.last_used_at),
    fresh: v.fresh === true,
    freshUntil: timestamp(v.fresh_until),
    current: v.current === true,
  };
}

export function normalizeSessions(raw: unknown): SessionsResponse {
  const o = asObj(raw);
  const rows = (Array.isArray(o.sessions) ? o.sessions : []).map(normalizeSessionRow).filter((r): r is SessionRow => r !== null);
  return { sessions: rows, totpEnabled: o.totp_enabled === true, https: o.https === true };
}

export function normalizeTrustedDevices(raw: unknown): TrustedDevicesResponse {
  const o = asObj(raw);
  const keys: TrustedDeviceKey[] = objList(o.keys)
    .map((k) => {
      const id = firstStr(k, 'id', 'key_id', 'kid');
      if (!id) return null;
      const dev = isObj(k.device) ? k.device : null;
      return {
        id,
        device: firstStr(k, 'device') ?? (dev ? firstStr(dev, 'name') : null),
        deviceId: firstStr(k, 'device_id') ?? (dev ? firstStr(dev, 'id') : null),
        kind: firstStr(k, 'kind'),
        ...(typeof k.public_point_sha256 === 'string' ? { publicPointSha256: k.public_point_sha256 } : {}),
        label: firstStr(k, 'label', 'name'),
        createdAt: timestamp(k.created_at),
        lastUsedAt: timestamp(k.last_used_at),
      };
    })
    .filter((k): k is TrustedDeviceKey => k !== null);
  return { keys, limit: num(o.limit) };
}

/* ------------------------------------------------------------------------- */
/* Traffic                                                                    */
/* ------------------------------------------------------------------------- */
function bps(v: unknown): number | null {
  const n = num(v);
  return n === null || n < 0 ? null : n;
}

export function normalizeTrafficHistory(
  raw: unknown,
  fallback: { range: string; source?: string | null; device?: string | null },
): TrafficHistory {
  const o = asObj(raw);
  const totalObj = asObj(o.total);
  const rawPoints = Array.isArray(o.points) ? o.points : [];
  const points: TrafficPoint[] = rawPoints.map((p) => {
    if (p === null || p === undefined) {
      return { at: null, epochMs: null, uploadBps: null, downloadBps: null, gap: true };
    }
    const po = asObj(p);
    const up = bps(po.upload_bps ?? po.upload);
    const down = bps(po.download_bps ?? po.download);
    const gap = up === null && down === null;
    const at = timestamp(po.at ?? po.time);
    return { at, epochMs: epochMs(po.at ?? po.time), uploadBps: up, downloadBps: down, gap };
  });
  const devices: TrafficDeviceUsage[] = objList(o.devices).map((d) => ({
    device: firstStr(d, 'device', 'name', 'id', 'device_name') ?? 'unknown',
    uploadBytes: num(d.upload_bytes),
    downloadBytes: num(d.download_bytes),
  }));
  const hasGaps = points.some((p) => p.gap);
  const hasData = points.some((p) => !p.gap) || devices.length > 0;
  return {
    range: firstStr(o, 'range') ?? fallback.range,
    source: firstStr(o, 'source') ?? fallback.source ?? null,
    device: firstStr(o, 'device') ?? fallback.device ?? null,
    generatedAt: timestamp(o.generated_at),
    stale: o.stale === true,
    interval: (o.interval as string | number | undefined) ?? null,
    total: { uploadBytes: num(totalObj.upload_bytes ?? o.upload_bytes), downloadBytes: num(totalObj.download_bytes ?? o.download_bytes) },
    devices,
    points,
    hasGaps,
    hasData,
    raw: o,
  };
}

export function normalizeTrafficLive(raw: unknown): TrafficLive {
  const o = asObj(raw);
  const cur = isObj(o.current) ? o.current : isObj(o.live) ? o.live : o;
  return {
    range: 'live',
    generatedAt: timestamp(o.generated_at),
    stale: o.stale === true || cur.stale === true,
    uploadBps: bps(cur.upload_bps ?? cur.upload),
    downloadBps: bps(cur.download_bps ?? cur.download),
    at: timestamp(cur.at ?? cur.time) ?? timestamp(o.generated_at),
    raw: o,
  };
}

/* ------------------------------------------------------------------------- */
/* Instance discovery + restore quarantine                                    */
/* ------------------------------------------------------------------------- */
export function normalizeInstanceInfo(raw: unknown): InstanceInfo {
  const o = asObj(raw);
  const authorityKeys: AuthorityKeyInfo[] = objList(o.authority_keys)
    .map((k) => {
      const kid = firstStr(k, 'kid', 'id');
      if (!kid) return null;
      return {
        kid,
        purpose: firstStr(k, 'purpose'),
        status: firstStr(k, 'status'),
        notBefore: timestamp(k.not_before),
        notAfter: timestamp(k.not_after),
      };
    })
    .filter((k): k is AuthorityKeyInfo => k !== null);
  return {
    instanceId: firstStr(o, 'instance_id'),
    apiBase: firstStr(o, 'api_base'),
    contractVersion: firstStr(o, 'contract_version', 'version'),
    minClientVersion: firstStr(o, 'min_client_version'),
    origin: firstStr(o, 'origin'),
    portalOrigin: firstStr(o, 'portal_origin'),
    internalOrigin: firstStr(o, 'internal_origin'),
    headscaleUrl: firstStr(o, 'headscale_url'),
    updatedAt: timestamp(o.updated_at),
    authorityKeys,
    raw: o,
  };
}

export function normalizeRestoreStatus(raw: unknown): RestoreStatus {
  const o = asObj(raw);
  return {
    quarantined: o.quarantined === true,
    restoreId: firstStr(o, 'restore_id'),
    backupId: firstStr(o, 'backup_id'),
    restoredAt: timestamp(o.restored_at),
    reconciledAt: timestamp(o.reconciled_at),
    schemaVersion: (o.schema_version as string | number | undefined) ?? null,
    inventoryRev: (o.inventory_rev as string | number | undefined) ?? null,
  };
}
