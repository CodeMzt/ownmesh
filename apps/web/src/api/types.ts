// Generated wire contracts are type-only. Keep tolerant response normalizers
// and camelCase view models separate from the API payloads.
import type { components, paths } from './generated';

export interface ProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  instance?: string;
  code?: string;
  request_id?: string;
  retryable?: boolean;
  errors?: Array<{ pointer?: string; code?: string; detail?: string; message?: string }>;
  retry_after_s?: number;
  recovery?: string;
  [key: string]: unknown;
}

export interface SessionDeviceRef {
  id?: string;
  name?: string;
  kind?: string;
  [key: string]: unknown;
}

export interface SessionInfo {
  authenticated: boolean;
  csrf: string | null;
  device: SessionDeviceRef | null;
  totpRequired: boolean;
  https: boolean;
  fresh: boolean;
  freshUntil: string | null;
  session: { id: string; expiresAt: string | null } | null;
}

export type LoginRequest = paths['/api/v1/session']['post']['requestBody']['content']['application/json'];

export interface StepUpResponse {
  fresh: boolean;
  freshUntil: string | null;
}

/* ------------------------------------------------------------------------- */
/* Overview                                                                   */
/* ------------------------------------------------------------------------- */
export type EgressPhase = components['schemas']['Egress']['phase'];

export interface OverviewService {
  id: string;
  status: string;
}

export interface OverviewEgress {
  phase: EgressPhase | 'unknown';
  registeredAt: string | null;
  metricsUrl: string | null;
  selectedPin: string | null;
  available: boolean;
}

export interface OverviewTraffic {
  available: boolean;
  source: string | null;
  range: string | null;
  uploadBytes: number | null;
  downloadBytes: number | null;
  stale: boolean;
  at: string | null;
}

export interface ActivityItem {
  id: string | null;
  at: string | null;
  action: string;
  actor: string | null;
  device: string | null;
  deviceId: string | null;
  summary: string | null;
  raw: unknown;
}

export interface Overview {
  collectedAt: string | null;
  services: OverviewService[];
  egress: OverviewEgress;
  traffic: OverviewTraffic | null;
  inventory: {
    revision: string | number | null;
    stale: boolean;
    counts: { pending: number; active: number; disabled: number; revoked: number };
  };
  activity: ActivityItem[];
  raw: unknown;
}

/* ------------------------------------------------------------------------- */
/* Devices                                                                    */
/* ------------------------------------------------------------------------- */
export type DeviceStatus = components['schemas']['Device']['status'];
export type DeviceKind = components['schemas']['Device']['kind'];
export type EgressPref = components['schemas']['Device']['egress_pref'];

export interface AccessGrant {
  remote: 'deny' | 'view' | 'control' | string;
  files: 'deny' | 'read' | 'write' | string;
  clipboard: boolean;
}

export interface TargetInfo {
  transport: string | null;
  sshFingerprint: string | null;
  certificateRevision: number | null;
  certificateId: string | null;
  addresses: string[];
}

export interface NormalizedDevice {
  id: string;
  name: string;
  kind: DeviceKind | string;
  platform: string | null;
  status: DeviceStatus | string;
  title: string;
  model: string | null;
  online: boolean;
  addresses: string[];
  lastSeen: string | null;
  egress: unknown;
  egressPref: string | null;
  egressUsage: unknown;
  manageable: boolean;
  sourceEligible: boolean;
  targetEligible: boolean;
  canChangeEgress: boolean;
  access: AccessGrant | null;
  sshFingerprint: string | null;
  target: TargetInfo | null;
  createdAt: string | null;
  raw: Record<string, unknown>;
}

export interface DeviceListResult {
  devices: NormalizedDevice[];
  activity: ActivityItem[];
  inventory: { revision: string | number | null; stale: boolean };
}

type DeviceAction = paths['/api/v1/devices/{device}/actions']['post']['requestBody']['content']['application/json'];
// Certificate issuance uses the dedicated host tooling.
export type DeviceActionBody = Exclude<DeviceAction, { action: 'issue-certificate' }>;
export type DeviceActionName = DeviceActionBody['action'];

export interface BundleDevice {
  id: string | null;
  name: string | null;
  kind: string | null;
}

export interface Bundle {
  v: number | null;
  purpose: 'enroll' | 'reauth' | string;
  bootstrapId: string;
  instanceId: string | null;
  origin: string | null;
  portalOrigin: string | null;
  internalOrigin: string | null;
  headscaleUrl: string | null;
  subscriptionUrl: string | null;
  device: BundleDevice;
  issuedAt: string | null;
  expires: string | null;
  raw: Record<string, unknown>;
}

export interface BundleEnvelope {
  bundle: Bundle;
  locator: string | null;
  fingerprint: string;
  raw: Record<string, unknown>;
}

export interface DeviceActionResponse {
  replaySecretOmitted?: boolean;
  /** Set only by the native desktop command. Never inferred from a server response. */
  nativeDelivery?: 'saved' | 'cancelled' | 'unsafe_destination' | 'delivery_failed' | 'unknown';
  ok: boolean;
  device: NormalizedDevice | null;
  bundle: BundleEnvelope | null;
  credentialEpoch: number | null;
  subscriptionRev: string | number | null;
  cleanupPending: boolean;
  raw: Record<string, unknown>;
}

export interface CreateDeviceRequest {
  name: string;
  kind: DeviceKind;
  platform: string;
  display?: { title?: string };
  transport?: string;
  ssh_host_fingerprint?: string;
}

/* ------------------------------------------------------------------------- */
/* Access / permissions                                                       */
/* ------------------------------------------------------------------------- */
export type RemotePermission = components['schemas']['Grant']['remote'];
export type FilesPermission = components['schemas']['Grant']['files'];

export interface AccessParty {
  id: string | null;
  name: string;
  title: string | null;
  kind: string | null;
}

export interface AccessRule {
  source: string;
  target: string;
  sourceId: string | null;
  targetId: string | null;
  remote: RemotePermission | string;
  files: FilesPermission | string;
  clipboard: boolean;
}

export interface AccessMatrix {
  sources: AccessParty[];
  targets: AccessParty[];
  rules: AccessRule[];
  policyRevision: string | number | null;
}

export type AccessRuleWrite = Required<components['schemas']['GrantInput']>;

export interface AccessRuleSaveResponse {
  rule: AccessRule | null;
  policyRevision: string | number | null;
  inventoryRevision: string | number | null;
}

/* ------------------------------------------------------------------------- */
/* Sessions / trusted devices                                                */
/* ------------------------------------------------------------------------- */
export interface SessionRow {
  id: string;
  address: string | null;
  device: string | null;
  deviceId: string | null;
  kind: string | null;
  createdAt: string | null;
  lastUsedAt: string | null;
  fresh: boolean;
  freshUntil: string | null;
  current: boolean;
}

export interface SessionsResponse {
  sessions: SessionRow[];
  totpEnabled: boolean;
  https: boolean;
}

export interface TrustedDeviceKey {
  id: string;
  publicPointSha256?: string;
  device: string | null;
  deviceId: string | null;
  kind: string | null;
  label: string | null;
  createdAt: string | null;
  lastUsedAt: string | null;
}

export interface TrustedDevicesResponse {
  keys: TrustedDeviceKey[];
  limit: number | null;
}

export interface PairingChallenge {
  nonce: string;
  message: string;
  expiresAt: string | null;
}

/* ------------------------------------------------------------------------- */
/* Traffic                                                                    */
/* ------------------------------------------------------------------------- */
export type TrafficRange = components['schemas']['History']['range'];
export type TrafficSource = components['schemas']['History']['source'];

export interface TrafficPoint {
  at: string | null;
  /** epoch milliseconds parsed from `at` (null when the timestamp is unusable) */
  epochMs: number | null;
  uploadBps: number | null;
  downloadBps: number | null;
  gap: boolean;
}

export interface TrafficDeviceUsage {
  device: string;
  uploadBytes: number | null;
  downloadBytes: number | null;
}

export interface TrafficHistory {
  range: string;
  source: string | null;
  device: string | null;
  generatedAt: string | null;
  stale: boolean;
  interval: string | number | null;
  total: { uploadBytes: number | null; downloadBytes: number | null };
  devices: TrafficDeviceUsage[];
  points: TrafficPoint[];
  hasGaps: boolean;
  hasData: boolean;
  raw: unknown;
}

export interface TrafficLiveSnapshot {
  uploadBps: number | null;
  downloadBps: number | null;
  at: string | null;
  stale: boolean;
  raw: unknown;
}

export interface TrafficLive extends TrafficLiveSnapshot {
  range: 'live';
  generatedAt: string | null;
}

/* ------------------------------------------------------------------------- */
/* Instance / restore                                                         */
/* ------------------------------------------------------------------------- */
export interface AuthorityKeyInfo {
  kid: string;
  purpose: string | null;
  status: string | null;
  notBefore: string | null;
  notAfter: string | null;
}

export interface InstanceInfo {
  instanceId: string | null;
  apiBase: string | null;
  contractVersion: string | null;
  minClientVersion: string | null;
  origin: string | null;
  portalOrigin: string | null;
  internalOrigin: string | null;
  headscaleUrl: string | null;
  updatedAt: string | null;
  authorityKeys: AuthorityKeyInfo[];
  raw: unknown;
}

export interface RestoreStatus {
  quarantined: boolean;
  restoreId: string | null;
  backupId: string | null;
  restoredAt: string | null;
  reconciledAt: string | null;
  schemaVersion: string | number | null;
  inventoryRev: string | number | null;
}
