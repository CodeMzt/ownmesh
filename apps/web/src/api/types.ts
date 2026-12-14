// Wire + view types for the OwnMesh control-plane API v1.
// Source of truth: docs/design/02-control-plane-data-api.md 搂4.2, 搂4.4, 搂7.2, 搂7.3.
// NOTE: contracts/api/openapi.json is not present yet (contracts/api/README.md), so these
// types follow the design document. Response normalizers (normalize.ts) accept documented
// field names and a few defensive aliases so the console degrades cleanly when the real
// control plane returns a subset or an endpoint is not implemented yet.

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

export interface LoginRequest {
  password?: string;
  code?: string;
  proof?: { nonce: string; public: string; signature: string };
}

export interface StepUpResponse {
  fresh: boolean;
  freshUntil: string | null;
}

/* ------------------------------------------------------------------------- */
/* Overview                                                                   */
/* ------------------------------------------------------------------------- */
export type EgressPhase = 'pending' | 'active' | 'degraded';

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
export type DeviceStatus = 'pending' | 'active' | 'disabled' | 'revoked';
export type DeviceKind = 'client' | 'target' | 'infrastructure' | 'proxy_only';
export type EgressPref = 'hy2' | 'mesh-socks';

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

export type DeviceActionName =
  | 'enroll'
  | 'disable'
  | 'enable'
  | 'revoke'
  | 'reset-enrollment'
  | 'rotate-token'
  | 'rotate-credential'
  | 'enroll-target'
  | 'rotate-host-key'
  | 'recheck'
  | 'set-egress'
  | 'rename';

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
export type RemotePermission = 'deny' | 'view' | 'control';
export type FilesPermission = 'deny' | 'read' | 'write';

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

export interface AccessRuleWrite {
  remote: RemotePermission;
  files: FilesPermission;
  clipboard: boolean;
}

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
export type TrafficRange = '5m' | '24h' | '7d' | '30d';
export type TrafficSource = 'all' | 'hy2' | 'socks';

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
