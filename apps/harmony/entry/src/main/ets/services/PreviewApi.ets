// SPDX-License-Identifier: GPL-3.0-or-later
// PreviewApi: synthetic in-memory implementation of ControlApi used ONLY while
// Preview data is enabled. It performs no network I/O and its results are labelled
// as preview data in the UI. It lets reviewers exercise step-up, device lifecycle,
// access-rule editing, and the two-phase onboarding UI state machine locally.
// Fresh-sensitive actions still go through the step-up dialog; in preview any
// non-empty password/code is accepted locally and the dialog says so.

import { ControlApi, ApiResult, apiOk, apiErr } from './ApiClient';
import {
  SessionView, DevicesPayload, CreateDeviceRequest, DeviceActionOutcome, BundlePayload, ActionFields, OverviewRecord,
  AccessMatrixRecord, AccessRuleRecord, TrustedKeysPayload, SessionsPayload, InventoryRaw, DeviceRecord, SessionRecord,
  PairingChallengeRecord, PairedKeyRecord,
} from './Models';
import { DeviceAction } from '../core/devices';
import { Grant, normalizeGrant } from '../core/grants';
import { ProblemDetails, problemFromCode } from '../core/problem';
import { buildLocator } from '../core/bootstrapLocator';
import { computeBundleFingerprint } from '../core/bundleRules';
import { validateCreateDevice } from '../core/devices';
import { util } from '@kit.ArkTS';
import {
  previewDevices, previewAccessRules, previewTrustedKeys, previewSessions, previewSession, previewOverview,
  PREVIEW_ADMIN_ORIGIN, PREVIEW_PORTAL_ORIGIN, PREVIEW_HEADSCALE_URL, PREVIEW_SELF_ID, PREVIEW_SELF_NAME,
} from './Fixtures';

class PreviewBundleShape {
  v: number = 1;
  purpose: string = 'enroll';
  instance_id: string = 'inst_preview_review';
  origin: string = PREVIEW_ADMIN_ORIGIN;
  portal_origin: string = PREVIEW_PORTAL_ORIGIN;
  internal_origin: string = 'https://internal.ownmesh.preview.test';
  headscale_url?: string;
  subscription_url: string = '';
  token: string = '';
  device: PreviewDeviceRefShape = { id: '', name: '', kind: '' };
  authority_keys: PreviewAuthorityKeyShape[] = [];
  host_policy_keys: PreviewStatuslessKeyShape[] = [];
  password_ticket_keys: PreviewStatuslessKeyShape[] = [];
  bootstrap_id: string = '';
  issued_at: string = '';
  expires: string = '';
  membership_key?: string;
  signature: string = '';
}

interface PreviewDeviceRefShape {
  id: string;
  name: string;
  kind: string;
}

interface PreviewAuthorityKeyShape {
  kid: string;
  purpose: string;
  public_key: string;
  not_before: string;
  not_after: string;
  status: string;
}

interface PreviewStatuslessKeyShape {
  kid: string;
  purpose: string;
  public_key: string;
  not_before: string;
  not_after: string;
}

function syntheticKey(purpose: string): PreviewStatuslessKeyShape {
  const kidPart = purpose === 'host-policy' ? 'hp' : 'pt';
  return {
    kid: kidPart + '_preview',
    purpose: purpose,
    public_key: purpose === 'host-policy' ? 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' : 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC',
    not_before: '2025-01-01T00:00:00Z',
    not_after: '2030-01-01T00:00:00Z',
  };
}

function iso(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export class PreviewApi implements ControlApi {
  private devices: DeviceRecord[];
  private rules: AccessRuleRecord[];
  private policyRevision: number;
  private trustedKeys: TrustedKeysPayload;
  private sessions: SessionsPayload;
  private session: SessionView;
  private overview: OverviewRecord;
  private invalidNodes: string[];
  private counter: number;

  constructor() {
    this.devices = previewDevices();
    this.rules = previewAccessRules();
    this.policyRevision = 7;
    this.trustedKeys = { keys: previewTrustedKeys(), limit: 8 };
    this.sessions = { sessions: previewSessions(), totpEnabled: true, https: true };
    this.session = previewSession('en');
    this.overview = previewOverview();
    this.invalidNodes = ['dev_preview_old'];
    this.counter = 100;
  }

  refreshFreshWindow(): void {
    this.session.freshUntilMs = Date.now() + 300000;
    this.overview = previewOverview();
  }

  currentSession(): SessionView {
    return this.session;
  }

  // Preview-only synthetic bundle for simulating the onboarding UI locally.
  previewBundleFor(deviceId: string, purpose: string): BundlePayload | null {
    const device = this.findDevice(deviceId);
    if (device === null) {
      return null;
    }
    return this.makeBundle(device, purpose);
  }

  private fail<T>(code: string, status: number, recovery: string): ApiResult<T> {
    const problem: ProblemDetails = problemFromCode(code, status, 0);
    problem.recovery = recovery;
    return apiErr<T>(problem);
  }

  private outcome(device: DeviceRecord | null, bundle: BundlePayload | null, credentialEpoch: number,
    subscriptionRev: number): DeviceActionOutcome {
    return {
      device: device,
      bundle: bundle,
      credentialEpoch: credentialEpoch,
      subscriptionRev: subscriptionRev,
      replayed: false,
      replaySecretOmitted: false,
    };
  }

  private findDevice(deviceId: string): DeviceRecord | null {
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.id === deviceId || d.name === deviceId) {
        return d;
      }
    }
    return null;
  }

  private makeBundle(device: DeviceRecord, purpose: string): BundlePayload {
    const now = Date.now();
    const bootstrapId = util.generateRandomUUID(false).replace(/-/g, '').substring(0, 32).toLowerCase();
    const token = 'PREVIEW' + 'A'.repeat(36);
    const overlay = device.kind !== 'proxy_only';
    const spec: PreviewBundleShape = new PreviewBundleShape();
    spec.purpose = purpose;
    spec.subscription_url = PREVIEW_PORTAL_ORIGIN + '/sub/' + token;
    spec.token = token;
    spec.device = { id: device.id, name: device.name, kind: device.kind };
    spec.authority_keys = [{
      kid: 'ta_preview', purpose: 'target-authority',
      public_key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      not_before: '2025-01-01T00:00:00Z', not_after: '2030-01-01T00:00:00Z', status: 'active',
    }];
    spec.host_policy_keys = [syntheticKey('host-policy')];
    spec.password_ticket_keys = [syntheticKey('password-ticket')];
    spec.bootstrap_id = bootstrapId;
    spec.issued_at = iso(now);
    spec.expires = iso(now + 900000);
    spec.signature = 'PREVIEW' + 'A'.repeat(79);
    if (overlay) {
      spec.headscale_url = PREVIEW_HEADSCALE_URL;
    }
    if (purpose === 'enroll' && overlay) {
      spec.membership_key = 'preview_preauth_key_not_real';
    }
    const raw: string = JSON.stringify(spec);
    const parsedRaw = JSON.parse(raw) as Object;
    const fingerprint = computeBundleFingerprint(parsedRaw);
    return {
      rawJson: raw,
      locator: buildLocator(PREVIEW_PORTAL_ORIGIN, bootstrapId, fingerprint),
      bootstrapId: bootstrapId,
      expires: spec.expires,
      fingerprint: fingerprint,
      purpose: purpose,
    };
  }

  async getSession(): Promise<ApiResult<SessionView>> {
    return apiOk<SessionView>(this.session);
  }

  async loginPassword(password: string, _code: string): Promise<ApiResult<SessionView>> {
    if (password.length === 0) {
      return this.fail<SessionView>('invalid_credentials', 401, '');
    }
    this.session.authenticated = true;
    this.session.fresh = true;
    this.session.freshUntilMs = Date.now() + 300000;
    return apiOk<SessionView>(this.session);
  }

  async stepUp(password: string, code: string): Promise<ApiResult<SessionView>> {
    if (password.length === 0 || code.length === 0) {
      // Preview simulation of the inline step-up failure path.
      return this.fail<SessionView>('step_up_failed', 403, '');
    }
    this.session.fresh = true;
    this.session.freshUntilMs = Date.now() + 300000;
    return apiOk<SessionView>(this.session);
  }

  async logout(): Promise<ApiResult<boolean>> {
    this.session.authenticated = false;
    this.session.fresh = false;
    this.session.freshUntilMs = 0;
    return apiOk<boolean>(true);
  }

  async getDevices(): Promise<ApiResult<DevicesPayload>> {
    const list: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      list.push(this.devices[i]);
    }
    return apiOk<DevicesPayload>({ devices: list, inventoryRevision: this.overview.inventoryRevision, inventoryStale: false });
  }

  async createDevice(input: CreateDeviceRequest, _idempotencyKey: string): Promise<ApiResult<DeviceActionOutcome>> {
    const issue = validateCreateDevice({ name: input.name, kind: input.kind, platform: input.platform });
    if (issue.length > 0) {
      return this.fail<DeviceActionOutcome>('validation_failed', 422, '');
    }
    for (let i = 0; i < this.devices.length; i++) {
      if (this.devices[i].name === input.name) {
        return this.fail<DeviceActionOutcome>('name_taken', 409, '');
      }
    }
    const d = previewDevices()[0];
    this.counter++;
    d.id = 'dev_preview_' + this.counter.toString();
    d.name = input.name;
    d.displayTitle = input.name;
    d.kind = input.kind;
    d.status = 'pending';
    d.online = false;
    d.managed = input.kind === 'target';
    d.targetEligible = d.managed;
    d.sourceEligible = input.kind === 'client' || input.kind === 'target';
    d.ipv4 = '';
    d.ipv6 = '';
    d.access = normalizeGrant('deny', 'deny', false);
    d.isSelf = false;
    d.lastSeenSec = null;
    this.devices.push(d);
    return apiOk<DeviceActionOutcome>(this.outcome(d, null, 0, 0));
  }

  async deviceAction(deviceId: string, action: DeviceAction, fields: ActionFields, _idempotencyKey: string): Promise<ApiResult<DeviceActionOutcome>> {
    const device = this.findDevice(deviceId);
    if (device === null) {
      return this.fail<DeviceActionOutcome>('not_found', 404, '');
    }
    const now = Date.now();
    if (action === 'rename') {
      if (!fields.displayTitle) {
        return this.fail<DeviceActionOutcome>('validation_failed', 422, '');
      }
      device.displayTitle = fields.displayTitle;
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    if (action === 'recheck') {
      device.online = device.status === 'active' && (device.kind !== 'infrastructure');
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    if (action === 'enroll') {
      if (device.status !== 'pending') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      const bundle = this.makeBundle(device, 'enroll');
      return apiOk<DeviceActionOutcome>(this.outcome(device, bundle, 0, 0));
    }
    if (action === 'disable') {
      if (device.status !== 'active') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      device.status = 'disabled';
      device.online = false;
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    if (action === 'enable') {
      if (device.status !== 'disabled') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      if (this.invalidNodes.indexOf(device.id) >= 0) {
        // Overlay device with missing/invalid Headscale node: Fresh reset-enrollment recovery.
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, 'reset-enrollment');
      }
      device.status = 'active';
      device.online = true;
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    if (action === 'reset-enrollment') {
      if (device.status !== 'disabled' || device.kind === 'proxy_only') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      device.status = 'pending';
      device.ipv4 = '';
      device.ipv6 = '';
      device.online = false;
      device.access = normalizeGrant('deny', 'deny', false);
      const idx = this.invalidNodes.indexOf(device.id);
      if (idx >= 0) {
        this.invalidNodes.splice(idx, 1);
      }
      this.rules = this.rules.filter((r: AccessRuleRecord) => r.sourceId !== device.id && r.targetId !== device.id);
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    if (action === 'revoke') {
      if (device.status === 'revoked') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      if (fields.confirmation !== device.name) {
        return this.fail<DeviceActionOutcome>('invalid_request', 400, '');
      }
      device.status = 'revoked';
      device.online = false;
      this.rules = this.rules.filter((r: AccessRuleRecord) => r.sourceId !== device.id && r.targetId !== device.id);
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    if (action === 'rotate-token') {
      if (device.status !== 'active' && device.status !== 'disabled') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      const bundle = this.makeBundle(device, 'reauth');
      return apiOk<DeviceActionOutcome>(this.outcome(device, bundle, 0, this.overview.inventoryRevision + 1));
    }
    if (action === 'rotate-credential') {
      if (device.status !== 'active') {
        return this.fail<DeviceActionOutcome>('device_state_invalid', 409, '');
      }
      this.counter++;
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 2, this.counter));
    }
    if (action === 'set-egress') {
      return apiOk<DeviceActionOutcome>(this.outcome(device, null, 0, 0));
    }
    return this.fail<DeviceActionOutcome>('action_not_allowed', 403, '');
  }

  async getAccess(): Promise<ApiResult<AccessMatrixRecord>> {
    const rules: AccessRuleRecord[] = [];
    for (let i = 0; i < this.rules.length; i++) {
      rules.push(this.rules[i]);
    }
    return apiOk<AccessMatrixRecord>({ rules: rules, policyRevision: this.policyRevision, loaded: true });
  }

  async saveAccessRule(sourceId: string, targetId: string, grant: Grant): Promise<ApiResult<AccessMatrixRecord>> {
    const normalized = normalizeGrant(grant.remote, grant.files, grant.clipboard);
    const source = this.findDevice(sourceId);
    const target = this.findDevice(targetId);
    if (source === null || target === null) {
      return this.fail<AccessMatrixRecord>('not_found', 404, '');
    }
    if (source.status !== 'active' || target.status !== 'active') {
      return this.fail<AccessMatrixRecord>('validation_failed', 422, '');
    }
    let updated = false;
    for (let i = 0; i < this.rules.length; i++) {
      const r = this.rules[i];
      if (r.sourceId === sourceId && r.targetId === targetId) {
        r.grant = normalized;
        updated = true;
      }
    }
    if (!updated) {
      this.rules.push({ source: source.name, target: target.name, sourceId: sourceId, targetId: targetId, grant: normalized });
    }
    // Target's display access snapshot follows the rule for the preview session.
    if (sourceId === PREVIEW_SELF_ID) {
      target.access = normalized;
    }
    this.policyRevision++;
    this.overview.inventoryRevision++;
    return this.getAccess();
  }

  async getTrustedDevices(): Promise<ApiResult<TrustedKeysPayload>> {
    return apiOk<TrustedKeysPayload>({ keys: this.trustedKeys.keys.slice(), limit: this.trustedKeys.limit });
  }

  async revokeTrustedDevice(keyId: string): Promise<ApiResult<boolean>> {
    this.trustedKeys.keys = this.trustedKeys.keys.filter((k) => k.id !== keyId);
    this.sessions.sessions = this.sessions.sessions.filter((s) => s.current || s.id !== keyId);
    return apiOk<boolean>(true);
  }

  async requestPairingChallenge(_purpose: string, _sshPublic: string | null): Promise<ApiResult<PairingChallengeRecord>> {
    return this.fail<PairingChallengeRecord>('native_not_linked', 0, '');
  }

  async registerPairingKey(_nonce: string, _publicPoint: string, _signature: string, _sshPublic: string, _label: string): Promise<ApiResult<PairedKeyRecord>> {
    return this.fail<PairedKeyRecord>('native_not_linked', 0, '');
  }

  async loginWithPairingKey(_nonce: string, _publicPoint: string, _signature: string): Promise<ApiResult<SessionView>> {
    return this.fail<SessionView>('native_not_linked', 0, '');
  }

  async getSessions(): Promise<ApiResult<SessionsPayload>> {
    const list: SessionRecord[] = [];
    for (let i = 0; i < this.sessions.sessions.length; i++) {
      list.push(this.sessions.sessions[i]);
    }
    return apiOk<SessionsPayload>({ sessions: list, totpEnabled: this.sessions.totpEnabled, https: true });
  }

  async revokeSession(sessionId: string): Promise<ApiResult<boolean>> {
    this.sessions.sessions = this.sessions.sessions.filter((s) => s.id !== sessionId || s.current);
    return apiOk<boolean>(true);
  }

  async getOverview(): Promise<ApiResult<OverviewRecord>> {
    return apiOk<OverviewRecord>(this.overview);
  }

  async getInventoryRaw(): Promise<ApiResult<InventoryRaw>> {
    return this.fail<InventoryRaw>('native_not_linked', 0, '');
  }
}
