// SPDX-License-Identifier: GPL-3.0-or-later
// Control-plane API v1 client (docs/design/02 §4, 09 §2.4, §3.2).
//  - HTTPS only to the configured overlay-only admin origin; same-origin requests
//    with Origin header; redirects and proxies disabled.
//  - Unsafe methods send X-CSRF-Token from the in-memory session plus the session
//    cookie captured from Set-Cookie; neither is ever persisted or logged.
//  - POST /devices and device actions send Idempotency-Key (8-128 URL-safe chars).
//  - problem+json is mapped to ProblemDetails; callers dispatch by code (step-up,
//    reset-enrollment, session expiry) and never render server prose.

import { httpRequest, HttpRequestSpec, HttpResult } from './HttpTransport';
import { ProblemDetails, parseProblem, problemFromCode } from '../core/problem';
import { DeviceAction } from '../core/devices';
import { Grant } from '../core/grants';
import { buildLocator } from '../core/bootstrapLocator';
import { computeBundleFingerprint } from '../core/bundleRules';
import { utf8ByteLength } from '../core/sha256';
import { util } from '@kit.ArkTS';
import {
  createDeviceWriteBody, deviceActionWriteBody, isIdempotencyKey, isOneTimeBundleAction, replayFlags,
} from '../core/deviceIntents';
import {
  SessionView, emptySession, parseSession, DeviceRecord, DevicesPayload, parseDevicesPayload, CreateDeviceRequest,
  DeviceActionOutcome, BundlePayload, ActionFields, OverviewRecord, parseOverview, AccessMatrixRecord, parseAccessMatrix,
  TrustedKeysPayload, parseTrustedKeys, SessionsPayload, parseSessions, InventoryRaw, parseDevice,
  PairingChallengeRecord, parsePairingChallenge, PairedKeyRecord, parsePairedKey,
} from './Models';
import { JsonObject, parseJsonObject, jsonStr, jsonNum, jsonBool, jsonObj } from './Json';

export interface ApiResult<T> {
  ok: boolean;
  value: T | null;
  problem: ProblemDetails | null;
}

export function apiOk<T>(value: T): ApiResult<T> {
  return { ok: true, value: value, problem: null };
}

export function apiErr<T>(problem: ProblemDetails): ApiResult<T> {
  return { ok: false, value: null, problem: problem };
}

export function newIdempotencyKey(): string {
  try {
    return 'idem-' + util.generateRandomUUID(false);
  } catch (e) {
    return 'idem-' + Date.now().toString() + '-' + Math.floor(Math.random() * 1000000000).toString();
  }
}

// Session cookie + CSRF live in memory only and are re-established after process death.
export class SessionMemory {
  cookie: string = '';
  csrf: string = '';
  deviceId: string = '';
  origin: string = '';

  captureCookie(pair: string): void {
    if (pair.length > 0) this.cookie = pair;
  }

  clear(): void {
    this.cookie = '';
    this.csrf = '';
  }

  hasCookie(): boolean {
    return this.cookie.length > 0;
  }
}

export interface ControlApi {
  getSession(afterVpnStart?: boolean): Promise<ApiResult<SessionView>>;
  loginPassword(password: string, code: string): Promise<ApiResult<SessionView>>;
  stepUp(password: string, code: string): Promise<ApiResult<SessionView>>;
  logout(): Promise<ApiResult<boolean>>;
  getDevices(): Promise<ApiResult<DevicesPayload>>;
  createDevice(input: CreateDeviceRequest, idempotencyKey: string): Promise<ApiResult<DeviceActionOutcome>>;
  deviceAction(deviceId: string, action: DeviceAction, fields: ActionFields, idempotencyKey: string): Promise<ApiResult<DeviceActionOutcome>>;
  getAccess(): Promise<ApiResult<AccessMatrixRecord>>;
  saveAccessRule(sourceId: string, targetId: string, grant: Grant): Promise<ApiResult<AccessMatrixRecord>>;
  getTrustedDevices(): Promise<ApiResult<TrustedKeysPayload>>;
  revokeTrustedDevice(keyId: string): Promise<ApiResult<boolean>>;
  requestPairingChallenge(purpose: string, sshPublic: string | null): Promise<ApiResult<PairingChallengeRecord>>;
  registerPairingKey(nonce: string, publicPoint: string, signature: string, sshPublic: string, label: string): Promise<ApiResult<PairedKeyRecord>>;
  loginWithPairingKey(nonce: string, publicPoint: string, signature: string): Promise<ApiResult<SessionView>>;
  getSessions(): Promise<ApiResult<SessionsPayload>>;
  revokeSession(sessionId: string): Promise<ApiResult<boolean>>;
  getOverview(): Promise<ApiResult<OverviewRecord>>;
  getInventoryRaw(): Promise<ApiResult<InventoryRaw>>;
}

type RequestBody = Record<string, string | boolean | number>;

function newBody(): RequestBody {
  const body: RequestBody = {};
  return body;
}

function problemForTransport(result: HttpResult): ProblemDetails {
  let code = result.errorCode.length > 0 ? result.errorCode : 'network_unreachable';
  if (code === 'timeout' || code === 'empty_response' || code === 'redirect_blocked' || code === 'tls_verification_failed') {
    code = 'network_unreachable';
  }
  const problem = problemFromCode(code, 0, 0);
  problem.detail = result.errorCode;
  problem.retryable = true;
  return problem;
}

export class HttpControlApi implements ControlApi {
  private session: SessionMemory;
  private maxBytes: number = 1048576;
  private timeoutMs: number = 15000;

  constructor(session: SessionMemory) {
    this.session = session;
  }

  private async call(method: string, path: string, body: RequestBody | null, idempotencyKey: string,
    timeoutMs: number = this.timeoutMs): Promise<HttpResult> {
    const origin = this.session.origin;
    const headers: Record<string, string> = {};
    headers['Accept'] = 'application/json';
    headers['Origin'] = origin;
    if (this.session.cookie.length > 0) {
      headers['Cookie'] = this.session.cookie;
    }
    const unsafe = method !== 'GET' && method !== 'HEAD';
    if (unsafe) {
      headers['Content-Type'] = 'application/json';
      if (this.session.csrf.length > 0) {
        headers['X-CSRF-Token'] = this.session.csrf;
      }
    }
    if (idempotencyKey.length > 0) {
      headers['Idempotency-Key'] = idempotencyKey;
    }
    const spec: HttpRequestSpec = {
      method: method,
      url: origin + path,
      headers: headers,
      body: body !== null ? JSON.stringify(body) : '',
      hasBody: body !== null,
      maxBytes: this.maxBytes,
      timeoutMs: timeoutMs,
      allowRedirects: false,
      useProxy: false,
    };
    return httpRequest(spec);
  }

  private handle<T>(result: HttpResult, parse: (obj: JsonObject | null) => T | null, expectJson: boolean): ApiResult<T> {
    if (!result.ok) {
      return apiErr<T>(problemForTransport(result));
    }
    if (result.status >= 200 && result.status < 300) {
      if (!expectJson) {
        return apiOk<T>(true as T);
      }
      if (utf8ByteLength(result.body) > this.maxBytes) {
        return apiErr<T>(problemFromCode('invalid_request', 413, 0));
      }
      const obj = parseJsonObject(result.body);
      if (obj === null) {
        return apiErr<T>(problemFromCode('internal_error', result.status, 0));
      }
      const value = parse(obj);
      if (value === null) {
        return apiErr<T>(problemFromCode('internal_error', result.status, 0));
      }
      return apiOk<T>(value);
    }
    const problem = parseProblem(result.status, result.body, result.retryAfter);
    if (result.status === 401) {
      this.session.clear();
    }
    return apiErr<T>(problem);
  }

  private acceptLogin(result: HttpResult): ApiResult<SessionView> {
    const json = parseJsonObject(result.body);
    const view = parseSession(json);
    if (!view.authenticated || !view.csrf || !result.cookies || view.deviceId !== this.session.deviceId) {
      this.session.clear();
      return apiErr<SessionView>(problemFromCode('internal_error', result.status, 0));
    }
    return apiOk<SessionView>(this.applySession(json, result));
  }

  private applySession(json: JsonObject | null, result: HttpResult): SessionView {
    const view = parseSession(json);
    if (view.csrf.length > 0) {
      this.session.csrf = view.csrf;
    }
    if (view.authenticated) {
      this.session.captureCookie(result.cookies);
      if (view.deviceId.length > 0) {
        this.session.deviceId = view.deviceId;
      }
    }
    return view;
  }

  async getSession(afterVpnStart: boolean = false): Promise<ApiResult<SessionView>> {
    // A TUN heartbeat can precede the first peer map. Retry just this
    // read once, without replaying credentials, enrollment or writes.
    let result = await this.call('GET', '/api/v1/session', null, '', afterVpnStart ? 5000 : this.timeoutMs);
    if (afterVpnStart && !result.ok && (result.errorCode === 'network_unreachable' || result.errorCode === 'timeout')) {
      await new Promise<void>((resolve: () => void) => { setTimeout(resolve, 1200); });
      result = await this.call('GET', '/api/v1/session', null, '');
    }
    if (!result.ok || result.status < 200 || result.status >= 300) {
      return this.handle<SessionView>(result, (_obj: JsonObject | null) => emptySession(), true);
    }
    const json = parseJsonObject(result.body);
    if (json === null || typeof json['authenticated'] !== 'boolean') {
      return apiErr<SessionView>(problemFromCode('internal_error', result.status, 0));
    }
    const view = this.applySession(json, result);
    return apiOk<SessionView>(view);
  }

  async loginPassword(password: string, code: string): Promise<ApiResult<SessionView>> {
    const body: RequestBody = newBody();
    body['password'] = password;
    if (code.length > 0) {
      body['code'] = code;
    }
    const result = await this.call('POST', '/api/v1/session', body, '');
    if (!result.ok || result.status < 200 || result.status >= 300) {
      return this.handle<SessionView>(result, (_obj: JsonObject | null) => emptySession(), true);
    }
    return this.acceptLogin(result);
  }

  async stepUp(password: string, code: string): Promise<ApiResult<SessionView>> {
    const body: RequestBody = newBody();
    body['password'] = password;
    if (code.length > 0) {
      body['code'] = code;
    }
    const result = await this.call('POST', '/api/v1/session/step-up', body, '');
    if (!result.ok || result.status < 200 || result.status >= 300) {
      // 401 clears the session via handle; 403 step_up_failed and 429 stay inline.
      return this.handle<SessionView>(result, (_obj: JsonObject | null) => emptySession(), true);
    }
    const json = parseJsonObject(result.body);
    this.session.captureCookie(result.cookies);
    const current = await this.getSession();
    if (current.ok && current.value !== null) {
      const base = current.value;
      return apiOk<SessionView>({
        authenticated: base.authenticated,
        csrf: base.csrf,
        deviceName: base.deviceName,
        deviceId: base.deviceId,
        fresh: true,
        freshUntilMs: Date.parse(jsonStr(json, 'fresh_until', '')) || Date.now() + 300000,
        sessionId: base.sessionId,
        expiresAtMs: base.expiresAtMs,
        totpRequired: base.totpRequired,
        https: base.https,
      });
    }
    const fallback = emptySession();
    fallback.authenticated = true;
    fallback.fresh = true;
    fallback.freshUntilMs = Date.now() + 300000;
    fallback.csrf = this.session.csrf;
    return apiOk<SessionView>(fallback);
  }

  async logout(): Promise<ApiResult<boolean>> {
    const result = await this.call('DELETE', '/api/v1/session', null, '');
    this.session.clear();
    if (result.ok && (result.status === 204 || (result.status >= 200 && result.status < 300))) {
      return apiOk<boolean>(true);
    }
    return this.handle<boolean>(result, (_obj: JsonObject | null) => true, false);
  }

  async getDevices(): Promise<ApiResult<DevicesPayload>> {
    const result = await this.call('GET', '/api/v1/devices', null, '');
    return this.handle<DevicesPayload>(result, (obj: JsonObject | null) => parseDevicesPayload(obj, this.session.deviceId), true);
  }

  async createDevice(input: CreateDeviceRequest, idempotencyKey: string): Promise<ApiResult<DeviceActionOutcome>> {
    if (!isIdempotencyKey(idempotencyKey)) {
      return apiErr<DeviceActionOutcome>(problemFromCode('invalid_request', 400, 0));
    }
    const body: RequestBody = createDeviceWriteBody(input.name, input.kind, input.platform);
    const result = await this.call('POST', '/api/v1/devices', body, idempotencyKey);
    return this.handle<DeviceActionOutcome>(result,
      (obj: JsonObject | null) => this.parseOutcome(obj, result.replayed, false), true);
  }

  async deviceAction(deviceId: string, action: DeviceAction, fields: ActionFields, idempotencyKey: string): Promise<ApiResult<DeviceActionOutcome>> {
    if (!isIdempotencyKey(idempotencyKey)) {
      return apiErr<DeviceActionOutcome>(problemFromCode('invalid_request', 400, 0));
    }
    const body: RequestBody = deviceActionWriteBody(action, fields.displayTitle, fields.confirmation,
      fields.egressPref, fields.transport, fields.sshHostFingerprint);
    const path = '/api/v1/devices/' + encodeURIComponent(deviceId) + '/actions';
    const result = await this.call('POST', path, body, idempotencyKey);
    return this.handle<DeviceActionOutcome>(result,
      (obj: JsonObject | null) => this.parseOutcome(obj, result.replayed, isOneTimeBundleAction(action)), true);
  }

  private parseOutcome(obj: JsonObject | null, headerReplayed: boolean, oneTimeAction: boolean): DeviceActionOutcome | null {
    if (obj === null) {
      return null;
    }
    const flags = replayFlags(jsonBool(obj, 'replay_secret_omitted', false), headerReplayed, oneTimeAction);
    const deviceJson = jsonObj(obj, 'device');
    const device: DeviceRecord | null = deviceJson !== null ? parseDevice(deviceJson, this.session.deviceId, false) : null;
    let bundle: BundlePayload | null = null;
    if (!flags.omitBundle) {
      const bundleJson = jsonObj(obj, 'bundle');
      if (bundleJson !== null) {
        // Compute the full fingerprint over the complete signed bundle (including signature)
        // and build the locator from canonical portal_origin + bootstrap_id + fingerprint.
        const fingerprint = computeBundleFingerprint(bundleJson);
        const bootstrapId = jsonStr(bundleJson, 'bootstrap_id', '');
        const portalOrigin = jsonStr(bundleJson, 'portal_origin', '');
        const locator = fingerprint.length === 64 && bootstrapId.length === 32 && portalOrigin.length > 0
          ? buildLocator(portalOrigin, bootstrapId, fingerprint) : '';
        bundle = {
          rawJson: JSON.stringify(bundleJson),
          locator: locator,
          bootstrapId: bootstrapId,
          expires: jsonStr(bundleJson, 'expires', ''),
          fingerprint: fingerprint,
          purpose: jsonStr(bundleJson, 'purpose', ''),
        };
      }
    }
    return {
      device: device,
      bundle: bundle,
      credentialEpoch: jsonNum(obj, 'credential_epoch', 0),
      subscriptionRev: jsonNum(obj, 'subscription_rev', 0),
      replayed: flags.replayed,
      replaySecretOmitted: flags.replaySecretOmitted,
    };
  }

  async getAccess(): Promise<ApiResult<AccessMatrixRecord>> {
    const result = await this.call('GET', '/api/v1/access', null, '');
    return this.handle<AccessMatrixRecord>(result, (obj: JsonObject | null) => parseAccessMatrix(obj), true);
  }

  async saveAccessRule(sourceId: string, targetId: string, grant: Grant): Promise<ApiResult<AccessMatrixRecord>> {
    const body: RequestBody = newBody();
    body['remote'] = grant.remote;
    body['files'] = grant.files;
    body['clipboard'] = grant.remote === 'control' && grant.clipboard;
    const path = '/api/v1/access/rules/' + encodeURIComponent(sourceId) + '/' + encodeURIComponent(targetId);
    const result = await this.call('PUT', path, body, '');
    if (!result.ok || result.status < 200 || result.status >= 300) {
      return this.handle<AccessMatrixRecord>(result, (_obj: JsonObject | null) => null, true);
    }
    // Re-read the canonical matrix after a successful write instead of trusting local merge.
    return this.getAccess();
  }

  async getTrustedDevices(): Promise<ApiResult<TrustedKeysPayload>> {
    const result = await this.call('GET', '/api/v1/trusted-devices', null, '');
    return this.handle<TrustedKeysPayload>(result, (obj: JsonObject | null) => parseTrustedKeys(obj), true);
  }

  async revokeTrustedDevice(keyId: string): Promise<ApiResult<boolean>> {
    const result = await this.call('DELETE', '/api/v1/trusted-devices/' + encodeURIComponent(keyId), null, newIdempotencyKey());
    return this.handle<boolean>(result, (_obj: JsonObject | null) => true, false);
  }

  async requestPairingChallenge(purpose: string, sshPublic: string | null): Promise<ApiResult<PairingChallengeRecord>> {
    const body: RequestBody = newBody();
    body['purpose'] = purpose;
    if (sshPublic !== null && sshPublic.length > 0) {
      body['sshPublic'] = sshPublic;
    }
    const result = await this.call('POST', '/api/v1/pairing/challenge', body, '');
    return this.handle<PairingChallengeRecord>(result, (obj: JsonObject | null) => parsePairingChallenge(obj), true);
  }

  async registerPairingKey(nonce: string, publicPoint: string, signature: string, sshPublic: string, label: string): Promise<ApiResult<PairedKeyRecord>> {
    const body: RequestBody = newBody();
    body['purpose'] = 'register';
    body['nonce'] = nonce;
    body['public'] = publicPoint;
    body['signature'] = signature;
    body['sshPublic'] = sshPublic;
    if (label.length > 0) {
      body['label'] = label;
    }
    const result = await this.call('POST', '/api/v1/pairing', body, '');
    return this.handle<PairedKeyRecord>(result, (obj: JsonObject | null) => parsePairedKey(obj), true);
  }

  async loginWithPairingKey(nonce: string, publicPoint: string, signature: string): Promise<ApiResult<SessionView>> {
    const body: RequestBody = newBody();
    body['purpose'] = 'login';
    body['nonce'] = nonce;
    body['public'] = publicPoint;
    body['signature'] = signature;
    const result = await this.call('POST', '/api/v1/pairing', body, '');
    if (!result.ok || result.status < 200 || result.status >= 300) {
      return this.handle<SessionView>(result, (_obj: JsonObject | null) => emptySession(), true);
    }
    return this.acceptLogin(result);
  }

  async getSessions(): Promise<ApiResult<SessionsPayload>> {
    const result = await this.call('GET', '/api/v1/sessions', null, '');
    return this.handle<SessionsPayload>(result, (obj: JsonObject | null) => parseSessions(obj), true);
  }

  async revokeSession(sessionId: string): Promise<ApiResult<boolean>> {
    const result = await this.call('DELETE', '/api/v1/sessions/' + encodeURIComponent(sessionId), null, '');
    if (sessionId.length === 0) {
      this.session.clear();
    }
    return this.handle<boolean>(result, (_obj: JsonObject | null) => true, false);
  }

  async getOverview(): Promise<ApiResult<OverviewRecord>> {
    const result = await this.call('GET', '/api/v1/overview', null, '');
    return this.handle<OverviewRecord>(result, (obj: JsonObject | null) => parseOverview(obj), true);
  }

  async getInventoryRaw(): Promise<ApiResult<InventoryRaw>> {
    const result = await this.call('GET', '/api/v1/inventory', null, '');
    if (!result.ok) {
      return apiErr<InventoryRaw>(problemForTransport(result));
    }
    if (result.status >= 200 && result.status < 300) {
      // Signature verification and monotonic trust-state handling live in the native trust module.
      const inventory: InventoryRaw = { rawJson: result.body, etag: '' };
      return apiOk<InventoryRaw>(inventory);
    }
    return apiErr<InventoryRaw>(parseProblem(result.status, result.body, result.retryAfter));
  }
}
