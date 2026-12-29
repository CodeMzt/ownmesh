import type { ApiClient, RequestOptions } from './client';
import type { components } from './generated';
import {
  clientError,
} from './errors';
import {
  normalizeAccess,
  normalizeAccessRuleSave,
  normalizeBundle,
  normalizeDevice,
  normalizeDeviceAction,
  normalizeDeviceList,
  normalizeInstanceInfo,
  normalizeOverview,
  normalizeRestoreStatus,
  normalizeSession,
  normalizeSessions,
  normalizeTrafficHistory,
  normalizeTrafficLive,
  normalizeTrustedDevices,
  isConfirmedDeviceAction,
  isObj,
  timestamp,
} from './normalize';
import type {
  AccessMatrix,
  AccessRuleSaveResponse,
  AccessRuleWrite,
  Bundle,
  CreateDeviceRequest,
  DeviceActionBody,
  DeviceActionResponse,
  DeviceListResult,
  InstanceInfo,
  NormalizedDevice,
  Overview,
  PairingChallenge,
  RestoreStatus,
  LoginRequest,
  SessionInfo,
  SessionsResponse,
  StepUpResponse,
  TrafficHistory,
  TrafficLive,
  TrafficRange,
  TrafficSource,
  TrustedDevicesResponse,
} from './types';

const enc = encodeURIComponent;

export type { DeviceActionBody } from './types';

function normalizeDeviceWriteResponse(raw: unknown): NormalizedDevice {
  if (!isObj(raw)) throw clientError('invalid_response');
  const device = normalizeDevice(raw);
  if (!device.id) throw clientError('invalid_response');
  return device;
}

export interface TrafficQuery {
  range: TrafficRange;
  source?: TrafficSource;
  device?: string;
}

export type HostPlatform = 'linux' | 'windows';
export type HostAgentConfig = components['schemas']['HostAgentConfig'];

/**
 * Typed facade over the control-plane API v1 (docs/design/02 §4.2). Every method maps the
 * raw response through a normalizer; errors surface as ApiError with stable machine codes.
 */
export class OwnMeshApi {
  constructor(readonly client: ApiClient) {}

  private req<T>(path: string, options?: RequestOptions): Promise<T> {
    return this.client.request<T>(path, options);
  }

  readonly session = {
    get: (signal?: AbortSignal): Promise<SessionInfo> =>
      this.req('/session', { signal }).then(normalizeSession),
    login: async (
      body: LoginRequest,
      signal?: AbortSignal,
    ): Promise<SessionInfo> => {
      const raw = await this.req<Record<string, unknown>>('/session', {
        method: 'POST',
        body,
        auth: 'login',
        signal,
      });
      return normalizeSession({ ...raw, authenticated: raw?.authenticated !== false, totp_required: raw?.totp_required });
    },
    stepUp: async (password: string, code?: string, signal?: AbortSignal): Promise<StepUpResponse> => {
      const raw = await this.req<Record<string, unknown>>('/session/step-up', {
        method: 'POST',
        body: code ? { password, code } : { password },
        signal,
      });
      return { fresh: raw?.fresh !== false, freshUntil: timestamp(raw?.fresh_until) };
    },
    logout: (): Promise<null> => this.req<null>('/session', { method: 'DELETE' }),
  };

  readonly restore = {
    status: (signal?: AbortSignal): Promise<RestoreStatus> =>
      this.req('/restore/status', { signal }).then(normalizeRestoreStatus),
  };

  readonly overview = {
    get: (signal?: AbortSignal): Promise<Overview> =>
      this.req<components['schemas']['Overview']>('/overview', { signal }).then(normalizeOverview),
  };

  readonly pairing = {
    challenge: async (purpose: 'login' | 'register' | 'desktop-password', signal?: AbortSignal): Promise<PairingChallenge> => {
      const raw = await this.req<Record<string, unknown>>('/pairing/challenge', {
        method: 'POST',
        body: { purpose },
        auth: purpose === 'login' ? 'login' : 'default',
        signal,
      });
      return {
        nonce: typeof raw?.nonce === 'string' ? raw.nonce : '',
        message: typeof raw?.message === 'string' ? raw.message : '',
        expiresAt: timestamp(raw?.expires_at),
      };
    },
    login: (proof: { nonce: string; public: string; signature: string }, signal?: AbortSignal): Promise<unknown> =>
      this.req('/pairing', { method: 'POST', body: { purpose: 'login', ...proof }, auth: 'login', signal }),
    register: (
      body: { nonce: string; public: string; signature: string; label?: string; sshPublic?: string },
      signal?: AbortSignal,
    ): Promise<{ id: string | null; kind: string | null }> =>
      this.req<Record<string, unknown>>('/pairing', {
        method: 'POST',
        body: { purpose: 'register', ...body },
        signal,
      }).then((raw) => ({ id: typeof raw?.id === 'string' ? raw.id : null, kind: typeof raw?.kind === 'string' ? raw.kind : null })),
  };

  readonly devices = {
    list: (signal?: AbortSignal): Promise<DeviceListResult> =>
      this.req('/devices', { signal }).then(normalizeDeviceList),
    get: (id: string, signal?: AbortSignal): Promise<NormalizedDevice> =>
      this.req(`/devices/${enc(id)}`, { signal }).then(normalizeDevice),
    create: async (body: CreateDeviceRequest, idempotencyKey: string, signal?: AbortSignal): Promise<NormalizedDevice> => {
      const raw = await this.req<unknown>('/devices', { method: 'POST', body, idempotencyKey, signal });
      return normalizeDeviceWriteResponse(raw);
    },
    patch: (id: string, body: components['schemas']['PatchDevice'], signal?: AbortSignal): Promise<NormalizedDevice> =>
      this.req(`/devices/${enc(id)}`, { method: 'PATCH', body, signal }).then(normalizeDevice),
    action: async (id: string, body: DeviceActionBody, idempotencyKey: string, signal?: AbortSignal): Promise<DeviceActionResponse> => {
      let replayed = false;
      const raw = await this.req<unknown>(
        `/devices/${enc(id)}/actions`, { method: 'POST', body, idempotencyKey, signal, onReplay: () => { replayed = true; } },
      );
      if (!isObj(raw) || raw.ok !== true) throw clientError('invalid_response');
      const result = normalizeDeviceAction(raw, replayed && (body.action === 'enroll' || body.action === 'rotate-token'));
      if (!isConfirmedDeviceAction(result, body.action)) throw clientError('invalid_response');
      return result;
    },
    remove: async (id: string, idempotencyKey: string, signal?: AbortSignal): Promise<NormalizedDevice> => {
      const raw = await this.req<unknown>(`/devices/${enc(id)}`, { method: 'DELETE', idempotencyKey, signal });
      return normalizeDeviceWriteResponse(raw);
    },
    /** Ready-to-use host-agent.json for an active computer. Public pins only; never cached. */
    hostAgentConfig: (
      id: string,
      query: { platform: HostPlatform; filesRoot: string },
      signal?: AbortSignal,
    ): Promise<components['schemas']['HostAgentConfig']> =>
      this.req<components['schemas']['HostAgentConfig']>(`/devices/${enc(id)}/host-agent-config`, {
        signal,
        query: { platform: query.platform, files_root: query.filesRoot, resolve_internal: '1' },
      }).then((raw) => {
        if (!isObj(raw) || typeof raw.target_id !== 'string' || raw.target_id !== id || !isObj(raw.initial_pins)) {
          throw clientError('invalid_response');
        }
        return raw;
      }),
  };

  readonly access = {
    get: (signal?: AbortSignal): Promise<AccessMatrix> => this.req('/access', { signal }).then(normalizeAccess),
    putRule: (source: string, target: string, rule: AccessRuleWrite, signal?: AbortSignal): Promise<AccessRuleSaveResponse> =>
      this.req(`/access/rules/${enc(source)}/${enc(target)}`, { method: 'PUT', body: rule, signal }).then(normalizeAccessRuleSave),
    deleteRule: (source: string, target: string, signal?: AbortSignal): Promise<null> =>
      this.req(`/access/rules/${enc(source)}/${enc(target)}`, { method: 'DELETE', signal }),
  };

  readonly traffic = {
    history: (query: TrafficQuery, signal?: AbortSignal): Promise<TrafficHistory> =>
      this.req<components['schemas']['History']>('/traffic', {
        signal,
        query: { range: query.range, source: query.source && query.source !== 'all' ? query.source : undefined, device: query.device || undefined },
      }).then((raw) => normalizeTrafficHistory(raw, { range: query.range, source: query.source ?? 'all', device: query.device ?? null })),
    live: (signal?: AbortSignal): Promise<TrafficLive> =>
      this.req<components['schemas']['Live']>('/traffic', { signal, query: { range: 'live' } }).then(normalizeTrafficLive),
  };

  readonly sessions = {
    list: (signal?: AbortSignal): Promise<SessionsResponse> => this.req('/sessions', { signal }).then(normalizeSessions),
    revoke: (id: string, signal?: AbortSignal): Promise<null> =>
      this.req(`/sessions/${enc(id)}`, { method: 'DELETE', signal }),
  };

  readonly trustedDevices = {
    list: (signal?: AbortSignal): Promise<TrustedDevicesResponse> =>
      this.req('/trusted-devices', { signal }).then(normalizeTrustedDevices),
    revoke: (keyId: string, signal?: AbortSignal): Promise<null> =>
      this.req(`/trusted-devices/${enc(keyId)}`, { method: 'DELETE', signal }),
  };

  readonly instance = {
    /** Public discovery document (02 §4.2 well-known/mesh) — the documented source for instance info. */
    get: (signal?: AbortSignal): Promise<InstanceInfo> =>
      this.req('/well-known/mesh', { signal }).then(normalizeInstanceInfo),
  };

  readonly bootstrap = {
    /** Non-consuming public lookup on the portal host: GET <portal>/api/v1/bootstrap/<id>. */
    lookup: (portalOrigin: string, bootstrapId: string, signal?: AbortSignal): Promise<Bundle> => {
      const absoluteUrl = `${portalOrigin.replace(/\/$/, '')}/api/v1/bootstrap/${enc(bootstrapId)}`;
      return this.req(absoluteUrl, {
        auth: 'portal',
        absoluteUrl,
        timeoutMs: 15000,
        signal,
      }).then((raw) => {
        const bundle = normalizeBundle(raw);
        if (!bundle) throw clientError('invalid_response');
        return bundle;
      });
    },
    /** Same-origin lookup (only available when the console origin proxies the portal route). */
    lookupSameOrigin: (bootstrapId: string, signal?: AbortSignal): Promise<Bundle> =>
      this.req(`/bootstrap/${enc(bootstrapId)}`, { signal }).then((raw) => {
        const bundle = normalizeBundle(raw);
        if (!bundle) throw clientError('invalid_response');
        return bundle;
      }),
  };

  readonly trafficStream = {
    /** Opens the SSE stream (text/event-stream) and returns the raw Response for consumeSse. */
    open: (opts: { signal?: AbortSignal; lastEventId?: string | null } = {}): Promise<Response> =>
      this.client.requestStream('/traffic/stream', {
        signal: opts.signal,
        headers: opts.lastEventId ? { 'Last-Event-ID': opts.lastEventId } : undefined,
      }),
  };
}

export function createApi(client: ApiClient): OwnMeshApi {
  return new OwnMeshApi(client);
}
