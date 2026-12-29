import { clientError, problemToApiError, type ApiError } from './errors';
import type { ProblemDetails } from './types';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type QueryValue = string | number | boolean | null | undefined;

export interface RequestInfoLite {
  method: HttpMethod;
  path: string;
  auth: 'default' | 'login' | 'portal';
}

export interface ApiClientConfig {
  /** Same-origin base path by default (`/api/v1`). */
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  /** CSRF token lives only in memory (08 §4.4); read lazily for unsafe methods. */
  getCsrfToken?: () => string | null | undefined;
  /** Called for every 401 except the login call itself (`POST /session`). */
  onSessionInvalid?: (error: ApiError, info: RequestInfoLite) => void;
  /** Called for every non-aborted request error; used for redacted diagnostics. */
  onError?: (error: ApiError, info: RequestInfoLite) => void;
  defaultTimeoutMs?: number;
  credentials?: RequestCredentials;
}

export interface RequestOptions {
  method?: HttpMethod;
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Required for device creation, actions and DELETE /devices/{id}. */
  idempotencyKey?: string;
  onReplay?: () => void;
  /** `login` skips CSRF + 401 expiry; `portal` is an absolute public lookup (no cookies). */
  auth?: 'default' | 'login' | 'portal';
  query?: Record<string, QueryValue>;
  skipCsrf?: boolean;
  credentials?: RequestCredentials;
  absoluteUrl?: string;
}

const UNSAFE = new Set<HttpMethod>(['POST', 'PUT', 'PATCH', 'DELETE']);
const MAX_ERROR_BODY = 64 * 1024;

function buildQuery(query?: Record<string, QueryValue>): string {
  if (!query) return '';
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '') continue;
    params.set(k, String(v));
  }
  const s = params.toString();
  return s ? `?${s}` : '';
}

export function requiresDeviceKey(method: string, path: string) {
  return method === 'POST' && (path === '/devices' || /^\/devices\/[^/]+\/actions$/.test(path))
    || method === 'DELETE' && /^\/devices\/[^/]+$/.test(path);
}

export function validDeviceKey(key: unknown): key is string {
  return typeof key === 'string' && /^[A-Za-z0-9_-]{8,128}$/.test(key);
}

function hasIdempotencyKeyHeader(headers?: Record<string, string>): boolean {
  return Object.keys(headers ?? {}).some(key => key.toLowerCase() === 'idempotency-key');
}

export function makeIdempotencyKey(): string {
  const c = globalThis.crypto as Crypto | undefined;
  if (c && typeof c.randomUUID === 'function') return c.randomUUID();
  const bytes = new Uint8Array(16);
  if (c && typeof c.getRandomValues === 'function') c.getRandomValues(bytes);
  else throw clientError('invalid_response');
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function isJsonContentType(contentType: string): boolean {
  return /[/+]json\b/i.test(contentType);
}

export class ApiClient {
  readonly baseUrl: string;
  private readonly cfg: Required<Omit<ApiClientConfig, 'getCsrfToken' | 'onSessionInvalid' | 'onError'>> &
    Pick<ApiClientConfig, 'getCsrfToken' | 'onSessionInvalid' | 'onError'>;

  constructor(config: ApiClientConfig = {}) {
    this.baseUrl = (config.baseUrl ?? '/api/v1').replace(/\/$/, '');
    this.cfg = {
      baseUrl: this.baseUrl,
      fetchImpl: config.fetchImpl ?? ((...args) => fetch(...args)),
      defaultTimeoutMs: config.defaultTimeoutMs ?? 20000,
      credentials: config.credentials ?? 'same-origin',
      getCsrfToken: config.getCsrfToken,
      onSessionInvalid: config.onSessionInvalid,
      onError: config.onError,
    };
  }

  /** Exposed for tests that inject a different fetch implementation later. */
  setFetchImpl(fetchImpl: typeof fetch): void {
    this.cfg.fetchImpl = fetchImpl;
  }

  async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const method = options.method ?? 'GET';
    const info: RequestInfoLite = { method, path: options.absoluteUrl ?? path, auth: options.auth ?? 'default' };
    const isPortal = info.auth === 'portal';
    const deviceWrite = !options.absoluteUrl && info.auth === 'default' && requiresDeviceKey(method, path);
    const hasHeaderKey = hasIdempotencyKeyHeader(options.headers);
    if (deviceWrite) {
      if (!validDeviceKey(options.idempotencyKey) || hasHeaderKey) {
        throw problemToApiError(400, { code: 'invalid_request' });
      }
    } else if (options.idempotencyKey !== undefined || hasHeaderKey) {
      // Only the three documented device writes accept a key. Never forward a
      // stray device key to portal, auth, read, or other mutation routes.
      throw problemToApiError(400, { code: 'invalid_request' });
    }
    const url = options.absoluteUrl ?? `${this.baseUrl}${path}${buildQuery(options.query)}`;
    const headers: Record<string, string> = { Accept: 'application/json', ...(options.headers ?? {}) };

    if ((options.body !== undefined && method !== 'GET') || method === 'DELETE') headers['Content-Type'] = 'application/json';
    if (UNSAFE.has(method) && info.auth === 'default' && !options.skipCsrf) {
      const csrf = this.cfg.getCsrfToken?.();
      if (csrf) headers['X-CSRF-Token'] = csrf;
    }
    if (deviceWrite) headers['Idempotency-Key'] = options.idempotencyKey as string;

    const controller = new AbortController();
    let timedOut = false;
    const external = options.signal;
    const onExternalAbort = () => controller.abort();
    if (external) {
      if (external.aborted) throw clientError('aborted');
      external.addEventListener('abort', onExternalAbort, { once: true });
    }
    const timeoutMs = options.timeoutMs ?? this.cfg.defaultTimeoutMs;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    const credentials: RequestCredentials = isPortal ? 'omit' : options.credentials ?? this.cfg.credentials;
    let response: Response | undefined;
    let text = '';
    try {
      response = await this.cfg.fetchImpl(url, {
        method,
        headers,
        credentials,
        redirect: 'error',
        cache: 'no-store',
        referrerPolicy: isPortal ? 'no-referrer' : undefined,
        body: options.body !== undefined && method !== 'GET' ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
      });
      // fetch resolves at the headers. Keep both forms of cancellation
      // active until the final byte, including partial JSON responses.
      text = await response.text();
    } catch (cause) {
      if (external?.aborted) return this.fail(clientError('aborted', cause), info, false);
      // A known error status (especially 401) stands even if its optional
      // problem body was interrupted. Successful responses need the body.
      if (!response || response.ok) return this.fail(clientError(timedOut ? 'timeout' : 'network', cause), info, true);
    } finally {
      clearTimeout(timer);
      external?.removeEventListener('abort', onExternalAbort);
    }

    if (response.ok) {
      if (deviceWrite) {
        if (response.status === 204 || text.trim() === '') {
          throw this.fail(clientError('invalid_response'), info, false);
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(text);
        } catch (cause) {
          throw this.fail(clientError('invalid_response', cause), info, false);
        }
        if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
          throw this.fail(clientError('invalid_response'), info, false);
        }
        if (response.headers.get('Idempotent-Replayed')?.toLowerCase() === 'true') options.onReplay?.();
        return parsed as T;
      }
      if (response.headers.get('Idempotent-Replayed')?.toLowerCase() === 'true') options.onReplay?.();
      if (response.status === 204 || text.trim() === '') return null as T;
      const contentType = response.headers.get('content-type') ?? '';
      if (isJsonContentType(contentType) || text.trim().startsWith('{') || text.trim().startsWith('[')) {
        try {
          return JSON.parse(text) as T;
        } catch (cause) {
          throw this.fail(clientError('invalid_response', cause), info, false);
        }
      }
      return text as unknown as T;
    }

    let problem: ProblemDetails | null = null;
    if (text && text.length <= MAX_ERROR_BODY) {
      try {
        const parsed = JSON.parse(text) as unknown;
        if (parsed && typeof parsed === 'object') problem = parsed as ProblemDetails;
      } catch {
        problem = null;
      }
    }
    const error = problemToApiError(response.status, problem, response.headers);
    // 401 handling: every endpoint except the login call expires the client session.
    // Only `POST /api/v1/session` (auth: 'login') returns 401 invalid_credentials inline.
    if (response.status === 401 && info.auth === 'default') {
      this.cfg.onSessionInvalid?.(error, info);
    }
    throw this.fail(error, info, false);
  }

  /**
   * Opens a streaming GET (SSE). Only a successful stream outlives the connect timeout.
   * Non-2xx responses are parsed as problem+json and dispatched exactly like `request`.
   */
  async requestStream(path: string, options: { signal?: AbortSignal; headers?: Record<string, string> } = {}): Promise<Response> {
    const info: RequestInfoLite = { method: 'GET', path, auth: 'default' };
    if (hasIdempotencyKeyHeader(options.headers)) {
      throw problemToApiError(400, { code: 'invalid_request' });
    }
    const controller = new AbortController();
    let timedOut = false;
    const external = options.signal;
    const onExternalAbort = () => controller.abort();
    if (external) {
      if (external.aborted) throw clientError('aborted');
      external.addEventListener('abort', onExternalAbort, { once: true });
    }
    const connectTimer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.cfg.defaultTimeoutMs);
    let response: Response | undefined;
    let problem: ProblemDetails | null = null;
    try {
      response = await this.cfg.fetchImpl(`${this.baseUrl}${path}`, {
        method: 'GET',
        headers: { Accept: 'text/event-stream', ...(options.headers ?? {}) },
        credentials: this.cfg.credentials,
        redirect: 'error',
        cache: 'no-store',
        signal: controller.signal,
      });
      if (response.ok) return response;
      const text = await response.text();
      const parsed = JSON.parse(text) as unknown;
      if (parsed && typeof parsed === 'object') problem = parsed as ProblemDetails;
    } catch (cause) {
      if (external?.aborted) return this.fail(clientError('aborted', cause), info, false);
      if (!response) return this.fail(clientError(timedOut ? 'timeout' : 'network', cause), info, true);
    } finally {
      clearTimeout(connectTimer);
      if (!response?.ok) external?.removeEventListener('abort', onExternalAbort);
    }
    const error = problemToApiError(response.status, problem, response.headers);
    if (response.status === 401) this.cfg.onSessionInvalid?.(error, info);
    return this.fail(error, info, false);
  }

  private fail(error: ApiError, info: RequestInfoLite, recordDiagnostic: boolean): never {
    if (error.kind !== 'aborted' && (recordDiagnostic || error.kind === 'invalid_response')) {
      this.cfg.onError?.(error, info);
    } else if (error.kind === 'http') {
      this.cfg.onError?.(error, info);
    }
    throw error;
  }
}

export function createApiClient(config: ApiClientConfig = {}): ApiClient {
  return new ApiClient(config);
}
