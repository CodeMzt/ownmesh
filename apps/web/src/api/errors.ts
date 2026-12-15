import type { ProblemDetails } from './types';

export type ApiErrorKind = 'http' | 'network' | 'timeout' | 'aborted' | 'invalid_response';

export interface FieldError {
  pointer: string;
  code: string;
  detail: string;
}

export interface ApiErrorInit {
  status: number;
  code: string;
  title?: string;
  detail?: string;
  retryable?: boolean;
  retryAfterS?: number | null;
  recovery?: string | null;
  requestId?: string | null;
  fieldErrors?: FieldError[];
  problem?: ProblemDetails | null;
  kind?: ApiErrorKind;
  cause?: unknown;
}

/**
 * Normalized API error. `code` is the stable machine code from contracts/protocol/errors.json
 * or a client-side pseudo code (network_error, timeout, aborted, invalid_response).
 * Raw server `detail` strings are never rendered to users; the UI maps `code` to catalog copy.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly retryable: boolean;
  readonly retryAfterS: number | null;
  readonly recovery: string | null;
  readonly requestId: string | null;
  readonly fieldErrors: FieldError[];
  readonly problem: ProblemDetails | null;
  readonly kind: ApiErrorKind;

  constructor(init: ApiErrorInit) {
    super(`${init.code}${init.status ? ` (${init.status})` : ''}`);
    this.name = 'ApiError';
    this.status = init.status;
    this.code = init.code;
    this.title = init.title ?? '';
    this.detail = init.detail ?? '';
    this.retryable = init.retryable ?? false;
    this.retryAfterS = init.retryAfterS ?? null;
    this.recovery = init.recovery ?? null;
    this.requestId = init.requestId ?? null;
    this.fieldErrors = init.fieldErrors ?? [];
    this.problem = init.problem ?? null;
    this.kind = init.kind ?? 'http';
  }

  get isFreshLoginRequired(): boolean {
    return this.status === 403 && this.code === 'fresh_login_required';
  }

  get isSessionInvalid(): boolean {
    return this.status === 401;
  }

  get isStepUpRejected(): boolean {
    return (this.status === 403 && this.code === 'step_up_failed') || (this.status === 429 && this.code === 'rate_limited');
  }
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError;
}

function parseRetryAfter(headerValue: string | null | undefined): number | null {
  if (!headerValue) return null;
  const seconds = Number(headerValue);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.ceil(seconds);
  const date = Date.parse(headerValue);
  if (!Number.isNaN(date)) return Math.max(0, Math.ceil((date - Date.now()) / 1000));
  return null;
}

/**
 * Build an ApiError from an HTTP error response. 404 is always neutralized to the uniform
 * `not_found` code with no server detail (07 §3.2/§3.8: never leak whether a device, bundle,
 * or token exists). Problem details come from RFC 9457 `application/problem+json`.
 */
export function problemToApiError(
  status: number,
  problem: ProblemDetails | null,
  headers?: { get(name: string): string | null },
  fallbackCode?: string,
): ApiError {
  const rawCode = typeof problem?.code === 'string' && problem.code ? problem.code : fallbackCode ?? defaultCodeForStatus(status);
  const code = status === 404 ? 'not_found' : rawCode;
  const retryAfterS = problem?.retry_after_s ?? parseRetryAfter(headers?.get('retry-after') ?? null);
  const fieldErrors: FieldError[] = Array.isArray(problem?.errors)
    ? problem!.errors!.map((e) => ({
        pointer: typeof e.pointer === 'string' ? e.pointer : '',
        code: typeof e.code === 'string' ? e.code : 'invalid',
        detail: typeof e.detail === 'string' ? e.detail : typeof e.message === 'string' ? e.message : '',
      }))
    : [];
  return new ApiError({
    status,
    code,
    title: status === 404 ? 'Not Found' : typeof problem?.title === 'string' ? problem.title : '',
    // Never surface server detail for 404 (uniform oracle-free copy) or 5xx.
    detail: status === 404 || status >= 500 ? '' : typeof problem?.detail === 'string' ? problem.detail : '',
    retryable: typeof problem?.retryable === 'boolean' ? problem.retryable : status === 429 || status >= 500,
    retryAfterS,
    recovery: typeof problem?.recovery === 'string' ? problem.recovery : null,
    requestId: typeof problem?.request_id === 'string' ? problem.request_id : headers?.get('x-request-id') ?? null,
    fieldErrors,
    problem,
    kind: 'http',
  });
}

function defaultCodeForStatus(status: number): string {
  switch (status) {
    case 400:
      return 'invalid_request';
    case 401:
      return 'session_invalid';
    case 403:
      return 'forbidden';
    case 404:
      return 'not_found';
    case 405:
      return 'method_not_allowed';
    case 409:
      return 'conflict';
    case 412:
      return 'precondition_failed';
    case 413:
      return 'payload_too_large';
    case 415:
      return 'unsupported_media_type';
    case 422:
      return 'validation_failed';
    case 429:
      return 'rate_limited';
    case 503:
      return 'unavailable';
    default:
      return status >= 500 ? 'internal_error' : 'invalid_request';
  }
}

export function clientError(kind: 'network' | 'timeout' | 'aborted' | 'invalid_response', cause?: unknown): ApiError {
  const code = kind === 'invalid_response' ? 'invalid_response' : kind === 'aborted' ? 'aborted' : kind === 'timeout' ? 'timeout' : 'network_error';
  return new ApiError({
    status: 0,
    code,
    retryable: kind === 'network' || kind === 'timeout' || kind === 'invalid_response',
    kind,
    cause,
  });
}

export function isAbortError(error: unknown): boolean {
  return isApiError(error) && error.kind === 'aborted';
}

/** Stable catalog key for an error. Raw exception text / server detail is never shown. */
export const ERROR_MESSAGE_KEYS: Record<string, string> = {
  network_error: 'errors.networkUnreachable',
  timeout: 'errors.timeout',
  invalid_response: 'errors.unavailable',
  invalid_credentials: 'errors.wrongPassword',
  invalid_code: 'errors.invalidCode',
  challenge_invalid: 'errors.invalidCode',
  challenge_used: 'errors.invalidCode',
  step_up_failed: 'errors.stepUpFailed',
  fresh_login_required: 'errors.freshLoginRequired',
  session_invalid: 'errors.sessionInvalid',
  session_expired: 'errors.sessionInvalid',
  unauthenticated: 'errors.sessionInvalid',
  verifier_upgrade_failed: 'errors.verifierUpgradeFailed',
  restore_quarantined: 'errors.restoreQuarantined',
  maintenance_in_progress: 'errors.maintenance',
  not_found: 'errors.notFoundUnavailable',
  name_taken: 'errors.nameTaken',
  device_state_invalid: 'errors.deviceStateInvalid',
  action_not_allowed: 'errors.actionNotAllowed',
  permission_denied: 'errors.permissionDenied',
  forbidden: 'errors.permissionDenied',
  headscale_unavailable: 'errors.headscaleUnavailable',
  headscale_timeout: 'errors.headscaleUnavailable',
  headscale_conflict: 'errors.headscaleUnavailable',
  validation_failed: 'errors.validationFailed',
  invalid_request: 'errors.validationFailed',
  payload_too_large: 'errors.payloadTooLarge',
  csrf_failed: 'errors.csrfFailed',
  origin_mismatch: 'errors.originMismatch',
  source_not_enrolled: 'errors.sourceNotEnrolled',
  untrusted_proxy: 'errors.networkUnreachable',
  conflict: 'errors.conflict',
  precondition_failed: 'errors.conflict',
  idempotency_conflict: 'errors.idempotencyConflict',
  idempotency_in_progress: 'errors.idempotencyPending',
  permission_conflict: 'errors.permissionConflict',
  bootstrap_consumed: 'errors.bundleUnavailable',
  bootstrap_invalid: 'errors.bundleUnavailable',
  bootstrap_required: 'errors.bundleUnavailable',
  rate_limited: 'errors.rateLimited',
  stream_limit_reached: 'errors.rateLimited',
  key_limit_reached: 'security.keyLimitReached',
  duplicate_key: 'security.duplicateKey',
  database_busy: 'errors.busy',
  database_full: 'errors.busy',
  traffic_unavailable: 'errors.unavailable',
  unavailable: 'errors.unavailable',
  not_ready: 'errors.unavailable',
  internal_error: 'errors.generic',
  host_key_mismatch: 'errors.hostKeyMismatch',
  trust_anchor_mismatch: 'errors.invalidBundle',
};

export function errorMessageKey(error: unknown): string {
  if (!isApiError(error)) return 'errors.generic';
  const mapped = ERROR_MESSAGE_KEYS[error.code];
  if (mapped) return mapped;
  if (error.status === 404) return 'errors.notFoundUnavailable';
  if (error.status === 429) return 'errors.rateLimited';
  if (error.status === 401 || error.status === 403) return 'errors.permissionDenied';
  if (error.status >= 500) return 'errors.unavailable';
  return 'errors.generic';
}

/** Redacted one-line diagnostic: machine code + status + request id only. */
export function errorDiagnostic(error: unknown): string {
  if (!isApiError(error)) return 'unknown_error';
  const parts = [error.code];
  if (error.status) parts.push(String(error.status));
  if (error.requestId) parts.push(`req=${error.requestId}`);
  return parts.join(' · ');
}
