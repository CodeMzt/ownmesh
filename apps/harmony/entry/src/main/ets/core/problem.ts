// SPDX-License-Identifier: GPL-3.0-or-later
// RFC 9457 problem+json parsing and dispatch rules (docs/design/02 §4.4, 09 §2.4).
// Step-up errors are dispatched by endpoint and stable code: 403 step_up_failed and
// 429 rate_limited stay inline in the step-up dialog; only 401 (session_invalid)
// expires the session globally.

export interface ValidationIssue {
  pointer: string;
  code: string;
  detail: string;
}

export interface ProblemDetails {
  type: string;
  code: string;
  status: number;
  title: string;
  detail: string;
  instance: string;
  requestId: string;
  retryable: boolean;
  retryAfterS: number;
  recovery: string;
  isProblemJson: boolean;
}

export type ProblemEndpoint = 'step_up' | 'bootstrap_lookup' | 'ordinary';

export type ProblemDispatch =
  'session_expired' | 'step_up_required' | 'step_up_inline_rate_limited' | 'reset_enrollment' |
  'bootstrap_consumed' | 'bootstrap_unavailable' | 'restore_quarantined' | 'rate_limited' | 'retryable' | 'fatal';

const CODE_MESSAGE_KEYS: Record<string, string> = {
  'invalid_request': 'errors.invalidRequest',
  'challenge_invalid': 'errors.invalidRequest',
  'unauthenticated': 'errors.unauthenticated',
  'session_expired': 'errors.sessionExpired',
  'session_invalid': 'errors.sessionInvalid',
  'invalid_credentials': 'errors.invalidCredentials',
  'service_auth_failed': 'errors.forbidden',
  'forbidden': 'errors.forbidden',
  'csrf_failed': 'errors.csrfFailed',
  'origin_mismatch': 'errors.originMismatch',
  'source_not_enrolled': 'errors.sourceNotEnrolled',
  'untrusted_proxy': 'errors.originMismatch',
  'fresh_login_required': 'errors.freshLoginRequired',
  'step_up_failed': 'errors.stepUpFailed',
  'permission_denied': 'errors.forbidden',
  'action_not_allowed': 'errors.actionNotAllowed',
  'join_token_invalid': 'errors.forbidden',
  'bootstrap_required': 'errors.bootstrapRequired',
  'bootstrap_invalid': 'errors.bootstrapInvalid',
  'not_found': 'errors.notFound',
  'method_not_allowed': 'errors.invalidRequest',
  'payload_too_large': 'errors.invalidRequest',
  'unsupported_media_type': 'errors.invalidRequest',
  'name_taken': 'errors.nameTaken',
  'device_state_invalid': 'errors.deviceStateInvalid',
  'key_limit_reached': 'errors.conflict',
  'duplicate_key': 'errors.conflict',
  'conflict': 'errors.conflict',
  'headscale_conflict': 'errors.conflict',
  'challenge_used': 'errors.conflict',
  'idempotency_conflict': 'errors.conflict',
  'idempotency_in_progress': 'errors.idempotencyInProgress',
  'bootstrap_consumed': 'errors.bootstrapConsumed',
  'precondition_failed': 'errors.preconditionFailed',
  'validation_failed': 'errors.validationFailed',
  'rate_limited': 'errors.rateLimited',
  'stream_limit_reached': 'errors.rateLimited',
  'internal_error': 'errors.generic',
  'unavailable': 'errors.unavailable',
  'not_ready': 'errors.unavailable',
  'database_busy': 'errors.unavailable',
  'database_full': 'errors.unavailable',
  'headscale_unavailable': 'errors.headscaleUnavailable',
  'egress_unavailable': 'errors.egressUnavailable',
  'traffic_unavailable': 'errors.unavailable',
  'subscription_template_unavailable': 'errors.unavailable',
  'signing_unavailable': 'errors.unavailable',
  'restore_quarantined': 'errors.restoreQuarantined',
  'verifier_upgrade_failed': 'errors.verifierUpgradeFailed',
  'maintenance_in_progress': 'errors.maintenanceInProgress',
  'headscale_timeout': 'errors.headscaleUnavailable',
  'egress_timeout': 'errors.egressUnavailable',
  // Client-side codes frozen in contracts/protocol/errors.json and 09 §2.3.
  'bootstrap_fetch_failed': 'errors.bundleFetchFailed',
  'bundle_unavailable': 'errors.bundleUnavailable',
  'trust_anchor_mismatch': 'errors.trustAnchorMismatch',
  'host_key_mismatch': 'errors.hostKeyMismatch',
  'network_unreachable': 'errors.networkUnreachable',
  'fingerprint_mismatch': 'errors.fingerprintMismatch',
};

export function problemMessageKey(code: string): string {
  const key = CODE_MESSAGE_KEYS[code];
  return key !== undefined ? key : 'errors.unknown';
}

function isRecord(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asString(value: unknown, fallback: string): string {
  return typeof value === 'string' ? value : fallback;
}

export function problemFromCode(code: string, status: number, retryAfterS: number): ProblemDetails {
  return {
    type: 'urn:ownmesh:problem:' + code,
    code,
    status,
    title: code,
    detail: '',
    instance: '',
    requestId: '',
    retryable: status >= 500 || status === 429 || status === 412,
    retryAfterS,
    recovery: '',
    isProblemJson: false,
  };
}

export function parseProblem(status: number, bodyText: string, retryAfterHeader?: string): ProblemDetails {
  let retryAfterS = 0;
  if (retryAfterHeader !== undefined) {
    const parsed = Number(retryAfterHeader);
    if (Number.isFinite(parsed) && parsed > 0) {
      retryAfterS = Math.floor(parsed);
    }
  }
  let parsedBody: unknown = null;
  try {
    parsedBody = JSON.parse(bodyText);
  } catch (e) {
    parsedBody = null;
  }
  if (isRecord(parsedBody)) {
    const body = parsedBody as Record<string, unknown>;
    const code = asString(body.code, '');
    if (code.length > 0) {
      const type = asString(body.type, 'urn:ownmesh:problem:' + code);
      const numericRetry = typeof body.retry_after_s === 'number' ? body.retry_after_s as number : retryAfterS;
      return {
        type,
        code,
        // The HTTP status decides session invalidation, not an advisory JSON field.
        status,
        title: asString(body.title, code),
        detail: asString(body.detail, ''),
        instance: asString(body.instance, ''),
        requestId: asString(body.request_id, ''),
        retryable: body.retryable === true,
        retryAfterS: numericRetry > 0 ? Math.floor(numericRetry) : 0,
        recovery: asString(body.recovery, ''),
        isProblemJson: true,
      };
    }
  }
  // Non-JSON gateway/proxy error: keep status-derived machine code, never render prose.
  let fallback = 'internal_error';
  if (status === 401) {
    fallback = 'session_invalid';
  } else if (status === 403) {
    fallback = 'forbidden';
  } else if (status === 404) {
    fallback = 'not_found';
  } else if (status === 429) {
    fallback = 'rate_limited';
  } else if (status === 503) {
    fallback = 'unavailable';
  } else if (status === 400) {
    fallback = 'invalid_request';
  }
  return problemFromCode(fallback, status, retryAfterS);
}

export function parseValidationErrors(bodyText: string): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  try {
    const parsed: unknown = JSON.parse(bodyText);
    if (!isRecord(parsed)) {
      return issues;
    }
    const errors = (parsed as Record<string, unknown>).errors;
    if (!Array.isArray(errors)) {
      return issues;
    }
    for (let i = 0; i < errors.length; i++) {
      const item = errors[i];
      if (isRecord(item)) {
        const rec = item as Record<string, unknown>;
        issues.push({
          pointer: asString(rec.pointer, ''),
          code: asString(rec.code, ''),
          detail: asString(rec.detail, ''),
        });
      }
    }
  } catch (e) {
    // ignore malformed bodies: machine codes only
  }
  return issues;
}

export function dispatchProblem(problem: ProblemDetails, endpoint: ProblemEndpoint): ProblemDispatch {
  if (endpoint === 'step_up') {
    // With a valid existing session, step-up never returns 401 for bad credentials.
    if (problem.status === 401) {
      return 'session_expired';
    }
    if (problem.status === 429) {
      return 'rate_limited';
    }
    if (problem.code === 'step_up_failed' || problem.status === 403) {
      return 'step_up_inline_rate_limited';
    }
    if (problem.status === 503) {
      return 'retryable';
    }
    return 'fatal';
  }
  if (problem.status === 401) {
    return 'session_expired';
  }
  if (problem.status === 403 && problem.code === 'fresh_login_required') {
    return 'step_up_required';
  }
  if (problem.status === 409 && problem.code === 'device_state_invalid' && problem.recovery === 'reset-enrollment') {
    return 'reset_enrollment';
  }
  if (problem.status === 409 && problem.code === 'bootstrap_consumed') {
    return 'bootstrap_consumed';
  }
  if (endpoint === 'bootstrap_lookup' && problem.status === 404) {
    return 'bootstrap_unavailable';
  }
  if (problem.status === 503 && problem.code === 'restore_quarantined') {
    return 'restore_quarantined';
  }
  if (problem.status === 429) {
    return 'rate_limited';
  }
  if (problem.retryable) {
    return 'retryable';
  }
  return 'fatal';
}

// Only 401 means the session is gone. 403 step_up_failed / 429 never expire it.
export function isSessionInvalid(problem: ProblemDetails): boolean {
  return problem.status === 401;
}

export function isFreshRequired(problem: ProblemDetails): boolean {
  return problem.status === 403 && problem.code === 'fresh_login_required';
}

export function errorMessageKeyForProblem(problem: ProblemDetails, endpoint: ProblemEndpoint): string {
  if (endpoint === 'bootstrap_lookup' && problem.status === 404) {
    return 'errors.bundleUnavailable';
  }
  return problemMessageKey(problem.code);
}
