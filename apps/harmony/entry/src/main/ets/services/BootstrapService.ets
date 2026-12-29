// SPDX-License-Identifier: GPL-3.0-or-later
// Public portal fetches (docs/design/09 §2.3):
//  - GET <s>/api/v1/bootstrap/<b> is the ONLY request made from a locator, and only
//    after the explicit "Fetch bundle" confirmation. No cookie, no Authorization,
//    no token, no body, redirects/proxies disabled, strict 8 KiB response cap.
//  - A uniform 404 maps to `bundle_unavailable` (never distinguishes expired, used,
//    replaced, disabled, or revoked).
//  - Portal /sub/{token} fetches send X-OwnMesh-Bootstrap only for the first
//    fetch that consumes the bundle; later refreshes use the durable token alone.
// These fetches must run on the protected physical-network socket; the transport
// layer disables proxies/redirects and the VPN routing contract keeps the portal
// reachable outside candidate/current tunnels when the VPN controller is linked.

import { httpRequest, HttpRequestSpec, HttpResult } from './HttpTransport';
import { VpnAttempt } from '../core/vpnAttempt';
import { utf8ByteLength } from '../core/sha256';
import { parseProblem } from '../core/problem';
import { MAX_BUNDLE_BYTES } from '../core/bundleRules';
import { PROFILE_MAX_BYTES } from '../core/mobileProfile';

export interface BootstrapFetchResult {
  ok: boolean;
  rawJson: string;
  code: string;
  reason: string;
  status: number;
}

export interface ProfileFetchResult {
  ok: boolean;
  failedBeforeConnect?: boolean;
  notModified: boolean;
  status: number;
  rawJson: string;
  etag: string;
  code: string;
}

const TIMEOUT_MS: number = 15000;

function contentTypeIsJson(contentType: string): boolean {
  const lowered = contentType.toLowerCase();
  return lowered.indexOf('application/json') >= 0 || lowered.indexOf('+json') >= 0;
}

export async function fetchBootstrapBundle(portalOrigin: string, bootstrapId: string): Promise<BootstrapFetchResult> {
  const headers: Record<string, string> = {};
  headers['Accept'] = 'application/json';
  // Deliberately no Cookie, no Authorization, no X-OwnMesh-Bootstrap, and no body.
  const spec: HttpRequestSpec = {
    method: 'GET',
    url: portalOrigin + '/api/v1/bootstrap/' + bootstrapId,
    headers: headers,
    body: '',
    hasBody: false,
    maxBytes: MAX_BUNDLE_BYTES,
    timeoutMs: TIMEOUT_MS,
    allowRedirects: false,
    useProxy: false,
  };
  const result: HttpResult = await httpRequest(spec);
  if (!result.ok) {
    return { ok: false, rawJson: '', code: 'bootstrap_fetch_failed', reason: result.errorCode, status: 0 };
  }
  if (result.status === 404) {
    // Uniform 404 for unknown/expired/consumed/superseded/erased/disabled/revoked.
    return { ok: false, rawJson: '', code: 'bootstrap_fetch_failed', reason: 'unavailable', status: 404 };
  }
  if (result.status !== 200) {
    return { ok: false, rawJson: '', code: 'bootstrap_fetch_failed', reason: 'http_' + result.status.toString(), status: result.status };
  }
  if (!contentTypeIsJson(result.contentType)) {
    return { ok: false, rawJson: '', code: 'bootstrap_fetch_failed', reason: 'invalid_content_type', status: 200 };
  }
  if (utf8ByteLength(result.body) > MAX_BUNDLE_BYTES) {
    return { ok: false, rawJson: '', code: 'bootstrap_fetch_failed', reason: 'too_large', status: 200 };
  }
  return { ok: true, rawJson: result.body, code: 'ok', reason: '', status: 200 };
}

export async function fetchPortalProfile(subscriptionUrl: string, bootstrapId: string, etag: string,
  attempt?: VpnAttempt): Promise<ProfileFetchResult> {
  const headers: Record<string, string> = {};
  headers['Accept'] = 'application/json';
  // /sub uses a quoted, unpadded base64url SHA-256 of the exact response bytes.
  const strongTag = /^"[A-Za-z0-9_-]{43}"$/;
  const condition = bootstrapId.length === 0 && strongTag.test(etag) ? etag : '';
  if (bootstrapId.length > 0) {
    headers['X-OwnMesh-Bootstrap'] = bootstrapId;
  } else if (condition.length > 0) {
    headers['If-None-Match'] = condition;
  }
  const spec: HttpRequestSpec = {
    method: 'GET',
    url: subscriptionUrl,
    headers: headers,
    body: '',
    hasBody: false,
    maxBytes: PROFILE_MAX_BYTES,
    readEtag: true,
    timeoutMs: TIMEOUT_MS,
    allowRedirects: false,
    useProxy: false,
  };
  // Only a foreground, already-paired mesh resume supplies this predicate.
  // Share one retry budget for DNS, connect and silent reads. Never replay bootstrap or HTTP responses.
  const resume = bootstrapId.length === 0 && attempt?.keepWaiting?.() === true;
  const deadline = Date.now() + TIMEOUT_MS;
  let result = resume ? await httpRequest(spec, attempt, TIMEOUT_MS, TIMEOUT_MS / 2) :
    await httpRequest(spec, attempt);
  const preconnectFailed = result.networkCode === 2300006 || result.networkCode === 2300007;
  if (resume && (preconnectFailed || result.errorCode === 'timeout') && result.headersReceived === false &&
    attempt && !attempt.cancelled && attempt.keepWaiting?.()) {
    const remaining = deadline - Date.now();
    if (remaining > 0) {
      // A new HTTP request can otherwise reuse the same stalled TCP connection.
      spec.freshConnection = true;
      result = await httpRequest(spec, attempt, remaining);
    }
  }
  if (!result.ok) {
    const code = attempt && result.errorCode === 'timeout' ? 'timeout' : 'network_unreachable';
    return { ok: false, notModified: false, status: 0, rawJson: '', etag: '', code: code,
      failedBeforeConnect: bootstrapId.length > 0 && preconnectFailed && result.headersReceived === false };
  }
  if (result.status === 304) {
    if (condition.length === 0 || result.etag !== condition) {
      return { ok: false, notModified: false, status: 304, rawJson: '', etag: '', code: 'profile_invalid' };
    }
    return { ok: true, notModified: true, status: 304, rawJson: '', etag: condition, code: 'not_modified' };
  }
  if (result.status === 200) {
    if (result.contentType.split(';')[0].trim().toLowerCase() !== 'application/json' ||
      result.body.length === 0 || utf8ByteLength(result.body) > PROFILE_MAX_BYTES) {
      return { ok: false, notModified: false, status: 200, rawJson: '', etag: '', code: 'profile_invalid' };
    }
    const received = result.etag ?? '';
    return { ok: true, notModified: false, status: 200, rawJson: result.body,
      etag: strongTag.test(received) ? received : '', code: 'ok' };
  }
  if (result.status === 404) {
    // Disabled/revoked/unknown token: stop polling and require a new bundle.
    return { ok: false, notModified: false, status: 404, rawJson: '', etag: '', code: 'device_disabled' };
  }
  const problem = parseProblem(result.status, result.body, result.retryAfter);
  if (result.status === 409 && problem.code === 'bootstrap_consumed') {
    return { ok: false, notModified: false, status: 409, rawJson: '', etag: '', code: 'bootstrap_consumed' };
  }
  if (result.status === 403) {
    return { ok: false, notModified: false, status: 403, rawJson: '', etag: '', code: problem.code };
  }
  return { ok: false, notModified: false, status: result.status, rawJson: '', etag: '', code: problem.code };
}
