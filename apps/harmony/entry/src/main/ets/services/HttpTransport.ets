// SPDX-License-Identifier: GPL-3.0-or-later
// HTTPS transport wrapper around @kit.NetworkKit http with explicit security
// options: redirects and proxies disabled for bootstrap/profile fetches, response
// size caps, no implicit cookie jar (cookies are captured and held in memory by
// SessionStore), and system TLS verification. Failures return machine codes, never
// raw pages.

import { http } from '@kit.NetworkKit';
import { BusinessError, deviceInfo } from '@kit.BasicServicesKit';
import { VpnAttempt } from '../core/vpnAttempt';
import { adminSessionCookie, headerValueIgnoreCase, isReplayedHeader } from '../core/httpHeaders';

export interface HttpRequestSpec {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string;
  hasBody: boolean;
  maxBytes: number;
  timeoutMs: number;
  allowRedirects: boolean;
  useProxy: boolean;
  freshConnection?: boolean;
  readEtag?: boolean;
}

export interface HttpResult {
  ok: boolean;
  status: number;
  body: string;
  contentType: string;
  cookies: string;
  retryAfter: string;
  replayed: boolean;
  errorCode: string;
  networkCode?: number;
  headersReceived?: boolean;
  etag?: string;
}

// Returns null for unsupported methods (including PATCH, whose RequestMethod
// enum value requires API 26.0.0 while compatibleSdkVersion is 6.1.1(24), and
// which no HarmonyOS caller currently sends).
function methodOf(method: string): http.RequestMethod | null {
  const upper = method.toUpperCase();
  if (upper === 'GET') {
    return http.RequestMethod.GET;
  }
  if (upper === 'POST') {
    return http.RequestMethod.POST;
  }
  if (upper === 'PUT') {
    return http.RequestMethod.PUT;
  }
  if (upper === 'DELETE') {
    return http.RequestMethod.DELETE;
  }
  if (upper === 'HEAD') {
    return http.RequestMethod.HEAD;
  }
  return null;
}

// A validator must be a single value even when NetworkKit returns an array.
function singleEtag(header: Object): string {
  if (!header) return '';
  const names = Object.keys(header).filter((name: string) => name.toLowerCase() === 'etag');
  if (names.length !== 1) return '';
  const value = (header as Record<string, Object>)[names[0]];
  if (typeof value === 'string') return value as string;
  if (!Array.isArray(value)) return '';
  const values = value as Object[];
  return values.length === 1 && typeof values[0] === 'string' ? values[0] as string : '';
}

export async function httpRequest(spec: HttpRequestSpec, attempt?: VpnAttempt, wallTimeoutMs: number = 0,
  firstHeadersMs: number = 0): Promise<HttpResult> {
  const method: http.RequestMethod | null = methodOf(spec.method);
  if (method === null) {
    // Fail closed rather than silently rewriting PATCH/unknown methods to GET.
    return { ok: false, status: 0, body: '', contentType: '', cookies: '', retryAfter: '', replayed: false, errorCode: 'unsupported_method' };
  }
  const client: http.HttpRequest = http.createHttp();
  let headersReceived = false;
  try {
    const options: http.HttpRequestOptions = {
      method: method,
      header: spec.headers,
      expectDataType: http.HttpDataType.STRING,
      usingCache: false,
      usingProxy: spec.useProxy,
      connectTimeout: spec.timeoutMs,
      readTimeout: spec.timeoutMs,
      maxLimit: spec.maxBytes + 1,
      maxRedirects: spec.allowRedirects ? 20 : 0,
    };
    if (spec.freshConnection && deviceInfo.sdkApiVersion >= 26) {
      options.reuseConnections = false;
    }
    if (spec.hasBody) {
      options.extraData = spec.body;
    }
    if (attempt && wallTimeoutMs > 0) {
      // Distinguish stalled reads from attempts that never saw response headers.
      client.on('headersReceive', () => { headersReceived = true; });
    }
    const deadline = Date.now() + wallTimeoutMs;
    const read = client.request(spec.url, options);
    let response = attempt ? await attempt.wait(read, firstHeadersMs || wallTimeoutMs) : await read;
    if (response === null && attempt && firstHeadersMs > 0 && headersReceived && !attempt.cancelled) {
      // Progress before the first checkpoint keeps this same response and its
      // original deadline. Never replay a request that returned headers.
      const remaining = deadline - Date.now();
      if (remaining > 0) response = await attempt.wait(read, remaining);
    }
    if (response === null) {
      return { ok: false, status: 0, body: '', contentType: '', cookies: '', retryAfter: '', replayed: false,
        headersReceived: headersReceived, errorCode: attempt?.cancelled ? 'cancelled' : 'timeout' };
    }
    const status: number = response.responseCode as number;
    let body = '';
    if (typeof response.result === 'string') {
      body = response.result as string;
    }
    return {
      ok: true,
      headersReceived: true,
      status: status,
      body: body,
      etag: spec.readEtag ? singleEtag(response.header) : '',
      contentType: headerValueIgnoreCase(response.header, 'content-type'),
      cookies: adminSessionCookie(response.header, response.cookies),
      retryAfter: headerValueIgnoreCase(response.header, 'retry-after'),
      replayed: isReplayedHeader(response.header),
      errorCode: '',
    };
  } catch (e) {
    const err = e as BusinessError;
    let code = 'network_unreachable';
    if (err !== undefined && err !== null) {
      if (err.code === 2300047) {
        code = 'redirect_blocked';
      } else if (err.code === 2300060 || err.code === 2300066 || err.code === 2300077) {
        code = 'tls_verification_failed';
      } else if (err.code === 2300028) {
        code = 'timeout';
      } else if (err.code === 2300052) {
        code = 'empty_response';
      } else if (err.code !== undefined && err.code !== 0) {
        code = 'network_unreachable';
      }
    }
    // Preserve the SDK code for retry decisions, never the raw exception or URL.
    return { ok: false, status: 0, body: '', contentType: '', cookies: '', retryAfter: '', replayed: false,
      errorCode: code, networkCode: err?.code, headersReceived: headersReceived };
  } finally {
    client.destroy();
  }
}
