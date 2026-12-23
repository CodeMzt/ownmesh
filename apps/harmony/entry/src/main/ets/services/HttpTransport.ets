// SPDX-License-Identifier: GPL-3.0-or-later
// HTTPS transport wrapper around @kit.NetworkKit http with explicit security
// options: redirects and proxies disabled for bootstrap/profile fetches, response
// size caps, no implicit cookie jar (cookies are captured and held in memory by
// SessionStore), and system TLS verification. Failures return machine codes, never
// raw pages.

import { http } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { headerValueIgnoreCase, isReplayedHeader } from '../core/httpHeaders';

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

export async function httpRequest(spec: HttpRequestSpec): Promise<HttpResult> {
  const method: http.RequestMethod | null = methodOf(spec.method);
  if (method === null) {
    // Fail closed rather than silently rewriting PATCH/unknown methods to GET.
    return { ok: false, status: 0, body: '', contentType: '', cookies: '', retryAfter: '', replayed: false, errorCode: 'unsupported_method' };
  }
  const client: http.HttpRequest = http.createHttp();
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
    if (spec.hasBody) {
      options.extraData = spec.body;
    }
    const response: http.HttpResponse = await client.request(spec.url, options);
    const status: number = response.responseCode as number;
    let body = '';
    if (typeof response.result === 'string') {
      body = response.result as string;
    }
    return {
      ok: true,
      status: status,
      body: body,
      contentType: headerValueIgnoreCase(response.header, 'content-type'),
      cookies: response.cookies !== undefined && response.cookies !== null ? response.cookies : '',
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
    return { ok: false, status: 0, body: '', contentType: '', cookies: '', retryAfter: '', replayed: false, errorCode: code };
  } finally {
    client.destroy();
  }
}
