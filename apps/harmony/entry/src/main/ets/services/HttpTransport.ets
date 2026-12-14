// SPDX-License-Identifier: GPL-3.0-or-later
// HTTPS transport wrapper around @kit.NetworkKit http with explicit security
// options: redirects and proxies disabled for bootstrap/profile fetches, response
// size caps, no implicit cookie jar (cookies are captured and held in memory by
// SessionStore), and system TLS verification. Failures return machine codes, never
// raw pages.

import { http } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';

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
  errorCode: string;
}

function methodOf(method: string): http.RequestMethod {
  const upper = method.toUpperCase();
  if (upper === 'POST') {
    return http.RequestMethod.POST;
  }
  if (upper === 'PUT') {
    return http.RequestMethod.PUT;
  }
  if (upper === 'DELETE') {
    return http.RequestMethod.DELETE;
  }
  if (upper === 'PATCH') {
    return http.RequestMethod.PATCH;
  }
  if (upper === 'HEAD') {
    return http.RequestMethod.HEAD;
  }
  return http.RequestMethod.GET;
}

function headerValue(header: Object, name: string): string {
  try {
    const map = header as Record<string, Object>;
    const lowered = name.toLowerCase();
    const value: Object = map[lowered];
    if (typeof value === 'string') {
      return value as string;
    }
    const upper: Object = map[name];
    if (typeof upper === 'string') {
      return upper as string;
    }
    return '';
  } catch (e) {
    return '';
  }
}

export async function httpRequest(spec: HttpRequestSpec): Promise<HttpResult> {
  const client: http.HttpRequest = http.createHttp();
  try {
    const options: http.HttpRequestOptions = {
      method: methodOf(spec.method),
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
      contentType: headerValue(response.header, 'content-type'),
      cookies: response.cookies !== undefined && response.cookies !== null ? response.cookies : '',
      retryAfter: headerValue(response.header, 'retry-after'),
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
    return { ok: false, status: 0, body: '', contentType: '', cookies: '', retryAfter: '', errorCode: code };
  } finally {
    client.destroy();
  }
}
