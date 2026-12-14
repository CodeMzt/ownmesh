import { describe, expect, it, vi } from 'vitest';
import { createApiClient, makeIdempotencyKey } from '@/api/client';
import { createApi } from '@/api/endpoints';
import { ApiError, errorDiagnostic, errorMessageKey, isAbortError, isApiError } from '@/api/errors';
import { createMockBackend } from '../fixtures/mockBackend';

const jsonResponse = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });

const problemResponse = (status: number, code: string, extra: Record<string, unknown> = {}, headers: Record<string, string> = {}) =>
  new Response(
    JSON.stringify({ type: `urn:ownmesh:problem:${code}`, title: `${code}-title`, status, detail: 'server secret detail', code, request_id: 'req_9', ...extra }),
    { status, headers: { 'content-type': 'application/problem+json', ...headers } },
  );

describe('API client 401 / step-up dispatch', () => {
  it('expires the session on 401 from a normal endpoint', async () => {
    const onSessionInvalid = vi.fn();
    const client = createApiClient({ fetchImpl: async () => problemResponse(401, 'session_invalid'), onSessionInvalid });
    await expect(client.request('/devices')).rejects.toMatchObject({ status: 401, code: 'session_invalid' });
    expect(onSessionInvalid).toHaveBeenCalledTimes(1);
    expect(onSessionInvalid.mock.calls[0][1]).toMatchObject({ method: 'GET', path: '/devices' });
  });

  it('expires the session on 401 session_invalid from step-up itself', async () => {
    const onSessionInvalid = vi.fn();
    const client = createApiClient({ fetchImpl: async () => problemResponse(401, 'session_invalid'), onSessionInvalid });
    await expect(client.request('/session/step-up', { method: 'POST', body: { password: 'x' } })).rejects.toMatchObject({ status: 401 });
    expect(onSessionInvalid).toHaveBeenCalledTimes(1);
  });

  it('never expires the session for login 401 invalid_credentials', async () => {
    const onSessionInvalid = vi.fn();
    const client = createApiClient({ fetchImpl: async () => problemResponse(401, 'invalid_credentials'), onSessionInvalid });
    const error = (await client.request('/session', { method: 'POST', body: { password: 'bad' }, auth: 'login' }).catch((e: unknown) => e)) as ApiError;
    expect(error).toBeInstanceOf(ApiError);
    expect(error.status).toBe(401);
    expect(error.code).toBe('invalid_credentials');
    expect(errorMessageKey(error)).toBe('errors.wrongPassword');
    expect(onSessionInvalid).not.toHaveBeenCalled();
  });

  it('keeps the session and the step-up context for 403 step_up_failed and 429 rate_limited', async () => {
    const onSessionInvalid = vi.fn();
    let response: Response = problemResponse(403, 'step_up_failed');
    const client = createApiClient({ fetchImpl: async () => response, onSessionInvalid });
    const failed = (await client.request('/session/step-up', { method: 'POST', body: { password: 'bad' } }).catch((e: unknown) => e)) as ApiError;
    expect(failed).toBeInstanceOf(ApiError);
    expect(failed.isStepUpRejected).toBe(true);
    expect(errorMessageKey(failed)).toBe('errors.stepUpFailed');
    expect(onSessionInvalid).not.toHaveBeenCalled();

    response = problemResponse(429, 'rate_limited', { retry_after_s: 12 }, { 'retry-after': '12' });
    const limited = (await client.request('/session/step-up', { method: 'POST', body: { password: 'x' } }).catch((e: unknown) => e)) as ApiError;
    expect(limited.status).toBe(429);
    expect(limited.retryAfterS).toBe(12);
    expect(limited.isStepUpRejected).toBe(true);
    expect(errorMessageKey(limited)).toBe('errors.rateLimited');
    expect(onSessionInvalid).not.toHaveBeenCalled();
  });

  it('does not expire the session for 403 fresh_login_required', async () => {
    const onSessionInvalid = vi.fn();
    const client = createApiClient({ fetchImpl: async () => problemResponse(403, 'fresh_login_required'), onSessionInvalid });
    const error = (await client.request('/devices/dev-1/actions', { method: 'POST', body: { action: 'disable' } }).catch((e: unknown) => e)) as ApiError;
    expect(error.isFreshLoginRequired).toBe(true);
    expect(errorMessageKey(error)).toBe('errors.freshLoginRequired');
    expect(onSessionInvalid).not.toHaveBeenCalled();
  });

  it('retries only the documented retry-after header fallback', async () => {
    const client = createApiClient({ fetchImpl: async () => problemResponse(429, 'rate_limited', {}, { 'retry-after': '7' }) });
    const error = (await client.request('/devices').catch((e: unknown) => e)) as ApiError;
    expect(error.retryAfterS).toBe(7);
  });
});

describe('API client problems, headers and transport', () => {
  it('neutralizes every 404 into a uniform not_found error without leaking server detail', async () => {
    const client = createApiClient({ fetchImpl: async () => problemResponse(404, 'bootstrap_consumed', { detail: 'bundle was consumed by dev-123' }) });
    const error = (await client.request('/bootstrap/abc').catch((e: unknown) => e)) as ApiError;
    expect(error.status).toBe(404);
    expect(error.code).toBe('not_found');
    expect(error.detail).toBe('');
    expect(error.message).toBe('not_found (404)');
    expect(errorMessageKey(error)).toBe('errors.notFoundUnavailable');
    expect(error.requestId).toBe('req_9');
    expect(errorDiagnostic(error)).toBe('not_found · 404 · req=req_9');
  });

  it('sends credentials same-origin, redirect error, CSRF on unsafe default requests and Idempotency-Key', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const client = createApiClient({
      getCsrfToken: () => 'csrf-123',
      fetchImpl: async (input, init) => {
        calls.push({ url: String(input), init: init ?? {} });
        return jsonResponse(200, { ok: true });
      },
    });
    await client.request('/devices', { method: 'POST', body: { name: 'a' }, idempotencyKey: 'idem-key-12345678' });
    await client.request('/devices');
    await client.request('/session', { method: 'POST', body: { password: 'p' }, auth: 'login' });
    const [post, get, login] = calls;
    expect(post.url).toBe('/api/v1/devices');
    expect(post.init.credentials).toBe('same-origin');
    expect(post.init.redirect).toBe('error');
    expect((post.init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-123');
    expect((post.init.headers as Record<string, string>)['Idempotency-Key']).toBe('idem-key-12345678');
    expect((post.init.headers as Record<string, string>)['Content-Type']).toBe('application/json');
    expect((get.init.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined();
    expect((login.init.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined();
  });

  it('builds query strings skipping empty values and encodes paths', async () => {
    const backend = createMockBackend({ authenticated: true });
    const api = createApi(createApiClient({ fetchImpl: backend.fetchImpl }));
    const history = await api.traffic.history({ range: '5m', source: 'all', device: undefined });
    expect(history.range).toBe('5m');
    const call = backend.state.calls.find((c) => c.path === '/api/v1/traffic');
    expect(call?.query.get('range')).toBe('5m');
    expect(call?.query.has('source')).toBe(false);
    expect(call?.query.has('device')).toBe(false);
  });

  it('maps timeouts and network failures to distinct client error codes', async () => {
    const onError = vi.fn();
    const abortingFetch = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    }) as unknown as typeof fetch;
    const client = createApiClient({ fetchImpl: abortingFetch, defaultTimeoutMs: 5, onError });
    const timeout = (await client.request('/overview').catch((e: unknown) => e)) as ApiError;
    expect(isApiError(timeout)).toBe(true);
    expect(timeout.kind).toBe('timeout');
    expect(errorMessageKey(timeout)).toBe('errors.timeout');
    expect(onError).toHaveBeenCalledTimes(1);

    const client2 = createApiClient({ fetchImpl: async () => Promise.reject(new TypeError('Failed to fetch')) });
    const network = (await client2.request('/overview').catch((e: unknown) => e)) as ApiError;
    expect(network.code).toBe('network_error');
    expect(errorMessageKey(network)).toBe('errors.networkUnreachable');
  });

  it('reports caller aborts as aborted without recording diagnostics', async () => {
    const onError = vi.fn();
    const client = createApiClient({
      onError,
      fetchImpl: (_input, init) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
        }),
    });
    const controller = new AbortController();
    const pending = client.request('/overview', { signal: controller.signal }).catch((e: unknown) => e as ApiError);
    controller.abort();
    const error = await pending;
    expect(isAbortError(error)).toBe(true);
    expect(onError).not.toHaveBeenCalled();
  });

  it('parses 204 responses as null and rejects malformed JSON without leaking raw errors', async () => {
    const client = createApiClient({
      fetchImpl: async (input) =>
        String(input).endsWith('/empty')
          ? new Response(null, { status: 204 })
          : new Response('<html>not json</html>', { status: 200, headers: { 'content-type': 'application/json' } }),
    });
    await expect(client.request('/empty', { method: 'DELETE' })).resolves.toBeNull();
    const bad = (await client.request('/bad').catch((e: unknown) => e)) as ApiError;
    expect(bad.code).toBe('invalid_response');
    expect(errorMessageKey(bad)).toBe('errors.unavailable');
  });

  it('uses credentials omit for portal bootstrap lookups', async () => {
    const calls: RequestInit[] = [];
    const client = createApiClient({
      fetchImpl: async (_input, init) => {
        calls.push(init ?? {});
        return problemResponse(404, 'not_found');
      },
    });
    await client.request('https://mesh.example.test/api/v1/bootstrap/' + 'a'.repeat(32), { auth: 'portal', absoluteUrl: 'https://mesh.example.test/api/v1/bootstrap/' + 'a'.repeat(32) }).catch(() => undefined);
    expect(calls[0].credentials).toBe('omit');
  });

  it('generates URL-safe idempotency keys (8–128 chars, unique)', () => {
    const a = makeIdempotencyKey();
    const b = makeIdempotencyKey();
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]{8,128}$/);
  });
});
