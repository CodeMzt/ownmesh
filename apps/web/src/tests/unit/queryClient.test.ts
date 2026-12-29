import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { createQueryClient, serializeQueryKey, shouldRetryQuery, useQuery, type UseQueryOptions } from '@/api/queryClient';

afterEach(() => {
  vi.useRealTimers();
});

describe('shouldRetryQuery (08 §4.2 retry policy)', () => {
  it('retries network/timeout/5xx/retryable-409 up to two times and never 4xx or aborts', () => {
    const err = (status: number, code: string, kind: 'http' | 'network' | 'timeout' | 'aborted' = 'http', retryable = false) =>
      new ApiError({ status, code, kind, retryable });
    expect(shouldRetryQuery(0, err(0, 'network_error', 'network'))).toBe(true);
    expect(shouldRetryQuery(1, err(0, 'timeout', 'timeout'))).toBe(true);
    expect(shouldRetryQuery(2, err(0, 'network_error', 'network'))).toBe(false);
    expect(shouldRetryQuery(0, err(503, 'unavailable'))).toBe(true);
    expect(shouldRetryQuery(0, err(503, 'restore_quarantined'))).toBe(false);
    expect(shouldRetryQuery(0, err(409, 'idempotency_in_progress', 'http', true))).toBe(true);
    expect(shouldRetryQuery(0, err(404, 'not_found'))).toBe(false);
    expect(shouldRetryQuery(0, err(403, 'fresh_login_required'))).toBe(false);
    expect(shouldRetryQuery(0, err(0, 'aborted', 'aborted'))).toBe(false);
    expect(shouldRetryQuery(0, new Error('plain'))).toBe(false);
  });
});

describe('QueryClient core', () => {
  it('pauses shared polls in the background and reads once on return before restarting the clock', async () => {
    vi.useFakeTimers();
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
    const show = (visible: boolean) => {
      hidden.mockReturnValue(!visible);
      document.dispatchEvent(new Event('visibilitychange'));
    };
    const client = createQueryClient();
    const key = ['overview'];
    const id = serializeQueryKey(key);
    const queryFn = vi.fn(async () => 'current');
    client.snapshotOf(key);
    const observe = () => {
      const leave = client.subscribe(id, () => undefined);
      client.activate(id, () => ({ queryFn, staleTime: 15000, retry: shouldRetryQuery }), {
        queryKey: key, refetchInterval: 30000,
      });
      return leave;
    };
    const toolbar = observe();
    const page = observe();
    await vi.advanceTimersByTimeAsync(1000);
    show(false);
    await vi.advanceTimersByTimeAsync(88000);
    expect(queryFn).toHaveBeenCalledOnce();
    expect(client.snapshotOf(key).data).toBe('current');
    page();
    show(true);
    await vi.advanceTimersByTimeAsync(1000);
    expect(queryFn).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(29000);
    expect(queryFn).toHaveBeenCalledTimes(3);
    toolbar();
    show(false);
    show(true);
    expect(queryFn).toHaveBeenCalledTimes(3);
  });

  it('dedupes concurrent fetches, caches fresh data, and refetches on invalidation', async () => {
    const qc = createQueryClient();
    const key = ['overview'];
    const keyStr = serializeQueryKey(key);
    let resolveFn: ((v: string) => void) | null = null;
    const queryFn = vi.fn(() => new Promise<string>((resolve) => { resolveFn = resolve; }));
    qc.snapshotOf(key);
    const listener = vi.fn();
    const unsub = qc.subscribe(keyStr, listener);
    qc.activate(keyStr, () => ({ queryFn, staleTime: 10_000, retry: () => false }), { queryKey: key, enabled: true, staleTime: 10_000 });
    expect(queryFn).toHaveBeenCalledTimes(1);
    // Concurrent refetch joins the in-flight request.
    const p1 = qc.refetch(keyStr);
    const p2 = qc.refetch(keyStr);
    expect(queryFn).toHaveBeenCalledTimes(1);
    expect(qc.snapshotOf(key)).toMatchObject({ isFetching: true, status: 'pending' });
    resolveFn!('v1');
    await Promise.all([p1, p2]);
    expect(qc.snapshotOf(key)).toMatchObject({ data: 'v1', status: 'success', isFetching: false, error: null });
    // Re-activating within staleTime does not refetch.
    qc.activate(keyStr, () => ({ queryFn, staleTime: 10_000, retry: () => false }), { queryKey: key, enabled: true, staleTime: 10_000 });
    expect(queryFn).toHaveBeenCalledTimes(1);
    // Invalidation refetches active observers.
    qc.invalidateQueries({ queryKey: ['overview'] });
    expect(queryFn).toHaveBeenCalledTimes(2);
    resolveFn!('v2');
    await vi.waitFor(() => expect(qc.snapshotOf(key).data).toBe('v2'));
    expect(listener).toHaveBeenCalled();
    unsub();
  });

  it('resumes failed network reads without retrying rate-limited or successful queries', async () => {
    const client = createQueryClient();
    const read = (error: ApiError) => {
      const key = [error.code];
      const id = serializeQueryKey(key);
      const queryFn = vi.fn(async () => 'ok').mockRejectedValueOnce(error);
      client.snapshotOf(key);
      const leave = client.subscribe(id, () => undefined);
      client.activate(id, () => ({ queryFn, staleTime: 30000, retry: () => !!error.status }), { queryKey: key });
      return { queryFn, leave };
    };
    const timeout = read(new ApiError({ status: 0, code: 'timeout', kind: 'timeout' }));
    const limited = read(new ApiError({ status: 429, code: 'rate_limited', retryAfterS: 60 }));
    const busy = read(new ApiError({ status: 503, code: 'busy', retryAfterS: 10 }));
    await waitFor(() => expect(client.snapshotOf(['busy']).status).toBe('error'));
    client.resumeNetwork();
    await waitFor(() => expect(client.snapshotOf(['timeout']).data).toBe('ok'));
    client.resumeNetwork();
    expect(timeout.queryFn).toHaveBeenCalledTimes(2);
    expect(limited.queryFn).toHaveBeenCalledOnce();
    expect(busy.queryFn).toHaveBeenCalledOnce();
    for (const item of [timeout, limited, busy]) item.leave();
  });

  it('coalesces invalidations behind Retry-After even when one predates the response', async () => {
    vi.useFakeTimers();
    const client = createQueryClient();
    const key = ['access'];
    const id = serializeQueryKey(key);
    const queryFn = vi.fn(async () => 'current')
      .mockRejectedValueOnce(new ApiError({ status: 503, code: 'busy', retryAfterS: 5 }));
    client.snapshotOf(key);
    const leave = client.subscribe(id, () => undefined);
    client.activate(id, () => ({ queryFn, staleTime: 30000, retry: shouldRetryQuery }), { queryKey: key });
    client.invalidateQueries();
    await vi.advanceTimersByTimeAsync(1000);
    client.invalidateQueries();
    client.resumeNetwork();
    await vi.advanceTimersByTimeAsync(3999);
    expect(queryFn).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(1);
    expect(queryFn).toHaveBeenCalledTimes(2);
    expect(client.snapshotOf(key).data).toBe('current');
    leave();
  });

  it('coalesces invalidations during a read without publishing its obsolete result', async () => {
    const qc = createQueryClient();
    const key = ['access'];
    const id = serializeQueryKey(key);
    const queryFn = vi.fn().mockResolvedValueOnce('old').mockResolvedValueOnce('saved');
    const seen: unknown[] = [];
    qc.snapshotOf(key);
    const leave = qc.subscribe(id, () => seen.push(qc.snapshotOf(key).data));
    qc.activate(id, () => ({ queryFn, staleTime: 30_000, retry: shouldRetryQuery }), { queryKey: key });
    const pending = qc.refetch(id);
    qc.invalidateQueries({ queryKey: key });
    qc.invalidateQueries({ queryKey: key });
    await pending;
    expect(queryFn).toHaveBeenCalledTimes(2);
    expect(seen).not.toContain('old');
    expect(qc.snapshotOf(key)).toMatchObject({ data: 'saved', isFetching: false });

    // A failed follow-up must settle, retaining the last confirmed value.
    queryFn.mockResolvedValueOnce('obsolete').mockRejectedValueOnce(new Error('failed'));
    const failed = qc.refetch(id);
    qc.invalidateQueries({ queryKey: key });
    await failed;
    expect(queryFn).toHaveBeenCalledTimes(4);
    expect(qc.snapshotOf(key)).toMatchObject({ status: 'error', data: 'saved', isFetching: false });
    leave();
  });

  it.each(['leave', 'logout'])('discards pending invalidations on %s', async (reason) => {
    const qc = createQueryClient();
    const key = ['access'];
    const id = serializeQueryKey(key);
    const queryFn = vi.fn(async () => 'old');
    qc.snapshotOf(key);
    const leave = qc.subscribe(id, () => undefined);
    qc.activate(id, () => ({ queryFn, staleTime: 30_000, retry: shouldRetryQuery }), { queryKey: key });
    const pending = qc.refetch(id);
    qc.invalidateQueries();
    if (reason === 'logout') qc.clear();
    else leave();
    await pending;
    expect(queryFn).toHaveBeenCalledTimes(1);
    expect(qc.snapshotOf(key)).toMatchObject({ data: undefined, isFetching: false });
    if (reason === 'logout') leave();
  });

  it('retries retryable errors with backoff and clears everything on clear()', async () => {
    vi.useFakeTimers();
    const qc = createQueryClient();
    const key = ['devices'];
    const keyStr = serializeQueryKey(key);
    const queryFn = vi
      .fn()
      .mockRejectedValueOnce(new ApiError({ status: 0, code: 'network_error', kind: 'network' }))
      .mockRejectedValueOnce(new ApiError({ status: 0, code: 'network_error', kind: 'network' }))
      .mockResolvedValueOnce({ devices: [] });
    qc.snapshotOf(key);
    const unsub = qc.subscribe(keyStr, () => undefined);
    qc.activate(keyStr, () => ({ queryFn, staleTime: 10_000, retry: shouldRetryQuery }), { queryKey: key, enabled: true, staleTime: 10_000 });
    await vi.advanceTimersByTimeAsync(0);
    expect(queryFn).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1200);
    expect(queryFn).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(2400);
    await vi.advanceTimersByTimeAsync(0);
    expect(queryFn).toHaveBeenCalledTimes(3);
    expect(qc.snapshotOf(key)).toMatchObject({ status: 'success', data: { devices: [] } });

    // 404 is never retried and surfaces as an error while keeping the last data.
    const notFound = vi.fn().mockRejectedValue(new ApiError({ status: 404, code: 'not_found' }));
    qc.activate(keyStr, () => ({ queryFn: notFound, staleTime: 10_000, retry: shouldRetryQuery }), { queryKey: key, enabled: true, staleTime: 10_000 });
    await qc.refetch(keyStr);
    await vi.advanceTimersByTimeAsync(5000);
    expect(notFound).toHaveBeenCalledTimes(1);
    expect(qc.snapshotOf(key)).toMatchObject({ status: 'error', data: { devices: [] } });
    expect((qc.snapshotOf(key).error as ApiError).code).toBe('not_found');

    qc.clear();
    expect(qc.snapshotOf(key)).toMatchObject({ data: undefined, status: 'idle', isFetching: false, error: null });
    unsub();
  });

  it('skips fetching while disabled', async () => {
    const qc = createQueryClient();
    const key = ['sessions'];
    const queryFn = vi.fn(async () => 'ok');
    qc.snapshotOf(key);
    const unsub = qc.subscribe(serializeQueryKey(key), () => undefined);
    qc.activate(serializeQueryKey(key), () => ({ queryFn, staleTime: 0, retry: () => false }), { queryKey: key, enabled: false });
    expect(queryFn).not.toHaveBeenCalled();
    qc.invalidateQueries({ queryKey: ['sessions'] });
    expect(queryFn).not.toHaveBeenCalled();
    unsub();
  });

  it('reopens a route immediately while the abandoned GET is backing off', async () => {
    vi.useFakeTimers();
    const qc = createQueryClient();
    const key = ['access'];
    const keyStr = serializeQueryKey(key);
    const queryFn = vi.fn().mockRejectedValueOnce(new ApiError({ status: 0, code: 'timeout', kind: 'timeout' }))
      .mockResolvedValueOnce('updated');
    const open = () => {
      const unsub = qc.subscribe(keyStr, () => undefined);
      qc.activate(keyStr, () => ({ queryFn, staleTime: 30_000, retry: shouldRetryQuery }), { queryKey: key });
      return unsub;
    };
    qc.snapshotOf(key);
    const leave = open();
    await vi.advanceTimersByTimeAsync(1);
    leave();
    const leaveAgain = open();
    await vi.advanceTimersByTimeAsync(1);
    expect(qc.snapshotOf(key)).toMatchObject({ data: 'updated', isFetching: false, status: 'success' });
    await vi.advanceTimersByTimeAsync(5000);
    expect(queryFn).toHaveBeenCalledTimes(2);
    expect(qc.snapshotOf(key).status).toBe('success');
    leaveAgain();
  });
});

describe('useQuery hook', () => {
  it('keeps toolbar refresh live when the drawer sharing its data closes', async () => {
    const client = createQueryClient();
    const queryFn = vi.fn(async () => 'ready');
    const options = { queryKey: ['overview'], queryFn, staleTime: 60_000 };
    const toolbar = renderHook(() => useQuery(client, options));
    await waitFor(() => expect(toolbar.result.current.data).toBe('ready'));
    const drawer = renderHook((enabled) => useQuery(client, { ...options, enabled }), { initialProps: true });
    drawer.rerender(false);
    await act(() => toolbar.result.current.refetch());
    expect(queryFn).toHaveBeenCalledTimes(2);
    toolbar.unmount();
    client.invalidateQueries();
    expect(queryFn).toHaveBeenCalledTimes(2);
    drawer.unmount();
  });

  it('loads, caches, keeps previous data across key changes and resets on clear', async () => {
    const qc = createQueryClient();
    const fnA = vi.fn(async () => 'alpha');
    let resolveB: ((v: string) => void) | null = null;
    const fnB = vi.fn(() => new Promise<string>((resolve) => { resolveB = resolve; }));
    const opts = (key: string, queryFn: () => Promise<string>, placeholder = false): UseQueryOptions<string> => ({
      queryKey: ['hook', key],
      queryFn,
      retry: () => false,
      staleTime: 60_000,
      placeholderData: placeholder ? 'keepPrevious' : undefined,
    });
    const { result, rerender } = renderHook(({ o }: { o: UseQueryOptions<string> }) => useQuery(qc, o), { initialProps: { o: opts('a', fnA) } });
    expect(result.current.isLoading).toBe(true);
    await waitFor(() => expect(result.current.data).toBe('alpha'));
    expect(fnA).toHaveBeenCalledTimes(1);
    expect(result.current.isLoading).toBe(false);

    // Same key → cached, no refetch.
    rerender({ o: opts('a', fnA) });
    await waitFor(() => expect(fnA).toHaveBeenCalledTimes(1));

    // Range/key change with keepPrevious: previous data stays visible until the new data arrives.
    rerender({ o: opts('b', fnB, true) });
    await waitFor(() => expect(fnB).toHaveBeenCalledTimes(1));
    expect(result.current.data).toBe('alpha');
    expect(result.current.isPlaceholderData).toBe(true);
    await act(async () => {
      resolveB!('beta');
    });
    await waitFor(() => expect(result.current.data).toBe('beta'));
    expect(result.current.isPlaceholderData).toBe(false);

    rerender({ o: opts('b', fnB, false) });
    act(() => {
      qc.clear();
    });
    expect(result.current.data).toBeUndefined();
  });

  it('surfaces errors and supports manual refetch', async () => {
    const qc = createQueryClient();
    const queryFn = vi
      .fn()
      .mockRejectedValueOnce(new ApiError({ status: 404, code: 'not_found' }))
      .mockResolvedValueOnce({ ok: true });
    const { result } = renderHook(() =>
      useQuery(qc, { queryKey: ['hook', 'err'], queryFn, retry: () => false, staleTime: 10_000 }),
    );
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(result.current.isLoading).toBe(false);
    expect(result.current.data).toBeUndefined();
    await act(async () => {
      await result.current.refetch();
    });
    await waitFor(() => expect(result.current.data).toEqual({ ok: true }));
    expect(result.current.isError).toBe(false);
  });
});
