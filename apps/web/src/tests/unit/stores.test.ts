import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { createThemeStore, resolveTheme, THEME_STORAGE_KEY } from '@/stores/theme';
import { createToastStore } from '@/stores/toasts';
import { createLiveTrafficStore } from '@/stores/liveTraffic';
import { redactRoute } from '@/stores/diagnostics';
import { createAuthStore } from '@/stores/auth';
import type { SseEvent } from '@/api/sse';
import type { TrafficLive } from '@/api/types';

const live = (up: number | null, down: number | null, stale = false): TrafficLive => ({
  range: 'live',
  generatedAt: '2026-02-01T10:00:00Z',
  stale,
  uploadBps: up,
  downloadBps: down,
  at: '2026-02-01T10:00:00Z',
  raw: {},
});

afterEach(() => {
  vi.useRealTimers();
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
});

describe('theme store', () => {
  it('follows other tabs after a remount and stops when unused', () => {
    const store = createThemeStore('light');
    const observe = vi.fn();
    store.subscribe(observe)();
    const stop = store.subscribe(observe);
    const change = (newValue: string | null) => window.dispatchEvent(
      new StorageEvent('storage', { key: THEME_STORAGE_KEY, newValue }),
    );
    change('dark');
    expect(store.getState().resolved).toBe('dark');
    expect(observe).toHaveBeenCalledTimes(1);
    change(null);
    expect(store.getState().preference).toBe('system');
    stop();
    change('light');
    expect(observe).toHaveBeenCalledTimes(2);
  });

  it('resolves system/light/dark and persists an explicit preference', () => {
    expect(resolveTheme('system', true)).toBe('dark');
    expect(resolveTheme('system', false)).toBe('light');
    expect(resolveTheme('light', true)).toBe('light');
    expect(resolveTheme('dark', false)).toBe('dark');
    const store = createThemeStore('light');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    store.setPreference('dark');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark');
    expect(store.getState()).toEqual({ preference: 'dark', resolved: 'dark' });
    store.dispose();
  });
});

describe('toast store (one at a time)', () => {
  it('replaces the current toast and applies auto-dismiss policy', () => {
    const store = createToastStore();
    const seen: Array<string | null> = [];
    const unsub = store.subscribe(() => seen.push(store.getSnapshot()?.messageKey ?? null));
    const first = store.success('devices.created');
    expect(first).toMatchObject({ tone: 'success', messageKey: 'devices.created', autoDismissMs: 4000 });
    const second = store.error('errors.generic');
    expect(second.id).toBeGreaterThan(first.id);
    expect(store.getSnapshot()).toBe(second);
    expect(second.autoDismissMs).toBeNull();
    store.dismiss(first.id); // stale id is ignored
    expect(store.getSnapshot()).toBe(second);
    store.dismiss(second.id);
    expect(store.getSnapshot()).toBeNull();
    expect(seen).toEqual(['devices.created', 'errors.generic', null]);
    unsub();
  });
});

describe('diagnostics + auth stores', () => {
  it('redacts identifiers and keeps only bounded recent error codes', () => {
    expect(redactRoute('/api/v1/devices/studio-laptop/actions?x=1')).toBe('/devices/:id/actions');
    expect(redactRoute('/api/v1/trusted-devices/key-1')).toBe('/trusted-devices/:id');
    expect(redactRoute('https://admin.example.test/api/v1/bootstrap/abcdef')).toBe('/bootstrap/:id');
    expect(redactRoute('/api/v1/access/rules/laptop/server')).toBe('/access/rules/:source/:target');
  });

  it('expires only when asked and clears csrf; markFresh keeps the same session', () => {
    const auth = createAuthStore();
    auth.setSession({
      authenticated: true,
      csrf: 'csrf-1',
      device: null,
      totpRequired: false,
      https: true,
      fresh: false,
      freshUntil: null,
      session: { id: 's1', expiresAt: null },
    });
    expect(auth.getState()).toMatchObject({ status: 'authenticated', csrf: 'csrf-1' });
    auth.markFresh('2026-02-01T10:05:00Z');
    expect(auth.getState().session).toMatchObject({ fresh: true, freshUntil: '2026-02-01T10:05:00Z', session: { id: 's1' } });
    expect(auth.getCsrfToken()).toBe('csrf-1');
    auth.expire('session_expired');
    expect(auth.getState()).toMatchObject({ status: 'anonymous', csrf: null, notice: 'session_expired' });
  });
});

describe('live traffic store (SSE primary, polling fallback, visibility pause)', () => {
  it('polls only for visible charts and aborts the last reader’s pending request', async () => {
    vi.useFakeTimers();
    const fetchLive = vi.fn((_signal?: AbortSignal) => new Promise<TrafficLive>(() => {}))
      .mockResolvedValueOnce(live(10, 20));
    const store = createLiveTrafficStore({ transport: { fetchLive } });
    store.start({ pollOnDemand: true });
    await vi.advanceTimersByTimeAsync(60000);
    expect(fetchLive).not.toHaveBeenCalled();
    const leaveChart = store.subscribe(vi.fn());
    const leaveRate = store.subscribe(vi.fn());
    expect(fetchLive).toHaveBeenCalledTimes(1);
    leaveChart();
    await vi.advanceTimersByTimeAsync(2000);
    expect(fetchLive).toHaveBeenCalledTimes(2);
    leaveRate();
    expect(fetchLive.mock.calls[1][0]?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
    await vi.advanceTimersByTimeAsync(60000);
    store.setVisible(false);
    const leave = store.subscribe(vi.fn());
    expect(fetchLive).toHaveBeenCalledTimes(2);
    store.setVisible(true);
    expect(fetchLive).toHaveBeenCalledTimes(3);
    expect(store.getState().current).toMatchObject({ stale: true, downloadBps: 20 });
    leave();
    store.stop();
  });

  it('keeps SSE invalidations, retries and session expiry active without rate readers', async () => {
    vi.useFakeTimers();
    const onInvalidate = vi.fn();
    const onSessionInvalid = vi.fn();
    const fetchLive = vi.fn(async () => live(1, 2));
    const openStream = vi.fn((_opts: { onEvent: (event: SseEvent) => void }) => new Promise<void>(() => {}));
    const store = createLiveTrafficStore({
      transport: { fetchLive, openStream, onInvalidate, onSessionInvalid },
      reconnectDelaysMs: [5000],
    });
    store.start({ pollOnDemand: true });
    const first = openStream.mock.calls[0][0];
    first.onEvent({ event: 'invalidate', data: '{"resources":["access"],"rev":7}', id: null, retry: null });
    first.onEvent({ event: 'reset', data: '{}', id: null, retry: null });
    expect(onInvalidate).toHaveBeenCalledWith(['access'], 7);
    first.onEvent({ event: 'error', data: '{}', id: null, retry: null });
    await vi.advanceTimersByTimeAsync(2200);
    expect(fetchLive).not.toHaveBeenCalled();
    const leave = store.subscribe(vi.fn());
    expect(fetchLive).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(2000);
    expect(fetchLive).toHaveBeenCalledTimes(2);
    leave();
    await vi.advanceTimersByTimeAsync(2000);
    expect(fetchLive).toHaveBeenCalledTimes(2);
    expect(openStream).toHaveBeenCalledTimes(2);
    openStream.mock.calls[1][0].onEvent({ event: 'error', data: '{"code":"session_invalid"}', id: null, retry: null });
    expect(onSessionInvalid).toHaveBeenCalledOnce();
    expect(store.getState().source).toBe('idle');
  });

  it('keeps late GETs from overriding SSE, resumes from valid IDs, and expires an invalid session', async () => {
    vi.useFakeTimers();
    let reply!: (value: TrafficLive) => void;
    const fetchLive = vi.fn(() => new Promise<TrafficLive>((resolve) => { reply = resolve; }));
    const onReset = vi.fn();
    const onSessionInvalid = vi.fn();
    const openStream = vi.fn((_options: { signal: AbortSignal; onEvent: (event: SseEvent) => void; lastEventId: string | null }) =>
      new Promise<void>(() => {}));
    const store = createLiveTrafficStore({ transport: { fetchLive, openStream, onReset, onSessionInvalid } });
    store.start();
    const first = openStream.mock.calls[0][0];
    first.onEvent({ event: 'traffic', data: '{"current":{"upload_bps":0,"download_bps":120}}', id: '41', retry: 3000 });
    reply(live(7, 8));
    await vi.advanceTimersByTimeAsync(0);
    expect(store.getState().current).toMatchObject({ uploadBps: 0, downloadBps: 120 });
    first.onEvent({ event: 'traffic', data: 'incomplete', id: '42', retry: null });
    first.onEvent({ event: 'error', data: '{"code":"stream_overflow"}', id: null, retry: null });
    expect(first.signal.aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(2900);
    expect(openStream).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(700);
    const second = openStream.mock.calls[1][0];
    expect(second.lastEventId).toBe('41');
    second.onEvent({ event: 'reset', data: '{}', id: null, retry: null });
    expect(onReset).toHaveBeenCalledTimes(1);
    expect(store.getState().current).toBeNull();
    second.onEvent({ event: 'error', data: '{"code":"session_invalid"}', id: null, retry: null });
    reply(live(1, 2));
    await vi.advanceTimersByTimeAsync(60000);
    expect(onSessionInvalid).toHaveBeenCalledOnce();
    expect(store.getState()).toMatchObject({ source: 'idle', current: null });
    expect(openStream).toHaveBeenCalledTimes(2);
  });

  it('respects stream limits while polling and ages repeated samples even if GET succeeds', async () => {
    vi.useFakeTimers();
    const openStream = vi.fn(async () => { throw new ApiError({ status: 429, code: 'stream_limit_reached', retryAfterS: 8 }); });
    const fetchLive = vi.fn(async () => live(1, 2));
    const store = createLiveTrafficStore({ transport: { fetchLive, openStream } });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    store.resumeNetwork(); // Network changes cannot override Retry-After.
    store.setVisible(false);
    store.setVisible(true);
    await vi.advanceTimersByTimeAsync(7500);
    expect(openStream).toHaveBeenCalledTimes(1);
    expect(fetchLive.mock.calls.length).toBeGreaterThan(2);
    expect(store.getState()).toMatchObject({ stale: true, source: 'reconnecting' });
    expect(store.getState().current?.downloadBps).toBe(2);
    await vi.advanceTimersByTimeAsync(1200);
    expect(openStream).toHaveBeenCalledTimes(2);
    store.stop();
  });

  it('holds desktop live reads until Retry-After across reconnects and polling ticks', async () => {
    vi.useFakeTimers();
    const fetchLive = vi.fn(async () => live(1, 2))
      .mockRejectedValueOnce(new ApiError({ status: 503, code: 'traffic_unavailable', retryAfterS: 5 }));
    const store = createLiveTrafficStore({ transport: { fetchLive } });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    store.resumeNetwork();
    await vi.advanceTimersByTimeAsync(4999);
    expect(fetchLive).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(1001);
    expect(fetchLive).toHaveBeenCalledTimes(2);
    expect(store.getState().current?.downloadBps).toBe(2);
    store.stop();
  });

  it('distinguishes unavailability from real zeros, preserving the last readings during a stale interval', async () => {
    vi.useFakeTimers();
    const fetchLive = vi.fn(async () => live(null, null, true))
      .mockRejectedValueOnce(new ApiError({ status: 503, code: 'traffic_unavailable' }))
      .mockResolvedValueOnce(live(0, 0));
    const onInvalidate = vi.fn();
    const store = createLiveTrafficStore({ transport: { fetchLive, onInvalidate } });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(store.getState()).toMatchObject({ current: null, errorCode: 'traffic_unavailable' });
    await vi.advanceTimersByTimeAsync(2000);
    expect(store.getState()).toMatchObject({ stale: false, current: { uploadBps: 0, downloadBps: 0 } });
    expect(onInvalidate).toHaveBeenCalledWith(['traffic'], null);
    await vi.advanceTimersByTimeAsync(2000);
    expect(store.getState()).toMatchObject({ stale: true, current: { uploadBps: 0, downloadBps: 0 } });
    store.stop();
  });

  it('streams events, handles invalidate, marks stale after missed ticks and stops cleanly', async () => {
    vi.useFakeTimers();
    const now = 1000;
    let handler: ((e: SseEvent) => void) | null = null;
    let aborted = false;
    const fetchLive = vi.fn(async () => live(10, 20));
    const onInvalidate = vi.fn();
    const store = createLiveTrafficStore({
      now: () => now,
      transport: {
        fetchLive,
        onInvalidate,
        openStream: ({ signal, onEvent }) => {
          handler = onEvent;
          return new Promise<void>((_resolve, reject) => {
            signal.addEventListener('abort', () => {
              aborted = true;
              reject(new ApiError({ status: 0, code: 'aborted', kind: 'aborted' }));
            });
          });
        },
      },
    });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchLive).toHaveBeenCalledTimes(1);
    expect(store.getState().current).toMatchObject({ uploadBps: 10, downloadBps: 20 });
    handler!({ event: 'traffic', data: JSON.stringify({ current: { upload_bps: 120, download_bps: 340, at: '2026-02-01T10:00:00Z' }, stale: false }), id: '101', retry: null });
    expect(store.getState()).toMatchObject({ source: 'sse', lastEventAt: 1000, reconnectAttempt: 0, stale: false, errorCode: null });
    expect(store.getState().current).toMatchObject({ uploadBps: 120, downloadBps: 340 });

    handler!({ event: 'invalidate', data: JSON.stringify({ resources: ['devices', 'access'], rev: 5 }), id: '102', retry: null });
    expect(onInvalidate).toHaveBeenCalledWith(['devices', 'access'], 5);

    handler!({ event: 'traffic', data: JSON.stringify({ current: { upload_bps: 7, download_bps: 9 }, stale: true }), id: '103', retry: null });
    expect(store.getState().stale).toBe(true);

    store.stop();
    expect(aborted).toBe(true);
    expect(store.getState()).toMatchObject({ source: 'idle', current: null, stale: false });
  });

  it('falls back to visible polling when the stream fails, then reconnects and stops polling', async () => {
    vi.useFakeTimers();
    let attempt = 0;
    let handler: ((e: SseEvent) => void) | null = null;
    const fetchLive = vi.fn(async () => live(100, 200));
    const openStream = vi.fn(({ signal, onEvent }: { signal: AbortSignal; onEvent: (e: SseEvent) => void }) => {
      attempt += 1;
      if (attempt === 1) return Promise.reject(new ApiError({ status: 0, code: 'network_error', kind: 'network' }));
      handler = onEvent;
      return new Promise<void>((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new ApiError({ status: 0, code: 'aborted', kind: 'aborted' })));
      });
    });
    const store = createLiveTrafficStore({
      transport: { fetchLive, openStream },
      reconnectDelaysMs: [1000],
    });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(openStream).toHaveBeenCalledTimes(1);
    expect(store.getState().source).toBe('reconnecting');
    expect(store.getState().current).toMatchObject({ downloadBps: 200 });
    const callsWhileReconnecting = fetchLive.mock.calls.length;
    await vi.advanceTimersByTimeAsync(2000);
    expect(fetchLive.mock.calls.length).toBeGreaterThan(callsWhileReconnecting);

    // Backoff timer (1000 ms + jitter) reconnects; the second stream stays open.
    await vi.advanceTimersByTimeAsync(1300);
    expect(openStream).toHaveBeenCalledTimes(2);
    handler!({ event: 'traffic', data: JSON.stringify({ current: { upload_bps: 5, download_bps: 6 } }), id: '7', retry: null });
    expect(store.getState()).toMatchObject({ source: 'sse', reconnectAttempt: 0 });
    const callsAfterSse = fetchLive.mock.calls.length;
    await vi.advanceTimersByTimeAsync(6000);
    expect(fetchLive.mock.calls.length).toBe(callsAfterSse);
    store.stop();
  });

  it('polls when no stream transport exists, exposes failures visibly and marks data stale', async () => {
    vi.useFakeTimers();
    let now = 1000;
    let fail = false;
    const fetchLive = vi.fn(async () => {
      if (fail) throw new ApiError({ status: 0, code: 'network_error', kind: 'network' });
      return live(64, 128);
    });
    const store = createLiveTrafficStore({ now: () => now, transport: { fetchLive } });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(store.getState()).toMatchObject({ source: 'polling', stale: false });
    expect(store.getState().current).toMatchObject({ uploadBps: 64, downloadBps: 128 });
    fail = true;
    now = 9000;
    await vi.advanceTimersByTimeAsync(2000);
    expect(store.getState().source).toBe('error');
    expect(store.getState().stale).toBe(true);
    expect(store.getState().current).toMatchObject({ downloadBps: 128 }); // last values kept, muted
    store.stop();
    await vi.advanceTimersByTimeAsync(6000);
    const calls = fetchLive.mock.calls.length;
    await vi.advanceTimersByTimeAsync(6000);
    expect(fetchLive.mock.calls.length).toBe(calls); // no polling after stop
  });

  it('pauses on hidden tabs (aborting the stream) and reconnects when visible again', async () => {
    vi.useFakeTimers();
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    const signals: AbortSignal[] = [];
    const openStream = vi.fn(({ signal }: { signal: AbortSignal }) => {
      signals.push(signal);
      return new Promise<void>((_resolve, reject) => {
        signal.addEventListener('abort', () => reject(new ApiError({ status: 0, code: 'aborted', kind: 'aborted' })));
      });
    });
    const fetchLive = vi.fn(async () => live(1, 2));
    const store = createLiveTrafficStore({ transport: { fetchLive, openStream } });
    store.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(openStream).toHaveBeenCalledTimes(1);
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
    expect(store.getState().source).toBe('paused');
    expect(signals[0].aborted).toBe(true);
    await vi.advanceTimersByTimeAsync(10000);
    expect(fetchLive.mock.calls.length).toBe(1); // no polling while hidden
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    document.dispatchEvent(new Event('visibilitychange'));
    expect(openStream).toHaveBeenCalledTimes(2);
    expect(store.getState().source).toBe('reconnecting');
    store.stop();
  });
});
