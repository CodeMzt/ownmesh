import { isAbortError, isApiError } from '@/api/errors';
import { normalizeTrafficLive } from '@/api/normalize';
import type { SseEvent } from '@/api/sse';
import type { TrafficLive, TrafficLiveSnapshot } from '@/api/types';

export type LiveSource = 'idle' | 'connecting' | 'sse' | 'polling' | 'reconnecting' | 'paused' | 'error';

export interface LiveTrafficState {
  current: TrafficLiveSnapshot | null;
  stale: boolean;
  source: LiveSource;
  lastEventAt: number | null;
  reconnectAttempt: number;
  errorCode: string | null;
}

export interface LiveTrafficTransport {
  /** Fetches GET /api/v1/traffic?range=live (initial snapshot + polling fallback). */
  fetchLive: (signal?: AbortSignal) => Promise<TrafficLive>;
  /** Opens GET /api/v1/traffic/stream; resolves when the stream ends, rejects on failure. */
  openStream?: (opts: {
    signal: AbortSignal;
    lastEventId: string | null;
    onEvent: (event: SseEvent) => void;
  }) => Promise<void>;
  onInvalidate?: (resources: string[], rev: unknown) => void;
  onReset?: () => void;
  onSessionInvalid?: () => void;
}

export interface LiveTrafficOptions {
  transport: LiveTrafficTransport;
  now?: () => number;
  pollIntervalMs?: number;
  expectedTickMs?: number;
  staleAfterMs?: number;
  reconnectDelaysMs?: number[];
}

const RECONNECT_DELAYS = [1000, 2000, 5000, 15000, 30000];

/**
 * Framework-agnostic live traffic store (08 §4.3). Subscribers use selectors through
 * useSyncExternalStore so a 2 s tick re-renders only rate/chart components — never the
 * app shell, navigation, lists, or dialogs.
 *
 * Transport: SSE primary with exponential backoff + Last-Event-ID; while SSE is down (or
 * when no stream transport exists) it falls back to 2 s polling of range=live and exposes
 * a visible "reconnecting/polling" source. Hidden tabs abort the stream and pause polling;
 * becoming visible reconnects.
 */
export class LiveTrafficStore {
  private state: LiveTrafficState = {
    current: null,
    stale: false,
    source: 'idle',
    lastEventAt: null,
    reconnectAttempt: 0,
    errorCode: null,
  };
  private listeners = new Set<() => void>();
  private readonly transport: LiveTrafficTransport;
  private readonly now: () => number;
  private readonly pollIntervalMs: number;
  private readonly staleAfterMs: number;
  private readonly reconnectDelaysMs: number[];
  private started = false;
  private generation = 0;
  private streamAbort: AbortController | null = null;
  private pollOnDemand = false;
  private tickTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pollInFlight: AbortController | null = null;
  private pollAfter = 0;
  private lastEventId: string | null = null;
  private lastFreshAt: number | null = null;
  private retryMs = 0;
  private readonly onVisibility = () => this.setVisible(!this.isHidden());

  constructor(options: LiveTrafficOptions) {
    this.transport = options.transport;
    this.now = options.now ?? (() => Date.now());
    this.pollIntervalMs = options.pollIntervalMs ?? 2000;
    this.staleAfterMs = options.staleAfterMs ?? (options.expectedTickMs ?? 2000) * 2;
    this.reconnectDelaysMs = options.reconnectDelaysMs ?? RECONNECT_DELAYS;
  }

  getState = (): LiveTrafficState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (this.pollOnDemand && this.listeners.size === 1) this.watchRates();
    return () => {
      this.listeners.delete(listener);
      if (this.pollOnDemand && !this.listeners.size) this.unwatchRates();
    };
  };

  private set(patch: Partial<LiveTrafficState>): void {
    const next = { ...this.state, ...patch };
    if (
      next.current === this.state.current &&
      next.stale === this.state.stale &&
      next.source === this.state.source &&
      next.lastEventAt === this.state.lastEventAt &&
      next.reconnectAttempt === this.state.reconnectAttempt &&
      next.errorCode === this.state.errorCode
    ) {
      return;
    }
    this.state = next;
    for (const l of this.listeners) l();
  }

  private isHidden(): boolean {
    return typeof document !== 'undefined' && document.hidden === true;
  }

  start({ pollOnDemand = false } = {}): void {
    if (this.started) return;
    this.started = true;
    this.pollOnDemand = pollOnDemand;
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', this.onVisibility);
    if (this.isHidden()) this.set({ source: 'paused' });
    else this.connect();
  }

  stop(): void {
    if (!this.started) return;
    this.started = false;
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.onVisibility);
    this.abortStream();
    this.unwatchRates();
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    this.pollAfter = 0;
    this.lastEventId = null;
    this.lastFreshAt = null;
    this.retryMs = 0;
    this.set({ current: null, stale: false, source: 'idle', lastEventAt: null, reconnectAttempt: 0, errorCode: null });
  }

  /** Manually set visibility (used by tests; the store also listens to visibilitychange). */
  setVisible(visible: boolean): void {
    if (!this.started) return;
    if (visible) {
      if (this.state.source === 'paused') this.connect();
    } else if (this.state.source !== 'paused') {
      this.pause();
    }
  }

  private pause(): void {
    // Hiding the tab stops I/O, not the server's reconnect deadline.
    this.abortStream();
    this.unwatchRates();
    this.set({ source: 'paused' });
  }

  /** Replace a half-open stream, preserving its cursor and any server backoff. */
  resumeNetwork(): void {
    if (this.reconnectTimer || this.state.source === 'paused') return;
    this.cancelFetch();
    this.connect();
  }

  private connect(): void {
    if (!this.started) return;
    if (this.isHidden()) return this.pause();
    if (this.reconnectTimer) {
      this.set({ source: 'reconnecting' });
      return this.watchRates();
    }
    this.abortStream();
    if (!this.transport.openStream) {
      this.set({ source: 'polling' });
      this.watchRates();
      return;
    }
    const gen = ++this.generation;
    const controller = new AbortController();
    this.streamAbort = controller;
    if (this.state.current === null) this.set({ source: 'connecting' });
    else if (this.state.source === 'paused') this.set({ source: 'reconnecting' });
    const openStream = this.transport.openStream;
    openStream({
      signal: controller.signal,
      lastEventId: this.lastEventId,
      onEvent: (event) => this.handleEvent(event, gen),
    }).then(
      () => this.handleStreamClosed(gen),
      (error) => {
        if (isAbortError(error)) return;
        this.handleStreamClosed(gen, error);
      },
    );
    this.watchRates();
  }

  private handleStreamClosed(gen: number, error?: unknown): void {
    if (gen !== this.generation || !this.started || this.isHidden()) return;
    this.abortStream();
    if (isApiError(error) && error.isSessionInvalid) {
      this.expire();
      return;
    }
    const attempt = this.state.reconnectAttempt + 1;
    this.set({ source: 'reconnecting', reconnectAttempt: attempt, errorCode: isApiError(error) ? error.code : this.state.errorCode });
    if (!this.state.current || this.state.stale) void this.refreshNow();
    const base = this.reconnectDelaysMs[Math.min(attempt - 1, this.reconnectDelaysMs.length - 1)] ?? 30000;
    const retryAfter = isApiError(error) ? (error.retryAfterS ?? 0) * 1000 : 0;
    const jitter = Math.random() * 500;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.state.source !== 'paused') this.connect();
    }, Math.max(base, this.retryMs, retryAfter) + jitter);
  }

  private expire(): void {
    this.stop();
    this.transport.onSessionInvalid?.();
  }

  private handleEvent(event: SseEvent, gen: number): void {
    if (gen !== this.generation || !this.started) return;
    if (event.retry !== null) this.retryMs = Math.min(event.retry, 30000);
    switch (event.event) {
      case 'traffic': {
        let parsed: unknown;
        try {
          parsed = JSON.parse(event.data);
        } catch {
          return;
        }
        const live = normalizeTrafficLive(parsed);
        if (live.uploadBps === null && live.downloadBps === null && !live.at && !live.stale) return;
        if (event.id && /^\d{1,16}$/.test(event.id)) this.lastEventId = event.id;
        this.cancelFetch();
        this.accept(live, true);
        break;
      }
      case 'invalidate': {
        try {
          const payload = JSON.parse(event.data) as { resources?: unknown; rev?: unknown };
          const resources = Array.isArray(payload?.resources) ? payload.resources.filter((r): r is string => typeof r === 'string') : [];
          this.transport.onInvalidate?.(resources, payload?.rev);
        } catch {
          /* ignore malformed invalidate payloads */
        }
        break;
      }
      case 'reset':
        this.lastEventId = null;
        this.lastFreshAt = null;
        this.cancelFetch();
        this.set({ current: null, stale: true, lastEventAt: null });
        this.transport.onReset?.();
        void this.refreshNow();
        break;
      case 'error': {
        let code = 'stream_error';
        try {
          const payload = JSON.parse(event.data) as { code?: unknown };
          if (typeof payload?.code === 'string') code = payload.code;
        } catch {
          /* keep generic code */
        }
        if (code === 'session_invalid') this.expire();
        else {
          this.set({ errorCode: code });
          this.handleStreamClosed(gen);
        }
        break;
      }
      default:
        break;
    }
  }

  // SSE also delivers session and permission invalidations. Only the rate
  // snapshot and its freshness clock belong to mounted charts.
  private watchRates(): void {
    if (!this.started || this.state.source === 'paused' || this.isHidden() || (this.pollOnDemand && !this.listeners.size)) return;
    this.checkStale();
    this.tickTimer ??= setInterval(() => {
      this.checkStale();
      if (!this.streamAbort) void this.refreshNow();
    }, this.pollIntervalMs);
    if (this.state.source !== 'sse' || this.state.stale || !this.state.current) void this.refreshNow();
  }

  private unwatchRates(): void {
    if (this.tickTimer) clearInterval(this.tickTimer);
    this.tickTimer = null;
    this.cancelFetch();
  }

  private cancelFetch(): void {
    this.pollInFlight?.abort();
    this.pollInFlight = null;
  }

  private abortStream(): void {
    this.generation += 1;
    if (this.streamAbort) {
      this.streamAbort.abort();
      this.streamAbort = null;
    }
  }

  private checkStale(): void {
    if (!this.started || this.isHidden()) return;
    if (this.state.current && !this.state.stale && this.lastFreshAt !== null && this.now() - this.lastFreshAt > this.staleAfterMs) {
      this.set({ stale: true, current: { ...this.state.current, stale: true } });
    }
  }

  private accept(live: TrafficLive, streamed: boolean): void {
    const now = this.now();
    const last = this.state.current;
    // Replayed samples can predate the concurrent GET response on reconnect.
    if (last?.at && live.at && Date.parse(live.at) < Date.parse(last.at)) return;
    const empty = live.uploadBps === null && live.downloadBps === null;
    if (!empty && !live.stale && (this.lastFreshAt === null || !live.at || live.at !== last?.at)) this.lastFreshAt = now;
    const stale = empty || live.stale || this.lastFreshAt === null || now - this.lastFreshAt > this.staleAfterMs;
    const current = empty ? (last && { ...last, stale: true }) : { ...live, stale };
    const recovered = !stale && (this.state.errorCode === 'traffic_unavailable' || (last && this.state.stale));
    this.set({
      current, stale,
      errorCode: current ? null : 'traffic_unavailable',
      source: streamed ? 'sse' : !this.transport.openStream ? 'polling' : this.state.source,
      ...(streamed ? { lastEventAt: now, reconnectAttempt: 0 } : {}),
    });
    if (recovered) this.transport.onInvalidate?.(['traffic'], null);
  }

  /** GETs are single-flight; a stream event, pause, or logout cancels any older GET. */
  async refreshNow(): Promise<void> {
    if (!this.tickTimer || this.isHidden() || this.pollInFlight || this.now() < this.pollAfter) return;
    const controller = new AbortController();
    this.pollInFlight = controller;
    try {
      const live = await this.transport.fetchLive(controller.signal);
      if (!controller.signal.aborted) this.accept(live, false);
    } catch (error) {
      if (isAbortError(error) || controller.signal.aborted) return;
      if (isApiError(error) && error.isSessionInvalid) return this.expire();
      if (isApiError(error) && error.retryAfterS) this.pollAfter = this.now() + error.retryAfterS * 1000;
      const code = isApiError(error) ? error.code : 'network_error';
      this.set({
        errorCode: code,
        stale: this.state.stale || code === 'traffic_unavailable' || this.lastFreshAt === null || this.now() - this.lastFreshAt > this.staleAfterMs,
        source: this.transport.openStream ? this.state.source : 'error',
      });
    } finally {
      if (this.pollInFlight === controller) this.pollInFlight = null;
    }
  }
}

export function createLiveTrafficStore(options: LiveTrafficOptions): LiveTrafficStore {
  return new LiveTrafficStore(options);
}
