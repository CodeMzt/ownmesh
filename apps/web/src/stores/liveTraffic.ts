import { errorDiagnostic, isAbortError } from '@/api/errors';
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
  private readonly expectedTickMs: number;
  private readonly staleAfterMs: number;
  private readonly reconnectDelaysMs: number[];
  private started = false;
  private generation = 0;
  private streamAbort: AbortController | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private staleTimer: ReturnType<typeof setInterval> | null = null;
  private pollInFlight: AbortController | null = null;
  private lastEventId: string | null = null;
  private lastFreshAt: number | null = null;
  private readonly onVisibility = () => this.handleVisibility();

  constructor(options: LiveTrafficOptions) {
    this.transport = options.transport;
    this.now = options.now ?? (() => Date.now());
    this.pollIntervalMs = options.pollIntervalMs ?? 2000;
    this.expectedTickMs = options.expectedTickMs ?? 2000;
    this.staleAfterMs = options.staleAfterMs ?? Math.max(4500, this.expectedTickMs * 2.5);
    this.reconnectDelaysMs = options.reconnectDelaysMs ?? RECONNECT_DELAYS;
  }

  getState = (): LiveTrafficState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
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

  start(): void {
    if (this.started) return;
    this.started = true;
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', this.onVisibility);
    this.staleTimer = setInterval(() => this.checkStale(), this.pollIntervalMs);
    if (this.isHidden()) this.set({ source: 'paused' });
    else this.connect();
  }

  stop(): void {
    if (!this.started) return;
    this.started = false;
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.onVisibility);
    this.teardownTimers();
    this.lastEventId = null;
    this.lastFreshAt = null;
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

  private handleVisibility(): void {
    if (!this.started) return;
    if (this.isHidden()) this.pause();
    else if (this.state.source === 'paused') this.connect();
  }

  private pause(): void {
    this.abortStream();
    this.clearPolling();
    this.clearReconnect();
    this.pollInFlight?.abort();
    this.pollInFlight = null;
    this.set({ source: 'paused' });
  }

  private connect(): void {
    if (!this.started) return;
    this.clearReconnect();
    this.abortStream();
    this.clearPolling();
    if (this.isHidden()) {
      this.set({ source: 'paused' });
      return;
    }
    if (!this.transport.openStream) {
      this.startPolling('polling');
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
    // Fetch an immediate snapshot so rates/charts render without waiting for the first tick.
    void this.refreshNow();
  }

  private handleStreamClosed(gen: number, error?: unknown): void {
    if (gen !== this.generation || !this.started || this.isHidden()) return;
    this.streamAbort = null;
    const attempt = this.state.reconnectAttempt + 1;
    this.set({ reconnectAttempt: attempt, errorCode: error ? errorDiagnostic(error) : this.state.errorCode });
    // Fall back to polling immediately with a visible indicator while SSE reconnects.
    this.startPolling('reconnecting');
    const base = this.reconnectDelaysMs[Math.min(attempt - 1, this.reconnectDelaysMs.length - 1)] ?? 30000;
    const jitter = Math.min(500, attempt * 97);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, base + jitter);
  }

  private handleEvent(event: SseEvent, gen: number): void {
    if (gen !== this.generation || !this.started) return;
    if (event.id) this.lastEventId = event.id;
    switch (event.event) {
      case 'traffic': {
        let parsed: unknown;
        try {
          parsed = JSON.parse(event.data);
        } catch {
          return;
        }
        const live = normalizeTrafficLive(parsed);
        // The SSE payload is a live snapshot; accept either {current:{...}} or bare rates.
        const snapshot: TrafficLive =
          live.uploadBps === null && live.downloadBps === null && parsed && typeof parsed === 'object'
            ? normalizeTrafficLive({ current: parsed, stale: (parsed as Record<string, unknown>).stale })
            : live;
        const now = this.now();
        if (!snapshot.stale) this.lastFreshAt = now;
        this.clearPolling();
        this.set({
          current: { uploadBps: snapshot.uploadBps, downloadBps: snapshot.downloadBps, at: snapshot.at, stale: snapshot.stale, raw: snapshot.raw },
          stale: snapshot.stale,
          source: 'sse',
          lastEventAt: now,
          reconnectAttempt: 0,
          errorCode: null,
        });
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
        this.set({ errorCode: code });
        break;
      }
      default:
        break;
    }
  }

  private startPolling(source: 'polling' | 'reconnecting'): void {
    if (this.pollTimer) {
      if (this.state.source !== source) this.set({ source });
      return;
    }
    this.set({ source });
    const tick = async () => {
      if (!this.started || this.isHidden()) return;
      this.pollInFlight?.abort();
      const controller = new AbortController();
      this.pollInFlight = controller;
      try {
        const live = await this.transport.fetchLive(controller.signal);
        if (!this.started || this.isHidden() || controller.signal.aborted) return;
        const now = this.now();
        if (!live.stale) this.lastFreshAt = now;
        this.set({
          current: { uploadBps: live.uploadBps, downloadBps: live.downloadBps, at: live.at, stale: live.stale, raw: live.raw },
          stale: live.stale || (this.lastFreshAt !== null && now - this.lastFreshAt > this.staleAfterMs),
          errorCode: null,
        });
      } catch (error) {
        if (isAbortError(error)) return;
        const staleByTime = this.lastFreshAt !== null && this.now() - this.lastFreshAt > this.expectedTickMs * 2;
        this.set({
          errorCode: errorDiagnostic(error),
          stale: this.state.stale || staleByTime || this.lastFreshAt === null,
          source: this.transport.openStream ? 'reconnecting' : 'error',
        });
      }
    };
    void tick();
    this.pollTimer = setInterval(() => void tick(), this.pollIntervalMs);
  }

  private clearPolling(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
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

  private clearReconnect(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private teardownTimers(): void {
    this.abortStream();
    this.clearPolling();
    this.clearReconnect();
    if (this.staleTimer) {
      clearInterval(this.staleTimer);
      this.staleTimer = null;
    }
  }

  private checkStale(): void {
    if (!this.started || this.isHidden()) return;
    if (this.state.current && !this.state.stale && this.lastFreshAt !== null && this.now() - this.lastFreshAt > this.staleAfterMs) {
      this.set({ stale: true, current: { ...this.state.current, stale: true } });
    }
  }

  /** One-off refresh of the live snapshot (keeps the current transport label). */
  async refreshNow(): Promise<void> {
    if (!this.started || this.isHidden()) return;
    try {
      const live = await this.transport.fetchLive();
      if (!this.started || this.isHidden()) return;
      const now = this.now();
      if (!live.stale) this.lastFreshAt = now;
      const source =
        !this.transport.openStream && (this.state.source === 'reconnecting' || this.state.source === 'paused')
          ? 'polling'
          : this.state.source;
      this.set({
        current: { uploadBps: live.uploadBps, downloadBps: live.downloadBps, at: live.at, stale: live.stale, raw: live.raw },
        stale: live.stale || (this.lastFreshAt !== null && now - this.lastFreshAt > this.staleAfterMs),
        errorCode: null,
        source,
      });
    } catch (error) {
      if (isAbortError(error)) return;
      const staleByTime = this.lastFreshAt !== null && this.now() - this.lastFreshAt > this.expectedTickMs * 2;
      this.set({ errorCode: errorDiagnostic(error), stale: this.state.stale || staleByTime || this.lastFreshAt === null });
    }
  }
}

export function createLiveTrafficStore(options: LiveTrafficOptions): LiveTrafficStore {
  return new LiveTrafficStore(options);
}
