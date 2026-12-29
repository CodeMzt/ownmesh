// Lightweight server-state store (replaces @tanstack/react-query to keep the first-load
// bundle small while preserving the same semantics used by the console: keyed cache,
// request dedupe + abort, retry with backoff for idempotent GETs, stale-time, polling
// intervals, keep-previous-data placeholders, targeted invalidation, and per-key
// subscriptions via useSyncExternalStore so only affected components re-render.
import { useCallback, useRef, useSyncExternalStore } from 'react';
import { isApiError } from './errors';

export type QueryKey = readonly unknown[];

export function serializeQueryKey(key: QueryKey): string {
  return JSON.stringify(key);
}

/** Idempotent GET retry policy (08 §4.2): retry twice for network/timeout/5xx, never 4xx
 * (except retryable 409), never aborts or restore quarantine. */
export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (failureCount >= 2) return false;
  if (!isApiError(error)) return false;
  if (error.kind === 'aborted') return false;
  if (error.kind === 'network' || error.kind === 'timeout' || error.kind === 'invalid_response') return true;
  if (error.status >= 500 && error.code !== 'restore_quarantined') return true;
  if (error.status === 409 && error.retryable) return true;
  return false;
}

export type QueryStatus = 'idle' | 'pending' | 'success' | 'error';

export interface QuerySnapshot<T = unknown> {
  data: T | undefined;
  error: unknown;
  dataUpdatedAt: number;
  status: QueryStatus;
  isFetching: boolean;
}

export interface QueryBehavior {
  queryKey: QueryKey;
  enabled?: boolean;
  staleTime?: number;
  gcTime?: number;
  refetchInterval?: number;
  retry?: (failureCount: number, error: unknown) => boolean;
  placeholderData?: 'keepPrevious';
}

export interface QueryFetchOptions<T> {
  queryFn: (context: { signal: AbortSignal }) => Promise<T>;
  staleTime: number;
  refetchInterval?: number;
  retry: (failureCount: number, error: unknown) => boolean;
}

interface Entry {
  keyStr: string;
  queryKey: QueryKey;
  snapshot: QuerySnapshot;
  observers: Set<() => void>;
  options: QueryFetchOptions<unknown> | null;
  invalidated: boolean;
  inFlight: Promise<void> | null;
  abort: AbortController | null;
  stopPolling?: () => void;
  intervalMs: number | null;
  gcTimer: ReturnType<typeof setTimeout> | null;
  retryAt: number;
  deferred?: ReturnType<typeof setTimeout>;
  enabled: boolean;
}

const DEFAULT_STALE_TIME = 15000;
const DEFAULT_GC_TIME = 5 * 60_000;
const IDLE_SNAPSHOT: QuerySnapshot = { data: undefined, error: null, dataUpdatedAt: 0, status: 'idle', isFetching: false };

function keyMatches(entryKey: QueryKey, filter?: QueryKey): boolean {
  if (!filter || filter.length === 0) return true;
  if (filter.length > entryKey.length) return false;
  return filter.every((part, index) => JSON.stringify(part) === JSON.stringify(entryKey[index]));
}

export class QueryClient {
  private entries = new Map<string, Entry>();

  private getOrCreate(key: QueryKey): Entry {
    const keyStr = serializeQueryKey(key);
    let entry = this.entries.get(keyStr);
    if (!entry) {
      entry = {
        keyStr,
        queryKey: key,
        snapshot: IDLE_SNAPSHOT,
        observers: new Set(),
        options: null,
        invalidated: true,
        inFlight: null,
        abort: null,
        intervalMs: null,
        gcTimer: null,
        retryAt: 0,
        enabled: true,
      };
      this.entries.set(keyStr, entry);
    }
    return entry;
  }

  snapshotOf(key: QueryKey): QuerySnapshot {
    return this.getOrCreate(key).snapshot;
  }

  private emit(entry: Entry): void {
    for (const listener of entry.observers) listener();
  }

  private setSnapshot(entry: Entry, patch: Partial<QuerySnapshot>): void {
    entry.snapshot = { ...entry.snapshot, ...patch };
    this.emit(entry);
  }

  subscribe(keyStr: string, listener: () => void): () => void {
    const entry = this.entries.get(keyStr);
    if (!entry) return () => undefined;
    entry.observers.add(listener);
    if (entry.gcTimer) {
      clearTimeout(entry.gcTimer);
      entry.gcTimer = null;
    }
    return () => {
      entry.observers.delete(listener);
      if (entry.observers.size === 0) this.release(entry);
    };
  }

  private cancelRead(entry: Entry): void {
    entry.abort?.abort();
    entry.abort = null;
    entry.inFlight = null;
  }

  /** Only restart actively observed GETs stranded on the previous network. */
  resumeNetwork(): void {
    for (const entry of this.entries.values()) {
      if (!entry.observers.size || !entry.enabled) continue;
      const { error } = entry.snapshot;
      if (!entry.inFlight && !(isApiError(error) && (error.kind === 'network' || error.kind === 'timeout'))) continue;
      this.cancelRead(entry);
      void this.fetch(entry.keyStr, true);
    }
  }

  private pauseRead(entry: Entry): void {
    this.cancelDeferred(entry);
    if (entry.inFlight && entry.abort) {
      // Release immediately. A quick return to the page must start a fresh
      // read even if the previous fetch is still unwinding or backing off.
      this.cancelRead(entry);
      entry.invalidated = true;
      entry.snapshot = entry.snapshot.data === undefined ? IDLE_SNAPSHOT : { ...entry.snapshot, isFetching: false };
    }
  }

  private release(entry: Entry): void {
    this.stopInterval(entry);
    this.pauseRead(entry);
    if (entry.gcTimer) clearTimeout(entry.gcTimer);
    entry.gcTimer = setTimeout(() => {
      if (entry.observers.size === 0) {
        this.stopInterval(entry);
        this.entries.delete(entry.keyStr);
      }
    }, DEFAULT_GC_TIME);
  }

  /** Registers/refreshes observer options and triggers initial or stale fetches. */
  activate(keyStr: string, getOptions: () => QueryFetchOptions<unknown>, behavior: QueryBehavior): void {
    const entry = this.entries.get(keyStr);
    if (!entry) return;
    entry.options = getOptions();
    entry.enabled = behavior.enabled !== false;
    // Keep polling interval in sync with the latest behavior.
    const interval = behavior.refetchInterval ?? 0;
    if (interval > 0 && entry.enabled && entry.observers.size > 0) {
      if (entry.intervalMs !== interval) {
        this.stopInterval(entry);
        entry.intervalMs = interval;
        // One clock per key, even when the page and toolbar share a read.
        const poll = () => void this.fetch(keyStr, true);
        let timer = document.hidden ? undefined : setInterval(poll, interval);
        const onVisibility = () => {
          clearInterval(timer);
          if (document.hidden) {
            this.pauseRead(entry);
            return;
          }
          timer = setInterval(poll, interval);
          poll();
        };
        document.addEventListener('visibilitychange', onVisibility);
        entry.stopPolling = () => {
          clearInterval(timer);
          document.removeEventListener('visibilitychange', onVisibility);
        };
      }
    } else {
      this.stopInterval(entry);
    }
    // fetch already checks visibility, staleness and an in-flight read.
    void this.fetch(keyStr, false);
  }

  private stopInterval(entry: Entry): void {
    entry.stopPolling?.();
    entry.stopPolling = undefined;
    entry.intervalMs = null;
  }

  private cancelDeferred(entry: Entry): void {
    clearTimeout(entry.deferred);
    entry.deferred = undefined;
  }

  /** Fetches a query, deduping concurrent calls. Returns the in-flight promise. */
  fetch(keyStr: string, force: boolean): Promise<void> {
    const entry = this.entries.get(keyStr);
    if (!entry || !entry.options) return Promise.resolve();
    if (!entry.enabled || (entry.intervalMs && document.hidden)) return Promise.resolve();
    const opts = entry.options;
    if (entry.inFlight) return entry.inFlight;
    // One deferred read per active key. SSE invalidation and manual refresh
    // must respect the same server deadline as the normal retry path.
    const wait = entry.retryAt - Date.now();
    if (wait > 0) {
      if (entry.observers.size) entry.deferred ??= setTimeout(() => {
        entry.deferred = undefined;
        void this.fetch(keyStr, true);
      }, Math.min(wait, 0x7fffffff));
      return Promise.resolve();
    }
    this.cancelDeferred(entry);
    if (!force && !entry.invalidated && entry.snapshot.data !== undefined) {
      const staleMs = Date.now() - entry.snapshot.dataUpdatedAt;
      if (staleMs <= opts.staleTime) return Promise.resolve();
    }

    const controller = new AbortController();
    entry.abort = controller;
    entry.invalidated = false;
    const hasData = entry.snapshot.data !== undefined;
    this.setSnapshot(entry, {
      isFetching: true,
      status: hasData ? entry.snapshot.status : 'pending',
      error: hasData ? entry.snapshot.error : null,
    });

    // A save or stream event can invalidate this read while it is in flight.
    // Keep one pending refresh per key, without publishing the obsolete result.
    const refreshPending = () => entry.invalidated && entry.enabled && entry.observers.size > 0;
    const run = async (): Promise<void> => {
      let attempt = 0;
      for (;;) {
        try {
          const data = await opts.queryFn({ signal: controller.signal });
          if (controller.signal.aborted || refreshPending()) return;
          entry.snapshot = {
            data,
            error: null,
            dataUpdatedAt: Date.now(),
            status: 'success',
            isFetching: false,
          };
          this.emit(entry);
          return;
        } catch (error) {
          // release() and clear() already reset the snapshot. A new request
          // may own this entry by the time the abandoned one rejects.
          if (controller.signal.aborted) return;
          if (isApiError(error) && error.kind === 'aborted') {
            controller.abort();
            entry.snapshot = { ...entry.snapshot, isFetching: false, status: hasData ? entry.snapshot.status : 'idle' };
            this.emit(entry);
            return;
          }
          if (isApiError(error) && error.retryAfterS) entry.retryAt = Date.now() + error.retryAfterS * 1000;
          else if (refreshPending()) return;
          else if (opts.retry(attempt, error) && !(isApiError(error) && error.status === 429)) {
            attempt += 1;
            await new Promise<void>((resolve) => setTimeout(resolve, Math.min(4000, 600 * 2 ** attempt)));
            if (controller.signal.aborted || refreshPending()) return;
            continue;
          }
          entry.snapshot = {
            ...entry.snapshot,
            isFetching: false,
            status: 'error',
            error,
          };
          this.emit(entry);
          return;
        }
      }
    };

    const promise: Promise<void> = run().finally(() => {
      if (entry.inFlight === promise) {
        entry.inFlight = null;
        entry.abort = null;
        if (!controller.signal.aborted && refreshPending()) return this.fetch(keyStr, false);
      }
    });
    entry.inFlight = promise;
    return promise;
  }

  refetch(keyStr: string): Promise<void> {
    return this.fetch(keyStr, true);
  }

  /** Refetches active queries whose key starts with `queryKey`; marks others stale. */
  invalidateQueries(filter: { queryKey?: QueryKey } = {}): void {
    const prefix = filter.queryKey;
    for (const entry of this.entries.values()) {
      if (!keyMatches(entry.queryKey, prefix)) continue;
      entry.invalidated = true;
      if (entry.observers.size > 0 && entry.options && entry.enabled) {
        void this.fetch(entry.keyStr, true);
      }
    }
  }

  /** Cancels in-flight work, clears intervals and resets all cached data (logout/expiry). */
  clear(): void {
    for (const entry of this.entries.values()) {
      this.stopInterval(entry);
      if (entry.gcTimer) {
        clearTimeout(entry.gcTimer);
        entry.gcTimer = null;
      }
      entry.invalidated = true;
      entry.retryAt = 0;
      this.cancelDeferred(entry);
      this.cancelRead(entry);
      entry.enabled = true;
      entry.snapshot = IDLE_SNAPSHOT;
      this.emit(entry);
    }
  }
}

export function createQueryClient(): QueryClient {
  return new QueryClient();
}

export interface UseQueryOptions<T> extends QueryBehavior {
  queryFn: (context: { signal: AbortSignal }) => Promise<T>;
}

export interface UseQueryResult<T> {
  data: T | undefined;
  error: unknown;
  dataUpdatedAt: number;
  isLoading: boolean;
  isFetching: boolean;
  isError: boolean;
  isPlaceholderData: boolean;
  refetch: () => Promise<void>;
}

type InternalOptions = QueryFetchOptions<unknown> & { enabled: boolean };

/** React binding for QueryClient. Subscribes only to this query key's snapshot. */
export function useQuery<T>(client: QueryClient, options: UseQueryOptions<T>): UseQueryResult<T> {
  const keyStr = serializeQueryKey(options.queryKey);
  const enabled = options.enabled ?? true;
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const staleTime = options.staleTime ?? DEFAULT_STALE_TIME;
  const refetchInterval = options.refetchInterval;

  const subscribe = useCallback((notify: () => void) => {
    // A hidden consumer must not disable another component's active poller.
    if (!enabled) return () => undefined;
    const unsubscribe = client.subscribe(keyStr, notify);
    const getInternal = (): InternalOptions => {
      const o = optionsRef.current;
      return {
        queryFn: o.queryFn,
        staleTime: o.staleTime ?? DEFAULT_STALE_TIME,
        refetchInterval: o.refetchInterval,
        retry: o.retry ?? shouldRetryQuery,
        enabled: o.enabled ?? true,
      };
    };
    client.activate(keyStr, getInternal, {
      queryKey: optionsRef.current.queryKey,
      enabled,
      staleTime,
      refetchInterval,
    });
    return unsubscribe;
  }, [client, keyStr, enabled, staleTime, refetchInterval]);

  const current = () => enabled ? client.snapshotOf(options.queryKey) : IDLE_SNAPSHOT;
  const snapshot = useSyncExternalStore(subscribe, current, current);

  // keepPreviousData placeholder support.
  const placeholder = options.placeholderData === 'keepPrevious';
  const previousRef = useRef<{ keyStr: string; data: T | undefined }>({ keyStr, data: undefined });
  let data = snapshot.data as T | undefined;
  let isPlaceholderData = false;
  if (enabled && data === undefined && placeholder && previousRef.current.data !== undefined) {
    data = previousRef.current.data;
    isPlaceholderData = true;
  }
  if (snapshot.data !== undefined) {
    previousRef.current = { keyStr, data: snapshot.data as T };
  } else if (previousRef.current.keyStr !== keyStr && snapshot.data === undefined && !isPlaceholderData) {
    // Key changed to an uncached query while no placeholder applies.
    previousRef.current = { keyStr, data: undefined };
  }

  const isError = snapshot.status === 'error';
  const isLoading = enabled && data === undefined && (snapshot.status === 'idle' || snapshot.status === 'pending');

  return {
    data,
    error: snapshot.error,
    dataUpdatedAt: snapshot.dataUpdatedAt,
    isLoading,
    isFetching: snapshot.isFetching,
    isError,
    isPlaceholderData,
    refetch: () => enabled ? client.refetch(keyStr) : Promise.resolve(),
  };
}

/** Test/utility helper: subscribes to a query key snapshot outside React. */
export function observeQuery<T>(client: QueryClient, key: QueryKey, listener: (snapshot: QuerySnapshot<T>) => void): () => void {
  const keyStr = serializeQueryKey(key);
  return client.subscribe(keyStr, () => listener(client.snapshotOf(key) as QuerySnapshot<T>));
}

export function useSyncQuerySnapshot<T>(client: QueryClient, key: QueryKey): QuerySnapshot<T> {
  const keyStr = serializeQueryKey(key);
  return useSyncExternalStore(
    (listener) => client.subscribe(keyStr, listener),
    () => client.snapshotOf(key) as QuerySnapshot<T>,
    () => client.snapshotOf(key) as QuerySnapshot<T>,
  );
}
