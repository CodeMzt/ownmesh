// Lightweight server-state store (replaces @tanstack/react-query to keep the first-load
// bundle small while preserving the same semantics used by the console: keyed cache,
// request dedupe + abort, retry with backoff for idempotent GETs, stale-time, polling
// intervals, keep-previous-data placeholders, targeted invalidation, and per-key
// subscriptions via useSyncExternalStore so only affected components re-render.
import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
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
  intervalId: ReturnType<typeof setInterval> | null;
  intervalMs: number | null;
  gcTimer: ReturnType<typeof setTimeout> | null;
  failureCount: number;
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
        intervalId: null,
        intervalMs: null,
        gcTimer: null,
        failureCount: 0,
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

  private release(entry: Entry): void {
    this.stopInterval(entry);
    if (entry.inFlight && entry.abort) {
      // Cancel in-flight requests when the last observer unmounts (route change).
      entry.abort.abort();
    }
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
    if (interval > 0 && entry.observers.size > 0) {
      if (entry.intervalMs !== interval) {
        this.stopInterval(entry);
        entry.intervalMs = interval;
        entry.intervalId = setInterval(() => {
          void this.fetch(keyStr, true);
        }, interval);
      }
    } else {
      this.stopInterval(entry);
    }
    if (behavior.enabled === false) return;
    const opts = entry.options;
    const stale = entry.invalidated || entry.snapshot.data === undefined || Date.now() - entry.snapshot.dataUpdatedAt > opts.staleTime;
    if (stale && !entry.inFlight) void this.fetch(keyStr, false);
  }

  deactivate(keyStr: string): void {
    const entry = this.entries.get(keyStr);
    if (entry && entry.observers.size === 0) this.stopInterval(entry);
  }

  private stopInterval(entry: Entry): void {
    if (entry.intervalId) {
      clearInterval(entry.intervalId);
      entry.intervalId = null;
    }
    entry.intervalMs = null;
  }

  /** Fetches a query, deduping concurrent calls. Returns the in-flight promise. */
  fetch(keyStr: string, force: boolean): Promise<void> {
    const entry = this.entries.get(keyStr);
    if (!entry || !entry.options) return Promise.resolve();
    if (!entry.enabled) return Promise.resolve();
    const opts = entry.options;
    if (entry.inFlight) return entry.inFlight;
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

    const run = async (): Promise<void> => {
      let attempt = 0;
      for (;;) {
        try {
          const data = await opts.queryFn({ signal: controller.signal });
          if (controller.signal.aborted) return;
          entry.failureCount = 0;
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
          if (controller.signal.aborted || (isApiError(error) && error.kind === 'aborted')) {
            entry.snapshot = { ...entry.snapshot, isFetching: false, status: hasData ? entry.snapshot.status : 'idle' };
            this.emit(entry);
            return;
          }
          if (opts.retry(attempt, error)) {
            attempt += 1;
            await new Promise<void>((resolve) => setTimeout(resolve, Math.min(4000, 600 * 2 ** attempt)));
            if (controller.signal.aborted) {
              entry.snapshot = { ...entry.snapshot, isFetching: false, status: hasData ? entry.snapshot.status : 'idle' };
              this.emit(entry);
              return;
            }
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

    const promise = run().finally(() => {
      if (entry.inFlight === promise) {
        entry.inFlight = null;
        entry.abort = null;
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
      if (entry.abort) entry.abort.abort();
      entry.abort = null;
      entry.inFlight = null;
      entry.failureCount = 0;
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

  const [snapshot, setSnapshot] = useState<QuerySnapshot>(() => client.snapshotOf(options.queryKey));
  // Re-sync when the key changes (render-time derived state pattern).
  const [trackedKey, setTrackedKey] = useState(keyStr);
  if (trackedKey !== keyStr) {
    setTrackedKey(keyStr);
    setSnapshot(client.snapshotOf(options.queryKey));
  }

  const staleTime = options.staleTime ?? DEFAULT_STALE_TIME;
  const refetchInterval = options.refetchInterval;

  useEffect(() => {
    const unsubscribe = client.subscribe(keyStr, () => setSnapshot(client.snapshotOf(optionsRef.current.queryKey)));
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
    setSnapshot(client.snapshotOf(optionsRef.current.queryKey));
    return () => {
      unsubscribe();
      client.deactivate(keyStr);
    };
  }, [client, keyStr, enabled, staleTime, refetchInterval]);

  // keepPreviousData placeholder support.
  const placeholder = options.placeholderData === 'keepPrevious';
  const previousRef = useRef<{ keyStr: string; data: T | undefined }>({ keyStr, data: undefined });
  let data = snapshot.data as T | undefined;
  let isPlaceholderData = false;
  if (data === undefined && placeholder && previousRef.current.data !== undefined) {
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
    refetch: () => client.refetch(keyStr),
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
