import { useApi, useRuntime } from '@/app/providers/runtime';
import { useQuery, type QueryClient } from './queryClient';

export const queryKeys = {
  overview: ['overview'] as const,
  devices: ['devices'] as const,
  access: ['access'] as const,
  traffic: ['traffic'] as const,
  trafficHistory: (range: string, source: string, device: string) => ['traffic', 'history', range, source, device] as const,
  sessions: ['sessions'] as const,
  trustedDevices: ['trusted-devices'] as const,
  instance: ['instance'] as const,
  restore: ['restore-status'] as const,
};

/** Public restore status; available even while quarantined. Missing endpoint degrades quietly. */
export function useRestoreStatusQuery(options: { enabled?: boolean } = {}) {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.restore,
    enabled: options.enabled,
    queryFn: ({ signal }) => api.restore.status(signal),
    staleTime: 15000,
    refetchInterval: 30000,
    retry: (failureCount, error) => failureCount < 1 && (error as { status?: number } | null)?.status !== 404,
  });
}

/** Instance discovery (GET /api/v1/well-known/mesh) — public. */
export function useInstanceQuery() {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.instance,
    queryFn: ({ signal }) => api.instance.get(signal),
    staleTime: 5 * 60_000,
    retry: (failureCount, error) => failureCount < 1 && (error as { status?: number } | null)?.status !== 404,
  });
}

export function useOverviewQuery(options: { enabled?: boolean } = {}) {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.overview,
    queryFn: ({ signal }) => api.overview.get(signal),
    staleTime: 15000,
    refetchInterval: 30000,
    enabled: options.enabled ?? true,
  });
}

export function useDevicesQuery(options: { enabled?: boolean } = {}) {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.devices,
    queryFn: ({ signal }) => api.devices.list(signal),
    staleTime: 15000,
    refetchInterval: 30000,
    enabled: options.enabled ?? true,
  });
}

export function useAccessQuery(options: { enabled?: boolean } = {}) {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.access,
    queryFn: ({ signal }) => api.access.get(signal),
    staleTime: 30000,
    enabled: options.enabled ?? true,
  });
}

export function useSessionsQuery(enabled = true) {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.sessions,
    queryFn: ({ signal }) => api.sessions.list(signal),
    staleTime: 15000,
    refetchInterval: 30000,
    enabled,
  });
}

export function useTrustedDevicesQuery(enabled = true) {
  const api = useApi();
  const { queryClient } = useRuntime();
  return useQuery(queryClient, {
    queryKey: queryKeys.trustedDevices,
    queryFn: ({ signal }) => api.trustedDevices.list(signal),
    staleTime: 15000,
    refetchInterval: 30000,
    enabled,
  });
}

/* ------------------------------------------------------------------------- */
/* Targeted invalidation helpers (08 §4.2: no blanket refetch after actions)  */
/* ------------------------------------------------------------------------- */
const DEVICE_KEYS: string[] = ['devices', 'overview', 'access', 'traffic', 'sessions'];

export function invalidateDeviceQueries(qc: QueryClient): void {
  for (const key of DEVICE_KEYS) qc.invalidateQueries({ queryKey: [key] });
}

export function invalidateAccessQueries(qc: QueryClient): void {
  for (const key of ['access', 'devices', 'overview']) qc.invalidateQueries({ queryKey: [key] });
}

export function invalidateSessionQueries(qc: QueryClient): void {
  for (const key of ['sessions', 'overview']) qc.invalidateQueries({ queryKey: [key] });
}

export function invalidateTrustedQueries(qc: QueryClient): void {
  for (const key of ['trusted-devices', 'sessions']) qc.invalidateQueries({ queryKey: [key] });
}
