import { createContext, lazy, Suspense, useContext, useEffect, useState, useSyncExternalStore, type ReactNode } from 'react';
import { createApiClient, type ApiClient } from '@/api/client';
import { createApi, type OwnMeshApi } from '@/api/endpoints';
import { createQueryClient, type QueryClient } from '@/api/queryClient';
import { consumeSse } from '@/api/sse';
import { createAuthStore, type AuthState, type AuthStore } from '@/stores/auth';
import { createDiagnosticsStore, type DiagnosticsStore } from '@/stores/diagnostics';
import { createLiveTrafficStore, type LiveTrafficState, type LiveTrafficStore } from '@/stores/liveTraffic';
import { createStepUpRunner, StepUpManager, type StepUpRunner } from '@/stores/stepUp';
import { createToastStore, type ToastStore } from '@/stores/toasts';

// Step-up and toast layers load on first use so the entry chunk stays within budget.
const LazyStepUpDialog = lazy(() => import('@/components/ui/StepUpDialog').then((m) => ({ default: m.StepUpDialog })));
const LazyToastHost = lazy(() => import('@/components/ui/ToastHost').then((m) => ({ default: m.ToastHost })));

export interface Runtime {
  /** Installed clients keep keys, proofs and authenticated session credentials outside the renderer. */
  nativeDeviceLogin?: () => Promise<'signed-in' | 'unavailable' | 'vault-unavailable'>;
  /** Supplied by an installed client after checking the native session origin. */
  nativeSessionHttps?: boolean;
  queryClient: QueryClient;
  apiClient: ApiClient;
  api: OwnMeshApi;
  authStore: AuthStore;
  diagnostics: DiagnosticsStore;
  toasts: ToastStore;
  stepUpManager: StepUpManager;
  stepUp: StepUpRunner;
  liveTraffic: LiveTrafficStore;
}

export interface RuntimeOptions {
  queryClient?: QueryClient;
  authStore?: AuthStore;
  apiClient?: ApiClient;
  api?: OwnMeshApi;
  fetchImpl?: typeof fetch;
  liveTraffic?: LiveTrafficStore;
}

const INVALIDATION_KEYS: Record<string, string[][]> = {
  devices: [['devices'], ['overview']],
  inventory: [['devices'], ['overview']],
  overview: [['overview']],
  access: [['access'], ['devices']],
  policy: [['access'], ['overview']],
  subscription: [['devices'], ['overview']],
  targets: [['devices'], ['access']],
  traffic: [['traffic'], ['overview']],
  sessions: [['sessions']],
  'trusted-devices': [['trusted-devices']],
};

export function createRuntime(options: RuntimeOptions = {}): Runtime {
  const queryClient = options.queryClient ?? createQueryClient();
  const authStore = options.authStore ?? createAuthStore();
  const diagnostics = createDiagnosticsStore();
  const toasts = createToastStore();
  const stepUpManager = new StepUpManager();
  let liveRef: LiveTrafficStore | null = null;

  const expireSession = () => {
    authStore.expire('session_expired');
    stepUpManager.abort();
    liveRef?.stop();
    queryClient.clear();
  };

  const apiClient =
    options.apiClient ??
    createApiClient({
      fetchImpl: options.fetchImpl,
      getCsrfToken: authStore.getCsrfToken,
      onSessionInvalid: expireSession,
      onError: (error, info) => diagnostics.record(error, info),
    });
  const api = options.api ?? createApi(apiClient);

  const liveTraffic =
    options.liveTraffic ??
    createLiveTrafficStore({
      transport: {
        onSessionInvalid: expireSession,
        fetchLive: (signal) => api.traffic.live(signal),
        openStream: async ({ signal, lastEventId, onEvent }) => {
          const response = await api.trafficStream.open({ signal, lastEventId });
          await consumeSse(response, onEvent, signal);
        },
        onInvalidate: (resources) => {
          const keys = new Set<string>();
          for (const resource of resources.length > 0 ? resources : ['overview']) {
            for (const group of INVALIDATION_KEYS[resource] ?? []) keys.add(group[0]);
          }
          for (const key of keys) void queryClient.invalidateQueries({ queryKey: [key] });
        },
        onReset: () => {
          void queryClient.invalidateQueries({ queryKey: ['traffic'] });
          void queryClient.invalidateQueries({ queryKey: ['overview'] });
        },
      },
    });
  liveRef = liveTraffic;

  const stepUp = createStepUpRunner(() => stepUpManager.request());

  return { queryClient, apiClient, api, authStore, diagnostics, toasts, stepUpManager, stepUp, liveTraffic };
}

const RuntimeContext = createContext<Runtime | null>(null);
/** A paired desktop can prepare the login form while its native transport starts. */
export const NativeLoginWait = createContext<ReactNode>(null);

function LiveTrafficLifecycle() {
  const { authStore, liveTraffic, queryClient } = useRuntime();
  const status = useSyncExternalStore(authStore.subscribe, () => authStore.getState().status);
  useEffect(() => {
    if (status !== 'authenticated') return liveTraffic.stop();
    liveTraffic.start({ pollOnDemand: true });
    // A stray online event must not interrupt a healthy connection or carry
    // an old session's recovery into a new sign-in.
    let interrupted: AuthState['session'] = null;
    const offline = () => { interrupted = authStore.getState().session; };
    const online = () => {
      const session = interrupted;
      interrupted = null;
      if (!session || session !== authStore.getState().session || document.hidden) return;
      queryClient.resumeNetwork();
      liveTraffic.resumeNetwork();
    };
    window.addEventListener('offline', offline);
    window.addEventListener('online', online);
    return () => {
      window.removeEventListener('offline', offline);
      window.removeEventListener('online', online);
      liveTraffic.stop();
    };
  }, [authStore, status, liveTraffic, queryClient]);
  return null;
}

function StepUpGate() {
  const { stepUpManager } = useRuntime();
  const req = useSyncExternalStore(stepUpManager.subscribe, stepUpManager.getState, stepUpManager.getState);
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    if (req.open) setMounted(true);
  }, [req.open]);
  if (!mounted) return null;
  return (
    <Suspense fallback={null}>
      <LazyStepUpDialog />
    </Suspense>
  );
}

function ToastGate() {
  const { toasts } = useRuntime();
  const toast = useSyncExternalStore(toasts.subscribe, toasts.getSnapshot, toasts.getSnapshot);
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    if (toast) setMounted(true);
  }, [toast]);
  if (!mounted) return null;
  return (
    <Suspense fallback={null}>
      <LazyToastHost />
    </Suspense>
  );
}

export function RuntimeProvider({
  children,
  runtime: provided,
  options,
}: {
  children: ReactNode;
  runtime?: Runtime;
  options?: RuntimeOptions;
}) {
  const [runtime] = useState<Runtime>(() => provided ?? createRuntime(options));
  return (
    <RuntimeContext.Provider value={runtime}>
      <LiveTrafficLifecycle />
      {children}
      <StepUpGate />
      <ToastGate />
    </RuntimeContext.Provider>
  );
}

export function useRuntime(): Runtime {
  const ctx = useContext(RuntimeContext);
  if (!ctx) throw new Error('useRuntime must be used inside <RuntimeProvider>');
  return ctx;
}

export function useApi(): OwnMeshApi {
  return useRuntime().api;
}

export function useAuthStoreInstance(): AuthStore {
  return useRuntime().authStore;
}

export function useAuthState(): AuthState {
  const store = useAuthStoreInstance();
  return useSyncExternalStore(store.subscribe, store.getState, store.getState);
}

export function useToasts(): ToastStore {
  return useRuntime().toasts;
}

export function useDiagnosticsStore(): DiagnosticsStore {
  return useRuntime().diagnostics;
}

export function useStepUpRunner(): StepUpRunner {
  return useRuntime().stepUp;
}

/** Whole live-traffic state (stable reference until a tick changes it). */
export function useLiveTrafficState(): LiveTrafficState {
  const { liveTraffic } = useRuntime();
  return useSyncExternalStore(liveTraffic.subscribe, liveTraffic.getState, liveTraffic.getState);
}

/**
 * Selector subscription: the component re-renders only when the selected value changes.
 * Selectors must return primitives or stable references (not fresh objects).
 */
export function useLiveTrafficSelector<T>(selector: (state: LiveTrafficState) => T): T {
  const { liveTraffic } = useRuntime();
  return useSyncExternalStore(
    liveTraffic.subscribe,
    () => selector(liveTraffic.getState()),
    () => selector(liveTraffic.getState()),
  );
}
