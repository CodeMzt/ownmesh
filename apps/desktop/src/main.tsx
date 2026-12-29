import { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import '@/styles/tokens.css';
import '@/styles/base.css';
import '@/styles/components.css';
import '@/styles/shell.css';
import './shell.css';
import { detectLocale, ensureCatalog, I18nProvider, readStoredLocale, useI18n } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { NativeLoginWait, RuntimeProvider, createRuntime, type Runtime } from '@/app/providers/runtime';
import { createLiveTrafficStore } from '@/stores/liveTraffic';
import { BrandWordmark } from '@/components/Brand';
import { Button } from '@/components/ui/Button';
import App from '@/app/App';
import { codeOf, desktop, desktopFetch, nativeActions, type FirstDeviceStatus } from './bridge';
import { FirstDeviceSetup, pickStatus } from './FirstDeviceSetup';
import { CancelReconnect } from './NetworkReconnect';

type BootView =
  | { kind: 'loading' }
  | { kind: 'reconnecting'; loginKey?: string }
  | { kind: 'setup'; status: FirstDeviceStatus | null; errorCode?: string | null }
  | { kind: 'ready'; nativeSessionHttps: boolean; loginKey?: string }
  | { kind: 'error' };

type BootState = Awaited<ReturnType<typeof desktop.state>>;

// Rust validates the configured service origin. The WebView's own URL
// describes only the local assets, not the connection used for sign-in.
function ready(state: BootState, status?: FirstDeviceStatus) {
  const { origin } = state;
  let nativeSessionHttps = false;
  if (typeof origin === 'string' && origin.startsWith('https://')) {
    try {
      nativeSessionHttps = new URL(origin).origin === origin;
    } catch {
      // Unknown or malformed origins retain the browser warning.
    }
  }
  // Retain an in-progress form only across a successful resume of the same
  // trusted instance. Any other outcome remounts it without the local draft.
  const loginKey = nativeSessionHttps && state.configured && !state.fail_closed &&
    state.session?.authenticated === false && state.instance_id && status?.isolated && status.origin === origin
    ? JSON.stringify([state.instance_id, origin]) : undefined;
  return { kind: 'ready' as const, nativeSessionHttps, loginKey };
}

function makeRuntime(checkNetwork: () => void): Runtime {
  const liveTraffic = createLiveTrafficStore({
    transport: { fetchLive: signal => runtime.api.traffic.live(signal) },
  });
  // A lost helper returns sign-in to the existing setup flow. Never replay a login.
  const runtime: Runtime = createRuntime({
    fetchImpl: (input, init) => desktopFetch(input, init, checkNetwork), liveTraffic,
  });
  runtime.nativeDeviceLogin = () => desktop.loginWithDeviceKey(checkNetwork);
  runtime.api.devices.action = nativeActions(runtime.api.devices.action);
  return runtime;
}

export function Root() {
  const [view, setView] = useState<BootView>({ kind: 'loading' });
  const checkSeqRef = useRef(0);
  const autoResumeAttemptedRef = useRef(false);
  const zh = useI18n().locale === 'zh-CN';

  const check = useCallback(() => {
    const seq = ++checkSeqRef.current;
    setView({ kind: 'loading' });
    const applyState = (rawStatus: FirstDeviceStatus | null, state: BootState) => {
      if (state.fail_closed) {
        setView({ kind: 'error' });
        return;
      }
      if (rawStatus !== null) {
        const status = pickStatus(rawStatus);
        if (!status) {
          setView({ kind: 'error' });
          return;
        }
        if (status.phase === 'waiting_for_network') {
          setView({ kind: 'setup', status, errorCode: null });
          return;
        }
        setView(state.configured ? ready(state, status) : { kind: 'error' });
        return;
      }
      setView(state.configured ? ready(state) : { kind: 'setup', status: null, errorCode: null });
    };
    void Promise.all([desktop.firstDeviceStatus(), desktop.state()])
      .then(([rawStatus, state]) => {
        if (seq !== checkSeqRef.current) return;
        const status = rawStatus !== null ? pickStatus(rawStatus) : null;
        if (!state.fail_closed && status?.phase === 'waiting_for_network' &&
            status.isolated === true && status.reconnect === true && !autoResumeAttemptedRef.current) {
          autoResumeAttemptedRef.current = true;
          setView({ kind: 'reconnecting', loginKey: ready(state, status).loginKey });
          void desktop.firstDeviceResume()
            .then(() => Promise.all([desktop.firstDeviceStatus(), desktop.state()]))
            .then(([nextStatus, nextState]) => {
              if (seq === checkSeqRef.current) applyState(nextStatus, nextState);
            })
            .catch((err: unknown) => {
              const errCode = codeOf(err) === 'CANCELLED' ? null : codeOf(err) || 'UNKNOWN';
              void Promise.all([desktop.firstDeviceStatus(), desktop.state()])
                .then(([nextStatus, nextState]) => {
                  if (seq !== checkSeqRef.current) return;
                  if (nextState.fail_closed) {
                    setView({ kind: 'error' });
                    return;
                  }
                  const parsed = nextStatus !== null ? pickStatus(nextStatus) : null;
                  if (parsed?.phase === 'ready' && nextState.configured) {
                    setView(ready(nextState));
                    return;
                  }
                  setView({ kind: 'setup', status: parsed ?? status, errorCode: errCode });
                })
                .catch(() => {
                  if (seq === checkSeqRef.current) setView({ kind: 'setup', status, errorCode: errCode });
                });
            });
          return;
        }
        applyState(rawStatus, state);
      })
      .catch(() => {
        if (seq === checkSeqRef.current) setView({ kind: 'error' });
      });
  }, []);

  const [runtime] = useState(() => makeRuntime(check));
  useEffect(() => {
    let active = true;
    check();
    let dispose: (() => void) | undefined;
    void desktop.onExpiry(() => {
      runtime.liveTraffic.stop();
      runtime.queryClient.clear();
      runtime.authStore.expire('session_expired');
    }).then(fn => {
      if (active) dispose = fn;
      else fn?.();
    }).catch(() => {
      if (active) {
        checkSeqRef.current += 1;
        setView({ kind: 'error' });
      }
    });
    return () => {
      active = false;
      checkSeqRef.current += 1;
      dispose?.();
    };
  }, [runtime, check]);

  const reconnect = view.kind === 'reconnecting' ? (
    <div className="desk-reconnect">
      <CancelReconnect />
    </div>
  ) : null;
  if (view.kind === 'ready' || (view.kind === 'reconnecting' && view.loginKey)) return (
    <RuntimeProvider key={view.loginKey} runtime={{ ...runtime, nativeSessionHttps: view.kind === 'reconnecting' || view.nativeSessionHttps }}>
      <NativeLoginWait.Provider value={reconnect}><App /></NativeLoginWait.Provider>
    </RuntimeProvider>
  );
  return <main className="om-boot" aria-live="polite">
    <BrandWordmark />
    {view.kind === 'loading' ? <p>{zh ? '正在检查本机信任状态…' : 'Checking device trust…'}</p>
      : view.kind === 'reconnecting' ? reconnect
      : view.kind === 'setup' ? (
        <FirstDeviceSetup
          initialStatus={view.status}
          initialErrorCode={view.errorCode ?? null}
          onReady={check}
          onRecheck={check}
        />
      ) : <>
        <h1>{zh ? '本机信任状态不可用' : 'Device trust unavailable'}</h1>
        <p>{zh ? '请先在本机完成受信任的实例配置，再重新检查。' : 'Complete trusted instance setup on this device, then check again.'}</p>
        <Button icon="refresh" onClick={check}>{zh ? '重新检查' : 'Check again'}</Button>
      </>}
  </main>;
}

if (typeof document !== 'undefined' && document.getElementById('root')) {
  const initialLocale = detectLocale(readStoredLocale());
  void ensureCatalog(initialLocale).catch(() => undefined).then(() => {
    const container = document.getElementById('root');
    if (!container) return;
    createRoot(container).render(
      <I18nProvider initialLocale={initialLocale}><ThemeProvider><Root /></ThemeProvider></I18nProvider>,
    );
  });
}
