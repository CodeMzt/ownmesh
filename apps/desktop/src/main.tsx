import { useCallback, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import '@/styles/tokens.css';
import '@/styles/base.css';
import '@/styles/components.css';
import '@/styles/shell.css';
import './shell.css';
import { detectLocale, ensureCatalog, I18nProvider, readStoredLocale, useI18n } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { RuntimeProvider, createRuntime, type Runtime } from '@/app/providers/runtime';
import { createLiveTrafficStore } from '@/stores/liveTraffic';
import { BrandWordmark } from '@/components/Brand';
import { Button } from '@/components/ui/Button';
import App from '@/app/App';
import { desktop, desktopFetch, nativeActions, type FirstDeviceStatus } from './bridge';
import { FirstDeviceSetup, pickStatus } from './FirstDeviceSetup';

type BootView =
  | { kind: 'loading' }
  | { kind: 'setup'; status: FirstDeviceStatus | null }
  | { kind: 'ready' }
  | { kind: 'error' };

function makeRuntime(): Runtime {
  const liveTraffic = createLiveTrafficStore({
    transport: { fetchLive: signal => runtime.api.traffic.live(signal) },
  });
  const runtime: Runtime = createRuntime({ fetchImpl: desktopFetch, liveTraffic });
  runtime.api.devices.action = nativeActions(runtime.api.devices.action);
  return runtime;
}

export function Root() {
  const [runtime] = useState(makeRuntime);
  const [view, setView] = useState<BootView>({ kind: 'loading' });
  const checkSeqRef = useRef(0);
  const zh = useI18n().locale === 'zh-CN';

  const check = useCallback(() => {
    const seq = ++checkSeqRef.current;
    setView({ kind: 'loading' });
    void Promise.all([desktop.firstDeviceStatus(), desktop.state()])
      .then(([rawStatus, state]) => {
        if (seq !== checkSeqRef.current) return;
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
            setView({ kind: 'setup', status });
            return;
          }
          setView(state.configured ? { kind: 'ready' } : { kind: 'error' });
          return;
        }
        setView(state.configured ? { kind: 'ready' } : { kind: 'setup', status: null });
      })
      .catch(() => {
        if (seq === checkSeqRef.current) setView({ kind: 'error' });
      });
  }, []);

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

  if (view.kind === 'ready') return <RuntimeProvider runtime={runtime}><App /></RuntimeProvider>;
  return <main className="om-boot" aria-live="polite">
    <BrandWordmark />
    {view.kind === 'loading' ? <p>{zh ? '正在检查本机信任状态…' : 'Checking device trust…'}</p>
      : view.kind === 'setup' ? (
        <FirstDeviceSetup initialStatus={view.status} onReady={check} onRecheck={check} />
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
