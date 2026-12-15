import { useEffect, useState } from 'react';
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
import { desktop, desktopFetch, nativeActions } from './bridge';

function makeRuntime(): Runtime {
  const liveTraffic = createLiveTrafficStore({
    transport: { fetchLive: signal => runtime.api.traffic.live(signal) },
  });
  const runtime: Runtime = createRuntime({ fetchImpl: desktopFetch, liveTraffic });
  runtime.api.devices.action = nativeActions(runtime.api.devices.action);
  return runtime;
}

function Root() {
  const [runtime] = useState(makeRuntime);
  const [ready, setReady] = useState<'loading' | 'setup' | 'ready' | 'error'>('loading');
  const zh = useI18n().locale === 'zh-CN';
  const check = () => {
    setReady('loading');
    void desktop.state().then(s => setReady(s.fail_closed ? 'error' : s.configured ? 'ready' : 'setup'))
      .catch(() => setReady('error'));
  };
  useEffect(() => {
    check();
    const unlisten = desktop.onExpiry(() => {
      runtime.liveTraffic.stop();
      runtime.queryClient.clear();
      runtime.authStore.expire('session_expired');
    }).catch(() => { setReady('error'); });
    return () => { void unlisten.then(fn => fn?.()); };
  }, [runtime]);
  if (ready === 'ready') return <RuntimeProvider runtime={runtime}><App /></RuntimeProvider>;
  return <main className="om-boot" aria-live="polite">
    <BrandWordmark />
    {ready === 'loading' ? <p>{zh ? '正在检查本机信任状态…' : 'Checking device trust…'}</p> : <>
      <h1>{ready === 'setup'
        ? zh ? '此设备尚未绑定' : 'No instance configured'
        : zh ? '本机信任状态不可用' : 'Device trust unavailable'}</h1>
      <p>{zh ? '请先在本机完成受信任的实例配置，再重新检查。' : 'Complete trusted instance setup on this device, then check again.'}</p>
      <Button icon="refresh" onClick={check}>{zh ? '重新检查' : 'Check again'}</Button>
    </>}
  </main>;
}

const initialLocale = detectLocale(readStoredLocale());
void ensureCatalog(initialLocale).catch(() => undefined).then(() => {
  createRoot(document.getElementById('root')!).render(
    <I18nProvider initialLocale={initialLocale}><ThemeProvider><Root /></ThemeProvider></I18nProvider>,
  );
});
