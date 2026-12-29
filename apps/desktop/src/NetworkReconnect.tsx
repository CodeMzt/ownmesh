import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { useI18n } from '@/i18n';
import { codeOf, desktop, type FirstDeviceStatus } from './bridge';

export function CancelReconnect() {
  const zh = useI18n().locale === 'zh-CN';
  const [cancelling, setCancelling] = useState(false);
  const [slow, setSlow] = useState(false);
  const [joined, setJoined] = useState(false);
  useEffect(() => {
    if (cancelling || joined) return;
    // Only the original resume can declare readiness. Slow attempts can report
    // local progress without another network request or overlapping IPC calls.
    let current = true;
    const check = async () => {
      setSlow(true);
      const status = await desktop.firstDeviceStatus().catch(() => null);
      if (!current || status?.phase !== 'waiting_for_network' || !status.isolated || !status.reconnect) return;
      if (status.network_joined === true) setJoined(true);
      else timer = window.setTimeout(check, 8000);
    };
    let timer = window.setTimeout(check, 8000);
    return () => { current = false; window.clearTimeout(timer); };
  }, [cancelling, joined]);
  const cancel = () => {
    setCancelling(true);
    // Only the original resume settling releases the retry button.
    void desktop.firstDeviceCancel().catch(() => setCancelling(false));
  };
  return <>
    <span role="status">{joined
      ? (zh ? '组网已连接，正在等待服务响应…' : 'Network connected. Waiting for service…')
      : slow
        ? (zh ? '仍在连接组网，取消会保留配对。' : 'Joining the network. You’ll stay paired.')
        : (zh ? '正在重新连接组网…' : 'Reconnecting to the network…')}</span>
    <Button size="sm" loading={cancelling} loadingLabel={zh ? '正在取消…' : 'Cancelling…'} onClick={cancel}>
      {zh ? '取消' : 'Cancel'}
    </Button>
  </>;
}

// The same native wait stays cancellable when switching between Overview and Devices.
let active: Promise<FirstDeviceStatus> | undefined;

export function NetworkReconnect({ onReady, onError, message }: {
  onReady: () => void; onError?: (error: unknown) => void; message: string;
}) {
  const zh = useI18n().locale === 'zh-CN';
  const [waiting, setWaiting] = useState(active);
  const [retry, setRetry] = useState(false);
  const reconnect = () => {
    active ??= desktop.firstDeviceResume().finally(() => { active = undefined; });
    setRetry(false);
    setWaiting(active);
  };
  useEffect(() => {
    if (!waiting) return;
    let current = true;
    void waiting.then(status => {
      if (!current) return;
      setWaiting(undefined);
      if (status?.phase === 'ready') onReady();
      else setRetry(true);
    }, error => {
      if (!current) return;
      setWaiting(undefined);
      if (codeOf(error) === 'CANCELLED') return;
      if (onError) onError(error);
      else setRetry(true);
    });
    return () => { current = false; };
  }, [waiting, onReady, onError]);

  return waiting ? <CancelReconnect /> : <>
    <span>{retry ? (zh ? '组网尚未恢复，请稍后重试。' : 'Network still unavailable. Try again shortly.') : message}</span>
    <Button size="sm" variant="primary" icon="refresh" onClick={reconnect}>
      {zh ? '重新连接组网' : 'Reconnect network'}
    </Button>
  </>;
}
