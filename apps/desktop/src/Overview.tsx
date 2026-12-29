import { useCallback, useEffect, useRef, useState } from 'react';
import WebOverviewPage from '../../web/src/pages/OverviewPage';
import { useRouter } from '@/app/router';
import { useI18n } from '@/i18n';
import { Button } from '@/components/ui/Button';
import { Icon } from '@/components/icons';
import { useTheme } from '@/app/providers/ThemeProvider';
import { DesktopTools } from './Shell';
import { ComputerStage } from './ComputerStage';
import { NetworkReconnect } from './NetworkReconnect';
import './overview.css';
import { codeOf, desktop, type Inventory, type Target } from './bridge';
import { readRecentTarget, rememberTarget, usable, watchInventoryResume } from './recent';

const MAX_SHOWN = 3;

// The recent computer first, then other computers this desktop may open.
function pick(inventory: Inventory): Target[] {
  const reachable = inventory.targets.filter(t => usable(t, inventory, false) || usable(t, inventory, true));
  const recent = readRecentTarget();
  reachable.sort((a, b) => Number(b.target_id === recent) - Number(a.target_id === recent));
  return reachable.slice(0, MAX_SHOWN);
}

export function RecentComputers({ focus = false }: { focus?: boolean }) {
  const { navigate } = useRouter();
  const zh = useI18n().locale === 'zh-CN';
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [failed, setFailed] = useState(false);
  const [needsReconnect, setNeedsReconnect] = useState(false);
  const request = useRef(0);
  const load = useCallback(async () => {
    const id = ++request.current;
    try {
      const next = await desktop.inventory();
      if (id !== request.current) return;
      if (next.verified !== true || !(Date.parse(next.expires) > Date.now())) throw new Error();
      setInventory(next);
      setFailed(false);
      setNeedsReconnect(false);
    } catch (err) {
      if (id !== request.current) return;
      setInventory(null);
      setFailed(true);
      let engineDown = codeOf(err) === 'NETWORK_ENGINE_UNAVAILABLE';
      if (!engineDown) {
        const status = await Promise.resolve().then(() => desktop.firstDeviceStatus()).catch(() => null);
        if (id !== request.current) return;
        engineDown = status?.phase === 'waiting_for_network' && status.reconnect === true;
      }
      setNeedsReconnect(engineDown);
    }
  }, []);
  useEffect(() => {
    void load();
    const stop = watchInventoryResume(load, () => {
      request.current++;
      setInventory(null);
    });
    return () => {
      request.current++;
      stop();
    };
  }, [load]);

  // Never leave a selectable entry on screen beyond the signed grant.
  useEffect(() => {
    if (!inventory) return;
    const next = Math.min(Date.parse(inventory.expires),
      ...pick(inventory).map(t => Date.parse(t.certificate.not_after)));
    const timer = window.setTimeout(() => {
      setInventory(null);
      void load();
    }, Math.min(0x7fffffff, Math.max(0, next - Date.now())));
    return () => clearTimeout(timer);
  }, [inventory, load]);

  const open = (target: Target, where: 'remote' | 'files') => {
    if (!inventory || !(Date.parse(inventory.expires) > Date.now()) || !usable(target, inventory, where === 'files')) {
      void load();
      return;
    }
    rememberTarget(target.target_id);
    navigate(`/${where}/${target.target_id}`, { intent: where === 'files' ? 'browse' : 'remote-actions' });
  };
  const shown = inventory ? pick(inventory) : [];
  return <section className="desk-recent" aria-labelledby="desk-recent-title">
    <header className="desk-recent__head">
      <h1 id="desk-recent-title" tabIndex={-1}>{zh ? '我的电脑' : 'My computers'}</h1>
      <DesktopTools all={shown.length > 0} />
    </header>
    {failed ? <p className="desk-recent__note" role="status">
      {needsReconnect ? (
        <NetworkReconnect onReady={load} message={zh ? '组网连接已中断。重新连接组网后再打开电脑。' : 'Overlay network stopped. Reconnect to open your computers.'} />
      ) : <>
        {zh ? '暂时无法验证可访问的电脑。' : 'Could not verify which computers you can open.'}
        <Button size="sm" variant="ghost" icon="refresh" onClick={() => { void load(); }}>{zh ? '重试' : 'Try again'}</Button>
      </>}
    </p> : !inventory ? <p className="desk-recent__note" role="status">
      {zh ? '正在验证设备列表…' : 'Verifying devices…'}
    </p> : shown.length === 0 ? <p className="desk-recent__note">
      {zh ? '还没有可以远控或访问文件的电脑。在“设备”中添加电脑并授权后会显示在这里。'
        : 'No computer is available for remote desktop or files yet. Add and authorize one in Devices.'}
      <Button size="sm" variant="ghost" onClick={() => navigate('/devices')}>
        {zh ? '前往设备' : 'Open Devices'}
      </Button>
    </p> : <ComputerStage targets={shown} recent={readRecentTarget()} zh={zh} focus={focus} open={open} />}
  </section>;
}

export default function OverviewPage() {
  const { resolved } = useTheme();
  const zh = useI18n().locale === 'zh-CN';
  const [expanded, setExpanded] = useState(false);
  return <>
    <RecentComputers focus={resolved === 'dark'} />
    <details className="desk-management" onToggle={e => setExpanded(e.currentTarget.open)}>
      <summary><Icon name="orbit" size={18} />{zh ? '网络与服务' : 'Network & services'}
        <Icon name="chevron-down" size={16} />
      </summary>
      {expanded && <WebOverviewPage initialMap />}
    </details>
  </>;
}
