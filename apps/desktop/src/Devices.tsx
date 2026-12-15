import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useRouter } from '@/app/router';
import { useI18n } from '@/i18n';
import { Button } from '@/components/ui/Button';
import { StatusPill } from '@/components/ui/Badge';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { Icon } from '@/components/icons';
import { codeOf, desktop, type Inventory, type RemotePacing, type Target } from './bridge';
import { Files } from './Files';
import { openViewer, type ViewerHandle } from './screen';

export function errorText(error: unknown, zh: boolean) {
  switch (codeOf(error)) {
    case 'GRANT_DENIED': case 'PATH_REJECTED':
      return zh ? '无访问权限。请刷新设备列表，确认授权。' : 'Access denied. Refresh the devices to check permissions.';
    case 'VAULT_UNAVAILABLE': case 'CREDENTIAL_MISSING': case 'SIGNER_UNAVAILABLE':
      return zh ? '本机没有可用的安全凭据。请检查设备配对。' : 'Secure credentials unavailable. Check device pairing.';
    case 'TRUST_FAIL_CLOSED': case 'HOST_KEY_MISMATCH': case 'CERTIFICATE_INVALID':
      return zh ? '无法验证设备身份，连接已停止。' : 'Could not verify this device. Connection stopped.';
    case 'INPUT_TOO_LARGE':
      return zh ? '目录超过 4096 项，请选择更小的目录。' : 'More than 4,096 items. Choose a smaller directory.';
    case 'FILES_BUSY': case 'SESSION_ACTIVE':
      return zh ? '另一个会话正在使用中。' : 'Another session is in use.';
    default:
      return zh ? '连接中断或暂时不可用，请重试。' : 'Connection interrupted or unavailable. Try again.';
  }
}

function Viewer({ target }: { target: Target }) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh-CN';
  const area = useRef<HTMLDivElement>(null);
  const viewer = useRef<ViewerHandle | null>(null);
  const [pacing, setPacing] = useState<RemotePacing>('balanced');
  const [state, setState] = useState<'idle' | 'starting' | 'connected' | 'closed' | 'failed'>('idle');
  const [error, setError] = useState('');
  useLayoutEffect(() => () => {
    viewer.current?.stop();
    viewer.current = null;
  }, []);
  const start = () => {
    if (!area.current || viewer.current) return;
    setState('starting');
    viewer.current = openViewer(area.current, target.target_id, (next, err) => {
      if (next !== 'connected') viewer.current = null;
      if (next === 'failed') setError(errorText(err, zh));
      setState(next);
    }, { preset: pacing });
  };
  const close = () => {
    viewer.current?.stop();
    viewer.current = null;
    setState('closed');
  };
  const changePacing = (next: RemotePacing) => {
    setPacing(next);
    viewer.current?.setPacing(next);
  };
  const active = state === 'starting' || state === 'connected';
  return <>
    <div className="desk-bar">
      <StatusPill tone={state === 'connected' ? 'ok' : 'neutral'} icon="eye">
        {zh ? '仅观看' : 'View only'}
      </StatusPill>
      <div className="desk-bar__actions">
        {active
          ? <Button size="sm" icon="x" onClick={close}>{zh ? '断开' : 'Disconnect'}</Button>
          : <Button variant="primary" size="sm" icon="monitor" onClick={start}>{zh ? '查看桌面' : 'View screen'}</Button>}
        <div className="desk-pacing" data-testid="remote-pacing" data-pacing={pacing}>
          <span className="desk-pacing__label">{t('remote.pacingLabel')}</span>
          <SegmentedControl<RemotePacing>
            size="sm"
            className="desk-pacing__control"
            ariaLabel={t('remote.pacingAriaLabel')}
            value={pacing}
            onChange={changePacing}
            options={[
              { value: 'smooth', label: t('remote.pacingSmooth') },
              { value: 'balanced', label: t('remote.pacingBalanced') },
              { value: 'low', label: t('remote.pacingLow') },
            ]}
          />
          <span className="desk-pacing__hint">{t('remote.pacingHint')}</span>
        </div>
      </div>
    </div>
    <div className="desk-stage" aria-busy={state === 'starting'}>
      <div ref={area} className="desk-display" hidden={state !== 'connected'} />
      <div role="status" className={state === 'connected' ? 'om-sr-only' : 'desk-empty'}>
        <Icon name="monitor" size={34} strokeWidth={1.4} />
        {state === 'idle' && (zh ? '仅显示画面，键盘、鼠标和剪贴板均已关闭。' : 'Keyboard, pointer and clipboard sharing are off.')}
        {state === 'starting' && (zh ? '正在验证主机并连接…' : 'Verifying host and connecting…')}
        {state === 'connected' && (zh ? '已连接' : 'Connected')}
        {state === 'closed' && (zh ? '连接已结束，画面已清除。' : 'Disconnected. Screen cleared.')}
        {state === 'failed' && error}
      </div>
    </div>
  </>;
}

function usable(target: Target, inventory: Inventory, files: boolean) {
  return !target.revoked && !inventory.revoked_targets.includes(target.target_id)
    && target.certificate_valid_now && Date.parse(target.certificate.not_after) > Date.now()
    && (files ? ['read', 'write'].includes(target.grant.files) : ['view', 'control'].includes(target.grant.remote));
}

export default function Devices() {
  const { location } = useRouter();
  const files = location.pathname.split('/')[1] === 'files';
  const zh = useI18n().locale === 'zh-CN';
  const [inventory, setInventory] = useState<Inventory | null>(null);
  const [selected, select] = useState(location.pathname.split('/')[2] ?? '');
  const [pending, setPending] = useState(true);
  const [error, setError] = useState('');
  const request = useRef(0);
  const refresh = useCallback(async () => {
    const id = ++request.current;
    setPending(true);
    try {
      const next = await desktop.inventory();
      if (id !== request.current) return;
      if (next.verified !== true || !(Date.parse(next.expires) > Date.now())) throw new Error();
      setInventory(next);
      setError('');
      select(previous => previous || next.targets.find(t => usable(t, next, files))?.target_id || '');
    } catch (err) {
      if (id !== request.current) return;
      setInventory(null);
      setError(errorText(err, zh));
    } finally {
      if (id === request.current) setPending(false);
    }
  }, [zh, files]);
  useEffect(() => {
    void refresh();
    const interval = window.setInterval(() => { if (!document.hidden) void refresh(); }, 15_000);
    const onVisibility = () => {
      if (document.hidden) { request.current++; setInventory(null); }
      else void refresh();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      request.current++;
      clearInterval(interval);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [refresh]);
  const item = inventory?.targets.find(t => t.target_id === selected);
  const deadline = Math.min(Date.parse(inventory?.expires ?? ''), Date.parse(item?.certificate.not_after ?? '') || Infinity);
  useEffect(() => {
    if (!Number.isFinite(deadline)) return;
    const timer = window.setTimeout(() => {
      setInventory(null);
      setError(zh ? '设备授权已过期，请刷新。' : 'Authorization expired. Refresh to reconnect.');
    }, Math.max(0, deadline - Date.now()));
    return () => clearTimeout(timer);
  }, [deadline, zh]);
  const target = item && inventory && deadline > Date.now() && usable(item, inventory, files) ? item : null;
  const title = files ? zh ? '文件浏览' : 'Files' : zh ? '远程桌面' : 'Remote desktop';
  const denied = zh ? '当前设备未获授权或证书已失效。' : 'No access or the device certificate has expired.';
  return <section className="desk">
    <div className="desk-heading">
      <h1 tabIndex={-1}>{title}</h1>
      <Button size="sm" icon="refresh" loading={pending} onClick={refresh}>{zh ? '刷新设备' : 'Refresh devices'}</Button>
    </div>
    {!inventory ? <div className="om-card desk-empty" role={error ? 'alert' : 'status'}>
      {error || (zh ? '正在验证设备列表…' : 'Verifying devices…')}
    </div> : <div className="desk-grid">
      <aside className="om-card desk-devices" aria-label={zh ? '目标设备' : 'Target devices'}>
        <h2>{zh ? '目标设备' : 'Target devices'}</h2>
        {inventory.targets.map(device => {
          const enabled = usable(device, inventory, files);
          return <button type="button" className="desk-target" key={device.target_id}
            aria-pressed={selected === device.target_id} disabled={!enabled} onClick={() => select(device.target_id)}>
            <Icon name="laptop" size={20} /><span><bdi>{device.name}</bdi>
            <small>{enabled ? (files ? zh ? '只读' : 'Read only' : zh ? '仅观看' : 'View only') : zh ? '不可访问' : 'Unavailable'}</small></span>
          </button>;
        })}
      </aside>
      {target ? <article className="om-card desk-workspace"
        key={[target.target_id, target.certificate.certificate_id, target.certificate.revision, target.grant.files, target.grant.remote].join(':')}>
        <h2><bdi>{target.name}</bdi></h2>
        {files ? <Files target={target} describe={errorText} /> : <Viewer target={target} />}
      </article> : <div className="om-card desk-empty" role="status"><Icon name="shield" size={28} />
        {inventory.targets.length ? denied : (zh ? '没有可用的目标设备。' : 'No target devices available.')}
      </div>}
    </div>}
  </section>;
}
