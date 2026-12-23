import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { useRouter } from '@/app/router';
import { useI18n } from '@/i18n';
import { Button } from '@/components/ui/Button';
import { StatusPill } from '@/components/ui/Badge';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { Icon } from '@/components/icons';
import { codeOf, desktop, type Inventory, type RemotePacing, type Target } from './bridge';
import { Files } from './Files';
import { openViewer, type RemoteSessionMode, type ViewerHandle } from './screen';

function grantHasClipboard(target: Target): boolean {
  return (target.grant as { clipboard?: unknown }).clipboard === true;
}

export function errorText(error: unknown, zh: boolean) {
  switch (codeOf(error)) {
    case 'GRANT_DENIED': case 'PATH_REJECTED':
      return zh ? '无访问权限。请刷新设备列表，确认授权。' : 'Access denied. Refresh the devices to check permissions.';
    case 'VAULT_UNAVAILABLE': case 'CREDENTIAL_MISSING': case 'CREDENTIAL_REQUIRED': case 'SIGNER_UNAVAILABLE':
      return zh ? '本机没有可用的安全凭据。请检查设备配对。' : 'Secure credentials unavailable. Check device pairing.';
    case 'TRUST_FAIL_CLOSED': case 'HOST_KEY_MISMATCH': case 'CERTIFICATE_INVALID':
      return zh ? '无法验证设备身份，连接已停止。' : 'Could not verify this device. Connection stopped.';
    case 'INPUT_TOO_LARGE':
      return zh ? '目录超过 4096 项，请选择更小的目录。' : 'More than 4,096 items. Choose a smaller directory.';
    case 'FILES_BUSY': case 'SESSION_ACTIVE':
      return zh ? '另一个会话正在使用中。' : 'Another session is in use.';
    case 'UNSUPPORTED':
      return zh ? '当前目标或构建不支持此操作。' : 'This operation is not supported for this target or build.';
    default:
      return zh ? '连接中断或暂时不可用，请重试。' : 'Connection interrupted or unavailable. Try again.';
  }
}

function clipboardErrorText(error: unknown, zh: boolean) {
  const code = codeOf(error);
  if (code === 'INPUT_TOO_LARGE') {
    return zh ? '剪贴板文本超过 65,536 字节。' : 'Clipboard text exceeds 65,536 bytes.';
  }
  if (code === 'INVALID_INPUT') {
    return zh ? '剪贴板文本不能为空或包含 NUL 字符。' : 'Clipboard text must be non-empty UTF-8 without NUL bytes.';
  }
  return errorText(error, zh);
}

function Viewer({ target }: { target: Target }) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh-CN';
  const area = useRef<HTMLDivElement>(null);
  const viewer = useRef<ViewerHandle | null>(null);
  const canControl = target.grant.remote === 'control';
  const canClipboard = canControl && grantHasClipboard(target);
  const [pacing, setPacing] = useState<RemotePacing>('balanced');
  const [state, setState] = useState<'idle' | 'starting' | 'connected' | 'closed' | 'failed'>('idle');
  const [effectiveMode, setEffectiveMode] = useState<RemoteSessionMode>('view');
  const [clipboardEnabled, setClipboardEnabled] = useState(false);
  const [captured, setCaptured] = useState(false);
  const [clipboardDraft, setClipboardDraft] = useState('');
  const [clipboardReadValue, setClipboardReadValue] = useState('');
  const [clipboardMessage, setClipboardMessage] = useState('');
  const [clipboardBusy, setClipboardBusy] = useState(false);
  const [credentialNeeded, setCredentialNeeded] = useState(false);
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [error, setError] = useState('');

  const clearSessionUi = useCallback(() => {
    setEffectiveMode('view');
    setClipboardEnabled(false);
    setCaptured(false);
    setClipboardDraft('');
    setClipboardReadValue('');
    setClipboardMessage('');
    setClipboardBusy(false);
    setCredentialNeeded(false);
  }, []);

  useLayoutEffect(() => () => {
    viewer.current?.stop();
    viewer.current = null;
  }, []);

  const start = (mode: RemoteSessionMode = 'view') => {
    if (!area.current || viewer.current) return;
    clearSessionUi();
    setError('');
    setState('starting');
    const notify = (next: 'connected' | 'closed' | 'failed', err?: unknown) => {
      if (next !== 'connected') {
        viewer.current = null;
        clearSessionUi();
      }
      if (next === 'failed') {
        setCredentialNeeded(codeOf(err) === 'CREDENTIAL_REQUIRED');
        setError(errorText(err, zh));
      }
      setState(next);
    };
    if (mode === 'control' && canControl) {
      setEffectiveMode('control');
      setClipboardEnabled(canClipboard);
      viewer.current = openViewer(area.current, target.target_id, notify, {
        preset: pacing,
        mode: 'control',
        clipboard: canClipboard,
        onSessionReady: (policy) => {
          setEffectiveMode(policy.mode);
          setClipboardEnabled(policy.mode === 'control' && policy.clipboard);
        },
      });
      return;
    }
    viewer.current = openViewer(area.current, target.target_id, notify, { preset: pacing });
  };

  const close = () => {
    viewer.current?.stop();
    viewer.current = null;
    clearSessionUi();
    setState('closed');
  };

  const changePacing = (next: RemotePacing) => {
    setPacing(next);
    viewer.current?.setPacing(next);
  };

  const toggleCapture = async () => {
    if (!viewer.current?.setCapture || effectiveMode !== 'control' || state !== 'connected') return;
    const next = !captured;
    try {
      await viewer.current.setCapture(next);
      setCaptured(next);
      setError('');
    } catch (err) {
      setError(errorText(err, zh));
    }
  };

  const sendClipboard = async () => {
    if (!viewer.current?.sendClipboard || effectiveMode !== 'control' || !clipboardEnabled || state !== 'connected') return;
    setClipboardBusy(true);
    setClipboardMessage('');
    try {
      const bytes = await viewer.current.sendClipboard(clipboardDraft);
      setClipboardDraft('');
      setClipboardMessage(zh ? `已发送 ${bytes} 字节。` : `Sent ${bytes} bytes.`);
    } catch (err) {
      setClipboardMessage(clipboardErrorText(err, zh));
    } finally {
      setClipboardBusy(false);
    }
  };

  const readClipboard = async () => {
    if (!viewer.current?.readClipboard || effectiveMode !== 'control' || !clipboardEnabled || state !== 'connected') return;
    setClipboardBusy(true);
    setClipboardMessage('');
    try {
      const text = await viewer.current.readClipboard();
      setClipboardReadValue(text);
      setClipboardMessage(zh ? '已从远端读取剪贴板。' : 'Read remote clipboard.');
    } catch (err) {
      setClipboardReadValue('');
      setClipboardMessage(clipboardErrorText(err, zh));
    } finally {
      setClipboardBusy(false);
    }
  };

  const promptPassword = async () => {
    setPasswordBusy(true);
    try {
      const result = await desktop.storePassword(target.target_id);
      if (result.saved) {
        setCredentialNeeded(false);
        setError(zh ? '桌面密码已保存到系统凭据库，请重新点击连接。' : 'Desktop password saved to the OS vault. Click connect again.');
      } else {
        setError(zh ? '已取消输入桌面密码。' : 'Desktop password entry cancelled.');
      }
    } catch (err) {
      setError(errorText(err, zh));
    } finally {
      setPasswordBusy(false);
    }
  };

  const active = state === 'starting' || state === 'connected';
  const showControlPill = effectiveMode === 'control' && active;
  const showClipboardPanel = state === 'connected' && effectiveMode === 'control' && clipboardEnabled;
  return <>
    <div className="desk-bar">
      <StatusPill tone={state === 'connected' ? 'ok' : 'neutral'} icon={showControlPill ? 'lock' : 'eye'}>
        {showControlPill
          ? (clipboardEnabled
              ? (zh ? '控制 · 剪贴板' : 'Control · Clipboard')
              : (zh ? '控制模式' : 'Control'))
          : (zh ? '仅观看' : 'View only')}
      </StatusPill>
      <div className="desk-bar__actions">
        {active
          ? <Button size="sm" icon="x" onClick={close}>{zh ? '断开' : 'Disconnect'}</Button>
          : <>
              <Button variant="primary" size="sm" icon="monitor" onClick={() => start('view')}>{zh ? '查看桌面' : 'View screen'}</Button>
              {canControl && (
                <Button size="sm" icon="lock" onClick={() => start('control')}>{zh ? '控制' : 'Control'}</Button>
              )}
            </>}
        {state === 'connected' && effectiveMode === 'control' && (
          <Button size="sm" icon="lock" onClick={() => { void toggleCapture(); }}>
            {captured ? (zh ? '释放输入' : 'Release input') : (zh ? '捕获输入' : 'Capture input')}
          </Button>
        )}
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
    {showClipboardPanel && (
      <div className="desk-clipboard" data-testid="remote-clipboard">
        <label htmlFor={`clip-send-${target.target_id}`} className="om-sr-only">
          {zh ? '发送到远端剪贴板的文本' : 'Text to send to remote clipboard'}
        </label>
        <input
          id={`clip-send-${target.target_id}`}
          type="text"
          value={clipboardDraft}
          disabled={clipboardBusy}
          placeholder={zh ? '手动输入要发送的文本…' : 'Text to send manually…'}
          onChange={e => setClipboardDraft(e.target.value)}
        />
        <Button size="sm" icon="upload" disabled={clipboardBusy || !clipboardDraft} onClick={() => { void sendClipboard(); }}>
          {zh ? '发送剪贴板' : 'Send clipboard'}
        </Button>
        <Button size="sm" icon="download" disabled={clipboardBusy} onClick={() => { void readClipboard(); }}>
          {zh ? '读取剪贴板' : 'Read clipboard'}
        </Button>
        {clipboardReadValue && (
          <output data-testid="remote-clipboard-value">{clipboardReadValue}</output>
        )}
        {clipboardMessage && <span role="status">{clipboardMessage}</span>}
      </div>
    )}
    <div className="desk-stage" aria-busy={state === 'starting'}>
      <div ref={area} className="desk-display" hidden={state !== 'connected'} />
      <div role="status" className={state === 'connected' ? 'om-sr-only' : 'desk-empty'}>
        <Icon name="monitor" size={34} strokeWidth={1.4} />
        {state === 'idle' && (canControl
          ? (canClipboard
              ? (zh ? '可选择仅观看或控制模式（支持手动剪贴板）。' : 'Choose View screen or Control (manual clipboard available).')
              : (zh ? '可选择仅观看或控制模式（剪贴板已关闭）。' : 'Choose View screen or Control (clipboard off).'))
          : (zh ? '仅显示画面，键盘、鼠标和剪贴板均已关闭。' : 'Keyboard, pointer and clipboard sharing are off.'))}
        {state === 'starting' && (zh ? '正在验证主机并连接…' : 'Verifying host and connecting…')}
        {state === 'connected' && (zh ? '已连接' : 'Connected')}
        {state === 'closed' && (zh ? '连接已结束，画面已清除。' : 'Disconnected. Screen cleared.')}
        {state === 'failed' && <>
          <span>{error}</span>
          {credentialNeeded && (
            <Button size="sm" icon="lock" loading={passwordBusy} onClick={() => { void promptPassword(); }}>
              {zh ? '输入桌面密码' : 'Enter desktop password'}
            </Button>
          )}
        </>}
      </div>
    </div>
  </>;
}

function usable(target: Target, inventory: Inventory, files: boolean) {
  return !target.revoked && !inventory.revoked_targets.includes(target.target_id)
    && target.certificate_valid_now && Date.parse(target.certificate.not_after) > Date.now()
    && (files ? ['read', 'write'].includes(target.grant.files) : ['view', 'control'].includes(target.grant.remote));
}

function LocalPairing({ zh, onPaired }: { zh: boolean; onPaired: () => void }) {
  const [needed, setNeeded] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  useEffect(() => {
    let active = true;
    desktop.deviceKeyNeeded().then(value => {
      if (active) setNeeded(value === true);
    }).catch(error => { if (active) setMessage(errorText(error, zh)); });
    return () => { active = false; };
  }, [zh]);

  async function register() {
    setBusy(true);
    setMessage('');
    try {
      await desktop.registerKey();
      setNeeded(false);
      onPaired();
    } catch (error) {
      switch (codeOf(error)) {
        case 'FRESH_LOGIN_REQUIRED':
          setMessage(zh ? '请重新登录后再配对。' : 'Sign in again to pair this computer.');
          break;
        case 'DEVICE_STATE_INVALID': case 'DEVICE_KEY_MISSING':
          setMessage(zh ? '请在安全设置中核对这台电脑的已注册密钥。' : 'Review the registered keys for this computer in Security.');
          break;
        default: setMessage(errorText(error, zh));
      }
    } finally { setBusy(false); }
  }
  if (!needed && !message) return null;
  return <div className="om-card desk-pairing">
    {needed && <>
      <p>{zh ? '启用远控和文件访问会为这台电脑注册独立的登录密钥和 SSH 密钥，私钥由系统凭据库保管。'
        : 'Pair this computer for remote desktop and files. Separate login and SSH keys are kept in the system vault.'}</p>
      <Button size="sm" loading={busy} onClick={register}>{zh ? '配对本机' : 'Pair this computer'}</Button>
    </>}
    {message && <p role="alert">{message}</p>}
  </div>;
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
    <LocalPairing zh={zh} onPaired={refresh} />
    {!inventory ? <div className="om-card desk-empty" role={error ? 'alert' : 'status'}>
      {error || (zh ? '正在验证设备列表…' : 'Verifying devices…')}
    </div> : <div className="desk-grid">
      <aside className="om-card desk-devices" aria-label={zh ? '目标设备' : 'Target devices'}>
        <h2>{zh ? '目标设备' : 'Target devices'}</h2>
        {inventory.targets.map(device => {
          const enabled = usable(device, inventory, files);
          const remoteLabel = device.grant.remote === 'control'
            ? (zh ? '控制' : 'Control')
            : (zh ? '仅观看' : 'View only');
          return <button type="button" className="desk-target" key={device.target_id}
            aria-pressed={selected === device.target_id} disabled={!enabled} onClick={() => select(device.target_id)}>
            <Icon name="laptop" size={20} /><span><bdi>{device.name}</bdi>
            <small>{enabled ? (files ? zh ? '只读' : 'Read only' : remoteLabel) : zh ? '不可访问' : 'Unavailable'}</small></span>
          </button>;
        })}
      </aside>
      {target ? <article className="om-card desk-workspace"
        key={[target.target_id, target.certificate.certificate_id, target.certificate.revision, target.grant.files, target.grant.remote, grantHasClipboard(target)].join(':')}>
        <h2><bdi>{target.name}</bdi></h2>
        {files ? <Files target={target} describe={errorText} /> : <Viewer target={target} />}
      </article> : <div className="om-card desk-empty" role="status"><Icon name="shield" size={28} />
        {inventory.targets.length ? denied : (zh ? '没有可用的目标设备。' : 'No target devices available.')}
      </div>}
    </div>}
  </section>;
}
