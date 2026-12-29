import { useCallback, useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from 'react';
import { useRuntime } from '@/app/providers/runtime';
import { Link, useRouter } from '@/app/router';
import { useI18n } from '@/i18n';
import { Button } from '@/components/ui/Button';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { MenuButton } from '@/components/ui/Menu';
import { StatusPill } from '@/components/ui/Badge';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { Icon } from '@/components/icons';
import { codeOf, desktop, type Inventory, type Pairing, type RemotePacing, type Target } from './bridge';
import { Files } from './Files';
import { NetworkReconnect } from './NetworkReconnect';
import { openViewer, type RemoteSessionMode, type ViewerHandle } from './screen';
import { readRecentTarget, rememberTarget, usable, watchInventoryResume } from './recent';

function grantHasClipboard(target: Target): boolean {
  return (target.grant as { clipboard?: unknown }).clipboard === true;
}

export function errorText(error: unknown, zh: boolean) {
  switch (codeOf(error)) {
    case 'GRANT_DENIED': case 'PATH_REJECTED':
      return zh ? '无访问权限。请刷新设备列表，确认授权。' : 'Access denied. Refresh the devices to check permissions.';
    case 'AUTH_REJECTED':
      return zh ? '主机拒绝了本机的 SSH 密钥。请检查设备配对和授权。' : 'The host rejected this computer’s SSH key. Check pairing and permissions.';
    case 'DESKTOP_PASSWORD_REJECTED':
      return zh ? '主机拒绝了桌面密码，请重新输入。' : 'The host rejected the desktop password. Enter it again.';
    case 'DESKTOP_PASSWORD_LIMIT':
      return zh ? '主机暂时限制密码尝试，请稍后重试。' : 'Too many password attempts. Try again later.';
    case 'CREDENTIAL_REQUIRED':
      return zh ? '本机尚未保存这台电脑的桌面密码。' : 'No desktop password is saved for this host.';
    case 'VAULT_UNAVAILABLE':
      return zh ? '系统凭据库不可用。请启用或解锁凭据库后重试。' : 'The system vault is unavailable. Enable or unlock it and try again.';
    case 'DEVICE_KEY_MISSING':
      return zh ? '本机尚未配对。请先配对本机，再连接远程桌面或访问文件。' : 'Pair this computer first to use remote desktop and files.';
    case 'SIGNER_UNAVAILABLE': case 'SIGNER_ERROR':
      return zh ? '本机签名密钥不可用。请在安全设置中核对已注册的密钥。' : 'The device signing key is unavailable. Check the registered key in Security.';
    case 'TRUST_FAIL_CLOSED': case 'HOST_KEY_MISMATCH': case 'CERTIFICATE_INVALID':
      return zh ? '无法验证设备身份，连接已停止。' : 'Could not verify this device. Connection stopped.';
    case 'INPUT_TOO_LARGE':
      return zh ? '目录超过 4096 项，请选择更小的目录。' : 'More than 4,096 items. Choose a smaller directory.';
    case 'FILES_BUSY': case 'SESSION_ACTIVE':
      return zh ? '另一个会话正在使用中。' : 'Another session is in use.';
    case 'UNSUPPORTED':
      return zh ? '当前目标或构建不支持此操作。' : 'This operation is not supported for this target or build.';
    case 'TIMEOUT':
      return zh ? '等待连接超时，请重试。' : 'Connection timed out. Try again.';
    case 'NETWORK_OFFLINE': case 'TRANSPORT_LOST': case 'NETWORK_UNAVAILABLE': case 'NETWORK_ERROR':
      return zh ? '连不上这台电脑。确认两台电脑都已连上组网、对方的主机代理正在运行，然后重试。'
        : 'Could not reach this computer. Check that both computers are on the network and its host agent is running, then try again.';
    case 'NETWORK_ENGINE_UNAVAILABLE':
      return zh ? '组网进程已停止。请重新连接组网后再试。'
        : 'The overlay network engine stopped. Reconnect the network and try again.';
    case 'SESSION_INVALID':
      return zh ? '登录已过期。请重新登录后再试。' : 'Your sign-in expired. Sign in again and retry.';
    case 'INVENTORY_EXPIRED': case 'INVENTORY_REQUIRED': case 'INVENTORY_CHANGED':
      return zh ? '设备授权需要更新。请点“刷新设备”后重试。' : 'Device authorization needs an update. Select Refresh devices, then try again.';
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

function Viewer({ target, deadline, request, onlineCheck, refresh, actions }: {
  target: Target; deadline: number; request: React.RefObject<number>;
  onlineCheck: number; refresh: (backOnline: boolean, after?: number) => Promise<void>;
  actions: React.RefObject<HTMLDivElement | null>;
}) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh-CN';
  const area = useRef<HTMLDivElement>(null);
  const viewer = useRef<ViewerHandle | null>(null);
  // The native session follows renewed inventories but pins its original certificate.
  const verifiedUntil = useRef(deadline);
  useLayoutEffect(() => { verifiedUntil.current = deadline; }, [deadline]);
  const canControl = target.grant.remote === 'control';
  const canClipboard = canControl && grantHasClipboard(target);
  const [pacing, setPacing] = useState<RemotePacing>('balanced');
  const [state, setState] = useState<'idle' | 'starting' | 'connected' | 'closed' | 'failed'>('idle');
  const [hostVerified, setHostVerified] = useState(false);
  const [interrupted, setInterrupted] = useState<{
    after: number; until: number; check?: Promise<boolean>;
  } | null>(null);
  const [effectiveMode, setEffectiveMode] = useState<RemoteSessionMode>('view');
  const [clipboardEnabled, setClipboardEnabled] = useState(false);
  const [captured, setCaptured] = useState(false);
  const [acquiring, setAcquiring] = useState(false);
  const [tool, setTool] = useState<'clipboard' | 'pacing' | null>(null);
  const [clipboardDraft, setClipboardDraft] = useState('');
  const [clipboardReadValue, setClipboardReadValue] = useState('');
  const [clipboardMessage, setClipboardMessage] = useState('');
  const [clipboardBusy, setClipboardBusy] = useState(false);
  const [credentialMode, setCredentialMode] = useState<RemoteSessionMode | null>(null);
  const [remember, setRemember] = useState(false);
  const [forgetOpen, setForgetOpen] = useState(false);
  const [forgetError, setForgetError] = useState('');
  const [forgotten, setForgotten] = useState(false);
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [error, setError] = useState('');
  const [lastMode, setLastMode] = useState<RemoteSessionMode>('view');
  const [closedReason, setClosedReason] = useState<'ended' | 'cancelled' | 'sleep'>('ended');

  const clearClipboardUi = useCallback(() => {
    setClipboardDraft('');
    setClipboardReadValue('');
    setClipboardMessage('');
    setClipboardBusy(false);
  }, []);

  const clearSessionUi = useCallback(() => {
    setTool(null);
    setEffectiveMode('view');
    setClipboardEnabled(false);
    setCaptured(false);
    setAcquiring(false);
    clearClipboardUi();
    setCredentialMode(null);
    setRemember(false);
    setForgotten(false);
  }, [clearClipboardUi]);

  useLayoutEffect(() => {
    window.addEventListener('pagehide', clearClipboardUi);
    return () => {
      window.removeEventListener('pagehide', clearClipboardUi);
      viewer.current?.stop();
      viewer.current = null;
      clearClipboardUi();
    };
  }, [clearClipboardUi]);

  useEffect(() => {
    if (!canClipboard) clearClipboardUi();
  }, [canClipboard, clearClipboardUi]);

  const start = (mode: RemoteSessionMode = 'view', passwordAttempt?: string, automatic = false) => {
    if (!area.current || viewer.current) return;
    // A one-use password is consumed by this attempt. Only a successful
    // remembered login or a session opened from the vault can be restored.
    const canRestore = !automatic && (!passwordAttempt || remember);
    clearSessionUi();
    setError('');
    setClosedReason('ended');
    setInterrupted(null);
    setLastMode(mode);
    setHostVerified(false);
    setState('starting');
    let established = false;
    const notify = (next: 'connected' | 'closed' | 'failed', err?: unknown, check?: Promise<boolean>) => {
      if (next === 'connected') {
        established = true;
      } else {
        viewer.current = null;
        clearSessionUi();
      }
      if (next === 'closed') {
        setClosedReason(codeOf(err) === 'SLEEP_PAUSED' ? 'sleep' : 'ended');
      }
      if (established && canRestore && !document.hidden && document.hasFocus() &&
          (check || codeOf(err) === 'NETWORK_OFFLINE')) {
        const until = Math.min(verifiedUntil.current, Date.parse(target.certificate.not_after), Date.now() + 5000);
        setInterrupted({ after: request.current, until, check });
      }
      if (next === 'failed') {
        const code = codeOf(err);
        if (code === 'CREDENTIAL_REQUIRED' || code === 'DESKTOP_PASSWORD_REJECTED') {
          setCredentialMode(mode);
        }
        setError(errorText(err, zh));
      }
      setState(next);
    };
    const options = { preset: pacing, passwordAttempt, onHostVerified: () => setHostVerified(true) };
    if (mode === 'control' && canControl) {
      setEffectiveMode('control');
      setClipboardEnabled(canClipboard);
      viewer.current = openViewer(area.current, target.target_id, notify, {
        ...options,
        mode: 'control',
        clipboard: canClipboard,
        onCaptureChange: setCaptured,
        onSessionReady: (policy) => {
          setEffectiveMode(policy.mode);
          const allowed = policy.mode === 'control' && policy.clipboard;
          setClipboardEnabled(allowed);
          if (!allowed) clearClipboardUi();
        },
      });
      return;
    }
    viewer.current = openViewer(area.current, target.target_id, notify, options);
  };

  // The parent publishes this signal only after verifying a fresh inventory.
  // A changed target, certificate or grant unmounts this keyed viewer first.
  const resume = useEffectEvent(() => start('view', undefined, true));
  useEffect(() => {
    if (!interrupted) return;
    const remaining = Math.min(interrupted.until, verifiedUntil.current) - Date.now();
    if (document.hidden || !document.hasFocus() || remaining <= 0) {
      setInterrupted(null);
      return;
    }
    const verified = onlineCheck > interrupted.after && onlineCheck === request.current;
    if (verified && !interrupted.check) {
      resume();
      return;
    }
    let current = true;
    let retry: number | undefined;
    const cancel = () => { current = false; setInterrupted(null); };
    const timer = window.setTimeout(cancel, remaining);
    window.addEventListener('blur', cancel);
    // A remote host restart does not raise a browser "online" event.
    // Recheck trust once after native confirmation, inside the same deadline.
    void interrupted.check?.then(lost => {
      if (!current) return;
      if (!lost) return cancel();
      // An online event may have already verified this same interruption.
      if (verified) {
        setInterrupted({ ...interrupted, check: undefined });
        return;
      }
      retry = window.setTimeout(() => {
        if (!current || document.hidden || !document.hasFocus() ||
            Date.now() >= Math.min(interrupted.until, verifiedUntil.current)) return;
        setInterrupted({ after: interrupted.after, until: interrupted.until });
        void refresh(true, interrupted.after);
      }, 2000);
    });
    return () => {
      current = false;
      clearTimeout(timer);
      clearTimeout(retry);
      window.removeEventListener('blur', cancel);
    };
  }, [interrupted, onlineCheck, request, refresh]);

  const close = () => {
    const wasStarting = state === 'starting' || !!interrupted;
    setInterrupted(null);
    viewer.current?.stop();
    viewer.current = null;
    clearSessionUi();
    setClosedReason(wasStarting ? 'cancelled' : 'ended');
    setState('closed');
  };

  const changePacing = (next: RemotePacing) => {
    setPacing(next);
    viewer.current?.setPacing(next);
  };

  const toggleCapture = async () => {
    const active = viewer.current;
    if (!active?.setCapture || effectiveMode !== 'control' || state !== 'connected') return;
    if (acquiring) return;
    const next = !captured;
    if (next) setAcquiring(true);
    try {
      const actual = await active.setCapture(next);
      if (active !== viewer.current) return;
      setCaptured(actual);
      setError('');
    } catch (err) {
      if (active === viewer.current) setError(errorText(err, zh));
    } finally {
      if (next && active === viewer.current) setAcquiring(false);
    }
  };

  const sendClipboard = async () => {
    const active = viewer.current;
    if (!active?.sendClipboard || effectiveMode !== 'control' || !clipboardEnabled || state !== 'connected') return;
    setClipboardBusy(true);
    setClipboardMessage('');
    try {
      const bytes = await active.sendClipboard(clipboardDraft);
      if (active !== viewer.current) return;
      setClipboardDraft('');
      setClipboardMessage(zh ? `已发送 ${bytes} 字节。` : `Sent ${bytes} bytes.`);
    } catch (err) {
      if (active === viewer.current) setClipboardMessage(clipboardErrorText(err, zh));
    } finally {
      if (active === viewer.current) setClipboardBusy(false);
    }
  };

  const readClipboard = async () => {
    const active = viewer.current;
    if (!active?.readClipboard || effectiveMode !== 'control' || !clipboardEnabled || state !== 'connected') return;
    setClipboardBusy(true);
    setClipboardMessage('');
    try {
      const text = await active.readClipboard();
      if (active !== viewer.current) return;
      setClipboardReadValue(text);
      setClipboardMessage(zh ? '已从远端读取剪贴板。' : 'Read remote clipboard.');
    } catch (err) {
      if (active !== viewer.current) return;
      setClipboardReadValue('');
      setClipboardMessage(clipboardErrorText(err, zh));
    } finally {
      if (active === viewer.current) setClipboardBusy(false);
    }
  };

  const promptPassword = async () => {
    const surface = area.current;
    if (!credentialMode || !surface || viewer.current || passwordBusy || forgetOpen) return;
    setPasswordBusy(true);
    setForgotten(false);
    try {
      const result = await desktop.promptPassword(target.target_id, remember);
      // No passphrase crosses IPC. Discard an unused native attempt on a late prompt response.
      const stale = area.current !== surface || viewer.current || document.hidden;
      if (stale || result.target_id !== target.target_id) {
        if (result.attempt_id) void desktop.cancelPassword(result.attempt_id).catch(() => undefined);
        if (!stale) {
          setCredentialMode(null);
          setError(errorText({ code: 'TRUST_FAIL_CLOSED' }, zh));
        }
      } else if (result.attempt_id) {
        start(credentialMode, result.attempt_id);
      } else {
        setError(zh ? '已取消输入桌面密码。' : 'Desktop password entry cancelled.');
      }
    } catch (err) {
      setError(codeOf(err) === 'INVALID_INPUT'
        ? (zh ? '请输入非空的桌面密码。' : 'Enter a non-blank desktop password.')
        : errorText(err, zh));
    } finally {
      setPasswordBusy(false);
    }
  };

  const askForget = () => {
    setForgetError('');
    setForgetOpen(true);
  };
  const forgetPassword = async () => {
    const surface = area.current;
    if (!surface || viewer.current || passwordBusy || !forgetOpen) return;
    setPasswordBusy(true);
    try {
      const result = await desktop.forgetPassword(target.target_id);
      if (area.current !== surface) return;
      if (result?.target_id !== target.target_id || result?.cleared !== true) {
        setForgetError(errorText({ code: 'TRUST_FAIL_CLOSED' }, zh));
        return;
      }
      setForgetOpen(false);
      setForgotten(true);
    } catch (err) {
      setForgetError(errorText(err, zh));
    } finally {
      setPasswordBusy(false);
    }
  };

  const forgetLabel = zh ? '忘记桌面密码' : 'Forget desktop password';
  const idle = state === 'idle' && !forgotten;
  const pacingLabel = zh ? '画面流畅度' : 'Motion quality';
  const togglePacing = () => setTool(tool === 'pacing' ? null : 'pacing');
  const active = state === 'starting' || state === 'connected' || !!interrupted;
  const canUseClipboard = state === 'connected' && effectiveMode === 'control' && clipboardEnabled;
  return <>
    <div className="desk-bar desk-remote-bar" data-idle={idle}>
      {idle ? <Icon name="monitor" size={42} strokeWidth={1.3} /> : <StatusPill tone={state === 'connected' ? 'ok' : 'neutral'} icon={captured ? 'lock' : 'eye'}>
        {captured ? (zh ? '控制中' : 'Controlling')
          : state === 'connected' && effectiveMode === 'control' ? (zh ? '等待接管' : 'Ready to control')
          : !active && canControl ? (zh ? '可接管' : 'Control available')
          : (zh ? '仅观看' : 'View only')}
      </StatusPill>}
      <div className="desk-bar__actions" role="group" aria-label={target.name} ref={actions} tabIndex={-1}>
        {active
          ? <Button size="sm" icon="x" onClick={close}>
              {state === 'starting' || interrupted ? (zh ? '取消' : 'Cancel') : (zh ? '断开' : 'Disconnect')}
            </Button>
          : credentialMode ? <Button size="sm" icon="x" disabled={passwordBusy}
              onClick={() => { clearSessionUi(); setState('idle'); }}>
              {zh ? '取消' : 'Cancel'}
            </Button> : <>
              <Button variant="primary" size="sm" icon="monitor" disabled={passwordBusy} onClick={() => start('view')}>{zh ? '查看桌面' : 'View screen'}</Button>
              {canControl && (
                <Button size="sm" icon="lock" disabled={passwordBusy} onClick={() => start('control')}>{zh ? '控制' : 'Control'}</Button>
              )}
            </>}
        {state === 'connected' && canControl && lastMode === 'view' && (
          <Button size="sm" icon="lock" variant="primary"
            title={zh ? '重新连接为控制模式，接管前不会发送输入' : 'Reconnect in control mode. Input remains off until captured.'}
            onClick={() => { close(); start('control'); }}>
            {zh ? '切换到控制' : 'Switch to control'}
          </Button>
        )}
        {state === 'connected' && effectiveMode === 'control' && (
          <Button size="sm" icon="lock" variant={captured ? 'secondary' : 'primary'} loading={acquiring}
            title={captured ? (zh ? '右 Ctrl 释放输入' : 'Right Ctrl to release input') : (zh ? '接管键盘和鼠标' : 'Take control of keyboard and mouse')}
            onClick={() => { void toggleCapture(); }}>
            {captured ? (zh ? '释放输入' : 'Release input') : (zh ? '捕获输入' : 'Capture input')}
            {captured && <kbd aria-hidden="true">{zh ? '右 Ctrl' : 'Right Ctrl'}</kbd>}
          </Button>
        )}
        {canUseClipboard && (
          <Button size="sm" variant="ghost" aria-expanded={tool === 'clipboard'}
            onClick={() => setTool(tool === 'clipboard' ? null : 'clipboard')}>
            {zh ? '剪贴板' : 'Clipboard'}
          </Button>
        )}
        {active ? <Button size="sm" variant="ghost" aria-expanded={tool === 'pacing'} onClick={togglePacing}>
          {pacingLabel}
        </Button> : (state === 'idle' || state === 'closed') && !forgotten && <MenuButton
          label={zh ? '更多连接选项' : 'More connection options'}
          items={[
            { id: 'pacing', label: pacingLabel, icon: 'monitor', onSelect: togglePacing },
            { id: 'forget', label: forgetLabel, icon: 'lock', onSelect: askForget },
          ]}
        />}
      </div>
    </div>
    {forgetOpen && <ConfirmDialog open title={<>{forgetLabel} · <bdi>{target.name}</bdi></>}
      body={zh ? '只清除本机保存的密码。下次连接需要重新输入，远端密码不变。'
        : 'This removes the saved copy from this computer. You’ll need to enter it again. The host password won’t change.'}
      confirmLabel={zh ? '忘记' : 'Forget'} initialFocus="cancel" busy={passwordBusy}
      onConfirm={() => { void forgetPassword(); }} onCancel={() => setForgetOpen(false)}>
      {forgetError && <p className="desk-error" role="alert">{forgetError}</p>}
    </ConfirmDialog>}
    {state === 'connected' && error && <p className="desk-error" role="alert">{error}</p>}
    {tool === 'pacing' && (
      <div className="desk-pacing" data-testid="remote-pacing" data-pacing={pacing}>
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
    )}
    {canUseClipboard && tool === 'clipboard' && (
      <div className="desk-clipboard" data-testid="remote-clipboard">
        <div className="desk-clipboard__row">
          <label htmlFor={`clip-send-${target.target_id}`} className="om-sr-only">
            {zh ? '发送到远端剪贴板的文本' : 'Text to send to remote clipboard'}
          </label>
          <input
            id={`clip-send-${target.target_id}`}
            className="desk-clipboard__input"
            type="text"
            value={clipboardDraft}
            disabled={clipboardBusy}
            placeholder={zh ? '手动输入要发送的文本…' : 'Text to send manually…'}
            onChange={e => setClipboardDraft(e.target.value)}
          />
          <div className="desk-clipboard__actions">
            <Button size="sm" icon="upload" disabled={clipboardBusy || !clipboardDraft} onClick={() => { void sendClipboard(); }}>
              {zh ? '发送剪贴板' : 'Send clipboard'}
            </Button>
            <Button size="sm" icon="download" disabled={clipboardBusy} onClick={() => { void readClipboard(); }}>
              {zh ? '读取剪贴板' : 'Read clipboard'}
            </Button>
          </div>
        </div>
        {(clipboardMessage || clipboardReadValue) && (
          <div className="desk-clipboard__feedback">
            {clipboardMessage && <span className="desk-clipboard__status" role="status">{clipboardMessage}</span>}
            {clipboardReadValue && (
              <output className="desk-clipboard__value" data-testid="remote-clipboard-value">{clipboardReadValue}</output>
            )}
          </div>
        )}
      </div>
    )}
    <div className="desk-stage" hidden={idle} data-captured={captured} aria-busy={state === 'starting'}>
      <div ref={area} className="desk-display" hidden={state !== 'connected'} />
      <div role="status" className={state === 'connected' ? 'om-sr-only' : 'desk-empty'}>
        <Icon name="monitor" size={34} strokeWidth={1.4} />
        {forgotten && (zh ? '本机已忘记桌面密码。下次连接请重新输入。' : 'Desktop password forgotten. Enter it again to reconnect.')}
        {state === 'starting' && (hostVerified
          ? (zh ? '正在打开桌面…' : 'Opening desktop…')
          : (zh ? '正在验证主机并连接…' : 'Verifying host and connecting…'))}
        {state === 'connected' && (zh ? '已连接' : 'Connected')}
        {state === 'closed' && !forgotten && !interrupted && (closedReason === 'cancelled'
          ? (zh ? '已取消连接。可以重新查看或控制。' : 'Connection cancelled. You can view or control again.')
          : closedReason === 'sleep'
            ? (zh ? '电脑曾进入睡眠，连接已暂停。重新查看或控制以继续。' : 'Paused while the computer was asleep. Reconnect to continue.')
            : (zh ? '连接已结束，画面已清除。可以重新查看或控制。' : 'Disconnected. Screen cleared. You can view or control again.'))}
        {interrupted && (state === 'closed'
          ? (zh ? '画面已清除，正在检查连接…' : 'Screen cleared. Checking the connection…')
          : (zh ? '网络已断开，恢复后将自动重连一次。' : 'Network interrupted. Reconnecting once when back online.'))}
        {state === 'failed' && !interrupted && <>
          {error && <span>{error}</span>}
          {credentialMode ? (
            <div className="desk-bar__actions">
              <label className="desk-remember">
                <input type="checkbox" checked={remember} disabled={passwordBusy}
                  onChange={e => setRemember(e.target.checked)} />
                {zh ? '连接成功后记住密码' : 'Remember after connecting'}
              </label>
              <Button variant="primary" size="sm" icon="lock" loading={passwordBusy}
                onClick={() => { void promptPassword(); }}>
                {zh ? '输入桌面密码' : 'Enter desktop password'}
              </Button>
            </div>
          ) : (
            <Button size="sm" icon="refresh" onClick={() => start(lastMode === 'control' && canControl ? 'control' : 'view')}>
              {zh ? '重试' : 'Try again'}
            </Button>
          )}
        </>}
      </div>
    </div>
  </>;
}


function pairingError(error: unknown, zh: boolean) {
  const reason = (error as { details?: { reason?: string } } | null)?.details?.reason;
  switch (reason) {
    case 'pairing_changed': return zh ? '配对状态已改变。请刷新设备后重新确认。'
      : 'Pairing changed. Refresh devices to review the new status.';
    case 'duplicate_key': return zh ? '服务拒绝了配对。请先确认服务已更新，再到安全页核对本机密钥。'
      : 'Pairing was rejected. Check for a server update and review this computer’s keys in Security.';
    case 'trusted_key_limit_reached': return zh ? '登录密钥已达上限。请先到安全页核对不再使用的密钥。'
      : 'Sign-in key limit reached. Review unused keys in Security.';
    case 'registration_unconfirmed': case 'server_ssh_key_unconfirmed':
      return zh ? '无法确认配对结果。请在安全页核对本机密钥，确认未完成的登记已撤销后再刷新设备。'
        : 'Pairing could not be confirmed. Review this computer’s keys in Security and revoke any incomplete registration before refreshing.';
  }
  switch (codeOf(error)) {
    case 'DEVICE_STATE_INVALID': case 'DEVICE_KEY_MISSING': case 'TRUST_ANCHOR_MISMATCH':
      return zh ? '请在安全页核对本机密钥。' : 'Review the registered keys for this computer in Security.';
    case 'FRESH_LOGIN_REQUIRED':
      return zh ? '请重新登录后再配对。' : 'Sign in again to pair this computer.';
    case 'VAULT_UNAVAILABLE': case 'SIGNER_ERROR': case 'SESSION_INVALID': return errorText(error, zh);
    default: return zh ? '配对状态暂时无法核对。请稍后刷新设备。'
      : 'Could not check pairing. Refresh devices to try again.';
  }
}

function PairingPrompt({ action, zh, onPaired, onError }: {
  action: Pairing; zh: boolean; onPaired: () => void; onError: (error: unknown) => void;
}) {
  const { stepUpManager } = useRuntime();
  const [busy, setBusy] = useState(false);
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);
  const [label, detail] = {
    first: zh ? ['配对本机', '用这台电脑登录、远控和访问文件。']
      : ['Pair this computer', 'Use this computer to sign in, connect to a desktop and access files.'],
    login: zh ? ['恢复本机登录', '将更新本机的登录配对。远控和文件访问不受影响。']
      : ['Restore sign-in', 'Replace the sign-in pairing on this computer. Remote desktop and file access stay unchanged.'],
    ssh: zh ? ['恢复远控和文件访问', '将更新本机的远程访问配对。登录不受影响。']
      : ['Restore remote access', 'Replace the pairing for remote desktop and files. Sign-in stays unchanged.'],
    both: zh ? ['重新配对本机', '将同时更新本机的登录、远控和文件访问配对。']
      : ['Pair again', 'Replace both the sign-in and remote access pairings for this computer.'],
  }[action];

  async function register() {
    setBusy(true);
    try {
      try {
        await desktop.registerKey(action);
      } catch (error) {
        if (!active.current || codeOf(error) !== 'FRESH_LOGIN_REQUIRED') throw error;
        const verified = await stepUpManager.request();
        if (!verified || !active.current) return;
        await desktop.registerKey(action);
      }
      if (active.current) onPaired();
    } catch (error) {
      if (active.current) onError(error);
    } finally { if (active.current) setBusy(false); }
  }
  return <>
    <p>{detail}</p>
    <Button size="sm" loading={busy} onClick={register}>{label}</Button>
  </>;
}

function LocalPairing({ zh, onPaired }: { zh: boolean; onPaired: () => void }) {
  const [action, setAction] = useState<Pairing | null>(null);
  const [message, setMessage] = useState('');
  const failed = useCallback((error: unknown) => {
    setAction(null);
    setMessage(pairingError(error, zh));
  }, [zh]);
  useEffect(() => {
    let active = true;
    desktop.deviceKeyNeeded().then(value => {
      if (active) { setMessage(''); setAction(value); }
    }).catch(error => { if (active) failed(error); });
    return () => { active = false; };
  }, [failed]);
  if (!action && !message) return null;
  return <div className="om-card desk-pairing">
    {action && <PairingPrompt action={action} zh={zh} onError={failed}
      onPaired={() => { setAction(null); onPaired(); }} />}
    {message && <p role="alert">{message}</p>}
  </div>;
}

export default function Devices() {
  const { location, navigate } = useRouter();
  const files = location.pathname.split('/')[1] === 'files';
  const mode = files ? 'files' : 'remote';
  const routeTarget = location.pathname.split('/')[2] ?? '';
  const zh = useI18n().locale === 'zh-CN';
  const [inventory, setInventory] = useState<Inventory | null>(null);
  // An explicit path always wins, even on Back/Forward. Pick once per
  // unqualified route and never jump to another computer on revocation.
  const [fallback, setFallback] = useState({ path: '', id: '' });
  const path = location.pathname;
  let selected = routeTarget || (path === fallback.path ? fallback.id : '');
  if (!selected && inventory) {
    const recent = readRecentTarget();
    const known = inventory.targets.find(t => t.target_id === recent);
    const initial = known && usable(known, inventory, files) ? known : inventory.targets.find(t => usable(t, inventory, files));
    selected = initial?.target_id || '';
  }
  if (fallback.path !== path || fallback.id !== selected) setFallback({ path, id: selected });
  const [pending, setPending] = useState(true);
  // A file action applies only to its named target and the first verified list.
  const [browseOnEntry, setBrowseOnEntry] = useState(() => files && location.intent === 'browse' ? routeTarget : '');
  useLayoutEffect(() => {
    if (browseOnEntry && (inventory || !pending || !files || routeTarget !== browseOnEntry)) setBrowseOnEntry('');
  }, [browseOnEntry, inventory, pending, files, routeTarget]);
  const [error, setError] = useState('');
  const [needsReconnect, setNeedsReconnect] = useState(false);
  const request = useRef(0);
  const refreshing = useRef<'online' | 'normal' | null>(null);
  const [onlineCheck, setOnlineCheck] = useState(0);
  const refresh = useCallback(async (backOnline = false, after?: number) => {
    // Only the fallback timer may reuse an online read. A new OS network
    // change must supersede a read still waiting on the previous link.
    if (after !== undefined && refreshing.current === 'online' && request.current > after) return;
    const id = ++request.current;
    if (backOnline) setOnlineCheck(0);
    refreshing.current = backOnline ? 'online' : 'normal';
    setPending(true);
    try {
      const next = await desktop.inventory();
      if (id !== request.current) return;
      if (next.verified !== true || !(Date.parse(next.expires) > Date.now())) throw new Error();
      setInventory(next);
      if (backOnline) setOnlineCheck(id);
      setError('');
      setNeedsReconnect(false);
    } catch (err) {
      if (id !== request.current) return;
      const code = codeOf(err);
      // A temporary refresh failure never extends the verified expiry.
      // Rejection or revocation still clears the session immediately.
      const temporary = code === 'TRANSPORT_LOST' || code === 'TRANSPORT_TIMEOUT' || code === 'INVENTORY_UNAVAILABLE';
      if (!temporary) setInventory(null);
      let engineDown = code === 'NETWORK_ENGINE_UNAVAILABLE';
      if (!engineDown) {
        const status = await Promise.resolve().then(() => desktop.firstDeviceStatus()).catch(() => null);
        if (id !== request.current) return;
        engineDown = status?.phase === 'waiting_for_network' && status.reconnect === true;
      }
      if (engineDown) setInventory(null);
      setNeedsReconnect(engineDown);
      setError(engineDown ? errorText({ code: 'NETWORK_ENGINE_UNAVAILABLE' }, zh)
        : temporary ? (zh ? '设备列表刷新失败，将自动重试。' : 'Device refresh failed. Retrying automatically.')
        : errorText(err, zh));
    } finally {
      if (id === request.current) {
        refreshing.current = null;
        setPending(false);
      }
    }
  }, [zh]);
  // Refresh key status on an explicit refresh or reconnect, never on the inventory timer.
  const [pairingRevision, recheck] = useState(0);
  const refreshAll = useCallback(() => {
    recheck(n => n + 1);
    return refresh();
  }, [refresh]);
  const onHidden = useEffectEvent(() => {
    setBrowseOnEntry('');
    // Unmounting Files closes the native session used by every transfer.
    // Keep its grant deadline and any in-flight revocation check active.
    if (!files) {
      request.current++;
      refreshing.current = null;
      setInventory(null);
    }
  });
  useEffect(() => {
    void refresh();
    // A timer must never supersede the recheck carrying the reconnect signal.
    const interval = window.setInterval(() => {
      if (!document.hidden && !refreshing.current) void refresh();
    }, 15_000);
    const stop = watchInventoryResume(online => {
      if (online) recheck(n => n + 1);
      void refresh(online);
    }, () => onHidden());
    return () => {
      request.current++;
      clearInterval(interval);
      stop();
    };
  }, [refresh, refreshAll]);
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
  const otherModeUsable = !!(target && inventory && usable(target, inventory, !files));
  const shownTargetId = target?.target_id;
  const heading = useRef<HTMLHeadingElement>(null);
  const actions = useRef<HTMLDivElement>(null);
  const actionTarget = useRef(location.intent === 'remote-actions' ? routeTarget : '');
  // RouteFrame can focus the heading before or after verification. Land on a
  // group, not an action that pressing Enter again would immediately invoke.
  const focusActions = useCallback(() => {
    if (!actionTarget.current || pending) return;
    if (files || actionTarget.current !== shownTargetId || document.hidden) {
      actionTarget.current = '';
    } else if (heading.current?.matches(':focus-visible')) {
      actionTarget.current = '';
      if (document.hasFocus()) actions.current?.focus({ preventScroll: true });
    }
  }, [files, pending, shownTargetId]);
  useLayoutEffect(focusActions, [focusActions]);
  useEffect(() => {
    if (shownTargetId) rememberTarget(shownTargetId);
  }, [shownTargetId]);
  const lastRow = useRef<HTMLElement | null>(null);
  const markSelection = useCallback((mark: HTMLElement | null) => {
    const row = mark?.parentElement;
    if (!row) return;
    const previous = lastRow.current;
    if (previous?.isConnected && previous !== row) {
      mark.style.setProperty('--desk-shift', (previous.offsetTop - row.offsetTop) + 'px');
    }
    lastRow.current = row;
  }, []);
  const choose = (targetId: string) => {
    if (selected === targetId) return;
    navigate(`/${mode}/${targetId}`, { replace: true });
  };
  const title = files ? zh ? '文件浏览' : 'Files' : zh ? '远程桌面' : 'Remote desktop';
  const denied = zh ? '当前设备未获授权或证书已失效。' : 'No access or the device certificate has expired.';
  return <section className="desk">
    <div className="desk-heading">
      <Link to="/overview" className="desk-back" aria-label={zh ? '返回我的电脑' : 'Back to my computers'}>
        <Icon name="arrow-left" size={17} />{zh ? '我的电脑' : 'My computers'}
      </Link>
      <h1 tabIndex={-1} ref={heading} onFocus={focusActions}>{title}</h1>
      <Button size="sm" variant="ghost" icon="refresh" loading={pending} onClick={refreshAll}>{zh ? '刷新设备' : 'Refresh devices'}</Button>
    </div>
    {inventory && error && <p role="status" className="desk-error">{error}</p>}
    <LocalPairing key={pairingRevision} zh={zh} onPaired={refresh} />
    {!inventory ? <div className="om-card desk-empty" role={error ? 'alert' : 'status'}>
      {needsReconnect && error ? (
        <NetworkReconnect message={error} onReady={refreshAll} onError={err => setError(errorText(err, zh))} />
      ) : <>
        <span>{error || (zh ? '正在验证设备列表…' : 'Verifying devices…')}</span>
        {error && <Button size="sm" icon="refresh" loading={pending} onClick={refreshAll}>
          {zh ? '重试' : 'Try again'}
        </Button>}
      </>}
    </div> : <div className="desk-grid">
      <aside className="om-card desk-devices" aria-label={zh ? '目标设备' : 'Target devices'}>
        <h2>{zh ? '目标设备' : 'Target devices'}</h2>
        {inventory.targets.map(device => {
          const enabled = usable(device, inventory, files);
          const remoteLabel = device.grant.remote === 'control'
            ? (zh ? '控制' : 'Control')
            : (zh ? '仅观看' : 'View only');
          return <button type="button" className="desk-target" key={device.target_id}
            aria-pressed={selected === device.target_id} disabled={!enabled} onClick={() => choose(device.target_id)}>
            {enabled && selected === device.target_id && <i ref={markSelection} aria-hidden="true" className="desk-selection" />}
            <Icon name="laptop" size={20} /><span><bdi>{device.name}</bdi>
            <small>{enabled ? (files ? device.grant.files === 'write'
              ? (zh ? '可读写' : 'Read & write') : (zh ? '只读' : 'Read only')
              : remoteLabel) : zh ? '不可访问' : 'Unavailable'}</small></span>
          </button>;
        })}
      </aside>
      {target ? <article className="om-card desk-workspace" data-section={mode}
        key={[mode, target.target_id, target.certificate.certificate_id, target.certificate.revision, target.grant.files, target.grant.remote, grantHasClipboard(target)].join(':')}>
        <div className="desk-workspace__head">
          <h2><bdi>{target.name}</bdi></h2>
          {otherModeUsable && (
            <Button size="sm" variant="ghost" icon={files ? 'monitor' : 'file-text'}
              onClick={() => {
                if (!files) setBrowseOnEntry(target.target_id);
                navigate(`/${files ? 'remote' : 'files'}/${target.target_id}`);
              }}>
              {files ? (zh ? '远控这台电脑' : 'Remote desktop') : (zh ? '这台电脑的文件' : 'Files on this computer')}
            </Button>
          )}
        </div>
        {files ? <Files target={target} describe={errorText} browseOnEntry={browseOnEntry === target.target_id} /> :
          <Viewer target={target} deadline={deadline} request={request} onlineCheck={onlineCheck} refresh={refresh} actions={actions} />}
      </article> : <div className="om-card desk-empty" role="status"><Icon name="shield" size={28} />
        {inventory.targets.length ? denied : (zh ? '没有可用的目标设备。' : 'No target devices available.')}
      </div>}
    </div>}
  </section>;
}
