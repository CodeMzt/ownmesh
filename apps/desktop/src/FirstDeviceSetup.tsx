import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { Notice } from '@/components/ui/Alert';
import { useI18n } from '@/i18n';
import { codeOf, desktop, type FirstDevicePreview, type FirstDeviceStatus } from './bridge';

type BusyAction = 'pick' | 'confirm' | 'cancel' | 'resume' | null;
type Step =
  | { kind: 'idle' }
  | { kind: 'preview'; preview: FirstDevicePreview }
  | { kind: 'waiting'; origin: string; checkedAgain: boolean };

function nonEmptyString(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

// Explicitly project only the documented, Rust-verified fields so unexpected
// properties (raw bundles, paths, or keys) can never enter UI state.
export function pickPreview(value: unknown): FirstDevicePreview | null {
  if (!value || typeof value !== 'object') return null;
  const raw = value as Record<string, unknown>;
  const dev = raw.device && typeof raw.device === 'object' ? (raw.device as Record<string, unknown>) : null;
  const fingerprint = nonEmptyString(raw.fingerprint);
  const instance_id = nonEmptyString(raw.instance_id);
  const origin = nonEmptyString(raw.origin);
  const portal_origin = nonEmptyString(raw.portal_origin);
  const expires = nonEmptyString(raw.expires);
  const id = dev ? nonEmptyString(dev.id) : null;
  const name = dev ? nonEmptyString(dev.name) : null;
  const kind = dev ? nonEmptyString(dev.kind) : null;
  if (!fingerprint || !instance_id || !origin || !portal_origin || !expires || !id || !name || !kind) return null;
  return { fingerprint, instance_id, origin, portal_origin, device: { id, name, kind }, expires };
}

export function pickStatus(value: unknown): FirstDeviceStatus | null {
  if (!value || typeof value !== 'object') return null;
  const raw = value as Record<string, unknown>;
  const origin = nonEmptyString(raw.origin);
  if (!origin || (raw.phase !== 'waiting_for_network' && raw.phase !== 'ready')) return null;
  return { phase: raw.phase, origin };
}

function errorMessage(code: string, zh: boolean): string {
  switch (code) {
    case 'NETWORK_IN_USE':
      return zh
        ? '本机 Tailscale 已有其他连接或绑定。已保留原有连接，请使用未绑定设备。'
        : 'Local Tailscale already has an existing connection or binding. The existing connection was preserved; use an unbound device.';
    case 'NETWORK_SERVICE_UNAVAILABLE':
      return zh
        ? '未检测到可用的本机 Tailscale 服务，请安装并启动 Tailscale 后重试。'
        : 'Local Tailscale service is unavailable. Please install and start Tailscale, then try again.';
    case 'NETWORK_JOIN_FAILED':
      return zh
        ? '加入覆盖网络未成功，请确认服务权限与网络后重试。'
        : 'Could not join the overlay network. Check service permissions and network connectivity, then try again.';
    case 'NETWORK_PROFILE_INVALID':
      return zh
        ? '网络配置校验未通过，请重新选择受信任的引导包或稍后重试。'
        : 'Network profile validation failed. Select a trusted setup bundle or try again later.';
    case 'VAULT_UNAVAILABLE':
      return zh
        ? '本机安全存储暂不可用，请确认系统凭据服务正常后重试。'
        : 'Local secure storage is unavailable. Check the system credential store and try again.';
    case 'INVALID_INPUT':
    case 'INVALID_BUNDLE':
    case 'BUNDLE_INVALID':
    case 'INVALID_SIGNATURE':
    case 'INVALID_RESPONSE':
      return zh
        ? '引导信息校验未通过，请重新选择受信任的引导包重试。'
        : 'Setup verification failed. Select a trusted setup bundle and try again.';
    case 'EXPIRED':
    case 'BUNDLE_EXPIRED':
      return zh
        ? '引导包已过期，请重新签发并选择新的引导包。'
        : 'This setup bundle has expired. Issue a new bundle and try again.';
    case 'FINGERPRINT_MISMATCH':
      return zh
        ? '指纹校验不一致，已阻止导入。请核对后重新选择引导包。'
        : 'Fingerprint verification did not match. Import was blocked; select the bundle again.';
    case 'INPUT_TOO_LARGE':
      return zh
        ? '所选引导包超出允许大小，请确认文件后重试。'
        : 'The selected setup bundle exceeds the allowed size. Check the file and try again.';
    case 'ALREADY_CONFIGURED':
    case 'STATE_CONFLICT':
      return zh
        ? '本机状态已变更，请点击“重新检查”刷新当前状态。'
        : 'Device state has changed. Select "Check again" to refresh.';
    case 'NETWORK_UNAVAILABLE':
    case 'TIMEOUT':
    case 'UNAVAILABLE':
      return zh
        ? '暂时无法连接 OwnMesh 覆盖网络，请确认已连接后重试。'
        : 'Could not reach the OwnMesh overlay network. Confirm it is connected and try again.';
    default:
      return zh
        ? '操作未完成，请稍后重试或重新检查本机状态。'
        : 'The action could not be completed. Try again or recheck device status.';
  }
}

function formatExpiry(expires: string, locale: string): string {
  const ms = Date.parse(expires);
  if (!Number.isFinite(ms)) return expires;
  return `${new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'medium' }).format(ms)} (${expires})`;
}

export interface FirstDeviceSetupProps {
  initialStatus: FirstDeviceStatus | null;
  onReady: () => void;
  onRecheck: () => void;
}

export function FirstDeviceSetup({ initialStatus, onReady, onRecheck }: FirstDeviceSetupProps) {
  const { locale } = useI18n();
  const zh = locale === 'zh-CN';
  const [step, setStep] = useState<Step>(() =>
    initialStatus?.phase === 'waiting_for_network'
      ? { kind: 'waiting', origin: initialStatus.origin, checkedAgain: false }
      : { kind: 'idle' },
  );
  const [busy, setBusy] = useState<BusyAction>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);
  const aliveRef = useRef(true);
  const busyRef = useRef<BusyAction>(null);

  useEffect(() => {
    aliveRef.current = true;
    return () => { aliveRef.current = false; };
  }, []);

  const begin = (action: Exclude<BusyAction, null>): boolean => {
    if (busyRef.current !== null) return false;
    busyRef.current = action;
    setBusy(action);
    setErrorCode(null);
    return true;
  };

  const end = () => {
    busyRef.current = null;
    if (aliveRef.current) setBusy(null);
  };

  const handleStatus = (raw: unknown, fromResume: boolean) => {
    const status = pickStatus(raw);
    if (!status) {
      setErrorCode('INVALID_RESPONSE');
      return;
    }
    if (status.phase === 'ready') {
      onReady();
      return;
    }
    setStep({ kind: 'waiting', origin: status.origin, checkedAgain: fromResume });
  };

  const handlePick = async () => {
    if (!begin('pick')) return;
    try {
      const picked = await desktop.firstDevicePick();
      if (!aliveRef.current || picked === null) return;
      const preview = pickPreview(picked);
      if (!preview) {
        setErrorCode('INVALID_RESPONSE');
        return;
      }
      setStep({ kind: 'preview', preview });
    } catch (err) {
      if (aliveRef.current) setErrorCode(codeOf(err) || 'UNKNOWN');
    } finally {
      end();
    }
  };

  const handleConfirm = async () => {
    if (step.kind !== 'preview' || !begin('confirm')) return;
    const { fingerprint } = step.preview;
    try {
      const status = await desktop.firstDeviceConfirm(fingerprint);
      if (!aliveRef.current) return;
      handleStatus(status, false);
    } catch (err) {
      if (!aliveRef.current) return;
      const code = codeOf(err) || 'UNKNOWN';
      setErrorCode(code);
      try {
        const rawStatus = await desktop.firstDeviceStatus();
        if (!aliveRef.current || rawStatus === null) return;
        const status = pickStatus(rawStatus);
        if (!status) return;
        if (status.phase === 'ready') {
          onReady();
          return;
        }
        setStep({ kind: 'waiting', origin: status.origin, checkedAgain: false });
      } catch {
        // Keep the original confirm error visible so the user can retry.
      }
    } finally {
      end();
    }
  };

  const handleCancel = async () => {
    if (step.kind !== 'preview' || !begin('cancel')) return;
    try {
      await desktop.firstDeviceCancel();
      if (!aliveRef.current) return;
      setStep({ kind: 'idle' });
    } catch (err) {
      if (aliveRef.current) setErrorCode(codeOf(err) || 'UNKNOWN');
    } finally {
      end();
    }
  };

  const handleResume = async () => {
    if (step.kind !== 'waiting' || !begin('resume')) return;
    try {
      const status = await desktop.firstDeviceResume();
      if (!aliveRef.current) return;
      handleStatus(status, true);
    } catch (err) {
      if (aliveRef.current) setErrorCode(codeOf(err) || 'UNKNOWN');
    } finally {
      end();
    }
  };

  const errorBanner = errorCode ? (
    <Notice tone="danger" live>{errorMessage(errorCode, zh)}</Notice>
  ) : null;

  if (step.kind === 'preview') {
    const { preview } = step;
    return (
      <section className="om-card desk-setup" aria-labelledby="first-device-title">
        <h1 id="first-device-title">{zh ? '确认导入首次设备' : 'Confirm first-device import'}</h1>
        <p className="desk-setup__lead">
          {zh
            ? '本机已验证引导包签名。请与签发控制台逐字核对完整指纹与以下身份信息，确认无误后再导入。'
            : 'The bundle signature has been verified locally. Compare the full fingerprint and identity below with the issuing console before confirming.'}
        </p>
        <Notice tone="info">
          {zh
            ? '将使用本机未登录的 Tailscale 服务加入该网络，不接管默认出口。'
            : 'This will join the network using the local signed-out Tailscale service without taking over the default exit route.'}
        </Notice>
        {errorBanner}
        <dl className="desk-setup__dl">
          <div>
            <dt>{zh ? '完整指纹' : 'Full fingerprint'}</dt>
            <dd><code className="desk-setup__mono">{preview.fingerprint}</code></dd>
          </div>
          <div>
            <dt>{zh ? '设备名称' : 'Device name'}</dt>
            <dd><bdi>{preview.device.name}</bdi></dd>
          </div>
          <div>
            <dt>{zh ? '设备 ID' : 'Device ID'}</dt>
            <dd><code className="desk-setup__mono">{preview.device.id}</code></dd>
          </div>
          <div>
            <dt>{zh ? '设备类型' : 'Device kind'}</dt>
            <dd>{preview.device.kind}</dd>
          </div>
          <div>
            <dt>{zh ? '实例 ID' : 'Instance ID'}</dt>
            <dd><code className="desk-setup__mono">{preview.instance_id}</code></dd>
          </div>
          <div>
            <dt>{zh ? '管理来源' : 'Admin origin'}</dt>
            <dd><code className="desk-setup__mono">{preview.origin}</code></dd>
          </div>
          <div>
            <dt>{zh ? '门户来源' : 'Portal origin'}</dt>
            <dd><code className="desk-setup__mono">{preview.portal_origin}</code></dd>
          </div>
          <div>
            <dt>{zh ? '过期时间' : 'Expires'}</dt>
            <dd>{formatExpiry(preview.expires, locale)}</dd>
          </div>
        </dl>
        <div className="desk-setup__actions">
          <Button
            variant="primary"
            icon="check-circle"
            loading={busy === 'confirm'}
            loadingLabel={zh ? '正在导入…' : 'Importing…'}
            disabled={busy !== null}
            onClick={() => void handleConfirm()}
          >
            {zh ? '确认导入' : 'Confirm import'}
          </Button>
          <Button
            variant="secondary"
            loading={busy === 'cancel'}
            loadingLabel={zh ? '正在取消…' : 'Cancelling…'}
            disabled={busy !== null}
            onClick={() => void handleCancel()}
          >
            {zh ? '取消' : 'Cancel'}
          </Button>
        </div>
      </section>
    );
  }

  if (step.kind === 'waiting') {
    return (
      <section className="om-card desk-setup" aria-labelledby="first-device-title">
        <h1 id="first-device-title">{zh ? '等待连接覆盖网络' : 'Waiting for overlay network'}</h1>
        <p className="desk-setup__lead">
          {zh
            ? '设备身份已确认。请检查本机是否已连接到 OwnMesh 覆盖网络，并确认可访问以下管理来源后点击“检查连接”。仅在就绪后才会进入管理台。'
            : 'Device identity is confirmed. Check that this device is connected to the OwnMesh overlay network and can reach the admin origin below, then select "Check connection". The console opens only once ready.'}
        </p>
        {errorBanner}
        {step.checkedAgain && !errorCode ? (
          <Notice tone="info" live>
            {zh
              ? '仍未检测到可用连接。请检查已连接的 OwnMesh 覆盖网络后再次点击“检查连接”。'
              : 'Still waiting for a connection. Check the connected OwnMesh overlay network and try again.'}
          </Notice>
        ) : null}
        <dl className="desk-setup__dl">
          <div>
            <dt>{zh ? '管理来源' : 'Admin origin'}</dt>
            <dd><code className="desk-setup__mono">{step.origin}</code></dd>
          </div>
        </dl>
        <div className="desk-setup__actions">
          <Button
            variant="primary"
            icon="refresh"
            loading={busy === 'resume'}
            loadingLabel={zh ? '正在检查…' : 'Checking…'}
            disabled={busy !== null}
            onClick={() => void handleResume()}
          >
            {zh ? '检查连接' : 'Check connection'}
          </Button>
          <Button variant="secondary" disabled={busy !== null} onClick={onRecheck}>
            {zh ? '重新检查' : 'Check again'}
          </Button>
        </div>
      </section>
    );
  }

  return (
    <section className="om-card desk-setup" aria-labelledby="first-device-title">
      <h1 id="first-device-title">{zh ? '此设备尚未绑定' : 'No instance configured'}</h1>
      <p className="desk-setup__lead">
        {zh
          ? '请导入由受信任 OwnMesh 实例签发的引导包完成首次绑定，或重新检查本机状态。'
          : 'Import a setup bundle issued by a trusted OwnMesh instance to complete first-time setup, or check device status again.'}
      </p>
      {errorBanner}
      <div className="desk-setup__actions">
        <Button
          variant="primary"
          loading={busy === 'pick'}
          loadingLabel={zh ? '正在校验…' : 'Verifying…'}
          disabled={busy !== null}
          onClick={() => void handlePick()}
        >
          {zh ? '导入引导包' : 'Import setup bundle'}
        </Button>
        <Button variant="secondary" icon="refresh" disabled={busy !== null} onClick={onRecheck}>
          {zh ? '重新检查' : 'Check again'}
        </Button>
      </div>
    </section>
  );
}
