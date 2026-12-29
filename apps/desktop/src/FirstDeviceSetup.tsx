import { useEffect, useRef, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { Notice } from '@/components/ui/Alert';
import { useI18n } from '@/i18n';
import { codeOf, desktop, type FirstDevicePreview, type FirstDeviceStatus } from './bridge';
import { CancelReconnect } from './NetworkReconnect';

type BusyAction = 'pick' | 'confirm' | 'cancel' | 'resume' | null;
type Waiting = { kind: 'waiting'; status: FirstDeviceStatus; checkedAgain: boolean };
type Step =
  | { kind: 'idle' }
  | { kind: 'preview'; preview: FirstDevicePreview; previous?: Waiting }
  | Waiting;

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
  return {
    fingerprint,
    instance_id,
    origin,
    portal_origin,
    device: { id, name, kind },
    expires,
    isolated: raw.isolated === true,
  };
}

export function pickStatus(value: unknown): FirstDeviceStatus | null {
  if (!value || typeof value !== 'object') return null;
  const raw = value as Record<string, unknown>;
  const origin = nonEmptyString(raw.origin);
  if (!origin || (raw.phase !== 'waiting_for_network' && raw.phase !== 'ready')) return null;
  return {
    phase: raw.phase,
    origin,
    isolated: raw.isolated === true,
    reconnect: raw.reconnect === true,
    network_joined: raw.network_joined === true,
    can_replace: raw.can_replace === true,
  };
}

function fingerprintGroups(value: string): string[] {
  const groups: string[] = [];
  for (let i = 0; i < value.length; i += 8) groups.push(value.slice(i, i + 8));
  return groups;
}

function setupErrorCode(err: unknown): string {
  const code = codeOf(err);
  if (code === 'BUNDLE_INVALID') {
    const reason = (err as { details?: { reason?: unknown } }).details?.reason;
    if (reason === 'bundle_expired') return 'BUNDLE_EXPIRED';
    if (reason === 'desktop_enrollment_required') return 'DESKTOP_ENROLLMENT_REQUIRED';
  }
  return code || 'UNKNOWN';
}

function errorMessage(code: string, zh: boolean, isolated = false): string {
  switch (code) {
    case 'NETWORK_IN_USE':
      if (isolated) return zh
        ? '应用内组网与当前设备记录不符，已停止连接。请在管理台核对这台电脑。'
        : 'The app network does not match this device’s registration. Connection blocked. Check this computer in the console.';
      return zh
        ? '本机 Tailscale 已有其他连接或绑定。已保留原有连接，请使用未绑定设备。'
        : 'Local Tailscale already has an existing connection or binding. The existing connection was preserved; use an unbound device.';
    case 'NETWORK_SERVICE_UNAVAILABLE':
      return zh
        ? '未检测到可用的本机 Tailscale 服务，请安装并启动 Tailscale 后重试。'
        : 'Local Tailscale service is unavailable. Please install and start Tailscale, then try again.';
    case 'NETWORK_OPERATOR_REQUIRED':
      return zh
        ? 'Linux 需要 Tailscale 运维者权限，请完成授权后重试。'
        : 'Linux requires Tailscale operator permission. Grant operator access and try again.';
    case 'NETWORK_ENGINE_UNAVAILABLE':
      return zh
        ? '专用组网引擎暂不可用，请确认安装包完整后重试。'
        : 'The dedicated networking engine is unavailable. Check your installation and try again.';
    case 'NETWORK_JOIN_FAILED':
      if (isolated) return zh
        ? '未能加入应用内组网。请重试，若仍失败，请在管理台核对设备状态。'
        : 'Could not join the app network. Try again or check the device status in the console.';
      return zh
        ? '组网连接失败，请确认服务权限与网络后重试。'
        : 'Could not join the overlay network. Check service permissions and network connectivity, then try again.';
    case 'NETWORK_PROFILE_INVALID':
      return zh
        ? '网络配置校验未通过，请核对管理台的设备信息后重试。'
        : 'Network profile validation failed. Check the device in the console and retry.';
    case 'SETUP_BUNDLE_REJECTED':
      return zh
        ? '配置包已失效。请从管理台获取新的配置包。'
        : 'This setup bundle is no longer valid. Get a new one from the console.';
    case 'VAULT_UNAVAILABLE':
      return zh
        ? '本机安全存储暂不可用，请确认系统凭据服务正常后重试。'
        : 'Local secure storage is unavailable. Check the system credential store and try again.';
    case 'INVALID_INPUT':
    case 'INVALID_BUNDLE':
    case 'BUNDLE_INVALID':
      return zh
        ? '配置包校验未通过。请选择从“设备”下载的配置包。host-agent.json 仅供主机程序使用。'
        : 'Choose a valid setup bundle from Devices. The host-agent.json file is only for the host agent.';
    case 'DESKTOP_ENROLLMENT_REQUIRED':
      return zh
        ? '请选择“访问设备”或“受管主机”的首次入网配置包。轮换令牌生成的配置包不能用于首次入网。'
        : 'Use a new Access device or Managed host setup bundle. A token rotation bundle cannot enroll this computer.';
    case 'INVALID_SIGNATURE':
    case 'INVALID_RESPONSE':
      return zh
        ? '配置包校验未通过，请重新选择受信任的配置包重试。'
        : 'Setup verification failed. Select a trusted setup bundle and try again.';
    case 'EXPIRED':
    case 'BUNDLE_EXPIRED':
      return zh
        ? '配置包已过期。请在管理台重新签发，或向管理员索取新配置包。'
        : 'This setup bundle has expired. Issue a new one in the console or ask your administrator for one.';
    case 'FINGERPRINT_MISMATCH':
      return zh
        ? '指纹校验不一致，已阻止导入。请核对后重新选择配置包。'
        : 'Fingerprint verification did not match. Import was blocked; select the bundle again.';
    case 'INPUT_TOO_LARGE':
      return zh
        ? '所选配置包超出允许大小，请确认文件后重试。'
        : 'The selected setup bundle exceeds the allowed size. Check the file and try again.';
    case 'ALREADY_CONFIGURED':
    case 'INSTANCE_ALREADY_CONFIGURED':
    case 'STATE_CONFLICT':
      return zh
        ? '本机状态已变更，请点击“重新检查”刷新当前状态。'
        : 'Device state has changed. Select "Check again" to refresh.';
    case 'BUSY':
      return zh ? '已有操作正在进行，请稍后再试。' : 'An operation is already in progress. Try again shortly.';
    case 'TLS_UNAVAILABLE':
      return zh
        ? '无法加载系统信任的证书，请检查系统证书设置。'
        : 'Could not load trusted certificates. Check your system certificate settings.';
    case 'TLS_PIN_MISMATCH':
      return zh
        ? '服务证书与本机信任记录不符，已停止连接。请向管理员核实证书。'
        : 'The server certificate does not match the trusted certificate. Connection blocked. Check with your administrator.';
    case 'TRANSPORT_TIMEOUT':
    case 'TIMEOUT':
      return zh ? '连接管理服务超时，请重试。' : 'The connection to the management service timed out. Try again.';
    case 'TRANSPORT_LOST':
    case 'NETWORK_UNAVAILABLE':
      return zh ? '暂时连不上管理服务，请稍后重试。' : 'Cannot reach the management service. Try again shortly.';
    case 'UNAVAILABLE':
      return zh ? '管理服务暂时无法处理请求，请稍后重试。' : 'The management service is busy or unavailable. Try again shortly.';
    case 'NETWORK_SERVICE_RESPONSE_INVALID':
    case 'RESPONSE_TOO_LARGE':
      return zh
        ? '管理服务返回了异常响应，请向管理员核对服务地址。'
        : 'Unexpected response from the management service. Verify the service address with your administrator.';
    default:
      return zh
        ? '操作未完成，请稍后重试或重新检查本机状态。'
        : 'The action could not be completed. Try again or recheck device status.';
  }
}

function formatExpiry(expires: string, locale: string): string {
  const ms = Date.parse(expires);
  if (!Number.isFinite(ms)) return expires;
  return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'long' }).format(ms);
}

export interface FirstDeviceSetupProps {
  initialStatus: FirstDeviceStatus | null;
  initialErrorCode?: string | null;
  onReady: () => void;
  onRecheck: () => void;
}

export function FirstDeviceSetup({ initialStatus, initialErrorCode = null, onReady, onRecheck }: FirstDeviceSetupProps) {
  const { locale } = useI18n();
  const zh = locale === 'zh-CN';
  const [step, setStep] = useState<Step>(() =>
    initialStatus?.phase === 'waiting_for_network'
      ? { kind: 'waiting', status: initialStatus, checkedAgain: false }
      : { kind: 'idle' },
  );
  const [busy, setBusy] = useState<BusyAction>(null);
  const [errorCode, setErrorCode] = useState<string | null>(initialErrorCode);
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
    setStep({ kind: 'waiting', status, checkedAgain: fromResume });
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
      setStep({ kind: 'preview', preview, previous: step.kind === 'waiting' ? step : undefined });
    } catch (err) {
      if (aliveRef.current) setErrorCode(setupErrorCode(err));
    } finally {
      end();
    }
  };

  const refreshAfterFailure = async (err: unknown) => {
    if (!aliveRef.current) return;
    setErrorCode(setupErrorCode(err));
    try {
      const status = pickStatus(await desktop.firstDeviceStatus());
      if (aliveRef.current && status) handleStatus(status, false);
    } catch {
      // Preserve the original failure and retry action.
    }
  };

  const handleConfirm = async () => {
    if (step.kind !== 'preview' || !begin('confirm')) return;
    try {
      const status = await desktop.firstDeviceConfirm(step.preview.fingerprint);
      if (aliveRef.current) handleStatus(status, false);
    } catch (err) {
      await refreshAfterFailure(err);
    } finally {
      end();
    }
  };

  const handleCancel = async () => {
    if (step.kind !== 'preview' || !begin('cancel')) return;
    try {
      await desktop.firstDeviceCancel();
      if (!aliveRef.current) return;
      setStep(step.previous ?? { kind: 'idle' });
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
      if (codeOf(err) !== 'CANCELLED') await refreshAfterFailure(err);
    } finally {
      end();
    }
  };

  const isolated = step.kind === 'waiting' ? step.status.isolated : step.kind === 'preview' && step.preview.isolated;
  const errorBanner = errorCode ? (
    <Notice tone="danger" live>{step.kind === 'waiting' && step.status.network_joined && errorCode === 'TRANSPORT_TIMEOUT'
      ? (zh ? '服务没有及时响应。组网已保留，重试即可。' : 'The service timed out. Your network is still connected. Try again.')
      : errorMessage(errorCode, zh, isolated)}</Notice>
  ) : null;

  if (step.kind === 'preview') {
    const { preview } = step;
    const kind = preview.device.kind;
    return (
      <section className="om-card desk-setup" aria-labelledby="first-device-title">
        <h1 id="first-device-title">{zh ? '核对设备信息' : 'Verify this device'}</h1>
        <p className="desk-setup__lead">
          {zh
            ? '配置包签名有效。请对照管理台，核对完整指纹和设备信息。'
            : 'Signature verified. Match the full fingerprint and device details with the console.'}
        </p>
        <Notice tone="info">
          {preview.isolated === true
            ? (zh
              ? '应用内组网不改系统网络。要远控本机，请改用“受管主机”配置包。'
              : 'App-only networking leaves system settings unchanged. To accept connections here, use a managed host bundle.')
            : (zh
              ? '将通过本机未登录的 Tailscale 加入系统组网，默认出口不变。要接受远控，还需启动主机程序。'
              : 'Joining uses the signed-out system Tailscale service and keeps your default route. Start the host agent separately to accept connections.')}
        </Notice>
        {errorBanner}
        <dl className="desk-setup__dl">
          <div>
            <dt>{zh ? '完整指纹' : 'Full fingerprint'}</dt>
            <dd>
              <code className="desk-setup__mono desk-setup__fp" data-testid="setup-fingerprint">
                {fingerprintGroups(preview.fingerprint).map((group, idx) => (
                  <span key={idx} className="desk-setup__fp-group">{group}</span>
                ))}
              </code>
            </dd>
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
            <dt>{zh ? '设备类型' : 'Device type'}</dt>
            <dd>{kind === 'client' ? (zh ? '访问设备' : 'Access device')
              : kind === 'target' ? (zh ? '受管主机' : 'Managed host') : kind}</dd>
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
            <dd><time dateTime={preview.expires} title={preview.expires}>{formatExpiry(preview.expires, locale)}</time></dd>
          </div>
        </dl>
        <div className="desk-setup__actions">
          <Button
            variant="primary"
            icon="check-circle"
            loading={busy === 'confirm'}
            loadingLabel={zh ? '正在导入并连接…' : 'Importing and connecting…'}
            disabled={busy !== null}
            onClick={() => void handleConfirm()}
          >
            {step.previous ? (zh ? '替换未完成的配置' : 'Replace unfinished setup') : (zh ? '确认导入' : 'Confirm import')}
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
    const { can_replace, origin } = step.status;
    const paired = isolated && step.status.reconnect && !can_replace;
    const reconnecting = busy === 'resume' && isolated && step.status.reconnect;
    return (
      <section className="om-card desk-setup" aria-labelledby="first-device-title">
        <h1 id="first-device-title">{can_replace ? (zh ? '重新导入配置包' : 'Import a new setup bundle')
          : reconnecting ? (zh ? '重新连接这台电脑' : 'Reconnect this computer')
          : paired ? (zh ? '本机已配对' : 'This computer is paired')
          : (zh ? '等待组网连接' : 'Waiting for overlay network')}</h1>
        {(can_replace || (!paired && !errorCode && !busy && !step.checkedAgain)) && <p className="desk-setup__lead">
          {can_replace
            ? (zh ? '首次入网未完成。请核对新配置包的指纹，确认后才会替换旧配置。'
              : 'Setup is incomplete. Verify the new bundle fingerprint before confirming the replacement.')
            : isolated
              ? (zh ? '点击“检查连接”继续入网。' : 'Select “Check connection” to continue setup.')
              : (zh ? '请检查本机的 Tailscale 服务与网络连接，然后重试。'
                : 'Check the local Tailscale service and the OwnMesh overlay network, then retry.')}
        </p>}
        {errorBanner}
        {step.checkedAgain && !busy && !errorCode && !can_replace ? (
          <Notice tone="info" live>
            {zh ? '仍未检测到可用连接。请稍后重试。' : 'Connection unavailable. Try again shortly.'}
          </Notice>
        ) : null}
        {!paired && <dl className="desk-setup__dl">
          <div>
            <dt>{zh ? '管理来源' : 'Admin origin'}</dt>
            <dd><code className="desk-setup__mono">{origin}</code></dd>
          </div>
        </dl>}
        <div className="desk-setup__actions">
          {can_replace && (
            <Button variant="primary" loading={busy === 'pick'} disabled={busy !== null} onClick={() => void handlePick()}>
              {zh ? '选择新配置包' : 'Choose new bundle'}
            </Button>
          )}
          {reconnecting ? <CancelReconnect /> : <Button
            variant={can_replace ? 'secondary' : 'primary'}
            icon="refresh"
            loading={busy === 'resume'}
            loadingLabel={zh ? '正在连接组网…' : 'Connecting to the network…'}
            disabled={busy !== null}
            onClick={() => void handleResume()}
          >
            {paired ? (zh ? '重新连接组网' : 'Reconnect network') : (zh ? '检查连接' : 'Check connection')}
          </Button>}
        </div>
      </section>
    );
  }

  return (
    <section className="om-card desk-setup" aria-labelledby="first-device-title">
      <h1 id="first-device-title">{zh ? '连接这台电脑' : 'Connect this computer'}</h1>
      <p className="desk-setup__lead">
        {zh
          ? '向管理员索取配置包，或在管理台“设备”中添加这台电脑并下载配置包。'
          : 'Ask your administrator for a setup bundle, or add this computer under Devices in the console and download its bundle.'}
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
          {zh ? '导入配置包' : 'Import setup bundle'}
        </Button>
        {errorCode && (
          <Button variant="secondary" icon="refresh" disabled={busy !== null} onClick={onRecheck}>
            {zh ? '重新检查' : 'Check again'}
          </Button>
        )}
      </div>
    </section>
  );
}
