import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useDeviceWrites } from './useDeviceWrites';
import type { HostAgentConfig, HostPlatform } from '@/api/endpoints';
import { errorMessageKey, isApiError } from '@/api/errors';
import { invalidateDeviceQueries } from '@/api/queries';
import type { NormalizedDevice } from '@/api/types';
import { downloadJsonFile } from '@/components/BundlePanel';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Button } from '@/components/ui/Button';
import { CopyButton } from '@/components/ui/CopyButton';
import { Dialog } from '@/components/ui/Dialog';
import { Checkbox, TextField } from '@/components/ui/Field';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { useI18n } from '@/i18n';
import { useRuntime, useToasts } from '@/app/providers/runtime';
import { Link } from '@/app/router';
import { isStepUpCancelled } from '@/stores/stepUp';

export type HostSetupMode = 'setup' | 'config' | 'rotate';

export interface HostSetupDialogProps {
  open: boolean;
  mode: HostSetupMode;
  device: NormalizedDevice | null;
  onClose: () => void;
}

const FINGERPRINT_PATTERN = /^SHA256:[A-Za-z0-9+/]{43}=$/;
const WINDOWS_ABS_PATTERN = /^[A-Za-z]:[\\/]/;
const FILES_ROOT_MAX = 512;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function defaultHostPlatform(device: NormalizedDevice | null): HostPlatform {
  const raw = (device?.platform ?? '').toLowerCase();
  if (raw === 'linux') return 'linux';
  if (raw === 'windows') return 'windows';
  if (device?.target?.transport === 'linux-ssh') return 'linux';
  return 'windows';
}

function exampleFilesRoot(platform: HostPlatform): string {
  return platform === 'linux' ? '/home/user/OwnMesh' : 'D:\\Share\\OwnMesh';
}

function transportForPlatform(platform: HostPlatform): 'exchange' | 'linux-ssh' {
  return platform === 'linux' ? 'linux-ssh' : 'exchange';
}

function configPathForPlatform(platform: HostPlatform): string {
  return platform === 'linux' ? '/etc/ownmesh/host-agent.json' : 'C:\\ProgramData\\OwnMesh\\host-agent.json';
}

function HostCommand({ label, command, testId }: { label: string; command: string; testId: string }) {
  const { t } = useI18n();
  return (
    <div className="dev-host-cmd">
      <div className="dev-host-cmd__head">
        <span className="om-field__label">{label}</span>
        <CopyButton key={command} text={command} label={t('common.copy')} copiedLabel={t('common.copied')} variant="ghost" />
      </div>
      <code className="om-code dev-host-cmd__code" data-testid={testId}>{command}</code>
    </div>
  );
}

function isValidFilesRoot(value: string, platform: HostPlatform): boolean {
  if (!value || value.length > FILES_ROOT_MAX || hasControlChars(value)) return false;
  if (platform === 'linux') return value.startsWith('/') && !value.startsWith('//');
  return WINDOWS_ABS_PATTERN.test(value);
}

/**
 * Guided two-step host setup dialog (Backlog 1, 4, 5):
 * - setup: Step 1 downloads/copies host-agent.json;
 *          Step 2 shows the host command and confirms its fingerprint,
 *          then links straight to Permissions.
 * - config: Step 1 only, to regenerate/download host-agent.json for an already-enrolled host.
 * - rotate: Step 2 only, to replace the pinned SSH host key while preserving existing transport.
 */
export function HostSetupDialog({ open, mode, device, onClose }: HostSetupDialogProps) {
  const { t } = useI18n();
  const { api, queryClient } = useRuntime();
  const toasts = useToasts();
  const writes = useDeviceWrites(open && device ? `host-${mode}/${device.id}` : null);

  const [step, setStep] = useState<1 | 2 | 'done'>(mode === 'rotate' ? 2 : 1);
  const [platform, setPlatform] = useState<HostPlatform>(() => defaultHostPlatform(device));
  const [filesRoot, setFilesRoot] = useState('');
  const [filesRootError, setFilesRootError] = useState<string | null>(null);
  const [configBusy, setConfigBusy] = useState(false);
  const [configErrorKey, setConfigErrorKey] = useState<string | null>(null);
  const [generatedConfig, setGeneratedConfig] = useState<HostAgentConfig | null>(null);
  const [clipboard, setClipboard] = useState(false);

  const [fingerprint, setFingerprint] = useState('');
  const [fingerprintError, setFingerprintError] = useState<string | null>(null);
  const [submitBusy, setSubmitBusy] = useState(false);
  const [submitErrorKey, setSubmitErrorKey] = useState<string | null>(null);

  const actionLock = useRef(false);
  const operation = useRef(0);
  const deviceRef = useRef(device);
  deviceRef.current = device;
  const deviceId = device?.id ?? null;

  useEffect(() => {
    operation.current += 1;
    actionLock.current = false;
    if (!open) return;
    const initialPlatform = defaultHostPlatform(deviceRef.current);
    setStep(mode === 'rotate' ? 2 : 1);
    setPlatform(initialPlatform);
    setFilesRoot('');
    setFilesRootError(null);
    setConfigBusy(false);
    setConfigErrorKey(null);
    setGeneratedConfig(null);
    setClipboard(false);
    setFingerprint('');
    setFingerprintError(null);
    setSubmitBusy(false);
    setSubmitErrorKey(null);
  }, [open, mode, deviceId]);

  const configJson = useMemo(() => {
    if (!generatedConfig) return '';
    try {
      return JSON.stringify(generatedConfig, null, 2) + '\n';
    } catch {
      return '';
    }
  }, [generatedConfig]);

  if (!open || !device) return null;

  const busy = configBusy || submitBusy;
  const close = () => {
    if (!busy && !actionLock.current) onClose();
  };

  const handlePlatformChange = (next: HostPlatform) => {
    if (next === platform) return;
    setPlatform(next);
    setClipboard(false);
    setFilesRoot('');
    setFilesRootError(null);
    setConfigErrorKey(null);
    setGeneratedConfig(null);
    setFingerprint('');
    setFingerprintError(null);
    setSubmitErrorKey(null);
  };

  const downloadConfig = async () => {
    if (busy || actionLock.current) return;
    const trimmed = filesRoot.trim();
    if (!isValidFilesRoot(trimmed, platform)) {
      setFilesRootError(t(platform === 'linux' ? 'devices.hostFilesRootInvalidLinux' : 'devices.hostFilesRootInvalidWindows'));
      return;
    }
    setFilesRootError(null);
    setConfigErrorKey(null);
    const token = operation.current;
    actionLock.current = true;
    setConfigBusy(true);
    try {
      const config = await api.devices.hostAgentConfig(device.id, { platform, filesRoot: trimmed });
      if (operation.current !== token) return;
      setGeneratedConfig(config);
      if (downloadJsonFile('host-agent.json', config)) toasts.success('devices.hostConfigDownloaded');
      else setConfigErrorKey('bundle.downloadUnavailable');
    } catch (error) {
      if (operation.current !== token) return;
      // The service normalizes the target OS path and checks protected folders.
      if (isApiError(error) && error.code === 'validation_failed') {
        setFilesRootError(t('devices.hostFilesRootUnsafe'));
      } else {
        setConfigErrorKey(errorMessageKey(error));
      }
    } finally {
      if (operation.current === token) {
        setConfigBusy(false);
        actionLock.current = false;
      }
    }
  };

  const resolvedTransport: 'exchange' | 'linux-ssh' =
    mode === 'rotate'
      ? (device.target?.transport === 'linux-ssh'
          ? 'linux-ssh'
          : device.target?.transport === 'exchange'
            ? 'exchange'
            : transportForPlatform(platform))
      : transportForPlatform(platform);

  const submitFingerprint = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || actionLock.current) return;
    // Accept the exact policy line printed by host-agent as well as its value.
    const value = fingerprint.trim().replace(/^ssh_host_fingerprint=/, '');
    if (!value) {
      setFingerprintError(t('devices.fingerprintRequired'));
      return;
    }
    if (!FINGERPRINT_PATTERN.test(value)) {
      setFingerprintError(t('devices.fingerprintInvalid'));
      return;
    }
    setFingerprintError(null);
    setSubmitErrorKey(null);
    const token = operation.current;
    actionLock.current = true;
    setSubmitBusy(true);
    const action = mode === 'rotate' ? 'rotate-host-key' : 'enroll-target';
    try {
      await writes.action(device.id, {
        action,
        transport: resolvedTransport,
        ssh_host_fingerprint: value,
      });
      if (operation.current !== token) return;
      invalidateDeviceQueries(queryClient);
      setSubmitBusy(false);
      actionLock.current = false;
      if (mode === 'rotate') {
        toasts.success('devices.hostKeyRotated');
        onClose();
      } else {
        setStep('done');
      }
    } catch (error) {
      if (operation.current !== token) return;
      setSubmitBusy(false);
      actionLock.current = false;
      if (isStepUpCancelled(error)) return;
      if (isApiError(error)) invalidateDeviceQueries(queryClient);
      setSubmitErrorKey(errorMessageKey(error));
    }
  };

  const configPath = configPathForPlatform(platform);
  const baseCommand = platform === 'linux'
    ? `/usr/local/bin/ownmesh-host-agent -config ${configPath}`
    : `& 'C:\\Program Files\\OwnMesh\\host-agent\\host-agent.exe' -config '${configPath}'`;
  const launcher = platform === 'linux' ? './start-ownmesh' : '.\\Start-OwnMesh.cmd';
  const clipboardOption = (
    <Checkbox
      label={t('devices.hostEnableClipboard')}
      checked={clipboard}
      onChange={(event) => setClipboard(event.target.checked)}
    />
  );
  const launchCommand = (
    <>
      {clipboardOption}
      {platform === 'windows' && !clipboard
        ? <p>{t('devices.hostDoubleClick')}</p>
        : <HostCommand
            label={t('devices.hostLauncherLabel')}
            command={clipboard ? `${launcher} -clipboard` : launcher}
            testId="host-launcher-cmd"
          />}
    </>
  );
  const manualInstall = (
    <details>
      <summary>{t('devices.hostManualInstall')}</summary>
      <div className="om-form">
        <p className="dev-detail__hint">{t('devices.hostConfigSaveHint', { path: configPath })}</p>
        {step !== 'done' && (
          <HostCommand label={t('devices.hostFingerprintCmdLabel')} command={`${baseCommand} -print-fingerprint`} testId="host-fingerprint-cmd" />
        )}
        {(step === 'done' || mode === 'config') && <>
          {step === 'done' && clipboardOption}
          <HostCommand
            label={t(platform === 'linux' ? 'devices.hostStartLinux' : 'devices.hostStartWindows')}
            command={clipboard ? `${baseCommand} -clipboard` : baseCommand}
            testId="host-start-cmd"
          />
        </>}
      </div>
    </details>
  );

  const title =
    mode === 'rotate'
      ? t('devices.rotateHostKey')
      : mode === 'config'
        ? t('devices.hostDownloadConfig')
        : step === 'done'
          ? t('devices.hostSetupDoneTitle')
          : t('devices.hostSetupTitle');

  const description =
    mode === 'rotate'
      ? t('devices.rotateHostKeyBody')
      : mode === 'config'
        ? t('devices.hostConfigBody')
        : step === 'done'
          ? t('devices.hostSetupDoneBody', { name: device.title })
          : <span data-testid="host-setup-step">{t('onboarding.stepLabel', { number: step, total: 2 })} · {device.title}</span>;

  const permissionsHref = `/permissions?target=${encodeURIComponent(device.name)}`;

  return (
    <Dialog
      open={open}
      onClose={close}
      busy={busy}
      title={title}
      description={description}
      size="lg"
      testId="host-setup-dialog"
      footer={
        step === 'done' ? (
          <>
            <Button variant="secondary" onClick={close}>
              {t('bundle.closeButton')}
            </Button>
            <Link to={permissionsHref} className="om-btn om-btn--primary" onClick={close} data-testid="host-setup-permissions-link">
              <Icon name="shield-check" size={16} />
              <span className="om-btn__label">{t('devices.hostGoPermissions')}</span>
              <Icon name="arrow-right" size={14} />
            </Link>
          </>
        ) : mode === 'config' ? (
          <Button variant="primary" onClick={close} disabled={busy}>
            {t('bundle.closeButton')}
          </Button>
        ) : step === 1 ? (
          <>
            <Button variant="secondary" onClick={close} disabled={busy}>
              {t('common.cancel')}
            </Button>
            <Button variant={generatedConfig ? 'primary' : 'secondary'} icon="arrow-right" onClick={() => setStep(2)} disabled={busy} data-testid="host-setup-next">
              {t(generatedConfig ? 'devices.hostNextConfirm' : 'devices.hostHaveConfig')}
            </Button>
          </>
        ) : (
          <>
            {mode === 'setup' ? (
              <Button variant="secondary" icon="arrow-left" onClick={() => setStep(1)} disabled={busy} data-testid="host-setup-back">
                {t('devices.hostBackToConfig')}
              </Button>
            ) : (
              <Button variant="secondary" onClick={close} disabled={busy}>
                {t('common.cancel')}
              </Button>
            )}
            <Button
              type="submit"
              form="host-fingerprint-form"
              variant={mode === 'rotate' ? 'danger' : 'primary'}
              loading={submitBusy}
              loadingLabel={t('common.working')}
              data-testid="host-form-submit"
            >
              {mode === 'rotate' ? t('devices.rotateHostKey') : t('devices.hostConfirmFinish')}
            </Button>
          </>
        )
      }
    >
      {step === 'done' ? (
        <div key={step} className="om-form">
          <p>{t('devices.hostSetupDoneHint', { name: device.title })}</p>
          <p className="dev-detail__hint">{t('devices.hostStartHint')}</p>
          {manualInstall}
        </div>
      ) : step === 1 ? (
        <div key={step} className="om-form">
          {configErrorKey ? (
            <Notice tone="danger" live>
              <span data-testid="host-config-error">{t(configErrorKey)}</span>
            </Notice>
          ) : null}

          {device.kind === 'client' && mode === 'setup' && (
            <p className="dev-detail__hint">{t('devices.hostSystemMeshHint')}</p>
          )}
          <div className="dev-host-field">
            <span className="om-field__label">{t('devices.platformLabel')}</span>
            <SegmentedControl
              ariaLabel={t('devices.platformLabel')}
              value={platform}
              onChange={handlePlatformChange}
              options={[
                { value: 'windows' as HostPlatform, label: t('devices.platformWindows'), disabled: busy },
                { value: 'linux' as HostPlatform, label: t('devices.platformLinux'), disabled: busy },
              ]}
            />
          </div>

          <TextField
            label={t('devices.hostFilesRootLabel')}
            placeholder={exampleFilesRoot(platform)}
            value={filesRoot}
            onChange={(event) => {
              setFilesRoot(event.target.value);
              setFilesRootError(null);
              setConfigErrorKey(null);
              setGeneratedConfig(null);
            }}
            hint={t('devices.hostFilesRootHint')}
            error={filesRootError}
            autoComplete="off"
            spellCheck={false}
            maxLength={FILES_ROOT_MAX}
            disabled={busy}
            required
          />

          <div className="dev-host-actions">
            <Button
              variant={generatedConfig ? 'secondary' : 'primary'}
              icon="download"
              onClick={() => void downloadConfig()}
              disabled={!filesRoot.trim()}
              loading={configBusy}
              loadingLabel={t('common.working')}
              data-testid="host-config-download"
            >
              {t('devices.hostDownloadJson')}
            </Button>
            {generatedConfig ? (
              <CopyButton
                text={configJson}
                label={t('devices.hostCopyJson')}
                copiedLabel={t('common.copied')}
                icon="copy"
                onCopied={() => toasts.success('devices.hostConfigCopied')}
              />
            ) : null}
          </div>

          <p className="dev-detail__hint">{t('devices.hostPortableConfig')}</p>
          {mode === 'config' && (
            <>
              {launchCommand}
              <p className="dev-detail__hint">{t('devices.hostStartHint')}</p>
              {manualInstall}
            </>
          )}
        </div>
      ) : (
        <form id="host-fingerprint-form" className="om-form" onSubmit={(e) => void submitFingerprint(e)} noValidate>
          {submitErrorKey ? (
            <Notice tone="danger" live>
              <span data-testid="dialog-error">{t(submitErrorKey)}</span>
            </Notice>
          ) : null}
          {launchCommand}
          <p className="dev-detail__hint">{t('devices.hostFingerprintCmdHint')}</p>
          {manualInstall}
          <TextField
            label={t('devices.fingerprintLabel')}
            placeholder="SHA256:…"
            value={fingerprint}
            onChange={(event) => {
              setFingerprint(event.target.value);
              setFingerprintError(null);
            }}
            error={fingerprintError}
            autoComplete="off"
            spellCheck={false}
            disabled={busy}
            autoFocus
            required
          />
        </form>
      )}
    </Dialog>
  );
}
