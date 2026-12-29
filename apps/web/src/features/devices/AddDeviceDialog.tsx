import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useDeviceWrites } from './useDeviceWrites';
import { errorMessageKey, isApiError } from '@/api/errors';
import { invalidateDeviceQueries } from '@/api/queries';
import type { BundleEnvelope, DeviceActionResponse, DeviceKind, NormalizedDevice } from '@/api/types';
import { Notice } from '@/components/ui/Alert';
import { Button } from '@/components/ui/Button';
import { Dialog } from '@/components/ui/Dialog';
import { SelectField, TextField } from '@/components/ui/Field';
import { useI18n } from '@/i18n';
import { useRuntime, useToasts } from '@/app/providers/runtime';
import { isStepUpCancelled } from '@/stores/stepUp';

export interface AddDeviceDialogProps {
  open: boolean;
  /** Native delivery returns a receipt instead of opening the web bundle panel. */
  onClose: (savedHostId?: string) => void;
  /** Called after the device is created AND its first enrollment bundle was issued. */
  onBundleReady: (envelope: BundleEnvelope, device: NormalizedDevice) => void;
  /** Called when a device was created but the bundle step failed or was skipped. */
  onDeviceCreated?: (device: NormalizedDevice) => void;
}

const KIND_OPTIONS: ReadonlyArray<{ value: DeviceKind; labelKey: string; hintKey: string }> = [
  { value: 'client', labelKey: 'devices.kindClient', hintKey: 'devices.kindClientHint' },
  { value: 'target', labelKey: 'devices.kindTarget', hintKey: 'devices.kindTargetHint' },
  { value: 'infrastructure', labelKey: 'devices.kindInfrastructure', hintKey: 'devices.kindInfrastructureHint' },
  { value: 'proxy_only', labelKey: 'devices.kindProxyOnly', hintKey: 'devices.kindProxyOnlyHint' },
];

const PLATFORM_OPTIONS: ReadonlyArray<{ value: string; labelKey: string }> = [
  { value: 'windows', labelKey: 'devices.platformWindows' },
  { value: 'linux', labelKey: 'devices.platformLinux' },
  { value: 'android', labelKey: 'devices.platformAndroid' },
  { value: 'harmonyos', labelKey: 'devices.platformHarmonyos' },
  { value: 'other', labelKey: 'devices.platformOther' },
];

const NAME_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;

const HOST_PLATFORMS = PLATFORM_OPTIONS.filter(({ value }) => value === 'windows' || value === 'linux');

function defaultPlatform(kind: DeviceKind): string {
  if (kind === 'proxy_only') return 'other';
  if (kind === 'infrastructure') return 'linux';
  return 'windows';
}

/**
 * Create a pending device and immediately request its one-time enrollment bundle
 * (POST /devices then POST /devices/{id}/actions {action:"enroll"}). Both are Fresh:
 * 403 fresh_login_required opens the step-up dialog, preserves the draft, and retries once.
 */
export function AddDeviceDialog({ open, onClose, onBundleReady, onDeviceCreated }: AddDeviceDialogProps) {
  const { t } = useI18n();
  const { queryClient } = useRuntime();
  const writes = useDeviceWrites(open ? 'add' : null);
  const toasts = useToasts();
  const active = useRef(false);
  const operation = useRef(0);

  const [name, setName] = useState('');
  const [kind, setKind] = useState<DeviceKind>('client');
  const [platform, setPlatform] = useState('windows');
  const [platformTouched, setPlatformTouched] = useState(false);
  const [title, setTitle] = useState('');
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState<'create' | 'enroll' | null>(null);
  const [errorKey, setErrorKey] = useState<string | null>(null);
  const [nameError, setNameError] = useState<string | null>(null);
  const [created, setCreated] = useState<NormalizedDevice | null>(null);

  useEffect(() => {
    operation.current += 1;
    active.current = false;
    if (open) {
      setName('');
      setKind('client');
      setPlatform('windows');
      setPlatformTouched(false);
      setTitle('');
      setTouched(false);
      setBusy(null);
      setErrorKey(null);
      setNameError(null);
      setCreated(null);
    }
  }, [open]);

  const kindHint = t(KIND_OPTIONS.find((k) => k.value === kind)?.hintKey ?? 'devices.kindClientHint');
  const platforms = kind === 'target' ? HOST_PLATFORMS : PLATFORM_OPTIONS;
  const trimmedName = name.trim();
  const nameValid = trimmedName.length >= 2 && trimmedName.length <= 32 && NAME_PATTERN.test(trimmedName);
  const close = () => {
    if (!busy && !active.current) onClose();
  };

  const requestEnroll = async (device: NormalizedDevice, token: number): Promise<boolean> => {
    try {
      const result: DeviceActionResponse = await writes.action(device.id, { action: 'enroll' });
      if (operation.current !== token) return false;
      invalidateDeviceQueries(queryClient);
      if (result.replaySecretOmitted) {
        setErrorKey('bundle.delivery.replayed');
        return false;
      }
      if (result.nativeDelivery === 'saved') {
        toasts.success('bundle.delivery.saved');
        onClose(device.kind === 'target' ? device.id : undefined);
        return true;
      }
      if (result.nativeDelivery) {
        setErrorKey('bundle.delivery.' + result.nativeDelivery);
        return false;
      }
      if (result.bundle) {
        onBundleReady(result.bundle, result.device ?? device);
        return true;
      }
      setErrorKey('bundle.deviceMissing');
      return false;
    } catch (error) {
      if (operation.current !== token) return false;
      if (isStepUpCancelled(error)) return false;
      setErrorKey(errorMessageKey(error));
      if (isApiError(error) && error.code === 'device_state_invalid') invalidateDeviceQueries(queryClient);
      return false;
    }
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (active.current || created) return;
    setTouched(true);
    if (!nameValid) {
      setNameError(t('devices.nameInvalid'));
      return;
    }
    const token = operation.current;
    active.current = true;
    setNameError(null);
    setErrorKey(null);
    setBusy('create');
    try {
      const device = await writes.create({
        name: trimmedName,
        kind,
        platform,
        ...(title.trim() ? { display: { title: title.trim().slice(0, 48) } } : {}),
      });
      if (operation.current !== token) return;
      invalidateDeviceQueries(queryClient);
      setCreated(device);
      onDeviceCreated?.(device);
      setBusy('enroll');
      const ok = await requestEnroll(device, token);
      if (operation.current !== token) return;
      if (!ok) {
        // Keep the dialog open on the created-device step so the operator can retry Enroll.
        active.current = false;
        setBusy(null);
        return;
      }
      active.current = false;
      setBusy(null);
    } catch (error) {
      if (operation.current !== token) return;
      active.current = false;
      setBusy(null);
      if (isStepUpCancelled(error)) return;
      if (isApiError(error) && error.code === 'name_taken') {
        setNameError(t('errors.nameTaken'));
        setErrorKey('errors.nameTaken');
        return;
      }
      setErrorKey(errorMessageKey(error));
    }
  };

  const retryEnroll = async () => {
    if (!created || active.current) return;
    const token = operation.current;
    active.current = true;
    setBusy('enroll');
    setErrorKey(null);
    await requestEnroll(created, token);
    if (operation.current !== token) return;
    active.current = false;
    setBusy(null);
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      busy={busy !== null}
      title={t('devices.addTitle')}
      description={t('devices.addBody')}
      testId="add-device-dialog"
      footer={
        created ? (
          <>
            <Button variant="secondary" onClick={close} disabled={busy !== null}>
              {t('bundle.closeButton')}
            </Button>
            <Button variant="primary" icon="key" onClick={() => void retryEnroll()} loading={busy === 'enroll'} loadingLabel={t('common.working')}>
              {t(errorKey === 'bundle.delivery.replayed' ? 'bundle.delivery.replace' : 'devices.enrollAction')}
            </Button>
          </>
        ) : (
          <>
            <Button variant="secondary" onClick={close} disabled={busy !== null}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              type="submit"
              form="add-device-form"
              loading={busy !== null}
              loadingLabel={busy === 'enroll' ? t('common.working') : t('devices.creating')}
              data-testid="add-device-submit"
            >
              {t('devices.createAndEnroll')}
            </Button>
          </>
        )
      }
    >
      {created ? (
        <>
          <Notice tone="success" icon="check-circle">
            {t('devices.created')} · {created.title}
          </Notice>
          {errorKey ? (
            <Notice tone={errorKey === 'bundle.delivery.replayed' ? 'warn' : 'danger'} live>
              {errorKey === 'bundle.delivery.replayed' ? t(errorKey) : <>
                <span>{t('devices.createdEnrollFailed')}</span> <span className="om-tertiary">{t(errorKey)}</span>
              </>}
            </Notice>
          ) : null}
        </>
      ) : (
        <form id="add-device-form" className="om-form" onSubmit={(e) => void submit(e)} noValidate>
          {errorKey && errorKey !== 'errors.nameTaken' ? (
            <Notice tone="danger" live>
              {t(errorKey)}
            </Notice>
          ) : null}
          <TextField
            label={t('devices.nameLabel')}
            placeholder={t('devices.namePlaceholder')}
            hint={t('devices.nameHint')}
            value={name}
            onChange={(event) => {
              setName(event.target.value.toLowerCase());
              if (touched) setNameError(null);
            }}
            onBlur={() => {
              if (touched && trimmedName && !nameValid) setNameError(t('devices.nameInvalid'));
            }}
            error={nameError}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            maxLength={40}
            disabled={busy !== null}
            required
          />
          <SelectField
            label={t('devices.kindLabel')}
            value={kind}
            hint={kindHint}
            onChange={(event) => {
              const next = event.target.value as DeviceKind;
              setKind(next);
              if (!platformTouched || (next === 'target' && !HOST_PLATFORMS.some((p) => p.value === platform))) {
                setPlatform(defaultPlatform(next));
              }
            }}
            disabled={busy !== null}
          >
            {KIND_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {t(option.labelKey)}
              </option>
            ))}
          </SelectField>
          <SelectField
            label={t('devices.platformLabel')}
            value={platform}
            onChange={(event) => {
              setPlatform(event.target.value);
              setPlatformTouched(true);
            }}
            disabled={busy !== null}
          >
            {platforms.map((option) => (
              <option key={option.value} value={option.value}>
                {t(option.labelKey)}
              </option>
            ))}
          </SelectField>
          <TextField
            label={t('devices.titleLabel')}
            placeholder={t('devices.displayTitlePlaceholder')}
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            maxLength={48}
            hint={t('common.optional')}
            disabled={busy !== null}
          />
        </form>
      )}
    </Dialog>
  );
}
