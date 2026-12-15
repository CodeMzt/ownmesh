import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type MouseEvent } from 'react';
import { useDeviceWrites } from '@/features/devices/useDeviceWrites';
import { errorMessageKey, isApiError } from '@/api/errors';
import { invalidateDeviceQueries, useDevicesQuery, useRestoreStatusQuery } from '@/api/queries';
import type { BundleEnvelope, DeviceActionBody, DeviceActionResponse, NormalizedDevice } from '@/api/types';
import { BundlePanel, kindLabelKey } from '@/components/BundlePanel';
import { DeviceGlyph } from '@/components/DeviceGlyph';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Badge, StatusPill, type PillTone } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { CopyButton, copyTextToClipboard } from '@/components/ui/CopyButton';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { Dialog } from '@/components/ui/Dialog';
import { Drawer } from '@/components/ui/Drawer';
import { SelectField, SearchField, TextField } from '@/components/ui/Field';
import { MenuButton, type MenuItem } from '@/components/ui/Menu';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { SkeletonRows } from '@/components/ui/Skeleton';
import { EmptyState, ErrorState } from '@/components/ui/States';
import { formatClock, formatDateTime } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { AddDeviceDialog } from '@/features/devices/AddDeviceDialog';
import { PageHeader } from '@/app/layout/PageHeader';
import { buildSearch, useRouter, useSearchParams } from '@/app/router';
import { useRuntime, useToasts } from '@/app/providers/runtime';
import { isStepUpCancelled } from '@/stores/stepUp';
import { useMediaQuery } from '@/lib/useMediaQuery';
import './devices.css';

type FilterStatus = 'all' | 'online' | 'offline' | 'pending' | 'disabled' | 'proxy';
const FILTERS: readonly FilterStatus[] = ['all', 'online', 'offline', 'pending', 'disabled', 'proxy'];
const VIEW_KEY = 'ownmesh.devices.view';

type DialogState =
  | { kind: null }
  | { kind: 'rename'; device: NormalizedDevice }
  | { kind: 'disable'; device: NormalizedDevice }
  | { kind: 'enable'; device: NormalizedDevice }
  | { kind: 'reset'; device: NormalizedDevice; recovery?: boolean }
  | { kind: 'revoke'; device: NormalizedDevice }
  | { kind: 'enroll'; device: NormalizedDevice }
  | { kind: 'rotate-token'; device: NormalizedDevice }
  | { kind: 'rotate-credential'; device: NormalizedDevice }
  | { kind: 'enroll-target'; device: NormalizedDevice }
  | { kind: 'rotate-host-key'; device: NormalizedDevice };

function orderOf(device: NormalizedDevice): number {
  const p = device.raw.presentation;
  if (p && typeof p === 'object') {
    const order = Number((p as Record<string, unknown>).order);
    if (Number.isFinite(order)) return order;
  }
  return Number.MAX_SAFE_INTEGER;
}

export function devicePill(device: NormalizedDevice): { tone: PillTone; dot: 'solid' | 'hollow'; labelKey: string } {
  if (device.status === 'pending') return { tone: 'info', dot: 'solid', labelKey: 'devices.statusPending' };
  if (device.status === 'disabled') return { tone: 'neutral', dot: 'hollow', labelKey: 'devices.statusDisabled' };
  if (device.status === 'revoked') return { tone: 'neutral', dot: 'hollow', labelKey: 'devices.statusRevoked' };
  if (device.online) return { tone: 'ok', dot: 'solid', labelKey: 'devices.statusOnline' };
  return { tone: 'neutral', dot: 'hollow', labelKey: 'devices.statusOffline' };
}

function platformKey(platform: string | null): string {
  switch ((platform ?? '').toLowerCase()) {
    case 'windows':
      return 'devices.platformWindows';
    case 'linux':
      return 'devices.platformLinux';
    case 'android':
      return 'devices.platformAndroid';
    case 'harmonyos':
      return 'devices.platformHarmonyos';
    default:
      return 'devices.platformOther';
  }
}

function transportKey(transport: string | null): string | null {
  if (!transport) return null;
  if (transport === 'exchange') return 'devices.transportExchange';
  if (transport === 'linux-ssh') return 'devices.transportLinuxSsh';
  return null;
}

function egressPrefKey(pref: string | null): string | null {
  if (pref === 'hy2') return 'devices.egressHy2';
  if (pref === 'mesh-socks' || pref === 'socks' || pref === 'mesh_socks') return 'devices.egressSocks';
  return null;
}

function remoteKey(remote: string): string {
  if (remote === 'control') return 'permissions.canControl';
  if (remote === 'view') return 'permissions.viewOnly';
  return 'permissions.deny';
}

function filesKey(files: string): string {
  if (files === 'write') return 'permissions.readWrite';
  if (files === 'read') return 'permissions.readOnly';
  return 'permissions.deny';
}

const FINGERPRINT_PATTERN = /^SHA256:[A-Za-z0-9+/]{43}=?$/;

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/* ------------------------------------------------------------------------- */
/* Detail drawer                                                              */
/* ------------------------------------------------------------------------- */
function DeviceDetailDrawer({
  open,
  device,
  loading,
  quarantined,
  onClose,
  onDialog,
}: {
  open: boolean;
  device: NormalizedDevice | null;
  loading: boolean;
  quarantined: boolean;
  onClose: () => void;
  onDialog: (dialog: DialogState) => void;
}) {
  const { t, locale } = useI18n();
  const toasts = useToasts();
  const actionDisabled = quarantined;
  const pill = device ? devicePill(device) : null;
  const isActive = device?.status === 'active';
  const isPending = device?.status === 'pending';
  const isDisabled = device?.status === 'disabled';
  const isRevoked = device?.status === 'revoked';
  const hostCapable = Boolean(device && isActive && (device.kind === 'client' || device.kind === 'target'));
  const transport = transportKey(device?.target?.transport ?? null);
  const prefKey = egressPrefKey(device?.egressPref ?? null);

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={device ? device.title : t('devices.detailTitle')}
      closeLabel={t('devices.detailClose')}
      testId="device-drawer"
    >
      {!device ? (
        loading ? (
          <SkeletonRows rows={4} />
        ) : (
          <EmptyState icon="monitor" title={t('errors.deviceNotFound')} body={t('errors.notFoundUnavailable')} />
        )
      ) : (
        <>
          <div className="dev-detail__hero">
            <DeviceGlyph kind={device.kind} status={device.status} online={device.online} size="lg" selected={isActive && device.online} />
            <div className="dev-detail__hero-text">
              <div className="dev-detail__pills">
                {pill ? (
                  <StatusPill tone={pill.tone} dot={pill.dot}>
                    {t(pill.labelKey)}
                  </StatusPill>
                ) : null}
                <Badge tone="neutral">{t(kindLabelKey(device.kind))}</Badge>
                <Badge tone="neutral">{t(platformKey(device.platform))}</Badge>
                {device.kind === 'proxy_only' ? <Badge tone="accent">{t('devices.kindProxyOnly')}</Badge> : null}
              </div>
              <code className="om-mono om-tertiary dev-detail__id">{device.name}</code>
            </div>
          </div>

          {quarantined ? (
            <Notice tone="warn" icon="shield-alert">
              {t('quarantine.body')}
            </Notice>
          ) : null}

          {isRevoked ? (
            <Notice tone="info">{t('devices.revokedTerminal')}</Notice>
          ) : (
            <section className="dev-detail__section" aria-labelledby="dev-lifecycle-title">
              <h3 id="dev-lifecycle-title" className="dev-detail__heading">
                {t('devices.lifecycle')}
              </h3>
              <div className="dev-detail__actions">
                {isPending ? (
                  <Button
                    variant="primary"
                    icon="key"
                    disabled={actionDisabled}
                    title={actionDisabled ? t('quarantine.actionDisabled') : undefined}
                    onClick={() => onDialog({ kind: 'enroll', device })}
                  >
                    {t('devices.enrollAction')}
                  </Button>
                ) : null}
                {isActive ? (
                  <>
                    <Button variant="secondary" icon="power" disabled={actionDisabled} onClick={() => onDialog({ kind: 'disable', device })}>
                      {t('devices.disable')}
                    </Button>
                    <Button variant="secondary" icon="refresh" disabled={actionDisabled} onClick={() => onDialog({ kind: 'rotate-token', device })}>
                      {t('devices.rotateToken')}
                    </Button>
                    <Button variant="secondary" icon="rotate-ccw" disabled={actionDisabled} onClick={() => onDialog({ kind: 'rotate-credential', device })}>
                      {t('devices.rotateCredential')}
                    </Button>
                  </>
                ) : null}
                {isDisabled ? (
                  <Button
                    variant="primary"
                    icon="power"
                    disabled={actionDisabled}
                    title={actionDisabled ? t('quarantine.actionDisabled') : undefined}
                    onClick={() => onDialog({ kind: 'enable', device })}
                  >
                    {t('devices.enable')}
                  </Button>
                ) : null}
              </div>
              {isPending ? <p className="dev-detail__hint">{t('devices.reenrollNote')}</p> : null}
              {isDisabled ? (
                <p className="dev-detail__hint">
                  {device.kind === 'proxy_only' ? t('devices.disabledNoEnableProxy') : t('devices.reauthHintDisabled')}
                </p>
              ) : null}
            </section>
          )}

          <section className="dev-detail__section" aria-labelledby="dev-facts-title">
            <h3 id="dev-facts-title" className="dev-detail__heading">
              {t('devices.overview')}
            </h3>
            <dl className="om-keyval">
              <dt>{t('devices.identifier')}</dt>
              <dd className="om-mono">{device.name}</dd>
              <dt>{t('devices.kindLabel')}</dt>
              <dd>{t(kindLabelKey(device.kind))}</dd>
              <dt>{t('devices.platformLabel')}</dt>
              <dd>{t(platformKey(device.platform))}</dd>
              <dt>{t('devices.addresses')}</dt>
              <dd>
                {device.addresses.length > 0 ? (
                  <span className="dev-detail__addresses">
                    {device.addresses.map((address) => (
                      <code key={address} className="om-mono">
                        {address}
                      </code>
                    ))}
                    <CopyButton
                      text={device.addresses[0]}
                      label={t('devices.copyAddress')}
                      copiedLabel={t('common.copied')}
                      iconOnly
                      variant="ghost"
                      onCopied={() => toasts.success('devices.addressCopied')}
                    />
                  </span>
                ) : (
                  <span className="om-tertiary">{t('devices.noAddress')}</span>
                )}
              </dd>
              <dt>{t('devices.lastSeen')}</dt>
              <dd>{device.lastSeen ? formatDateTime(device.lastSeen, locale) : t('devices.never')}</dd>
              {device.createdAt ? (
                <>
                  <dt>{t('devices.createdAt')}</dt>
                  <dd>{formatDateTime(device.createdAt, locale)}</dd>
                </>
              ) : null}
              {prefKey ? (
                <>
                  <dt>{t('devices.egressPref')}</dt>
                  <dd>{t(prefKey)}</dd>
                </>
              ) : null}
              <dt>{t('devices.accessSummary')}</dt>
              <dd>
                {device.access && (device.access.remote !== 'deny' || device.access.files !== 'deny' || device.access.clipboard) ? (
                  <span className="dev-detail__access">
                    <Badge tone="neutral">
                      {t('permissions.remoteDesktop')}: {t(remoteKey(device.access.remote))}
                    </Badge>
                    <Badge tone="neutral">
                      {t('permissions.files')}: {t(filesKey(device.access.files))}
                    </Badge>
                    {device.access.clipboard ? <Badge tone="accent">{t('permissions.clipboardSharing')}</Badge> : null}
                  </span>
                ) : (
                  <span className="om-tertiary">{t('devices.accessNone')}</span>
                )}
              </dd>
            </dl>
            <p className="dev-detail__hint">{t('devices.footerNote')}</p>
          </section>

          <section className="dev-detail__section" aria-labelledby="dev-caps-title">
            <h3 id="dev-caps-title" className="dev-detail__heading">
              {t('devices.capabilities')}
            </h3>
            <div className="dev-detail__pills">
              {device.sourceEligible ? <Badge tone="info">{t('devices.sourceEligible')}</Badge> : null}
              {device.targetEligible ? <Badge tone="accent">{t('devices.targetEligible')}</Badge> : null}
              {device.manageable ? <Badge tone="ok">{t('devices.manageable')}</Badge> : null}
              {!device.sourceEligible && !device.targetEligible && !device.manageable ? (
                <span className="om-tertiary">{t('common.notAvailable')}</span>
              ) : null}
            </div>
          </section>

          <section className="dev-detail__section" aria-labelledby="dev-host-title">
            <h3 id="dev-host-title" className="dev-detail__heading">
              {t('devices.hostSection')}
            </h3>
            {device.target ? (
              <dl className="om-keyval">
                <dt>{t('devices.transport')}</dt>
                <dd>{transport ? t(transport) : device.target.transport ?? t('common.notSet')}</dd>
                <dt>{t('devices.sshFingerprint')}</dt>
                <dd className="om-mono om-break">{device.sshFingerprint ?? t('common.notAvailable')}</dd>
                <dt>{t('devices.certificate')}</dt>
                <dd>
                  {device.target.certificateRevision !== null ? t('devices.certRevision', { revision: device.target.certificateRevision }) : t('common.notSet')}
                </dd>
                <dt>{t('devices.certId')}</dt>
                <dd className="om-mono om-break">{device.target.certificateId ?? t('common.notSet')}</dd>
              </dl>
            ) : (
              <p className="dev-detail__hint">{hostCapable ? t('devices.hostNotEnrolled') : t('devices.hostNeedActive')}</p>
            )}
            {hostCapable ? (
              <div className="dev-detail__actions">
                {device.target ? (
                  <Button
                    variant="secondary"
                    icon="key"
                    disabled={actionDisabled}
                    title={actionDisabled ? t('quarantine.actionDisabled') : undefined}
                    onClick={() => onDialog({ kind: 'rotate-host-key', device })}
                  >
                    {t('devices.rotateHostKey')}
                  </Button>
                ) : (
                  <Button
                    variant="secondary"
                    icon="server"
                    disabled={actionDisabled}
                    title={actionDisabled ? t('quarantine.actionDisabled') : undefined}
                    onClick={() => onDialog({ kind: 'enroll-target', device })}
                  >
                    {t('devices.enrollTarget')}
                  </Button>
                )}
              </div>
            ) : null}
          </section>

          {!isRevoked ? (
            <section className="dev-detail__section dev-detail__section--danger" aria-labelledby="dev-danger-title">
              <h3 id="dev-danger-title" className="dev-detail__heading dev-detail__heading--danger">
                {t('devices.dangerZone')}
              </h3>
              <p className="dev-detail__hint">{t('devices.revokeBodyLong')}</p>
              <div className="dev-detail__actions">
                <Button
                  variant="danger"
                  icon="trash"
                  disabled={actionDisabled}
                  title={actionDisabled ? t('quarantine.actionDisabled') : undefined}
                  onClick={() => onDialog({ kind: 'revoke', device })}
                >
                  {t('devices.revoke')}
                </Button>
              </div>
            </section>
          ) : null}
        </>
      )}
    </Drawer>
  );
}

/* ------------------------------------------------------------------------- */
/* Lifecycle dialogs                                                          */
/* ------------------------------------------------------------------------- */
function LifecycleDialogs({
  dialog,
  onDialog,
  onClose,
  onBundle,
  onRevoked,
}: {
  dialog: DialogState;
  onDialog: (next: DialogState) => void;
  onClose: () => void;
  onBundle: (envelope: BundleEnvelope, device: NormalizedDevice | null) => void;
  onRevoked: (device: NormalizedDevice) => void;
}) {
  const { t } = useI18n();
  const { queryClient } = useRuntime();
  const writes = useDeviceWrites(dialog.kind === null ? null : dialog.kind + '/' + dialog.device.id);
  const toasts = useToasts();
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState<string | null>(null);
  const [typed, setTyped] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [transport, setTransport] = useState<'exchange' | 'linux-ssh'>('exchange');
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [enabledOutcome, setEnabledOutcome] = useState(false);
  const [rotatingBundle, setRotatingBundle] = useState(false);
  const actionLock = useRef(false);
  const operation = useRef(0);

  const device = dialog.kind !== null ? dialog.device : null;
  const kind = dialog.kind;
  const nextTransport = 'device' in dialog && dialog.device.target?.transport === 'linux-ssh' ? 'linux-ssh' : 'exchange';

  useEffect(() => {
    operation.current += 1;
    actionLock.current = false;
    setBusy(false);
    setErrorKey(null);
    setTyped('');
    setFingerprint('');
    setFieldError(null);
    setEnabledOutcome(false);
    setRotatingBundle(false);
    setTransport(nextTransport);
  }, [kind, dialog, nextTransport]);

  if (!device || !kind) return null;

  const handleError = (error: unknown, onRecovery?: () => void) => {
    if (isStepUpCancelled(error)) return;
    if (isApiError(error)) {
      invalidateDeviceQueries(queryClient);
      if (error.code === 'device_state_invalid' && error.recovery === 'reset-enrollment' && onRecovery) {
        onRecovery();
        return;
      }
    }
    setErrorKey(errorMessageKey(error));
  };

  const handledDelivery = (result: DeviceActionResponse) => {
    if (result.replaySecretOmitted) {
      setErrorKey('bundle.delivery.replayed');
      return true;
    }
    if (!result.nativeDelivery) return false;
    if (result.nativeDelivery === 'saved') {
      toasts.success('bundle.delivery.saved');
      onClose();
    } else {
      setErrorKey('bundle.delivery.' + result.nativeDelivery);
    }
    return true;
  };

  const runAction = async (
    body: DeviceActionBody,
    handlers: {
      onOk?: (envelope: BundleEnvelope | null, device: NormalizedDevice | null) => void;
      onRecovery?: () => void;
    } = {},
  ) => {
    if (actionLock.current) return;
    actionLock.current = true;
    const token = operation.current;
    setBusy(true);
    setErrorKey(null);
    try {
      const result = await writes.action(device.id, body);
      if (operation.current !== token) return;
      invalidateDeviceQueries(queryClient);
      setBusy(false);
      if (!handledDelivery(result)) handlers.onOk?.(result.bundle, result.device);
    } catch (error) {
      if (operation.current !== token) return;
      setBusy(false);
      handleError(error, handlers.onRecovery);
    } finally {
      if (operation.current === token) actionLock.current = false;
    }
  };

  const errorNotice = errorKey ? (
    <Notice tone={errorKey === 'bundle.delivery.replayed' ? 'warn' : 'danger'} live>
      <span data-testid="dialog-error">{t(errorKey)}</span>
    </Notice>
  ) : null;

  switch (kind) {
    case 'enroll':
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() =>
            void runAction({ action: 'enroll' }, {
              onOk: (bundle) => {
                if (bundle) {
                  toasts.success('devices.enrolled');
                  onBundle(bundle, device);
                } else {
                  setErrorKey('bundle.deviceMissing');
                  return;
                }
                onClose();
              },
            })
          }
          busy={busy}
          title={t('devices.enrollTitle', { name: device.title })}
          body={t('devices.enrollBody')}
          confirmLabel={t(errorKey === 'bundle.delivery.replayed' ? 'bundle.delivery.replace' : 'devices.enrollAction')}
        >
          {errorNotice}
        </ConfirmDialog>
      );

    case 'disable':
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() =>
            void runAction({ action: 'disable' }, {
              onOk: () => {
                toasts.success('devices.disabledToast');
                onClose();
              },
            })
          }
          busy={busy}
          tone="danger"
          title={t('devices.disableTitle', { name: device.title })}
          body={t('devices.disableBody')}
          confirmLabel={t('devices.disable')}
        >
          {errorNotice}
        </ConfirmDialog>
      );

    case 'enable':
      if (enabledOutcome) {
        return (
          <ConfirmDialog
            open
            onCancel={onClose}
            onConfirm={() => {
              if (rotatingBundle || actionLock.current) return;
              actionLock.current = true;
              const token = operation.current;
              setRotatingBundle(true);
              setErrorKey(null);
              writes.action(device.id, { action: 'rotate-token' })
                .then((result) => {
                  if (operation.current !== token) return;
                  invalidateDeviceQueries(queryClient);
                  setRotatingBundle(false);
                  if (handledDelivery(result)) return;
                  if (result.bundle) {
                    toasts.success('devices.rotated');
                    onBundle(result.bundle, result.device ?? device);
                    onClose();
                  } else {
                    setErrorKey('bundle.deviceMissing');
                  }
                })
                .catch((error: unknown) => {
                  if (operation.current !== token) return;
                  setRotatingBundle(false);
                  if (!isStepUpCancelled(error)) setErrorKey(errorMessageKey(error));
                })
                .finally(() => {
                  if (operation.current === token) actionLock.current = false;
                });
            }}
            busy={rotatingBundle}
            tone="primary"
            title={t('devices.enabledToast')}
            body={t('devices.enableNextStep')}
            confirmLabel={t(errorKey === 'bundle.delivery.replayed' ? 'bundle.delivery.replace' : 'devices.enableNeedsReauth')}
          >
            {errorNotice}
          </ConfirmDialog>
        );
      }
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() =>
            void runAction({ action: 'enable' }, {
              onOk: () => {
                toasts.success('devices.enabledToast');
                setEnabledOutcome(true);
              },
              onRecovery: () => {
                // Fresh state is preserved: switch straight to the Reset enrollment confirmation.
                onDialog({ kind: 'reset', device, recovery: true });
              },
            })
          }
          busy={busy}
          tone="primary"
          title={t('devices.enableTitle', { name: device.title })}
          body={t('devices.enableBody')}
          confirmLabel={t('devices.enable')}
        >
          {errorNotice}
        </ConfirmDialog>
      );

    case 'reset': {
      const recovery = 'recovery' in dialog && dialog.recovery === true;
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() =>
            void runAction({ action: 'reset-enrollment' }, {
              onOk: () => {
                toasts.success('devices.resetDone');
                onClose();
              },
            })
          }
          busy={busy}
          tone="danger"
          title={t('devices.resetTitle', { name: device.title })}
          body={t('devices.resetBody')}
          confirmLabel={t('devices.resetAction')}
        >
          {recovery ? <Notice tone="warn">{t('devices.resetRecoveryHint')}</Notice> : null}
          {errorNotice}
        </ConfirmDialog>
      );
    }

    case 'revoke': {
      const matches = typed === device.name;
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() => {
            if (!matches) return;
            void runAction({ action: 'revoke', confirmation: device.name }, {
              onOk: (_bundle, revokedDevice) => {
                toasts.success('devices.revokedToast');
                if (revokedDevice) onRevoked(revokedDevice);
                onClose();
              },
            });
          }}
          busy={busy}
          tone="danger"
          confirmDisabled={!matches}
          title={t('devices.revokeTitle', { name: device.title })}
          body={t('devices.revokeBodyLong')}
          confirmLabel={t('devices.revoke')}
        >
          {errorNotice}
          <TextField
            label={t('devices.revokeTypeToConfirm', { name: device.name })}
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            disabled={busy}
            placeholder={device.name}
          />
          {typed.length > 0 && !matches ? <p className="dev-dialog__mismatch">{t('devices.revokeMismatch', { name: device.name })}</p> : null}
        </ConfirmDialog>
      );
    }

    case 'rotate-token':
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() =>
            void runAction({ action: 'rotate-token' }, {
              onOk: (bundle) => {
                if (bundle) {
                  toasts.success('devices.rotated');
                  onBundle(bundle, device);
                } else {
                  setErrorKey('bundle.deviceMissing');
                  return;
                }
                onClose();
              },
            })
          }
          busy={busy}
          tone="primary"
          title={t('devices.rotateTokenTitle', { name: device.title })}
          body={t('devices.rotatedTokenNote')}
          confirmLabel={t(errorKey === 'bundle.delivery.replayed' ? 'bundle.delivery.replace' : 'devices.rotateToken')}
        >
          {errorNotice}
        </ConfirmDialog>
      );

    case 'rotate-credential':
      return (
        <ConfirmDialog
          open
          onCancel={onClose}
          onConfirm={() =>
            void runAction({ action: 'rotate-credential' }, {
              onOk: () => {
                toasts.success('devices.credentialRotated');
                onClose();
              },
            })
          }
          busy={busy}
          tone="primary"
          title={t('devices.rotateCredentialTitle', { name: device.title })}
          body={t('devices.rotateCredentialBody')}
          confirmLabel={t('devices.rotateCredential')}
        >
          {errorNotice}
        </ConfirmDialog>
      );

    case 'enroll-target':
    case 'rotate-host-key': {
      const isEnrollTarget = kind === 'enroll-target';
      const submit = (event: FormEvent) => {
        event.preventDefault();
        const value = fingerprint.trim();
        if (!value) {
          setFieldError(t('devices.fingerprintRequired'));
          return;
        }
        if (!FINGERPRINT_PATTERN.test(value)) {
          setFieldError(t('devices.fingerprintInvalid'));
          return;
        }
        setFieldError(null);
        void runAction(
          { action: kind, transport, ssh_host_fingerprint: value },
          {
            onOk: () => {
              toasts.success(isEnrollTarget ? 'devices.targetEnrolled' : 'devices.hostKeyRotated');
              onClose();
            },
          },
        );
      };
      return (
        <Dialog
          open
          onClose={() => {
            if (!busy) onClose();
          }}
          busy={busy}
          title={isEnrollTarget ? t('devices.enrollTarget') : t('devices.rotateHostKey')}
          description={isEnrollTarget ? t('devices.enrollTargetBody') : t('devices.rotateHostKeyBody')}
        >
          <form id={`host-form-${kind}`} className="om-form" onSubmit={submit} noValidate>
            {errorNotice}
            <SelectField
              label={t('devices.transport')}
              value={transport}
              onChange={(event) => setTransport(event.target.value === 'linux-ssh' ? 'linux-ssh' : 'exchange')}
              disabled={busy}
            >
              <option value="exchange">{t('devices.transportExchange')}</option>
              <option value="linux-ssh">{t('devices.transportLinuxSsh')}</option>
            </SelectField>
            <TextField
              label={t('devices.fingerprintLabel')}
              placeholder="SHA256:…"
              value={fingerprint}
              onChange={(event) => {
                setFingerprint(event.target.value);
                setFieldError(null);
              }}
              hint={t('devices.fingerprintHint')}
              error={fieldError}
              autoComplete="off"
              spellCheck={false}
              disabled={busy}
              required
            />
            <div className="dev-dialog__form-actions">
              <Button variant="secondary" onClick={onClose} disabled={busy}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" variant={isEnrollTarget ? 'primary' : 'danger'} loading={busy} loadingLabel={t('common.working')} data-testid="host-form-submit">
                {isEnrollTarget ? t('devices.enrollTarget') : t('devices.rotateHostKey')}
              </Button>
            </div>
          </form>
        </Dialog>
      );
    }

    default:
      return null;
  }
}

function RenameDialog({ device, onClose }: { device: NormalizedDevice | null; onClose: () => void }) {
  const { t } = useI18n();
  const { queryClient } = useRuntime();
  const writes = useDeviceWrites(device?.id ?? null);
  const toasts = useToasts();
  const active = useRef(false);
  const operation = useRef(0);
  const [value, setValue] = useState(device?.title && device.title !== device.name ? device.title : '');
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<string | null>(null);
  useEffect(() => {
    operation.current += 1;
    active.current = false;
    setValue(device?.title && device.title !== device.name ? device.title : '');
    setBusy(false);
    setErrorKey(null);
    setFieldError(null);
  }, [device]);
  if (!device) return null;
  const close = () => {
    if (!busy && !active.current) onClose();
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (active.current) return;
    const title = value.trim();
    if (title.length < 1 || title.length > 48 || hasControlChars(title)) {
      setFieldError(t('devices.renameEmpty'));
      return;
    }
    const token = operation.current;
    active.current = true;
    setBusy(true);
    setErrorKey(null);
    try {
      await writes.action(device.id, { action: 'rename', display_title: title });
      if (operation.current !== token) return;
      invalidateDeviceQueries(queryClient);
      toasts.success('devices.renamedToast');
      setBusy(false);
      onClose();
    } catch (error) {
      if (operation.current !== token) return;
      setBusy(false);
      if (isStepUpCancelled(error)) return;
      if (isApiError(error) && error.code === 'device_state_invalid') invalidateDeviceQueries(queryClient);
      setErrorKey(errorMessageKey(error));
    } finally {
      if (operation.current === token) active.current = false;
    }
  };
  return (
    <Dialog
      open
      onClose={close}
      busy={busy}
      title={t('devices.renameTitle')}
      description={t('devices.renameBody')}
    >
      <form id="rename-form" className="om-form" onSubmit={(e) => void submit(e)} noValidate>
        {errorKey ? (
          <Notice tone="danger" live>
            {t(errorKey)}
          </Notice>
        ) : null}
        <TextField
          label={t('devices.displayTitleLabel')}
          value={value}
          onChange={(event) => {
            setValue(event.target.value);
            setFieldError(null);
          }}
          placeholder={device.name}
          maxLength={48}
          error={fieldError}
          hint={t('devices.renameBody')}
          disabled={busy}
          autoFocus
          required
        />
        <div className="dev-dialog__form-actions">
          <Button variant="secondary" onClick={close} disabled={busy}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" variant="primary" loading={busy} loadingLabel={t('devices.creating')}>
            {t('devices.save')}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/* ------------------------------------------------------------------------- */
/* Device row + table                                                         */
/* ------------------------------------------------------------------------- */
function RowMenu({ device, items }: { device: NormalizedDevice; items: MenuItem[] }) {
  const { t } = useI18n();
  return (
    // Stops the row-click shortcut when interacting with the keyboard-accessible menu button.
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions
    <span className="dev-row__menu" onClick={(event: MouseEvent) => event.stopPropagation()}>
      <MenuButton label={t('devices.actionsFor', { name: device.title })} items={items} align="end" />
    </span>
  );
}

function DeviceMeta({ device }: { device: NormalizedDevice }) {
  const { t } = useI18n();
  const parts = [t(kindLabelKey(device.kind)), device.platform ? t(platformKey(device.platform)) : null, device.addresses[0] ?? null].filter(Boolean);
  return <span className="dev-row__meta om-truncate">{parts.join(' · ')}</span>;
}

/* ------------------------------------------------------------------------- */
/* Page                                                                       */
/* ------------------------------------------------------------------------- */
export default function DevicesPage() {
  const { t, locale } = useI18n();
  const { navigate } = useRouter();
  const params = useSearchParams();
  const compact = useMediaQuery('(max-width: 839px)');
  const { queryClient } = useRuntime();
  const writes = useDeviceWrites(params.get('device') || 'devices');
  const toasts = useToasts();
  const devicesQuery = useDevicesQuery();
  const restore = useRestoreStatusQuery();
  const quarantined = restore.data?.quarantined === true;

  const q = params.get('q') ?? '';
  const statusParam = params.get('status');
  const filter: FilterStatus = FILTERS.includes(statusParam as FilterStatus) ? (statusParam as FilterStatus) : 'all';
  const deviceParam = params.get('device');
  const addOpen = params.get('add') === '1';

  const [searchText, setSearchText] = useState(q);
  const lastQ = useRef(q);
  const searchRef = useRef<HTMLInputElement>(null);
  const [view, setViewState] = useState<'table' | 'list'>(() => {
    try {
      return localStorage.getItem(VIEW_KEY) === 'list' ? 'list' : 'table';
    } catch {
      return 'table';
    }
  });
  const [dialog, setDialog] = useState<DialogState>({ kind: null });
  const [revokedDetail, setRevokedDetail] = useState<NormalizedDevice | null>(null);
  const renameDevice = dialog.kind === 'rename' ? dialog.device : null;
  const [bundle, setBundle] = useState<{ envelope: BundleEnvelope; device: NormalizedDevice | null } | null>(null);
  const [quickPending, setQuickPending] = useState<string | null>(null);
  const quickLock = useRef(false);

  const setView = (next: 'table' | 'list') => {
    setViewState(next);
    try {
      localStorage.setItem(VIEW_KEY, next);
    } catch {
      /* ignore */
    }
  };

  const updateParams = useCallback(
    (patch: Record<string, string | null>, options?: { replace?: boolean }) => {
      const next = new URLSearchParams(params.toString());
      for (const [key, value] of Object.entries(patch)) {
        if (value === null || value === '') next.delete(key);
        else next.set(key, value);
      }
      navigate(`/devices${buildSearch(Object.fromEntries(next.entries()))}`, { replace: options?.replace });
    },
    [navigate, params],
  );

  // Sync local search text when the URL changes via Back/Forward or Clear search.
  useEffect(() => {
    if (q !== lastQ.current) {
      lastQ.current = q;
      setSearchText(q);
    }
  }, [q]);

  // Debounced search → URL (?q=), 120 ms (06 §8.5 search debounce).
  useEffect(() => {
    if (searchText === q) return undefined;
    const timer = setTimeout(() => {
      lastQ.current = searchText;
      updateParams({ q: searchText }, { replace: true });
    }, 120);
    return () => clearTimeout(timer);
  }, [searchText, q, updateParams]);

  // "/" focuses the search field (07 §1.3) unless typing in a field or a modal is open.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) return;
      if (document.querySelector('.om-modal-layer')) return;
      event.preventDefault();
      searchRef.current?.focus();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const devices = useMemo(() => devicesQuery.data?.devices ?? [], [devicesQuery.data]);
  const sorted = useMemo(() => [...devices].sort((a, b) => orderOf(a) - orderOf(b) || a.name.localeCompare(b.name)), [devices]);

  const counts = useMemo(() => {
    const c = { all: devices.length, online: 0, offline: 0, pending: 0, disabled: 0, proxy: 0 };
    for (const d of devices) {
      if (d.kind === 'proxy_only') c.proxy += 1;
      if (d.status === 'pending') c.pending += 1;
      else if (d.status === 'disabled') c.disabled += 1;
      else if (d.status === 'active' && d.online) c.online += 1;
      else if (d.status === 'active') c.offline += 1;
    }
    return c;
  }, [devices]);

  const matchesFilter = useCallback((device: NormalizedDevice, f: FilterStatus): boolean => {
    switch (f) {
      case 'online':
        return device.status === 'active' && device.online;
      case 'offline':
        return device.status === 'active' && !device.online;
      case 'pending':
        return device.status === 'pending';
      case 'disabled':
        return device.status === 'disabled';
      case 'proxy':
        return device.kind === 'proxy_only';
      default:
        return true;
    }
  }, []);

  const query = q.trim().toLowerCase();
  const filtered = useMemo(() => {
    return sorted.filter((d) => {
      if (!matchesFilter(d, filter)) return false;
      if (!query) return true;
      const haystack = [d.title, d.name, d.platform ?? '', d.kind, ...d.addresses].join(' ').toLowerCase();
      return haystack.includes(query);
    });
  }, [sorted, filter, query, matchesFilter]);

  const detailDevice = deviceParam
    ? devices.find((d) => d.id === deviceParam || d.name === deviceParam)
      ?? (revokedDetail && (revokedDetail.id === deviceParam || revokedDetail.name === deviceParam) ? revokedDetail : null)
    : null;
  const drawerOpen = deviceParam !== null;

  const openDetail = (device: NormalizedDevice) => {
    setRevokedDetail(null);
    updateParams({ device: device.id });
  };
  const closeDetail = () => {
    setRevokedDetail(null);
    updateParams({ device: null });
  };

  const openBundle = (envelope: BundleEnvelope, device: NormalizedDevice | null) => {
    setBundle({ envelope, device });
    updateParams({ add: null });
  };

  // Quick egress preference change (Write, indicator via pending state + toast).
  const quickEgress = useCallback(
    async (device: NormalizedDevice, pref: 'hy2' | 'mesh-socks') => {
      if (quickLock.current) return;
      quickLock.current = true;
      setQuickPending(device.id);
      try {
        await writes.action(device.id, { action: 'set-egress', egress_pref: pref });
        invalidateDeviceQueries(queryClient);
        toasts.success('devices.egressSet');
      } catch (error) {
        if (!isStepUpCancelled(error)) toasts.error(errorMessageKey(error));
      } finally {
        quickLock.current = false;
        setQuickPending(null);
      }
    },
    [queryClient, writes, toasts],
  );

  const rowMenuItems = useCallback(
    (device: NormalizedDevice): MenuItem[] => {
      const items: MenuItem[] = [];
      if (device.addresses[0]) {
        items.push({
          id: 'copy',
          label: t('devices.copyAddress'),
          icon: 'copy',
          onSelect: () => {
            void copyTextToClipboard(device.addresses[0]).then((ok) => {
              if (ok) toasts.success('devices.addressCopied');
            });
          },
        });
      }
      if (device.status !== 'revoked') {
        items.push({ id: 'rename', label: t('devices.rename'), icon: 'pencil', onSelect: () => setDialog({ kind: 'rename', device }) });
      }
      if (device.canChangeEgress && !quarantined) {
        items.push({
          id: 'egress-hy2',
          label: t('devices.egressHy2'),
          icon: 'globe',
          disabled: quickPending === device.id,
          onSelect: () => void quickEgress(device, 'hy2'),
        });
        items.push({
          id: 'egress-socks',
          label: t('devices.egressSocks'),
          icon: 'globe',
          disabled: quickPending === device.id,
          onSelect: () => void quickEgress(device, 'mesh-socks'),
        });
      }
      if (device.status !== 'revoked') {
        items.push({
          id: 'revoke',
          label: t('devices.revoke'),
          icon: 'trash',
          tone: 'danger',
          disabled: quarantined,
          onSelect: () => setDialog({ kind: 'revoke', device }),
        });
      }
      return items;
    },
    [t, toasts, quarantined, quickPending, quickEgress],
  );

  const groups = useMemo(() => {
    const defs: Array<{ id: string; titleKey: string; match: (d: NormalizedDevice) => boolean }> = [
      { id: 'online', titleKey: 'devices.groupOnline', match: (d) => d.status === 'active' && d.online },
      { id: 'offline', titleKey: 'devices.groupOffline', match: (d) => d.status === 'active' && !d.online },
      { id: 'pending', titleKey: 'devices.groupPending', match: (d) => d.status === 'pending' },
      { id: 'disabled', titleKey: 'devices.groupDisabled', match: (d) => d.status === 'disabled' },
      { id: 'revoked', titleKey: 'devices.groupRevoked', match: (d) => d.status === 'revoked' },
      { id: 'other', titleKey: 'devices.groupOffline', match: (d) => !['active', 'pending', 'disabled', 'revoked'].includes(d.status) },
    ];
    return defs
      .map((def) => ({ ...def, items: filtered.filter(def.match) }))
      .filter((g) => g.items.length > 0);
  }, [filtered]);

  const activeFilterOptions = useMemo(
    () => [
      { value: 'all' as FilterStatus, label: t('devices.filterAll'), count: counts.all },
      { value: 'online' as FilterStatus, label: t('devices.filterOnline'), count: counts.online },
      { value: 'offline' as FilterStatus, label: t('devices.filterOffline'), count: counts.offline },
      { value: 'pending' as FilterStatus, label: t('devices.filterPending'), count: counts.pending },
      { value: 'disabled' as FilterStatus, label: t('devices.filterDisabled'), count: counts.disabled },
      { value: 'proxy' as FilterStatus, label: t('devices.filterProxy'), count: counts.proxy },
    ],
    [t, counts],
  );

  const clearSearch = () => {
    setSearchText('');
    lastQ.current = '';
  };

  const initialLoading = devicesQuery.isLoading && !devicesQuery.data;
  const stale = devicesQuery.data?.inventory.stale === true;
  const effectiveView: 'table' | 'list' = compact ? 'list' : view;
  const hasDevices = devices.length > 0;

  const renderRowMenu = (device: NormalizedDevice) => <RowMenu device={device} items={rowMenuItems(device)} />;

  return (
    <>
      <PageHeader
        title={t('devices.title')}
        subtitle={t('devices.subtitle')}
        actions={
          <>
            <Button
              variant="secondary"
              icon="refresh"
              onClick={() => void devicesQuery.refetch()}
              loading={devicesQuery.isFetching && !initialLoading}
              loadingLabel={t('common.loading')}
            >
              {t('common.refresh')}
            </Button>
            <Button
              variant="primary"
              icon="plus"
              onClick={() => updateParams({ add: '1' })}
              disabled={quarantined}
              title={quarantined ? t('quarantine.actionDisabled') : undefined}
              data-testid="add-device"
            >
              {t('devices.add')}
            </Button>
          </>
        }
      />

      {initialLoading ? (
        <div className="om-card">
          <SkeletonRows rows={5} label={t('common.loadingNetwork')} />
        </div>
      ) : devicesQuery.isError && !devicesQuery.data ? (
        <ErrorState error={devicesQuery.error} onRetry={() => void devicesQuery.refetch()} />
      ) : (
        <>
          {devicesQuery.isError && devicesQuery.data ? (
            <Notice tone="warn" live action={<Button size="sm" icon="refresh" onClick={() => void devicesQuery.refetch()}>{t('common.retry')}</Button>}>
              {t(errorMessageKey(devicesQuery.error))}
            </Notice>
          ) : null}
          {stale ? (
            <Notice tone="warn" icon="clock">
              {t('devices.staleLastUpdate', { time: formatClock(devicesQuery.dataUpdatedAt, locale) })}
            </Notice>
          ) : null}

          <div className="dev-toolbar">
            <SearchField
              value={searchText}
              onChange={setSearchText}
              label={t('devices.searchPlaceholder')}
              placeholder={t('devices.searchPlaceholder')}
              clearLabel={t('common.clearSearch')}
              inputRef={searchRef}
            />
            {!compact ? (
              <div className="dev-toolbar__view">
                <SegmentedControl
                  ariaLabel={t('devices.viewLabel')}
                  value={view}
                  onChange={setView}
                  size="sm"
                  options={[
                    { value: 'table', label: t('devices.viewTable'), icon: 'table' },
                    { value: 'list', label: t('devices.viewList'), icon: 'list' },
                  ]}
                />
              </div>
            ) : null}
          </div>
          <div className="dev-filters">
            <SegmentedControl ariaLabel={t('devices.filterLabel')} value={filter} onChange={(value) => updateParams({ status: value === 'all' ? null : value })} options={activeFilterOptions} />
          </div>

          {!hasDevices ? (
            <div className="om-card">
              <EmptyState
                icon="monitor"
                title={t('devices.emptyTitle')}
                body={t('devices.emptyBody')}
                action={
                  <>
                    <Button variant="primary" icon="plus" onClick={() => updateParams({ add: '1' })} disabled={quarantined}>
                      {t('devices.add')}
                    </Button>
                    <button type="button" className="om-btn om-btn--secondary" onClick={() => navigate('/onboarding')}>
                      <Icon name="compass" size={16} />
                      <span className="om-btn__label">{t('nav.onboarding')}</span>
                    </button>
                  </>
                }
              />
            </div>
          ) : filtered.length === 0 ? (
            <div className="om-card">
              {query ? (
                <EmptyState
                  icon="search"
                  title={t('devices.searchNoResults', { query: q.trim() })}
                  action={
                    <Button variant="secondary" icon="x" onClick={clearSearch}>
                      {t('common.clearSearch')}
                    </Button>
                  }
                />
              ) : (
                <EmptyState
                  icon="filter"
                  title={t('devices.searchNoResults', { query: activeFilterOptions.find((o) => o.value === filter)?.label ?? '' })}
                  action={
                    <Button variant="secondary" icon="x" onClick={() => updateParams({ status: null })}>
                      {t('devices.filterAll')}
                    </Button>
                  }
                />
              )}
            </div>
          ) : effectiveView === 'table' ? (
            <div className="om-card dev-table-card">
              <div className="om-table-wrap dev-table-wrap">
                <table className="om-table dev-table" aria-label={t('devices.title')}>
                  <thead>
                    <tr>
                      <th scope="col">{t('devices.colDevice')}</th>
                      <th scope="col">{t('devices.colKind')}</th>
                      <th scope="col">{t('devices.colStatus')}</th>
                      <th scope="col">{t('devices.colAddress')}</th>
                      <th scope="col">{t('devices.colLastSeen')}</th>
                      <th scope="col">
                        <span className="om-sr-only">{t('common.actions')}</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((device) => {
                      const pill = devicePill(device);
                      const items = rowMenuItems(device);
                      return (
                        <tr key={device.id} className="dev-table__row" onClick={() => openDetail(device)}>
                          <td>
                            <button
                              type="button"
                              className="dev-table__device"
                              aria-label={t('devices.openDetails', { name: device.title })}
                              onClick={(event) => {
                                event.stopPropagation();
                                openDetail(device);
                              }}
                            >
                              <DeviceGlyph kind={device.kind} status={device.status} online={device.online} size="sm" />
                              <span className="dev-table__names">
                                <span className="dev-table__title om-truncate">{device.title}</span>
                                <span className="dev-table__sub om-truncate">{device.name}</span>
                              </span>
                            </button>
                          </td>
                          <td>
                            <span className="dev-table__kind">
                              {t(kindLabelKey(device.kind))}
                            </span>
                          </td>
                          <td>
                            <StatusPill tone={pill.tone} dot={pill.dot}>
                              {t(pill.labelKey)}
                            </StatusPill>
                          </td>
                          <td className="dev-table__mono om-mono">{device.addresses.length > 0 ? device.addresses.join(', ') : <span className="om-tertiary">—</span>}</td>
                          <td className="dev-table__time">{device.lastSeen ? formatDateTime(device.lastSeen, locale) : t('devices.never')}</td>
                          <td className="dev-table__actions">
                            {items.length > 0 ? renderRowMenu(device) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <div className="dev-groups">
              {groups.map((group) => (
                <section key={group.id} className="om-card dev-group" aria-labelledby={`dev-group-${group.id}`}>
                  <div className="dev-group__head">
                    <h2 id={`dev-group-${group.id}`} className="dev-group__title">
                      {t(group.titleKey)}
                    </h2>
                    <span className="dev-group__count om-num">{group.items.length}</span>
                  </div>
                  <ul className="dev-rows">
                    {group.items.map((device) => {
                      const pill = devicePill(device);
                      const items = rowMenuItems(device);
                      return (
                        <li key={device.id} className="dev-row">
                          <button
                            type="button"
                            className="dev-row__main"
                            aria-label={t('devices.openDetails', { name: device.title })}
                            onClick={() => openDetail(device)}
                          >
                            <DeviceGlyph kind={device.kind} status={device.status} online={device.online} size="md" />
                            <span className="dev-row__text">
                              <span className="dev-row__title om-truncate">{device.title}</span>
                              <DeviceMeta device={device} />
                            </span>
                          </button>
                          <span className="dev-row__status">
                            <StatusPill tone={pill.tone} dot={pill.dot}>
                              {t(pill.labelKey)}
                            </StatusPill>
                          </span>
                          {items.length > 0 ? renderRowMenu(device) : null}
                          <Icon name="chevron-right" size={16} className="dev-row__chevron" />
                        </li>
                      );
                    })}
                  </ul>
                </section>
              ))}
            </div>
          )}

          <p className="dev-footer-note">{t('devices.footerNote')}</p>
        </>
      )}

      <AddDeviceDialog
        open={addOpen}
        onClose={() => updateParams({ add: null })}
        onBundleReady={(envelope, device) => {
          openBundle(envelope, device);
        }}
      />

      <DeviceDetailDrawer
        open={drawerOpen}
        device={detailDevice}
        loading={devicesQuery.isLoading}
        quarantined={quarantined}
        onClose={closeDetail}
        onDialog={(next) => setDialog(next)}
      />

      <LifecycleDialogs
        dialog={dialog}
        onDialog={(next) => setDialog(next)}
        onClose={() => setDialog({ kind: null })}
        onBundle={(envelope, device) => openBundle(envelope, device)}
        onRevoked={setRevokedDetail}
      />

      <RenameDialog device={renameDevice} onClose={() => setDialog({ kind: null })} />

      <BundlePanel
        open={bundle !== null}
        envelope={bundle?.envelope ?? null}
        deviceName={bundle?.device?.title ?? null}
        onClose={() => setBundle(null)}
      />
    </>
  );
}
