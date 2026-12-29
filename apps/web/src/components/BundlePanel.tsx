import { useEffect, useMemo, useState } from 'react';
import type { BundleEnvelope } from '@/api/types';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { CopyButton } from '@/components/ui/CopyButton';
import { Dialog } from '@/components/ui/Dialog';
import { QRCode } from '@/components/ui/QRCode';
import { formatDateTime, formatDuration, formatFingerprintGroups, formatFingerprintFull } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { useToasts } from '@/app/providers/runtime';
import './bundle.css';

export interface BundlePanelProps {
  open: boolean;
  envelope: BundleEnvelope | null;
  deviceName?: string | null;
  /** Only the device ID can carry over to host setup after the one-time panel closes. */
  onClose: (hostId?: string) => void;
}

export function kindLabelKey(kind: string | null | undefined): string {
  switch (kind) {
    case 'proxy_only':
      return 'devices.kindProxyOnly';
    case 'infrastructure':
      return 'devices.kindInfrastructure';
    case 'target':
      return 'devices.kindTarget';
    default:
      return 'devices.kindClient';
  }
}

// Bundles can contain one-time credentials. Only Copy may touch the clipboard.
export function downloadJsonFile(filename: string, data: unknown): boolean {
  try {
    const blob = new Blob([JSON.stringify(data, null, 2) + '\n'], { type: 'application/json' });
    const anchor = document.createElement('a');
    const url = URL.createObjectURL(blob);
    try {
      anchor.href = url;
      anchor.download = filename;
      anchor.rel = 'noopener';
      document.body.appendChild(anchor);
      anchor.click();
      return true;
    } finally {
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    }
  } catch {
    return false;
  }
}

/**
 * One-time bundle panel (07 §3.2, §3.5, 06 §8.11):
 * - compact setup link (locator) with copy + download/copy of the full bundle JSON;
 * - enrollment-only QR that encodes ONLY the locator (never bundle/token/membership key);
 * - full desktop fingerprint for hosts, compact groups for other devices;
 * - single-use warning and a close confirmation ("you won't see this bundle again").
 * The subscription token is never rendered.
 */
export function BundlePanel({ open, envelope, deviceName, onClose }: BundlePanelProps) {
  const { t, locale } = useI18n();
  const toasts = useToasts();
  const [now, setNow] = useState(() => Date.now());
  const [confirmClose, setConfirmClose] = useState(false);
  const [qrOpen, setQrOpen] = useState<boolean | null>(null);

  useEffect(() => {
    setQrOpen(null);
    if (!open) return undefined;
    setConfirmClose(false);
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [open, envelope]);

  const bundle = envelope?.bundle ?? null;
  const locator = envelope?.locator ?? null;
  const purpose = bundle?.purpose ?? 'enroll';
  const isEnroll = purpose === 'enroll';
  const host = isEnroll && bundle?.device.kind === 'target';
  const showQr = isEnroll && (qrOpen ?? !host);

  const json = useMemo(() => {
    if (!bundle) return '';
    try {
      return JSON.stringify(bundle.raw, null, 2);
    } catch {
      return '';
    }
  }, [bundle]);

  if (!open) return null;

  const expiresMs = bundle?.expires ? Date.parse(bundle.expires) : NaN;
  const expired = Number.isFinite(expiresMs) && expiresMs <= now;
  const fingerprint = envelope ? formatFingerprintFull(envelope.fingerprint) : '';
  const deviceKind = t(kindLabelKey(bundle?.device.kind));
  const deviceNameResolved = bundle?.device.name ?? deviceName ?? '—';

  const requestClose = () => setConfirmClose(true);
  const confirmAndClose = () => {
    setConfirmClose(false);
    onClose(host ? bundle.device.id ?? undefined : undefined);
  };

  return (
    <Dialog
      open={open}
      onClose={requestClose}
      title={t('bundle.title')}
      description={t('bundle.subtitle')}
      size="lg"
      busy={false}
      testId="bundle-panel"
      footer={
        confirmClose ? (
          <>
            <Button variant="secondary" onClick={() => setConfirmClose(false)} data-autofocus="">
              {t('bundle.keepOpen')}
            </Button>
            <Button variant="primary" onClick={confirmAndClose} data-testid="bundle-close-confirm">
              {t(host ? 'bundle.closeToHost' : 'bundle.closeConfirmAction')}
            </Button>
          </>
        ) : (
          <Button variant="primary" onClick={requestClose} data-testid="bundle-done">
            {t('bundle.closeButton')}
          </Button>
        )
      }
    >
      {!envelope || !bundle ? (
        <Notice tone="warn" live>
          {t('bundle.deviceMissing')}
        </Notice>
      ) : confirmClose ? (
        <Notice tone="warn" title={t('bundle.closeConfirmTitle')} live>
          {t('bundle.closeConfirmBody')}
        </Notice>
      ) : (
        <>
          <Notice tone="warn" icon="alert-triangle">
            {t('bundle.warning')}
          </Notice>

          <dl className="om-keyval">
            <dt>{t('bundle.purpose')}</dt>
            <dd>
              <Badge tone={isEnroll ? 'accent' : 'info'}>{t(isEnroll ? 'bundle.purposeEnroll' : 'bundle.purposeReauth')}</Badge>{' '}
              <span>{t('bundle.deviceInfo', { name: deviceNameResolved, kind: deviceKind })}</span>
            </dd>
            <dt>{t('bundle.issued')}</dt>
            <dd>{formatDateTime(bundle.issuedAt, locale)}</dd>
            <dt>{t('bundle.expiresAt', { time: formatDateTime(bundle.expires, locale) })}</dt>
            <dd>
              {expired ? (
                <Badge tone="danger">{t('bundle.expired')}</Badge>
              ) : (
                <span className="om-num">{t('bundle.expiresIn', { time: Number.isFinite(expiresMs) ? formatDuration(expiresMs - now) : '—' })}</span>
              )}
            </dd>
          </dl>

          <section className="om-bundle__section" aria-labelledby="bundle-locator-label">
            <div className="om-bundle__section-head">
              <h3 id="bundle-locator-label" className="om-bundle__label">
                {t(host ? 'bundle.hostImport' : 'bundle.locator')}
              </h3>
              {isEnroll && locator ? (
                <Button
                  variant="ghost"
                  size="sm"
                  icon="qr-code"
                  onClick={() => setQrOpen(!showQr)}
                  aria-expanded={showQr}
                >
                  {showQr ? t('bundle.hideQr') : t('bundle.showQr')}
                </Button>
              ) : null}
            </div>
            {host && <p>{t('bundle.hostImportHint')}</p>}
            {locator && (!host || showQr) && (
              <code className="om-code" data-testid="bundle-locator">{locator}</code>
            )}
            <div className="om-bundle__actions">
              <Button
                variant={host ? 'primary' : 'secondary'}
                size="sm"
                icon="download"
                onClick={() => {
                  const filename = `ownmesh-bundle-${bundle.device.name ?? 'device'}-${bundle.bootstrapId.slice(0, 8)}.json`;
                  if (downloadJsonFile(filename, bundle.raw)) toasts.success('bundle.downloaded');
                  else toasts.error('bundle.downloadUnavailable');
                }}
              >
                {t('bundle.downloadJson')}
              </Button>
              <CopyButton
                text={json}
                label={t('bundle.copyJson')}
                copiedLabel={t('common.copied')}
                icon="copy"
                onCopied={() => toasts.success('bundle.copiedJson')}
              />
              {locator && (
                <CopyButton
                  text={locator}
                  label={t('bundle.copyLocator')}
                  copiedLabel={t('common.copied')}
                  icon="link"
                  onCopied={() => toasts.success('bundle.copiedLocator')}
                />
              )}
            </div>
            {locator && (!host || showQr) && <p className="om-bundle__hint">{t('bundle.locatorHint')}</p>}
            {locator && showQr ? (
              <div className="om-bundle__qr">
                <QRCode value={locator} label={t('bundle.scanQr')} fallbackLabel={t('bundle.qrTooLong')} />
                <div className="om-bundle__qr-text">
                  <p className="om-bundle__qr-title">{t('bundle.scanQr')}</p>
                  <p className="om-bundle__hint">{t('bundle.qrHint')}</p>
                </div>
              </div>
            ) : null}
            {!isEnroll ? <Notice tone="info">{t('bundle.noQrForReauth')}</Notice> : null}
          </section>

          <section className="om-bundle__section" aria-labelledby="bundle-fingerprint-label">
            <h3 id="bundle-fingerprint-label" className="om-bundle__label">
              {t('bundle.fingerprintTitle')}
            </h3>
            <code className="om-code om-code--fingerprint" data-testid="bundle-fingerprint">
              {host ? fingerprint.match(/.{1,8}/g)?.join(' ') : formatFingerprintGroups(fingerprint)}
            </code>
            <div className="om-bundle__actions">
              <CopyButton
                text={fingerprint}
                label={t('bundle.copyFingerprint')}
                copiedLabel={t('common.copied')}
                icon="copy"
                onCopied={() => toasts.success('bundle.copiedFingerprint')}
              />
            </div>
            {!host && <>
              <p className="om-bundle__hint">{t('bundle.fingerprintCompare')}</p>
              <p className="om-bundle__hint">{t('bundle.fingerprintHint')}</p>
            </>}
          </section>

          <p className="om-bundle__hint om-bundle__hint--strong">
            <Icon name="info" size={14} /> {t('bundle.notShownAgain')}
          </p>
        </>
      )}
    </Dialog>
  );
}
