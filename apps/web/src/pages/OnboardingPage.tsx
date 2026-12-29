import { useState, type FormEvent } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import { useDevicesQuery } from '@/api/queries';
import type { Bundle, BundleEnvelope, NormalizedDevice } from '@/api/types';
import { BundlePanel, kindLabelKey } from '@/components/BundlePanel';
import { Icon, type IconName } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { CopyButton } from '@/components/ui/CopyButton';
import { TextField } from '@/components/ui/Field';
import { SkeletonRows } from '@/components/ui/Skeleton';
import { formatDateTime, formatFingerprintGroups, formatFingerprintFull } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { AddDeviceDialog } from '@/features/devices/AddDeviceDialog';
import { PageHeader } from '@/app/layout/PageHeader';
import { Link, useRouter } from '@/app/router';
import { useRuntime } from '@/app/providers/runtime';
import { bootstrapFingerprint, parseLocator, type ParsedLocator } from '@/lib/locator';
import './onboarding.css';

const STEPS: ReadonlyArray<{ titleKey: string; bodyKey: string; icon: IconName }> = [
  { titleKey: 'onboarding.step0Title', bodyKey: 'onboarding.step0Body', icon: 'plus' },
  { titleKey: 'onboarding.step1Title', bodyKey: 'onboarding.step1Body', icon: 'key' },
  { titleKey: 'onboarding.step2Title', bodyKey: 'onboarding.step2Body', icon: 'download' },
  { titleKey: 'onboarding.step3Title', bodyKey: 'onboarding.step3Body', icon: 'scan' },
  { titleKey: 'onboarding.step4Title', bodyKey: 'onboarding.step4Body', icon: 'shield-check' },
  { titleKey: 'onboarding.step5Title', bodyKey: 'onboarding.step5Body', icon: 'refresh' },
  { titleKey: 'onboarding.step6Title', bodyKey: 'onboarding.step6Body', icon: 'check-circle' },
];

const TROUBLE: ReadonlyArray<{ titleKey: string; bodyKey: string; icon: IconName; tone: 'warn' | 'danger' | 'info' }> = [
  { titleKey: 'onboarding.errExpiredTitle', bodyKey: 'onboarding.errExpiredBody', icon: 'clock', tone: 'warn' },
  { titleKey: 'onboarding.errConsumedTitle', bodyKey: 'onboarding.errConsumedBody', icon: 'x-circle', tone: 'warn' },
  { titleKey: 'onboarding.errMissingTitle', bodyKey: 'onboarding.errMissingBody', icon: 'alert-circle', tone: 'info' },
  { titleKey: 'onboarding.errFingerprintTitle', bodyKey: 'onboarding.errFingerprintBody', icon: 'shield-alert', tone: 'danger' },
];

type LookupState =
  | { status: 'idle' }
  | { status: 'error'; messageKey: string }
  | { status: 'success'; bundle: Bundle; fingerprint: string };

function LookupCard() {
  const { t, locale } = useI18n();
  const { api } = useRuntime();
  const [locatorText, setLocatorText] = useState('');
  const [pending, setPending] = useState<ParsedLocator | null>(null);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [fetching, setFetching] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [state, setState] = useState<LookupState>({ status: 'idle' });

  const review = (event: FormEvent) => {
    event.preventDefault();
    if (fetching) return;
    const parsed = parseLocator(locatorText.trim());
    if (!parsed.ok) {
      setPending(null);
      setFieldError(t('bundle.lookupInvalid'));
      setState({ status: 'idle' });
      return;
    }
    setFieldError(null);
    setPending(parsed);
    setState({ status: 'idle' });
    setConfirmOpen(true);
  };

  const fetchBundle = async () => {
    if (!pending || fetching) return;
    setConfirmOpen(false);
    setFetching(true);
    try {
      const bundle = await api.bootstrap.lookup(pending.portalOrigin, pending.bootstrapId);
      const fingerprint = bootstrapFingerprint(bundle.raw);
      if (fingerprint !== pending.fingerprint || bundle.portalOrigin !== pending.portalOrigin || bundle.bootstrapId !== pending.bootstrapId) {
        setState({ status: 'error', messageKey: 'bundle.lookupFingerprintMismatch' });
        return;
      }
      setState({ status: 'success', bundle, fingerprint });
      setLocatorText('');
    } catch (error) {
      if (isApiError(error) && error.status === 404) {
        // Uniform 404: never reveal whether the bundle expired, was used, or is unknown.
        setState({ status: 'error', messageKey: 'bundle.lookupUnavailable' });
      } else if (isApiError(error) && (error.kind === 'network' || error.kind === 'timeout' || error.kind === 'invalid_response')) {
        setState({ status: 'error', messageKey: 'errors.bundleFetchFailed' });
      } else {
        setState({ status: 'error', messageKey: errorMessageKey(error) });
      }
    } finally {
      setFetching(false);
    }
  };

  return (
    <section className="om-card onb-lookup" aria-labelledby="onb-lookup-title">
      <div className="om-card__head">
        <div>
          <h2 id="onb-lookup-title" className="om-card__title">
            {t('bundle.lookupTitle')}
          </h2>
          <p className="om-card__subtitle">{t('bundle.lookupBody')}</p>
        </div>
      </div>
      <form className="om-form" onSubmit={review} noValidate>
        <TextField
          label={t('bundle.locator')}
          placeholder={t('bundle.lookupPlaceholder')}
          value={locatorText}
          onChange={(event) => {
            setLocatorText(event.target.value);
            setFieldError(null);
          }}
          error={fieldError}
          hint={t('onboarding.lookupNote')}
          autoComplete="off"
          spellCheck={false}
          className="om-mono"
          disabled={fetching}
        />
        <div className="onb-lookup__actions">
          <Button type="submit" variant="secondary" icon="link" loading={fetching} loadingLabel={t('bundle.fetching')} disabled={locatorText.trim() === ''}>
            {t('bundle.lookupAction')}
          </Button>
        </div>
      </form>

      {pending && !confirmOpen && state.status === 'idle' ? (
        <div className="onb-lookup__review">
          <p className="onb-lookup__label">{t('bundle.lookupTarget')}</p>
          <p className="om-mono">{pending.portalHost}</p>
          <p className="onb-lookup__label">{t('bundle.fingerprintTitle')}</p>
          <code className="om-code">{formatFingerprintGroups(pending.fingerprint)}</code>
          <div className="onb-lookup__actions">
            <Button variant="primary" icon="download" onClick={() => setConfirmOpen(true)}>
              {t('bundle.fetchBundle')}
            </Button>
          </div>
        </div>
      ) : null}

      {state.status === 'error' ? (
        <Notice tone="danger" live icon="alert-triangle">
          <span data-testid="lookup-error">{t(state.messageKey)}</span>
        </Notice>
      ) : null}

      {state.status === 'success' ? (
        <Notice tone="success" icon="check-circle">
          <p className="onb-lookup__success-title">{t('bundle.lookupSuccessTitle')}</p>
          <p>{t('bundle.lookupSuccessBody')}</p>
          <dl className="om-keyval onb-lookup__kv">
            <dt>{t('bundle.purpose')}</dt>
            <dd>
              <Badge tone="accent">{t(state.bundle.purpose === 'reauth' ? 'bundle.purposeReauth' : 'bundle.purposeEnroll')}</Badge>{' '}
              {t('bundle.deviceInfo', {
                name: state.bundle.device.name ?? '—',
                kind: t(kindLabelKey(state.bundle.device.kind)),
              })}
            </dd>
            <dt>{t('bundle.expiresAt', { time: formatDateTime(state.bundle.expires, locale) })}</dt>
            <dd>
              <code className="om-mono om-break">{formatFingerprintGroups(state.fingerprint)}</code>
            </dd>
          </dl>
          <p className="onb-lookup__copied-hint">
            <CopyButton text={formatFingerprintFull(state.fingerprint)} label={t('bundle.copyFingerprint')} copiedLabel={t('common.copied')} icon="copy" />
          </p>
        </Notice>
      ) : null}

      <ConfirmDialog
        open={confirmOpen && pending !== null}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={() => void fetchBundle()}
        tone="primary"
        title={t('bundle.fetchConfirmTitle')}
        body={pending ? t('bundle.fetchConfirmBody', { host: pending.portalHost }) : undefined}
        confirmLabel={t('bundle.fetchBundle')}
      >
        {pending ? (
          <>
            <p className="onb-lookup__label">{t('bundle.lookupFingerprint')}</p>
            <code className="om-code">{formatFingerprintGroups(pending.fingerprint)}</code>
          </>
        ) : null}
      </ConfirmDialog>
    </section>
  );
}

export default function OnboardingPage() {
  const { t } = useI18n();
  const { navigate } = useRouter();
  const devicesQuery = useDevicesQuery();
  const devices = devicesQuery.data?.devices ?? [];
  const pendingDevices = devices.filter((d) => d.status === 'pending');
  const [addOpen, setAddOpen] = useState(false);
  const [bundle, setBundle] = useState<{ envelope: BundleEnvelope; device: NormalizedDevice | null } | null>(null);
  const [createdDevice, setCreatedDevice] = useState<NormalizedDevice | null>(null);
  const [bundleClosed, setBundleClosed] = useState(false);

  const pendingPreview = pendingDevices.slice(0, 4);

  const finishEnrollment = (hostId?: string) => {
    setAddOpen(false);
    setBundle(null);
    if (hostId) {
      void devicesQuery.refetch();
      navigate(`/devices?device=${encodeURIComponent(hostId)}`);
    } else if (bundle) setBundleClosed(true);
  };

  return (
    <>
      <PageHeader
        title={t('nav.onboarding')}
        subtitle={t('onboarding.subtitle')}
        actions={
          <Link to="/devices" className="om-btn om-btn--secondary">
            <Icon name="monitor" size={16} />
            <span className="om-btn__label">{t('onboarding.backToDevices')}</span>
          </Link>
        }
      />

      {bundleClosed && createdDevice ? (
        <Notice tone="info" icon="info" live>
          {t('onboarding.doneTitle')}: {createdDevice.title}. {t('onboarding.closedBody')}
        </Notice>
      ) : null}

      <div className="onb-layout">
        <div className="onb-main">
          <section className="om-card onb-start" aria-labelledby="onb-start-title">
            <div className="onb-start__text">
              <h2 id="onb-start-title" className="om-card__title">
                {t('onboarding.startTitle')}
              </h2>
              <p className="om-card__subtitle">{t('onboarding.startBody')}</p>
            </div>
            <Button variant="primary" size="lg" icon="plus" onClick={() => setAddOpen(true)} data-testid="onboarding-add">
              {t('devices.createAndEnroll')}
            </Button>
            {devicesQuery.isLoading ? (
              <SkeletonRows rows={1} />
            ) : pendingPreview.length > 0 ? (
              <div className="onb-pending">
                <h3 className="onb-subtitle">{t('devices.groupPending')}</h3>
                <ul className="onb-pending__list">
                  {pendingPreview.map((device) => (
                    <li key={device.id} className="onb-pending__row">
                      <span className="onb-pending__name om-truncate">{device.title}</span>
                      <code className="om-mono om-tertiary">{device.name}</code>
                      <Link
                        to={`/devices?device=${encodeURIComponent(device.id)}`}
                        className="om-btn om-btn--secondary om-btn--sm"
                      >
                        <Icon name="key" size={14} />
                        <span className="om-btn__label">{t('devices.enrollAction')}</span>
                      </Link>
                    </li>
                  ))}
                </ul>
                {pendingDevices.length > pendingPreview.length ? (
                  <p className="onb-hint">{t('devices.count', { count: pendingDevices.length - pendingPreview.length })}</p>
                ) : null}
              </div>
            ) : null}
          </section>

          <section className="om-card onb-steps-card" aria-labelledby="onb-steps-title">
            <div className="om-card__head">
              <div>
                <h2 id="onb-steps-title" className="om-card__title">
                  {t('onboarding.stepsTitle')}
                </h2>
              </div>
            </div>
            <ol className="onb-steps">
              {STEPS.map((step, index) => (
                <li key={step.titleKey} className="onb-step">
                  <span className="onb-step__index" aria-hidden="true">
                    {index + 1}
                  </span>
                  <span className="onb-step__body">
                    <span className="onb-step__sr om-sr-only">{t('onboarding.stepLabel', { number: index + 1, total: STEPS.length })}</span>
                    <span className="onb-step__title">
                      <Icon name={step.icon} size={15} />
                      {t(step.titleKey)}
                    </span>
                    <span className="onb-step__text">{t(step.bodyKey)}</span>
                  </span>
                </li>
              ))}
            </ol>
          </section>

          <LookupCard />
        </div>

        <aside className="onb-side">
          <section className="om-card onb-trouble" aria-labelledby="onb-trouble-title">
            <div className="om-card__head">
              <div>
                <h2 id="onb-trouble-title" className="om-card__title">
                  {t('onboarding.troubleshootingTitle')}
                </h2>
              </div>
            </div>
            <ul className="onb-trouble__list">
              {TROUBLE.map((item) => (
                <li key={item.titleKey} className={`onb-trouble__item onb-trouble__item--${item.tone}`}>
                  <Icon name={item.icon} size={17} className="onb-trouble__icon" />
                  <div>
                    <p className="onb-trouble__title">{t(item.titleKey)}</p>
                    <p className="onb-trouble__body">{t(item.bodyKey)}</p>
                  </div>
                </li>
              ))}
            </ul>
            <div className="onb-lost">
              <h3 className="onb-subtitle">{t('onboarding.closedTitle')}</h3>
              <p className="onb-trouble__body">{t('onboarding.closedBody')}</p>
            </div>
          </section>
        </aside>
      </div>

      <AddDeviceDialog
        open={addOpen}
        onClose={finishEnrollment}
        onBundleReady={(envelope, device) => {
          setAddOpen(false);
          setBundleClosed(false);
          setCreatedDevice(device);
          setBundle({ envelope, device });
        }}
      />

      <BundlePanel
        open={bundle !== null}
        envelope={bundle?.envelope ?? null}
        deviceName={bundle?.device?.title ?? null}
        onClose={finishEnrollment}
      />
    </>
  );
}
