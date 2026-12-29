import { useSyncExternalStore, useState } from 'react';
import { errorMessageKey, isApiError } from '@/api/errors';
import { useInstanceQuery, useOverviewQuery, useRestoreStatusQuery } from '@/api/queries';
import { BrandWordmark } from '@/components/Brand';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { Badge, StatusPill } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { copyTextToClipboard } from '@/components/ui/CopyButton';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { SkeletonRows } from '@/components/ui/Skeleton';
import { ErrorState } from '@/components/ui/States';
import { TabList, tabId, tabPanelId, type TabItem } from '@/components/ui/Tabs';
import { formatDateTime } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { egressPhaseLabel, egressPhaseTone, serviceStatusLabel } from '@/app/layout/AppShell';
import { PageHeader } from '@/app/layout/PageHeader';
import { useRouter } from '@/app/router';
import { useAuthState, useDiagnosticsStore, useToasts } from '@/app/providers/runtime';
import { useTheme } from '@/app/providers/ThemeProvider';
import type { ThemePreference } from '@/stores/theme';
import './settings.css';

type SettingsTab = 'instance' | 'appearance' | 'about';
const TABS: readonly SettingsTab[] = ['instance', 'appearance', 'about'];

function InstancePanel() {
  const { t, locale } = useI18n();
  const instanceQuery = useInstanceQuery();
  const overviewQuery = useOverviewQuery();
  const info = instanceQuery.data;
  const viewer = useAuthState().session?.device?.name;
  // Discovery is intentionally portal-only on split admin/portal deployments.
  const portalOnly = isApiError(instanceQuery.error) && instanceQuery.error.status === 404;
  const overview = overviewQuery.data;
  const phase = overview?.egress.phase ?? 'unknown';
  const egressNote =
    phase === 'active'
      ? t('overview.egressActive')
      : phase === 'degraded'
        ? t('overview.egressDegraded')
        : phase === 'pending'
          ? t('overview.egressPending')
          : t('overview.egressUnavailable');
  const serviceTone = (status: string) => {
    const s = status.toLowerCase();
    if (['ok', 'active', 'healthy', 'up', 'running', 'ready'].includes(s)) return 'ok' as const;
    if (['degraded', 'warn', 'warning', 'stale'].includes(s)) return 'warn' as const;
    if (['down', 'unavailable', 'error', 'failed', 'stopped', 'unhealthy'].includes(s)) return 'danger' as const;
    return 'neutral' as const;
  };

  return (
    <div className="set-stack">
      <section className="om-card" aria-labelledby="set-instance-title">
        <div className="om-card__head">
          <h2 id="set-instance-title" className="om-card__title">
            {t('settings.instanceTitle')}
          </h2>
          <Button variant="ghost" size="sm" icon="refresh" onClick={() => void instanceQuery.refetch()} loading={instanceQuery.isFetching && !instanceQuery.isLoading} loadingLabel={t('common.loading')}>
            {t('common.refresh')}
          </Button>
        </div>
        {instanceQuery.isLoading && !info ? (
          <SkeletonRows rows={4} />
        ) : portalOnly && !info ? (
          <>
            <dl className="om-keyval">
              {viewer ? <><dt>{t('settings.connectedDevice')}</dt><dd className="om-break">{viewer}</dd></> : null}
              {window.location.protocol === 'https:' || window.location.protocol === 'http:' ? (
                <><dt>{t('settings.origin')}</dt><dd className="om-break">{window.location.origin}</dd></>
              ) : null}
            </dl>
            <p className="set-note">{t('settings.instanceUnavailable')}</p>
          </>
        ) : instanceQuery.isError && !info ? (
          <ErrorState compact error={instanceQuery.error} onRetry={() => void instanceQuery.refetch()} />
        ) : info ? (
          <>
            <dl className="om-keyval">
              <dt>{t('settings.origin')}</dt>
              <dd className="om-break">{info.origin ?? '—'}</dd>
            </dl>
            <details className="set-advanced">
              <summary>{t('devices.advancedSection')}</summary>
              <dl className="om-keyval">
                <dt>{t('settings.instanceId')}</dt>
                <dd className="om-mono">{info.instanceId ?? t('common.notAvailable')}</dd>
                <dt>{t('settings.version')}</dt>
                <dd>{info.contractVersion ?? t('common.notAvailable')}</dd>
                <dt>{t('settings.minClientVersion')}</dt>
                <dd>{info.minClientVersion ?? t('common.notAvailable')}</dd>
                <dt>{t('settings.portalOrigin')}</dt>
                <dd className="om-break">{info.portalOrigin ?? '—'}</dd>
                <dt>{t('settings.internalOrigin')}</dt>
                <dd className="om-break">{info.internalOrigin ?? '—'}</dd>
                <dt>{t('settings.headscaleUrl')}</dt>
                <dd className="om-break">{info.headscaleUrl ?? '—'}</dd>
                <dt>{t('settings.updatedAt')}</dt>
                <dd>{formatDateTime(info.updatedAt, locale)}</dd>
              </dl>
              {info.authorityKeys.length > 0 ? (
                <div className="set-keys">
                  <h3 className="set-subtitle">{t('settings.authorityKeys')}</h3>
                  <div className="om-table-wrap">
                    <table className="om-table">
                      <thead>
                        <tr>
                          <th scope="col">{t('settings.authorityKid')}</th>
                          <th scope="col">{t('settings.authorityPurpose')}</th>
                          <th scope="col">{t('settings.authorityStatus')}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {info.authorityKeys.map((key) => (
                          <tr key={key.kid}>
                            <td className="om-mono">{key.kid}</td>
                            <td>{key.purpose ?? '—'}</td>
                            <td>
                              <Badge tone={key.status === 'active' ? 'ok' : 'neutral'}>{key.status ?? t('common.unknown')}</Badge>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : null}
            </details>
          </>
        ) : null}
      </section>

      <section className="om-card" aria-labelledby="set-egress-title">
        <div className="om-card__head">
          <div>
            <h2 id="set-egress-title" className="om-card__title">
              {t('settings.egressTitle')}
            </h2>
          </div>
          <Button variant="ghost" size="sm" icon="refresh" onClick={() => void overviewQuery.refetch()} loading={overviewQuery.isFetching && !overviewQuery.isLoading} loadingLabel={t('common.loading')}>
            {t('common.refresh')}
          </Button>
        </div>
        {overviewQuery.isLoading && !overview ? (
          <SkeletonRows rows={2} />
        ) : overviewQuery.isError && !overview ? (
          <Notice tone="warn" live action={<Button size="sm" icon="refresh" onClick={() => void overviewQuery.refetch()}>{t('common.retry')}</Button>}>
            {t('settings.egressMissing')} {t(errorMessageKey(overviewQuery.error))}
          </Notice>
        ) : overview ? (
          <>
            <dl className="om-keyval">
              <dt>{t('settings.egressPhase')}</dt>
              <dd className="set-inline">
                <StatusPill tone={egressPhaseTone(phase)}>{egressPhaseLabel(phase, t)}</StatusPill>
                <Badge tone={overview.egress.available ? 'ok' : 'warn'}>
                  {overview.egress.available ? t('settings.egressAvailable') : t('settings.egressNotAvailable')}
                </Badge>
              </dd>
              <dt>{t('overview.egressSummary')}</dt>
              <dd>{egressNote}</dd>
              {overview.egress.registeredAt ? (
                <>
                  <dt>{t('settings.egressRegisteredAt')}</dt>
                  <dd>{formatDateTime(overview.egress.registeredAt, locale)}</dd>
                </>
              ) : null}
              {overview.egress.metricsUrl ? (
                <>
                  <dt>{t('settings.egressMetricsUrl')}</dt>
                  <dd className="om-mono om-break">{overview.egress.metricsUrl}</dd>
                </>
              ) : null}
              {overview.egress.selectedPin ? (
                <>
                  <dt>{t('settings.egressSelectedPin')}</dt>
                  <dd className="om-mono om-break">{overview.egress.selectedPin}</dd>
                </>
              ) : null}
            </dl>
            {overview.services.length > 0 ? (
              <div className="set-services">
                <h3 className="set-subtitle">{t('settings.serviceSummary')}</h3>
                <ul className="set-services__list">
                  {overview.services.map((service) => (
                    <li key={service.id} className="set-services__row">
                      <span>{service.id}</span>
                      <StatusPill tone={serviceTone(service.status)}>{serviceStatusLabel(service.status, t)}</StatusPill>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </>
        ) : null}
      </section>
    </div>
  );
}

function AppearancePanel() {
  const { t, locale, setLocale } = useI18n();
  const { preference, setPreference } = useTheme();
  return (
    <div className="set-stack">
      <section className="om-card" aria-labelledby="set-theme-title">
        <div className="om-card__head">
          <div>
            <h2 id="set-theme-title" className="om-card__title">
              {t('settings.themeLabel')}
            </h2>
            <p className="om-card__subtitle">{t('settings.themeHint')}</p>
          </div>
        </div>
        <SegmentedControl<ThemePreference>
          ariaLabel={t('settings.themeLabel')}
          value={preference}
          onChange={setPreference}
          options={[
            { value: 'system', label: t('common.themeSystem'), icon: 'monitor' },
            { value: 'light', label: t('common.themeLight'), icon: 'sun' },
            { value: 'dark', label: t('common.themeDark'), icon: 'moon' },
          ]}
        />
      </section>
      <section className="om-card" aria-labelledby="set-lang-title">
        <div className="om-card__head">
          <div>
            <h2 id="set-lang-title" className="om-card__title">
              {t('settings.languageLabel')}
            </h2>
            <p className="om-card__subtitle">{t('settings.languageHint')}</p>
          </div>
        </div>
        <SegmentedControl
          ariaLabel={t('settings.languageLabel')}
          value={locale}
          onChange={(value) => setLocale(value)}
          options={[
            { value: 'en', label: t('common.languageEn') },
            { value: 'zh-CN', label: t('common.languageZh') },
          ]}
        />
      </section>
    </div>
  );
}

function AboutPanel() {
  const { t, locale } = useI18n();
  const { resolved } = useTheme();
  const auth = useAuthState();
  const diagnostics = useDiagnosticsStore();
  const toasts = useToasts();
  const instanceQuery = useInstanceQuery();
  const overviewQuery = useOverviewQuery();
  const restore = useRestoreStatusQuery();
  const entries = useSyncExternalStore(diagnostics.subscribe, diagnostics.getSnapshot, diagnostics.getSnapshot);
  const [copied, setCopied] = useState(false);
  // Latest successful read of the instance, egress or quarantine data in this report.
  const lastSyncAt = Math.max(instanceQuery.dataUpdatedAt, overviewQuery.dataUpdatedAt, restore.dataUpdatedAt);
  const lastSyncIso = lastSyncAt > 0 ? new Date(lastSyncAt).toISOString() : null;

  const copyDiagnostics = async () => {
    const payload = {
      app: 'ownmesh-web',
      version: __APP_VERSION__,
      locale,
      theme: resolved,
      originHost: window.location.host,
      https: window.location.protocol === 'https:',
      session: auth.session
        ? {
            authenticated: auth.session.authenticated,
            fresh: auth.session.fresh,
            freshUntil: auth.session.freshUntil,
            totpRequired: auth.session.totpRequired,
          }
        : null,
      instanceId: instanceQuery.data?.instanceId ?? null,
      egressPhase: overviewQuery.data?.egress.phase ?? null,
      quarantined: restore.data?.quarantined ?? false,
      lastSync: lastSyncIso,
      recentErrors: entries.map((e) => ({ code: e.code, status: e.status, method: e.method, route: e.route, at: new Date(e.at).toISOString() })),
    };
    const ok = await copyTextToClipboard(JSON.stringify(payload, null, 2));
    setCopied(ok);
    if (ok) toasts.success('settings.diagnosticsCopied');
    else toasts.error('settings.diagnosticsFailed');
    window.setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="set-stack">
      <section className="om-card set-about" aria-labelledby="set-about-title">
        <BrandWordmark markSize={30} />
        <div>
          <h2 id="set-about-title" className="om-card__title">
            {t('settings.aboutTitle')}
          </h2>
          <p className="set-about__descriptor">{t('settings.descriptor')}</p>
        </div>
        <p className="om-muted set-about__body">{t('settings.aboutBody')}</p>
        <dl className="om-keyval">
          <dt>{t('settings.consoleVersion')}</dt>
          <dd className="om-mono">v{__APP_VERSION__}</dd>
          <dt>{t('settings.buildTarget')}</dt>
          <dd>{t('settings.buildTargetWeb')}</dd>
          <dt>{t('settings.license')}</dt>
          <dd>{t('settings.licenseValue')}</dd>
        </dl>
        <p className="set-note">
          <Icon name="shield-check" size={14} /> {t('settings.noExternalRequests')}
        </p>
      </section>

      <section className="om-card" aria-labelledby="set-diag-title">
        <div className="om-card__head">
          <div>
            <h2 id="set-diag-title" className="om-card__title">
              {t('settings.diagnosticsTitle')}
            </h2>
            <p className="om-card__subtitle">{t('settings.diagnosticsBody')}</p>
          </div>
          <Button variant="secondary" size="sm" icon={copied ? 'check' : 'copy'} onClick={() => void copyDiagnostics()}>
            {copied ? t('common.copied') : t('common.copyDiagnostics')}
          </Button>
        </div>
        <dl className="om-keyval">
          <dt>{t('settings.sessionStatus')}</dt>
          <dd>
            {auth.session?.authenticated ? (
              <span className="set-inline">
                <Badge tone="ok">{t('common.online')}</Badge>
                <Badge tone={auth.session.fresh ? 'ok' : 'neutral'}>
                  {auth.session.fresh ? t('security.sessionFresh') : t('security.sessionNotFresh')}
                </Badge>
              </span>
            ) : (
              t('common.notAvailable')
            )}
          </dd>
          <dt>{t('settings.lastSync')}</dt>
          <dd>{lastSyncIso ? formatDateTime(lastSyncIso, locale) : '—'}</dd>
          <dt>{t('settings.recentErrors')}</dt>
          <dd>
            {entries.length === 0 ? (
              <span className="om-tertiary">{t('settings.noRecentErrors')}</span>
            ) : (
              <ul className="set-errors">
                {entries.map((entry, index) => (
                  <li key={`${entry.at}-${index}`} className="om-mono">
                    {entry.code} · {entry.status || '—'} · {entry.method} {entry.route}
                  </li>
                ))}
              </ul>
            )}
          </dd>
        </dl>
      </section>
    </div>
  );
}

export default function SettingsPage() {
  const { t } = useI18n();
  const { location, navigate } = useRouter();
  const idBase = 'settings-tabs';
  const hash = location.hash.replace('#', '');
  const activeTab: SettingsTab = TABS.includes(hash as SettingsTab) ? (hash as SettingsTab) : 'appearance';
  const tabs: TabItem[] = [
    { id: 'appearance', label: t('settings.tabAppearance') },
    { id: 'instance', label: t('settings.tabInstance') },
    { id: 'about', label: t('settings.tabAbout') },
  ];
  return (
    <>
      <PageHeader title={t('nav.settings')} />
      <TabList
        tabs={tabs}
        value={activeTab}
        onChange={(id) => {
          if (TABS.includes(id as SettingsTab)) navigate(`/settings#${id}`, { replace: true });
        }}
        ariaLabel={t('settings.tabsLabel')}
        idBase={idBase}
      />
      <div key={activeTab} role="tabpanel" id={tabPanelId(idBase, activeTab)} aria-labelledby={tabId(idBase, activeTab)} tabIndex={0} className="set-panel">
        {activeTab === 'instance' ? <InstancePanel /> : activeTab === 'appearance' ? <AppearancePanel /> : <AboutPanel />}
      </div>
    </>
  );
}
