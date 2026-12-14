import { useEffect, useRef, useState, type ReactNode } from 'react';
import { errorMessageKey } from '@/api/errors';
import { useOverviewQuery, useRestoreStatusQuery } from '@/api/queries';
import type { Overview } from '@/api/types';
import { BrandWordmark } from '@/components/Brand';
import { Icon, type IconName } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { StatusPill, type PillTone } from '@/components/ui/Badge';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { MenuButton, type MenuItem } from '@/components/ui/Menu';
import { formatClock } from '@/i18n/format';
import { useI18n, type Translator } from '@/i18n';
import { useAuthState, useRuntime } from '@/app/providers/runtime';
import { Link, useRouter } from '@/app/router';
import { LanguageToggle, ThemeToggle } from './Toggles';

interface NavItem {
  path: string;
  labelKey: string;
  mobileLabelKey?: string;
  icon: IconName;
  exact?: boolean;
}

const NAV_ITEMS: ReadonlyArray<NavItem> = [
  { path: '/overview', labelKey: 'nav.overview', icon: 'orbit', exact: true },
  { path: '/devices', labelKey: 'nav.devices', icon: 'monitor' },
  { path: '/permissions', labelKey: 'nav.permissions', mobileLabelKey: 'nav.access', icon: 'shield-check' },
  { path: '/traffic', labelKey: 'nav.traffic', icon: 'activity' },
  { path: '/security', labelKey: 'nav.security', icon: 'shield' },
];

function isActive(pathname: string, item: NavItem): boolean {
  if (item.exact) return pathname === item.path;
  return pathname === item.path || pathname.startsWith(`${item.path}/`);
}

/* ------------------------------------------------------------------------- */
/* Service status pill + popover (07 §1.3)                                    */
/* ------------------------------------------------------------------------- */
const OK_STATES = new Set(['ok', 'active', 'healthy', 'up', 'running', 'ready']);
const WARN_STATES = new Set(['degraded', 'warn', 'warning', 'stale', 'starting', 'pending']);
const DOWN_STATES = new Set(['down', 'unavailable', 'error', 'failed', 'stopped', 'unhealthy']);

function serviceTone(status: string): PillTone {
  const s = status.toLowerCase();
  if (OK_STATES.has(s)) return 'ok';
  if (WARN_STATES.has(s)) return 'warn';
  if (DOWN_STATES.has(s)) return 'danger';
  return 'neutral';
}

function serviceLabelKey(id: string): string | null {
  switch (id) {
    case 'headscale':
      return 'overview.serviceHeadscale';
    case 'egress':
      return 'overview.serviceEgress';
    case 'traffic_collector':
      return 'overview.serviceTrafficCollector';
    case 'database':
      return 'overview.serviceDatabase';
    default:
      return null;
  }
}

export function serviceStatusLabel(status: string, t: Translator): string {
  const s = status.toLowerCase();
  if (OK_STATES.has(s)) return t('overview.serviceOk');
  if (WARN_STATES.has(s)) return t('overview.servicePending');
  if (DOWN_STATES.has(s)) return t('overview.serviceDown');
  return status;
}

export function egressPhaseTone(phase: string): PillTone {
  if (phase === 'active') return 'ok';
  if (phase === 'degraded') return 'warn';
  return 'neutral';
}

export function egressPhaseLabel(phase: string, t: Translator): string {
  if (phase === 'active') return t('settings.egressPhaseActive');
  if (phase === 'degraded') return t('settings.egressPhaseDegraded');
  if (phase === 'pending') return t('settings.egressPhasePending');
  return t('common.unknown');
}

function overallServiceTone(overview: Overview | undefined): PillTone {
  if (!overview) return 'neutral';
  let tone: PillTone = 'ok';
  for (const service of overview.services) {
    const st = serviceTone(service.status);
    if (st === 'danger') return 'danger';
    if (st === 'warn') tone = 'warn';
  }
  if (overview.egress.phase === 'degraded' && tone === 'ok') tone = 'warn';
  return tone;
}

function ServicePill() {
  const { t, locale } = useI18n();
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const query = useOverviewQuery();
  const tone = overallServiceTone(query.data);
  const dot = query.isError ? 'danger' : tone === 'neutral' ? 'neutral' : tone;

  useEffect(() => {
    if (!open) return undefined;
    const onPointer = (event: PointerEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('pointerdown', onPointer, true);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('pointerdown', onPointer, true);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div className="om-servicepill" ref={wrapRef}>
      <button
        type="button"
        className="om-servicepill__trigger"
        aria-label={t('nav.servicesPopover')}
        aria-haspopup="dialog"
        aria-expanded={open}
        title={t('nav.servicesPopover')}
        onClick={() => setOpen((v) => !v)}
      >
        <span className={`om-pill om-pill--${dot} om-servicepill__pill`}>
          <span className="om-pill__dot" aria-hidden="true" />
          <span className="om-pill__label">{t('overview.serviceStatusPopover')}</span>
        </span>
      </button>
      {open ? (
        <div className="om-popover om-servicepill__popover" role="dialog" aria-label={t('overview.serviceStatusPopover')}>
          <p className="om-popover__title">{t('overview.serviceStatusPopover')}</p>
          {query.isLoading ? <p className="om-popover__muted">{t('common.loading')}</p> : null}
          {query.isError ? (
            <Notice tone="warn" live>
              {t(errorMessageKey(query.error))}
            </Notice>
          ) : null}
          {query.data ? (
            <>
              <ul className="om-servicepill__list">
                {query.data.services.map((service) => {
                  const key = serviceLabelKey(service.id);
                  return (
                    <li key={service.id} className="om-servicepill__row">
                      <span>{key ? t(key) : service.id}</span>
                      <StatusPill tone={serviceTone(service.status)}>{serviceStatusLabel(service.status, t)}</StatusPill>
                    </li>
                  );
                })}
                <li className="om-servicepill__row">
                  <span>{t('overview.egressSummary')}</span>
                  <StatusPill tone={egressPhaseTone(query.data.egress.phase)}>{egressPhaseLabel(query.data.egress.phase, t)}</StatusPill>
                </li>
              </ul>
              {query.data.collectedAt ? (
                <p className="om-popover__muted">
                  {t('overview.collectedAt', {
                    time: Number.isNaN(Date.parse(query.data.collectedAt)) ? '—' : formatClock(Date.parse(query.data.collectedAt), locale),
                  })}
                </p>
              ) : null}
            </>
          ) : null}
          <button
            type="button"
            className="om-btn om-btn--secondary om-btn--sm om-btn--block"
            onClick={() => void query.refetch()}
            disabled={query.isFetching}
          >
            <Icon name="refresh" size={14} />
            <span className="om-btn__label">{t('common.refresh')}</span>
          </button>
        </div>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------------------- */
/* Account menu + sign out                                                    */
/* ------------------------------------------------------------------------- */
function AccountMenu() {
  const t = useI18n().t;
  const { navigate } = useRouter();
  const { api, queryClient, liveTraffic, authStore } = useRuntime();
  const auth = useAuthState();
  const [signOutOpen, setSignOutOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  const items: MenuItem[] = [
    { id: 'settings', label: t('nav.settings'), icon: 'settings', onSelect: () => navigate('/settings') },
    { id: 'onboarding', label: t('nav.onboarding'), icon: 'compass', onSelect: () => navigate('/onboarding') },
    { id: 'signout', label: t('nav.signOut'), icon: 'log-out', tone: 'danger', onSelect: () => setSignOutOpen(true) },
  ];

  const signOut = async () => {
    setBusy(true);
    try {
      await api.session.logout();
    } catch {
      /* The session may already be gone; local sign-out still completes. */
    }
    setBusy(false);
    setSignOutOpen(false);
    liveTraffic.stop();
    queryClient.clear();
    authStore.signedOut();
    navigate('/login', { replace: true });
  };

  const deviceLabel = auth.session?.device?.name;
  return (
    <>
      <MenuButton label={deviceLabel ? `${t('nav.menuLabel')} · ${deviceLabel}` : t('nav.menuLabel')} icon="user" items={items} />
      <ConfirmDialog
        open={signOutOpen}
        onCancel={() => {
          if (!busy) setSignOutOpen(false);
        }}
        onConfirm={() => void signOut()}
        busy={busy}
        title={t('security.signOutConfirmTitle')}
        body={t('security.signOutConfirmBody')}
        confirmLabel={t('nav.signOut')}
        initialFocus="cancel"
      />
    </>
  );
}

/* ------------------------------------------------------------------------- */
/* Quarantine + shell                                                         */
/* ------------------------------------------------------------------------- */
function QuarantineBanner() {
  const t = useI18n().t;
  const { data } = useRestoreStatusQuery();
  if (!data?.quarantined) return null;
  return (
    <div className="om-quarantine" role="status" aria-label={t('quarantine.bannerLabel')}>
      <Notice tone="danger" icon="shield-alert" title={t('quarantine.title')} className="om-quarantine__notice">
        {t('quarantine.body')}
      </Notice>
    </div>
  );
}

function MobileTabBar() {
  const t = useI18n().t;
  const { location } = useRouter();
  return (
    <nav className="om-tabbar" aria-label={t('nav.primaryLabel')}>
      <div className="om-tabbar__inner">
        {NAV_ITEMS.map((item) => {
          const active = isActive(location.pathname, item);
          return (
            <Link
              key={item.path}
              to={item.path}
              className={['om-tabbar__item', active ? 'is-active' : ''].filter(Boolean).join(' ')}
              aria-current={active ? 'page' : undefined}
              data-testid={`tab-${item.path.slice(1)}`}
            >
              <Icon name={item.icon} size={21} />
              <span className="om-tabbar__label">{t(item.mobileLabelKey ?? item.labelKey)}</span>
            </Link>
          );
        })}
      </div>
    </nav>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const t = useI18n().t;
  const { location } = useRouter();

  return (
    <div className="om-app">
      <a className="om-skip" href="#main">
        {t('nav.skipToContent')}
      </a>
      <header className="om-topbar">
        <div className="om-topbar__inner">
          <Link to="/overview" className="om-brand" aria-label={t('nav.brandHome')}>
            <BrandWordmark markSize={26} />
          </Link>
          <nav className="om-capsule" aria-label={t('nav.primaryLabel')}>
            {NAV_ITEMS.map((item) => {
              const active = isActive(location.pathname, item);
              return (
                <Link
                  key={item.path}
                  to={item.path}
                  className={['om-capsule__link', active ? 'is-active' : ''].filter(Boolean).join(' ')}
                  aria-current={active ? 'page' : undefined}
                  data-testid={`nav-${item.path.slice(1)}`}
                >
                  <Icon name={item.icon} size={16} />
                  <span>{t(item.labelKey)}</span>
                </Link>
              );
            })}
          </nav>
          <div className="om-topbar__actions">
            <ServicePill />
            <ThemeToggle />
            <LanguageToggle />
            <AccountMenu />
          </div>
        </div>
      </header>
      <QuarantineBanner />
      <main id="main" tabIndex={-1} className="om-main">
        {children}
      </main>
      <footer className="om-footer">
        <span className="om-footer__brand">OwnMesh</span>
        <span aria-hidden="true">·</span>
        <span>{t('settings.licenseValue')}</span>
        <span aria-hidden="true">·</span>
        <span>v{__APP_VERSION__}</span>
      </footer>
      <MobileTabBar />
    </div>
  );
}
