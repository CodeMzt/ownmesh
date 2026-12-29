import { type KeyboardEvent, type RefObject, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { errorMessageKey } from '@/api/errors';
import { useDevicesQuery, useOverviewQuery } from '@/api/queries';
import type { NormalizedDevice, Overview } from '@/api/types';
import { Weave } from '@/components/Weave';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { DeviceGlyph } from '@/components/DeviceGlyph';
import { Icon, type IconName } from '@/components/icons';
import { Sparkline } from '@/components/charts/Sparkline';
import { Notice } from '@/components/ui/Alert';
import { Badge, StatusPill, type PillTone } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { CopyButton } from '@/components/ui/CopyButton';
import { Skeleton, SkeletonRows } from '@/components/ui/Skeleton';
import { EmptyState, ErrorState } from '@/components/ui/States';
import { formatClock, formatDateTime, formatRate } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { egressPhaseLabel, egressPhaseTone, serviceStatusLabel } from '@/app/layout/AppShell';
import { PageHeader } from '@/app/layout/PageHeader';
import { Link } from '@/app/router';
import { useLiveTrafficState, useRuntime, useToasts } from '@/app/providers/runtime';
import { ORBIT_COMPACT, ORBIT_DESKTOP, orbitPositions } from '@/lib/orbit';
import { useMediaQuery } from '@/lib/useMediaQuery';
import { kindLabelKey } from '@/components/BundlePanel';
import { liveStatus } from './liveStatus';
import './overview.css';

function orderOf(device: NormalizedDevice): number {
  const p = device.raw.presentation;
  if (p && typeof p === 'object') {
    const order = Number((p as Record<string, unknown>).order);
    if (Number.isFinite(order)) return order;
  }
  return Number.MAX_SAFE_INTEGER;
}

function deviceStateKey(device: NormalizedDevice): string {
  if (device.status === 'pending') return 'devices.statusPending';
  if (device.status === 'disabled') return 'devices.statusDisabled';
  if (device.status === 'revoked') return 'devices.statusRevoked';
  if (device.online) return 'devices.statusOnline';
  return 'devices.statusOffline';
}

function devicePill(device: NormalizedDevice): { tone: PillTone; dot: 'solid' | 'hollow' } {
  if (device.status === 'pending') return { tone: 'info', dot: 'solid' };
  if (device.status === 'disabled' || device.status === 'revoked') return { tone: 'neutral', dot: 'hollow' };
  return device.online ? { tone: 'ok', dot: 'solid' } : { tone: 'neutral', dot: 'hollow' };
}

function pickHub(devices: NormalizedDevice[]): { hub: NormalizedDevice | null; roleKey: string } {
  const egress = devices.find((d) => d.kind === 'infrastructure' && /egress/i.test(d.name));
  if (egress) return { hub: egress, roleKey: 'overview.hubEgress' };
  const infra = devices.find((d) => d.kind === 'infrastructure');
  if (infra) {
    const mentionsEgress = /egress/i.test(JSON.stringify(infra.egress ?? ''));
    return { hub: infra, roleKey: mentionsEgress ? 'overview.hubEgress' : 'overview.hubControl' };
  }
  const namedEgress = devices.find((d) => /egress/i.test(d.name));
  if (namedEgress) return { hub: namedEgress, roleKey: 'overview.hubEgress' };
  return { hub: null, roleKey: 'overview.hubLabel' };
}

/* ------------------------------------------------------------------------- */
/* Live traffic card (only this card re-renders on live ticks)                */
/* ------------------------------------------------------------------------- */
function useLiveSpark(value: number | null, at: string | null, limit = 28): Array<number | null> {
  const [points, setPoints] = useState<Array<number | null>>([]);
  useEffect(() => {
    setPoints((prev) => {
      const next = [...prev, value];
      return next.length > limit ? next.slice(next.length - limit) : next;
    });
  }, [value, at, limit]);
  return points;
}

function LiveTrafficCard() {
  const { t, locale } = useI18n();
  const live = useLiveTrafficState();
  const point = live.stale ? null : live.current;
  const history = useLiveSpark(point?.downloadBps ?? null, point?.at ?? null);
  const uploadHistory = useLiveSpark(point?.uploadBps ?? null, point?.at ?? null);
  const chip = liveStatus(live, t);
  const stale = live.stale;
  const hasCurrent = live.current !== null;
  return (
    <section className="om-card ov-live" aria-labelledby="ov-live-title">
      <div className="om-card__head">
        <div>
          <h2 id="ov-live-title" className="om-card__title">
            {t('overview.liveTraffic')}
          </h2>
        </div>
        <StatusPill tone={chip.tone} dot={chip.dot}>
          {chip.label}
        </StatusPill>
      </div>
      {!hasCurrent ? (
        <p className="ov-live__empty">{t('overview.trafficUnavailable')}</p>
      ) : (
        <div className="ov-live__grid">
          <div className={['ov-live__metric', stale ? 'is-stale' : ''].filter(Boolean).join(' ')}>
            <span className="ov-live__label">
              <Icon name="arrow-down" size={14} className="ov-live__icon ov-live__icon--down" />
              {t('traffic.download')}
            </span>
            <span className="ov-live__value om-num" data-testid="overview-download-rate">
              {formatRate(live.current?.downloadBps ?? null, locale)}
            </span>
            <Sparkline points={history} tone="download" width={96} height={22} />
          </div>
          <div className={['ov-live__metric', stale ? 'is-stale' : ''].filter(Boolean).join(' ')}>
            <span className="ov-live__label">
              <Icon name="arrow-up" size={14} className="ov-live__icon ov-live__icon--up" />
              {t('traffic.upload')}
            </span>
            <span className="ov-live__value om-num" data-testid="overview-upload-rate">
              {formatRate(live.current?.uploadBps ?? null, locale)}
            </span>
            <Sparkline points={uploadHistory} tone="upload" width={96} height={22} />
          </div>
        </div>
      )}
      {stale && hasCurrent ? (
        <p className="ov-live__stale">
          {t('traffic.staleData', {
            time: live.current?.at ? formatClock(Date.parse(live.current.at), locale, true) : '—',
          })}
        </p>
      ) : null}
      <div className="om-card__foot">
        <span className="ov-live__hint">{t('traffic.subtitle')}</span>
        <Link to="/traffic" className="om-btn om-btn--ghost om-btn--sm">
          <span className="om-btn__label">{t('overview.openTraffic')}</span>
          <Icon name="arrow-right" size={14} />
        </Link>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* Service status card                                                        */
/* ------------------------------------------------------------------------- */
function serviceIcon(id: string): IconName {
  switch (id) {
    case 'headscale':
      return 'server';
    case 'egress':
      return 'globe';
    case 'traffic_collector':
      return 'activity';
    case 'database':
      return 'database';
    default:
      return 'circle-dot';
  }
}

function egressExplanation(phase: string, available: boolean, t: ReturnType<typeof useI18n>['t']): string {
  if (phase === 'active') return t('overview.egressActive');
  if (phase === 'degraded') return t('overview.egressDegraded');
  if (phase === 'pending') return t('overview.egressPending');
  return available ? t('overview.egressActive') : t('overview.egressUnavailable');
}

function ServiceStatusCard({ overview }: { overview: Overview | undefined }) {
  const { t, locale } = useI18n();
  const serviceTone = (status: string): PillTone => {
    const s = status.toLowerCase();
    if (['ok', 'active', 'healthy', 'up', 'running', 'ready'].includes(s)) return 'ok';
    if (['degraded', 'warn', 'warning', 'stale'].includes(s)) return 'warn';
    if (['down', 'unavailable', 'error', 'failed', 'stopped', 'unhealthy'].includes(s)) return 'danger';
    return 'neutral';
  };
  const serviceName = (id: string): string => {
    switch (id) {
      case 'headscale':
        return t('overview.serviceHeadscale');
      case 'egress':
        return t('overview.serviceEgress');
      case 'traffic_collector':
        return t('overview.serviceTrafficCollector');
      case 'database':
        return t('overview.serviceDatabase');
      default:
        return id;
    }
  };
  return (
    <section className="om-card ov-services" aria-labelledby="ov-services-title">
      <div className="om-card__head">
        <div>
          <h2 id="ov-services-title" className="om-card__title">
            {t('overview.serviceStatusPopover')}
          </h2>
          {overview?.collectedAt ? (
            <p className="om-card__subtitle">{t('overview.collectedAt', { time: formatDateTime(overview.collectedAt, locale) })}</p>
          ) : null}
        </div>
      </div>
      {!overview ? (
        <p className="ov-services__empty">{t('overview.servicesUnavailable')}</p>
      ) : (
        <>
          {overview.services.length === 0 ? (
            <p className="ov-services__empty">{t('overview.servicesUnavailable')}</p>
          ) : (
            <ul className="ov-services__list">
              {overview.services.map((service) => (
                <li key={service.id} className="ov-services__row">
                  <span className="ov-services__name">
                    <Icon name={serviceIcon(service.id)} size={16} />
                    {serviceName(service.id)}
                  </span>
                  <StatusPill tone={serviceTone(service.status)}>{serviceStatusLabel(service.status, t)}</StatusPill>
                </li>
              ))}
            </ul>
          )}
          <div className="ov-services__egress">
            <div className="ov-services__row">
              <span className="ov-services__name">
                <Icon name="globe" size={16} />
                {t('overview.egressSummary')}
              </span>
              <span className="ov-services__pills">
                <Badge tone={overview.egress.available ? 'ok' : 'warn'}>
                  {overview.egress.available ? t('settings.egressAvailable') : t('settings.egressNotAvailable')}
                </Badge>
                <StatusPill tone={egressPhaseTone(overview.egress.phase)}>{egressPhaseLabel(overview.egress.phase, t)}</StatusPill>
              </span>
            </div>
            <p className="ov-services__note">{egressExplanation(overview.egress.phase, overview.egress.available, t)}</p>
          </div>
        </>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* Selected device card                                                       */
/* ------------------------------------------------------------------------- */
function SelectedDeviceCard({ device, onClear }: { device: NormalizedDevice | null; onClear: () => void }) {
  const { t } = useI18n();
  const toasts = useToasts();
  if (!device) {
    return (
      <section className="om-card ov-selected ov-selected--empty" aria-live="polite">
        <span className="ov-selected__hint-icon" aria-hidden="true">
          <Icon name="circle-dot" size={22} />
        </span>
        <p>{t('overview.selectedHint')}</p>
      </section>
    );
  }
  const pill = devicePill(device);
  return (
    <section key={device.id} className="om-card ov-selected" aria-labelledby="ov-selected-title">
      <div className="om-card__head">
        <div className="ov-selected__id">
          <DeviceGlyph kind={device.kind} platform={device.platform} status={device.status} online={device.online} selected size="md" />
          <div className="ov-selected__names">
            <h2 id="ov-selected-title" className="om-card__title om-truncate">
              {device.title}
            </h2>
            <p className="ov-selected__meta om-truncate">
              {t(kindLabelKey(device.kind))}{device.title !== device.name ? ' · ' + device.name : ''}
            </p>
          </div>
        </div>
        <button type="button" className="om-iconbtn om-iconbtn--ghost om-iconbtn--sm" aria-label={t('common.close')} onClick={onClear}>
          <Icon name="x" size={16} />
        </button>
      </div>
      <div className="ov-selected__row">
        <StatusPill tone={pill.tone} dot={pill.dot}>
          {t(deviceStateKey(device))}
        </StatusPill>
        {device.kind === 'proxy_only' ? <Badge tone="accent">{t('devices.kindProxyOnly')}</Badge> : null}
        {device.sourceEligible ? <Badge tone="info">{t('devices.sourceEligible')}</Badge> : null}
        {device.targetEligible ? <Badge tone="accent">{t('devices.targetEligible')}</Badge> : null}
      </div>
      <div className="ov-selected__address">
        {device.addresses.length > 0 ? (
          <>
            <code className="om-mono om-truncate">{device.addresses[0]}</code>
            <CopyButton
              text={device.addresses[0]}
              label={t('devices.copyAddress')}
              copiedLabel={t('common.copied')}
              iconOnly
              variant="ghost"
              onCopied={() => toasts.success('devices.addressCopied')}
            />
          </>
        ) : (
          <span className="om-tertiary">{t('devices.noAddress')}</span>
        )}
      </div>
      <div className="ov-selected__actions">
        <Link to={`/devices?device=${encodeURIComponent(device.id)}`} className="om-btn om-btn--primary om-btn--sm">
          <span className="om-btn__label">{t('overview.openDetails')}</span>
          <Icon name="arrow-right" size={14} />
        </Link>
        {(device.targetEligible || device.sourceEligible) && device.status === 'active' ? (
          <Link
            to={`/permissions?${device.targetEligible ? 'target' : 'source'}=${encodeURIComponent(device.name)}`}
            className="om-btn om-btn--secondary om-btn--sm"
          >
            <span className="om-btn__label">{t('nav.permissions')}</span>
          </Link>
        ) : null}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* Management shortcuts */
const QUICK_LINKS: ReadonlyArray<{ to: string; titleKey: string; bodyKey: string; icon: IconName }> = [
  { to: '/devices', titleKey: 'overview.quickDevices', bodyKey: 'overview.quickDevicesBody', icon: 'monitor' },
  { to: '/permissions', titleKey: 'overview.quickPermissions', bodyKey: 'overview.quickPermissionsBody', icon: 'shield-check' },
  { to: '/traffic', titleKey: 'overview.quickTraffic', bodyKey: 'overview.quickTrafficBody', icon: 'activity' },
  { to: '/security', titleKey: 'overview.quickSecurity', bodyKey: 'overview.quickSecurityBody', icon: 'shield' },
  { to: '/onboarding', titleKey: 'overview.quickOnboarding', bodyKey: 'overview.quickOnboardingBody', icon: 'compass' },
  { to: '/settings', titleKey: 'overview.quickSettings', bodyKey: 'overview.quickSettingsBody', icon: 'settings' },
];

function QuickLinks() {
  const { t } = useI18n();
  return (
    <section className="ov-quick-section" aria-labelledby="ov-quick-title">
      <h2 id="ov-quick-title" className="ov-section-title">
        {t('overview.quickLinks')}
      </h2>
      <div className="ov-quick-grid">
        {QUICK_LINKS.map((link) => (
          <Link key={link.to} to={link.to} className="ov-quick">
            <span className="ov-quick__icon" aria-hidden="true">
              <Icon name={link.icon} size={18} />
            </span>
            <span className="ov-quick__text">
              <span className="ov-quick__title">{t(link.titleKey)}</span>
              <span className="ov-quick__body">{t(link.bodyKey)}</span>
            </span>
            <Icon name="chevron-right" size={16} className="ov-quick__chevron" />
          </Link>
        ))}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------------- */
/* Page                                                                       */
/* ------------------------------------------------------------------------- */
function DeviceIndex({ devices, selected, onSelect }: {
  devices: NormalizedDevice[];
  selected: NormalizedDevice | null;
  onSelect: (id: string) => void;
}) {
  const { t } = useI18n();
  const list = useRef<HTMLDivElement>(null);
  const position = devices.findIndex((device) => device.id === selected?.id);
  function move(event: KeyboardEvent<HTMLButtonElement>, current: number) {
    if (event.altKey || event.metaKey || event.ctrlKey) return;
    const count = devices.length;
    let next: number;
    switch (event.key) {
      case 'ArrowDown': case 'ArrowRight': next = (current + 1) % count; break;
      case 'ArrowUp': case 'ArrowLeft': next = (current + count - 1) % count; break;
      case 'Home': next = 0; break;
      case 'End': next = count - 1; break;
      default: return;
    }
    event.preventDefault();
    onSelect(devices[next].id);
    list.current?.querySelectorAll<HTMLButtonElement>('[role=radio]')[next]?.focus();
  }

  return (
    <>
      <div ref={list} className="ov-index" role="radiogroup" aria-label={t('overview.deviceIndex')}>
        {devices.map((d, index) => {
          const { tone, dot } = devicePill(d);
          return (
            <button
              type="button" key={d.id} className="ov-station" role="radio" aria-checked={selected?.id === d.id}
              tabIndex={index === Math.max(0, position) ? 0 : -1}
              onKeyDown={(event) => move(event, index)}
              onClick={() => onSelect(d.id)}
            >
              <span className="ov-station__name om-truncate" title={d.title}>{d.title}</span>
              <StatusPill tone={tone} dot={dot}>{t(deviceStateKey(d))}</StatusPill>
            </button>
          );
        })}
      </div>
      <DeviceConnector list={list} position={position} selectedId={selected?.id} />
    </>
  );
}

// Scrolling only moves the connecting line. Keep per-frame state off the list.
function DeviceConnector({ list, position, selectedId }: {
  list: RefObject<HTMLDivElement | null>;
  position: number;
  selectedId: string | undefined;
}) {
  const [start, setStart] = useState(120);
  useLayoutEffect(() => {
    const index = list.current!;
    const item = index.querySelector<HTMLElement>('[aria-checked=true]');
    if (!item) return;
    const measure = () => {
      const rect = index.getBoundingClientRect();
      const row = item.getBoundingClientRect();
      if (rect.height) setStart(Math.min(239, Math.max(1,
        Math.round(240 * (row.top + row.height / 2 - rect.top) / rect.height),
      )));
    };
    const reveal = () => {
      if (item.offsetTop < index.scrollTop) index.scrollTop = item.offsetTop;
      else if (item.offsetTop + item.offsetHeight > index.scrollTop + index.clientHeight) {
        index.scrollTop = item.offsetTop + item.offsetHeight - index.clientHeight;
      }
      measure();
    };
    reveal();
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(reveal);
    observer?.observe(index);
    index.addEventListener('scroll', measure);
    return () => {
      observer?.disconnect();
      index.removeEventListener('scroll', measure);
    };
  }, [list, selectedId, position]);

  return (
    <div className="ov-connector" data-active={!!selectedId}>
      <Weave start={start} />
    </div>
  );
}

function OrbitStage({
  devices,
  hubInfo,
  selectedId,
  onSelect,
}: {
  devices: NormalizedDevice[];
  hubInfo: { hub: NormalizedDevice | null; roleKey: string };
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const { t } = useI18n();
  const compact = useMediaQuery('(max-width: 839px)');
  const spec = compact ? ORBIT_COMPACT : ORBIT_DESKTOP;
  const shown = devices.slice(0, spec.maxNodes);
  const extra = devices.slice(spec.maxNodes);
  const positions = useMemo(() => orbitPositions(shown.length, spec), [shown.length, spec]);
  const hubLabel = t(hubInfo.roleKey);

  return (
    <>
      <div className={`ov-stage ${compact ? 'ov-stage--compact' : ''}`}>
        <svg className="ov-stage__svg" viewBox={`0 0 ${spec.width} ${spec.height}`} preserveAspectRatio="none" aria-hidden="true">
          <ellipse cx={spec.cx} cy={spec.cy} rx={spec.rx} ry={spec.ry} className="ov-ring" />
          <ellipse cx={spec.cx} cy={spec.cy} rx={spec.innerRx} ry={spec.innerRy} className="ov-ring ov-ring--inner" />
          {shown.map((device, index) => {
            const pos = positions[index];
            if (!pos) return null;
            return (
              <line
                key={device.id}
                x1={spec.cx}
                y1={spec.cy}
                x2={pos.x}
                y2={pos.y}
                className={[
                  'ov-link',
                  device.id === selectedId ? 'is-selected' : '',
                ]
                  .filter(Boolean)
                  .join(' ')}
              />
            );
          })}
        </svg>

        <div className="ov-hub" role="img" aria-label={t('overview.orbitLabel', { count: devices.length, hub: hubLabel })}>
          <span className="ov-hub__ring" aria-hidden="true" />
          <span className="ov-hub__disc" aria-hidden="true">
            <svg viewBox="0 0 32 32" width="44" height="44" fill="none">
              <path d="M25 14.655A9.1 9.1 0 1 1 17.658 7.052" stroke="currentColor" strokeWidth="2.8" strokeLinecap="round" />
              <circle cx="22.546" cy="9.679" r="3" fill="var(--om-accent)" />
            </svg>
          </span>
          <span className="ov-hub__label">
            <span className="ov-hub__dot" aria-hidden="true" />
            {hubLabel}
          </span>
        </div>

        {shown.map((device, index) => {
          const pos = positions[index];
          if (!pos) return null;
          const selected = device.id === selectedId;
          const pill = devicePill(device);
          const offline = device.status === 'disabled' || device.status === 'revoked' || (device.status === 'active' && !device.online);
          return (
            <button
              key={device.id}
              type="button"
              className={['ov-node', selected ? 'is-selected' : '', offline ? 'is-offline' : ''].filter(Boolean).join(' ')}
              style={{ left: `${pos.leftPct}%`, top: `${pos.topPct}%` }}
              aria-label={t('overview.selectDevice', { name: device.title })}
              aria-pressed={selected}
              onClick={() => onSelect(device.id)}
              data-testid={`orbit-node-${device.name}`}
            >
              <DeviceGlyph kind={device.kind} platform={device.platform} status={device.status} online={device.online} selected={selected} size={compact ? 'sm' : 'md'} />
              <span className={`ov-node__name om-pill om-pill--${pill.tone} ${selected ? 'is-selected' : ''}`}>
                <span className={`om-pill__dot ${pill.dot === 'hollow' ? 'om-pill__dot--hollow' : ''}`} aria-hidden="true" />
                <span className="om-truncate">{device.title}</span>
              </span>
            </button>
          );
        })}
      </div>
      {extra.length > 0 ? (
        <div className="ov-extra">
          <span className="ov-extra__label">{t('overview.otherDevices')}</span>
          <div className="ov-extra__chips">
            {extra.map((device) => (
              <button
                key={device.id}
                type="button"
                className={['ov-extra__chip', device.id === selectedId ? 'is-selected' : ''].filter(Boolean).join(' ')}
                onClick={() => onSelect(device.id)}
              >
                <DeviceGlyph kind={device.kind} platform={device.platform} status={device.status} online={device.online} size="sm" />
                <span className="om-truncate">{device.title}</span>
              </button>
            ))}
          </div>
        </div>
      ) : null}
    </>
  );
}

function OverviewSkeleton() {
  return (
    <div className="ov-skeleton" aria-busy="true">
      <Skeleton className="ov-skel-stage" />
      <SkeletonRows rows={3} />
    </div>
  );
}

export default function OverviewPage({ initialMap = false }: { initialMap?: boolean }) {
  const { t, locale } = useI18n();
  const overviewQuery = useOverviewQuery();
  const devicesQuery = useDevicesQuery();
  const { liveTraffic } = useRuntime();
  const [mode, setMode] = useState<'map' | 'index'>(initialMap ? 'map' : 'index');
  const [selectedId, setSelectedId] = useState<string | null | undefined>();
  const [focusTick, setFocusTick] = useState(0);

  const overview = overviewQuery.data;
  const devices = useMemo(() => {
    const list = [...(devicesQuery.data?.devices ?? [])];
    list.sort((a, b) => orderOf(a) - orderOf(b) || a.name.localeCompare(b.name));
    return list;
  }, [devicesQuery.data]);

  useEffect(() => {
    if (selectedId && !devices.some((d) => d.id === selectedId)) setSelectedId(null);
  }, [devices, selectedId]);

  const selected = selectedId === undefined
    ? devices.find((d) => d.online && d.status === 'active') ?? devices[0] ?? null
    : devices.find((d) => d.id === selectedId) ?? null;
  // Pin the initial selection to its identity across status refreshes.
  const firstId = selected?.id;
  useEffect(() => {
    if (firstId) setSelectedId((id) => id === undefined ? firstId : id);
  }, [firstId]);
  const hubInfo = useMemo(() => pickHub(devices), [devices]);
  const counts = useMemo(() => {
    const c = { online: 0, offline: 0, pending: 0, disabled: 0, revoked: 0 };
    for (const d of devices) {
      if (d.status === 'pending') c.pending += 1;
      else if (d.status === 'disabled') c.disabled += 1;
      else if (d.status === 'revoked') c.revoked += 1;
      else if (d.status === 'active' && d.online) c.online += 1;
      else c.offline += 1;
    }
    return c;
  }, [devices]);

  const inventoryStale = Boolean(overview?.inventory.stale || devicesQuery.data?.inventory.stale);
  const initialLoading = (overviewQuery.isLoading && !overview) || (devicesQuery.isLoading && !devicesQuery.data);
  const bothFailed = !overview && !devicesQuery.data && (overviewQuery.isError || devicesQuery.isError);

  const refreshAll = () => {
    void overviewQuery.refetch();
    void devicesQuery.refetch();
    void liveTraffic.refreshNow();
    setFocusTick((n) => n + 1);
  };

  return (
    <>
      <PageHeader
        title={t('nav.overview')}
        subtitle={devices.length ? [
          t('overview.onlineCount', { count: counts.online }),
          t('overview.offlineCount', { count: counts.offline }),
          counts.pending ? t('overview.pendingCount', { count: counts.pending }) : null,
          counts.disabled ? t('overview.disabledCount', { count: counts.disabled }) : null,
        ].filter(Boolean).join(' · ') : undefined}
        actions={
          <>
            <Button variant="secondary" icon="refresh" onClick={refreshAll} loading={overviewQuery.isFetching || devicesQuery.isFetching} loadingLabel={t('common.loading')}>
              {t('common.refresh')}
            </Button>
            <Link to="/devices?add=1" className="om-btn om-btn--primary">
              <Icon name="plus" size={16} />
              <span className="om-btn__label">{t('devices.add')}</span>
            </Link>
          </>
        }
      />

      {bothFailed ? (
        <ErrorState error={overviewQuery.error ?? devicesQuery.error} onRetry={refreshAll} />
      ) : initialLoading ? (
        <OverviewSkeleton />
      ) : (
        <>
          {overviewQuery.isError ? (
            <Notice tone="warn" live action={<Button size="sm" icon="refresh" onClick={() => void overviewQuery.refetch()}>{t('common.retry')}</Button>}>
              {t(errorMessageKey(overviewQuery.error))}
            </Notice>
          ) : null}
          {devicesQuery.isError ? (
            <Notice tone="warn" live action={<Button size="sm" icon="refresh" onClick={() => void devicesQuery.refetch()}>{t('common.retry')}</Button>}>
              {t(errorMessageKey(devicesQuery.error))}
            </Notice>
          ) : null}
          {inventoryStale ? (
            <Notice tone="warn" icon="clock">
              {t('overview.inventoryStale')}
            </Notice>
          ) : null}

          <section className="ov-workspace" aria-label={t('overview.devicesSummary')}>
            <div className="ov-head">
              {devices.length ? (
                <SegmentedControl<'index' | 'map'>
                  value={mode} onChange={setMode} size="sm" ariaLabel={t('overview.devicesSummary')}
                  options={[
                    { value: 'index', label: t('overview.deviceIndex'), icon: 'monitor', count: devices.length },
                    { value: 'map', label: t('overview.stageTitle'), icon: 'orbit' },
                  ]}
                />
              ) : null}
              {overview?.collectedAt ? (
                <span className="ov-stage-card__time om-tertiary">
                  {t('overview.collectedAt', { time: formatClock(Date.parse(overview.collectedAt), locale) })}
                </span>
              ) : null}
            </div>
            {!devices.length ? (
              !devicesQuery.isError && (
                <EmptyState
                  icon="orbit"
                  title={t('overview.noDevicesTitle')}
                  body={t('overview.noDevicesBody')}
                  action={
                    <>
                      <Link to="/onboarding" className="om-btn om-btn--primary">
                        <Icon name="compass" size={16} />
                        <span className="om-btn__label">{t('nav.onboarding')}</span>
                      </Link>
                      <Link to="/devices?add=1" className="om-btn om-btn--secondary">
                        <Icon name="plus" size={16} />
                        <span className="om-btn__label">{t('devices.add')}</span>
                      </Link>
                    </>
                  }
                />
              )
            ) : (
              <div className={mode === 'index' ? 'ov-browser' : 'ov-browser ov-browser--map'}>
                {mode === 'index' ? (
                  <DeviceIndex devices={devices} selected={selected} onSelect={setSelectedId} />
                ) : (
                  <div>
                    <OrbitStage devices={devices} hubInfo={hubInfo} selectedId={selected?.id ?? null} onSelect={setSelectedId} />
                    {!hubInfo.hub ? <p className="ov-stage-card__note">{t('overview.hubUnavailable')}</p> : null}
                  </div>
                )}
                <SelectedDeviceCard device={selected} onClear={() => setSelectedId(null)} />
              </div>
            )}
          </section>

          <div className="ov-side">
            <ServiceStatusCard overview={overview} />
            <LiveTrafficCard />
          </div>
          <QuickLinks />
          <span className="om-sr-only" aria-live="polite">
            {focusTick > 0 ? t('common.loading') : ''}
          </span>
        </>
      )}
    </>
  );
}
