import { useMemo } from 'react';
import { useQuery } from '@/api/queryClient';
import { isApiError } from '@/api/errors';
import { queryKeys, useDevicesQuery } from '@/api/queries';
import type { NormalizedDevice, TrafficHistory, TrafficRange, TrafficSource } from '@/api/types';
import { DeviceGlyph } from '@/components/DeviceGlyph';
import { RateChart } from '@/components/charts/RateChart';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { StatusPill } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { SegmentedControl } from '@/components/ui/SegmentedControl';
import { Skeleton } from '@/components/ui/Skeleton';
import { EmptyState, ErrorState } from '@/components/ui/States';
import { errorMessageKey } from '@/api/errors';
import { formatBytes, formatClock, formatDateTime, formatPercent, formatRate } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { PageHeader } from '@/app/layout/PageHeader';
import { useRouter, useSearchParams } from '@/app/router';
import { useLiveTrafficState, useRuntime } from '@/app/providers/runtime';
import { useMediaQuery } from '@/lib/useMediaQuery';
import { liveStatus } from './liveStatus';
import './traffic.css';

const RANGES: readonly TrafficRange[] = ['5m', '24h', '7d', '30d'];
const SOURCES: readonly TrafficSource[] = ['all', 'hy2', 'socks'];
const RANGE_KEYS: Record<TrafficRange, string> = {
  '5m': 'traffic.range5m',
  '24h': 'traffic.range24h',
  '7d': 'traffic.range7d',
  '30d': 'traffic.range30d',
};

type HistoryResult = TrafficHistory & { filterDegraded?: boolean };

function LiveBadge() {
  const { t } = useI18n();
  const chip = liveStatus(useLiveTrafficState(), t);
  return <StatusPill tone={chip.tone} dot={chip.dot}>{chip.label}</StatusPill>;
}

function StaleNotice() {
  const { t, locale } = useI18n();
  const { stale, current } = useLiveTrafficState();
  if (!stale || !current) return null;
  const time = current.at ? formatClock(Date.parse(current.at), locale, true) : '—';
  return <Notice tone="warn" icon="clock" live>{t('traffic.staleData', { time })}</Notice>;
}

function LiveMetrics({ filtered }: { filtered: boolean }) {
  const { t, locale } = useI18n();
  const liveState = useLiveTrafficState();
  const status = liveStatus(liveState, t);
  // SSE is global. Only the history endpoint is scoped to the selected filters.
  const hint = filtered ? t('traffic.allTraffic') : status.label;
  return (
    <>
      <div className={`om-card tr-metric ${liveState.stale ? 'is-stale' : ''}`}>
        <span className="tr-metric__label">
          <span className="tr-metric__icon tr-metric__icon--down" aria-hidden="true">
            <Icon name="arrow-down" size={15} />
          </span>
          {t('traffic.downloadRate')}
        </span>
        <span className="tr-metric__value om-num" data-testid="traffic-live-download">
          {formatRate(liveState.current?.downloadBps ?? null, locale)}
        </span>
        <span className="tr-metric__sub">{hint}</span>
      </div>
      <div className={`om-card tr-metric ${liveState.stale ? 'is-stale' : ''}`}>
        <span className="tr-metric__label">
          <span className="tr-metric__icon tr-metric__icon--up" aria-hidden="true">
            <Icon name="arrow-up" size={15} />
          </span>
          {t('traffic.uploadRate')}
        </span>
        <span className="tr-metric__value om-num" data-testid="traffic-live-upload">
          {formatRate(liveState.current?.uploadBps ?? null, locale)}
        </span>
        <span className="tr-metric__sub">{hint}</span>
      </div>
    </>
  );
}

function useDeviceLabel(devices: NormalizedDevice[], name: string): NormalizedDevice | null {
  return useMemo(() => devices.find((d) => d.name === name || d.id === name || d.title === name) ?? null, [devices, name]);
}

function measuredBytes({ uploadBytes, downloadBytes }: TrafficHistory['total']): number | null {
  return uploadBytes === null || downloadBytes === null ? null : uploadBytes + downloadBytes;
}

function UsageRow({ usage, devices, totalObserved }: { usage: TrafficHistory['devices'][number]; devices: NormalizedDevice[]; totalObserved: number | null }) {
  const { t, locale } = useI18n();
  const device = useDeviceLabel(devices, usage.device);
  const total = measuredBytes(usage);
  const share = total !== null && totalObserved !== null && totalObserved > 0 ? total / totalObserved : null;
  const pct = share === null ? 0 : Math.round(share * 100);
  return (
    <li className="traffic-usage__row">
      <DeviceGlyph kind={device?.kind ?? 'client'} status={device?.status} online={device?.online} size="sm" />
      <div className="traffic-usage__main">
        <div className="traffic-usage__head">
          <span className="traffic-usage__name om-truncate">{device?.title ?? usage.device}</span>
          <span className="traffic-usage__total om-num">{formatBytes(total, locale)}</span>
        </div>
        <div className="traffic-usage__sub">
          <span className="om-num">
            {t('traffic.download')} {formatBytes(usage.downloadBytes, locale)}
          </span>
          <span aria-hidden="true">·</span>
          <span className="om-num">
            {t('traffic.upload')} {formatBytes(usage.uploadBytes, locale)}
          </span>
        </div>
        {share !== null && <div
          className="traffic-meter"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
          aria-label={t('traffic.deviceShare', { percent: formatPercent(share, locale, 1) })}
        >
          <span className="traffic-meter__fill" style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} />
        </div>}
      </div>
    </li>
  );
}

export default function TrafficPage() {
  const { t, locale } = useI18n();
  const { navigate } = useRouter();
  const params = useSearchParams();
  const { api, liveTraffic, queryClient } = useRuntime();
  const compact = useMediaQuery('(max-width: 839px)');
  const devicesQuery = useDevicesQuery();
  const devices = devicesQuery.data?.devices ?? [];

  const rangeParam = params.get('range');
  const range: TrafficRange = RANGES.includes(rangeParam as TrafficRange) ? (rangeParam as TrafficRange) : '5m';
  const sourceParam = params.get('source');
  const source: TrafficSource = SOURCES.includes(sourceParam as TrafficSource) ? (sourceParam as TrafficSource) : 'all';
  const device = params.get('device') ?? '';

  const setParams = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params.toString());
    for (const [key, value] of Object.entries(patch)) {
      if (value === null || value === '') next.delete(key);
      else next.set(key, value);
    }
    const search = next.toString();
    navigate(`/traffic${search ? `?${search}` : ''}`);
  };

  const historyQuery = useQuery<HistoryResult>(queryClient, {
    queryKey: queryKeys.trafficHistory(range, source, device),
    queryFn: async ({ signal }) => {
      try {
        return await api.traffic.history({ range, source, device: device || undefined }, signal);
      } catch (error) {
        // Graceful degradation: older servers may not accept source/device filters yet.
        const filtered = source !== 'all' || device !== '';
        if (filtered && isApiError(error) && error.status === 400 && error.code === 'invalid_request') {
          const fallback = await api.traffic.history({ range, source: 'all' }, signal);
          return { ...fallback, filterDegraded: true };
        }
        throw error;
      }
    },
    placeholderData: 'keepPrevious',
    staleTime: 30000,
    refetchInterval: 30000,
  });

  const data = historyQuery.isError && historyQuery.isPlaceholderData ? undefined : historyQuery.data;
  const placeholderLoading = historyQuery.isPlaceholderData && historyQuery.isFetching;
  const total = data?.total ?? { uploadBytes: null, downloadBytes: null };
  const usage = data?.devices ?? [];
  const totalObserved = measuredBytes(total);

  const refresh = () => {
    void historyQuery.refetch();
    void liveTraffic.refreshNow();
  };

  return (
    <>
      <PageHeader
        title={t('traffic.title')}
        subtitle={t('traffic.subtitle')}
        actions={
          <>
            <LiveBadge />
            <Button variant="secondary" icon="refresh" onClick={refresh} loading={historyQuery.isFetching && !placeholderLoading} loadingLabel={t('common.loading')}>
              {t('common.refresh')}
            </Button>
          </>
        }
      />

      <section className={`tr-summary ${placeholderLoading ? 'is-loading' : ''}`} aria-label={t('traffic.usage')}>
        <LiveMetrics filtered={source !== 'all' || !!device} />
        <div className="om-card tr-metric">
          <span className="tr-metric__label">
            <span className="tr-metric__icon" aria-hidden="true">
              <Icon name="download" size={15} />
            </span>
            {t('traffic.totalDownload')}
          </span>
          <span className="tr-metric__value om-num" data-testid="traffic-total-download">
            {formatBytes(total.downloadBytes, locale)}
          </span>
          <span className="tr-metric__sub">{t('traffic.bytesTotal')}</span>
        </div>
        <div className="om-card tr-metric">
          <span className="tr-metric__label">
            <span className="tr-metric__icon" aria-hidden="true">
              <Icon name="upload" size={15} />
            </span>
            {t('traffic.totalUpload')}
          </span>
          <span className="tr-metric__value om-num" data-testid="traffic-total-upload">
            {formatBytes(total.uploadBytes, locale)}
          </span>
          <span className="tr-metric__sub">{t('traffic.bytesTotal')}</span>
        </div>
      </section>

      <StaleNotice />

      <section className="om-card tr-chart-card" aria-labelledby="traffic-chart-title">
        <div className="tr-chart__head">
          <div className="tr-chart__title-wrap">
            <h2 id="traffic-chart-title" className="om-card__title">
              {t('traffic.chartTitle')}
            </h2>
            <p className="om-card__subtitle">
              {data?.stale && data.hasData ? `${t('common.stale')} · ` : ''}
              {data?.generatedAt ? t('traffic.generatedAt', { time: formatDateTime(data.generatedAt, locale) }) : t('traffic.rangeLabel')}
            </p>
          </div>
          <SegmentedControl
            ariaLabel={t('traffic.rangeLabel')}
            value={range}
            onChange={(value) => setParams({ range: value === '5m' ? null : value })}
            options={RANGES.map((r) => ({ value: r, label: t(RANGE_KEYS[r]) }))}
          />
        </div>

        <div className="tr-filters">
          <div className="tr-filter">
            <label htmlFor="traffic-source" className="om-sr-only">
              {t('traffic.sourceLabel')}
            </label>
            <select
              id="traffic-source"
              className="om-select tr-filter__select"
              value={source}
              aria-label={t('traffic.sourceLabel')}
              onChange={(event) => setParams({ source: event.target.value === 'all' ? null : event.target.value })}
            >
              <option value="all">{t('traffic.sourceAll')}</option>
              <option value="hy2">{t('traffic.sourceHy2')}</option>
              <option value="socks">{t('traffic.sourceSocks')}</option>
            </select>
          </div>
          <div className="tr-filter">
            <label htmlFor="traffic-device" className="om-sr-only">
              {t('traffic.deviceLabel')}
            </label>
            <select
              id="traffic-device"
              className="om-select tr-filter__select"
              value={device}
              aria-label={t('traffic.deviceLabel')}
              onChange={(event) => setParams({ device: event.target.value || null })}
            >
              <option value="">{t('traffic.deviceAll')}</option>
              {devices.map((d) => (
                <option key={d.id} value={d.name}>
                  {d.title && d.title !== d.name ? `${d.title} (${d.name})` : d.name}
                </option>
              ))}
              {device !== '' && !devices.some((d) => d.name === device) ? <option value={device}>{device}</option> : null}
            </select>
          </div>
        </div>

        {data?.filterDegraded ? (
          <Notice tone="info" icon="info">
            {t('traffic.filterUnsupported')}
          </Notice>
        ) : null}

        {historyQuery.isError && data ? (
          <Notice
            tone="warn"
            live
            action={
              <Button size="sm" icon="refresh" onClick={() => void historyQuery.refetch()}>
                {t('common.retry')}
              </Button>
            }
          >
            {t(errorMessageKey(historyQuery.error))}
          </Notice>
        ) : null}

        {historyQuery.isLoading && !data ? (
          <div className="tr-chart__skeleton" aria-busy="true">
            <span className="om-sr-only">{t('common.loading')}</span>
            <Skeleton className="tr-skel-chart" />
          </div>
        ) : historyQuery.isError && !data ? (
          <ErrorState error={historyQuery.error} onRetry={() => void historyQuery.refetch()} compact />
        ) : data && !data.hasData ? (
          <EmptyState
            icon="activity"
            title={t('traffic.emptyTitle')}
            body={t('traffic.emptyBody')}
            action={
              <Button variant="secondary" icon="refresh" onClick={refresh}>
                {t('traffic.emptyAction')}
              </Button>
            }
          />
        ) : data ? (
          <>
            <RateChart
              points={data.points}
              range={data.range}
              height={compact ? 232 : 288}
              loadingOverlay={placeholderLoading}
              overlayLabel={t('traffic.rangeSwitchHint', { range: t(RANGE_KEYS[range]) })}
            />
            {data.hasGaps ? (
              <p className="tr-partial-note">
                <Icon name="info" size={14} /> {t('traffic.partialNote')}
              </p>
            ) : null}
          </>
        ) : null}
      </section>

      <section className="om-card tr-usage-card" aria-labelledby="traffic-usage-title">
        <div className="om-card__head">
          <div>
            <h2 id="traffic-usage-title" className="om-card__title">
              {t('traffic.deviceUsageTitle')}
            </h2>
            <p className="om-card__subtitle">{t('traffic.deviceCount', { count: usage.length })}</p>
          </div>
          {data?.source ? <StatusPill tone="neutral">{sourceLabelKey(data.source) ? t(sourceLabelKey(data.source) as string) : data.source}</StatusPill> : null}
        </div>
        {usage.length === 0 ? (
          <p className="tr-usage__empty">{t('traffic.deviceUsageEmpty')}</p>
        ) : (
          <ul className="tr-usage__list">
            {usage.map((u) => (
              <UsageRow key={u.device} usage={u} devices={devices} totalObserved={totalObserved} />
            ))}
          </ul>
        )}
        <div className="om-card__foot">
          <span className="tr-quota-note">
            <Icon name="info" size={14} /> {t('traffic.quotaCycle')}: {t('traffic.quotaUnavailable')}
          </span>
        </div>
      </section>
    </>
  );
}

function sourceLabelKey(source: string): string | null {
  if (source === 'hy2') return 'traffic.sourceHy2';
  if (source === 'socks' || source === 'socks5') return 'traffic.sourceSocks';
  if (source === 'all') return 'traffic.sourceAll';
  return null;
}
