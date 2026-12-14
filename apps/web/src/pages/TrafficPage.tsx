import { useMemo, useState } from 'react';
import { useQuery } from '@/api/queryClient';
import { isApiError } from '@/api/errors';
import { queryKeys, useDevicesQuery } from '@/api/queries';
import type { NormalizedDevice, TrafficHistory, TrafficRange, TrafficSource } from '@/api/types';
import { DeviceGlyph } from '@/components/DeviceGlyph';
import { RateChart } from '@/components/charts/RateChart';
import { Icon } from '@/components/icons';
import { Notice } from '@/components/ui/Alert';
import { StatusPill, type PillTone } from '@/components/ui/Badge';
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

function liveChip(
  state: { stale: boolean; source: string },
  t: ReturnType<typeof useI18n>['t'],
): { tone: PillTone; label: string; dot: 'solid' | 'hollow' } {
  if (state.stale) return { tone: 'warn', label: t('common.stale'), dot: 'solid' };
  switch (state.source) {
    case 'sse':
      return { tone: 'ok', label: t('traffic.liveChip'), dot: 'solid' };
    case 'polling':
      return { tone: 'info', label: t('traffic.pollingChip'), dot: 'solid' };
    case 'reconnecting':
    case 'connecting':
      return { tone: 'warn', label: t('traffic.reconnecting'), dot: 'solid' };
    case 'paused':
      return { tone: 'warn', label: t('traffic.pausedChip'), dot: 'solid' };
    case 'error':
      return { tone: 'warn', label: t('traffic.offlineChip'), dot: 'solid' };
    default:
      return { tone: 'neutral', label: t('common.loading'), dot: 'hollow' };
  }
}

function useDeviceLabel(devices: NormalizedDevice[], name: string): NormalizedDevice | null {
  return useMemo(() => devices.find((d) => d.name === name || d.id === name || d.title === name) ?? null, [devices, name]);
}

function UsageRow({ usage, devices, totalObserved }: { usage: { device: string; uploadBytes: number | null; downloadBytes: number | null }; devices: NormalizedDevice[]; totalObserved: number }) {
  const { t, locale } = useI18n();
  const device = useDeviceLabel(devices, usage.device);
  const up = usage.uploadBytes ?? 0;
  const down = usage.downloadBytes ?? 0;
  const total = up + down;
  const share = totalObserved > 0 ? total / totalObserved : 0;
  const pct = Math.round(share * 100);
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
        <div
          className="traffic-meter"
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
          aria-label={t('traffic.deviceShare', { percent: formatPercent(share, locale, 1) })}
        >
          <span className="traffic-meter__fill" style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} />
        </div>
      </div>
    </li>
  );
}

export default function TrafficPage() {
  const { t, locale } = useI18n();
  const { navigate } = useRouter();
  const params = useSearchParams();
  const { api, liveTraffic, queryClient } = useRuntime();
  const liveState = useLiveTrafficState();
  const compact = useMediaQuery('(max-width: 839px)');
  const devicesQuery = useDevicesQuery();
  const devices = devicesQuery.data?.devices ?? [];
  const [nowMs] = useState(() => Date.now());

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
        if (filtered && isApiError(error) && [400, 404, 422].includes(error.status)) {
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

  const data = historyQuery.data;
  const placeholderLoading = historyQuery.isPlaceholderData && historyQuery.isFetching;
  const chip = liveChip(liveState, t);
  const updatedAt = liveState.current?.at ?? null;
  const staleTime = updatedAt ? formatClock(Date.parse(updatedAt), locale, true) : formatClock(nowMs, locale, true);
  const total = data?.total ?? { uploadBytes: null, downloadBytes: null };
  const usage = data?.devices ?? [];
  const totalObserved = (total.uploadBytes ?? 0) + (total.downloadBytes ?? 0);
  const liveRatesStale = liveState.stale;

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
            <StatusPill tone={chip.tone} dot={chip.dot}>
              {chip.label}
            </StatusPill>
            <Button variant="secondary" icon="refresh" onClick={refresh} loading={historyQuery.isFetching && !placeholderLoading} loadingLabel={t('common.loading')}>
              {t('common.refresh')}
            </Button>
          </>
        }
      />

      <section className={`tr-summary ${placeholderLoading ? 'is-loading' : ''}`} aria-label={t('traffic.usage')}>
        <div className={`om-card tr-metric ${liveRatesStale ? 'is-stale' : ''}`}>
          <span className="tr-metric__label">
            <span className="tr-metric__icon tr-metric__icon--down" aria-hidden="true">
              <Icon name="arrow-down" size={15} />
            </span>
            {t('traffic.downloadRate')}
          </span>
          <span className="tr-metric__value om-num" data-testid="traffic-live-download">
            {formatRate(liveState.current?.downloadBps ?? null, locale)}
          </span>
          <span className="tr-metric__sub">{liveRatesStale ? t('traffic.staleHint') : t('traffic.liveChip')}</span>
        </div>
        <div className={`om-card tr-metric ${liveRatesStale ? 'is-stale' : ''}`}>
          <span className="tr-metric__label">
            <span className="tr-metric__icon tr-metric__icon--up" aria-hidden="true">
              <Icon name="arrow-up" size={15} />
            </span>
            {t('traffic.uploadRate')}
          </span>
          <span className="tr-metric__value om-num" data-testid="traffic-live-upload">
            {formatRate(liveState.current?.uploadBps ?? null, locale)}
          </span>
          <span className="tr-metric__sub">{liveRatesStale ? t('traffic.staleHint') : t('traffic.liveChip')}</span>
        </div>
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

      {liveRatesStale && liveState.current ? (
        <Notice tone="warn" icon="clock" live>
          {t('traffic.staleData', { time: staleTime })}
        </Notice>
      ) : null}

      <section className="om-card tr-chart-card" aria-labelledby="traffic-chart-title">
        <div className="tr-chart__head">
          <div className="tr-chart__title-wrap">
            <h2 id="traffic-chart-title" className="om-card__title">
              {t('traffic.chartTitle')}
            </h2>
            <p className="om-card__subtitle">
              {data?.generatedAt
                ? t('traffic.generatedAt', { time: formatDateTime(data.generatedAt, locale) })
                : data?.stale
                  ? t('common.stale')
                  : t('traffic.rangeLabel')}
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

        {historyQuery.isError ? (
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
