import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from 'react';
import type { TrafficPoint } from '@/api/types';
import { formatClock, formatRate } from '@/i18n/format';
import { useI18n } from '@/i18n';
import { Icon } from '@/components/icons';
import { Skeleton } from '@/components/ui/Skeleton';
import './charts.css';

export interface RateChartProps {
  points: TrafficPoint[];
  range: string;
  height?: number;
  /** Shown while a new range is loading over kept previous data. */
  loadingOverlay?: boolean;
  overlayLabel?: string;
}

function niceCeil(max: number): number {
  if (!Number.isFinite(max) || max <= 0) return 1024;
  const exp = Math.pow(10, Math.floor(Math.log10(max)));
  const f = max / exp;
  const nf = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
  return nf * exp;
}

/**
 * Traffic rate chart (06 §8.8, 07 §3.3): SVG download area+line (blue) and upload line
 * (green); gaps break the lines and are never plotted as zero; crosshair tooltip with
 * pointer + keyboard slider support; accessible data table toggle; memoized paths.
 */
export function RateChart({ points, range, height = 280, loadingOverlay = false, overlayLabel }: RateChartProps) {
  const { t, locale } = useI18n();
  const frameRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [width, setWidth] = useState(720);
  const [active, setActive] = useState<number | null>(null);
  const [showTable, setShowTable] = useState(false);

  useEffect(() => {
    const el = frameRef.current;
    if (!el) return undefined;
    const apply = () => {
      const w = el.clientWidth;
      if (w > 0) setWidth(w);
    };
    apply();
    if (typeof ResizeObserver === 'undefined') {
      window.addEventListener('resize', apply);
      return () => window.removeEventListener('resize', apply);
    }
    const observer = new ResizeObserver(apply);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    setActive(null);
  }, [points]);

  const model = useMemo(() => {
    const n = points.length;
    if (n === 0) {
      return { xs: [] as number[], xMin: 0, xMax: 1, yMax: 1024, down: [] as Array<Array<{ x: number; y: number }>>, up: [] as Array<Array<{ x: number; y: number }>>, peaks: { down: null as number | null, up: null as number | null } };
    }
    const xs: number[] = new Array<number>(n);
    const known: number[] = [];
    for (let i = 0; i < n; i++) {
      const e = points[i].epochMs;
      if (e !== null) known.push(i);
      xs[i] = e !== null ? e : NaN;
    }
    if (known.length >= 2) {
      // Interpolate missing timestamps from surrounding known samples.
      let prev = -1;
      for (let i = 0; i < n; i++) {
        if (!Number.isNaN(xs[i])) {
          if (prev !== -1 && i - prev > 1) {
            for (let k = prev + 1; k < i; k++) {
              xs[k] = xs[prev] + ((xs[i] - xs[prev]) * (k - prev)) / (i - prev);
            }
          }
          prev = i;
        }
      }
      for (let i = 0; i < n; i++) {
        if (Number.isNaN(xs[i])) xs[i] = prev !== -1 ? xs[prev] + (i - prev) * 1000 : i;
      }
    } else {
      for (let i = 0; i < n; i++) xs[i] = i;
    }
    const xMin = Math.min(...xs);
    const xMaxRaw = Math.max(...xs);
    const xMax = xMaxRaw > xMin ? xMaxRaw : xMin + 1;

    let maxVal = 0;
    let peakDown: number | null = null;
    let peakUp: number | null = null;
    for (const p of points) {
      if (p.gap) continue;
      if (p.downloadBps !== null) {
        maxVal = Math.max(maxVal, p.downloadBps);
        peakDown = Math.max(peakDown ?? 0, p.downloadBps);
      }
      if (p.uploadBps !== null) {
        maxVal = Math.max(maxVal, p.uploadBps);
        peakUp = Math.max(peakUp ?? 0, p.uploadBps);
      }
    }
    const yMax = niceCeil(maxVal);

    const margin = { top: 14, right: 12, bottom: 26, left: width < 480 ? 58 : 68 };
    const plotW = Math.max(10, width - margin.left - margin.right);
    const plotH = Math.max(10, height - margin.top - margin.bottom);
    const xAt = (x: number) => margin.left + ((x - xMin) / (xMax - xMin)) * plotW;
    const yAt = (v: number) => margin.top + plotH - (Math.max(0, v) / yMax) * plotH;

    const build = (key: 'downloadBps' | 'uploadBps'): Array<Array<{ x: number; y: number }>> => {
      const segments: Array<Array<{ x: number; y: number }>> = [];
      let current: Array<{ x: number; y: number }> = [];
      for (let i = 0; i < n; i++) {
        const p = points[i];
        const v = p[key];
        if (p.gap || v === null || !Number.isFinite(v)) {
          if (current.length > 0) {
            segments.push(current);
            current = [];
          }
          continue;
        }
        current.push({ x: xAt(xs[i]), y: yAt(v) });
      }
      if (current.length > 0) segments.push(current);
      return segments;
    };

    return { xs, xMin, xMax, yMax, down: build('downloadBps'), up: build('uploadBps'), peaks: { down: peakDown, up: peakUp } };
  }, [points, width, height]);

  const margin = { top: 14, right: 12, bottom: 26, left: width < 480 ? 58 : 68 };
  const plotW = Math.max(10, width - margin.left - margin.right);
  const plotH = Math.max(10, height - margin.top - margin.bottom);
  const baseline = margin.top + plotH;
  const xAt = (x: number) => margin.left + ((x - model.xMin) / (model.xMax - model.xMin)) * plotW;
  const yAt = (v: number) => margin.top + plotH - (Math.max(0, v) / model.yMax) * plotH;

  const linePath = (segments: Array<Array<{ x: number; y: number }>>) => {
    let d = '';
    for (const seg of segments) {
      if (seg.length < 2) continue;
      d += 'M' + seg.map((p) => `${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join('L');
    }
    return d;
  };
  const areaPath = (segments: Array<Array<{ x: number; y: number }>>) => {
    let d = '';
    for (const seg of segments) {
      if (seg.length < 2) continue;
      const line = seg.map((p) => `${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join('L');
      d += `M${line}L${seg[seg.length - 1].x.toFixed(1)} ${baseline}L${seg[0].x.toFixed(1)} ${baseline}Z`;
    }
    return d;
  };
  const singles = (segments: Array<Array<{ x: number; y: number }>>) => segments.filter((s) => s.length === 1).map((s) => s[0]);

  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((f) => ({ value: model.yMax * f, y: yAt(model.yMax * f) }));
  const n = points.length;
  const xTickCount = Math.min(n, width < 420 ? 3 : 5);
  const xTickIndexes = xTickCount <= 1 ? [0] : Array.from({ length: xTickCount }, (_, i) => Math.round((i * (n - 1)) / (xTickCount - 1)));
  const isDateRange = range === '7d' || range === '30d';
  const formatXTick = (index: number): string => {
    const p = points[index];
    if (!p) return '';
    if (p.epochMs !== null) {
      if (isDateRange) {
        return new Intl.DateTimeFormat(locale, { month: 'short', day: 'numeric' }).format(new Date(p.epochMs));
      }
      return formatClock(p.epochMs, locale);
    }
    return String(index + 1);
  };

  const activePoint = active !== null ? points[active] ?? null : null;
  const activeX = active !== null ? xAt(model.xs[active] ?? 0) : null;
  const summaryLabel = t('traffic.chartLabel', {
    download: formatRate(model.peaks.down, locale),
    upload: formatRate(model.peaks.up, locale),
  });

  const pointTime = (p: TrafficPoint | null): string => {
    if (!p) return '—';
    if (p.epochMs !== null) return formatClock(p.epochMs, locale, true);
    return p.at ?? '—';
  };
  const valueText = (p: TrafficPoint | null): string => {
    if (!p) return t('traffic.keyboardHint');
    const time = pointTime(p);
    if (p.gap) return `${time} · ${t('traffic.noSample')}`;
    return t('traffic.tooltipPoint', {
      time,
      download: p.downloadBps !== null ? formatRate(p.downloadBps, locale) : t('traffic.noSample'),
      upload: p.uploadBps !== null ? formatRate(p.uploadBps, locale) : t('traffic.noSample'),
    });
  };

  const pointerIndex = (clientX: number): number | null => {
    const svg = svgRef.current;
    if (!svg || n === 0) return null;
    const rect = svg.getBoundingClientRect();
    if (rect.width === 0) return null;
    const px = ((clientX - rect.left) / rect.width) * width;
    let best = 0;
    let bestDist = Infinity;
    for (let i = 0; i < n; i++) {
      const d = Math.abs(xAt(model.xs[i]) - px);
      if (d < bestDist) {
        bestDist = d;
        best = i;
      }
    }
    return best;
  };

  const onPointerMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const idx = pointerIndex(event.clientX);
    if (idx !== null) setActive(idx);
  };

  const onKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (n === 0) return;
    let next = active ?? n - 1;
    if (event.key === 'ArrowRight') next = active === null ? 0 : Math.min(n - 1, active + 1);
    else if (event.key === 'ArrowLeft') next = active === null ? n - 1 : Math.max(0, active - 1);
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = n - 1;
    else if (event.key === 'Escape') {
      setActive(null);
      return;
    } else return;
    event.preventDefault();
    setActive(next);
  };

  const tooltipLeft = activeX !== null ? Math.min(86, Math.max(14, (activeX / width) * 100)) : 50;
  const hasAnyLine = model.down.some((s) => s.length >= 2) || model.up.some((s) => s.length >= 2);

  return (
    <div className="rc">
      <div
        ref={frameRef}
        className="rc__frame"
        role="slider"
        tabIndex={0}
        aria-label={summaryLabel}
        aria-valuemin={n > 0 ? 1 : 0}
        aria-valuemax={Math.max(1, n)}
        aria-valuenow={active !== null ? active + 1 : Math.max(1, n)}
        aria-valuetext={valueText(activePoint)}
        onKeyDown={onKeyDown}
      >
        <svg
          ref={svgRef}
          className="rc__svg"
          viewBox={`0 0 ${width} ${height}`}
          width={width}
          height={height}
          role="presentation"
          onPointerMove={onPointerMove}
          onPointerLeave={() => setActive(null)}
        >
          {yTicks.map((tick) => (
            <g key={tick.value}>
              <line x1={margin.left} y1={tick.y} x2={margin.left + plotW} y2={tick.y} className="rc__grid" />
              <text x={margin.left - 8} y={tick.y + 4} textAnchor="end" className="rc__axis-label">
                {formatRate(tick.value, locale)}
              </text>
            </g>
          ))}
          {xTickIndexes.map((index, i) => {
            const x = xAt(model.xs[index] ?? 0);
            return (
              <text
                key={`${index}-${i}`}
                x={x}
                y={height - 6}
                textAnchor={i === 0 ? 'start' : i === xTickIndexes.length - 1 ? 'end' : 'middle'}
                className="rc__axis-label"
              >
                {formatXTick(index)}
              </text>
            );
          })}
          <path d={areaPath(model.down)} className="rc__area--download" stroke="none" />
          <path d={areaPath(model.up)} className="rc__area--upload" stroke="none" />
          <path d={linePath(model.down)} className="rc__line rc__line--download" />
          <path d={linePath(model.up)} className="rc__line rc__line--upload" />
          {singles(model.down).map((p, i) => (
            <circle key={`sd-${i}`} cx={p.x} cy={p.y} r={2.4} className="rc__dot--download" />
          ))}
          {singles(model.up).map((p, i) => (
            <circle key={`su-${i}`} cx={p.x} cy={p.y} r={2.4} className="rc__dot--upload" />
          ))}
          {active !== null && activeX !== null ? (
            <g>
              <line x1={activeX} y1={margin.top} x2={activeX} y2={baseline} className="rc__crosshair" />
              {activePoint && !activePoint.gap && activePoint.downloadBps !== null ? (
                <circle cx={activeX} cy={yAt(activePoint.downloadBps)} r={4} className="rc__focus-dot rc__dot--download" />
              ) : null}
              {activePoint && !activePoint.gap && activePoint.uploadBps !== null ? (
                <circle cx={activeX} cy={yAt(activePoint.uploadBps)} r={4} className="rc__focus-dot rc__dot--upload" />
              ) : null}
            </g>
          ) : null}
        </svg>

        {loadingOverlay ? (
          <div className="rc__overlay" aria-hidden="true">
            <Skeleton className="om-skel--pill" />
          </div>
        ) : null}
        <span className="om-sr-only" aria-live="polite">
          {loadingOverlay ? overlayLabel ?? '' : ''}
        </span>

        {activePoint ? (
          <div className="rc__tooltip" style={{ left: `${tooltipLeft}%` }} role="presentation">
            <p className="rc__tooltip-time">{pointTime(activePoint)}</p>
            {activePoint.gap ? (
              <p className="rc__tooltip-gap">{t('traffic.noSample')}</p>
            ) : (
              <>
                <p className="rc__tooltip-row">
                  <span className="rc__tooltip-key">
                    <span className="rc__swatch rc__swatch--download" aria-hidden="true" />
                    {t('traffic.download')}
                  </span>
                  <span className="om-num">{activePoint.downloadBps !== null ? formatRate(activePoint.downloadBps, locale) : t('traffic.noSample')}</span>
                </p>
                <p className="rc__tooltip-row">
                  <span className="rc__tooltip-key">
                    <span className="rc__swatch rc__swatch--upload" aria-hidden="true" />
                    {t('traffic.upload')}
                  </span>
                  <span className="om-num">{activePoint.uploadBps !== null ? formatRate(activePoint.uploadBps, locale) : t('traffic.noSample')}</span>
                </p>
              </>
            )}
          </div>
        ) : null}
      </div>

      <div className="rc__legend" aria-hidden="true">
        <span className="rc__legend-item">
          <span className="rc__legend-line" />
          {t('traffic.legendDownload')}
        </span>
        <span className="rc__legend-item">
          <span className="rc__legend-line rc__legend-line--upload" />
          {t('traffic.legendUpload')}
        </span>
        <span className="rc__legend-item">
          <span className="rc__legend-line rc__legend-line--gap" />
          {t('traffic.gapLegend')}
        </span>
      </div>

      <div className="rc__footer">
        <p className="rc__hint">{hasAnyLine ? t('traffic.keyboardHint') : t('traffic.noSamples')}</p>
        <button type="button" className="om-btn om-btn--ghost om-btn--sm" aria-expanded={showTable} onClick={() => setShowTable((v) => !v)}>
          <Icon name={showTable ? 'list' : 'table'} size={14} />
          <span className="om-btn__label">{showTable ? t('common.hideDataTable') : t('common.showDataTable')}</span>
        </button>
      </div>

      {showTable ? (
        <div className="rc__table-scroll">
          <table className="om-table">
            <caption className="om-sr-only">{t('traffic.chartTable')}</caption>
            <thead>
              <tr>
                <th scope="col">{t('traffic.time')}</th>
                <th scope="col" className="om-table__num">
                  {t('traffic.download')}
                </th>
                <th scope="col" className="om-table__num">
                  {t('traffic.upload')}
                </th>
              </tr>
            </thead>
            <tbody>
              {points.map((point, index) => (
                <tr key={index} className={point.gap ? 'rc__gap-row' : undefined}>
                  <td className="om-num">{pointTime(point)}</td>
                  <td className="om-table__num">{point.gap || point.downloadBps === null ? t('traffic.noSample') : formatRate(point.downloadBps, locale)}</td>
                  <td className="om-table__num">{point.gap || point.uploadBps === null ? t('traffic.noSample') : formatRate(point.uploadBps, locale)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
