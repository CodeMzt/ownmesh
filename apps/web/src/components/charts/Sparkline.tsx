import { useMemo } from 'react';

export interface SparklineProps {
  points: ReadonlyArray<number | null>;
  tone?: 'download' | 'upload' | 'neutral';
  width?: number;
  height?: number;
  label?: string;
}

/** Tiny single-series sparkline (06 §8.8): null values break the line, never plotted as 0. */
export function Sparkline({ points, tone = 'download', width = 76, height = 24, label }: SparklineProps) {
  const { linePath, areaPath } = useMemo(() => {
    const usable = points.filter((p): p is number => p !== null && Number.isFinite(p));
    const max = usable.length > 0 ? Math.max(...usable) : 0;
    const count = points.length;
    const pad = 2;
    const w = width - pad * 2;
    const h = height - pad * 2;
    const xAt = (i: number) => pad + (count <= 1 ? w / 2 : (i / (count - 1)) * w);
    const yAt = (v: number) => pad + h - (max > 0 ? (v / max) * h : h / 2);
    let line = '';
    let area = '';
    let i = 0;
    while (i < count) {
      while (i < count && (points[i] === null || !Number.isFinite(points[i] as number))) i++;
      if (i >= count) break;
      const start = i;
      const segment: number[] = [];
      while (i < count && points[i] !== null && Number.isFinite(points[i] as number)) {
        segment.push(points[i] as number);
        i++;
      }
      const coords = segment.map((v, k) => [xAt(start + k), yAt(v)] as const);
      if (segment.length === 1) {
        const [x, y] = coords[0];
        line += `M${(x - 2).toFixed(1)} ${y.toFixed(1)}L${(x + 2).toFixed(1)} ${y.toFixed(1)}`;
      } else {
        const segmentPath = 'M' + coords.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join('L');
        line += segmentPath;
        area +=
          segmentPath +
          `L${coords[coords.length - 1][0].toFixed(1)} ${(height - pad).toFixed(1)}L${coords[0][0].toFixed(1)} ${(height - pad).toFixed(1)}Z`;
      }
    }
    return { linePath: line, areaPath: area };
  }, [points, width, height]);

  if (!linePath) return <svg className={`om-spark om-spark--${tone}`} width={width} height={height} aria-hidden="true" />;
  return (
    <svg
      className={`om-spark om-spark--${tone}`}
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      {areaPath ? <path d={areaPath} fill="currentColor" opacity="0.1" stroke="none" /> : null}
      <path d={linePath} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" opacity="0.85" />
    </svg>
  );
}
