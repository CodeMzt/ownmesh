import { memo } from 'react';
import './weave.css';

/** A diagram connecting the current device to its actions. The parent positions
 * the first point. A static path set replaces a per-frame canvas loop. */
export const Weave = memo(function Weave({ start = 120, intro = false }: { start?: number; intro?: boolean }) {
  const height = intro ? 320 : 240;
  return (
    <svg
      className="om-weave"
      aria-hidden="true"
      viewBox={`0 0 380 ${height}`}
      preserveAspectRatio="none"
      fill="none"
      stroke="currentColor"
    >
      <g className="om-weave__paper">
        {intro ? (
          <>
            {Array.from({ length: 9 }, (_, i) => {
              const y = 58 + i * 25;
              return <path key={i} vectorEffect="non-scaling-stroke" opacity={i === 4 ? 1 : 0.26}
                d={`M0 ${y} H36 C104 ${y} 89 ${y + i * 7} 150 ${y + i * 7} S230 ${40 + i * 12} 274 ${40 + i * 12} S319 160 380 160`} />;
            })}
            <path d="M21 46 H15 V270 H21 M349 142 H355 V178 H349" strokeWidth="2" />
          </>
        ) : (
          <path vectorEffect="non-scaling-stroke" d={`M0 ${start} H84 C176 ${start} 180 120 265 120 H380 M368 104 H380 V136 H368`} />
        )}
      </g>
      <g className="om-weave__field">
        {Array.from({ length: 42 }, (_, i) => {
          const t = i / 41;
          return <path
            key={i}
            strokeOpacity={0.34 + 0.54 * (1 - t)}
            vectorEffect="non-scaling-stroke"
            strokeWidth={i % 5 === 0 ? 1 : 0.68}
            d={intro
              ? `M0 160 C98 ${166 - 270 * t} 90 ${304 - 78 * t} 158 ${240 - 30 * t} S258 ${-136 + 390 * t} 380 160`
              : `M0 ${start} C92 ${start} 108 ${221 - 116 * t} 165 ${173 - 55 * t} S262 ${-80 + 315 * t} 380 120`}
          />;
        })}
      </g>
    </svg>
  );
});
