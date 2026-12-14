// Pure orbital layout math for the Overview stage (06 §8.5, 07 §3.1).

export interface OrbitSpec {
  width: number;
  height: number;
  cx: number;
  cy: number;
  /** outer ellipse radii (node slots) */
  rx: number;
  ry: number;
  /** inner dashed ring radii */
  innerRx: number;
  innerRy: number;
  maxNodes: number;
}

export const ORBIT_DESKTOP: OrbitSpec = {
  width: 800,
  height: 440,
  cx: 400,
  cy: 220,
  rx: 312,
  ry: 164,
  innerRx: 196,
  innerRy: 102,
  maxNodes: 8,
};

export const ORBIT_COMPACT: OrbitSpec = {
  width: 360,
  height: 410,
  cx: 180,
  cy: 205,
  rx: 126,
  ry: 156,
  innerRx: 70,
  innerRy: 86,
  maxNodes: 6,
};

export interface OrbitSlot {
  leftPct: number;
  topPct: number;
  x: number;
  y: number;
  angleDeg: number;
}

/** Evenly spaced node slots starting at the top (-90°) and going clockwise. */
export function orbitPositions(count: number, spec: OrbitSpec = ORBIT_DESKTOP): OrbitSlot[] {
  const n = Math.max(0, Math.min(count, spec.maxNodes));
  if (n === 0) return [];
  return Array.from({ length: n }, (_, i) => {
    const angle = -Math.PI / 2 + (i * 2 * Math.PI) / n;
    const x = spec.cx + spec.rx * Math.cos(angle);
    const y = spec.cy + spec.ry * Math.sin(angle);
    return {
      leftPct: (x / spec.width) * 100,
      topPct: (y / spec.height) * 100,
      x,
      y,
      angleDeg: (angle * 180) / Math.PI,
    };
  });
}
