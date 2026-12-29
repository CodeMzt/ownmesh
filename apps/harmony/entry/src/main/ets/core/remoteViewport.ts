// SPDX-License-Identifier: GPL-3.0-or-later
// Pure viewport math for the fixed mobile remote surface (07 §3.6). The remote
// frame is shown aspect-fit inside one viewport. Local zoom and pan never move
// the frame outside the viewport bounds, and the view can follow the remote
// pointer when zoomed. Units: viewport in vp, frame in remote pixels.

export interface ViewportState {
  viewW: number;
  viewH: number;
  frameW: number;
  frameH: number;
  zoom: number;
  offsetX: number;
  offsetY: number;
}

export interface ViewPoint {
  x: number;
  y: number;
}

export interface ViewLayout {
  scale: number;
  contentW: number;
  contentH: number;
  offsetX: number;
  offsetY: number;
}

// Largest local magnification: at most 3 vp per remote pixel and 8x fit.
export const MAX_VP_PER_PIXEL: number = 3;
export const MAX_ZOOM_FACTOR: number = 8;
export const FOLLOW_MARGIN_VP: number = 48;

export function emptyViewport(): ViewportState {
  return { viewW: 0, viewH: 0, frameW: 0, frameH: 0, zoom: 1, offsetX: 0, offsetY: 0 };
}

export function hasGeometry(v: ViewportState): boolean {
  return v.viewW > 0 && v.viewH > 0 && v.frameW > 0 && v.frameH > 0;
}

export function fitScale(v: ViewportState): number {
  if (!hasGeometry(v)) {
    return 0;
  }
  return Math.min(v.viewW / v.frameW, v.viewH / v.frameH);
}

export function maxZoom(v: ViewportState): number {
  const fit = fitScale(v);
  if (fit <= 0) {
    return 1;
  }
  return Math.max(1, Math.min(MAX_ZOOM_FACTOR, MAX_VP_PER_PIXEL / fit));
}

// The smallest scale that covers both axes, without stretching the desktop.
export function fillZoom(v: ViewportState): number {
  const fit = fitScale(v);
  return fit > 0 ? Math.min(maxZoom(v), Math.max(v.viewW / v.frameW, v.viewH / v.frameH) / fit) : 1;
}

function clampAxis(offset: number, content: number, view: number): number {
  if (content <= view) {
    return (view - content) / 2;
  }
  return Math.min(0, Math.max(view - content, offset));
}

function boundedZoom(v: ViewportState): number {
  return Math.min(maxZoom(v), Math.max(1, Number.isFinite(v.zoom) ? v.zoom : 1));
}

// Returns a normalized copy: zoom within [1, maxZoom], offsets clamped so the
// frame stays in bounds. Keep a wide desktop above the portrait touchpad.
export function normalizeViewport(v: ViewportState): ViewportState {
  const zoom = boundedZoom(v);
  const out: ViewportState = {
    viewW: v.viewW, viewH: v.viewH, frameW: v.frameW, frameH: v.frameH, zoom: zoom,
    offsetX: v.offsetX, offsetY: v.offsetY,
  };
  const scale = fitScale(out) * zoom;
  out.offsetX = clampAxis(Number.isFinite(v.offsetX) ? v.offsetX : 0, v.frameW * scale, v.viewW);
  out.offsetY = v.viewH > v.viewW && v.frameH * scale < v.viewH ? 0 :
    clampAxis(Number.isFinite(v.offsetY) ? v.offsetY : 0, v.frameH * scale, v.viewH);
  return out;
}

export function viewLayout(v: ViewportState): ViewLayout {
  const n = normalizeViewport(v);
  const scale = fitScale(n) * n.zoom;
  return {
    scale: scale,
    contentW: n.frameW * scale,
    contentH: n.frameH * scale,
    offsetX: n.offsetX,
    offsetY: n.offsetY,
  };
}

// Updates the viewport or frame size (rotation, desktop resize) and
// keeps the remote point at the old view center in the middle of the new view.
export function resizeViewport(v: ViewportState, viewW: number, viewH: number, frameW: number, frameH: number,
  mode: 'relative' | 'fill' | 'keyboard' = 'relative'): ViewportState {
  if (!hasGeometry(v)) {
    return normalizeViewport({ viewW: viewW, viewH: viewH, frameW: frameW, frameH: frameH, zoom: 1, offsetX: 0, offsetY: 0 });
  }
  const contentH = viewLayout(v).contentH;
  const centerY = contentH < v.viewH ? v.offsetY + contentH / 2 : v.viewH / 2;
  const center = viewToRemote(v, v.viewW / 2, centerY);
  const next: ViewportState = { viewW: viewW, viewH: viewH, frameW: frameW, frameH: frameH, zoom: 1, offsetX: 0, offsetY: 0 };
  if (!hasGeometry(next)) {
    return next;
  }
  // While typing, preserve the readable scale from before the keyboard appeared.
  // Recompute an explicit Fill on rotation, but leave manual zoom relative to Fit.
  if (frameW === v.frameW && frameH === v.frameH) {
    next.zoom = mode === 'keyboard' ? fitScale(v) * v.zoom / fitScale(next) : (mode === 'fill' ? fillZoom(next) : v.zoom);
  }
  const scale = fitScale(next) * Math.min(maxZoom(next), Math.max(1, next.zoom));
  next.offsetX = viewW / 2 - center.x * scale;
  next.offsetY = viewH / 2 - center.y * scale;
  return normalizeViewport(next);
}

export function remoteToView(v: ViewportState, px: number, py: number): ViewPoint {
  const l = viewLayout(v);
  return { x: l.offsetX + px * l.scale, y: l.offsetY + py * l.scale };
}

export function viewToRemote(v: ViewportState, x: number, y: number): ViewPoint {
  const l = viewLayout(v);
  if (l.scale <= 0) {
    return { x: 0, y: 0 };
  }
  const px = (x - l.offsetX) / l.scale;
  const py = (y - l.offsetY) / l.scale;
  return {
    x: Math.min(Math.max(0, v.frameW - 1), Math.max(0, px)),
    y: Math.min(Math.max(0, v.frameH - 1), Math.max(0, py)),
  };
}

// Apply zoom and centroid travel together, before clamping to the screen edges.
export function zoomAt(v: ViewportState, factor: number, cx: number, cy: number,
  dx: number = 0, dy: number = 0): ViewportState {
  const n = normalizeViewport(v);
  if (!hasGeometry(n) || !Number.isFinite(factor) || factor <= 0) {
    return n;
  }
  const fit = fitScale(n);
  const oldScale = fit * n.zoom;
  const zoom = Math.min(maxZoom(n), Math.max(1, n.zoom * factor));
  const newScale = fit * zoom;
  const px = (cx - n.offsetX) / oldScale;
  const py = (cy - n.offsetY) / oldScale;
  return normalizeViewport({
    viewW: n.viewW, viewH: n.viewH, frameW: n.frameW, frameH: n.frameH, zoom: zoom,
    offsetX: cx + dx - px * newScale, offsetY: cy + dy - py * newScale,
  });
}

export function panBy(v: ViewportState, dx: number, dy: number): ViewportState {
  return normalizeViewport({
    viewW: v.viewW, viewH: v.viewH, frameW: v.frameW, frameH: v.frameH, zoom: v.zoom,
    offsetX: v.offsetX + dx, offsetY: v.offsetY + dy,
  });
}

export function fitToScreen(v: ViewportState): ViewportState {
  return normalizeViewport({
    viewW: v.viewW, viewH: v.viewH, frameW: v.frameW, frameH: v.frameH, zoom: 1, offsetX: 0, offsetY: 0,
  });
}

// Pans the minimum distance that keeps the remote pointer at least `margin` vp
// inside the viewport. Has no effect when the frame already fits.
export function followPointer(v: ViewportState, px: number, py: number, margin: number = FOLLOW_MARGIN_VP): ViewportState {
  const n = normalizeViewport(v);
  if (!hasGeometry(n)) {
    return n;
  }
  const scale = fitScale(n) * n.zoom;
  const x = n.offsetX + px * scale;
  const y = n.offsetY + py * scale;
  const mx = Math.min(margin, n.viewW / 4);
  const my = Math.min(margin, n.viewH / 4);
  let dx = 0;
  let dy = 0;
  if (x < mx) {
    dx = mx - x;
  } else if (x > n.viewW - mx) {
    dx = n.viewW - mx - x;
  }
  if (y < my) {
    dy = my - y;
  } else if (y > n.viewH - my) {
    dy = n.viewH - my - y;
  }
  if (dx === 0 && dy === 0) {
    return n;
  }
  return panBy(n, dx, dy);
}

// Converts a finger delta in vp into remote pixels for the relative touchpad.
// The pointer moves at screen speed (times a small acceleration) regardless of zoom.
export function touchpadDelta(v: ViewportState, dvx: number, dvy: number): ViewPoint {
  const scale = fitScale(v) * boundedZoom(v);
  if (scale <= 0) {
    return { x: 0, y: 0 };
  }
  const distance = Math.sqrt(dvx * dvx + dvy * dvy);
  const gain = Math.min(2.5, 1.1 + distance / 18);
  return { x: (dvx * gain) / scale, y: (dvy * gain) / scale };
}
