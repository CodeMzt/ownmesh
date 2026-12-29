import { useCallback, useRef } from 'react';

/**
 * Move only the paint behind the current label. The real focus/selection moves
 * immediately, including when a roving tab scrolls into view. Relative offsets
 * share one coordinate system and don't need a resize or scroll listener.
 */
export function useSelectionMarker() {
  const previous = useRef<HTMLElement | null>(null);
  const place = useCallback((mark: HTMLSpanElement | null) => {
    const item = mark?.parentElement;
    if (!item) return;
    const from = previous.current;
    previous.current = item;
    if (!from || from === item || !from.isConnected || !from.offsetWidth || !item.offsetWidth) return;
    mark.style.setProperty('--marker-shift', (from.offsetLeft - item.offsetLeft) + 'px');
    mark.style.setProperty('--marker-width', String(from.offsetWidth / item.offsetWidth));
  }, []);
  return <span aria-hidden="true" className="om-marker" ref={place} />;
}
