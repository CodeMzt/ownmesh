import { useEffect, useState } from 'react';

function matches(query: string): boolean {
  try {
    return typeof window !== 'undefined' && typeof window.matchMedia === 'function' ? window.matchMedia(query).matches : false;
  } catch {
    return false;
  }
}

/** Subscribes to a CSS media query (used for layout geometry branches, not styling). */
export function useMediaQuery(query: string): boolean {
  const [value, setValue] = useState(() => matches(query));
  useEffect(() => {
    try {
      const mq = window.matchMedia(query);
      const onChange = () => setValue(mq.matches);
      onChange();
      if (typeof mq.addEventListener === 'function') {
        mq.addEventListener('change', onChange);
        return () => mq.removeEventListener('change', onChange);
      }
      if (typeof mq.addListener === 'function') {
        mq.addListener(onChange);
        return () => mq.removeListener(onChange);
      }
    } catch {
      /* ignore */
    }
    return undefined;
  }, [query]);
  return value;
}
