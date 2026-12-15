import type { PillTone } from '@/components/ui/Badge';
import type { Translator } from '@/i18n';
import type { LiveTrafficState } from '@/stores/liveTraffic';

export function liveStatus(
  state: LiveTrafficState,
  t: Translator,
): { tone: PillTone; label: string; dot: 'solid' | 'hollow' } {
  if (!state.current && state.errorCode === 'traffic_unavailable') {
    return { tone: 'neutral', label: t('traffic.noSample'), dot: 'hollow' };
  }
  if (state.stale && state.current) return { tone: 'warn', label: t('common.stale'), dot: 'solid' };
  switch (state.source) {
    case 'sse':
      return { tone: 'ok', label: t('traffic.liveChip'), dot: 'solid' };
    case 'polling':
      return { tone: 'info', label: t('traffic.pollingChip'), dot: 'solid' };
    case 'reconnecting':
      return { tone: 'warn', label: t('traffic.reconnecting'), dot: 'solid' };
    case 'paused':
      return { tone: 'warn', label: t('traffic.pausedChip'), dot: 'solid' };
    case 'error':
      return { tone: 'warn', label: t('traffic.offlineChip'), dot: 'solid' };
    default:
      return { tone: 'neutral', label: t('common.loading'), dot: 'hollow' };
  }
}
