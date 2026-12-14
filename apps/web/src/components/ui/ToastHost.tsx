import { useEffect, useSyncExternalStore } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from '@/components/icons';
import { useT } from '@/i18n';
import { useRuntime } from '@/app/providers/runtime';

/**
 * One toast at a time, portalled outside #root so it stays interactive and visible above
 * modal scrims (role=status for success/info, role=alert for errors; 06 §8.6).
 */
export function ToastHost() {
  const { toasts } = useRuntime();
  const t = useT();
  const toast = useSyncExternalStore(toasts.subscribe, toasts.getSnapshot, toasts.getSnapshot);

  useEffect(() => {
    if (!toast || toast.autoDismissMs === null) return undefined;
    const id = toast.id;
    const timer = setTimeout(() => toasts.dismiss(id), toast.autoDismissMs);
    return () => clearTimeout(timer);
  }, [toast, toasts]);

  if (!toast || typeof document === 'undefined') return null;
  const iconName = toast.tone === 'success' ? 'check-circle' : toast.tone === 'error' ? 'alert-circle' : 'info';
  return createPortal(
    <div className="om-toast-host">
      <div
        className={`om-toast om-toast--${toast.tone}`}
        role={toast.tone === 'error' ? 'alert' : 'status'}
        aria-live={toast.tone === 'error' ? 'assertive' : 'polite'}
        data-testid="toast"
      >
        <Icon name={iconName} size={18} className="om-toast__icon" />
        <p className="om-toast__text">{t(toast.messageKey, toast.params)}</p>
        <button type="button" className="om-iconbtn om-iconbtn--ghost om-iconbtn--sm om-toast__close" aria-label={t('common.close')} onClick={() => toasts.dismiss(toast.id)}>
          <Icon name="x" size={14} />
        </button>
      </div>
    </div>,
    document.body,
  );
}
