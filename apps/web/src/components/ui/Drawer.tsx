import { useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useT } from '@/i18n';
import { Icon } from '@/components/icons';
import { useModalLayer } from './useModalLayer';

export interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  busy?: boolean;
  closeLabel?: string;
  testId?: string;
}

/**
 * Contextual detail layer: right-side inspector drawer on expanded widths, bottom sheet on
 * compact widths (CSS decides). Shares the modal focus-trap / Esc / inert behaviour with Dialog.
 */
export function Drawer({ open, onClose, title, children, footer, busy = false, closeLabel, testId }: DrawerProps) {
  const t = useT();
  const panelRef = useRef<HTMLDivElement>(null);
  const { titleId } = useModalLayer({ open, onClose, busy, panelRef });
  if (!open || typeof document === 'undefined') return null;
  return createPortal(
    <div className="om-modal-layer om-drawer-layer" data-testid={testId}>
      <div
        className="om-modal-scrim"
        aria-hidden="true"
        onMouseDown={(event) => {
          if (event.target === event.currentTarget && !busy) onClose();
        }}
      />
      <div ref={panelRef} className="om-drawer" role="dialog" aria-modal="true" aria-labelledby={titleId} tabIndex={-1}>
        <div className="om-drawer__grabber" aria-hidden="true" />
        <header className="om-drawer__head">
          <h2 id={titleId} className="om-drawer__title">
            {title}
          </h2>
          <button type="button" className="om-iconbtn om-iconbtn--ghost" aria-label={closeLabel ?? t('common.close')} onClick={onClose} disabled={busy}>
            <Icon name="x" size={18} />
          </button>
        </header>
        <div className="om-drawer__body">{children}</div>
        {footer ? <footer className="om-drawer__foot">{footer}</footer> : null}
      </div>
    </div>,
    document.body,
  );
}
