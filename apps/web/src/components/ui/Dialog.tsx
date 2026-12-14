import { useId, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { useT } from '@/i18n';
import { Icon } from '@/components/icons';
import { useModalLayer } from './useModalLayer';

export interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  /** true while a mutation is running: locks Esc, backdrop and the close button. */
  busy?: boolean;
  size?: 'md' | 'lg';
  /** Extra tone hook for step-up / destructive dialogs (z-index handled by CSS class). */
  layer?: 'stepup';
  hideClose?: boolean;
  testId?: string;
}

export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  busy = false,
  size = 'md',
  layer,
  hideClose = false,
  testId,
}: DialogProps) {
  const t = useT();
  const panelRef = useRef<HTMLDivElement>(null);
  const { titleId } = useModalLayer({ open, onClose, busy, panelRef });
  const descId = useId();
  if (!open || typeof document === 'undefined') return null;

  return createPortal(
    <div className={`om-modal-layer ${layer === 'stepup' ? 'om-modal-layer--stepup' : ''}`} data-testid={testId}>
      <div
        className="om-modal-scrim"
        aria-hidden="true"
        onMouseDown={(event) => {
          if (event.target === event.currentTarget && !busy) onClose();
        }}
      />
      <div
        ref={panelRef}
        className={`om-dialog ${size === 'lg' ? 'om-dialog--lg' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        tabIndex={-1}
      >
        <header className="om-dialog__head">
          <h2 id={titleId} className="om-dialog__title">
            {title}
          </h2>
          {!hideClose && (
            <button type="button" className="om-iconbtn om-iconbtn--ghost om-dialog__close" aria-label={t('common.close')} onClick={onClose} disabled={busy}>
              <Icon name="x" size={18} />
            </button>
          )}
        </header>
        {description ? (
          <p id={descId} className="om-dialog__desc">
            {description}
          </p>
        ) : null}
        <div className="om-dialog__body">{children}</div>
        {footer ? <footer className="om-dialog__foot">{footer}</footer> : null}
      </div>
    </div>,
    document.body,
  );
}
