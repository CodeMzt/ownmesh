import type { ReactNode } from 'react';
import { useT } from '@/i18n';
import { Button } from './Button';
import { Dialog } from './Dialog';

export interface ConfirmDialogProps {
  open: boolean;
  title: ReactNode;
  body?: ReactNode;
  children?: ReactNode;
  confirmLabel: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  busy?: boolean;
  confirmDisabled?: boolean;
  /** Destructive confirmations focus the least destructive control first (06 §8.6). */
  initialFocus?: 'cancel' | 'confirm';
  onConfirm: () => void;
  onCancel: () => void;
  testId?: string;
}

export function ConfirmDialog({
  open,
  title,
  body,
  children,
  confirmLabel,
  cancelLabel,
  tone = 'primary',
  busy = false,
  confirmDisabled = false,
  initialFocus,
  onConfirm,
  onCancel,
  testId,
}: ConfirmDialogProps) {
  const t = useT();
  const focusCancel = (initialFocus ?? (tone === 'danger' ? 'cancel' : 'confirm')) === 'cancel';
  return (
    <Dialog
      open={open}
      onClose={onCancel}
      title={title}
      description={body}
      busy={busy}
      testId={testId}
      footer={
        <>
          <Button variant="secondary" onClick={onCancel} disabled={busy} data-autofocus={focusCancel ? '' : undefined}>
            {cancelLabel ?? t('common.cancel')}
          </Button>
          <Button
            variant={tone === 'danger' ? 'danger' : 'primary'}
            onClick={onConfirm}
            loading={busy}
            loadingLabel={t('common.working')}
            disabled={confirmDisabled || busy}
            data-autofocus={!focusCancel ? '' : undefined}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {children}
    </Dialog>
  );
}
