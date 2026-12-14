import type { ReactNode } from 'react';
import { errorDiagnostic, errorMessageKey } from '@/api/errors';
import { Icon, type IconName } from '@/components/icons';
import { useT } from '@/i18n';
import { Button } from './Button';

export function EmptyState({
  icon = 'orbit',
  title,
  body,
  action,
  className,
}: {
  icon?: IconName;
  title: ReactNode;
  body?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={['om-empty', className].filter(Boolean).join(' ')}>
      <span className="om-empty__icon" aria-hidden="true">
        <Icon name={icon} size={32} strokeWidth={1.5} />
      </span>
      <p className="om-empty__title">{title}</p>
      {body ? <p className="om-empty__body">{body}</p> : null}
      {action ? <div className="om-empty__action">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  error,
  onRetry,
  title,
  retryLabel,
  compact = false,
  className,
}: {
  error: unknown;
  onRetry?: () => void;
  title?: ReactNode;
  retryLabel?: string;
  compact?: boolean;
  className?: string;
}) {
  const t = useT();
  const message = t(errorMessageKey(error));
  const diagnostic = errorDiagnostic(error);
  return (
    <div
      className={['om-errorstate', compact ? 'om-errorstate--compact' : '', className].filter(Boolean).join(' ')}
      role="alert"
    >
      <span className="om-errorstate__icon" aria-hidden="true">
        <Icon name={compact ? 'alert-circle' : 'alert-triangle'} size={compact ? 18 : 26} />
      </span>
      <div className="om-errorstate__content">
        {title ? <p className="om-errorstate__title">{title}</p> : null}
        <p className="om-errorstate__message">{message}</p>
        {diagnostic !== 'unknown_error' ? <p className="om-errorstate__code">{diagnostic}</p> : null}
      </div>
      {onRetry ? (
        <Button size="sm" icon="refresh" onClick={onRetry} className="om-errorstate__retry">
          {retryLabel ?? t('common.retry')}
        </Button>
      ) : null}
    </div>
  );
}
