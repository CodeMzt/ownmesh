import type { ReactNode } from 'react';
import { Icon, type IconName } from '@/components/icons';

export type NoticeTone = 'info' | 'warn' | 'danger' | 'success';

export interface NoticeProps {
  tone?: NoticeTone;
  title?: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  /** Announce via live region (role=alert for danger, status otherwise). */
  live?: boolean;
  icon?: IconName;
  className?: string;
}

export function Notice({ tone = 'info', title, children, action, live = false, icon, className }: NoticeProps) {
  const iconName: IconName = icon ?? (tone === 'danger' || tone === 'warn' ? 'alert-triangle' : tone === 'success' ? 'check-circle' : 'info');
  return (
    <div
      className={['om-notice', `om-notice--${tone}`, className].filter(Boolean).join(' ')}
      role={live ? (tone === 'danger' ? 'alert' : 'status') : undefined}
    >
      <Icon name={iconName} size={18} className="om-notice__icon" />
      <div className="om-notice__content">
        {title ? <p className="om-notice__title">{title}</p> : null}
        {children ? <div className="om-notice__text">{children}</div> : null}
      </div>
      {action ? <div className="om-notice__action">{action}</div> : null}
    </div>
  );
}
