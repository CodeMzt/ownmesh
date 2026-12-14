import type { ReactNode } from 'react';
import { Icon, type IconName } from '@/components/icons';

export type PillTone = 'ok' | 'warn' | 'danger' | 'neutral' | 'info' | 'accent';

export function StatusPill({
  tone = 'neutral',
  children,
  dot = 'solid',
  icon,
  className,
}: {
  tone?: PillTone;
  children: ReactNode;
  dot?: 'solid' | 'hollow' | 'none';
  icon?: IconName;
  className?: string;
}) {
  return (
    <span className={['om-pill', `om-pill--${tone}`, className].filter(Boolean).join(' ')}>
      {dot === 'solid' ? <span className="om-pill__dot" aria-hidden="true" /> : null}
      {dot === 'hollow' ? <span className="om-pill__dot om-pill__dot--hollow" aria-hidden="true" /> : null}
      {icon ? <Icon name={icon} size={13} /> : null}
      <span className="om-pill__label">{children}</span>
    </span>
  );
}

export function Badge({ tone = 'neutral', children, className }: { tone?: PillTone; children: ReactNode; className?: string }) {
  return <span className={['om-badge', `om-badge--${tone}`, className].filter(Boolean).join(' ')}>{children}</span>;
}
