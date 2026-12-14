import type { ButtonHTMLAttributes, ReactNode } from 'react';
import { Icon, type IconName } from '@/components/icons';

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'subtle';
type Size = 'sm' | 'md' | 'lg';

export function buttonClass(variant: Variant = 'secondary', size: Size = 'md', extra?: string): string {
  return ['om-btn', `om-btn--${variant}`, `om-btn--${size}`, extra].filter(Boolean).join(' ');
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  icon?: IconName;
  iconRight?: IconName;
  loading?: boolean;
  loadingLabel?: string;
  block?: boolean;
  children?: ReactNode;
}

export function Button({
  variant = 'secondary',
  size = 'md',
  icon,
  iconRight,
  loading = false,
  loadingLabel,
  block = false,
  className,
  children,
  disabled,
  type = 'button',
  ...rest
}: ButtonProps) {
  const iconSize = size === 'sm' ? 14 : 16;
  return (
    <button
      type={type}
      className={buttonClass(variant, size, `${block ? 'om-btn--block' : ''} ${className ?? ''}`)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <Icon name="loader" size={iconSize} className="om-spin" /> : icon ? <Icon name={icon} size={iconSize} /> : null}
      {children !== undefined ? <span className="om-btn__label">{loading && loadingLabel ? loadingLabel : children}</span> : null}
      {iconRight && !loading ? <Icon name={iconRight} size={iconSize} /> : null}
    </button>
  );
}

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  icon: IconName;
  label: string;
  variant?: 'ghost' | 'secondary' | 'primary';
  size?: 'sm' | 'md';
  loading?: boolean;
  iconSize?: number;
}

export function IconButton({
  icon,
  label,
  variant = 'ghost',
  size = 'md',
  loading = false,
  iconSize,
  className,
  disabled,
  type = 'button',
  ...rest
}: IconButtonProps) {
  const px = iconSize ?? (size === 'sm' ? 15 : 18);
  return (
    <button
      type={type}
      className={['om-iconbtn', `om-iconbtn--${variant}`, size === 'sm' ? 'om-iconbtn--sm' : '', className].filter(Boolean).join(' ')}
      aria-label={label}
      title={label}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      <Icon name={loading ? 'loader' : icon} size={px} className={loading ? 'om-spin' : undefined} />
    </button>
  );
}

export function Spinner({ size = 16, label }: { size?: number; label?: string }) {
  return (
    <span className="om-spinner" role={label ? 'status' : undefined} aria-label={label}>
      <Icon name="loader" size={size} className="om-spin" />
    </span>
  );
}
