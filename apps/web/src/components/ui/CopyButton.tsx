import { useEffect, useRef, useState } from 'react';
import { Icon, type IconName } from '@/components/icons';

/** Clipboard API with a hidden-textarea fallback for non-secure contexts. */
export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the legacy path */
  }
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '0';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = typeof document.execCommand === 'function' ? document.execCommand('copy') : false;
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export interface CopyButtonProps {
  text: string;
  label: string;
  copiedLabel: string;
  icon?: IconName;
  variant?: 'primary' | 'secondary' | 'ghost' | 'subtle';
  size?: 'sm' | 'md';
  iconOnly?: boolean;
  block?: boolean;
  className?: string;
  onCopied?: () => void;
  onFailed?: () => void;
}

export function CopyButton({
  text,
  label,
  copiedLabel,
  icon = 'copy',
  variant = 'secondary',
  size = 'sm',
  iconOnly = false,
  block = false,
  className,
  onCopied,
  onFailed,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );
  const handle = async () => {
    const ok = await copyTextToClipboard(text);
    if (ok) {
      setCopied(true);
      onCopied?.();
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), 1600);
    } else {
      onFailed?.();
    }
  };
  const iconSize = size === 'sm' ? 14 : 16;
  const currentLabel = copied ? copiedLabel : label;
  return (
    <>
      {iconOnly ? (
        <button
          type="button"
          className={['om-iconbtn', `om-iconbtn--${variant === 'subtle' ? 'ghost' : variant}`, size === 'sm' ? 'om-iconbtn--sm' : '', className].filter(Boolean).join(' ')}
          aria-label={currentLabel}
          title={currentLabel}
          onClick={() => void handle()}
        >
          <Icon name={copied ? 'check' : icon} size={iconSize} />
        </button>
      ) : (
        <button
          type="button"
          className={['om-btn', `om-btn--${variant}`, `om-btn--${size}`, block ? 'om-btn--block' : '', className].filter(Boolean).join(' ')}
          onClick={() => void handle()}
        >
          <Icon name={copied ? 'check' : icon} size={iconSize} />
          <span className="om-btn__label">{currentLabel}</span>
        </button>
      )}
      <span className="om-sr-only" role="status" aria-live="polite">
        {copied ? copiedLabel : ''}
      </span>
    </>
  );
}
