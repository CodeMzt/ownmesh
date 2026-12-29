import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { Icon, type IconName } from '@/components/icons';

export interface MenuItem {
  id: string;
  label: string;
  icon?: IconName;
  tone?: 'default' | 'danger';
  disabled?: boolean;
  checked?: boolean;
  onSelect: () => void;
}

export interface MenuButtonProps {
  label: string;
  items: ReadonlyArray<MenuItem>;
  icon?: IconName;
  /** When set, the trigger shows this text (secondary button) instead of an icon-only button. */
  triggerText?: string;
  align?: 'start' | 'end';
  className?: string;
  panelRef?: (panel: HTMLDivElement | null) => void | (() => void);
}

/** Dropdown action menu with outside-click/Esc dismissal and arrow-key navigation. */
export function MenuButton({ label, items, icon = 'more', triggerText, align = 'end', className, panelRef }: MenuButtonProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);

  useEffect(() => {
    if (!open) return undefined;
    const selected = items.findIndex((item) => item.checked && !item.disabled);
    const firstEnabled = selected < 0 ? items.findIndex((item) => !item.disabled) : selected;
    const timer = window.setTimeout(() => {
      if (firstEnabled >= 0 && !itemRefs.current.includes(document.activeElement as HTMLButtonElement)) {
        itemRefs.current[firstEnabled]?.focus({ preventScroll: true });
      }
    }, 0);
    const onPointerDown = (event: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.stopPropagation();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', onPointerDown, true);
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('pointerdown', onPointerDown, true);
      document.removeEventListener('keydown', onKeyDown, true);
    };
  }, [open, items]);

  const closeAndFocus = () => {
    setOpen(false);
    triggerRef.current?.focus();
  };

  const onItemKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>, index: number) => {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp' && event.key !== 'Home' && event.key !== 'End') return;
    event.preventDefault();
    let next = index;
    const step = event.key === 'ArrowDown' ? 1 : -1;
    if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = items.length - 1;
    else {
      let guard = 0;
      do {
        next = (next + step + items.length) % items.length;
        guard++;
      } while (items[next]?.disabled && guard <= items.length);
    }
    itemRefs.current[next]?.focus();
  };

  return (
    <div className={['om-menu', className].filter(Boolean).join(' ')} ref={containerRef}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
      }}>
      <button
        ref={triggerRef}
        type="button"
        className={triggerText ? 'om-btn om-btn--secondary om-btn--sm' : 'om-iconbtn om-iconbtn--ghost om-iconbtn--sm'}
        aria-label={triggerText ? undefined : label}
        title={label}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        {triggerText ? (
          <>
            <span className="om-btn__label">{triggerText}</span>
            <Icon name="chevron-down" size={14} />
          </>
        ) : (
          <Icon name={icon} size={16} />
        )}
      </button>
      {open ? (
        <div ref={panelRef} role="menu" aria-label={label} className={`om-menu__panel ${align === 'start' ? 'om-menu__panel--start' : ''}`}>
          {items.map((item, index) => (
            <button
              key={item.id}
              ref={(el) => {
                itemRefs.current[index] = el;
              }}
              type="button"
              role={item.checked === undefined ? 'menuitem' : 'menuitemradio'}
              aria-checked={item.checked}
              tabIndex={-1}
              disabled={item.disabled}
              className={['om-menu__item', item.tone === 'danger' ? 'om-menu__item--danger' : ''].filter(Boolean).join(' ')}
              onClick={() => {
                closeAndFocus();
                item.onSelect();
              }}
              onKeyDown={(event) => onItemKeyDown(event, index)}
            >
              {item.icon ? <Icon name={item.icon} size={15} /> : null}
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}
