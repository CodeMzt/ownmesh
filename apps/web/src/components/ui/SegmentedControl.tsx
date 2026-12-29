import { useSelectionMarker } from './useSelectionMarker';
import { useRef, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { Icon, type IconName } from '@/components/icons';

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  icon?: IconName;
  count?: number;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string> {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  className?: string;
  size?: 'sm' | 'md';
}

/** Single-select segmented control with roving tabindex and arrow-key support (06 §8.2). */
export function SegmentedControl<T extends string>({ options, value, onChange, ariaLabel, className, size = 'md' }: SegmentedControlProps<T>) {
  const marker = useSelectionMarker();
  const refs = useRef<Array<HTMLButtonElement | null>>([]);

  const focusAndSelect = (index: number) => {
    const option = options[index];
    if (!option || option.disabled) return;
    onChange(option.value);
    refs.current[index]?.focus();
  };

  const onKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (index + 1) % options.length;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (index - 1 + options.length) % options.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = options.length - 1;
    else return;
    event.preventDefault();
    let guard = 0;
    while (options[next]?.disabled && guard < options.length) {
      next = event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? (next - 1 + options.length) % options.length : (next + 1) % options.length;
      guard++;
    }
    focusAndSelect(next);
  };

  return (
    <div role="radiogroup" aria-label={ariaLabel} className={['om-seg', size === 'sm' ? 'om-seg--sm' : '', className].filter(Boolean).join(' ')}>
      {options.map((option, index) => {
        const active = option.value === value;
        return (
          <button
            key={option.value}
            ref={(el) => {
              refs.current[index] = el;
            }}
            type="button"
            role="radio"
            aria-checked={active}
            tabIndex={active ? 0 : -1}
            disabled={option.disabled}
            className={['om-seg__item', active ? 'is-active' : ''].filter(Boolean).join(' ')}
            onClick={() => onChange(option.value)}
            onKeyDown={(event) => onKeyDown(event, index)}
          >
            {active && marker}
            {option.icon ? <Icon name={option.icon} size={15} /> : null}
            <span className="om-seg__label">{option.label}</span>
            {option.count !== undefined ? <span className="om-seg__count">{option.count}</span> : null}
          </button>
        );
      })}
    </div>
  );
}
