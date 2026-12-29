import { useSelectionMarker } from './useSelectionMarker';
import { useRef, type KeyboardEvent as ReactKeyboardEvent } from 'react';

export interface TabItem {
  id: string;
  label: string;
  count?: number;
}

export function tabId(base: string, id: string): string {
  return `${base}-tab-${id}`;
}

export function tabPanelId(base: string, id: string): string {
  return `${base}-panel-${id}`;
}

export interface TabListProps {
  tabs: ReadonlyArray<TabItem>;
  value: string;
  onChange: (id: string) => void;
  ariaLabel: string;
  idBase: string;
  className?: string;
}

/** WAI-ARIA tablist with roving tabindex + arrow keys; pair with role="tabpanel". */
export function TabList({ tabs, value, onChange, ariaLabel, idBase, className }: TabListProps) {
  const marker = useSelectionMarker();
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const select = (index: number) => {
    const tab = tabs[index];
    if (!tab) return;
    onChange(tab.id);
    refs.current[index]?.focus();
  };
  const onKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = index;
    if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
    else if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = tabs.length - 1;
    else return;
    event.preventDefault();
    select(next);
  };
  return (
    <div role="tablist" aria-label={ariaLabel} className={['om-tabs', className].filter(Boolean).join(' ')}>
      {tabs.map((tab, index) => {
        const active = tab.id === value;
        return (
          <button
            key={tab.id}
            ref={(el) => {
              refs.current[index] = el;
            }}
            id={tabId(idBase, tab.id)}
            type="button"
            role="tab"
            aria-selected={active}
            aria-controls={tabPanelId(idBase, tab.id)}
            tabIndex={active ? 0 : -1}
            className={['om-tab', active ? 'is-active' : ''].filter(Boolean).join(' ')}
            onClick={() => onChange(tab.id)}
            onKeyDown={(event) => onKeyDown(event, index)}
          >
            {active && marker}
            <span>{tab.label}</span>
            {tab.count !== undefined ? <span className="om-tab__count">{tab.count}</span> : null}
          </button>
        );
      })}
    </div>
  );
}
