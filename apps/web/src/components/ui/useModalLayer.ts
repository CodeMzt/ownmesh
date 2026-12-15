import { useEffect, useId, useRef, type RefObject } from 'react';

// Modal layering utilities: focus trap, Esc handling (only for the topmost layer),
// background inert, scroll lock and trigger-focus restoration.

const modalStack: string[] = [];

export function getModalStackDepth(): number {
  return modalStack.length;
}

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function initialFocusTarget(root: HTMLElement | null): HTMLElement | null {
  if (!root) return null;
  const preferred = root.querySelector<HTMLElement>('[data-autofocus]');
  if (preferred) return preferred;
  const all = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE));
  return all[0] ?? root;
}

export interface ModalLayerOptions {
  open: boolean;
  onClose: () => void;
  /** While busy, Esc / backdrop clicks are ignored (06 §8.6). */
  busy?: boolean;
  panelRef: RefObject<HTMLDivElement | null>;
}

export function useModalLayer({ open, onClose, busy = false, panelRef }: ModalLayerOptions): { titleId: string; layerId: string } {
  const layerId = useId();
  const titleId = `${layerId}-title`;
  const onCloseRef = useRef(onClose);
  const busyRef = useRef(busy);
  onCloseRef.current = onClose;
  busyRef.current = busy;

  useEffect(() => {
    if (!open) return undefined;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    modalStack.push(layerId);
    const root = typeof document !== 'undefined' ? document.getElementById('root') : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    if (root) root.setAttribute('inert', '');

    const timer = window.setTimeout(() => {
      // A late mount callback must not steal focus from a newer dialog or user input.
      if (modalStack.at(-1) !== layerId || panelRef.current?.contains(document.activeElement)) return;
      const target = initialFocusTarget(panelRef.current);
      (target ?? panelRef.current)?.focus?.({ preventScroll: true });
    }, 0);

    const onKeyDown = (event: KeyboardEvent) => {
      if (modalStack[modalStack.length - 1] !== layerId) return;
      if (event.key === 'Escape') {
        event.stopPropagation();
        if (!busyRef.current) {
          event.preventDefault();
          onCloseRef.current();
        }
        return;
      }
      if (event.key !== 'Tab') return;
      const panel = panelRef.current;
      if (!panel) return;
      const focusable = Array.from(panel.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
        (el) => el.tabIndex !== -1 && !el.hasAttribute('disabled'),
      );
      if (focusable.length === 0) {
        event.preventDefault();
        panel.focus({ preventScroll: true });
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      const active = document.activeElement;
      if (event.shiftKey) {
        if (active === first || !panel.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || !panel.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('keydown', onKeyDown, true);
      const idx = modalStack.indexOf(layerId);
      if (idx >= 0) modalStack.splice(idx, 1);
      if (root && modalStack.length === 0) root.removeAttribute('inert');
      document.body.style.overflow = previousOverflow;
      if (previous && document.contains(previous)) {
        previous.focus({ preventScroll: true });
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- layer identity is the open flag
  }, [open, layerId]);

  return { titleId, layerId };
}
