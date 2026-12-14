export type ToastTone = 'success' | 'error' | 'info';

export interface ToastMessage {
  id: number;
  tone: ToastTone;
  /** Catalog key, translated by the Toast host. */
  messageKey: string;
  params?: Record<string, string | number>;
  /** Success toasts auto-dismiss after 4 s; errors stay until replaced/dismissed (06 §8.6). */
  autoDismissMs: number | null;
}

/** One toast at a time: a new toast replaces the current one (06 §8.6). */
export class ToastStore {
  private current: ToastMessage | null = null;
  private seq = 0;
  private listeners = new Set<() => void>();

  getSnapshot = (): ToastMessage | null => this.current;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  private emit(): void {
    for (const l of this.listeners) l();
  }

  show(tone: ToastTone, messageKey: string, params?: Record<string, string | number>, autoDismissMs?: number | null): ToastMessage {
    this.seq += 1;
    const dismiss = autoDismissMs === undefined ? (tone === 'error' ? null : 4000) : autoDismissMs;
    this.current = { id: this.seq, tone, messageKey, params, autoDismissMs: dismiss };
    this.emit();
    return this.current;
  }

  success(messageKey: string, params?: Record<string, string | number>): ToastMessage {
    return this.show('success', messageKey, params);
  }

  error(messageKey: string, params?: Record<string, string | number>): ToastMessage {
    return this.show('error', messageKey, params);
  }

  info(messageKey: string, params?: Record<string, string | number>): ToastMessage {
    return this.show('info', messageKey, params);
  }

  dismiss(id?: number): void {
    if (!this.current) return;
    if (id !== undefined && this.current.id !== id) return;
    this.current = null;
    this.emit();
  }
}

export function createToastStore(): ToastStore {
  return new ToastStore();
}
