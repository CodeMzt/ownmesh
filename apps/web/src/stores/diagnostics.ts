import type { RequestInfoLite } from '@/api/client';
import { isApiError, type ApiError } from '@/api/errors';

export interface DiagnosticEntry {
  at: number;
  code: string;
  status: number;
  method: string;
  /** Route template with identifiers stripped (no device names, ids, or tokens). */
  route: string;
}

/** Strip identifiers from a request path so diagnostics never contain device names or ids. */
export function redactRoute(path: string): string {
  let p = path.split('?')[0];
  p = p.replace(/^https?:\/\/[^/]+/i, '');
  p = p.replace(/\/api\/v1\//, '/');
  p = p.replace(/\/devices\/[^/]+/, '/devices/:id');
  p = p.replace(/\/sessions\/[^/]+/, '/sessions/:id');
  p = p.replace(/\/trusted-devices\/[^/]+/, '/trusted-devices/:id');
  p = p.replace(/\/access\/rules\/[^/]+\/[^/]+/, '/access/rules/:source/:target');
  p = p.replace(/\/bootstrap\/[^/]+/, '/bootstrap/:id');
  p = p.replace(/\/pairing\/[^/]+/, '/pairing/:id');
  return p;
}

/** Bounded, redacted ring buffer of recent error codes for the Diagnostics card (07 §3.8). */
export class DiagnosticsStore {
  private entries: DiagnosticEntry[] = [];
  private listeners = new Set<() => void>();
  private max: number;

  constructor(max = 8) {
    this.max = max;
  }

  getSnapshot = (): DiagnosticEntry[] => this.entries;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  record(error: ApiError, info: RequestInfoLite): void {
    const entry: DiagnosticEntry = {
      at: Date.now(),
      code: error.code,
      status: error.status,
      method: info.method,
      route: redactRoute(info.path),
    };
    const last = this.entries[0];
    if (last && last.code === entry.code && last.route === entry.route && entry.at - last.at < 3000) return;
    this.entries = [entry, ...this.entries].slice(0, this.max);
    for (const l of this.listeners) l();
  }

  recordUnknown(error: unknown): void {
    if (isApiError(error)) {
      this.record(error, { method: 'GET', path: '/', auth: 'default' });
    }
  }

  clear(): void {
    this.entries = [];
    for (const l of this.listeners) l();
  }
}

export function createDiagnosticsStore(): DiagnosticsStore {
  return new DiagnosticsStore();
}
