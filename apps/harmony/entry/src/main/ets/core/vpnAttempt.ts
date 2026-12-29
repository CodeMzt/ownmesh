// SPDX-License-Identifier: GPL-3.0-or-later
// One resume owns one sequential chain of reads. The transport destroys its
// own request in finally, even when the system never settles a cancelled read.
export class VpnAttempt {
  cancelled: boolean = false;
  private wake: (() => void) | null = null;
  readonly keepWaiting?: () => boolean;

  constructor(keepWaiting?: () => boolean) {
    this.keepWaiting = keepWaiting;
  }

  cancel(): void {
    this.cancelled = true;
    if (this.wake !== null) this.wake();
  }

  async wait<T>(work: Promise<T>, timeoutMs: number = 0): Promise<T | null> {
    if (this.cancelled) return null;
    let timer = -1;
    const interrupted = new Promise<null>((resolve: (value: null) => void) => {
      this.wake = (): void => { resolve(null); };
      if (timeoutMs > 0) timer = setTimeout(this.wake, timeoutMs);
    });
    try {
      return await Promise.race<T | null>([work, interrupted]);
    } finally {
      if (timer !== -1) clearTimeout(timer);
      this.wake = null;
    }
  }

  async delay(ms: number): Promise<void> {
    let timer = -1;
    try {
      await this.wait(new Promise<boolean>((resolve: (value: boolean) => void) => {
        timer = setTimeout(() => { resolve(true); }, ms);
      }));
    } finally {
      clearTimeout(timer);
    }
  }
}
