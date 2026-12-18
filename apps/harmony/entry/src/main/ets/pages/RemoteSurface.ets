// SPDX-License-Identifier: GPL-3.0-or-later
// XComponent controller for the native RFB presenter. The controller binds the
// ArkUI surface id to an engine session; pixels stay in native buffers and are
// pulled/presented by libownmeshremote.so (8.5b pull model, no JS frames).

import { getNativeBridge } from '../services/NativeBridge';

export class RemoteSurface extends XComponentController {
  private surfaceId: string = '';
  private sessionId: string = '';
  private handle: number = 0;
  private width: number = 0;
  private height: number = 0;
  private startedMs: number = 0;

  onSurfaceCreated(id: string): void {
    this.release();
    this.surfaceId = id;
    this.attach();
  }

  onSurfaceDestroyed(id: string): void {
    if (this.surfaceId !== id) {
      return;
    }
    this.release();
    this.surfaceId = '';
    this.startedMs = Date.now();
  }

  start(sessionId: string, width: number, height: number): void {
    if (this.sessionId === sessionId && this.width === width && this.height === height && this.handle !== 0) {
      return;
    }
    this.release();
    this.sessionId = sessionId;
    this.width = width;
    this.height = height;
    this.startedMs = Date.now();
    this.attach();
  }

  private attach(): void {
    if (this.sessionId.length === 0 || this.surfaceId.length === 0 || this.handle !== 0 ||
      this.width <= 0 || this.height <= 0) {
      return;
    }
    this.handle = getNativeBridge().remote().attachSurface(this.sessionId, this.surfaceId, this.width, this.height);
  }

  status(): number {
    if (this.sessionId.length === 0) {
      return -1;
    }
    if (this.handle === 0) {
      return Date.now() - this.startedMs < 1800 ? 0 : -2;
    }
    if (this.handle < 0) {
      return -2;
    }
    return getNativeBridge().remote().surfaceStatus(this.handle);
  }

  private release(): void {
    if (this.handle > 0) {
      getNativeBridge().remote().detachSurface(this.handle);
    }
    this.handle = 0;
  }

  stop(): void {
    this.sessionId = '';
    this.release();
  }
}
