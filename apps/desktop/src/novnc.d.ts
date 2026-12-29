// The only supported renderer is the pinned MPL-2.0 tree in third_party/novnc.
declare module '*/novnc/core/rfb.js' {
  export default class RFB extends EventTarget {
    constructor(element: HTMLElement, url: string, options: {
      shared: boolean; ownmeshClipboardGranted: boolean; ownmeshPacingPreset: string;
    });
    viewOnly: boolean;
    scaleViewport: boolean;
    resizeSession: boolean;
    focusOnClick: boolean;
    focus(options?: FocusOptions): void;
    disconnect(): void;
    setClipboardGranted(granted: boolean): void;
    readonly clipboardGranted: boolean;
    clipboardPasteFrom(text: string): void;
    setRequestPacing(preset: string): void;
    readonly requestPacingPreset: string;
    readonly requestedUpdatesPerSecond: number;
    _url: string | null;
    _canvas?: HTMLCanvasElement;
    _keyboard?: { ungrab(): void };
    _mouseButtonMask?: number;
    _mousePos?: { x?: number; y?: number };
    _handleMouseButton?(x: number, y: number, mask: number): void;
    _display?: { _backbuffer?: HTMLCanvasElement; _renderQ?: unknown[] };
  }
}
declare module '*/novnc/core/util/logging.js' {
  export function initLogging(level: 'none'): void;
}
