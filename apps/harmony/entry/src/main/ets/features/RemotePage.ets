// SPDX-License-Identifier: GPL-3.0-or-later
// Fixed full-screen remote desktop surface (07 §3.6). The remote frame never
// scrolls out of view. View-only supports pinch-zoom, pan and fit-to-screen;
// taking control turns the full viewport into a relative touchpad with tap,
// double-tap drag, long-press right-click, two-finger scroll, one-hand scroll
// handle, committed-text Chinese IME + one-shot modifier bar, and native
// tablet mouse/keyboard forwarding. Cadence and diagnostics live
// inside the More sheet.

import { arrive, settle } from '../components/Motion';
import { KeyboardAvoidMode, LengthMetrics, window } from '@kit.ArkUI';
import { common } from '@kit.AbilityKit';
import { inputMethod } from '@kit.IMEKit';
import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { DeviceListStatus, Disclosure, surfaceRadius, NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, SegmentedTabs } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_SM, RADIUS_PILL, FONT_TITLE2, FONT_HEADLINE,
  FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FIELD_HEIGHT,
  TOUCH_MIN,
} from '../theme/Tokens';
import { remoteErrorSpec } from '../core/remote';
import { canControlRemote, canViewRemote, InputPermissions } from '../core/grants';
import {
  ViewportState, ViewLayout, emptyViewport, resizeViewport, viewLayout, zoomAt, panBy, fitToScreen, followPointer,
  viewToRemote, remoteToView, touchpadDelta, fitScale, fillZoom, hasGeometry,
} from '../core/remoteViewport';
import {
  GestureRecognizer, GestureAction, TouchPoint, LONG_PRESS_MS, SCROLL_STEP_VP, MAX_SCROLL_STEPS,
} from '../core/remoteGestures';
import {
  BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, KEYSYM_CONTROL_R, physicalKeysym,
} from '../core/remoteInput';
import { RemoteSurface } from '../pages/RemoteSurface';

@ComponentV2
export struct RemotePage {
  @Param store: AppStore = appStore;
  @Local viewport: ViewportState = emptyViewport();
  @Local keyboardOpen: boolean = false;
  @Local moreOpen: boolean = false;
  @Local diagnosticsOpen: boolean = false;
  @Local landscape: boolean = false;
  @Local rotating: boolean = false;
  @Local pageWidth: number = 0;
  @Local pageHeight: number = 0;
  @Local scrollHandleActive: boolean = false;
  @Local touching: boolean = false;
  private surface: RemoteSurface = new RemoteSurface();
  private recognizer: GestureRecognizer = new GestureRecognizer();
  private imeController: TextInputController = new TextInputController();
  private longPressTimer: number = -1;
  private mouseButtons: number = 0;
  private scrollHandleLastY: number = 0;
  private scrollHandleAccum: number = 0;
  private savedAvoidMode: KeyboardAvoidMode = KeyboardAvoidMode.OFFSET;
  private beforeTyping: ViewportState | null = null;
  private pinchStart: ViewportState | null = null;
  private fill: boolean = false;
  private disposed: boolean = false;
  private orientationWindow: window.Window | null = null;
  private previousOrientation: window.Orientation = window.Orientation.UNSPECIFIED;
  private orientationSession: string = '';
  private confirmLandscape: ((applied: boolean) => void) | null = null;

  aboutToAppear(): void {
    this.disposed = false;
    this.recognizer.setMode(this.store.remote.controlling ? 'touchpad' : 'view');
    this.store.setRemoteBackInterceptor((): boolean => {
      if (this.moreOpen) {
        this.moreOpen = false;
        this.focusViewport();
        return true;
      }
      if (this.keyboardOpen) {
        this.closeKeyboard();
        return true;
      }
      return false;
    });
    this.savedAvoidMode = this.getUIContext().getKeyboardAvoidMode();
    this.getUIContext().setKeyboardAvoidMode(KeyboardAvoidMode.RESIZE);
    if (this.store.remote.controlling && !this.keyboardOpen) {
      this.focusViewport();
    }
  }

  aboutToDisappear(): void {
    this.disposed = true;
    this.restoreOrientation();
    this.clearLongPress();
    this.store.setRemoteBackInterceptor(null);
    this.getUIContext().setKeyboardAvoidMode(this.savedAvoidMode);
    this.surface.stop();
  }

  @Monitor('store.remote.sessionState', 'store.remote.sessionId')
  onOrientationSessionChanged(): void {
    if (this.store.remote.sessionState !== 'connected' || this.orientationSession !== this.store.remote.sessionId) {
      this.restoreOrientation();
    }
  }

  // An accepted preference can precede layout, or be ignored in a restricted window.
  private async landscapeVisible(rect: window.Rect): Promise<boolean> {
    if (rect.width > rect.height) return true;
    return new Promise<boolean>((resolve: (ok: boolean) => void) => {
      const timer = setTimeout(() => { this.confirmLandscape?.(false); }, 1500);
      this.confirmLandscape = (applied: boolean): void => {
        clearTimeout(timer);
        this.confirmLandscape = null;
        resolve(applied);
      };
    });
  }

  private async toggleOrientation(): Promise<void> {
    const id = this.store.remote.sessionId;
    if (this.disposed || this.rotating || !id || this.store.remote.sessionState !== 'connected') return;
    this.moreOpen = false;
    this.focusViewport();
    if (this.orientationWindow !== null) {
      await this.restoreOrientation();
      return;
    }
    this.rotating = true;
    this.orientationSession = id;
    try {
      const context = this.getUIContext().getHostContext() as common.UIAbilityContext;
      const win = context.windowStage.getMainWindowSync();
      if (win.getWindowStatus() !== window.WindowStatusType.FULL_SCREEN) return;
      this.previousOrientation = win.getPreferredOrientation();
      this.orientationWindow = win;
      await win.setPreferredOrientation(window.Orientation.LANDSCAPE);
      if (this.orientationSession === id && await this.landscapeVisible(win.getWindowProperties().windowRect) &&
        this.orientationSession === id && !this.disposed && this.store.remote.sessionId === id &&
        this.store.remote.sessionState === 'connected' && win.getWindowStatus() === window.WindowStatusType.FULL_SCREEN &&
        win.getPreferredOrientation() === window.Orientation.LANDSCAPE) {
        this.landscape = true;
      }
    } catch (_) {
      // Unavailable, destroyed or restricted. Always unwind a pending preference.
    } finally {
      this.rotating = false;
      if (!this.landscape) {
        if (!this.disposed && this.orientationSession === id) this.store.toast('remote.orientationUnavailable', true);
        await this.restoreOrientation();
      }
    }
  }

  private async restoreOrientation(): Promise<void> {
    this.orientationSession = '';
    this.confirmLandscape?.(false);
    const win = this.orientationWindow;
    // A pending set must finish before its compensating restore.
    if (this.rotating || win === null) return;
    this.rotating = true;
    try {
      await win.setPreferredOrientation(this.previousOrientation);
      this.orientationWindow = null;
      this.landscape = false;
    } catch (_) {
      // Keep the original preference for another explicit attempt or cleanup on exit.
      if (!this.disposed) this.store.toast('remote.orientationUnavailable', true);
    } finally {
      this.rotating = false;
    }
  }

  @Monitor('store.remote.sessionId', 'store.remote.frameWidth', 'store.remote.frameHeight')
  onFrameGeometryChanged(): void {
    const r = this.store.remote;
    if (this.sessionActive()) {
      this.startSurface();
    }
    if (r.frameWidth > 0 && r.frameHeight > 0 && this.viewport.viewW > 0 && this.viewport.viewH > 0) {
      this.resize(this.viewport.viewW, this.viewport.viewH);
    }
  }

  @Monitor('store.remote.controlling')
  onControlModeChanged(): void {
    this.touching = false;
    this.clearLongPress();
    const actions: GestureAction[] = this.recognizer.setMode(this.store.remote.controlling ? 'touchpad' : 'view');
    this.applyGestureActions(actions);
    if (!this.store.remote.controlling) {
      this.closeKeyboard();
      this.mouseButtons = 0;
    } else if (!this.keyboardOpen) {
      this.focusViewport();
    }
  }

  @Monitor('store.remote.pointerX', 'store.remote.pointerY')
  onPointerMoved(): void {
    const px = this.store.remote.pointerX;
    const py = this.store.remote.pointerY;
    if (px >= 0 && py >= 0 && this.viewport.zoom > 1) {
      // Acknowledged pointer movement normally changes only the cursor.
      // Preserve the viewport object until edge following really pans it.
      const next = followPointer(this.viewport, px, py);
      if (next.offsetX !== this.viewport.offsetX || next.offsetY !== this.viewport.offsetY) {
        this.viewport = next;
      }
    }
  }

  private useRail(): boolean {
    return this.store.remote.sessionState === 'connected' && this.pageWidth >= 480 && this.pageWidth > this.pageHeight;
  }

  private railWidth(): number {
    // Use existing letterbox space first. When width limits the image keep a
    // full 44 vp target with compact padding, even on a large tablet.
    const min = this.store.resolvedLanguage === 'en' ? 68 : TOUCH_MIN + 8;
    const r = this.store.remote;
    const spare = this.pageWidth - this.pageHeight * r.frameWidth / Math.max(1, r.frameHeight);
    return Math.max(min, Math.min(this.pageWidth < 900 ? 74 : 80, Math.floor(spare)));
  }

  private resize(w: number, h: number): void {
    const r = this.store.remote;
    if (this.pinchStart !== null) {
      this.pinchStart = null;
      this.applyGestureActions(this.recognizer.cancel());
    }
    // Reuse the pre-IME geometry through every resize in the keyboard animation.
    const old = this.beforeTyping ?? this.viewport;
    if (old.frameW !== r.frameWidth || old.frameH !== r.frameHeight) {
      this.fill = false;
      this.beforeTyping = null;
    }
    this.viewport = resizeViewport(old, w, h, r.frameWidth, r.frameHeight,
      this.beforeTyping !== null ? 'keyboard' : (this.fill ? 'fill' : 'relative'));
    if (r.controlling) {
      this.onPointerMoved();
    }
  }

  private touchpadStart(minHeight: number): number {
    const bottom = this.frameLayout.offsetY + this.frameLayout.contentH;
    return this.viewport.viewH - bottom >= minHeight ? bottom : 0;
  }

  private canScale(): boolean {
    return this.isZoomed() || fillZoom(this.viewport) > 1.08;
  }

  // Animate only deliberate scale changes, never a drag, key, frame or session exit.
  private snapScale(next: ViewportState): void {
    if (this.store.reduceMotion) {
      this.viewport = next;
    } else {
      this.getUIContext().animateTo(settle(), () => { this.viewport = next; });
    }
  }

  private toggleScale(): void {
    this.fill = !this.isZoomed();
    const v = this.viewport;
    const r = this.store.remote;
    if (this.fill && r.controlling && r.pointerX >= 0 && r.pointerY >= 0) {
      // Keep the work under the cursor in place when switching from Fit.
      const p = remoteToView(v, r.pointerX, r.pointerY);
      this.snapScale(zoomAt(v, fillZoom(v) / v.zoom, p.x, p.y));
    } else {
      this.snapScale(this.fill ? zoomAt(v, fillZoom(v) / v.zoom, v.viewW / 2, v.viewH / 2) : fitToScreen(v));
    }
  }

  private target(): DeviceRecord | null {
    return this.store.remoteTarget();
  }

  private selectedTargetName(): string {
    const t = this.target();
    return t !== null ? deviceDisplayName(t) : this.store.t('remote.title');
  }

  private canControl(): boolean {
    const t = this.target();
    return t !== null && canControlRemote(t.access);
  }

  private canConnect(): boolean {
    const t = this.target();
    const remote = this.store.remote;
    return t !== null && canViewRemote(t.access) &&
      (remote.sessionState !== 'error' || remoteErrorSpec(remote.errorCode).retryable);
  }

  private gate(): InputPermissions {
    return this.store.remoteInputGate();
  }

  private sessionActive(): boolean {
    const s = this.store.remote.sessionState;
    return (s === 'authenticating' || s === 'connected') && this.store.remote.sessionId.length > 0;
  }

  private startSurface(): void {
    const r = this.store.remote;
    if (r.sessionId.length === 0) {
      return;
    }
    const width = r.frameWidth > 0 ? r.frameWidth : 1;
    const height = r.frameHeight > 0 ? r.frameHeight : 1;
    this.surface.start(r.sessionId, width, height);
  }

  private showPasswordPrompt(): boolean {
    return (this.store.remote.sessionState === 'error' && this.store.remote.errorCode === 'password_required') ||
      this.store.remote.passwordPrompt;
  }

  private modeLabelKey(): string {
    if (this.store.remote.reconnecting) return 'remote.reconnecting';
    const s = this.store.remote.sessionState;
    if (s === 'connecting') return 'remote.stateConnecting';
    if (s === 'authenticating') return 'remote.stateAuthenticating';
    if (s === 'connected') return this.store.remote.controlling ? 'remote.controlling' : 'remote.viewOnly';
    if (s === 'error') return 'remote.stateError';
    return 'remote.stateIdle';
  }

  private modeTone(): string {
    if (this.store.remote.reconnecting) return 'warn';
    const s = this.store.remote.sessionState;
    if (s === 'connected') return this.store.remote.controlling ? 'ok' : 'info';
    if (s === 'connecting' || s === 'authenticating') return 'warn';
    if (s === 'error') return 'danger';
    return 'neutral';
  }

  @Computed
  get frameLayout(): ViewLayout {
    return viewLayout(this.viewport);
  }

  private cursorPosition(): Position {
    const l = this.frameLayout;
    return { x: l.offsetX + this.store.remote.pointerX * l.scale - 14,
      y: l.offsetY + this.store.remote.pointerY * l.scale - 14 };
  }

  private isZoomed(): boolean {
    return this.viewport.zoom > 1.01;
  }

  private clearLongPress(): void {
    if (this.longPressTimer >= 0) {
      clearTimeout(this.longPressTimer);
      this.longPressTimer = -1;
    }
  }

  private armLongPress(): void {
    this.clearLongPress();
    if (!this.store.remote.controlling) {
      return;
    }
    this.longPressTimer = setTimeout(() => {
      this.longPressTimer = -1;
      const actions = this.recognizer.tick(Date.now());
      this.applyGestureActions(actions);
    }, LONG_PRESS_MS);
  }

  // Pinching is local. If it hides the host cursor, the first button gesture
  // only places it in the visible desktop, excluding any touchpad/letterbox.
  private relativePointerReady(): boolean {
    const v = this.viewport;
    if (!hasGeometry(v) || !this.gate().pointer) return false;
    const r = this.store.remote;
    const p = remoteToView(v, r.pointerX, r.pointerY);
    if (r.pointerX >= 0 && r.pointerX < v.frameW && r.pointerY >= 0 && r.pointerY < v.frameH &&
      p.x >= 0 && p.x < v.viewW && p.y >= 0 && p.y < v.viewH) return true;
    if (this.mouseButtons === 0) {
      const start = viewToRemote(v, 0, 0);
      const end = viewToRemote(v, v.viewW, v.viewH);
      this.store.remoteReleaseButtons();
      this.store.remotePointerTo(Math.round((start.x + end.x) / 2), Math.round((start.y + end.y) / 2));
    }
    return false;
  }

  private applyGestureActions(actions: GestureAction[]): void {
    for (let i = 0; i < actions.length; i++) {
      const a = actions[i];
      if ((a.kind === 'click' || a.kind === 'right_click' || a.kind === 'drag_start' || a.kind === 'scroll') &&
        !this.relativePointerReady()) {
        // Consume the whole drag/scroll, even if the cursor moves before lift.
        this.recognizer.setMode('touchpad');
        return;
      }
      if (a.kind === 'move' || a.kind === 'drag_move') {
        const d = touchpadDelta(this.viewport, a.dx, a.dy);
        this.store.remotePointerMove(d.x, d.y);
      } else if (a.kind === 'click') {
        this.store.remoteClick(BUTTON_LEFT);
      } else if (a.kind === 'right_click') {
        this.store.remoteClick(BUTTON_RIGHT);
      } else if (a.kind === 'drag_start') {
        this.store.remoteButtons(BUTTON_LEFT);
      } else if (a.kind === 'drag_end') {
        this.store.remoteReleaseButtons();
      } else if (a.kind === 'scroll') {
        this.store.remoteWheel(a.steps);
      } else if (a.kind === 'zoom') {
        if (a.factor !== 1) this.fill = false;
        this.viewport = zoomAt(this.pinchStart ?? this.viewport, a.factor, a.cx, a.cy, a.dx, a.dy);
      } else if (a.kind === 'pan') {
        this.viewport = panBy(this.viewport, a.dx, a.dy);
      } else if (a.kind === 'toggle_zoom') {
        if (!this.insideDesktop(a.cx, a.cy)) continue;
        this.fill = false;
        this.snapScale(this.isZoomed() ? fitToScreen(this.viewport) : zoomAt(this.viewport, 2.4, a.cx, a.cy));
      }
    }
  }

  private handleTouch(event: TouchEvent): void {
    if (this.store.remote.sessionState !== 'connected') {
      return;
    }
    const mode = this.store.remote.controlling ? 'touchpad' : 'view';
    if (this.recognizer.currentMode() !== mode) {
      this.applyGestureActions(this.recognizer.setMode(mode));
    }
    const now = Date.now();
    if (event.type !== TouchType.Move) {
      this.touching = event.type === TouchType.Down;
      this.pinchStart = event.type === TouchType.Down && event.touches.length === 2 ? this.viewport : null;
    }
    if (event.type === TouchType.Cancel) {
      this.clearLongPress();
      this.applyGestureActions(this.recognizer.cancel());
      return;
    }
    if (event.type === TouchType.Up) {
      this.clearLongPress();
      const remaining = Math.max(0, event.touches.length - event.changedTouches.length);
      this.applyGestureActions(this.recognizer.up(remaining, now));
      return;
    }
    const pts: TouchPoint[] = [];
    for (let i = 0; i < event.touches.length; i++) {
      const t = event.touches[i];
      pts.push({ id: t.id, x: t.x, y: t.y });
    }
    if (event.type === TouchType.Down) {
      const actions = this.recognizer.down(pts, now);
      this.applyGestureActions(actions);
      if (pts.length === 1 && mode === 'touchpad') {
        this.armLongPress();
      } else {
        this.clearLongPress();
      }
      return;
    }
    if (event.type === TouchType.Move) {
      const actions = this.recognizer.move(pts, now);
      if (actions.length > 0 || pts.length >= 2) {
        this.clearLongPress();
      }
      this.applyGestureActions(actions);
      return;
    }
  }

  private handleScrollHandleTouch(event: TouchEvent): void {
    if (!this.gate().pointer || event.touches.length === 0) {
      this.scrollHandleActive = false;
      this.scrollHandleAccum = 0;
      return;
    }
    const y = event.touches[0].y;
    if (event.type === TouchType.Down) {
      this.scrollHandleActive = true;
      this.scrollHandleLastY = y;
      this.scrollHandleAccum = 0;
      return;
    }
    if (event.type === TouchType.Move && this.scrollHandleActive) {
      this.scrollHandleAccum += y - this.scrollHandleLastY;
      this.scrollHandleLastY = y;
      const steps = Math.trunc(this.scrollHandleAccum / SCROLL_STEP_VP);
      if (steps !== 0) {
        if (!this.relativePointerReady()) {
          this.scrollHandleActive = false;
          return;
        }
        this.scrollHandleAccum -= steps * SCROLL_STEP_VP;
        const clamped = Math.max(-MAX_SCROLL_STEPS, Math.min(MAX_SCROLL_STEPS, steps));
        this.store.remoteWheel(clamped);
      }
      return;
    }
    if (event.type === TouchType.Up || event.type === TouchType.Cancel) {
      this.scrollHandleActive = false;
      this.scrollHandleAccum = 0;
    }
  }

  private mouseBit(button: MouseButton): number {
    if (button === MouseButton.Left) return BUTTON_LEFT;
    if (button === MouseButton.Middle) return BUTTON_MIDDLE;
    if (button === MouseButton.Right) return BUTTON_RIGHT;
    return 0;
  }

  private insideDesktop(x: number, y: number): boolean {
    const l = this.frameLayout;
    return x >= l.offsetX && x < l.offsetX + l.contentW && y >= l.offsetY && y < l.offsetY + l.contentH;
  }

  private handleMouse(event: MouseEvent): void {
    if (!this.gate().pointer) {
      return;
    }
    // The touchpad is relative for fingers only. A physical mouse in a
    // letterbox must not click the desktop edge. Always finish a held drag.
    if (this.mouseButtons === 0 && !this.insideDesktop(event.x, event.y)) return;
    const remotePt = viewToRemote(this.viewport, event.x, event.y);
    this.store.remotePointerTo(Math.round(remotePt.x), Math.round(remotePt.y));
    const bit = this.mouseBit(event.button);
    if (bit !== 0) {
      if (event.action === MouseAction.Press) {
        this.mouseButtons = this.mouseButtons | bit;
        this.store.remoteButtons(this.mouseButtons);
      } else if (event.action === MouseAction.Release) {
        this.mouseButtons = this.mouseButtons & ~bit;
        this.store.remoteButtons(this.mouseButtons);
      }
    }
  }

  private handleAxis(event: AxisEvent): void {
    if (!this.gate().pointer) {
      return;
    }
    const dy = event.getVerticalAxisValue();
    if (Math.abs(dy) < 0.1) {
      return;
    }
    const steps = dy > 0 ? Math.min(MAX_SCROLL_STEPS, Math.max(1, Math.round(dy / 15))) :
      -Math.min(MAX_SCROLL_STEPS, Math.max(1, Math.round(-dy / 15)));
    this.store.remoteWheel(steps);
  }

  private focusViewport(): void {
    if (this.disposed || this.keyboardOpen || !this.store.remote.controlling) {
      return;
    }
    setTimeout(() => {
      if (this.disposed || this.keyboardOpen || !this.store.remote.controlling) {
        return;
      }
      try {
        this.getUIContext().getFocusController().requestFocus('remote_viewport');
      } catch (_e) {
        // Best-effort focus transfer for hardware keyboard input.
      }
    }, 40);
  }

  private handleKeyEvent(event: KeyEvent): void {
    if (this.keyboardOpen || !this.gate().key) {
      return;
    }
    const unicode = event.unicode !== undefined ? event.unicode : 0;
    const keysym = physicalKeysym(event.keyCode, unicode);
    if (keysym === KEYSYM_CONTROL_R && event.type === KeyType.Up) {
      event.stopPropagation();
      this.store.releaseRemoteControl();
      return;
    }
    if (keysym > 0 && this.store.remotePhysicalKey(keysym, event.type === KeyType.Down)) {
      event.stopPropagation();
    }
  }

  private openKeyboard(): void {
    if (!this.gate().key) {
      return;
    }
    this.beforeTyping = this.viewport;
    this.keyboardOpen = true;
  }

  private focusEditor(): void {
    if (this.disposed || !this.keyboardOpen) {
      return;
    }
    try {
      this.getUIContext().getFocusController().requestFocus('remote_ime_input');
      this.imeController.caretPosition(1);
    } catch (_e) {
      // The session may have closed while the keyboard dock was mounting.
    }
  }

  private closeKeyboard(): void {
    if (!this.keyboardOpen) {
      return;
    }
    this.keyboardOpen = false;
    this.store.remote.modCtrl = false;
    this.store.remote.modAlt = false;
    this.store.remote.modShift = false;
    if (this.beforeTyping !== null) {
      this.viewport = this.beforeTyping;
      this.beforeTyping = null;
      this.onPointerMoved();
    }
    try {
      this.imeController.stopEditing();
    } catch (_e) {
      // Ignore if already unfocused.
    }
    if (this.store.remote.controlling) {
      this.focusViewport();
    }
  }

  private leaveRemote(): void {
    this.closeKeyboard();
    this.moreOpen = false;
    if (this.store.remote.sessionState !== 'idle') {
      this.store.endRemoteSession();
    }
    this.store.navigate('overview');
  }

  private cadenceLabels(): string[] {
    return [this.store.t('remote.cadenceAuto'), this.store.t('remote.cadenceSmooth'),
      this.store.t('remote.cadenceBalanced'), this.store.t('remote.cadenceLow')];
  }

  private toggleControl(): void {
    if (this.store.remote.controlling) {
      this.store.releaseRemoteControl();
    } else {
      this.store.takeRemoteControl();
    }
  }

  @Builder
  railButton(key: string, kind: string, onTap: () => void) {
    Button({ type: ButtonType.Normal }) {
      Text(this.store.t(key))
        .fontSize(FONT_SUBHEAD)
        .fontWeight(FontWeight.Medium)
        .textAlign(TextAlign.Center)
        .fontColor(kind === 'danger' ? $r('app.color.om_status_danger') :
          (kind === 'primary' ? $r('app.color.om_ink_onaccent') : $r('app.color.om_ink_primary')))
    }
    .width('100%')
    .constraintSize({ minHeight: TOUCH_MIN })
    .padding(4)
    .backgroundColor(kind === 'danger' ? $r('app.color.om_status_danger_soft') :
      (kind === 'primary' ? $r('app.color.om_accent') : $r('app.color.om_surface_subtle')))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .animation(settle())
    .transition(arrive(3))
    .onClick(onTap)
  }

  @Builder
  scrollHandle(rail: boolean) {
    Column() {
      Text('⇅')
        .fontSize(FONT_SUBHEAD)
        .fontWeight(FontWeight.Bold)
        .fontColor(this.scrollHandleActive ? $r('app.color.om_ink_onaccent') : $r('app.color.om_ink_secondary'))
        .animation(settle())
    }
    .width(rail ? '100%' : 38)
    .height(rail ? 54 : 108)
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .backgroundColor(this.scrollHandleActive ? $r('app.color.om_accent') : $r('app.color.om_surface_card'))
    .borderRadius(RADIUS_PILL)
    .border({ width: 1, color: $r('app.color.om_border_strong') })
    .opacity(this.scrollHandleActive ? 1 : 0.86)
    .animation(settle())
    .accessibilityText(this.store.t('remote.scrollHandle'))
    .onTouch((event: TouchEvent) => this.handleScrollHandleTouch(event))
  }

  @Builder
  sideRail() {
    Column({ space: this.pageHeight < 400 ? 4 : SPACE_2 }) {
      Scroll() {
        Column({ space: this.pageHeight < 400 ? 4 : SPACE_2 }) {
          if (this.pageHeight >= 300) {
            Text(this.selectedTargetName())
              .fontSize(FONT_CAPTION)
              .fontWeight(FontWeight.Medium)
              .maxLines(this.pageHeight < 400 ? 1 : 2)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .fontColor($r('app.color.om_ink_secondary'))
          }
          if (this.canControl()) {
            if (this.store.remote.controlling) {
              this.railButton('remote.releaseShort', 'secondary', () => { this.toggleControl(); })
            } else {
              this.railButton('remote.takeShort', 'primary', () => { this.toggleControl(); })
            }
          } else {
            StatusPill({ text: this.store.t('remote.viewOnly'), tone: 'info' })
          }
          if (this.store.remote.controlling) {
            this.railButton('remote.keyboardShort', 'secondary', () => { this.openKeyboard(); })
          }
          if (this.canScale()) {
            if (this.isZoomed()) {
              this.railButton('remote.fitShort', 'secondary', () => { this.toggleScale(); })
            } else {
              this.railButton('remote.fillScreen', 'secondary', () => { this.toggleScale(); })
            }
          }
          this.railButton('remote.more', 'secondary', () => { this.moreOpen = true; })
        }.width('100%')
      }
      .align(Alignment.Top)
      .layoutWeight(1)
      .width('100%')
      if (this.store.remote.controlling && this.pageHeight >= 330) {
        this.scrollHandle(true)
      }
      this.railButton('remote.endShort', 'danger', () => { this.leaveRemote(); })
    }
    .width(this.railWidth())
    .height('100%')
    .padding({ left: 4, right: 4, top: this.pageHeight < 400 ? 4 : SPACE_2, bottom: this.pageHeight < 400 ? 4 : SPACE_2 })
    .backgroundColor($r('app.color.om_surface_canvas'))
    .border({ width: { left: 1 }, color: this.store.remote.controlling ?
      $r('app.color.om_accent') : $r('app.color.om_border_subtle') })
    .transition(arrive(4))
  }

  @Builder
  topBar() {
    Row({ space: SPACE_2 }) {
      InlineButton({
        label: this.store.t(this.store.remote.sessionState === 'connected' ? 'remote.endSession' : 'common.back'),
        kind: this.store.remote.sessionState === 'connected' ? 'danger' : 'secondary',
        onTap: () => {
          this.leaveRemote();
        },
      })
      Column({ space: 2 }) {
        Text(this.selectedTargetName())
          .fontSize(FONT_SUBHEAD)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        StatusPill({ text: this.store.t(this.modeLabelKey()), tone: this.modeTone() })
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Center)
      if (this.store.remote.sessionState === 'connected' && this.canControl()) {
        InlineButton({
          label: this.store.t(this.store.remote.controlling ? 'remote.releaseControl' :
            (this.store.remote.resumeControlNotice ? 'remote.continueControl' : 'remote.takeControl')),
          kind: this.store.remote.controlling ? 'secondary' : 'primary',
          onTap: () => { this.toggleControl(); },
        })
      }
      InlineButton({
        label: this.store.t('remote.more'),
        kind: 'secondary',
        onTap: () => {
          this.closeKeyboard();
          this.moreOpen = true;
        },
      })
    }
    .width('100%')
    .constraintSize({ minHeight: 52 })
    .padding({ left: SPACE_3, right: SPACE_3, top: SPACE_2, bottom: SPACE_2 })
    .backgroundColor($r('app.color.om_surface_card'))
    .border({ width: { bottom: 1 }, color: $r('app.color.om_border_subtle') })
    .alignItems(VerticalAlign.Center)
    .transition(arrive(-5))
  }

  @Builder
  shortcutChip(label: string, onTap: () => void, isActive: () => boolean = () => false) {
    Button({ type: ButtonType.Normal }) {
      Text(label)
        .fontSize(FONT_CAPTION)
        .fontWeight(FontWeight.Medium)
        .fontColor(isActive() ? $r('app.color.om_ink_onaccent') : $r('app.color.om_ink_primary'))
    }
    .height(40)
    .borderRadius(surfaceRadius())
    .padding({ left: 9, right: 9 })
    .backgroundColor(isActive() ? $r('app.color.om_accent') : $r('app.color.om_surface_subtle'))
    .border({ width: 1, color: isActive() ? $r('app.color.om_accent') : $r('app.color.om_border_subtle') })
    .animation(settle())
    .onClick(() => {
      onTap();
    })
  }

  @Builder
  imeDock() {
    Flex({ direction: this.pageWidth >= 520 ? FlexDirection.Row : FlexDirection.Column,
      alignItems: ItemAlign.Center }) {
      Scroll() {
        Row({ space: SPACE_2 }) {
          this.shortcutChip(this.store.t('remote.keyEsc'), () => { this.store.remoteSpecialKey('esc'); })
          this.shortcutChip(this.store.t('remote.keyTab'), () => { this.store.remoteSpecialKey('tab'); })
          this.shortcutChip('Ctrl', () => { this.store.remoteToggleModifier('ctrl'); }, () => this.store.remote.modCtrl)
          this.shortcutChip('Alt', () => { this.store.remoteToggleModifier('alt'); }, () => this.store.remote.modAlt)
          this.shortcutChip('Shift', () => { this.store.remoteToggleModifier('shift'); }, () => this.store.remote.modShift)
          this.shortcutChip('←', () => { this.store.remoteSpecialKey('left'); })
          this.shortcutChip('↑', () => { this.store.remoteSpecialKey('up'); })
          this.shortcutChip('↓', () => { this.store.remoteSpecialKey('down'); })
          this.shortcutChip('→', () => { this.store.remoteSpecialKey('right'); })
          this.shortcutChip('⌫', () => { this.store.remoteSpecialKey('backspace'); })
          this.shortcutChip('↵', () => { this.store.remoteSpecialKey('enter'); })
        }
        .padding({ left: SPACE_3, right: SPACE_3 })
      }
      .scrollable(ScrollDirection.Horizontal)
      .scrollBar(BarState.Off)
      .width(this.pageWidth >= 520 ? '65%' : '100%')

      Row({ space: SPACE_2 }) {
        TextInput({ placeholder: this.store.t('remote.imePlaceholder'), text: ' ', controller: this.imeController })
          .id('remote_ime_input')
          .enableKeyboardOnFocus(true)
          .onAppear(() => {
            setTimeout(() => this.focusEditor(), 0);
          })
          .onFocus(() => {
            // Request the IME after the focused editor has bound its input client.
            setTimeout(() => {
              if (this.keyboardOpen && !this.disposed) {
                try {
                  inputMethod.getController().showTextInput(inputMethod.RequestKeyboardReason.TOUCH).catch(() => {});
                } catch (_e) {
                  // The field remains directly editable with a hardware keyboard.
                }
              }
            }, 0);
          })
          .enablePreviewText(true)
          .enableAutoFill(false)
          .height(40)
          .layoutWeight(1)
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_SM))
          .fontSize(FONT_BODY)
          .fontColor($r('app.color.om_ink_primary'))
          .placeholderColor($r('app.color.om_ink_tertiary'))
          .onWillInsert((info: InsertValue): boolean => {
            if (info.insertValue.length > 0) {
              this.store.remoteTypeText(info.insertValue);
            }
            return false;
          })
          .onWillDelete((_info: DeleteValue): boolean => {
            this.store.remoteSpecialKey('backspace');
            return false;
          })
          .onSubmit((_key: EnterKeyType, event: SubmitEvent) => {
            this.store.remoteSpecialKey('enter');
            event.keepEditableState();
          })
        InlineButton({
          label: this.store.t('common.done'),
          kind: 'secondary',
          onTap: () => {
            this.closeKeyboard();
          },
        })
      }
      .width(this.pageWidth >= 520 ? '35%' : '100%')
      .padding({ left: SPACE_3, right: SPACE_3 })
    }
    .width('100%')
    .height(this.pageWidth >= 520 ? 48 : 84)
    .backgroundColor($r('app.color.om_surface_card'))
    .border({ width: { top: 1 }, color: $r('app.color.om_border_subtle') })
    .transition(arrive(6))
  }

  @Builder
  bottomBar() {
    Row({ space: SPACE_2 }) {
      if (this.store.remote.controlling) {
        InlineButton({
          label: this.store.t('remote.keyboard'),
          kind: 'secondary',
          onTap: () => {
            this.openKeyboard();
          },
        })
        InlineButton({
          label: this.store.t('remote.rightClick'),
          kind: 'secondary',
          onTap: () => {
            if (this.relativePointerReady()) this.store.remoteClick(BUTTON_RIGHT);
          },
        })
      }
      if (!this.store.remote.controlling && this.pageHeight > this.pageWidth) {
        InlineButton({
          label: this.store.t('remote.landscape'),
          kind: 'secondary',
          active: !this.rotating,
          onTap: () => { this.toggleOrientation(); },
        })
      }
      if (this.canScale()) {
        InlineButton({
          label: this.store.t(this.isZoomed() ? 'remote.fitScreen' : 'remote.fillScreen'),
          kind: 'secondary',
          onTap: () => { this.toggleScale(); },
        })
      }
    }
    .width('100%')
    .constraintSize({ minHeight: TOUCH_MIN + 8 })
    .padding({ left: SPACE_3, right: SPACE_3, top: SPACE_2, bottom: SPACE_2 })
    .backgroundColor($r('app.color.om_surface_card'))
    .border({ width: { top: 1 }, color: $r('app.color.om_border_subtle') })
    .transition(arrive(6))
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  stateOverlay() {
    if (this.store.remote.sessionState === 'connecting' || this.store.remote.sessionState === 'authenticating' ||
      this.store.remote.reconnecting) {
      Column({ space: SPACE_3 }) {
        if (!this.store.reduceMotion) {
          LoadingProgress().width(36).height(36).color($r('app.color.om_accent'))
        }
        Text(this.store.t(this.store.remote.reconnecting ? 'remote.reconnecting' :
          (this.store.remote.sessionState === 'connecting' ? 'remote.connecting' : 'remote.waitingFrame'),
          { 'name': this.selectedTargetName() }))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .textAlign(TextAlign.Center)
        InlineButton({
          label: this.store.t('common.cancel'),
          kind: 'secondary',
          onTap: () => {
            this.store.endRemoteSession();
          },
        })
      }
      .width('86%')
      .transition(arrive(4))
      .constraintSize({ maxWidth: 360 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Center)
    } else if (this.showPasswordPrompt()) {
      Column({ space: SPACE_3 }) {
        Text(this.store.t('remote.passwordTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('remote.passwordHint', { 'name': this.selectedTargetName() }))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
        TextInput({ placeholder: this.store.t('remote.passwordLabel'), text: this.store.remote.passwordDraft })
          .type(InputType.Password)
          .enableAutoFill(false)
          .showPasswordIcon(false)
          .copyOption(CopyOptions.None)
          .enterKeyType(EnterKeyType.Done)
          .onSubmit(() => { this.store.submitRemotePassword(); })
          .height(FIELD_HEIGHT)
          .width('100%')
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_SM))
          .fontSize(FONT_BODY)
          .fontColor($r('app.color.om_ink_primary'))
          .onChange((value: string) => {
            this.store.remote.passwordDraft = value;
            this.store.remote.passwordError = '';
          })
        if (this.store.remote.canRememberPassword) {
          Row({ space: SPACE_2 }) {
            Text(this.store.t('remote.rememberPassword'))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_primary'))
              .layoutWeight(1)
            Toggle({ type: ToggleType.Switch, isOn: this.store.remote.rememberPassword })
              .selectedColor($r('app.color.om_accent'))
              .accessibilityText(this.store.t('remote.rememberPassword'))
              .onChange((on: boolean) => { this.store.remote.rememberPassword = on; })
          }.width('100%')
        }
        if (this.store.remote.passwordError.length > 0) {
          NoticeBar({ text: this.store.t(this.store.remote.passwordError), tone: 'danger' })
        }
        Row({ space: SPACE_2 }) {
          InlineButton({
            label: this.store.t('common.cancel'),
            kind: 'secondary',
            onTap: () => {
              this.store.endRemoteSession();
            },
          })
          InlineButton({
            label: this.store.t('remote.connect'),
            kind: 'primary',
            onTap: () => {
              this.store.submitRemotePassword();
            },
          })
        }
        .width('100%')
        .justifyContent(FlexAlign.End)
      }
      .width('88%')
      .transition(arrive(4))
      .constraintSize({ maxWidth: 400 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Start)
    } else if (this.store.remote.sessionState === 'error') {
      Column({ space: SPACE_3 }) {
        Text(this.store.t('remote.errorTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_status_danger'))
          .textAlign(TextAlign.Center)
        Text(this.store.t(this.store.remote.errorKey.length > 0 ? this.store.remote.errorKey : 'errors.unknown'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .textAlign(TextAlign.Center)
        Row({ space: SPACE_3 }) {
          InlineButton({
            label: this.store.t('common.back'),
            kind: 'secondary',
            onTap: () => {
              this.leaveRemote();
            },
          })
          if (this.canConnect()) {
            InlineButton({
              label: this.store.t('remote.retryConnect'),
              kind: 'primary',
              onTap: () => {
                this.store.connectRemote();
              },
            })
          }
        }
      }
      .width('86%')
      .transition(arrive(4))
      .constraintSize({ maxWidth: 380 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Center)
    } else if (this.store.remote.sessionState === 'idle') {
      Column({ space: SPACE_3 }) {
        if (this.store.remoteTargets().length === 0 && (!this.store.devicesLoaded || this.store.devicesStale)) {
          DeviceListStatus({ store: this.store })
          InlineButton({ label: this.store.t('common.back'), onTap: () => { this.leaveRemote(); } })
        } else if (this.store.remoteTargets().length === 0) {
          Text(this.store.t('remote.noTargetsTitle'))
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_primary'))
            .textAlign(TextAlign.Center)
          Text(this.store.t('remote.noTargetsBody'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .textAlign(TextAlign.Center)
          InlineButton({
            label: this.store.t('common.back'),
            kind: 'secondary',
            onTap: () => {
              this.leaveRemote();
            },
          })
        } else {
          Text(this.selectedTargetName())
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .textAlign(TextAlign.Center)
          if (this.store.remoteTargets().length > 1) {
            Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.Center }) {
              ForEach(this.store.remoteTargets(), (device: DeviceRecord) => {
                Column() {
                  InlineButton({
                    label: deviceDisplayName(device),
                    kind: this.store.remote.targetId === device.id ? 'primary' : 'secondary',
                    onTap: () => {
                      if (this.store.remote.targetId !== device.id) {
                        this.store.selectRemoteTarget(device.id);
                      }
                    },
                  })
                }
                .margin({ right: SPACE_2, bottom: SPACE_2 })
              }, (device: DeviceRecord) => device.id)
            }
          }
          OmButton({
            label: this.store.t('remote.connect'),
            kind: 'primary',
            active: this.canConnect(),
            onTap: () => {
              this.store.connectRemote();
            },
          })
        }
      }
      .width('86%')
      .transition(arrive(4))
      .constraintSize({ maxWidth: 380 })
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius(surfaceRadius(RADIUS_LG))
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Center)
    }
  }

  @Builder
  moreSheet() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
        .onClick(() => {
          this.moreOpen = false;
          this.focusViewport();
        })
      Column({ space: SPACE_4 }) {
        Row() {
          Text(this.store.t('remote.more'))
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .layoutWeight(1)
          InlineButton({
            label: this.store.t('common.close'),
            kind: 'secondary',
            onTap: () => {
              this.moreOpen = false;
              this.focusViewport();
            },
          })
        }
        .width('100%')

        Scroll() {
          Column({ space: SPACE_4 }) {
            if (this.store.remote.sessionState === 'connected') {
              InlineButton({
                label: this.store.t(this.landscape ? 'remote.followSystem' : 'remote.landscape'),
                kind: 'secondary',
                active: !this.rotating,
                onTap: () => { this.toggleOrientation(); },
              })
            }
            if (this.gate().clipboardReceive || this.gate().clipboardSend) {
              Flex({ wrap: FlexWrap.Wrap, space: { main: LengthMetrics.vp(SPACE_2), cross: LengthMetrics.vp(SPACE_2) } }) {
                if (this.gate().clipboardReceive) {
                  InlineButton({
                    label: this.store.t('remote.clipboardCopy'),
                    kind: 'secondary',
                    onTap: () => {
                      this.moreOpen = false;
                      this.store.remoteCopyFromRemote();
                    },
                  })
                }
                if (this.gate().clipboardSend) {
                  InlineButton({
                    label: this.store.t('remote.clipboardPaste'),
                    kind: 'secondary',
                    onTap: () => {
                      this.moreOpen = false;
                      this.store.remotePasteToRemote();
                    },
                  })
                }
              }.width('100%')
            }

            // Update cadence (request pacing only).
            Column({ space: SPACE_2 }) {
              SectionTitle({ text: this.store.t('remote.cadence') })
              SegmentedTabs({
                options: ['auto', 'smooth', 'balanced', 'low'],
                labels: this.cadenceLabels(),
                selected: this.store.remote.cadenceTier,
                compactMode: true,
                onPick: (value: string) => {
                  this.store.setRemoteCadence(value);
                },
              })
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)

            // Special action & help.
            Row({ space: SPACE_2 }) {
              if (this.gate().key) {
                InlineButton({
                  label: this.store.t('remote.keyCtrlAltDel'),
                  kind: 'secondary',
                  onTap: () => {
                    this.moreOpen = false;
                    this.store.remoteSpecialKey('ctrl-alt-del');
                  },
                })
              }
              if (this.useRail() && this.gate().pointer) {
                InlineButton({
                  label: this.store.t('remote.rightClick'),
                  kind: 'secondary',
                  onTap: () => {
                    this.moreOpen = false;
                    if (this.relativePointerReady()) this.store.remoteClick(BUTTON_RIGHT);
                  },
                })
              }
            }
            .width('100%')
            Text(this.store.t(this.store.remote.controlling ? 'remote.gestureHintControl' : 'remote.gestureHintView'))
              .fontSize(FONT_SUBHEAD)
              .fontColor($r('app.color.om_ink_secondary'))
              .width('100%')

            // Switch target if multiple computers are reachable.
            if (this.store.remoteTargets().length > 1) {
              Column({ space: SPACE_2 }) {
                SectionTitle({ text: this.store.t('remote.selectTarget') })
                Flex({ wrap: FlexWrap.Wrap }) {
                  ForEach(this.store.remoteTargets(), (device: DeviceRecord) => {
                    Column() {
                      InlineButton({
                        label: deviceDisplayName(device),
                        kind: this.store.remote.targetId === device.id ? 'primary' : 'secondary',
                        onTap: () => {
                          this.moreOpen = false;
                          if (this.store.remote.targetId !== device.id) {
                            this.store.openRemoteForDevice(device.id);
                          }
                        },
                      })
                    }
                    .margin({ right: SPACE_2, bottom: SPACE_2 })
                  }, (device: DeviceRecord) => device.id)
                }
                .width('100%')
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
            }

            if (this.store.remote.passwordSaved) {
              InlineButton({
                label: this.store.t('remote.forgetPassword'),
                kind: 'secondary',
                onTap: () => { this.store.forgetRemotePassword(); },
              })
            }
            Disclosure({
              label: this.store.t('remote.diagnostics'), expanded: this.diagnosticsOpen,
              onToggle: () => { this.diagnosticsOpen = !this.diagnosticsOpen; },
            })
            if (this.diagnosticsOpen) {
              Flex({ wrap: FlexWrap.Wrap }) {
                Column() {
                  StatusPill({
                    text: this.store.t('remote.requestedCadence', { 'rate': this.store.remote.requestedRate.toString() }),
                    tone: 'info',
                  })
                }
                .margin({ right: SPACE_2, bottom: SPACE_2 })
                if (this.store.remote.achievedFps !== null) {
                  Column() {
                    StatusPill({
                      text: this.store.t('remote.achievedFps', { 'fps': this.store.remote.achievedFps.toString() }),
                      tone: 'ok',
                    })
                  }
                  .margin({ right: SPACE_2, bottom: SPACE_2 })
                }
                if (this.store.remote.frameWidth > 0 && this.store.remote.frameHeight > 0) {
                  Column() {
                    StatusPill({
                      text: this.store.remote.frameWidth.toString() + '×' + this.store.remote.frameHeight.toString(),
                      tone: 'neutral',
                    })
                  }
                  .margin({ right: SPACE_2, bottom: SPACE_2 })
                }
              }
              .width('100%')
              .transition(arrive(-4))
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
        }
        .constraintSize({ maxHeight: Math.min(480, Math.max(80, this.pageHeight - 112)) })
        .scrollBar(BarState.Off)
      }
      .width('100%')
      .constraintSize({ maxWidth: 560 })
      .transition(arrive(14))
      .padding(SPACE_5)
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius({ topLeft: RADIUS_LG + 6, topRight: RADIUS_LG + 6 })
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
    }
    .width('100%')
    .height('100%')
  }

  // Just the spare portrait area. The single full-screen input layer remains
  // above it. This marker reacts on contact and lift, never on move or frame.
  @Builder
  padBackdrop() {
    Column() {
      Column({ space: 5 }) {
        ForEach([0, 1, 2], (row: number) => {
          Row({ space: 5 }) {
            ForEach([0, 1, 2], (col: number) => {
              Circle().width(3).height(3)
                .fill(this.touching ? $r('app.color.om_accent') : $r('app.color.om_ink_tertiary'))
                .opacity(row === 1 || col === 1 ? 1 : 0.54)
            })
          }
        })
      }
      .opacity(this.touching ? 1 : 0.56)
      .scale({ x: this.touching && !this.store.reduceMotion ? 1.2 : 1,
        y: this.touching && !this.store.reduceMotion ? 1.2 : 1 })
      .animation(settle())
    }
    .width('100%')
    .height(this.viewport.viewH - this.touchpadStart(120))
    .position({ x: 0, y: this.touchpadStart(120) })
    .justifyContent(FlexAlign.Center)
    .linearGradient({ angle: 180, colors: [
      [$r('app.color.om_surface_subtle'), 0], [$r('app.color.om_surface_canvas'), 1],
    ] })
    .hitTestBehavior(HitTestMode.None)
    .transition(arrive(3))
  }

  build() {
    Stack({ alignContent: Alignment.TopStart }) {
      Column() {
        if (!this.useRail() && !this.keyboardOpen) {
          this.topBar()
        }

        Row() {
          // Fixed single viewport: never scrolls away; captures full-screen relative touchpad,
          // pinch-zoom/pan, native tablet mouse/wheel and physical keyboard input.
          Stack({ alignContent: Alignment.TopStart }) {
            if (this.store.remote.sessionState === 'connected' && !this.keyboardOpen && !this.useRail() &&
              this.viewport.viewH > this.viewport.viewW && this.touchpadStart(120) > 0) {
              this.padBackdrop()
            }
            if (this.sessionActive()) {
              // Keep the native surface at Fit size. Changing zoom only transforms
              // the existing layer instead of relaying out a multi-screen window.
              XComponent({ type: XComponentType.SURFACE, controller: this.surface })
                .width(this.frameLayout.contentW > 0 ? this.viewport.frameW * fitScale(this.viewport) : '100%')
                .height(this.frameLayout.contentH > 0 ? this.viewport.frameH * fitScale(this.viewport) : '100%')
                .scale({ x: this.viewport.zoom, y: this.viewport.zoom, centerX: 0, centerY: 0 })
                .position({ x: this.frameLayout.offsetX, y: this.frameLayout.offsetY })
                .onAppear(() => {
                  this.startSurface();
                })
                .onDisAppear(() => {
                  this.surface.stop();
                })
            }

            // A server may omit the cursor image. Show the acknowledged hotspot only.
            if (this.store.remote.controlling && this.store.remote.pointerX >= 0 && this.store.remote.pointerY >= 0) {
              Stack() {
                Circle()
                  .width(28)
                  .height(28)
                  .fill(Color.Transparent)
                  .stroke($r('app.color.om_accent'))
                  .strokeWidth(2)
                  .opacity(0.7)
                Circle()
                  .width(5)
                  .height(5)
                  .fill($r('app.color.om_accent'))
                  .stroke(Color.White)
                  .strokeWidth(1)
              }
              .position(this.cursorPosition())
              .hitTestBehavior(HitTestMode.None)
            }

            // Local controls sit above the input surface. A tap that dismisses a hint
            // or moves the scroll handle must never bubble into a remote click.
            if (this.store.remote.sessionState === 'connected') {
              Column()
                .width('100%')
                .height('100%')
                .id('remote_viewport')
                .focusable(true)
                .onTouch((event: TouchEvent) => this.handleTouch(event))
                .onMouse((event: MouseEvent) => this.handleMouse(event))
                .onAxisEvent((event: AxisEvent) => this.handleAxis(event))
                .onKeyEvent((event: KeyEvent) => this.handleKeyEvent(event))
            } else {
              Scroll() {
                this.stateOverlay()
              }
              .width('100%')
              .height('100%')
            }

            // Keep first-use hints in the touchpad space, off the desktop.
            Column({ space: SPACE_2 }) {
              if (this.store.remote.noticeKey.length > 0 &&
                this.store.remote.noticeKey !== 'remote.connecting' && this.store.remote.noticeKey !== 'remote.reconnecting') {
                NoticeBar({ text: this.store.t(this.store.remote.noticeKey, { 'name': this.selectedTargetName() }), tone: 'info' })
              }
              if (this.store.remote.sessionState === 'connected' && this.store.remote.gestureHintVisible &&
                !this.useRail() && !this.isZoomed() && !this.keyboardOpen && this.touchpadStart(120) > 0) {
                Row({ space: SPACE_2 }) {
                  Text(this.store.t(this.store.remote.controlling ? 'remote.gestureHintControl' : 'remote.gestureHintView'))
                    .fontSize(FONT_CAPTION)
                    .fontColor($r('app.color.om_ink_primary'))
                    .layoutWeight(1)
                  InlineButton({
                    label: this.store.t('common.done'),
                    kind: 'secondary',
                    onTap: () => {
                      this.store.dismissRemoteGestureHint();
                      this.focusViewport();
                    },
                  })
                }
                .width('100%')
                .padding({ left: SPACE_3, right: SPACE_3, top: SPACE_2, bottom: SPACE_2 })
                .backgroundColor($r('app.color.om_surface_card'))
                .borderRadius(surfaceRadius(RADIUS_MD))
                .border({ width: 1, color: $r('app.color.om_border_subtle') })
                .opacity(0.94)
                .transition(arrive(4))
              }
            }
            .width('100%')
            .padding({ left: SPACE_3, right: SPACE_3, top: this.touchpadStart(120) + SPACE_2 })
            .hitTestBehavior(HitTestMode.None)

            // One-hand vertical scroll handle on right edge while controlling.
            if (this.store.remote.sessionState === 'connected' && this.store.remote.controlling &&
              !this.useRail() && !this.keyboardOpen) {
              Column() {
                this.scrollHandle(false)
              }
              .width('100%')
              .height('100%')
              .padding({ right: SPACE_2, top: this.touchpadStart(176) })
              .justifyContent(FlexAlign.Center)
              .alignItems(HorizontalAlign.End)
              .hitTestBehavior(HitTestMode.None)
            }
          }
          .height('100%')
          .layoutWeight(1)
          .backgroundColor(this.store.remote.sessionState !== 'connected' ? $r('app.color.om_surface_subtle') :
            this.viewport.viewH > this.viewport.viewW && !this.keyboardOpen ? $r('app.color.om_surface_canvas') : Color.Black)
          .clip(true)
          .onAreaChange((_oldVal: Area, newVal: Area) => {
            const w = Number(newVal.width);
            const h = Number(newVal.height);
            if (w > 0 && h > 0 && (w !== this.viewport.viewW || h !== this.viewport.viewH)) {
              this.resize(w, h);
            }
          })

          if (this.useRail() && !this.keyboardOpen) {
            this.sideRail()
          }
        }
        .width('100%')
        .layoutWeight(1)

        if (this.keyboardOpen && this.store.remote.controlling) {
          this.imeDock()
        } else if (this.store.remote.sessionState === 'connected' && !this.useRail() &&
          (this.store.remote.controlling || this.canScale())) {
          this.bottomBar()
        }
      }
      .width('100%')
      .height('100%')
      .backgroundColor($r('app.color.om_surface_canvas'))

      if (this.moreOpen) {
        this.moreSheet()
      }
    }
    .width('100%')
    .height('100%')
    .onAreaChange((_old: Area, area: Area) => {
      this.pageWidth = Number(area.width);
      this.pageHeight = Number(area.height);
      if (this.pageWidth > this.pageHeight && this.pageHeight > 0) {
        this.confirmLandscape?.(true);
      }
    })
  }
}
