// SPDX-License-Identifier: GPL-3.0-or-later
// Remote desktop: target selection from signed-inventory grants, explicit
// view-only vs controlling ownership, request-paced cadence presets (Smooth 60 /
// Balanced 30 / Low 15 requested updates per second, achieved FPS measured
// separately and shown as not measured until frames arrive), touchpad gestures
// (single-finger move, tap click, two-finger scroll), special keys, clipboard
// gated by control+clipboard grant, and the honest RFB surface placeholder.
// The Go remote-go engine is NOT linked in this build: the surface stays a
// placeholder and no frames/input are claimed.

import { appStore, AppStore } from '../services/AppStore';
import { getNativeBridge } from '../services/NativeBridge';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_SM, RADIUS_PILL, FONT_TITLE2, FONT_HEADLINE,
  FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_MONO, FONT_FAMILY_MONO, FIELD_HEIGHT, PRIMARY_BUTTON_HEIGHT,
  CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE, BREAKPOINT_EXPANDED, BREAKPOINT_MEDIUM, LIST_ROW_MIN_HEIGHT,
} from '../theme/Tokens';
import { canControlRemote, canViewRemote, effectiveClipboard, InputPermissions } from '../core/grants';
import { remoteErrorSpec } from '../core/remote';
import { RemoteSurface } from '../pages/RemoteSurface';

@ComponentV2
export struct RemotePage {
  @Param store: AppStore = appStore;
  @Local touchCount: number = 0;
  @Local lastX: number = 0;
  @Local lastY: number = 0;
  @Local lastTwoY: number = -1;
  @Local touchStartMs: number = 0;
  @Local touchStartX: number = 0;
  @Local touchStartY: number = 0;
  @Local touchMoved: boolean = false;
  private surface: RemoteSurface = new RemoteSurface();

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private isWide(): boolean {
    return this.store.widthVp >= BREAKPOINT_EXPANDED;
  }

  private target(): DeviceRecord | null {
    return this.store.remoteTarget();
  }

  private grantRemote(): string {
    const t = this.target();
    return t !== null ? t.access.remote : 'deny';
  }

  private canControl(): boolean {
    const t = this.target();
    return t !== null && canControlRemote(t.access);
  }

  private clipboardGranted(): boolean {
    const t = this.target();
    return t !== null && effectiveClipboard(t.access);
  }

  private stateLabelKey(): string {
    const s = this.store.remote.sessionState;
    if (s === 'connecting') {
      return 'remote.stateConnecting';
    }
    if (s === 'authenticating') {
      return 'remote.stateAuthenticating';
    }
    if (s === 'connected') {
      return 'remote.stateConnected';
    }
    if (s === 'error') {
      return 'remote.stateError';
    }
    return 'remote.stateIdle';
  }

  private stateTone(): string {
    const s = this.store.remote.sessionState;
    if (s === 'connected') {
      return 'ok';
    }
    if (s === 'connecting' || s === 'authenticating') {
      return 'warn';
    }
    if (s === 'error') {
      return 'danger';
    }
    return 'neutral';
  }

  private ownershipLabelKey(): string {
    return this.store.remote.controlling ? 'remote.controlling' : 'remote.viewOnly';
  }

  private ownershipTone(): string {
    return this.store.remote.controlling ? 'ok' : 'info';
  }

  private cadenceLabels(): string[] {
    return [this.store.t('remote.cadenceAuto'), this.store.t('remote.cadenceSmooth'),
      this.store.t('remote.cadenceBalanced'), this.store.t('remote.cadenceLow')];
  }

  private requestedText(): string {
    return this.store.t('remote.requestedCadence', { 'rate': this.store.remote.requestedRate.toString() });
  }

  private achievedText(): string {
    const fps = this.store.remote.achievedFps;
    if (fps === null) {
      return this.store.t('remote.achievedUnknown');
    }
    return this.store.t('remote.achievedFps', { 'fps': fps.toString() });
  }

  private gate(): InputPermissions {
    return this.store.remoteInputGate();
  }

  private touchpadEnabled(): boolean {
    return this.store.remote.sessionState === 'connected' && this.store.remote.controlling;
  }

  private errorText(): string {
    return this.store.remote.errorKey.length > 0 ? this.store.t(this.store.remote.errorKey) : '';
  }

  private errorTitle(): string {
    if (this.store.remote.errorCode === 'engine_not_linked') {
      return this.store.t('remote.engineNotLinked');
    }
    return this.store.t('remote.errorTitle');
  }

  private surfaceStatusKey(): string {
    const s = this.store.remote.sessionState;
    if (s === 'connecting' || s === 'authenticating') {
      return 'remote.waitingFrame';
    }
    if (s === 'connected') {
      return 'remote.connected';
    }
    if (s === 'error') {
      return this.store.remote.errorKey.length > 0 ? this.store.remote.errorKey : 'remote.errorTitle';
    }
    return 'remote.waitingTitle';
  }

  private targetSubtitle(device: DeviceRecord): string {
    const parts: string[] = [];
    parts.push(device.online ? this.store.t('devices.statusOnline') : this.store.t('devices.statusOffline'));
    parts.push(this.store.t('permissions.remoteDesktop') + ': ' + (device.access.remote === 'control' ? this.store.t('permissions.canControl') :
      (device.access.remote === 'view' ? this.store.t('permissions.viewOnly') : this.store.t('permissions.deny'))));
    return parts.join(' · ');
  }

  private selectedTargetName(): string {
    const t = this.target();
    return t !== null ? deviceDisplayName(t) : '';
  }

  private selectedTargetSubtitle(): string {
    const t = this.target();
    return t !== null ? this.targetSubtitle(t) : '';
  }

  private canConnect(): boolean {
    const t = this.target();
    return t !== null && canViewRemote(t.access);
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

  private onTouchpad(event: TouchEvent): void {
    const touches: TouchObject[] = event.touches;
    const count: number = touches.length;
    if (event.type === TouchType.Down) {
      this.touchCount = count;
      this.touchMoved = false;
      this.touchStartMs = Date.now();
      if (count > 0) {
        this.lastX = touches[0].x;
        this.lastY = touches[0].y;
        this.touchStartX = touches[0].x;
        this.touchStartY = touches[0].y;
      }
      this.lastTwoY = count >= 2 ? (touches[0].y + touches[1].y) / 2 : -1;
      return;
    }
    if (event.type === TouchType.Move) {
      if (count === 1 && this.touchCount === 1) {
        const dx = touches[0].x - this.lastX;
        const dy = touches[0].y - this.lastY;
        if (Math.abs(dx) + Math.abs(dy) >= 1) {
          this.touchMoved = true;
          // One-finger drag moves the remote pointer.
          this.store.remoteTouchMove(dx * 1.6, dy * 1.6);
        }
        this.lastX = touches[0].x;
        this.lastY = touches[0].y;
      } else if (count >= 2) {
        const avgY = (touches[0].y + touches[1].y) / 2;
        if (this.lastTwoY >= 0) {
          const dy = avgY - this.lastTwoY;
          if (Math.abs(dy) >= 1) {
            this.touchMoved = true;
            // Two-finger vertical drag scrolls the remote viewport.
            this.store.remoteTouchScroll(dy);
          }
        }
        this.lastTwoY = avgY;
        this.touchMoved = true;
      }
      this.touchCount = count;
      return;
    }
    if (event.type === TouchType.Up || event.type === TouchType.Cancel) {
      if (count === 0) {
        const duration = Date.now() - this.touchStartMs;
        const distance = Math.abs(this.lastX - this.touchStartX) + Math.abs(this.lastY - this.touchStartY);
        if (event.type === TouchType.Up && !this.touchMoved && duration < 300 && distance < 8) {
          // Single tap clicks the left button.
          this.store.remoteTouchTap();
        }
        this.touchCount = 0;
        this.lastTwoY = -1;
      }
      return;
    }
  }

  @Builder
  targetPicker() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('remote.selectTarget') })
      if (this.store.remoteTargets().length === 0) {
        Column({ space: SPACE_2 }) {
          Text(this.store.t('remote.noTargetsTitle'))
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t('remote.noTargetsBody'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .width('100%')
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_status_info_soft'))
        .borderRadius(RADIUS_MD)
      } else {
        Column({ space: SPACE_2 }) {
          ForEach(this.store.remoteTargets(), (device: DeviceRecord) => {
            Row({ space: SPACE_3 }) {
              Row()
                .width(8)
                .height(8)
                .backgroundColor(device.online ? $r('app.color.om_status_ok_dot') : $r('app.color.om_ink_tertiary'))
                .borderRadius(4)
              Column({ space: 2 }) {
                Text(deviceDisplayName(device))
                  .fontSize(FONT_HEADLINE)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.om_ink_primary'))
                  .width('100%')
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                Text(this.targetSubtitle(device))
                  .fontSize(FONT_CAPTION)
                  .fontColor($r('app.color.om_ink_tertiary'))
                  .width('100%')
              }
              .layoutWeight(1)
              .alignItems(HorizontalAlign.Start)
              if (this.store.remote.targetId === device.id) {
                StatusPill({ text: this.store.t('common.you'), tone: 'info' })
              }
            }
            .width('100%')
            .constraintSize({ minHeight: LIST_ROW_MIN_HEIGHT })
            .padding({ left: SPACE_4, right: SPACE_4, top: SPACE_3, bottom: SPACE_3 })
            .backgroundColor(this.store.remote.targetId === device.id ? $r('app.color.om_accent_soft') : $r('app.color.om_surface_card'))
            .borderRadius(RADIUS_MD)
            .border({
              width: 1,
              color: this.store.remote.targetId === device.id ? $r('app.color.om_accent') : $r('app.color.om_border_subtle'),
            })
            .onClick(() => {
              this.store.selectRemoteTarget(device.id);
            })
          }, (device: DeviceRecord) => device.id)
        }
        .width('100%')
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  surfaceSection() {
    Column({ space: SPACE_3 }) {
      // RFB surface: real XComponent bound to the native pull-model presenter
      // when a session is linked; otherwise the labelled placeholder remains.
      Stack({ alignContent: Alignment.Center }) {
        if (this.sessionActive()) {
          XComponent({ type: XComponentType.SURFACE, controller: this.surface })
            .width('100%')
            .height('100%')
            .onAppear(() => {
              this.startSurface();
            })
            .onDisAppear(() => {
              this.surface.stop();
            })
        }
        if (!this.sessionActive() || this.store.remote.sessionState !== 'connected') {
          Column({ space: SPACE_3 }) {
            if (this.store.remote.sessionState === 'connecting' || this.store.remote.sessionState === 'authenticating') {
              LoadingProgress().width(36).height(36).color($r('app.color.om_status_info'))
            }
            Text(this.store.t(this.store.remote.errorCode === 'engine_not_linked' ? 'remote.engineNotLinked' : 'remote.surfaceTitle'))
              .fontSize(FONT_HEADLINE)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
              .textAlign(TextAlign.Center)
            if (this.store.remote.sessionState === 'error') {
              Text(this.store.t('remote.errorTitle'))
                .fontSize(FONT_CALLOUT)
                .fontColor($r('app.color.om_status_danger'))
                .textAlign(TextAlign.Center)
              Text(this.store.t(this.store.remote.errorKey.length > 0 ? this.store.remote.errorKey : 'errors.unknown'))
                .fontSize(FONT_CAPTION)
                .fontColor($r('app.color.om_ink_secondary'))
                .lineHeight(18)
                .textAlign(TextAlign.Center)
                .padding({ left: SPACE_4, right: SPACE_4 })
            } else {
              Text(this.store.t(this.surfaceStatusKey()))
                .fontSize(FONT_CALLOUT)
                .fontColor($r('app.color.om_ink_secondary'))
                .textAlign(TextAlign.Center)
            }
            Text(this.store.t('remote.placeholderBody'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .textAlign(TextAlign.Center)
              .padding({ left: SPACE_4, right: SPACE_4 })
            Row({ space: SPACE_2 }) {
              StatusPill({ text: this.store.t(this.ownershipLabelKey()), tone: this.ownershipTone() })
              if (this.target() !== null) {
                StatusPill({ text: this.selectedTargetSubtitle(), tone: 'neutral' })
              }
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Center)
          .padding(SPACE_4)
        }
      }
      .width('100%')
      .height(this.isWide() ? 360 : 260)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(RADIUS_MD)
      .border({ width: 1, color: $r('app.color.om_border_strong') })
      .clip(true)

      if (this.sessionActive() && this.store.remote.sessionState === 'connected') {
        Row({ space: SPACE_2 }) {
          StatusPill({ text: this.store.t(this.ownershipLabelKey()), tone: this.ownershipTone() })
          if (this.target() !== null) {
            StatusPill({ text: this.selectedTargetSubtitle(), tone: 'neutral' })
          }
        }
        .width('100%')
      }

      // Connection chip / HUD row: requested cadence and achieved FPS are separate labels.
      Row({ space: SPACE_2 }) {
        StatusPill({ text: this.store.t(this.stateLabelKey()), tone: this.stateTone() })
        StatusPill({ text: this.requestedText(), tone: 'info' })
        StatusPill({ text: this.achievedText(), tone: this.store.remote.achievedFps === null ? 'neutral' : 'ok' })
      }
      .width('100%')

      Row({ space: SPACE_3 }) {
        if (this.store.remote.sessionState === 'idle' || this.store.remote.sessionState === 'error') {
          InlineButton({
            label: this.store.remote.sessionState === 'error' ? this.store.t('remote.retryConnect') : this.store.t('remote.connect'),
            kind: 'primary',
            active: this.canConnect(),
            onTap: () => {
              this.store.connectRemote();
            },
          })
        } else {
          InlineButton({
            label: this.store.t('remote.endSession'),
            kind: 'danger',
            onTap: () => {
              this.store.endRemoteSession();
            },
          })
        }
        if (this.store.remote.sessionState === 'connected' || this.store.remote.controlling) {
          InlineButton({
            label: this.store.remote.controlling ? this.store.t('remote.releaseControl') : this.store.t('remote.takeControl'),
            kind: this.store.remote.controlling ? 'secondary' : 'primary',
            active: this.store.remote.controlling || this.canControl(),
            onTap: () => {
              if (this.store.remote.controlling) {
                this.store.releaseRemoteControl();
              } else {
                this.store.takeRemoteControl();
              }
            },
          })
        }
      }
      .width('100%')

      if (!this.store.remote.controlling && this.store.remote.sessionState === 'connected') {
        InlineButton({
          label: this.store.t('remote.takeControl'),
          kind: 'primary',
          active: this.canControl(),
          onTap: () => {
            this.store.takeRemoteControl();
          },
        })
      }
      if (!this.canControl() && this.target() !== null) {
        Text(this.store.t(this.grantRemote() === 'view' ? 'remote.grantViewOnly' : 'remote.grantDenied'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      if (this.store.remote.noticeKey.length > 0) {
        NoticeBar({ text: this.store.t(this.store.remote.noticeKey), tone: 'info' })
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  hudSection() {
    Column({ space: SPACE_4 }) {
      // Cadence presets: request pacing only; 1.x never enables Continuous Updates.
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
        Text(this.store.t('remote.achievedNote'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .lineHeight(17)
          .width('100%')
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)

      // Touchpad: one finger moves, tap clicks, two fingers scroll.
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('remote.touchpad') })
        Text(this.store.t(this.touchpadEnabled() ? 'remote.touchpadHint' : 'remote.touchpadDisabled'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
        Column() {
          Text(this.store.t('remote.touchpadHint'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
        }
        .width('100%')
        .height(160)
        .justifyContent(FlexAlign.Center)
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_MD)
        .border({ width: 1, color: $r('app.color.om_border_strong') })
        .opacity(this.touchpadEnabled() ? 1 : 0.6)
        .onTouch((event: TouchEvent) => {
          this.onTouchpad(event);
        })
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)

      // Special keys.
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('remote.keyboard') })
        Flex({ wrap: FlexWrap.Wrap }) {
          ForEach(['esc', 'tab', 'enter', 'backspace', 'ctrl-alt-del'], (name: string) => {
            Column() {
              InlineButton({
                label: this.store.t(name === 'esc' ? 'remote.keyEsc' : (name === 'tab' ? 'remote.keyTab' : (name === 'enter' ? 'remote.keyEnter' :
                  (name === 'backspace' ? 'remote.keyBackspace' : 'remote.keyCtrlAltDel')))),
                kind: 'secondary',
                active: this.gate().key,
                onTap: () => {
                  this.store.remoteSpecialKey(name);
                },
              })
            }
            .margin({ right: SPACE_2, bottom: SPACE_2 })
          }, (name: string) => name)
        }
        .width('100%')
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)

      // Clipboard: explicit actions only, requires control + clipboard grant.
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('remote.clipboard') })
        Row({ space: SPACE_3 }) {
          InlineButton({
            label: this.store.t('remote.clipboardCopy'),
            kind: 'secondary',
            active: this.gate().clipboardReceive,
            onTap: () => {
              this.store.remoteCopyFromRemote();
            },
          })
          InlineButton({
            label: this.store.t('remote.clipboardPaste'),
            kind: 'secondary',
            active: this.gate().clipboardSend,
            onTap: () => {
              this.store.remotePasteToRemote();
            },
          })
        }
        .width('100%')
        Text(this.store.t('remote.clipboardUnavailable'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  passwordSection() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('remote.passwordTitle') })
      Text(this.store.t('remote.passwordHint', { 'host': this.selectedTargetName() }))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .width('100%')
      TextInput({ placeholder: this.store.t('remote.passwordLabel'), text: this.store.remote.passwordDraft })
        .type(InputType.Password)
        .height(FIELD_HEIGHT)
        .width('100%')
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_SM)
        .fontSize(FONT_BODY)
        .fontColor($r('app.color.om_ink_primary'))
        .onChange((value: string) => {
          this.store.remote.passwordDraft = value;
          this.store.remote.passwordError = '';
        })
      if (this.store.remote.passwordError.length > 0) {
        NoticeBar({ text: this.store.t(this.store.remote.passwordError), tone: 'danger' })
      }
      OmButton({
        label: this.store.t('remote.connect'),
        kind: 'primary',
        onTap: () => {
          this.store.submitRemotePassword();
        },
      })
    }
    .width('100%')
    .padding(SPACE_4)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Scroll() {
      Column({ space: SPACE_5 }) {
        BigTitle({ title: this.store.t('remote.title'), subtitle: this.store.t('remote.subtitle') })
        if (getNativeBridge().info().linked) {
          // Linked build: the surface below is real; no not-linked warning.
        } else {
          NoticeBar({ text: this.store.t('remote.engineNotLinkedBody'), tone: 'warn' })
        }
        if (this.store.previewMode) {
          NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
        }
        if (this.isWide()) {
          Row({ space: SPACE_4 }) {
            Column({ space: SPACE_4 }) {
              this.targetPicker()
              this.surfaceSection()
            }
            .layoutWeight(3)
            .alignItems(HorizontalAlign.Start)
            Column({ space: SPACE_4 }) {
              if (this.showPasswordPrompt()) {
                this.passwordSection()
              }
              this.hudSection()
            }
            .layoutWeight(2)
            .padding(SPACE_4)
            .backgroundColor($r('app.color.om_surface_card'))
            .borderRadius(RADIUS_MD)
            .border({ width: 1, color: $r('app.color.om_border_subtle') })
            .alignItems(HorizontalAlign.Start)
          }
          .width('100%')
          .alignItems(VerticalAlign.Top)
        } else {
          this.targetPicker()
          this.surfaceSection()
          if (this.showPasswordPrompt()) {
            this.passwordSection()
          }
          Column() {
            this.hudSection()
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }
      }
      .width('100%')
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_4, bottom: 32 })
      .constraintSize({ maxWidth: 1180 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
  }
}
