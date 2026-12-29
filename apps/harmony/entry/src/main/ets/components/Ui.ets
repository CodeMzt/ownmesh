// SPDX-License-Identifier: GPL-3.0-or-later
// Shared leaf UI primitives styled with generated OwnMesh design tokens
// (contracts/design/tokens.json -> resources/*/element/color.json + theme/Tokens.ts).

import { arrive, settle } from './Motion';
import { appStore, AppStore } from '../services/AppStore';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_SM, RADIUS_MD, RADIUS_LG, RADIUS_PILL, FONT_CAPTION, FONT_SUBHEAD,
  FONT_BODY, FONT_HEADLINE, FONT_TITLE3, FONT_MONO, PRIMARY_BUTTON_HEIGHT, FONT_FAMILY_MONO, FONT_CALLOUT, BREAKPOINT_MEDIUM,
} from '../theme/Tokens';

const FONT_CALLOUT_SIZE: number = FONT_CALLOUT;

// A short landscape window has room beside the content, not above and below it.
export function useNavigationRail(width: number, height: number): boolean {
  return width >= BREAKPOINT_MEDIUM || (width >= 520 && height > 0 && height < 440);
}

// Keep all color and corner changes in place so switching the theme preserves focus and drafts.
export function surfaceRadius(size: number = RADIUS_MD): number {
  return appStore.focusTheme() ? Math.min(12, size) : 2;
}

export function displayFamily(): string {
  return appStore.focusTheme() ? 'HarmonyOS Sans' : 'serif';
}

@ComponentV2
export struct StatusPill {
  @Param text: string = '';
  @Param tone: string = 'neutral';

  private textColor(): ResourceColor {
    if (this.tone === 'ok') {
      return $r('app.color.om_status_ok');
    }
    if (this.tone === 'warn') {
      return $r('app.color.om_status_warn');
    }
    if (this.tone === 'danger') {
      return $r('app.color.om_status_danger');
    }
    if (this.tone === 'info') {
      return $r('app.color.om_status_info');
    }
    return $r('app.color.om_ink_secondary');
  }

  private bgColor(): ResourceColor {
    if (this.tone === 'ok') {
      return $r('app.color.om_status_ok_soft');
    }
    if (this.tone === 'warn') {
      return $r('app.color.om_status_warn_soft');
    }
    if (this.tone === 'danger') {
      return $r('app.color.om_status_danger_soft');
    }
    if (this.tone === 'info') {
      return $r('app.color.om_status_info_soft');
    }
    return $r('app.color.om_surface_subtle');
  }

  private dotColor(): ResourceColor {
    if (this.tone === 'ok') {
      return $r('app.color.om_status_ok_dot');
    }
    if (this.tone === 'warn') {
      return $r('app.color.om_status_warn');
    }
    if (this.tone === 'danger') {
      return $r('app.color.om_status_danger');
    }
    if (this.tone === 'info') {
      return $r('app.color.om_status_info');
    }
    return $r('app.color.om_ink_tertiary');
  }

  build() {
    Row({ space: 6 }) {
      Row().width(6).height(6).backgroundColor(this.dotColor()).borderRadius(3).animation(settle())
      Text(this.text)
        .fontSize(FONT_CAPTION)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.textColor())
        .animation(settle())
    }
    .padding({ left: 8, right: 10, top: 4, bottom: 4 })
    .backgroundColor(this.bgColor())
    .animation(settle())
    .borderRadius(surfaceRadius())
    .alignItems(VerticalAlign.Center)
  }
}

@ComponentV2
export struct NoticeBar {
  @Param text: string = '';
  @Param tone: string = 'info';

  private bg(): ResourceColor {
    if (this.tone === 'warn') {
      return $r('app.color.om_status_warn_soft');
    }
    if (this.tone === 'danger') {
      return $r('app.color.om_status_danger_soft');
    }
    if (this.tone === 'ok') {
      return $r('app.color.om_status_ok_soft');
    }
    return $r('app.color.om_status_info_soft');
  }

  private fg(): ResourceColor {
    if (this.tone === 'warn') {
      return $r('app.color.om_status_warn');
    }
    if (this.tone === 'danger') {
      return $r('app.color.om_status_danger');
    }
    if (this.tone === 'ok') {
      return $r('app.color.om_status_ok');
    }
    return $r('app.color.om_status_info');
  }

  build() {
    Text(this.text)
      .fontSize(FONT_CALLOUT_SIZE)
      .fontColor(this.fg())
      .lineHeight(20)
      .width('100%')
      .padding({ left: 12, right: 12, top: 10, bottom: 10 })
      .backgroundColor(this.bg())
      .borderRadius(surfaceRadius())
      .transition(arrive(3))
  }
}

@ComponentV2
export struct OmButton {
  @Param label: string = '';
  @Param kind: string = 'primary';
  @Param active: boolean = true;
  @Local pressed: boolean = false;
  @Param busy: boolean = false;
  @Event onTap: () => void = () => {};

  private bg(): ResourceColor {
    if (this.kind === 'primary') {
      return $r('app.color.om_accent');
    }
    if (this.kind === 'secondary') {
      return $r('app.color.om_surface_subtle');
    }
    if (this.kind === 'danger') {
      return $r('app.color.om_status_danger_soft');
    }
    return Color.Transparent;
  }

  private fg(): ResourceColor {
    if (this.kind === 'primary') {
      return $r('app.color.om_ink_onaccent');
    }
    if (this.kind === 'danger') {
      return $r('app.color.om_status_danger');
    }
    if (this.kind === 'ghost') {
      return $r('app.color.om_accent');
    }
    return $r('app.color.om_ink_primary');
  }

  build() {
    Button({ type: ButtonType.Normal }) {
      Text(this.label)
        .fontSize(FONT_BODY)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.fg())
        .translate({ y: this.pressed && !appStore.reduceMotion ? 1 : 0 })
        .animation(settle())
    }
    .width('100%')
    .height(PRIMARY_BUTTON_HEIGHT)
    .backgroundColor(this.bg())
    .borderRadius(surfaceRadius())
    .enabled(this.active && !this.busy)
    .opacity(this.active && !this.busy ? 1 : 0.45)
    .scale({ x: this.pressed && !appStore.reduceMotion ? 0.98 : 1, y: this.pressed && !appStore.reduceMotion ? 0.96 : 1 })
    .animation(settle())
    .onTouch((event: TouchEvent) => {
      if (event.type !== TouchType.Move) this.pressed = event.type === TouchType.Down;
    })
    .onClick(() => {
      if (this.active && !this.busy) {
        this.onTap();
      }
    })
  }
}

@ComponentV2
export struct InlineButton {
  @Param label: string = '';
  @Param kind: string = 'secondary';
  @Param active: boolean = true;
  @Local pressed: boolean = false;
  @Event onTap: () => void = () => {};

  private bg(): ResourceColor {
    if (this.kind === 'primary') {
      return $r('app.color.om_accent');
    }
    if (this.kind === 'danger') {
      return $r('app.color.om_status_danger_soft');
    }
    if (this.kind === 'ghost') {
      return Color.Transparent;
    }
    return $r('app.color.om_surface_subtle');
  }

  private fg(): ResourceColor {
    if (this.kind === 'primary') {
      return $r('app.color.om_ink_onaccent');
    }
    if (this.kind === 'danger') {
      return $r('app.color.om_status_danger');
    }
    if (this.kind === 'ghost') {
      return $r('app.color.om_accent');
    }
    return $r('app.color.om_ink_primary');
  }

  build() {
    Button({ type: ButtonType.Normal }) {
      Text(this.label)
        .fontSize(FONT_SUBHEAD)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.fg())
        .translate({ y: this.pressed && !appStore.reduceMotion ? 1 : 0 })
        .animation(settle())
    }
    .height(44)
    .padding({ left: 12, right: 12 })
    .backgroundColor(this.bg())
    .borderRadius(surfaceRadius())
    .enabled(this.active)
    .opacity(this.active ? 1 : 0.45)
    .scale({ x: this.pressed && !appStore.reduceMotion ? 0.98 : 1, y: this.pressed && !appStore.reduceMotion ? 0.96 : 1 })
    .animation(settle())
    .onTouch((event: TouchEvent) => {
      if (event.type !== TouchType.Move) this.pressed = event.type === TouchType.Down;
    })
    .onClick(() => {
      if (this.active) {
        this.onTap();
      }
    })
  }
}

@ComponentV2
export struct Disclosure {
  @Param label: string = '';
  @Param expanded: boolean = false;
  @Event onToggle: () => void = () => {};

  build() {
    Button({ type: ButtonType.Normal }) {
      Row({ space: SPACE_2 }) {
        Text(this.label)
          .fontSize(FONT_BODY)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.expanded ? $r('app.color.om_accent') : $r('app.color.om_ink_primary'))
          .animation(settle())
          .layoutWeight(1)
        Text('›')
          .fontSize(FONT_HEADLINE)
          .fontColor($r('app.color.om_ink_secondary'))
          .rotate({ angle: this.expanded ? 90 : 0 })
          .animation(settle())
      }.width('100%')
    }
    .width('100%')
    .constraintSize({ minHeight: 44 })
    .padding({ left: SPACE_3, right: SPACE_3 })
    .backgroundColor(this.expanded ? $r('app.color.om_accent_soft') : $r('app.color.om_surface_subtle'))
    .borderRadius(surfaceRadius())
    .animation(settle())
    .accessibilityText(this.label + ' · ' + appStore.t(this.expanded ? 'common.collapse' : 'common.expand'))
    .onClick(() => { this.onToggle(); })
  }
}

@ComponentV2
export struct SegmentedTabs {
  @Param options: string[] = [];
  @Param labels: string[] = [];
  @Param selected: string = '';
  @Param compactMode: boolean = false;
  @Event onPick: (value: string) => void = (value: string) => {};

  build() {
    Stack({ alignContent: Alignment.BottomStart }) {
      Row() {
        ForEach(this.options, (item: string, index: number) => {
          Text(index < this.labels.length ? this.labels[index] : item)
            .fontSize(this.compactMode ? FONT_CAPTION : FONT_SUBHEAD)
            .fontWeight(this.selected === item ? FontWeight.Medium : FontWeight.Regular)
            .fontColor(this.selected === item ? $r('app.color.om_accent') : $r('app.color.om_ink_secondary'))
            .textAlign(TextAlign.Center)
            .padding({ left: 6, right: 6, top: 7, bottom: 7 })
            .constraintSize({ minHeight: 40 })
            .layoutWeight(1)
            .backgroundColor(this.selected === item ? $r('app.color.om_accent_soft') : Color.Transparent)
            .borderRadius(surfaceRadius())
            .animation(settle())
            .accessibilitySelected(this.selected === item)
            .onClick(() => {
              this.onPick(item);
            })
        }, (item: string) => item)
      }
      .width('100%')
      if (this.options.indexOf(this.selected) >= 0) {
        Row()
          .width((100 / this.options.length).toString() + '%')
          .height(2)
          .borderRadius(1)
          .backgroundColor($r('app.color.om_accent'))
          .translate({ x: (100 * this.options.indexOf(this.selected)).toString() + '%' })
          .animation(settle())
          .hitTestBehavior(HitTestMode.None)
      }
    }
    .width('100%')
    .padding(3)
    .backgroundColor($r('app.color.om_surface_subtle'))
    .borderRadius(surfaceRadius())
  }
}

// Manual refresh should acknowledge the tap and ignore repeats until it settles.
// Periodic background polls should never make the button flicker.
@ComponentV2
export struct RefreshDevices {
  @Param store: AppStore = appStore;
  @Param retry: boolean = false;
  @Local pending: boolean = false;

  private async refresh(): Promise<void> {
    if (this.pending) return;
    this.pending = true;
    try {
      await this.store.refreshAll();
    } finally {
      this.pending = false;
    }
  }

  build() {
    InlineButton({
      label: this.store.t(this.pending ? 'common.working' : this.retry ? 'common.retry' : 'common.refresh'),
      kind: this.retry ? 'secondary' : 'ghost',
      active: !this.pending,
      onTap: () => { this.refresh(); },
    })
  }
}

// A failed read and an empty list need different actions, on every route.
@ComponentV2
export struct DeviceListStatus {
  @Param store: AppStore = appStore;

  build() {
    Row({ space: SPACE_3 }) {
      if (!this.store.devicesStale && !this.store.reduceMotion) {
        LoadingProgress().width(18).height(18).color($r('app.color.om_accent'))
      }
      Text(this.store.t(this.store.devicesStale ? 'overview.loadFailed' : 'overview.loadingComputers'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .layoutWeight(1)
      if (this.store.devicesStale) {
        RefreshDevices({ store: this.store, retry: true })
      }
    }
    .width('100%')
    .constraintSize({ minHeight: 60 })
    .transition(arrive(3))
  }
}

@ComponentV2
export struct InfoRow {
  @Param label: string = '';
  @Param value: string = '';
  @Param mono: boolean = false;

  build() {
    Row({ space: 12 }) {
      Text(this.label)
        .fontSize(FONT_SUBHEAD)
        .fontColor($r('app.color.om_ink_secondary'))
        .layoutWeight(2)
      Text(this.value.length > 0 ? this.value : '—')
        .fontSize(FONT_CALLOUT_SIZE)
        .fontColor($r('app.color.om_ink_primary'))
        .fontFamily(this.mono ? FONT_FAMILY_MONO : 'HarmonyOS Sans')
        .textAlign(TextAlign.End)
        .layoutWeight(3)
    }
    .width('100%')
    .alignItems(VerticalAlign.Top)
  }
}

@ComponentV2
export struct SectionTitle {
  @Param text: string = '';

  build() {
    Text(this.text)
      .fontSize(FONT_SUBHEAD)
      .fontWeight(FontWeight.Medium)
      .fontColor($r('app.color.om_ink_secondary'))
      .width('100%')
  }
}

@ComponentV2
export struct BigTitle {
  @Param title: string = '';
  @Param subtitle: string = '';

  build() {
    Column({ space: SPACE_2 }) {
      Text(this.title)
        .fontFamily(displayFamily())
        .fontSize(28)
        .fontWeight(appStore.focusTheme() ? FontWeight.Bold : FontWeight.Medium)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      if (this.subtitle.length > 0) {
        Text(this.subtitle)
          .fontSize(FONT_CALLOUT_SIZE)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }
}

// Card container using a builder slot: content is supplied by the caller.
@ComponentV2
export struct Card {
  @BuilderParam content: () => void = this.emptyContent;

  @Builder
  emptyContent() {
  }

  build() {
    Column({ space: 12 }) {
      this.content()
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }
}

@ComponentV2
export struct PillButtonRow {
  @Param labels: string[] = [];
  @Event onPick: (index: number) => void = (index: number) => {};

  build() {
    Row({ space: SPACE_3 }) {
      ForEach(this.labels, (label: string, index: number) => {
        InlineButton({
          label: label,
          onTap: () => {
            this.onPick(index);
          },
        })
      }, (label: string, index: number) => label + index.toString())
    }
    .width('100%')
  }
}

export const UI_FONT_MONO: number = FONT_MONO;
export const UI_SPACE_4: number = SPACE_4;
export const UI_RADIUS_SM: number = RADIUS_SM;
export const UI_RADIUS_LG: number = RADIUS_LG;
export const UI_FONT_HEADLINE: number = FONT_HEADLINE;
export const UI_FONT_TITLE3: number = FONT_TITLE3;
