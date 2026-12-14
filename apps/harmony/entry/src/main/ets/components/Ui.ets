// SPDX-License-Identifier: GPL-3.0-or-later
// Shared leaf UI primitives styled with generated OwnMesh design tokens
// (contracts/design/tokens.json -> resources/*/element/color.json + theme/Tokens.ts).

import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_SM, RADIUS_MD, RADIUS_LG, RADIUS_PILL, FONT_CAPTION, FONT_SUBHEAD,
  FONT_BODY, FONT_HEADLINE, FONT_TITLE3, FONT_MONO, PRIMARY_BUTTON_HEIGHT, FONT_FAMILY_MONO, FONT_CALLOUT,
} from '../theme/Tokens';

const FONT_CALLOUT_SIZE: number = FONT_CALLOUT;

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
      Row().width(6).height(6).backgroundColor(this.dotColor()).borderRadius(3)
      Text(this.text)
        .fontSize(FONT_CAPTION)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.textColor())
    }
    .padding({ left: 8, right: 10, top: 4, bottom: 4 })
    .backgroundColor(this.bgColor())
    .borderRadius(RADIUS_PILL)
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
      .borderRadius(12)
  }
}

@ComponentV2
export struct OmButton {
  @Param label: string = '';
  @Param kind: string = 'primary';
  @Param active: boolean = true;
  @Param busy: boolean = false;
  @Event onTap: () => void = () => {};

  private bg(): ResourceColor {
    if (this.kind === 'primary') {
      return $r('app.color.om_surface_inverse');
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
      return $r('app.color.om_ink_inverse');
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
    Button({ type: ButtonType.Capsule }) {
      Text(this.label)
        .fontSize(FONT_BODY)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.fg())
    }
    .width('100%')
    .height(PRIMARY_BUTTON_HEIGHT)
    .backgroundColor(this.bg())
    .borderRadius(RADIUS_PILL)
    .enabled(this.active && !this.busy)
    .opacity(this.active && !this.busy ? 1 : 0.45)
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
  @Event onTap: () => void = () => {};

  private bg(): ResourceColor {
    if (this.kind === 'primary') {
      return $r('app.color.om_surface_inverse');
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
      return $r('app.color.om_ink_inverse');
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
    Button({ type: ButtonType.Capsule }) {
      Text(this.label)
        .fontSize(FONT_SUBHEAD)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.fg())
    }
    .height(36)
    .padding({ left: 14, right: 14 })
    .backgroundColor(this.bg())
    .borderRadius(RADIUS_PILL)
    .enabled(this.active)
    .opacity(this.active ? 1 : 0.45)
    .onClick(() => {
      if (this.active) {
        this.onTap();
      }
    })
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
    Row({ space: 4 }) {
      ForEach(this.options, (item: string, index: number) => {
        Text(index < this.labels.length ? this.labels[index] : item)
          .fontSize(this.compactMode ? FONT_CAPTION : FONT_SUBHEAD)
          .fontWeight(this.selected === item ? FontWeight.Medium : FontWeight.Regular)
          .fontColor(this.selected === item ? $r('app.color.om_ink_inverse') : $r('app.color.om_ink_secondary'))
          .textAlign(TextAlign.Center)
          .padding({ left: 10, right: 10, top: 7, bottom: 7 })
          .layoutWeight(1)
          .backgroundColor(this.selected === item ? $r('app.color.om_surface_inverse') : Color.Transparent)
          .borderRadius(RADIUS_PILL)
          .onClick(() => {
            this.onPick(item);
          })
      }, (item: string) => item)
    }
    .width('100%')
    .padding(3)
    .backgroundColor($r('app.color.om_surface_subtle'))
    .borderRadius(RADIUS_PILL)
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
        .fontSize(28)
        .fontWeight(FontWeight.Bold)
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
    .borderRadius(RADIUS_MD)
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
