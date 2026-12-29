// SPDX-License-Identifier: GPL-3.0-or-later
import { AppStore, appStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName, emptyDevice } from '../services/Models';
import { presenceLabelKey, presenceOf } from '../core/devices';
import {
  HomeAction, HomeChoice, anchorY, homeChoice, INDEX_PORTION, NARROW_INDEX_PORTION, ACTION_PORTION, ACTION_HEIGHT,
} from '../core/homeFocus';
import { FONT_CALLOUT, FONT_SUBHEAD, SPACE_3 } from '../theme/Tokens';
import { FocusBeam } from './FocusBeam';
import { arrive, settle } from './Motion';
import { displayFamily, useNavigationRail } from './Ui';

// Only the pressed label moves. The hit area and adjacent actions stay in place.
@ComponentV2
struct ComputerAction {
  @Param label: string = '';
  @Param device: string = '';
  @Param primary: boolean = false;
  @Param active: boolean = true;
  @Param ink: ResourceColor = Color.Transparent;
  @Event open: () => void = () => {};
  @Local pressed: boolean = false;
  @Local x: number = 0.5;
  private w: number = 0;

  private touch(event: TouchEvent): void {
    if (event.type === TouchType.Up || event.type === TouchType.Cancel || event.touches.length !== 1 || !this.active) {
      this.pressed = false;
      return;
    }
    const touch = event.touches[0];
    this.pressed = touch.x >= 0 && touch.x <= this.w && touch.y >= 0 && touch.y < ACTION_HEIGHT;
    if (!appStore.reduceMotion && this.pressed && this.w > 0) this.x = touch.x / this.w;
  }

  build() {
    Button({ type: ButtonType.Normal, stateEffect: false }) {
      Stack({ alignContent: Alignment.BottomStart }) {
        Text(this.label)
          .width('100%')
          .height('100%')
          .textAlign(TextAlign.Center)
          .fontWeight(this.primary ? FontWeight.Medium : FontWeight.Regular)
          .fontSize(FONT_CALLOUT)
          .maxLines(2)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .fontColor(appStore.focusTheme() && this.primary ? $r('app.color.om_ink_onaccent') :
            this.primary ? $r('app.color.om_accent') : $r('app.color.om_ink_primary'))
          .translate({ y: this.pressed && !appStore.reduceMotion ? 1.5 : 0 })
          .animation(settle())
        if (!appStore.focusTheme()) {
          Row()
            .width('100%')
            .height(1)
            .backgroundColor(this.primary ? $r('app.color.om_accent') : $r('app.color.om_border_strong'))
            .margin({ bottom: 4 })
          if (this.pressed && !appStore.reduceMotion) {
            // Bend the rule under the finger. All dimensions here are local vp.
            Column()
              .width('42%')
              .height(8)
              .border({ width: { bottom: 2 }, color: $r('app.color.om_accent') })
              .borderRadius(9)
              .backgroundColor($r('app.color.om_accent_soft'))
              .translate({ x: this.w * this.x - this.w * 0.21 })
          }
        }
      }
      .width('100%')
      .height('100%')
      .linearGradient({
        angle: 90,
        colors: [
          [Color.Transparent, 0],
          [this.pressed ? (appStore.focusTheme() ? $r('app.color.om_border_strong') :
            $r('app.color.om_accent_soft')) : Color.Transparent, this.x],
          [Color.Transparent, 1],
        ],
      })
    }
    .height(ACTION_HEIGHT)
    .width('100%')
    .padding(0)
    .backgroundColor(appStore.focusTheme() ? this.primary ? this.ink : $r('app.color.om_surface_card') : Color.Transparent)
    .borderRadius(appStore.focusTheme() ? 12 : 2)
    .clip(true)
    .enabled(this.active)
    .opacity(this.active ? 1 : 0.6)
    .onAreaChange((_old: Area, area: Area) => { this.w = Number(area.width); })
    .accessibilityText(this.label + ' · ' + this.device)
    .onTouch((event: TouchEvent) => { this.touch(event); })
    .onClick(() => { if (this.active) this.open(); })
  }
}

@ComponentV2
export struct HomeComputers {
  @Param store: AppStore = appStore;
  @Param items: DeviceRecord[] = [];
  @Param needsConnection: boolean = false;
  @Local preview: string = '';
  @Local listOffset: number = 0;
  private list: Scroller = new Scroller();
  private indexWidth: number = 0;

  private wide(): boolean {
    return useNavigationRail(this.store.widthVp, this.store.heightVp);
  }

  private rowHeight(): number {
    return this.store.heightVp < 440 ? 62 : 76;
  }

  private listHeight(): number {
    const available = this.store.heightVp - (this.wide() ? (this.store.heightVp < 500 ? 96 : 148) : 396);
    return Math.min(this.items.length * this.rowHeight(), Math.max(this.rowHeight() * 2, available));
  }

  @Computed
  get selectedIndex(): number {
    const id = this.preview || this.store.homeComputerId;
    for (let i = 0; i < this.items.length; i++) {
      if (this.items[i].id === id) return i;
    }
    return 0;
  }

  private selected(): DeviceRecord {
    return this.items.length ? this.items[this.selectedIndex] : emptyDevice();
  }

  private choice(device: DeviceRecord): HomeChoice {
    return homeChoice(device.access, device.online && !device.stale, this.needsConnection);
  }

  private label(action: HomeAction): string {
    if (action === 'connect') return this.store.t(this.store.vpnAttempt !== null ? 'common.cancel' : 'settings.vpnConnect');
    if (action === 'remote') return this.store.t('overview.viewDesktop');
    if (action === 'files') return this.store.t('nav.files');
    return this.store.t('common.details');
  }

  private status(device: DeviceRecord): string {
    const presence = presenceOf(this.store.deviceFacts(device));
    const status = this.store.t(presenceLabelKey(presence));
    if (presence !== 'online' || this.needsConnection) return status;
    const action = this.choice(device).primary;
    if (action === 'files') return status + ' · ' + this.store.t('overview.filesOnly');
    if (action === 'remote') return status + ' · ' + this.store.t(device.access.remote === 'control' ?
      'overview.control' : 'overview.viewOnly');
    return status;
  }

  private color(device: DeviceRecord): ResourceColor {
    const tone = this.choice(device).tone;
    if (tone === 'files') return $r('app.color.om_status_ok');
    if (tone === 'quiet') return $r('app.color.om_ink_secondary');
    return $r('app.color.om_accent');
  }

  private open(id: string, action: HomeAction): void {
    if (this.preview.length > 0) return;
    const device = this.store.recentComputers().find((item: DeviceRecord) => item.id === id);
    if (device === undefined) return;
    if (action === 'details') { this.store.openDeviceSheet(id); return; }
    const current = this.choice(device);
    if (current.primary !== action && !(action === 'files' && current.showFiles)) return;
    if (action === 'connect') {
      if (this.store.vpnAttempt !== null) this.store.cancelVpnStart();
      else if (!this.store.vpnBusy) this.store.toggleVpn(false);
    } else if (action === 'remote') this.store.openRemoteForDevice(id);
    else if (action === 'files') this.store.openFilesForDevice(id);
  }

  @Builder
  action(device: DeviceRecord, kind: HomeAction, main: boolean) {
    ComputerAction({
      label: this.label(kind), device: deviceDisplayName(device), primary: main, ink: this.color(device),
      active: kind !== 'connect' || this.store.vpnAttempt !== null || !this.store.vpnBusy,
      open: () => { this.open(device.id, kind); },
    })
  }

  @Builder
  caption(device: DeviceRecord, prominent: boolean) {
    Column({ space: 3 }) {
      Text(deviceDisplayName(device))
        .fontFamily(displayFamily())
        .fontSize(prominent ? this.wide() ? 23 : 26 : 18)
        .fontWeight(prominent && this.store.focusTheme() ? FontWeight.Bold : FontWeight.Medium)
        .fontColor($r('app.color.om_ink_primary'))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
      Text(this.status(device))
        .fontSize(FONT_SUBHEAD)
        .fontColor($r('app.color.om_ink_secondary'))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
    }
    .alignItems(HorizontalAlign.Start)
    .width('100%')
  }

  @Builder
  lineActions(device: DeviceRecord) {
    Row({ space: SPACE_3 }) {
      Column() { this.action(device, this.choice(device).primary, true) }.layoutWeight(3)
      if (this.choice(device).showFiles) {
        Column() { this.action(device, 'files', false) }.layoutWeight(2)
      }
    }
    .width('100%')
  }

  @Builder
  lines() {
    Column({ space: SPACE_3 }) {
      ForEach(this.items, (device: DeviceRecord, index: number) => {
        if (this.wide()) {
          Row({ space: 20 }) {
            Column() { this.caption(device, index === 0) }
              .height(72)
              .layoutWeight(1)
              .justifyContent(FlexAlign.Center)
              .onClick(() => { this.store.openDeviceSheet(device.id); })
            Column() { this.lineActions(device) }.layoutWeight(1)
          }.width('100%')
        } else {
          Column() {
            Column() { this.caption(device, index === 0) }
              .width('100%')
              .constraintSize({ minHeight: 52 })
              .onClick(() => { this.store.openDeviceSheet(device.id); })
            this.lineActions(device)
          }.width('100%')
        }
      }, (device: DeviceRecord, i: number) => this.itemKey(device, i))
    }
    .width('100%')
    .transition(arrive())
  }

  private itemKey(device: DeviceRecord, index: number): string {
    return [device.id, deviceDisplayName(device), device.online ? '1' : '0', device.stale ? '1' : '0',
      device.access.remote, device.access.files, index.toString()].join(':');
  }

  private previewRow(event: TouchEvent, id: string): void {
    if (event.type === TouchType.Up || event.type === TouchType.Cancel || event.touches.length !== 1) {
      this.preview = '';
      return;
    }
    const p = event.touches[0];
    this.preview = p.x >= 0 && p.x <= this.indexWidth && p.y >= 0 && p.y < this.rowHeight() ? id : '';
  }

  @Builder
  indexList() {
    List({ scroller: this.list }) {
      ForEach(this.items, (device: DeviceRecord, i: number) => {
        ListItem() {
          Row({ space: 12 }) {
            Row()
              .width(4)
              .height(this.selectedIndex === i ? 24 : 9)
              .rotate({ angle: 17 })
              .backgroundColor(this.selectedIndex === i ? this.color(device) : $r('app.color.om_border_strong'))
              .animation(settle())
            Column() { this.caption(device, this.selectedIndex === i) }.layoutWeight(1)
          }
          .padding({ left: 6, right: 10 })
          .width('100%')
          .height(this.rowHeight())
          .translate({ x: !this.store.reduceMotion && this.preview === device.id ? 3 : 0 })
          .animation(settle())
        }
        .accessibilityText(deviceDisplayName(device) + ' · ' + this.status(device))
        .accessibilitySelected(this.preview.length === 0 && this.selectedIndex === i)
        .onTouch((event: TouchEvent) => { this.previewRow(event, device.id); })
        .onClick(() => { this.store.homeComputerId = device.id; })
      }, (device: DeviceRecord, i: number) => this.itemKey(device, i))
    }
    .width((this.wide() ? INDEX_PORTION : NARROW_INDEX_PORTION) * 100 + '%')
    .height(this.listHeight())
    .edgeEffect(EdgeEffect.None)
    .nestedScroll({ scrollForward: NestedScrollMode.SELF_FIRST, scrollBackward: NestedScrollMode.SELF_FIRST })
    .scrollBar(BarState.Auto)
    .onAreaChange((_old: Area, area: Area) => { this.indexWidth = Number(area.width); })
    .onDidScroll(() => {
      this.listOffset = Math.max(0, this.list.currentOffset().yOffset);
      this.preview = '';
    })
  }

  private actionsHeight(): number {
    return this.choice(this.selected()).primary === 'details' ? ACTION_HEIGHT : ACTION_HEIGHT * 2 + SPACE_3;
  }

  private stageHeight(): number {
    const rows = this.listHeight();
    if (this.wide()) return Math.max(124, rows);
    const actions = this.actionsHeight();
    // Let a short list use the spare space. Reserve the header and navigation before growing the fan.
    const room = this.store.heightVp - rows - actions - 300;
    const gap = Math.max(62, Math.min(room, this.store.widthVp * 0.56, 218));
    return rows + gap + actions;
  }

  private endpoint(): number {
    return this.wide() ? (this.stageHeight() - this.actionsHeight() + ACTION_HEIGHT) / 2 :
      this.stageHeight() - this.actionsHeight() - 7;
  }

  @Builder
  focusActions(device: DeviceRecord) {
    Column({ space: SPACE_3 }) {
      this.action(device, this.choice(device).primary, true)
      if (this.choice(device).primary !== 'details') {
        Row({ space: SPACE_3 }) {
          if (this.choice(device).showFiles) {
            Column() { this.action(device, 'files', false) }.layoutWeight(1)
          }
          Column() { this.action(device, 'details', false) }.layoutWeight(1)
        }.width('100%')
      }
    }
    .width(this.wide() ? ACTION_PORTION * 100 + '%' : '100%')
    .alignSelf(ItemAlign.Center)
    .enabled(this.preview.length === 0)
    .transition(arrive(4))
  }

  @Builder
  currentActions() {
    ForEach([this.selected()], (device: DeviceRecord) => {
      this.focusActions(device)
    }, (device: DeviceRecord) => this.itemKey(device, 0) + this.choice(device).primary)
  }

  build() {
    if (!this.store.focusTheme()) {
      this.lines()
    } else {
      Stack({ alignContent: Alignment.TopStart }) {
        FocusBeam({
          start: anchorY(this.selectedIndex, this.rowHeight(), this.listOffset, this.listHeight()),
          listBottom: this.listHeight(),
          end: this.endpoint(), held: this.preview.length > 0, tone: this.choice(this.selected()).tone,
          wide: this.wide(), reduce: this.store.reduceMotion, listOffset: this.listOffset,
        })
        if (this.wide()) {
          Row() {
            this.indexList()
            Blank()
            this.currentActions()
          }
          .width('100%')
          .height('100%')
          .alignItems(VerticalAlign.Top)
        } else {
          Column() {
            this.indexList()
            Blank()
            this.currentActions()
          }.width('100%').height('100%').alignItems(HorizontalAlign.Start)
        }
      }
      .height(this.stageHeight())
      .transition(arrive())
      .width('100%')
    }
  }
}
