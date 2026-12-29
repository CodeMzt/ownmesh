// SPDX-License-Identifier: GPL-3.0-or-later
// Overview (07 §3.1): mobile-first home screen starting from recent computers
// with direct Remote and Files actions, compact network/VPN status with
// separate exit control, and on-demand topology view.

import { arrive, settle } from '../components/Motion';
import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { surfaceRadius, DeviceListStatus, RefreshDevices, useNavigationRail, StatusPill, NoticeBar, InlineButton, Disclosure } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_PILL, FONT_TITLE2, FONT_HEADLINE,
  FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE,
  BREAKPOINT_MEDIUM, BREAKPOINT_EXPANDED, LIST_ROW_MIN_HEIGHT,
} from '../theme/Tokens';
import { presenceOf, presenceLabelKey } from '../core/devices';
import { HomeComputers } from '../components/HomeComputers';
import { formatClockTime } from '../core/format';

@ComponentV2
export struct OverviewPage {
  @Param store: AppStore = appStore;
  @Local showTopology: boolean = false;
  @Local showNetwork: boolean = false;

  private needsConnection(): boolean {
    if (!this.store.previewMode && this.store.canManageVpn() && !this.store.vpnActive()) {
      return true;
    }
    return false;
  }

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private shortLandscape(): boolean {
    return useNavigationRail(this.store.widthVp, this.store.heightVp) && this.store.heightVp < 500;
  }

  private isCompact(): boolean {
    return this.store.widthVp < BREAKPOINT_MEDIUM;
  }

  private vpnLabelKey(): string {
    if (this.store.vpnSessionPending()) return 'common.loadingNetwork';
    const state = this.store.vpn.state;
    if (state === 'unavailable') return 'overview.vpnNotLinked';
    if (state === 'joining') return 'overview.vpnJoin';
    if (state === 'polling_final') return 'overview.vpnPolling';
    if (state === 'connected') return 'overview.vpnConnected';
    if (state === 'overlay_only') return 'overview.vpnOverlayOnly';
    if (state === 'reconnecting' || state === 'reclaimed') return 'overview.vpnReclaimed';
    if (state === 'failed') return 'overview.vpnFailed';
    return 'overview.vpnStopped';
  }

  private vpnTone(): string {
    if (this.store.vpnSessionPending()) return 'warn';
    const state = this.store.vpn.state;
    if (state === 'connected' || state === 'overlay_only') return 'ok';
    if (state === 'joining' || state === 'polling_final' || state === 'reconnecting') return 'warn';
    if (state === 'failed') return 'danger';
    return 'neutral';
  }

  @Computed
  get computers(): DeviceRecord[] {
    return this.store.recentComputers();
  }

  @Computed
  get peers(): DeviceRecord[] {
    const selfId = this.store.selfDeviceId();
    return this.store.devices.filter((d: DeviceRecord) => d.status !== 'revoked' && d.id !== selfId);
  }

  private selfLabel(): string {
    const devices = this.store.devices;
    const selfId = this.store.selfDeviceId();
    for (let i = 0; i < devices.length; i++) {
      if (devices[i].id === selfId) {
        return deviceDisplayName(devices[i]);
      }
    }
    return this.store.trust !== null ? this.store.trust.deviceName : this.store.t('overview.self');
  }

  private orbitRadius(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? 128 : (this.isCompact() ? 104 : 118);
  }

  private chipOffsetX(index: number, count: number): number {
    const angle = -Math.PI / 2 + (index * 2 * Math.PI) / Math.max(count, 1);
    return Math.round(Math.cos(angle) * this.orbitRadius());
  }

  private chipOffsetY(index: number, count: number): number {
    const angle = -Math.PI / 2 + (index * 2 * Math.PI) / Math.max(count, 1);
    return Math.round(Math.sin(angle) * this.orbitRadius());
  }

  @Builder
  refreshControls() {
    if (this.store.devicesStale && this.computers.length > 0) {
      StatusPill({ text: this.store.t('overview.stale'), tone: 'warn' })
    }
    if (this.store.devicesLoaded && (!this.store.devicesStale || this.computers.length > 0)) {
      RefreshDevices({ store: this.store })
    }
  }

  @Builder
  networkStrip() {
    Column({ space: SPACE_2 }) {
      Row({ space: SPACE_2 }) {
        Row({ space: SPACE_2 }) {
          Column({ space: 2 }) {
            Text(this.selfLabel())
              .fontSize(FONT_HEADLINE)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
            if (this.showNetwork && this.store.vpn.addresses.length > 0) {
              Text(this.store.vpn.addresses[0])
                .fontSize(FONT_CAPTION)
                .fontColor($r('app.color.om_ink_tertiary'))
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
                .transition(arrive(-3))
            }
          }
          .layoutWeight(1)
          .alignItems(HorizontalAlign.Start)
          StatusPill({ text: this.store.t(this.vpnLabelKey()), tone: this.vpnTone() })
          if (this.store.canManageVpn()) {
            Text('›')
              .fontSize(FONT_HEADLINE)
              .fontColor($r('app.color.om_ink_secondary'))
              .rotate({ angle: this.showNetwork ? 90 : 0 })
              .animation(settle())
          }
        }
        .layoutWeight(1)
        .constraintSize({ minHeight: 44 })
        .accessibilityText(this.store.t(this.vpnLabelKey()) + ' · ' +
          this.store.t(this.showNetwork ? 'overview.closeNetwork' : 'overview.networkDetails'))
        .onClick(() => { this.showNetwork = !this.showNetwork; })
        if (this.shortLandscape()) {
          this.refreshControls()
        }
      }
      .width('100%')

      if (this.store.canManageVpn() && (this.showNetwork || this.store.vpnAttempt !== null ||
        (this.needsConnection() && this.store.devicesLoaded && this.computers.length === 0))) {
        Row({ space: SPACE_2 }) {
          if (this.store.vpnActive()) {
            InlineButton({
              label: this.store.t(this.store.vpn.egressAvailable ? 'settings.vpnDisconnectExit' : 'settings.vpnDisconnect'),
              kind: 'secondary',
              active: !this.store.vpnBusy,
              onTap: () => {
                this.store.toggleVpn();
              },
            })
          } else {
            InlineButton({
              label: this.store.t(this.store.vpnAttempt !== null ? 'common.cancel' : 'settings.vpnConnect'),
              kind: 'primary',
              active: this.store.vpnAttempt !== null || !this.store.vpnBusy,
              onTap: () => {
                if (this.store.vpnAttempt !== null) this.store.cancelVpnStart();
                else this.store.toggleVpn(false);
              },
            })
            InlineButton({
              label: this.store.t('settings.vpnConnectExit'),
              kind: 'secondary',
              active: !this.store.vpnBusy,
              onTap: () => {
                this.store.toggleVpn(true);
              },
            })
          }
        }
        .width('100%')
        .transition(arrive(-4))
      }
    }
    .width('100%')
    .padding({ bottom: this.shortLandscape() ? 0 : SPACE_2 })
    .border({ width: { bottom: 1 }, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  recentComputersSection() {
    Column({ space: SPACE_3 }) {
      if (!this.shortLandscape()) {
        Row({ space: SPACE_2 }) {
          Text(this.store.t('overview.recentComputers'))
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_primary'))
            .layoutWeight(1)
          this.refreshControls()
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)
      }

      if (this.computers.length > 0) {
        HomeComputers({
          store: this.store, items: this.computers, needsConnection: this.needsConnection(),
        })
      } else if (!this.store.devicesLoaded || this.store.devicesStale) {
        DeviceListStatus({ store: this.store })
      } else {
        Column({ space: SPACE_3 }) {
          Text(this.store.t('overview.noComputersTitle'))
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t('overview.noComputersBody'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .width('100%')
          Row({ space: SPACE_2 }) {
            InlineButton({
              label: this.store.t('devices.add'),
              kind: 'primary',
              active: this.store.signedIn,
              onTap: () => {
                this.store.navigate('devices');
                this.store.openCreateSheet();
              },
            })
            InlineButton({
              label: this.store.t('overview.openSecurity'),
              kind: 'secondary',
              onTap: () => {
                this.store.navigate('security');
              },
            })
          }
          .width('100%')
        }
        .width('100%')
        .padding(SPACE_5)
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(surfaceRadius(RADIUS_MD))
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .alignItems(HorizontalAlign.Start)
        .transition(arrive())
      }

      if ((this.showNetwork || this.store.devicesStale) && this.store.devicesFetchedAtMs > 0) {
        Text(this.store.t('overview.fetchedAt', { 'time': formatClockTime(this.store.devicesFetchedAtMs) }))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  private chipKey(device: DeviceRecord): string {
    return device.id + ':' + deviceDisplayName(device) + ':' + presenceOf(this.store.deviceFacts(device));
  }

  @Builder
  deviceChip(device: DeviceRecord) {
    Row({ space: 6 }) {
      Row()
        .width(7)
        .height(7)
        .backgroundColor(presenceOf(this.store.deviceFacts(device)) === 'online' ? $r('app.color.om_status_ok_dot') :
          (presenceOf(this.store.deviceFacts(device)) === 'offline' ? $r('app.color.om_ink_tertiary') : $r('app.color.om_status_warn')))
        .borderRadius(4)
      Text(deviceDisplayName(device))
        .fontSize(FONT_CAPTION)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.om_ink_primary'))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .constraintSize({ maxWidth: 82 })
    }
    .padding({ left: 8, right: 10, top: 6, bottom: 6 })
    .backgroundColor($r('app.color.om_surface_elevated'))
    .borderRadius(RADIUS_PILL)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .opacity(presenceOf(this.store.deviceFacts(device)) === 'offline' ||
      presenceOf(this.store.deviceFacts(device)) === 'disabled' ? 0.55 : 1)
    .onClick(() => { this.store.openDeviceSheet(device.id); })
  }

  @Builder
  islandStage() {
    Column({ space: SPACE_3 }) {
      Disclosure({
        label: this.store.t('overview.deviceMap'), expanded: this.showTopology,
        onToggle: () => { this.showTopology = !this.showTopology; },
      })
      if (this.showTopology) {
        if (this.peers.length > 6) {
          Flex({ wrap: FlexWrap.Wrap }) {
            ForEach(this.peers, (device: DeviceRecord) => {
              Column() { this.deviceChip(device) }.margin({ right: SPACE_2, bottom: SPACE_2 })
            }, (device: DeviceRecord) => this.chipKey(device))
          }.width('100%').transition(arrive(-4))
        } else {
          Stack({ alignContent: Alignment.Center }) {
            Row()
              .width(this.orbitRadius() * 2)
              .height(this.orbitRadius() * 2)
              .backgroundColor(Color.Transparent)
              .borderRadius(this.orbitRadius())
              .border({ width: 1, color: $r('app.color.om_border_subtle') })
            Column({ space: 4 }) {
              Image($r('app.media.ownmesh_mark')).width(30).height(30).objectFit(ImageFit.Contain)
              Text(this.selfLabel())
                .fontSize(FONT_SUBHEAD)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.om_ink_primary'))
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
            }
            .width(104)
            .padding(SPACE_3)
            .backgroundColor($r('app.color.om_surface_card'))
            .borderRadius(surfaceRadius(RADIUS_LG))
            .border({ width: 1, color: $r('app.color.om_border_strong') })

            ForEach(this.peers, (device: DeviceRecord, index: number) => {
              Column() { this.deviceChip(device) }
                .offset({
                  x: this.chipOffsetX(index, this.peers.length),
                  y: this.chipOffsetY(index, this.peers.length),
                })
            }, (device: DeviceRecord, index: number) => this.chipKey(device) + ':' + index.toString())
          }
          .width('100%')
          .height(300)
          .transition(arrive(-6))
        }
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
    .transition(arrive())
  }

  build() {
    Scroll() {
      Column({ space: SPACE_3 }) {
        if (this.store.previewMode) {
          NoticeBar({ text: this.store.t('shell.previewBanner'), tone: 'warn' })
        }
        if (this.store.trustFailureKey.length > 0) {
          Column({ space: SPACE_2 }) {
            NoticeBar({ text: this.store.t(this.store.trustFailureKey), tone: 'danger' })
            InlineButton({
              label: this.store.t('overview.onboarding'),
              kind: 'secondary',
              onTap: () => {
                this.store.startOnboarding();
              },
            })
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
        }
        this.networkStrip()
        this.recentComputersSection()
        if (this.store.devicesLoaded && this.peers.length > 0) {
          this.islandStage()
        }
      }
      .width('100%')
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: this.shortLandscape() ? 4 : SPACE_4, bottom: this.shortLandscape() ? SPACE_3 : 32 })
      .constraintSize({ maxWidth: 1120 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
    .transition(arrive())
  }
}
