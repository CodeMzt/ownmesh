// SPDX-License-Identifier: GPL-3.0-or-later
// Overview: brand hero, status summary (VPN / mesh / egress+traffic / security),
// and the orbital device island with a text/list fallback.

import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord } from '../services/Models';
import { StatusPill, NoticeBar, InlineButton, SectionTitle } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_PILL, FONT_DISPLAY, FONT_TITLE2, FONT_TITLE3,
  FONT_HEADLINE, FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_METRIC, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE,
  BREAKPOINT_MEDIUM, BREAKPOINT_EXPANDED, GLASS_FLOAT_BLUR,
} from '../theme/Tokens';
import { countDevices, presenceOf, presenceLabelKey, DeviceCounts, DeviceFacts } from '../core/devices';
import { formatRate, formatClockTime } from '../core/format';

@ComponentV2
export struct OverviewPage {
  @Param store: AppStore = appStore;

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private isCompact(): boolean {
    return this.store.widthVp < BREAKPOINT_MEDIUM;
  }

  private cardWidth(): string {
    if (this.isCompact()) {
      return '100%';
    }
    if (this.store.widthVp >= BREAKPOINT_EXPANDED && this.store.widthVp < 1100) {
      return '48.5%';
    }
    if (this.store.widthVp >= 1100) {
      return '31.5%';
    }
    return '48.5%';
  }

  private counts(): DeviceCounts {
    const facts: DeviceFacts[] = [];
    for (let i = 0; i < this.store.devices.length; i++) {
      facts.push(this.store.deviceFacts(this.store.devices[i]));
    }
    return countDevices(facts);
  }

  private vpnLabelKey(): string {
    const state = this.store.vpn.state;
    if (state === 'unavailable') {
      return 'overview.vpnNotLinked';
    }
    if (state === 'joining') {
      return 'overview.vpnJoin';
    }
    if (state === 'polling_final') {
      return 'overview.vpnPolling';
    }
    if (state === 'connected') {
      return 'overview.vpnConnected';
    }
    if (state === 'overlay_only') {
      return 'overview.vpnOverlayOnly';
    }
    if (state === 'reconnecting' || state === 'reclaimed') {
      return 'overview.vpnReclaimed';
    }
    if (state === 'failed') {
      return 'overview.vpnFailed';
    }
    return 'overview.vpnStopped';
  }

  private vpnTone(): string {
    const state = this.store.vpn.state;
    if (state === 'connected' || state === 'overlay_only') {
      return 'ok';
    }
    if (state === 'joining' || state === 'polling_final' || state === 'reconnecting') {
      return 'warn';
    }
    if (state === 'failed') {
      return 'danger';
    }
    return 'neutral';
  }

  private egressLabelKey(): string {
    const phase = this.store.overview !== null ? this.store.overview.egressPhase : '';
    if (phase === 'active') {
      return 'overview.egressActive';
    }
    if (phase === 'degraded') {
      return 'overview.egressDegraded';
    }
    if (phase === 'pending') {
      return 'overview.egressPending';
    }
    return 'overview.egressNone';
  }

  private egressTone(): string {
    const phase = this.store.overview !== null ? this.store.overview.egressPhase : '';
    if (phase === 'active') {
      return 'ok';
    }
    if (phase === 'degraded') {
      return 'warn';
    }
    if (phase === 'pending') {
      return 'warn';
    }
    return 'neutral';
  }

  private securityLabelKey(): string {
    if (!this.store.signedIn && !this.store.previewMode) {
      return 'overview.securitySignedOut';
    }
    return this.store.isFreshNow() ? 'overview.securityFresh' : 'overview.securityNotFresh';
  }

  private securityTone(): string {
    if (!this.store.signedIn && !this.store.previewMode) {
      return 'neutral';
    }
    return this.store.isFreshNow() ? 'ok' : 'warn';
  }

  private islandDevices(): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    for (let i = 0; i < this.store.devices.length; i++) {
      const d = this.store.devices[i];
      if (d.status === 'revoked') {
        continue;
      }
      out.push(d);
    }
    return out;
  }

  private selfLabel(): string {
    const devices = this.store.devices;
    for (let i = 0; i < devices.length; i++) {
      if (devices[i].id === this.store.selfDeviceId()) {
        return devices[i].displayTitle.length > 0 ? devices[i].displayTitle : devices[i].name;
      }
    }
    return this.store.trust !== null ? this.store.trust.deviceName : this.store.t('overview.self');
  }

  private orbitRadius(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? 128 : (this.isCompact() ? 106 : 120);
  }

  private chipOffsetX(index: number, count: number): number {
    const angle = -Math.PI / 2 + (index * 2 * Math.PI) / Math.max(count, 1);
    return Math.round(Math.cos(angle) * this.orbitRadius());
  }

  private chipOffsetY(index: number, count: number): number {
    const angle = -Math.PI / 2 + (index * 2 * Math.PI) / Math.max(count, 1);
    return Math.round(Math.sin(angle) * this.orbitRadius());
  }

  private toneForPresence(presence: string): string {
    if (presence === 'online') {
      return 'ok';
    }
    if (presence === 'stale' || presence === 'pending') {
      return 'warn';
    }
    if (presence === 'offline') {
      return 'neutral';
    }
    return 'danger';
  }

  private statusText(device: DeviceRecord): string {
    return this.store.t(presenceLabelKey(presenceOf(this.store.deviceFacts(device))));
  }

  @Builder
  heroSection() {
    Column({ space: SPACE_3 }) {
      if (this.store.previewMode) {
        Row({ space: SPACE_3 }) {
          StatusPill({ text: this.store.t('common.preview'), tone: 'warn' })
          Text(this.store.t('shell.previewBanner'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_secondary'))
            .layoutWeight(1)
        }
        .width('100%')
      }
      Image($r('app.media.ownmesh_wordmark'))
        .width(176)
        .height(32)
        .objectFit(ImageFit.Contain)
        .alignSelf(ItemAlign.Start)
      Text(this.store.t('brand.tagline'))
        .fontSize(FONT_DISPLAY)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('brand.oneLiner'))
        .fontSize(FONT_BODY)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(23)
        .width('100%')
      if (this.store.previewMode) {
        NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  vpnCard() {
    Column({ space: SPACE_3 }) {
      Row() {
        Text(this.store.t('overview.vpnTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        StatusPill({ text: this.store.t(this.vpnLabelKey()), tone: this.vpnTone() })
      }
      .width('100%')
      if (this.store.vpn.addresses.length > 0) {
        Text(this.store.vpn.addresses.join('  ·  '))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      }
      if (this.store.vpn.state === 'connected' && !this.store.vpn.egressAvailable) {
        Text(this.store.t('overview.vpnEgressPending'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_status_warn'))
          .width('100%')
      }
      if (!this.store.vpn.kernelLinked) {
        Text(this.store.t('overview.vpnNotLinked'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
    }
    .cardStyle()
    .width(this.cardWidth())
  }

  @Builder
  meshCard() {
    Column({ space: SPACE_3 }) {
      Row() {
        Text(this.store.t('overview.devicesTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        if (this.store.devicesStale) {
          StatusPill({ text: this.store.t('overview.stale'), tone: 'warn' })
        }
      }
      .width('100%')
      if (this.store.devicesLoaded && this.counts().total > 0) {
        Text(this.store.tp('devices.count', this.counts().total))
          .fontSize(FONT_METRIC)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('overview.onlineSummary', {
          'online': this.counts().online.toString(),
          'total': this.counts().total.toString(),
        }))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        Text(this.store.t('overview.devicesEmpty'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      }
      if (this.store.devicesFetchedAtMs > 0) {
        Text(this.store.t('overview.fetchedAt', { 'time': formatClockTime(this.store.devicesFetchedAtMs) }))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      InlineButton({
        label: this.store.t('devices.title'),
        kind: 'secondary',
        onTap: () => {
          this.store.navigate('devices');
        },
      })
    }
    .cardStyle()
    .width(this.cardWidth())
  }

  @Builder
  trafficCard() {
    Column({ space: SPACE_3 }) {
      Row() {
        Text(this.store.t('overview.trafficTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        StatusPill({ text: this.store.t(this.egressLabelKey()), tone: this.egressTone() })
      }
      .width('100%')
      if (this.store.overview !== null && this.store.overview.trafficAvailable) {
        if (this.store.overview.trafficStale) {
          Text(this.store.t('overview.staleAsOf', { 'time': formatClockTime(this.store.overview.trafficAtMs) }))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_status_warn'))
            .width('100%')
        }
        Row({ space: SPACE_4 }) {
          Column({ space: 2 }) {
            Text(this.store.t('traffic.download'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_data_download'))
            Text(formatRate(this.store.overview.downloadBps))
              .fontSize(FONT_TITLE3)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.om_ink_primary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)
          Column({ space: 2 }) {
            Text(this.store.t('traffic.upload'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_data_upload'))
            Text(formatRate(this.store.overview.uploadBps))
              .fontSize(FONT_TITLE3)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.om_ink_primary'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)
        }
        .width('100%')
        if (this.store.overviewFetchedAtMs > 0) {
          Text(this.store.t('overview.fetchedAt', { 'time': formatClockTime(this.store.overviewFetchedAtMs) }))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .width('100%')
        }
      } else {
        Text(this.store.t('overview.trafficUnavailable'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      }
    }
    .cardStyle()
    .width(this.cardWidth())
  }

  @Builder
  securityCard() {
    Column({ space: SPACE_3 }) {
      Row() {
        Text(this.store.t('overview.securityTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        StatusPill({ text: this.store.t(this.securityLabelKey()), tone: this.securityTone() })
      }
      .width('100%')
      Text(this.store.t('security.trustedDevices') + ': ' + this.store.trustedKeys.length.toString() + '  ·  ' +
        this.store.t('security.activeSessions') + ': ' + this.store.sessions.length.toString())
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .width('100%')
      InlineButton({
        label: this.store.t('overview.openSecurity'),
        kind: 'secondary',
        onTap: () => {
          this.store.navigate('security');
        },
      })
    }
    .cardStyle()
    .width(this.cardWidth())
  }

  @Builder
  quickActionsCard() {
    Column({ space: SPACE_3 }) {
      Text(this.store.t('overview.quickActions'))
        .fontSize(FONT_HEADLINE)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Row({ space: SPACE_3 }) {
        InlineButton({
          label: this.store.t('common.refresh'),
          kind: 'secondary',
          onTap: () => {
            this.store.refreshAll();
          },
        })
        InlineButton({
          label: this.store.t('overview.onboarding'),
          kind: 'secondary',
          onTap: () => {
            this.store.startOnboarding();
          },
        })
        InlineButton({
          label: this.store.t('devices.add'),
          kind: 'secondary',
          onTap: () => {
            this.store.navigate('devices');
            this.store.openCreateSheet();
          },
        })
      }
      .width('100%')
    }
    .cardStyle()
    .width(this.cardWidth())
  }

  @Builder
  islandStage() {
    Column({ space: SPACE_3 }) {
      Row() {
        Text(this.store.t('overview.islandTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        Text(this.store.t('overview.islandHint'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
      }
      .width('100%')
      if (this.islandDevices().length === 0) {
        Text(this.store.t('overview.devicesEmpty'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
          .padding({ top: 24, bottom: 24 })
          .textAlign(TextAlign.Center)
      } else {
        Stack({ alignContent: Alignment.Center }) {
          Row()
            .width(this.orbitRadius() * 2)
            .height(this.orbitRadius() * 2)
            .backgroundColor(Color.Transparent)
            .borderRadius(this.orbitRadius())
            .border({ width: 1, color: $r('app.color.om_border_subtle') })
          Row()
            .width(this.orbitRadius() * 1.1)
            .height(this.orbitRadius() * 1.1)
            .backgroundColor(Color.Transparent)
            .borderRadius(this.orbitRadius() * 0.55)
            .border({ width: 1, color: $r('app.color.om_border_subtle') })
          // Hub: OwnMesh Orbit mark, this device.
          Column({ space: 4 }) {
            Image($r('app.media.ownmesh_mark')).width(34).height(34).objectFit(ImageFit.Contain)
            Text(this.selfLabel())
              .fontSize(FONT_SUBHEAD)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
            Text(this.store.t('overview.self'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
          }
          .width(112)
          .padding(SPACE_3)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(RADIUS_LG)
          .border({ width: 1, color: $r('app.color.om_border_strong') })
          .shadow({ radius: 18, color: $r('app.color.om_border_subtle'), offsetY: 6 })
          // Peripheral device chips positioned on the orbit; list fallback below keeps this accessible.
          ForEach(this.islandDevices(), (device: DeviceRecord, index: number) => {
            if (device.id !== this.store.selfDeviceId()) {
              Row({ space: 6 }) {
                Row()
                  .width(7)
                  .height(7)
                  .backgroundColor(presenceOf(this.store.deviceFacts(device)) === 'online' ? $r('app.color.om_status_ok_dot') :
                    (presenceOf(this.store.deviceFacts(device)) === 'offline' ? $r('app.color.om_ink_tertiary') : $r('app.color.om_status_warn')))
                  .borderRadius(4)
                Text(device.displayTitle.length > 0 ? device.displayTitle : device.name)
                  .fontSize(FONT_CAPTION)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.om_ink_primary'))
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                  .constraintSize({ maxWidth: 96 })
              }
              .padding({ left: 8, right: 10, top: 6, bottom: 6 })
              .backgroundColor($r('app.color.om_surface_elevated'))
              .borderRadius(RADIUS_PILL)
              .border({ width: 1, color: $r('app.color.om_border_subtle') })
              .opacity(presenceOf(this.store.deviceFacts(device)) === 'offline' ||
                presenceOf(this.store.deviceFacts(device)) === 'disabled' ? 0.55 : 1)
              .offset({
                x: this.chipOffsetX(this.peripheralIndex(device, index), this.peripheralCount()),
                y: this.chipOffsetY(this.peripheralIndex(device, index), this.peripheralCount()),
              })
            }
          }, (device: DeviceRecord) => device.id)
        }
        .width('100%')
        .height(340)
      }
      // Text/list fallback for accessibility and small widths.
      Column({ space: SPACE_2 }) {
        ForEach(this.islandDevices(), (device: DeviceRecord) => {
          Row({ space: SPACE_3 }) {
            Text(device.id === this.store.selfDeviceId() ? this.store.t('overview.self') : this.store.t('security.target'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width(64)
            Text(device.displayTitle.length > 0 ? device.displayTitle : device.name)
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_primary'))
              .layoutWeight(1)
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
            StatusPill({ text: this.statusText(device), tone: this.toneForPresence(presenceOf(this.store.deviceFacts(device))) })
          }
          .width('100%')
          .onClick(() => {
            this.store.openDeviceSheet(device.id);
          })
        }, (device: DeviceRecord, index: number) => device.id + index.toString())
      }
      .width('100%')
    }
    .cardStyle()
    .width('100%')
  }

  private peripheralDevices(): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    const devices = this.islandDevices();
    for (let i = 0; i < devices.length; i++) {
      if (devices[i].id !== this.store.selfDeviceId()) {
        out.push(devices[i]);
      }
    }
    return out;
  }

  private peripheralCount(): number {
    return Math.min(this.peripheralDevices().length, 6);
  }

  private peripheralIndex(device: DeviceRecord, fallbackIndex: number): number {
    const devices = this.peripheralDevices();
    for (let i = 0; i < devices.length && i < 6; i++) {
      if (devices[i].id === device.id) {
        return i;
      }
    }
    return fallbackIndex;
  }

  build() {
    Scroll() {
      Column({ space: SPACE_5 }) {
        this.heroSection()
        Flex({ wrap: FlexWrap.Wrap, justifyContent: FlexAlign.SpaceBetween }) {
          this.vpnCard()
          this.meshCard()
          this.trafficCard()
          this.securityCard()
          this.quickActionsCard()
        }
        .width('100%')
        this.islandStage()
        Text(this.store.t('overview.previewNote'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
          .visibility(this.store.previewMode ? Visibility.Visible : Visibility.None)
      }
      .width('100%')
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_4, bottom: 32 })
      .constraintSize({ maxWidth: 1240 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
  }
}

@Extend(Column)
function cardStyle() {
  .padding(SPACE_5)
  .backgroundColor($r('app.color.om_surface_card'))
  .borderRadius(RADIUS_MD)
  .border({ width: 1, color: $r('app.color.om_border_subtle') })
  .alignItems(HorizontalAlign.Start)
  .margin({ bottom: SPACE_4 })
}
