// SPDX-License-Identifier: GPL-3.0-or-later
// Devices: grouped device list (this device, managed hosts, sources/clients, other),
// adopted addresses, online/stale/pending/disabled states, and the detail sheet
// (rename, enable/disable, revoke with typed confirmation, reset enrollment,
// rotate token/credential, enroll bundle with locator).

import { arrive, settle } from '../components/Motion';
import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { surfaceRadius, DeviceListStatus, StatusPill, NoticeBar, InlineButton, SectionTitle, BigTitle } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_SM, RADIUS_PILL, FONT_HEADLINE, FONT_BODY, FONT_CALLOUT,
  FONT_SUBHEAD, FONT_CAPTION, FONT_MONO, FONT_FAMILY_MONO, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE,
  BREAKPOINT_MEDIUM, BREAKPOINT_EXPANDED, LIST_ROW_MIN_HEIGHT, FIELD_HEIGHT, TOUCH_MIN,
} from '../theme/Tokens';
import {
  presenceOf, presenceLabelKey, kindLabelKey, groupOf,
} from '../core/devices';
import { canViewRemote, canReadFiles } from '../core/grants';
import { formatClockTime } from '../core/format';

@ComponentV2
export struct DevicesPage {
  @Param store: AppStore = appStore;

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private groups(): string[] {
    return ['self', 'managed', 'sources', 'other'];
  }

  private groupTitleKey(group: string): string {
    if (group === 'self') {
      return 'devices.thisDevice';
    }
    if (group === 'managed') {
      return 'devices.groupManaged';
    }
    if (group === 'sources') {
      return 'devices.groupSources';
    }
    return 'devices.groupOther';
  }

  @Computed
  get groupedDevices(): Map<string, DeviceRecord[]> {
    const groups: Map<string, DeviceRecord[]> = new Map<string, DeviceRecord[]>();
    for (const device of this.store.filteredDevices()) {
      const key = groupOf(this.store.deviceFacts(device));
      const items = groups.get(key);
      if (items === undefined) groups.set(key, [device]);
      else items.push(device);
    }
    return groups;
  }

  private devicesInGroup(group: string): DeviceRecord[] {
    return this.groupedDevices.get(group) ?? [];
  }

  // ForEach retains nodes by key even when a poll replaces the record.
  // Include the visible fields, especially revoked actions, but ignore an
  // online host's changing last-seen timestamp.
  private rowKey(d: DeviceRecord): string {
    const state = presenceOf(this.store.deviceFacts(d));
    return [d.id, deviceDisplayName(d), d.name, d.kind, state, d.access.remote, d.access.files,
      d.isSelf ? 'self' : '', d.addressConflict ? 'conflict' : '',
      state === 'online' || d.lastSeenSec === null ? '' : d.lastSeenSec.toString()].join(':');
  }

  private toneFor(device: DeviceRecord): string {
    const p = presenceOf(this.store.deviceFacts(device));
    if (p === 'online') {
      return 'ok';
    }
    if (p === 'stale' || p === 'pending') {
      return 'warn';
    }
    if (p === 'offline') {
      return 'neutral';
    }
    return 'danger';
  }

  private subtitleFor(device: DeviceRecord): string {
    const parts: string[] = [];
    parts.push(this.store.t(kindLabelKey(device.kind)));
    if (device.displayTitle.length > 0 && device.displayTitle !== device.name) {
      parts.push(device.name);
    }
    return parts.join(' · ');
  }

  @Builder
  deviceCard(device: DeviceRecord) {
    Row({ space: SPACE_4 }) {
      Column() {
        Image(device.kind === 'target' ? $r('app.media.ic_remote') : $r('app.media.ic_devices'))
          .width(22)
          .height(22)
          .objectFit(ImageFit.Contain)
      }
      .width(40)
      .height(40)
      .justifyContent(FlexAlign.Center)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(surfaceRadius(RADIUS_SM))
      .opacity(presenceOf(this.store.deviceFacts(device)) === 'offline' ? 0.55 : 1)
      .animation(settle())
      Column({ space: 4 }) {
        Row({ space: SPACE_2 }) {
          Text(deviceDisplayName(device))
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_primary'))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
            .layoutWeight(1)
          StatusPill({ text: this.store.t(presenceLabelKey(presenceOf(this.store.deviceFacts(device)))), tone: this.toneFor(device) })
        }
        .width('100%')
        Text(this.subtitleFor(device))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
        if (device.addressConflict) {
          Text(this.store.t('devices.addressQuarantined'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_status_warn'))
            .width('100%')
        }
        if (device.lastSeenSec !== null && device.lastSeenSec > 0 && presenceOf(this.store.deviceFacts(device)) !== 'online') {
          Text(this.store.t('devices.lastSeen', { 'time': formatClockTime(device.lastSeenSec * 1000) }))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .width('100%')
        }
        if (!device.isSelf && device.status === 'active' && (canViewRemote(device.access) || canReadFiles(device.access))) {
          Row({ space: SPACE_2 }) {
            if (canViewRemote(device.access)) {
              InlineButton({
                label: this.store.t('nav.remote'),
                kind: 'primary',
                onTap: () => {
                  this.store.openRemoteForDevice(device.id);
                },
              })
            }
            if (canReadFiles(device.access)) {
              InlineButton({
                label: this.store.t('nav.files'),
                kind: 'secondary',
                onTap: () => {
                  this.store.openFilesForDevice(device.id);
                },
              })
            }
          }
          .margin({ top: 4 })
        }
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .constraintSize({ minHeight: LIST_ROW_MIN_HEIGHT + 8 })
    .padding(SPACE_4)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(VerticalAlign.Center)
    .onClick(() => {
      this.store.openDeviceSheet(device.id);
    })
  }

  build() {
    Scroll() {
      Column({ space: SPACE_4 }) {
        BigTitle({ title: this.store.t('devices.title') })
        if (this.store.previewMode) {
          NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
        }
        if (!this.store.signedIn && !this.store.previewMode) {
          NoticeBar({ text: this.store.t('devices.needSession'), tone: 'info' })
        }
        Row({ space: SPACE_3 }) {
          TextInput({ placeholder: this.store.t('devices.searchPlaceholder'), text: this.store.deviceSearch })
            .height(FIELD_HEIGHT)
            .layoutWeight(1)
            .backgroundColor($r('app.color.om_surface_card'))
            .borderRadius(surfaceRadius(RADIUS_SM))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_primary'))
            .placeholderColor($r('app.color.om_ink_tertiary'))
            .onChange((value: string) => {
              this.store.deviceSearch = value;
            })
          InlineButton({
            label: this.store.t('devices.add'),
            kind: 'primary',
            active: this.store.signedIn,
            onTap: () => {
              this.store.openCreateSheet();
            },
          })
        }
        .width('100%')
        if (this.store.devicesStale && this.store.devicesFetchedAtMs > 0) {
          NoticeBar({
            text: this.store.t('devices.staleLastUpdate', { 'time': formatClockTime(this.store.devicesFetchedAtMs) }),
            tone: 'warn',
          })
        }
        if ((!this.store.devicesLoaded || this.store.devicesStale) && this.store.devices.length === 0) {
          DeviceListStatus({ store: this.store })
        } else if (this.groupedDevices.size === 0) {
          Column({ space: SPACE_3 }) {
            Text(this.store.deviceSearch.trim().length > 0 ? this.store.t('devices.searchNoResults', { 'query': this.store.deviceSearch.trim() }) : this.store.t('devices.emptyTitle'))
              .fontSize(FONT_HEADLINE)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
              .width('100%')
            Text(this.store.t('devices.emptyBody'))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_secondary'))
              .width('100%')
          }
          .width('100%')
          .padding(SPACE_5)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(surfaceRadius(RADIUS_MD))
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        } else {
          ForEach(this.groups(), (group: string) => {
            if (this.devicesInGroup(group).length > 0) {
              Column({ space: SPACE_3 }) {
                SectionTitle({ text: this.store.t(this.groupTitleKey(group)) + ' · ' + this.devicesInGroup(group).length.toString() })
                ForEach(this.devicesInGroup(group), (device: DeviceRecord) => {
                  this.deviceCard(device)
                }, (device: DeviceRecord) => this.rowKey(device))
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
              .transition(arrive())
            }
          }, (group: string) => group)
        }
      }
      .width('100%')
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_4, bottom: 32 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
    .transition(arrive())
  }
}
