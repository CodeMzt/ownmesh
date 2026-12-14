// SPDX-License-Identifier: GPL-3.0-or-later
// Devices: grouped device list (this device, managed hosts, sources/clients, other),
// adopted addresses, online/stale/pending/disabled states, and the detail sheet
// (rename, enable/disable, revoke with typed confirmation, reset enrollment,
// rotate token/credential, enroll bundle with locator).

import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName } from '../services/Models';
import { StatusPill, NoticeBar, InlineButton, SectionTitle, BigTitle } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_SM, RADIUS_PILL, FONT_HEADLINE, FONT_BODY, FONT_CALLOUT,
  FONT_SUBHEAD, FONT_CAPTION, FONT_MONO, FONT_FAMILY_MONO, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE,
  BREAKPOINT_MEDIUM, BREAKPOINT_EXPANDED, LIST_ROW_MIN_HEIGHT, FIELD_HEIGHT, TOUCH_MIN,
} from '../theme/Tokens';
import {
  presenceOf, presenceLabelKey, kindLabelKey, groupOf, formatAddresses, actionAuthClass, needsTypedRevoke,
  revokeConfirmationMatches, DeviceAction, DeviceFacts,
} from '../core/devices';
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

  private devicesInGroup(group: string): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    const list = this.store.filteredDevices();
    for (let i = 0; i < list.length; i++) {
      const facts = this.store.deviceFacts(list[i]);
      if (groupOf(facts) === group) {
        out.push(list[i]);
      }
    }
    return out;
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

  private addressLine(device: DeviceRecord): string {
    const addrs = formatAddresses(this.store.deviceFacts(device));
    if (addrs.length > 0) {
      return addrs.join('  ·  ');
    }
    if (device.addressConflict) {
      return this.store.t('devices.addressQuarantined');
    }
    if (device.status === 'pending') {
      return this.store.t('devices.addressPending');
    }
    return this.store.t('devices.noAddress');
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
      // Kind glyph chip (neutral surface; text glyph keeps it legible without icon assets).
      Column() {
        Text(this.glyphFor(device))
          .fontSize(FONT_SUBHEAD)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_secondary'))
      }
      .width(40)
      .height(40)
      .justifyContent(FlexAlign.Center)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(RADIUS_SM)
      .opacity(presenceOf(this.store.deviceFacts(device)) === 'offline' ? 0.55 : 1)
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
        Text(this.addressLine(device))
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
          .maxLines(2)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        if (device.lastSeenSec !== null && device.lastSeenSec > 0 && presenceOf(this.store.deviceFacts(device)) !== 'online') {
          Text(this.store.t('devices.lastSeen', { 'time': formatClockTime(device.lastSeenSec * 1000) }))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .width('100%')
        }
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .constraintSize({ minHeight: LIST_ROW_MIN_HEIGHT + 8 })
    .padding(SPACE_4)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(VerticalAlign.Center)
    .onClick(() => {
      this.store.openDeviceSheet(device.id);
    })
  }

  private glyphFor(device: DeviceRecord): string {
    if (device.kind === 'target') {
      return 'PC';
    }
    if (device.kind === 'proxy_only') {
      return 'PX';
    }
    if (device.kind === 'infrastructure') {
      return 'IN';
    }
    return 'CL';
  }

  build() {
    Scroll() {
      Column({ space: SPACE_4 }) {
        BigTitle({ title: this.store.t('devices.title'), subtitle: this.store.t('devices.subtitle') })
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
            .borderRadius(RADIUS_SM)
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
        if (this.store.devicesStale) {
          NoticeBar({
            text: this.store.t('devices.staleLastUpdate', { 'time': formatClockTime(this.store.devicesFetchedAtMs) }),
            tone: 'warn',
          })
        }
        if (!this.store.devicesLoaded && this.store.signedIn) {
          Text(this.store.t('common.loadingNetwork'))
            .fontSize(FONT_BODY)
            .fontColor($r('app.color.om_ink_secondary'))
            .padding(SPACE_5)
        } else if (this.store.filteredDevices().length === 0) {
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
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        } else {
          ForEach(this.groups(), (group: string) => {
            if (this.devicesInGroup(group).length > 0) {
              Column({ space: SPACE_3 }) {
                SectionTitle({ text: this.store.t(this.groupTitleKey(group)) + ' · ' + this.devicesInGroup(group).length.toString() })
                ForEach(this.devicesInGroup(group), (device: DeviceRecord) => {
                  this.deviceCard(device)
                }, (device: DeviceRecord) => device.id)
              }
              .width('100%')
              .alignItems(HorizontalAlign.Start)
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
  }
}
