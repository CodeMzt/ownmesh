// SPDX-License-Identifier: GPL-3.0-or-later
// Security: directional grant editor (remote deny/view/control, files deny/read/
// write, clipboard only with control), trusted device keys, and sessions. Saving
// rules is Fresh; revocation triggers the shared step-up dialog with drafts kept.

import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, AccessRuleRecord, TrustedKeyRecord, SessionRecord, deviceDisplayName } from '../services/Models';
import { NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_SM, RADIUS_PILL, FONT_TITLE2, FONT_HEADLINE, FONT_BODY,
  FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_FAMILY_MONO, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE,
  BREAKPOINT_EXPANDED, BREAKPOINT_MEDIUM,
} from '../theme/Tokens';
import { Grant, effectiveClipboard } from '../core/grants';
import { formatClockTime } from '../core/format';

@ComponentV2
export struct SecurityPage {
  @Param store: AppStore = appStore;

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private sourceName(): string {
    const source = this.store.accessSourceDevice();
    if (source !== null) {
      return deviceDisplayName(source);
    }
    return this.store.trust !== null ? this.store.trust.deviceName : '—';
  }

  private sourceId(): string {
    const source = this.store.accessSourceDevice();
    return source !== null ? source.id : '';
  }

  private ownRules(): AccessRuleRecord[] {
    const out: AccessRuleRecord[] = [];
    const sourceId = this.sourceId();
    for (let i = 0; i < this.store.access.rules.length; i++) {
      if (this.store.access.rules[i].sourceId === sourceId) {
        out.push(this.store.access.rules[i]);
      }
    }
    return out;
  }

  private targetName(targetId: string): string {
    for (let i = 0; i < this.store.devices.length; i++) {
      if (this.store.devices[i].id === targetId) {
        return deviceDisplayName(this.store.devices[i]);
      }
    }
    return targetId;
  }

  private remoteLabel(remote: string): string {
    if (remote === 'control') {
      return this.store.t('permissions.canControl');
    }
    if (remote === 'view') {
      return this.store.t('permissions.viewOnly');
    }
    return this.store.t('permissions.deny');
  }

  private filesLabel(files: string): string {
    if (files === 'write') {
      return this.store.t('permissions.readWrite');
    }
    if (files === 'read') {
      return this.store.t('permissions.readOnly');
    }
    return this.store.t('permissions.deny');
  }

  private remoteTone(remote: string): string {
    return remote === 'deny' ? 'neutral' : (remote === 'control' ? 'ok' : 'info');
  }

  private filesTone(files: string): string {
    return files === 'deny' ? 'neutral' : (files === 'write' ? 'ok' : 'info');
  }

  private clipboardEnabled(): boolean {
    return this.store.accessDraftRemote === 'control';
  }

  private canSave(): boolean {
    return (this.store.signedIn || this.store.previewMode) && this.store.accessDirty && this.store.accessTargetId.length > 0;
  }

  @Builder
  grantsSummary() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('security.ownGrants') + ' · ' + this.sourceName() })
      if (this.ownRules().length === 0) {
        Text(this.store.t('security.noOwnGrants'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        ForEach(this.ownRules(), (rule: AccessRuleRecord) => {
          Column({ space: 6 }) {
            Row({ space: SPACE_2 }) {
              Text(this.targetName(rule.targetId))
                .fontSize(FONT_HEADLINE)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.om_ink_primary'))
                .layoutWeight(1)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
              StatusPill({ text: this.remoteLabel(rule.grant.remote), tone: this.remoteTone(rule.grant.remote) })
            }
            .width('100%')
            Row({ space: SPACE_2 }) {
              StatusPill({ text: this.store.t('permissions.files') + ': ' + this.filesLabel(rule.grant.files), tone: this.filesTone(rule.grant.files) })
              StatusPill({
                text: this.store.t('permissions.clipboardSharing') + ': ' + (effectiveClipboard(rule.grant) ? this.store.t('permissions.canControl') : this.store.t('permissions.deny')),
                tone: effectiveClipboard(rule.grant) ? 'ok' : 'neutral',
              })
            }
            .width('100%')
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }, (rule: AccessRuleRecord) => rule.sourceId + '>' + rule.targetId + rule.grant.remote + rule.grant.files + (rule.grant.clipboard ? '1' : '0'))
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  accessEditor() {
    Column({ space: SPACE_4 }) {
      Text(this.store.t('permissions.title'))
        .fontSize(FONT_TITLE2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('permissions.subtitle'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .width('100%')
      if (!this.store.access.loaded) {
        Column({ space: SPACE_2 }) {
          Text(this.store.t('security.noAccessRules'))
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t('security.noAccessBody'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .width('100%')
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_status_info_soft'))
        .borderRadius(RADIUS_MD)
      } else if (this.store.accessTargets().length === 0 || this.sourceId().length === 0) {
        Text(this.store.t('permissions.emptyTitle'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('permissions.emptyBody'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        Text(this.store.t('security.source') + ': ' + this.sourceName())
          .fontSize(FONT_SUBHEAD)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
        Text(this.store.t('security.target'))
          .fontSize(FONT_SUBHEAD)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
        Flex({ wrap: FlexWrap.Wrap }) {
          ForEach(this.store.accessTargets(), (target: DeviceRecord) => {
            Column() {
              InlineButton({
                label: deviceDisplayName(target),
                kind: this.store.accessTargetId === target.id ? 'primary' : 'secondary',
                onTap: () => {
                  this.store.selectAccessTarget(target.id);
                },
              })
            }
            .margin({ right: SPACE_2, bottom: SPACE_2 })
          }, (target: DeviceRecord) => target.id)
        }
        .width('100%')
        Column({ space: SPACE_4 }) {
          Column({ space: SPACE_2 }) {
            Text(this.store.t('permissions.remoteDesktop'))
              .fontSize(FONT_SUBHEAD)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
              .width('100%')
            Text(this.store.t('permissions.remoteDesktopHint'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
            SegmentedTabs({
              options: ['deny', 'view', 'control'],
              labels: [this.store.t('permissions.deny'), this.store.t('permissions.viewOnly'), this.store.t('permissions.canControl')],
              selected: this.store.accessDraftRemote,
              onPick: (value: string) => {
                this.store.accessSetRemote(value);
              },
            })
          }
          .width('100%')
          Column({ space: SPACE_2 }) {
            Text(this.store.t('permissions.files'))
              .fontSize(FONT_SUBHEAD)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
              .width('100%')
            SegmentedTabs({
              options: ['deny', 'read', 'write'],
              labels: [this.store.t('permissions.deny'), this.store.t('permissions.readOnly'), this.store.t('permissions.readWrite')],
              selected: this.store.accessDraftFiles,
              onPick: (value: string) => {
                this.store.accessSetFiles(value);
              },
            })
          }
          .width('100%')
          Row({ space: SPACE_3 }) {
            Column({ space: 2 }) {
              Text(this.store.t('permissions.clipboardSharing'))
                .fontSize(FONT_SUBHEAD)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.clipboardEnabled() ? $r('app.color.om_ink_primary') : $r('app.color.om_ink_disabled'))
                .width('100%')
              Text(this.store.t('permissions.clipboardHint'))
                .fontSize(FONT_CAPTION)
                .fontColor($r('app.color.om_ink_tertiary'))
                .width('100%')
            }
            .layoutWeight(1)
            .alignItems(HorizontalAlign.Start)
            Toggle({ type: ToggleType.Switch, isOn: this.store.accessDraftClipboard && this.clipboardEnabled() })
              .selectedColor($r('app.color.om_accent'))
              .enabled(this.clipboardEnabled())
              .onChange((isOn: boolean) => {
                const effective = this.store.accessDraftClipboard && this.clipboardEnabled();
                if (isOn !== effective) {
                  this.store.accessToggleClipboard();
                }
              })
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)
          Text(this.store.t('security.grantHint'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .width('100%')
          if (this.store.accessError.length > 0) {
            NoticeBar({ text: this.store.t(this.store.accessError), tone: 'danger' })
          }
          if (!this.store.signedIn && !this.store.previewMode) {
            NoticeBar({ text: this.store.t('security.saveNeedsLogin'), tone: 'info' })
          }
          Text(this.store.t('security.draftKept'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .width('100%')
          OmButton({
            label: this.store.t('permissions.save'),
            kind: 'primary',
            active: this.canSave(),
            onTap: () => {
              this.store.accessSave();
            },
          })
          if (this.store.access.policyRevision > 0) {
            Text(this.store.t('security.policyRevision', { 'rev': this.store.access.policyRevision.toString() }))
              .fontSize(FONT_CAPTION)
              .fontFamily(FONT_FAMILY_MONO)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
          }
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_MD)
        .alignItems(HorizontalAlign.Start)
      }
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  trustedKeysSection() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('security.trustedDevices') })
      Text(this.store.t('security.trustedKeysSubtitle'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .width('100%')
      OmButton({
        label: this.store.t('auth.registerKey'),
        kind: 'secondary',
        active: !this.store.previewMode && this.store.trust !== null && this.store.signedIn && !this.store.pairingBusy,
        busy: this.store.pairingBusy,
        onTap: () => {
          this.store.registerDeviceKeyRequest();
        },
      })
      Text('HUKS P-256 (admin_login + ssh_access) · hardware unverified')
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .width('100%')
      if (this.store.pairingError.length > 0) {
        NoticeBar({
          text: this.store.pairingError.indexOf('.') >= 0 ? this.store.t(this.store.pairingError) : this.store.pairingError,
          tone: 'danger',
        })
      }
      if (this.store.pairingNotice.length > 0) {
        NoticeBar({ text: this.store.t(this.store.pairingNotice), tone: 'ok' })
      }
      if (this.store.trustedKeys.length === 0) {
        Text(this.store.t('security.noTrustedDevices'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        ForEach(this.store.trustedKeys, (key: TrustedKeyRecord) => {
          Column({ space: 6 }) {
            Row({ space: SPACE_2 }) {
              Column({ space: 2 }) {
                Text(key.label.length > 0 ? key.label : key.device)
                  .fontSize(FONT_HEADLINE)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.om_ink_primary'))
                  .width('100%')
                Text(key.device + ' · ' + this.store.t('security.keyTypeDevice') + ' · ' + this.store.t('security.keyId', { 'id': key.id }))
                  .fontSize(FONT_CAPTION)
                  .fontFamily(FONT_FAMILY_MONO)
                  .fontColor($r('app.color.om_ink_tertiary'))
                  .width('100%')
              }
              .layoutWeight(1)
              .alignItems(HorizontalAlign.Start)
              InlineButton({
                label: this.store.t('security.revoke'),
                kind: 'danger',
                onTap: () => {
                  this.store.revokeTrustedKeyRequest(key.id, false);
                },
              })
            }
            .width('100%')
            Text(this.store.t('security.added', { 'time': formatClockTime(key.createdAtMs) }) + ' · ' +
              this.store.t('security.lastUsed', { 'time': formatClockTime(key.lastUsedAtMs) }))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }, (key: TrustedKeyRecord) => key.id)
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  sessionsSection() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('security.activeSessions') })
      Text(this.store.t('security.sessionsSubtitle'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .width('100%')
      if (this.store.sessions.length === 0) {
        Text(this.store.t('security.noSessions'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        ForEach(this.store.sessions, (session: SessionRecord) => {
          Column({ space: 6 }) {
            Row({ space: SPACE_2 }) {
              Text(session.device.length > 0 ? session.device : session.id)
                .fontSize(FONT_HEADLINE)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.om_ink_primary'))
                .layoutWeight(1)
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
              if (session.current) {
                StatusPill({ text: this.store.t('security.currentSession'), tone: 'info' })
              }
              StatusPill({
                text: session.fresh ? this.store.t('settings.sessionFresh') : this.store.t('settings.sessionNotFresh'),
                tone: session.fresh ? 'ok' : 'neutral',
              })
            }
            .width('100%')
            Text((session.address.length > 0 ? session.address + ' · ' : '') + this.store.t('security.lastUsed', { 'time': formatClockTime(session.lastUsedAtMs) }))
              .fontSize(FONT_CAPTION)
              .fontFamily(FONT_FAMILY_MONO)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
            if (session.fresh && session.freshUntilMs > 0) {
              Text(this.store.t('security.freshUntil', { 'time': formatClockTime(session.freshUntilMs) }))
                .fontSize(FONT_CAPTION)
                .fontColor($r('app.color.om_ink_tertiary'))
                .width('100%')
            } else if (!session.fresh) {
              Text(this.store.t('security.notFresh'))
                .fontSize(FONT_CAPTION)
                .fontColor($r('app.color.om_ink_tertiary'))
                .width('100%')
            }
            InlineButton({
              label: session.current ? this.store.t('security.signOutSession') : this.store.t('security.revoke'),
              kind: session.current ? 'danger' : 'secondary',
              onTap: () => {
                this.store.revokeSessionRequest(session.id);
              },
            })
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(RADIUS_MD)
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
          .alignItems(HorizontalAlign.Start)
        }, (session: SessionRecord) => session.id)
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Scroll() {
      Column({ space: SPACE_5 }) {
        BigTitle({ title: this.store.t('security.title'), subtitle: this.store.t('security.subtitle') })
        if (this.store.previewMode) {
          NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
        }
        if (!this.store.access.loaded && this.store.signedIn) {
          Text(this.store.t('common.working'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
        }
        this.grantsSummary()
        this.accessEditor()
        this.trustedKeysSection()
        this.sessionsSection()
      }
      .width('100%')
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_4, bottom: 32 })
      .constraintSize({ maxWidth: 960 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
  }
}
