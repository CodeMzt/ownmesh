// SPDX-License-Identifier: GPL-3.0-or-later
// Security: directional grant editor (remote deny/view/control, files deny/read/
// write, clipboard only with control), trusted device keys, and sessions. Saving
// rules is Fresh; revocation triggers the shared step-up dialog with drafts kept.

import { arrive } from '../components/Motion';
import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, AccessRuleRecord, TrustedKeyRecord, SessionRecord, deviceDisplayName } from '../services/Models';
import { surfaceRadius, Disclosure, NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs } from '../components/Ui';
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
  @Local advanced: boolean = false;
  @Local sessionsOpen: boolean = false;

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
          .borderRadius(surfaceRadius(RADIUS_MD))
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
      if (!this.store.accessTargetId && this.store.accessError) {
        NoticeBar({ text: this.store.t(this.store.accessError), tone: 'warn' })
      }
      if (!this.store.access.loaded && this.store.accessLoading) {
        LoadingProgress().width(24).height(24)
      } else if (!this.store.access.loaded) {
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
          InlineButton({
            label: this.store.t('common.refresh'),
            kind: 'secondary',
            onTap: () => { this.store.refreshAccess(); },
          })
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_status_info_soft'))
        .borderRadius(surfaceRadius(RADIUS_MD))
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
                active: !this.store.accessDirty || this.store.accessTargetId === target.id,
                onTap: () => {
                  if (!this.store.accessDirty) {
                    this.store.selectAccessTarget(target.id);
                  }
                },
              })
            }
            .margin({ right: SPACE_2, bottom: SPACE_2 })
          }, (target: DeviceRecord) => target.id + ':' + (this.store.accessDirty ? '1' : '0'))
        }
        .width('100%')
        if (this.store.accessDirty) {
          Text(this.store.t('security.dirtyLockHint'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_status_warn'))
            .width('100%')
            .transition(arrive(3))
        }
        Column({ space: SPACE_4 }) {
          InlineButton({
            label: this.store.t('security.quickGrantPersonal'),
            kind: 'secondary',
            onTap: () => {
              this.store.accessApplyPersonalPreset();
            },
          })
          Column({ space: SPACE_2 }) {
            Text(this.store.t('permissions.remoteDesktop'))
              .fontSize(FONT_SUBHEAD)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_primary'))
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
          if (this.store.accessError.length > 0) {
            NoticeBar({ text: this.store.t(this.store.accessError), tone: 'danger' })
          }
          if (!this.store.signedIn && !this.store.previewMode) {
            NoticeBar({ text: this.store.t('security.saveNeedsLogin'), tone: 'info' })
          }
          if (this.store.accessDirty) {
            Text(this.store.t('security.draftKept'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
              .transition(arrive(3))
          }
          Row({ space: SPACE_2 }) {
            if (this.store.accessDirty) {
              InlineButton({
                label: this.store.t('security.discard'),
                kind: 'secondary',
                onTap: () => {
                  this.store.accessResetDraft();
                },
              })
            }
            Column() {
              OmButton({
                label: this.store.t('permissions.save'),
                kind: 'primary',
                active: this.canSave(),
                onTap: () => {
                  this.store.accessSave();
                },
              })
            }
            .layoutWeight(1)
          }
          .width('100%')
          .alignItems(VerticalAlign.Center)
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(surfaceRadius(RADIUS_MD))
        .alignItems(HorizontalAlign.Start)
        .visibility(this.store.accessTargetId ? Visibility.Visible : Visibility.None)
      }
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  private isThisDeviceKey(key: TrustedKeyRecord): boolean {
    const binding = this.store.keyBinding;
    return binding !== null && key.id.length > 0 && (key.id === binding.loginId || key.id === binding.sshId);
  }

  private missingKey(): string {
    return this.store.keyBinding === null ? 'unknown' : this.store.keyBinding.missing;
  }

  private hasLocalKeyPair(): boolean {
    return this.missingKey() === '';
  }

  private keyAction(): string {
    const missing = this.missingKey();
    if (missing === 'unknown') return 'common.refresh';
    if (missing === 'admin_login') return 'security.renewLogin';
    if (missing === 'ssh_access') return 'security.renewSsh';
    return missing === 'both' ? 'auth.registerKey' : 'security.keysRegistered';
  }

  private canRegisterKeys(): boolean {
    return !this.store.previewMode && this.store.trust !== null && this.store.signedIn &&
      !this.store.pairingBusy && !this.store.keysLoading && !this.store.quarantined && !this.hasLocalKeyPair();
  }

  private keyDeviceName(key: TrustedKeyRecord): string {
    if (key.device.length > 0) {
      return key.device;
    }
    return key.label.length > 0 ? key.label : '—';
  }

  private keyPurposeLabel(kind: string): string {
    if (kind === 'admin_login') {
      return this.store.t('security.keyPurposeLogin');
    }
    if (kind === 'ssh_access') {
      return this.store.t('security.keyPurposeSsh');
    }
    return this.store.t('security.keyTypeDevice');
  }

  private keyPurposeTone(kind: string): string {
    if (kind === 'admin_login') {
      return 'info';
    }
    if (kind === 'ssh_access') {
      return 'ok';
    }
    return 'neutral';
  }

  private rawShortKeyId(id: string): string {
    if (id.length <= 12) {
      return id;
    }
    if (id.startsWith('key_')) {
      return 'key_…' + id.slice(id.length - 6);
    }
    return id.slice(0, 4) + '…' + id.slice(id.length - 6);
  }

  private shortKeyId(id: string): string {
    const trimmed = id.trim();
    const candidate = this.rawShortKeyId(trimmed);
    if (candidate === trimmed) {
      return trimmed;
    }
    for (let i = 0; i < this.store.trustedKeys.length; i++) {
      const other = this.store.trustedKeys[i].id.trim();
      if (other !== trimmed && this.rawShortKeyId(other) === candidate) {
        return trimmed;
      }
    }
    return candidate;
  }

  private keyMetaText(key: TrustedKeyRecord): string {
    const base = this.store.t('security.keyId', { 'id': this.shortKeyId(key.id) });
    if (key.label.length > 0 && key.device.length > 0 && key.label !== key.device) {
      return base + ' · ' + key.label;
    }
    return base;
  }

  @Builder
  trustedKeysSection() {
    Column({ space: SPACE_3 }) {
      if (this.store.access.policyRevision > 0) {
        Text(this.store.t('security.policyRevision', { 'rev': this.store.access.policyRevision.toString() }))
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      SectionTitle({ text: this.store.t('security.trustedDevices') })
      Text(this.store.t('security.trustedKeysSubtitle'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .width('100%')
      OmButton({
        label: this.store.t(this.keyAction()),
        kind: 'secondary',
        active: this.canRegisterKeys(),
        busy: this.store.pairingBusy || this.store.keysLoading,
        onTap: () => {
          if (this.store.keyBinding === null) {
            this.store.refreshSecurity();
          } else if (!this.hasLocalKeyPair()) {
            this.store.registerDeviceKeyRequest();
          }
        },
      })
      if (this.hasLocalKeyPair()) {
        Text(this.store.t('security.keysRegisteredHint'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      } else if (this.store.keyBinding === null) {
        if (!this.store.keysLoading && !this.store.previewMode && this.store.pairingError.length === 0) {
          Text(this.store.t('security.checkPairingService'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_status_warn'))
            .width('100%')
        }
      } else if (this.missingKey() !== 'both') {
        Text(this.store.t('security.keysPartialHint'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_status_warn'))
          .width('100%')
      }
      Text(this.store.t('security.keyProtection'))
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
      if (this.store.trustedKeys.length === 0 && this.store.keyBinding !== null) {
        Text(this.store.t('security.noTrustedDevices'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      } else {
        ForEach(this.store.trustedKeys, (key: TrustedKeyRecord) => {
          Column({ space: 6 }) {
            Row({ space: SPACE_2 }) {
              Column({ space: 6 }) {
                Text(this.keyDeviceName(key))
                  .fontSize(FONT_HEADLINE)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.om_ink_primary'))
                  .width('100%')
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                Flex({ wrap: FlexWrap.Wrap, alignItems: ItemAlign.Center }) {
                  Column() {
                    StatusPill({ text: this.keyPurposeLabel(key.kind), tone: this.keyPurposeTone(key.kind) })
                  }
                  .margin({ right: SPACE_2, bottom: 4 })
                  if (this.isThisDeviceKey(key)) {
                    Column() {
                      StatusPill({ text: this.store.t('security.thisDevice'), tone: 'neutral' })
                    }
                    .margin({ right: SPACE_2, bottom: 4 })
                  }
                }
                .width('100%')
                Text(this.keyMetaText(key))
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
            .alignItems(VerticalAlign.Top)
            Text(this.store.t('security.added', { 'time': formatClockTime(key.createdAtMs) }) + ' · ' +
              this.store.t('security.lastUsed', { 'time': formatClockTime(key.lastUsedAtMs) }))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_card'))
          .borderRadius(surfaceRadius(RADIUS_MD))
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
        }, (key: TrustedKeyRecord) => key.id + ':' + key.kind + ':' + this.shortKeyId(key.id) + ':' + (this.isThisDeviceKey(key) ? '1' : '0'))
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
    .transition(arrive(-4))
  }

  @Builder
  sessionsSection() {
    Column({ space: SPACE_3 }) {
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
                text: session.fresh ? this.store.t('security.sessionVerified') : this.store.t('security.sessionNeedsVerify'),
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
          .borderRadius(surfaceRadius(RADIUS_MD))
          .border({ width: 1, color: $r('app.color.om_border_subtle') })
          .alignItems(HorizontalAlign.Start)
        }, (session: SessionRecord) => session.id)
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
    .transition(arrive(-4))
  }

  build() {
    Scroll() {
      Column({ space: SPACE_5 }) {
        BigTitle({ title: this.store.t('settings.securityLink') })
        if (this.store.previewMode) {
          NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
        }
        if (this.store.access.loaded && this.ownRules().length > 0) {
          this.grantsSummary()
        }
        this.accessEditor()
        Disclosure({
          label: this.store.t('security.activeSessions'), expanded: this.sessionsOpen,
          onToggle: () => { this.sessionsOpen = !this.sessionsOpen; },
        })
        if (this.sessionsOpen) {
          this.sessionsSection()
        }
        Disclosure({
          label: this.store.t('security.advancedLogin'), expanded: this.advanced,
          onToggle: () => { this.advanced = !this.advanced; },
        })
        if (this.advanced) {
          this.trustedKeysSection()
        } else if (this.store.pairingError.length > 0) {
          NoticeBar({ text: this.store.t('security.loginCheckFailed'), tone: 'warn' })
        }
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
    .transition(arrive())
  }
}
