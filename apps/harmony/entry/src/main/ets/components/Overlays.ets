// SPDX-License-Identifier: GPL-3.0-or-later
// Modal overlays: Fresh step-up dialog (drafts preserved, inline 403/429 errors),
// device detail sheet (lifecycle actions, typed revoke confirmation, reset
// enrollment recovery), create-device sheet, one-time bundle sheet, generic
// confirmation sheet, and the transient toast bar.

import { appStore, AppStore } from '../services/AppStore';
import { DeviceRecord, deviceDisplayName, actionLabelKey, BundlePayload } from '../services/Models';
import { arrive, settle } from './Motion';
import { surfaceRadius, Disclosure, StatusPill, NoticeBar, OmButton, InlineButton, InfoRow, SectionTitle, SegmentedTabs } from './Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_LG, RADIUS_SM, FONT_HEADLINE, FONT_TITLE3, FONT_TITLE2, FONT_BODY,
  FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_FAMILY_MONO, FIELD_HEIGHT, PRIMARY_BUTTON_HEIGHT, GLASS_FLOAT_BLUR,
  TOUCH_MIN,
} from '../theme/Tokens';
import { DeviceAction, presenceOf, presenceLabelKey, kindLabelKey, formatAddresses, actionAuthClass } from '../core/devices';
import { canViewRemote, canReadFiles } from '../core/grants';
import { formatUtcTimestamp } from '../core/format';
import { formatFingerprintSummary } from '../core/bootstrapLocator';

// ---------- Step-up dialog ----------

@ComponentV2
export struct StepUpDialog {
  @Param store: AppStore = appStore;

  private actionText(): string {
    const st = this.store.stepUp;
    return st !== null ? this.store.t(st.actionLabelKey) : '';
  }

  build() {
    Stack({ alignContent: Alignment.Center }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
      if (this.store.stepUp !== null) {
        Column({ space: SPACE_3 }) {
          Text(this.store.t('stepUp.title'))
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t('stepUp.body'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .width('100%')
          Text(this.actionText())
            .fontSize(FONT_SUBHEAD)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_accent'))
            .width('100%')
          if (this.store.previewMode) {
            NoticeBar({ text: this.store.t('auth.previewNote'), tone: 'warn' })
          }
          TextInput({ placeholder: this.store.t('stepUp.passwordLabel'), text: this.store.stepUp.password })
            .type(InputType.Password)
            .height(FIELD_HEIGHT)
            .width('100%')
            .backgroundColor($r('app.color.om_surface_subtle'))
            .borderRadius(surfaceRadius(RADIUS_SM))
            .fontSize(FONT_BODY)
            .fontColor($r('app.color.om_ink_primary'))
            .placeholderColor($r('app.color.om_ink_tertiary'))
            .onChange((value: string) => {
              if (this.store.stepUp !== null) {
                this.store.stepUp.password = value;
                this.store.stepUp.errorKey = '';
              }
            })
          TextInput({ placeholder: this.store.t('stepUp.codeLabel'), text: this.store.stepUp.code })
            .height(FIELD_HEIGHT)
            .width('100%')
            .maxLength(8)
            .backgroundColor($r('app.color.om_surface_subtle'))
            .borderRadius(surfaceRadius(RADIUS_SM))
            .fontSize(FONT_BODY)
            .fontColor($r('app.color.om_ink_primary'))
            .placeholderColor($r('app.color.om_ink_tertiary'))
            .onChange((value: string) => {
              if (this.store.stepUp !== null) {
                this.store.stepUp.code = value;
                this.store.stepUp.errorKey = '';
              }
            })
          if (this.store.stepUp.errorKey.length > 0) {
            NoticeBar({ text: this.store.t(this.store.stepUp.errorKey), tone: 'danger' })
          }
          Row({ space: SPACE_3 }) {
            Button({ type: ButtonType.Normal }) {
              Text(this.store.t('stepUp.cancel'))
                .fontSize(FONT_BODY)
                .fontColor($r('app.color.om_ink_primary'))
            }
            .layoutWeight(1)
            .height(PRIMARY_BUTTON_HEIGHT)
            .borderRadius(surfaceRadius())
            .backgroundColor($r('app.color.om_surface_subtle'))
            .onClick(() => {
              this.store.cancelStepUp();
            })
            Button({ type: ButtonType.Normal }) {
              Text(this.store.stepUp.busy ? this.store.t('stepUp.working') : this.store.t('stepUp.submit'))
                .fontSize(FONT_BODY)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.om_ink_onaccent'))
            }
            .layoutWeight(1)
            .height(PRIMARY_BUTTON_HEIGHT)
            .borderRadius(surfaceRadius())
            .backgroundColor($r('app.color.om_accent'))
            .enabled(!this.store.stepUp.busy)
            .opacity(this.store.stepUp.busy ? 0.6 : 1)
            .animation(settle())
            .onClick(() => {
              this.store.submitStepUp();
            })
          }
          .width('100%')
        }
        .width('90%')
        .constraintSize({ maxWidth: 420 })
        .transition(arrive(6))
        .padding(SPACE_5)
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(surfaceRadius(RADIUS_LG))
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .alignItems(HorizontalAlign.Start)
      }
    }
    .width('100%')
    .height('100%')
  }
}

// ---------- Device detail sheet ----------

@ComponentV2
export struct DeviceSheet {
  @Param store: AppStore = appStore;

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
        .onClick(() => {
          this.store.closeSheet();
        })
      if (this.store.deviceDetail() !== null) {
        DeviceSheetPanel({ store: this.store })
      }
    }
    .width('100%')
    .height('100%')
  }
}

@ComponentV2
struct DeviceSheetPanel {
  @Param store: AppStore = appStore;
  @Local advanced: boolean = false;

  private device(): DeviceRecord {
    const d = this.store.deviceDetail();
    return d !== null ? d : this.emptyDevice();
  }

  private emptyDevice(): DeviceRecord {
    return {
      id: '', name: '', kind: 'client', status: 'pending', managed: false, online: false, stale: false, lastSeenSec: null,
      ipv4: '', ipv6: '', addressConflict: false, isSelf: false, displayTitle: '', sourceEligible: false, targetEligible: false,
      access: { remote: 'deny', files: 'deny', clipboard: false }, model: '',
    };
  }

  private actions(advanced: boolean): DeviceAction[] {
    return this.store.actionsFor(this.device()).filter((action: DeviceAction) => {
      if (action === 'rename' || action === 'revoke') return false;
      // Keep onboarding, recovery and day-to-day choices one tap away.
      const daily = action === 'enroll' || action === 'enable' || action === 'set-egress' ||
        action === 'reset-enrollment' || action === 'enroll-target';
      return advanced !== daily;
    });
  }

  private hasAction(device: DeviceRecord, action: DeviceAction): boolean {
    return this.store.actionsFor(device).indexOf(action) >= 0;
  }

  private hasFreshAction(device: DeviceRecord): boolean {
    const all = this.store.actionsFor(device);
    for (let i = 0; i < all.length; i++) {
      if (actionAuthClass(all[i]) === 'fresh') {
        return true;
      }
    }
    return false;
  }

  private actionKind(action: DeviceAction): string {
    if (action === 'disable' || action === 'reset-enrollment' || action === 'revoke' || action === 'rotate-token') {
      return 'danger';
    }
    return 'secondary';
  }

  private actionNote(action: DeviceAction): string {
    if (action === 'reset-enrollment') {
      return this.store.t('devices.resetBody');
    }
    if (action === 'rotate-token') {
      return this.store.t('devices.rotateTokenBody');
    }
    if (action === 'rotate-credential') {
      return this.store.t('devices.rotateCredentialBody');
    }
    return '';
  }

  private statusTone(device: DeviceRecord): string {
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

  private addressText(device: DeviceRecord): string {
    const addrs = formatAddresses(this.store.deviceFacts(device));
    if (addrs.length > 0) {
      return addrs.join('\n');
    }
    return this.store.t(device.status === 'pending' ? 'devices.addressPending' : 'devices.noAddress');
  }

  @Builder
  actionButtons(advanced: boolean) {
    ForEach(this.actions(advanced), (action: DeviceAction) => {
      Column({ space: SPACE_2 }) {
        InlineButton({
          label: this.store.t(actionLabelKey(action)),
          kind: this.actionKind(action),
          active: !this.store.actionBusy,
          onTap: () => {
            this.store.triggerDeviceAction(action);
          },
        })
        if (this.actionNote(action).length > 0) {
          Text(this.actionNote(action))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .lineHeight(17)
            .width('100%')
        }
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
    }, (action: DeviceAction) => action)
  }

  private revokeReady(device: DeviceRecord): boolean {
    return this.store.revokeDraft === device.name;
  }

  build() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Text(deviceDisplayName(this.device()))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        StatusPill({
          text: this.store.t(presenceLabelKey(presenceOf(this.store.deviceFacts(this.device())))),
          tone: this.statusTone(this.device()),
        })
      }
      .width('100%')

      Scroll() {
        Column({ space: SPACE_4 }) {
          // Identity block.
          Column({ space: 6 }) {
            InfoRow({ label: this.store.t('devices.kindLabelShort'), value: this.store.t(kindLabelKey(this.device().kind)) })
            InfoRow({ label: this.store.t('devices.addresses'), value: this.addressText(this.device()), mono: true })
          }
          .width('100%')
          .padding(SPACE_4)
          .backgroundColor($r('app.color.om_surface_subtle'))
          .borderRadius(surfaceRadius(RADIUS_MD))

          Row({ space: SPACE_2 }) {
            if (!this.device().isSelf && this.device().status === 'active' && canViewRemote(this.device().access)) {
              InlineButton({
                label: this.store.t('nav.remote'),
                kind: 'primary',
                onTap: () => {
                  this.store.openRemoteForDevice(this.device().id);
                },
              })
            }
            if (!this.device().isSelf && this.device().status === 'active' && canReadFiles(this.device().access)) {
              InlineButton({
                label: this.store.t('nav.files'),
                kind: 'secondary',
                onTap: () => {
                  this.store.openFilesForDevice(this.device().id);
                },
              })
            }
            InlineButton({
              label: this.store.t('devices.copyAddress'),
              kind: 'secondary',
              active: formatAddresses(this.store.deviceFacts(this.device())).length > 0,
              onTap: () => {
                this.store.copyDeviceAddress(this.device());
              },
            })
          }
          .width('100%')

          if (this.store.previewMode) {
            NoticeBar({ text: this.store.t('devices.previewWrite'), tone: 'warn' })
          }
          if (this.store.actionError.length > 0) {
            NoticeBar({ text: this.store.t(this.store.actionError), tone: 'danger' })
          }
          if (this.store.actionNotice.length > 0) {
            NoticeBar({ text: this.store.t(this.store.actionNotice), tone: 'warn' })
          }
          if (!this.store.signedIn) {
            NoticeBar({ text: this.store.t('devices.needSession'), tone: 'info' })
          }

          // Rename.
          if (this.hasAction(this.device(), 'rename')) {
            Column({ space: SPACE_2 }) {
              SectionTitle({ text: this.store.t('devices.renameTitle') })
              Row({ space: SPACE_3 }) {
                TextInput({ placeholder: this.store.t('devices.renamePlaceholder'), text: this.store.renameDraft })
                  .height(FIELD_HEIGHT)
                  .layoutWeight(1)
                  .backgroundColor($r('app.color.om_surface_subtle'))
                  .borderRadius(surfaceRadius(RADIUS_SM))
                  .fontSize(FONT_CALLOUT)
                  .fontColor($r('app.color.om_ink_primary'))
                  .placeholderColor($r('app.color.om_ink_tertiary'))
                  .onChange((value: string) => {
                    this.store.renameDraft = value;
                    this.store.actionError = '';
                  })
                InlineButton({
                  label: this.store.t('devices.rename'),
                  kind: 'secondary',
                  active: !this.store.actionBusy,
                  onTap: () => {
                    this.store.triggerDeviceAction('rename');
                  },
                })
              }
              .width('100%')
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
          }

          this.actionButtons(false)

          Disclosure({
            label: this.store.t('common.advanced'), expanded: this.advanced,
            onToggle: () => {
              this.advanced = !this.advanced;
              if (!this.advanced) this.store.revokeDraft = '';
            },
          })
          if (this.advanced) {
            Column({ space: SPACE_3 }) {
              InfoRow({ label: this.store.t('devices.deviceName'), value: this.device().name, mono: true })
              InfoRow({ label: this.store.t('devices.deviceId'), value: this.device().id, mono: true })
              if (this.store.signedIn && this.hasFreshAction(this.device()) && !this.store.isFreshNow()) {
                NoticeBar({ text: this.store.t('devices.freshHint'), tone: 'info' })
              }
              this.actionButtons(true)
              // Revoke requires typing the immutable device name.
              if (this.hasAction(this.device(), 'revoke')) {
                Column({ space: SPACE_2 }) {
                  SectionTitle({ text: this.store.t('devices.revoke') })
                  Text(this.store.t('devices.revokeBody'))
                    .fontSize(FONT_CAPTION)
                    .fontColor($r('app.color.om_ink_secondary'))
                    .lineHeight(17)
                    .width('100%')
                  TextInput({ placeholder: this.store.t('devices.revokeConfirmPlaceholder'), text: this.store.revokeDraft })
                    .height(FIELD_HEIGHT)
                    .width('100%')
                    .backgroundColor($r('app.color.om_surface_subtle'))
                    .borderRadius(surfaceRadius(RADIUS_SM))
                    .fontSize(FONT_CALLOUT)
                    .fontColor($r('app.color.om_ink_primary'))
                    .placeholderColor($r('app.color.om_ink_tertiary'))
                    .onChange((value: string) => {
                      this.store.revokeDraft = value;
                      this.store.actionError = '';
                    })
                  InlineButton({
                    label: this.store.t('devices.revoke'),
                    kind: 'danger',
                    active: this.revokeReady(this.device()) && !this.store.actionBusy,
                    onTap: () => {
                      this.store.triggerDeviceAction('revoke');
                    },
                  })
                }
                .width('100%')
                .alignItems(HorizontalAlign.Start)
              }
            }
            .width('100%')
            .alignItems(HorizontalAlign.Start)
            .transition(arrive(-4))
          }
        }
        .width('100%')
        .alignItems(HorizontalAlign.Start)
        .padding({ bottom: SPACE_4 })
      }
      .constraintSize({ maxHeight: Math.min(620, Math.max(128, this.store.heightVp - 170)) })
      .scrollBar(BarState.Off)
      .align(Alignment.Top)

      OmButton({
        label: this.store.t('common.close'),
        kind: 'secondary',
        onTap: () => {
          this.store.closeSheet();
        },
      })
    }
    .width('100%')
    .padding({ left: SPACE_5, right: SPACE_5, top: SPACE_5, bottom: SPACE_4 })
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius({ topLeft: RADIUS_LG + 6, topRight: RADIUS_LG + 6 })
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .constraintSize({ maxWidth: 640 })
    .transition(arrive(18))
  }
}

// ---------- Create device sheet ----------

@ComponentV2
export struct CreateSheet {
  @Param store: AppStore = appStore;

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
        .onClick(() => {
          this.store.closeSheet();
        })
      Column({ space: SPACE_3 }) {
        Text(this.store.t('devices.addTitle'))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Scroll() {
          Column({ space: SPACE_3 }) {
            SectionTitle({ text: this.store.t('devices.nameLabel') })
            TextInput({ placeholder: this.store.t('devices.nameLabel'), text: this.store.createName })
              .height(FIELD_HEIGHT)
              .width('100%')
              .backgroundColor($r('app.color.om_surface_subtle'))
              .borderRadius(surfaceRadius(RADIUS_SM))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_primary'))
              .placeholderColor($r('app.color.om_ink_tertiary'))
              .onChange((value: string) => {
                this.store.createName = value.toLowerCase();
                this.store.createError = '';
              })
            Text(this.store.t('devices.nameHint'))
              .fontSize(FONT_CAPTION)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
            SectionTitle({ text: this.store.t('devices.kindLabel') })
            SegmentedTabs({
              options: ['client', 'target', 'proxy_only'],
              labels: [this.store.t('devices.kindClient'), this.store.t('devices.kindTarget'), this.store.t('devices.kindProxyOnly')],
              selected: this.store.createKind,
              compactMode: true,
              onPick: (value: string) => {
                this.store.createKind = value;
                this.store.createError = '';
              },
            })
            SectionTitle({ text: this.store.t('devices.platformLabel') })
            SegmentedTabs({
              options: ['harmonyos', 'android', 'windows', 'linux'],
              labels: ['HarmonyOS', 'Android', 'Windows', 'Linux'],
              selected: this.store.createPlatform,
              compactMode: true,
              onPick: (value: string) => {
                this.store.createPlatform = value;
              },
            })
            if (this.store.previewMode) {
              NoticeBar({ text: this.store.t('devices.previewWrite'), tone: 'warn' })
            } else if (!this.store.isFreshNow()) {
              NoticeBar({ text: this.store.t('devices.freshHint'), tone: 'info' })
            }
            if (this.store.createError.length > 0) {
              NoticeBar({ text: this.store.t(this.store.createError), tone: 'danger' })
            }
          }
          .width('100%')
          .alignItems(HorizontalAlign.Start)
        }
        .width('100%')
        .constraintSize({ maxHeight: Math.max(88, this.store.heightVp - 168) })
        .align(Alignment.Top)
        Row({ space: SPACE_3 }) {
          Button({ type: ButtonType.Normal }) {
            Text(this.store.t('common.cancel'))
              .fontSize(FONT_BODY)
              .fontColor($r('app.color.om_ink_primary'))
          }
          .layoutWeight(1)
          .height(PRIMARY_BUTTON_HEIGHT)
          .borderRadius(surfaceRadius())
          .backgroundColor($r('app.color.om_surface_subtle'))
          .onClick(() => {
            this.store.closeSheet();
          })
          Button({ type: ButtonType.Normal }) {
            Text(this.store.t('devices.create'))
              .fontSize(FONT_BODY)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.om_ink_onaccent'))
          }
          .layoutWeight(1)
          .height(PRIMARY_BUTTON_HEIGHT)
          .borderRadius(surfaceRadius())
          .backgroundColor($r('app.color.om_accent'))
          .onClick(() => {
            this.store.createDevice();
          })
        }
        .width('100%')
      }
      .width('100%')
      .constraintSize({ maxWidth: 560 })
      .padding(SPACE_5)
      .transition(arrive(18))
      .backgroundColor($r('app.color.om_surface_card'))
      .borderRadius({ topLeft: RADIUS_LG + 6, topRight: RADIUS_LG + 6 })
      .border({ width: 1, color: $r('app.color.om_border_subtle') })
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .height('100%')
  }
}

// ---------- Bundle sheet (one-time material, memory only) ----------

@ComponentV2
export struct BundleSheet {
  @Param store: AppStore = appStore;

  private bundle(): BundlePayload | null {
    return this.store.activeBundle;
  }

  private purposeKey(): string {
    const b = this.bundle();
    return b !== null && b.purpose === 'reauth' ? 'onboarding.purposeReauth' : 'onboarding.purposeEnroll';
  }

  private locatorText(): string {
    const b = this.bundle();
    return b !== null ? b.locator : '';
  }

  private jsonText(): string {
    const b = this.bundle();
    return b !== null ? b.rawJson : '';
  }

  private fingerprintText(): string {
    const b = this.bundle();
    return b !== null ? formatFingerprintSummary(b.fingerprint) : '';
  }

  private expiresText(): string {
    const b = this.bundle();
    if (b === null) {
      return '—';
    }
    const parsed = Date.parse(b.expires);
    return Number.isNaN(parsed) ? b.expires : formatUtcTimestamp(parsed);
  }

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
        .onClick(() => {
          this.store.closeSheet();
        })
      if (this.bundle() !== null) {
        Column({ space: SPACE_3 }) {
          Text(this.store.t('bundle.title'))
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          NoticeBar({ text: this.store.t('devices.bundleOnce'), tone: 'warn' })
          if (this.store.previewMode) {
            NoticeBar({ text: this.store.t('devices.previewWrite'), tone: 'warn' })
          }
          Scroll() {
            Column({ space: SPACE_3 }) {
              InfoRow({ label: this.store.t('onboarding.fieldPurpose'), value: this.store.t(this.purposeKey()) })
              InfoRow({ label: this.store.t('onboarding.fieldExpiry'), value: this.expiresText(), mono: true })
              InfoRow({ label: this.store.t('bundle.fingerprintTitle'), value: this.fingerprintText(), mono: true })
              SectionTitle({ text: this.store.t('devices.locatorLabel') })
              Text(this.locatorText())
                .fontSize(FONT_CAPTION)
                .fontFamily(FONT_FAMILY_MONO)
                .fontColor($r('app.color.om_ink_primary'))
                .width('100%')
                .padding(SPACE_3)
                .backgroundColor($r('app.color.om_surface_subtle'))
                .borderRadius(surfaceRadius(RADIUS_SM))
                .copyOption(CopyOptions.LocalDevice)
              SectionTitle({ text: this.store.t('devices.bundleJsonLabel') })
              Text(this.jsonText())
                .fontSize(FONT_CAPTION)
                .fontFamily(FONT_FAMILY_MONO)
                .fontColor($r('app.color.om_ink_secondary'))
                .width('100%')
                .padding(SPACE_3)
                .backgroundColor($r('app.color.om_surface_subtle'))
                .borderRadius(surfaceRadius(RADIUS_SM))
                .copyOption(CopyOptions.LocalDevice)
              NoticeBar({ text: this.store.t('devices.bundleWarn'), tone: 'warn' })
            }
            .width('100%')
          }
          .constraintSize({ maxHeight: this.store.widthVp >= 840 ? 460 : 380 })
          .scrollBar(BarState.Off)
          .align(Alignment.Top)
          Row({ space: SPACE_3 }) {
            InlineButton({
              label: this.store.t('bundle.copyLocator'),
              kind: 'primary',
              onTap: () => {
                this.store.copyActiveBundleLocator();
              },
            })
            InlineButton({
              label: this.store.t('bundle.copyJson'),
              kind: 'secondary',
              onTap: () => {
                this.store.copyActiveBundleJson();
              },
            })
          }
          OmButton({
            label: this.store.t('common.close'),
            kind: 'secondary',
            onTap: () => {
              this.store.closeSheet();
            },
          })
        }
        .width('100%')
        .constraintSize({ maxWidth: 640 })
        .padding(SPACE_5)
        .transition(arrive(18))
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius({ topLeft: RADIUS_LG + 6, topRight: RADIUS_LG + 6 })
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .alignItems(HorizontalAlign.Start)
      }
    }
    .width('100%')
    .height('100%')
  }
}

// ---------- Generic confirmation sheet ----------

@ComponentV2
export struct ConfirmSheet {
  @Param store: AppStore = appStore;

  build() {
    Stack({ alignContent: Alignment.Bottom }) {
      Column()
        .width('100%')
        .height('100%')
        .backgroundColor($r('app.color.om_scrim'))
        .onClick(() => {
          this.store.closeSheet();
        })
      if (this.store.confirm !== null) {
        Column({ space: SPACE_3 }) {
          Text(this.store.t(this.store.confirm.titleKey))
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t(this.store.confirm.bodyKey))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(21)
            .width('100%')
          if (this.store.confirm.errorKey.length > 0) {
            NoticeBar({ text: this.store.t(this.store.confirm.errorKey), tone: 'danger' })
          }
          Row({ space: SPACE_3 }) {
            Button({ type: ButtonType.Normal }) {
              Text(this.store.t('common.cancel'))
                .fontSize(FONT_BODY)
                .fontColor($r('app.color.om_ink_primary'))
            }
            .layoutWeight(1)
            .height(PRIMARY_BUTTON_HEIGHT)
            .borderRadius(surfaceRadius())
            .backgroundColor($r('app.color.om_surface_subtle'))
            .onClick(() => {
              this.store.closeSheet();
            })
            Button({ type: ButtonType.Normal }) {
              Text(this.store.t(this.store.confirm.confirmLabelKey))
                .fontSize(FONT_BODY)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.store.confirm.danger ? $r('app.color.om_status_danger') : $r('app.color.om_ink_onaccent'))
            }
            .layoutWeight(1)
            .height(PRIMARY_BUTTON_HEIGHT)
            .borderRadius(surfaceRadius())
            .backgroundColor(this.store.confirm.danger ? $r('app.color.om_status_danger_soft') : $r('app.color.om_accent'))
            .enabled(!this.store.confirm.busy)
            .onClick(() => {
              this.store.confirmProceed();
            })
          }
          .width('100%')
        }
        .width('100%')
        .constraintSize({ maxWidth: 480 })
        .padding(SPACE_5)
        .transition(arrive(18))
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius({ topLeft: RADIUS_LG + 6, topRight: RADIUS_LG + 6 })
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .alignItems(HorizontalAlign.Start)
      }
    }
    .width('100%')
    .height('100%')
  }
}

// ---------- Toast ----------

@ComponentV2
export struct ToastBar {
  @Param store: AppStore = appStore;

  build() {
    Column() {
      Text(this.store.t(this.store.toastKey))
        .fontSize(FONT_SUBHEAD)
        .fontColor(this.store.toastIsError ? $r('app.color.om_status_danger') : $r('app.color.om_ink_primary'))
        .padding({ left: 16, right: 16, top: 10, bottom: 10 })
        .backgroundColor(this.store.toastIsError ? $r('app.color.om_status_danger_soft') : $r('app.color.om_surface_elevated'))
        .borderRadius(999)
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .shadow({ radius: 16, color: $r('app.color.om_border_strong'), offsetY: 4 })
    }
    .width('100%')
    .padding({ left: 24, right: 24, top: 52 })
    .alignItems(HorizontalAlign.Center)
    .hitTestBehavior(HitTestMode.None)
    .transition(arrive(-8))
  }
}
