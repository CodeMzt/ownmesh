// SPDX-License-Identifier: GPL-3.0-or-later
// Daily controls first. Diagnostics and recovery live under Advanced.

import { arrive } from '../components/Motion';
import { appStore, AppStore } from '../services/AppStore';
import { surfaceRadius, Disclosure, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs, InfoRow } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_SM, FONT_HEADLINE, FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD,
  FONT_CAPTION, FONT_FAMILY_MONO, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE, BREAKPOINT_EXPANDED, BREAKPOINT_MEDIUM,
} from '../theme/Tokens';
import { APP_NAME, APP_VERSION, BUNDLE_NAME, LICENSE_ID, RELEASE_SIGNED } from '../services/BuildInfo';

@ComponentV2
export struct SettingsPage {
  @Param store: AppStore = appStore;
  @Local advanced: boolean = false;
  @Local about: boolean = false;

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private themeOptions(): string[] {
    return ['system', 'light', 'dark'];
  }

  private themeLabels(): string[] {
    return [this.store.t('settings.themeSystem'), this.store.t('settings.themeLight'), this.store.t('settings.themeDark')];
  }

  private languageOptions(): string[] {
    return ['system', 'en', 'zh-CN'];
  }

  private languageLabels(): string[] {
    return [this.store.t('settings.langSystem'), 'English', '简体中文'];
  }

  private signedInLabel(): string {
    if (this.store.signedIn || this.store.previewMode) {
      const name = this.store.trust !== null && this.store.trust.deviceName.length > 0 ? this.store.trust.deviceName :
        (this.store.session.deviceName.length > 0 ? this.store.session.deviceName : this.store.t('overview.self'));
      return this.store.t('settings.accountSignedIn', { 'name': name });
    }
    return this.store.t('settings.accountSignedOut');
  }

  private trustField(field: string): string {
    const trust = this.store.trust;
    if (trust === null) {
      return '';
    }
    if (field === 'instance') {
      return trust.instanceId;
    }
    if (field === 'origin') {
      return trust.origin;
    }
    if (field === 'portal') {
      return trust.portalOrigin;
    }
    if (field === 'internal') {
      return trust.internalOrigin;
    }
    if (field === 'headscale') {
      return trust.headscaleUrl;
    }
    if (field === 'device') {
      return trust.deviceName + ' · ' + trust.deviceId;
    }
    return '';
  }

  private hasTrust(): boolean {
    return this.store.trust !== null;
  }

  @Builder
  accountCard() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Text(this.signedInLabel())
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        InlineButton({
          label: this.store.t('settings.signOut'), kind: 'ghost',
          active: this.store.signedIn || this.store.previewMode,
          onTap: () => { this.store.requestSignOut(); },
        })
      }.width('100%')
      OmButton({
        label: this.store.t('settings.securityLink'), kind: 'secondary',
        onTap: () => { this.store.navigate('security'); },
      })
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  appearanceCard() {
    Column({ space: SPACE_4 }) {
      Column({ space: SPACE_2 }) {
        Text(this.store.t('settings.theme'))
          .fontSize(FONT_SUBHEAD)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        SegmentedTabs({
          options: this.themeOptions(),
          labels: this.themeLabels(),
          selected: this.store.themeMode,
          onPick: (value: string) => {
            if (value === 'light' || value === 'dark') {
              this.store.updateTheme(value);
            } else {
              this.store.updateTheme('system');
            }
          },
        })
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
      Column({ space: SPACE_2 }) {
        Text(this.store.t('settings.language'))
          .fontSize(FONT_SUBHEAD)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        SegmentedTabs({
          options: this.languageOptions(),
          labels: this.languageLabels(),
          selected: this.store.languageMode,
          onPick: (value: string) => {
            if (value === 'en' || value === 'zh-CN') {
              this.store.updateLanguage(value);
            } else {
              this.store.updateLanguage('system');
            }
          },
        })
      }
      .width('100%')
      .alignItems(HorizontalAlign.Start)
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  previewCard() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Text(this.store.t('settings.preview'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        if (this.store.previewMode) {
          StatusPill({ text: this.store.t('common.preview'), tone: 'warn' })
        }
        Toggle({ type: ToggleType.Switch, isOn: this.store.previewMode })
          .selectedColor($r('app.color.om_accent'))
          .onChange((isOn: boolean) => {
            if (isOn !== this.store.previewMode) {
              this.store.updatePreviewMode(isOn);
            }
          })
      }
      .width('100%')
      Text(this.store.t('settings.previewBody'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(20)
        .width('100%')
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  instanceCard() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('settings.instance') })
      if (!this.hasTrust()) {
        Text(this.store.t('settings.notOnboarded'))
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.store.t('overview.setupBody'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
        OmButton({
          label: this.store.t('overview.onboarding'),
          kind: 'secondary',
          onTap: () => {
            this.store.startOnboarding();
          },
        })
      } else {
        InfoRow({ label: this.store.t('settings.instanceId'), value: this.trustField('instance'), mono: true })
        InfoRow({ label: this.store.t('settings.adminOrigin'), value: this.trustField('origin'), mono: true })
        InfoRow({ label: this.store.t('settings.portalOrigin'), value: this.trustField('portal'), mono: true })
        InfoRow({ label: this.store.t('settings.internalOrigin'), value: this.trustField('internal'), mono: true })
        if (this.trustField('headscale').length > 0) {
          InfoRow({ label: this.store.t('settings.headscaleUrl'), value: this.trustField('headscale'), mono: true })
        }
        InfoRow({ label: this.store.t('settings.device'), value: this.trustField('device'), mono: true })
        InfoRow({ label: this.store.t('settings.deviceToken'), value: this.store.t(this.store.previewMode ? 'settings.deviceTokenMissing' : 'settings.deviceTokenStored') })
        OmButton({
          label: this.store.t('overview.onboarding'),
          kind: 'secondary',
          onTap: () => {
            this.store.startOnboarding();
          },
        })
        OmButton({
          label: this.store.t('settings.resetLocal'),
          kind: 'danger',
          onTap: () => {
            this.store.requestForgetNetwork();
          },
        })
      }
      Text(this.store.t('settings.vpnClearBody'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .lineHeight(17)
        .width('100%')
      OmButton({
        label: this.store.t('settings.vpnClear'),
        kind: 'secondary',
        active: !this.store.vpnBusy,
        onTap: () => {
          this.store.requestClearVpn();
        },
      })
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  vpnCard() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('settings.vpn') })
      Row({ space: SPACE_3 }) {
        Text(this.store.vpnSessionPending() ? this.store.t('common.loadingNetwork') :
          this.store.vpnActive() ? this.store.t('overview.vpnConnected') :
          (this.store.vpn.kernelLinked ? this.store.t('overview.vpnStopped') : this.store.t('overview.vpnNotLinked')))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        if (this.store.previewMode) {
          StatusPill({ text: this.store.t('common.preview'), tone: 'warn' })
        }
      }
      .width('100%')
      if (this.store.canManageVpn()) {
        if (this.store.vpnActive()) {
          OmButton({
            label: this.store.t(this.store.vpn.egressAvailable ? 'settings.vpnDisconnectExit' : 'settings.vpnDisconnect'),
            kind: 'secondary',
            active: !this.store.vpnBusy,
            busy: this.store.vpnBusy,
            onTap: () => {
              this.store.toggleVpn();
            },
          })
        } else {
          OmButton({
            label: this.store.t(this.store.vpnAttempt !== null ? 'common.cancel' : 'settings.vpnConnect'),
            kind: 'primary',
            active: this.store.vpnAttempt !== null || !this.store.vpnBusy,
            busy: this.store.vpnBusy && this.store.vpnAttempt === null,
            onTap: () => {
              if (this.store.vpnAttempt !== null) this.store.cancelVpnStart();
              else this.store.toggleVpn();
            },
          })
          OmButton({
            label: this.store.t('settings.vpnConnectExit'),
            kind: 'secondary',
            active: !this.store.vpnBusy,
            busy: this.store.vpnBusy,
            onTap: () => {
              this.store.toggleVpn(true);
            },
          })
        }
      }
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  aboutCard() {
    Column({ space: SPACE_3 }) {
      Row({ space: SPACE_3 }) {
        Image($r('app.media.ownmesh_mark')).width(36).height(36).objectFit(ImageFit.Contain)
        Column({ space: 2 }) {
          Text(APP_NAME)
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t('brand.descriptor'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_secondary'))
            .width('100%')
        }
        .layoutWeight(1)
        .alignItems(HorizontalAlign.Start)
      }
      .width('100%')
      InfoRow({ label: this.store.t('settings.version'), value: APP_VERSION + ' (' + BUNDLE_NAME + ')', mono: true })
      InfoRow({ label: this.store.t('settings.license'), value: LICENSE_ID, mono: true })
      if (!RELEASE_SIGNED) {
        Column({ space: SPACE_2 }) {
          Row({ space: SPACE_2 }) {
            StatusPill({ text: this.store.t('settings.unsignedTitle'), tone: 'warn' })
          }
          Text(this.store.t('settings.unsignedBody'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .width('100%')
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_status_warn_soft'))
        .borderRadius(surfaceRadius())
        .alignItems(HorizontalAlign.Start)
      }
      Text(this.store.t('settings.legal'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .lineHeight(17)
        .width('100%')
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(surfaceRadius(RADIUS_MD))
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
    .transition(arrive(-5))
  }

  build() {
    Scroll() {
      Column({ space: SPACE_3 }) {
        BigTitle({ title: this.store.t('settings.title') })
        if (this.store.previewMode) {
          this.previewCard()
        }
        this.accountCard()
        this.appearanceCard()
        this.vpnCard()
        Disclosure({
          label: this.store.t('common.advanced'), expanded: this.advanced,
          onToggle: () => { this.advanced = !this.advanced; },
        })
        if (this.advanced) {
          Column({ space: SPACE_3 }) {
            this.instanceCard()
            if (!this.store.previewMode) {
              InlineButton({
                label: this.store.t('remote.forgetAll'),
                kind: 'secondary',
                onTap: () => { this.store.requestForgetRemotePasswords(); },
              })
              this.previewCard()
            }
          }
          .width('100%')
          .transition(arrive(-5))
        }
        Disclosure({
          label: this.store.t('settings.about'), expanded: this.about,
          onToggle: () => { this.about = !this.about; },
        })
        if (this.about) {
          this.aboutCard()
        }
      }
      .width('100%')
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_4, bottom: 32 })
      .constraintSize({ maxWidth: 860 })
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
    .transition(arrive())
  }
}
