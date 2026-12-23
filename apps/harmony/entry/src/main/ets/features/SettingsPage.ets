// SPDX-License-Identifier: GPL-3.0-or-later
// Settings & About: account/session, appearance (theme), language, Preview data
// (synthetic design-review mode), this instance (origins, headscale_url, device,
// token presence), VPN state clearing, about (version, license, unsigned-build
// notice, native engine status, legal).

import { appStore, AppStore } from '../services/AppStore';
import { NoticeBar, StatusPill, OmButton, InlineButton, SectionTitle, BigTitle, SegmentedTabs, InfoRow } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, RADIUS_MD, RADIUS_SM, FONT_HEADLINE, FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD,
  FONT_CAPTION, FONT_FAMILY_MONO, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE, BREAKPOINT_EXPANDED, BREAKPOINT_MEDIUM,
} from '../theme/Tokens';
import { APP_NAME, APP_VERSION, BUNDLE_NAME, LICENSE_ID, RELEASE_SIGNED, ENGINE_STATUS } from '../services/BuildInfo';
import { formatClockTime } from '../core/format';

@ComponentV2
export struct SettingsPage {
  @Param store: AppStore = appStore;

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

  private freshLabel(): string {
    return this.store.t(this.store.isFreshNow() ? 'settings.sessionFresh' : 'settings.sessionNotFresh');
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
      SectionTitle({ text: this.store.t('settings.account') })
      Row({ space: SPACE_3 }) {
        Text(this.signedInLabel())
          .fontSize(FONT_HEADLINE)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.om_ink_primary'))
          .layoutWeight(1)
        StatusPill({ text: this.freshLabel(), tone: this.store.isFreshNow() ? 'ok' : 'warn' })
      }
      .width('100%')
      if (this.store.session.freshUntilMs > 0) {
        Text(this.store.t('security.freshUntil', { 'time': formatClockTime(this.store.session.freshUntilMs) }))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      Text(this.store.t('security.sessionsSubtitle'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .lineHeight(17)
        .width('100%')
      OmButton({
        label: this.store.t('settings.signOut'),
        kind: 'secondary',
        active: this.store.signedIn || this.store.previewMode,
        onTap: () => {
          this.store.requestSignOut();
        },
      })
      InlineButton({
        label: this.store.t('settings.securityLink'),
        kind: 'ghost',
        onTap: () => {
          this.store.navigate('security');
        },
      })
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  appearanceCard() {
    Column({ space: SPACE_4 }) {
      SectionTitle({ text: this.store.t('settings.appearance') })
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
    .borderRadius(RADIUS_MD)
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
    .borderRadius(RADIUS_MD)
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
        Text(this.store.t('overview.onboarding'))
          .fontSize(FONT_CAPTION)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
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
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  vpnCard() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('settings.vpn') })
      Row({ space: SPACE_3 }) {
        Text(this.store.vpn.state === 'connected' || this.store.vpn.state === 'overlay_only' ? this.store.t('overview.vpnConnected') :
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
            label: this.store.t('settings.vpnConnect'),
            kind: 'primary',
            active: !this.store.vpnBusy,
            busy: this.store.vpnBusy,
            onTap: () => {
              this.store.toggleVpn();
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
      Text(this.store.t('settings.vpnClearBody'))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_tertiary'))
        .lineHeight(17)
        .width('100%')
      OmButton({
        label: this.store.t('settings.vpnClear'),
        kind: 'secondary',
        onTap: () => {
          this.store.requestClearVpn();
        },
      })
    }
    .width('100%')
    .padding(SPACE_5)
    .backgroundColor($r('app.color.om_surface_card'))
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  aboutCard() {
    Column({ space: SPACE_3 }) {
      SectionTitle({ text: this.store.t('settings.about') })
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
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('settings.nativeStatus') })
        Row({ space: SPACE_2 }) {
          Text(this.store.t('settings.nativeRemote'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_primary'))
            .layoutWeight(1)
          StatusPill({ text: this.store.t('settings.notLinked'), tone: 'warn' })
        }
        .width('100%')
        Row({ space: SPACE_2 }) {
          Text(this.store.t('settings.nativeVpn'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_primary'))
            .layoutWeight(1)
          StatusPill({ text: this.store.t('settings.notLinked'), tone: 'warn' })
        }
        .width('100%')
        Text(this.store.t('settings.engine') + ': ' + ENGINE_STATUS)
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      .width('100%')
      .padding(SPACE_4)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(RADIUS_SM)
      .alignItems(HorizontalAlign.Start)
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
        .borderRadius(12)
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
    .borderRadius(RADIUS_MD)
    .border({ width: 1, color: $r('app.color.om_border_subtle') })
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Scroll() {
      Column({ space: SPACE_5 }) {
        BigTitle({ title: this.store.t('settings.title'), subtitle: this.store.t('settings.subtitle') })
        if (this.store.previewMode) {
          NoticeBar({ text: this.store.t('shell.previewHint'), tone: 'warn' })
        }
        this.accountCard()
        this.appearanceCard()
        this.previewCard()
        this.instanceCard()
        this.vpnCard()
        this.aboutCard()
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
  }
}
