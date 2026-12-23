// SPDX-License-Identifier: GPL-3.0-or-later
// Sign-in gate after onboarding: password + optional TOTP (Fresh session), restore
// quarantine banner, and honest disabled affordances for device-key sign-in and
// pairing-key registration (both need the native HUKS signer, not linked yet).

import { appStore, AppStore } from '../services/AppStore';
import { NoticeBar, OmButton, InlineButton } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, SPACE_6, RADIUS_LG, RADIUS_SM, FONT_TITLE2, FONT_HEADLINE, FONT_BODY,
  FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_FAMILY_MONO, FIELD_HEIGHT, PRIMARY_BUTTON_HEIGHT,
  CONTENT_PADDING_COMPACT,
} from '../theme/Tokens';

@ComponentV2
export struct SignInView {
  @Param store: AppStore = appStore;

  private originHost(): string {
    return this.store.trust !== null ? this.store.trust.instanceId : '';
  }

  private deviceName(): string {
    return this.store.trust !== null ? this.store.trust.deviceName : '';
  }

  build() {
    Scroll() {
      Column({ space: SPACE_4 }) {
        Image($r('app.media.ownmesh_wordmark')).width(176).height(32).objectFit(ImageFit.Contain)
        Column({ space: SPACE_3 }) {
          Text(this.store.t('auth.title'))
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .width('100%')
          Text(this.store.t('auth.subtitle'))
            .fontSize(FONT_CALLOUT)
            .fontColor($r('app.color.om_ink_secondary'))
            .lineHeight(20)
            .width('100%')
          if (this.store.trust !== null) {
            Text(this.deviceName() + ' · ' + this.originHost())
              .fontSize(FONT_CAPTION)
              .fontFamily(FONT_FAMILY_MONO)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
              .maxLines(2)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
          }
          if (this.store.quarantined) {
            Column({ space: SPACE_2 }) {
              Text(this.store.t('quarantine.title'))
                .fontSize(FONT_HEADLINE)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.om_status_warn'))
                .width('100%')
              Text(this.store.t('quarantine.body'))
                .fontSize(FONT_CALLOUT)
                .fontColor($r('app.color.om_ink_secondary'))
                .lineHeight(20)
                .width('100%')
              InlineButton({
                label: this.store.t('quarantine.retryStatus'),
                kind: 'secondary',
                onTap: () => {
                  this.store.retrySessionCheck();
                },
              })
            }
            .width('100%')
            .padding(SPACE_4)
            .backgroundColor($r('app.color.om_status_warn_soft'))
            .borderRadius(12)
            .alignItems(HorizontalAlign.Start)
          }
          if (this.store.previewMode) {
            NoticeBar({ text: this.store.t('auth.previewNote'), tone: 'warn' })
          }
          if (this.store.canManageVpn() && !this.store.vpnActive()) {
            Column({ space: SPACE_2 }) {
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
            .width('100%')
          }
          Text(this.store.t('auth.passwordLabel'))
            .fontSize(FONT_SUBHEAD)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_secondary'))
            .width('100%')
          TextInput({ placeholder: this.store.t('auth.passwordPlaceholder'), text: this.store.signInPassword })
            .type(InputType.Password)
            .height(FIELD_HEIGHT)
            .width('100%')
            .backgroundColor($r('app.color.om_surface_subtle'))
            .borderRadius(RADIUS_SM)
            .fontSize(FONT_BODY)
            .fontColor($r('app.color.om_ink_primary'))
            .placeholderColor($r('app.color.om_ink_tertiary'))
            .onChange((value: string) => {
              this.store.signInPassword = value;
              this.store.signInError = '';
            })
          Text(this.store.t('auth.codeLabel'))
            .fontSize(FONT_SUBHEAD)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.om_ink_secondary'))
            .width('100%')
          TextInput({ placeholder: this.store.t('auth.codePlaceholder'), text: this.store.signInCode })
            .height(FIELD_HEIGHT)
            .width('100%')
            .maxLength(8)
            .backgroundColor($r('app.color.om_surface_subtle'))
            .borderRadius(RADIUS_SM)
            .fontSize(FONT_BODY)
            .fontColor($r('app.color.om_ink_primary'))
            .placeholderColor($r('app.color.om_ink_tertiary'))
            .onChange((value: string) => {
              this.store.signInCode = value;
              this.store.signInError = '';
            })
          Text(this.store.t('auth.totpHint'))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .width('100%')
          if (this.store.signInError.length > 0) {
            NoticeBar({ text: this.store.signInError.indexOf('.') >= 0 ? this.store.t(this.store.signInError) : this.store.signInError, tone: 'danger' })
          }
          OmButton({
            label: this.store.signInBusy ? this.store.t('auth.signingIn') : this.store.t('auth.signIn'),
            kind: 'primary',
            busy: this.store.signInBusy,
            onTap: () => {
              this.store.signIn();
            },
          })
          OmButton({
            label: this.store.t('auth.deviceKeySignIn'),
            kind: 'secondary',
            active: !this.store.previewMode && this.store.trust !== null && !this.store.signInBusy,
            busy: this.store.pairingBusy,
            onTap: () => {
              this.store.signInWithDeviceKey();
            },
          })
          Text(this.store.t('auth.deviceKeyHint') + ' (HUKS P-256 · hardware unverified)')
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .lineHeight(17)
            .width('100%')
          OmButton({
            label: this.store.t('auth.registerKey'),
            kind: 'secondary',
            active: false,
            onTap: () => {
            },
          })
          Text(this.store.t('security.saveNeedsLogin') + ' (HUKS P-256 · hardware unverified)')
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .lineHeight(17)
            .width('100%')
          if (this.store.canManageVpn() && this.store.vpnActive()) {
            OmButton({
              label: this.store.t(this.store.vpn.egressAvailable ? 'settings.vpnDisconnectExit' : 'settings.vpnDisconnect'),
              kind: 'secondary',
              active: !this.store.vpnBusy,
              busy: this.store.vpnBusy,
              onTap: () => {
                this.store.toggleVpn();
              },
            })
          }
        }
        .width('100%')
        .constraintSize({ maxWidth: 440 })
        .padding(SPACE_6)
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(RADIUS_LG)
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .alignItems(HorizontalAlign.Start)
        InlineButton({
          label: this.store.t('settings.resetLocal'),
          kind: 'ghost',
          onTap: () => {
            this.store.requestForgetNetwork();
          },
        })
      }
      .width('100%')
      .padding({ left: CONTENT_PADDING_COMPACT, right: CONTENT_PADDING_COMPACT, top: SPACE_6, bottom: 40 })
      .alignItems(HorizontalAlign.Center)
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .backgroundColor($r('app.color.om_surface_canvas'))
  }
}
