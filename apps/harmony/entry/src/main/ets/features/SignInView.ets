// SPDX-License-Identifier: GPL-3.0-or-later
// Paired devices can sign in directly. Registration requires an authenticated
// session and lives on the Security page.

import { arrive } from '../components/Motion';
import { appStore, AppStore } from '../services/AppStore';
import { surfaceRadius, Disclosure, NoticeBar, OmButton, InlineButton } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, SPACE_6, RADIUS_LG, RADIUS_SM, FONT_TITLE2, FONT_HEADLINE, FONT_BODY,
  FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_FAMILY_MONO, FIELD_HEIGHT, PRIMARY_BUTTON_HEIGHT,
  CONTENT_PADDING_COMPACT,
} from '../theme/Tokens';

@ComponentV2
export struct SignInView {
  @Param store: AppStore = appStore;
  @Local advanced: boolean = false;
  @Local passwordOpen: boolean = false;

  private deviceLogin(): boolean {
    return !this.store.previewMode && this.store.trust !== null;
  }

  private available(): boolean {
    return !this.store.signInBusy && !this.store.vpnBusy;
  }

  private offerConnection(): boolean {
    return this.store.canManageVpn() && !this.store.vpnActive();
  }

  // Keep the same feedback row through a retry. Never infer a connection
  // from an error clearing or from the tunnel starting.
  private feedbackKey(): string {
    if (this.store.signInError.length > 0) return this.store.signInError;
    if (this.store.vpnSessionPending()) return 'settings.vpnCheckingService';
    if (!this.offerConnection() || !this.store.vpnBusy) return '';
    return this.store.vpnAttempt !== null ? 'common.loadingNetwork' : 'common.working';
  }

  private networkLabel(): string {
    const trust = this.store.trust;
    return trust === null ? '' : trust.deviceName + ' · ' + trust.origin;
  }

  @Builder
  passwordForm() {
    Column({ space: SPACE_3 }) {
      Text(this.store.t('auth.passwordLabel'))
        .fontSize(FONT_SUBHEAD)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.om_ink_secondary'))
        .width('100%')
      TextInput({ placeholder: this.store.t('auth.passwordPlaceholder'), text: this.store.signInPassword })
        .type(InputType.Password)
        .enabled(!this.store.signInBusy)
        .height(FIELD_HEIGHT)
        .width('100%')
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(surfaceRadius(RADIUS_SM))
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
        .type(InputType.Number)
        .enabled(!this.store.signInBusy)
        .height(FIELD_HEIGHT)
        .width('100%')
        .maxLength(8)
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(surfaceRadius(RADIUS_SM))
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
      OmButton({
        label: this.store.t(this.store.signInBusy && !this.store.vpnBusy && !this.store.pairingBusy ?
          'auth.signingIn' : 'auth.passwordSignIn'),
        kind: 'secondary',
        active: this.available(),
        onTap: () => {
          this.store.signIn();
        },
      })
    }
    .width('100%')
    .transition(arrive(-4))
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
          if (this.store.trust !== null) {
            Text(this.networkLabel())
              .fontSize(FONT_CAPTION)
              .fontFamily(FONT_FAMILY_MONO)
              .fontColor($r('app.color.om_ink_tertiary'))
              .width('100%')
              .maxLines(1)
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
                active: this.available(),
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
          if (this.offerConnection()) {
            Column({ space: SPACE_2 }) {
              OmButton({
                label: this.store.t(this.store.vpnAttempt !== null ? 'common.cancel' : 'settings.vpnConnect'),
                kind: 'primary',
                active: this.store.vpnAttempt !== null || this.available(),
                busy: this.store.vpnBusy && this.store.vpnAttempt === null,
                onTap: () => {
                  if (this.store.vpnAttempt !== null) this.store.cancelVpnStart();
                  else this.store.toggleVpn();
                },
              })
              OmButton({
                label: this.store.t('settings.vpnConnectExit'),
                kind: 'secondary',
                active: this.available(),
                busy: this.store.vpnBusy,
                onTap: () => {
                  this.store.toggleVpn(true);
                },
              })
            }
            .width('100%')
          }
          if (this.feedbackKey().length > 0) {
            NoticeBar({ text: this.store.t(this.feedbackKey()), tone: this.store.signInError.length > 0 ? 'danger' : 'info' })
          }
          if (this.store.vpnActive() && (this.store.signInError === 'settings.vpnServicePending' ||
            this.store.vpnSessionPending())) {
            OmButton({
              label: this.store.t(this.store.vpnAttempt !== null ? 'common.cancel' : 'common.retry'),
              kind: 'secondary',
              active: this.store.vpnAttempt !== null || this.available(),
              onTap: () => {
                if (this.store.vpnAttempt !== null) this.store.cancelVpnStart();
                else this.store.retrySessionCheck();
              },
            })
          }
          if (this.deviceLogin()) {
            OmButton({
              label: this.store.t(this.store.pairingBusy ? 'auth.signingIn' : 'auth.deviceSignIn'),
              kind: this.offerConnection() ? 'ghost' : 'primary',
              active: this.available(),
              busy: this.store.pairingBusy,
              onTap: () => {
                this.store.signInWithDeviceKey();
              },
            })
          }
          if (this.deviceLogin()) {
            Disclosure({
              label: this.store.t('auth.usePassword'), expanded: this.passwordOpen,
              onToggle: () => {
                this.passwordOpen = !this.passwordOpen;
                if (!this.passwordOpen) {
                  this.store.signInPassword = '';
                  this.store.signInCode = '';
                }
              },
            })
          }
          if (!this.deviceLogin() || this.passwordOpen) {
            this.passwordForm()
          }
          if (this.store.canManageVpn() && this.store.vpnActive()) {
            OmButton({
              label: this.store.t(this.store.vpn.egressAvailable ? 'settings.vpnDisconnectExit' : 'settings.vpnDisconnect'),
              kind: 'secondary',
              active: this.available(),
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
        .borderRadius(surfaceRadius(RADIUS_LG))
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
        .alignItems(HorizontalAlign.Start)
        Column({ space: SPACE_2 }) {
          Disclosure({
            label: this.store.t('common.advanced'), expanded: this.advanced,
            onToggle: () => { this.advanced = !this.advanced; },
          })
          if (this.advanced) {
            Column({ space: SPACE_2 }) {
              if (this.deviceLogin()) {
                Text(this.store.t('auth.pairedHint'))
                  .fontSize(FONT_CAPTION)
                  .fontColor($r('app.color.om_ink_secondary'))
                  .lineHeight(18)
                  .width('100%')
              }
              InlineButton({
                label: this.store.t('settings.resetLocal'),
                kind: 'ghost',
                active: this.available(),
                onTap: () => {
                  this.store.requestForgetNetwork();
                },
              })
            }
            .width('100%')
            .transition(arrive(-4))
          }
        }
        .width('100%')
        .constraintSize({ maxWidth: 440 })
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
    .transition(arrive())
  }
}
