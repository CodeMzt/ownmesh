// SPDX-License-Identifier: GPL-3.0-or-later
// Onboarding flow: entry (QR / locator / manual bundle <= 8 KiB) -> local locator
// review -> explicit "Fetch bundle" -> full bundle confirmation -> gated apply
// (two-phase join -> VPN -> final poll -> switch/restart VPN, proxy_only single
// phase, reauth refresh) with neutral error/unavailable/consumed/disabled copy.
// No request happens before the explicit fetch, manual JSON never fetches, and
// nothing is stored before the full confirmation and native signature check.

import { appStore, AppStore } from '../services/AppStore';
import { BundleValidation, BootstrapBundleView, AuthorityKeyView } from '../core/bundleRules';
import { formatFingerprintSummary } from '../core/bootstrapLocator';
import { OnboardingStage } from '../core/onboardingMachine';
import { NoticeBar, StatusPill, OmButton, InlineButton, InfoRow, SectionTitle } from '../components/Ui';
import {
  SPACE_2, SPACE_3, SPACE_4, SPACE_5, SPACE_6, RADIUS_MD, RADIUS_LG, RADIUS_SM, RADIUS_PILL, FONT_TITLE2, FONT_TITLE3,
  FONT_HEADLINE, FONT_BODY, FONT_CALLOUT, FONT_SUBHEAD, FONT_CAPTION, FONT_DISPLAY, FONT_MONO, FONT_FAMILY_MONO,
  FIELD_HEIGHT, PRIMARY_BUTTON_HEIGHT, CONTENT_PADDING_COMPACT, CONTENT_PADDING_WIDE, BREAKPOINT_EXPANDED, BREAKPOINT_MEDIUM,
} from '../theme/Tokens';
import { formatUtcTimestamp } from '../core/format';

const PROGRESS_KEYS: string[] = [
  'onboarding.reviewLocator',
  'bundle.fetchBundle',
  'onboarding.confirmTitle',
  'onboarding.applyTitle',
  'onboarding.stepRestartVpn',
  'onboarding.doneTitle',
];

@ComponentV2
export struct OnboardingView {
  @Param store: AppStore = appStore;

  private pagePadding(): number {
    return this.store.widthVp >= BREAKPOINT_EXPANDED ? CONTENT_PADDING_WIDE : CONTENT_PADDING_COMPACT;
  }

  private panelWidth(): string {
    return this.store.widthVp >= BREAKPOINT_MEDIUM ? '86%' : '100%';
  }

  private progressStep(): number {
    return this.store.onboardingStep();
  }

  private bundle(): BootstrapBundleView | null {
    const pending: BundleValidation | null = this.store.pendingBundle;
    if (pending === null || pending.bundle === null) {
      return null;
    }
    return pending.bundle;
  }

  private fullFingerprintText(): string {
    const pending = this.store.pendingBundle;
    if (pending !== null && pending.fingerprint.length > 0) {
      return this.store.fingerprintGroups().join(' ');
    }
    if (this.store.locatorReview !== null) {
      return this.store.fingerprintGroups().join(' ');
    }
    return '';
  }

  private fingerprintSummaryText(): string {
    const pending = this.store.pendingBundle;
    if (pending !== null && pending.fingerprint.length === 64) {
      return formatFingerprintSummary(pending.fingerprint);
    }
    if (this.store.locatorReview !== null) {
      return this.store.locatorReview.fingerprintSummary;
    }
    return '';
  }

  private expiresText(): string {
    const bundle = this.bundle();
    if (bundle === null) {
      return '—';
    }
    const parsed = Date.parse(bundle.expires);
    return Number.isNaN(parsed) ? bundle.expires : formatUtcTimestamp(parsed);
  }

  private purposeTextKey(): string {
    const bundle = this.bundle();
    return bundle !== null && bundle.purpose === 'reauth' ? 'onboarding.purposeReauth' : 'onboarding.purposeEnroll';
  }

  private deviceLine(): string {
    const bundle = this.bundle();
    return bundle !== null ? bundle.deviceName + ' · ' + bundle.deviceId : '';
  }

  private deviceKind(): string {
    const bundle = this.bundle();
    return bundle !== null ? bundle.deviceKind : '';
  }

  private bundleField(field: string): string {
    const bundle = this.bundle();
    if (bundle === null) {
      return '';
    }
    if (field === 'instance') {
      return bundle.instanceId;
    }
    if (field === 'portal') {
      return bundle.portalOrigin;
    }
    if (field === 'admin') {
      return bundle.origin;
    }
    if (field === 'internal') {
      return bundle.internalOrigin;
    }
    if (field === 'headscale') {
      return bundle.headscaleUrl;
    }
    return '';
  }

  private dnsRuleCount(): number {
    const bundle = this.bundle();
    return bundle !== null ? bundle.dnsRuleCount : 0;
  }

  private authorityKeys(): AuthorityKeyView[] {
    const bundle = this.bundle();
    return bundle !== null ? bundle.authorityKeys : [];
  }

  private signatureOk(): boolean {
    return this.store.pendingTrust !== null && this.store.pendingTrust.ok;
  }

  private canContinue(): boolean {
    const validation = this.store.pendingBundle;
    return validation !== null && validation.ok && this.signatureOk();
  }

  private signatureTone(): string {
    if (this.signatureOk()) {
      return this.store.onboardingPreviewSim ? 'warn' : 'ok';
    }
    return 'danger';
  }

  private signatureTextKey(): string {
    if (this.signatureOk()) {
      return this.store.onboardingPreviewSim ? 'onboarding.checkSignaturePreview' : 'onboarding.checkSignature';
    }
    return 'onboarding.checkSignatureNative';
  }

  private checkTone(passed: boolean): string {
    return passed ? 'ok' : 'danger';
  }

  private locatorHost(): string {
    return this.store.locatorReview !== null ? this.store.locatorReview.portalHost : '';
  }

  private locatorOrigin(): string {
    return this.store.locatorReview !== null ? this.store.locatorReview.s : '';
  }

  // --- apply flow steps ---

  private applyStepKeys(): string[] {
    if (this.store.onboarding.mode === 'enroll_overlay') {
      return ['onboarding.stepJoin', 'onboarding.stepVpn', 'onboarding.stepPoll', 'onboarding.stepFinal',
        'onboarding.stepRestartVpn', 'onboarding.stepSignIn'];
    }
    return ['onboarding.stepFinal', 'onboarding.stepRestartVpn', 'onboarding.stepSignIn'];
  }

  private applyStepDone(): number {
    const stage = this.store.onboarding.stage;
    if (this.store.onboarding.mode === 'enroll_overlay') {
      if (stage === 'joining') {
        return 1;
      }
      if (stage === 'polling_final' || stage === 'pending_activation') {
        return 2;
      }
      if (stage === 'switching') {
        return 3;
      }
      if (stage === 'restarting_vpn') {
        return 4;
      }
      if (stage === 'signing_in' || stage === 'connected' || stage === 'overlay_only') {
        return 5;
      }
      if (stage === 'failed' || stage === 'stopped') {
        return this.store.onboarding.profiles.joinFetched ? (this.store.onboarding.profiles.switched ? 4 : 2) : 0;
      }
      return 0;
    }
    if (stage === 'switching') {
      return 0;
    }
    if (stage === 'restarting_vpn') {
      return 1;
    }
    if (stage === 'signing_in' || stage === 'connected' || stage === 'overlay_only') {
      return 2;
    }
    if (stage === 'failed' || stage === 'stopped') {
      return this.store.onboarding.profiles.switched ? 2 : 0;
    }
    return 0;
  }

  private applyStepTone(index: number): string {
    if (index < this.applyStepDone()) {
      return 'ok';
    }
    if (index === this.applyStepDone()) {
      return 'warn';
    }
    return 'neutral';
  }

  // --- result copy mapping ---

  private errorCode(): string {
    return this.store.onboarding.errorCode;
  }

  private resultTitleKey(): string {
    const code = this.errorCode();
    if (code === 'bundle_unavailable') {
      return 'onboarding.unavailableTitle';
    }
    if (code === 'bundle_fetch_failed') {
      return 'onboarding.fetchFailedTitle';
    }
    if (code === 'bootstrap_consumed') {
      return 'onboarding.consumedTitle';
    }
    if (code === 'device_disabled') {
      return 'onboarding.disabledTitle';
    }
    if (code === 'vpn_not_linked') {
      return 'onboarding.applyUnavailable';
    }
    if (this.store.onboarding.stage === 'pending_activation') {
      return 'onboarding.pendingTitle';
    }
    return 'errors.bootstrapInvalid';
  }

  private resultBodyKey(): string {
    if (this.store.onboardingError.length > 0) {
      return this.store.onboardingError;
    }
    const code = this.errorCode();
    if (code === 'bundle_unavailable') {
      return 'onboarding.unavailableBody';
    }
    if (code === 'bundle_fetch_failed' || code === 'poll_failed') {
      return 'onboarding.fetchFailedBody';
    }
    if (code === 'bootstrap_consumed') {
      return 'onboarding.consumedBody';
    }
    if (code === 'device_disabled') {
      return 'onboarding.disabledBody';
    }
    if (code === 'vpn_not_linked') {
      return 'onboarding.applyUnavailableBody';
    }
    if (code === 'native_trust_missing') {
      return 'onboarding.nativeTrustMissing';
    }
    if (this.store.onboarding.stage === 'pending_activation') {
      return 'onboarding.pendingBody';
    }
    return 'errors.bootstrapInvalid';
  }

  private resultTone(): string {
    const code = this.errorCode();
    if (code === 'vpn_not_linked' || code === 'bundle_unavailable' || code === 'bootstrap_consumed' || code === 'device_disabled') {
      return 'warn';
    }
    return 'danger';
  }

  private showRetryFetch(): boolean {
    return this.errorCode() === 'bundle_fetch_failed' && this.store.locatorReview !== null;
  }

  private showRetryPoll(): boolean {
    return (this.store.onboarding.stage === 'pending_activation' || this.errorCode() === 'poll_failed') &&
      this.store.onboardingPreviewSim;
  }

  private showPreviewSimulate(): boolean {
    return this.store.previewMode && this.store.onboardingMode === 'entry';
  }

  private rebootstrap(): boolean {
    return this.store.trust !== null || this.store.pendingBundle !== null && this.store.onboarding.mode === 'reauth';
  }

  // --- sections ---

  @Builder
  progressHeader() {
    Column({ space: SPACE_2 }) {
      Row({ space: 4 }) {
        ForEach(PROGRESS_KEYS, (key: string, index: number) => {
          Column()
            .height(4)
            .layoutWeight(1)
            .backgroundColor(index <= this.progressStep() ? $r('app.color.om_accent') : $r('app.color.om_border_strong'))
            .borderRadius(2)
        }, (key: string, index: number) => key + index.toString())
      }
      .width('100%')
      Text(this.store.t(PROGRESS_KEYS[Math.min(this.progressStep(), PROGRESS_KEYS.length - 1)]))
        .fontSize(FONT_CAPTION)
        .fontColor($r('app.color.om_ink_secondary'))
        .width('100%')
    }
    .width('100%')
  }

  @Builder
  entrySection() {
    Column({ space: SPACE_4 }) {
      Image($r('app.media.ownmesh_wordmark')).width(176).height(32).objectFit(ImageFit.Contain).alignSelf(ItemAlign.Start)
      Text(this.store.t('onboarding.title'))
        .fontSize(FONT_DISPLAY - 2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('onboarding.entryBody'))
        .fontSize(FONT_BODY)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(23)
        .width('100%')
      if (this.store.previewMode) {
        NoticeBar({ text: this.store.t('onboarding.previewSimNote'), tone: 'warn' })
      }
      OmButton({
        label: this.store.t('onboarding.scanQr'),
        kind: 'primary',
        onTap: () => {
          this.store.onboardingScanQr();
        },
      })
      SectionTitle({ text: this.store.t('onboarding.pasteLocator') })
      TextInput({ placeholder: this.store.t('onboarding.locatorPlaceholder'), text: this.store.onboardingLocatorInput })
        .height(FIELD_HEIGHT)
        .width('100%')
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_SM)
        .fontSize(FONT_CALLOUT)
        .fontFamily(FONT_FAMILY_MONO)
        .fontColor($r('app.color.om_ink_primary'))
        .placeholderColor($r('app.color.om_ink_tertiary'))
        .onChange((value: string) => {
          this.store.onboardingLocatorInput = value;
          this.store.onboardingError = '';
        })
      if (this.store.onboardingError.length > 0) {
        NoticeBar({ text: this.store.t(this.store.onboardingError), tone: 'danger' })
      }
      OmButton({
        label: this.store.t('onboarding.reviewLocator'),
        kind: 'secondary',
        onTap: () => {
          this.store.onboardingSubmitLocator();
        },
      })
      Divider().color($r('app.color.om_border_subtle'))
      SectionTitle({ text: this.store.t('bundle.manualImportTitle') })
      Text(this.store.t('onboarding.manualBody'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(20)
        .width('100%')
      OmButton({
        label: this.store.t('onboarding.manualContinue'),
        kind: 'secondary',
        onTap: () => {
          this.store.onboardingSetMode('manual');
        },
      })
      if (this.showPreviewSimulate()) {
        OmButton({
          label: this.store.t('onboarding.previewSimulate'),
          kind: 'secondary',
          onTap: () => {
            this.store.previewSimulateOnboarding();
          },
        })
      }
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  manualSection() {
    Column({ space: SPACE_4 }) {
      Text(this.store.t('bundle.manualImportTitle'))
        .fontSize(FONT_TITLE2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('onboarding.manualBody'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(20)
        .width('100%')
      TextArea({ placeholder: this.store.t('bundle.pasteJson'), text: this.store.onboardingManualInput })
        .height(180)
        .width('100%')
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_SM)
        .fontSize(FONT_CAPTION)
        .fontFamily(FONT_FAMILY_MONO)
        .fontColor($r('app.color.om_ink_primary'))
        .placeholderColor($r('app.color.om_ink_tertiary'))
        .onChange((value: string) => {
          this.store.onboardingManualInput = value;
          this.store.onboardingError = '';
        })
      if (this.store.onboardingError.length > 0) {
        NoticeBar({ text: this.store.t(this.store.onboardingError), tone: 'danger' })
      }
      OmButton({
        label: this.store.t('onboarding.manualContinue'),
        kind: 'primary',
        onTap: () => {
          this.store.onboardingSubmitManual();
        },
      })
      OmButton({
        label: this.store.t('bundle.importFile'),
        kind: 'secondary',
        onTap: () => {
          this.store.onboardingPickFile();
        },
      })
      OmButton({
        label: this.store.t('common.back'),
        kind: 'ghost',
        onTap: () => {
          this.store.onboardingSetMode('entry');
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  reviewSection() {
    Column({ space: SPACE_4 }) {
      Text(this.store.t('onboarding.reviewTitle'))
        .fontSize(FONT_TITLE2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('onboarding.portalHost') })
        Text(this.locatorHost())
          .fontSize(FONT_TITLE3)
          .fontWeight(FontWeight.Bold)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        Text(this.locatorOrigin())
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_secondary'))
          .width('100%')
      }
      .width('100%')
      .padding(SPACE_4)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(RADIUS_MD)
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('onboarding.fingerprintSummary') })
        Text(this.fingerprintSummaryText())
          .fontSize(FONT_TITLE3)
          .fontWeight(FontWeight.Bold)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
          .copyOption(CopyOptions.LocalDevice)
        Text(this.fullFingerprintText())
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(18)
          .width('100%')
          .copyOption(CopyOptions.LocalDevice)
      }
      .width('100%')
      .padding(SPACE_4)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(RADIUS_MD)
      NoticeBar({ text: this.store.t('onboarding.compareBeforeFetch'), tone: 'warn' })
      Text(this.store.t('onboarding.fetchNote', { 'host': this.locatorHost() }))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(20)
        .width('100%')
      if (this.store.trust !== null) {
        NoticeBar({ text: this.store.t('onboarding.rebootstrapWarning'), tone: 'warn' })
      }
      if (this.store.onboardingError.length > 0) {
        NoticeBar({ text: this.store.t(this.store.onboardingError), tone: 'danger' })
      }
      OmButton({
        label: this.store.t('bundle.fetchBundle'),
        kind: 'primary',
        onTap: () => {
          this.store.confirmFetchBundle();
        },
      })
      OmButton({
        label: this.store.t('bundle.copyFingerprint'),
        kind: 'secondary',
        onTap: () => {
          this.store.copyLocatorFingerprint();
        },
      })
      OmButton({
        label: this.store.t('onboarding.cancelSetup'),
        kind: 'ghost',
        onTap: () => {
          this.store.onboardingBackToEntry();
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  fetchingSection() {
    Column({ space: SPACE_4 }) {
      LoadingProgress().width(44).height(44).color($r('app.color.om_accent'))
      Text(this.store.t('onboarding.fetchingHint'))
        .fontSize(FONT_HEADLINE)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('bundle.fetching'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .width('100%')
    }
    .width('100%')
    .alignItems(HorizontalAlign.Center)
    .padding({ top: 24, bottom: 24 })
  }

  @Builder
  checkRow(labelKey: string, passed: boolean) {
    Row({ space: SPACE_3 }) {
      Row()
        .width(8)
        .height(8)
        .backgroundColor(passed ? $r('app.color.om_status_ok_dot') : $r('app.color.om_status_danger'))
        .borderRadius(4)
      Text(this.store.t(labelKey))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_primary'))
        .layoutWeight(1)
      Text(passed ? this.store.t('common.done') : this.store.t('errors.unknown'))
        .fontSize(FONT_CAPTION)
        .fontColor(passed ? $r('app.color.om_status_ok') : $r('app.color.om_status_danger'))
    }
    .width('100%')
  }

  @Builder
  confirmSection() {
    Column({ space: SPACE_4 }) {
      Text(this.store.t('onboarding.confirmTitle'))
        .fontSize(FONT_TITLE2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('onboarding.confirmBody'))
        .fontSize(FONT_CALLOUT)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(20)
        .width('100%')
      Column({ space: SPACE_2 }) {
        SectionTitle({ text: this.store.t('onboarding.fingerprintSummary') })
        Text(this.fingerprintSummaryText())
          .fontSize(FONT_TITLE3)
          .fontWeight(FontWeight.Bold)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
          .copyOption(CopyOptions.LocalDevice)
        Text(this.fullFingerprintText())
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(18)
          .width('100%')
          .copyOption(CopyOptions.LocalDevice)
      }
      .width('100%')
      .padding(SPACE_4)
      .backgroundColor($r('app.color.om_surface_subtle'))
      .borderRadius(RADIUS_MD)
      if (this.bundle() !== null) {
        Column({ space: SPACE_3 }) {
          SectionTitle({ text: this.store.t('devices.details') })
          InfoRow({ label: this.store.t('onboarding.fieldPurpose'), value: this.store.t(this.purposeTextKey()) })
          InfoRow({ label: this.store.t('onboarding.fieldDevice'), value: this.deviceLine(), mono: true })
          InfoRow({ label: this.store.t('devices.kindLabelShort'), value: this.deviceKind() })
          InfoRow({ label: this.store.t('onboarding.fieldInstance'), value: this.bundleField('instance'), mono: true })
          InfoRow({ label: this.store.t('onboarding.fieldPortal'), value: this.bundleField('portal'), mono: true })
          InfoRow({ label: this.store.t('onboarding.fieldAdminOrigin'), value: this.bundleField('admin'), mono: true })
          InfoRow({ label: this.store.t('onboarding.fieldInternalOrigin'), value: this.bundleField('internal'), mono: true })
          if (this.bundleField('headscale').length > 0) {
            InfoRow({ label: this.store.t('onboarding.fieldHeadscale'), value: this.bundleField('headscale'), mono: true })
          }
          InfoRow({ label: this.store.t('onboarding.fieldExpiry'), value: this.expiresText(), mono: true })
          if (this.dnsRuleCount() > 0) {
            InfoRow({ label: 'DNS', value: this.dnsRuleCount().toString() })
          }
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(RADIUS_MD)
        .border({ width: 1, color: $r('app.color.om_border_subtle') })

        Column({ space: SPACE_3 }) {
          SectionTitle({ text: this.store.t('onboarding.fieldKeys') })
          ForEach(this.authorityKeys(), (key: AuthorityKeyView) => {
            Row({ space: SPACE_2 }) {
              StatusPill({ text: key.status, tone: key.status === 'active' || key.status === 'retiring' ? 'ok' : 'warn' })
              Text(key.kid)
                .fontSize(FONT_CAPTION)
                .fontFamily(FONT_FAMILY_MONO)
                .fontColor($r('app.color.om_ink_primary'))
                .layoutWeight(1)
            }
            .width('100%')
            Text(key.publicKey.substring(0, 16) + '…' + key.publicKey.substring(key.publicKey.length - 8))
              .fontSize(FONT_CAPTION)
              .fontFamily(FONT_FAMILY_MONO)
              .fontColor($r('app.color.om_ink_secondary'))
              .width('100%')
          }, (key: AuthorityKeyView) => key.kid)
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(RADIUS_MD)
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
      }

      if (this.store.pendingBundle !== null) {
        Column({ space: SPACE_3 }) {
          SectionTitle({ text: this.store.t('onboarding.checksTitle') })
          this.checkRow('onboarding.checkSize', this.store.pendingBundle.checks.sizeOk)
          this.checkRow('onboarding.checkBinding', this.store.pendingBundle.checks.bindingOk)
          this.checkRow('onboarding.checkFingerprint', this.store.pendingBundle.checks.fingerprintOk)
          this.checkRow('onboarding.checkFingerprint', this.store.pendingBundle.checks.structureOk)
          Row({ space: SPACE_3 }) {
            Row()
              .width(8)
              .height(8)
              .backgroundColor(this.signatureOk() ? $r('app.color.om_status_ok_dot') : $r('app.color.om_status_warn'))
              .borderRadius(4)
            Text(this.store.t('onboarding.checkSignature'))
              .fontSize(FONT_CALLOUT)
              .fontColor($r('app.color.om_ink_primary'))
              .layoutWeight(1)
            StatusPill({ text: this.store.t(this.signatureTextKey()), tone: this.signatureTone() })
          }
          .width('100%')
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_MD)
      }

      if (this.purposeTextKey() === 'onboarding.purposeReauth') {
        NoticeBar({ text: this.store.t('onboarding.reauthNote'), tone: 'info' })
      }
      if (this.deviceKind() === 'proxy_only') {
        NoticeBar({ text: this.store.t('onboarding.proxyOnlyNote'), tone: 'info' })
      }
      if (this.store.trust !== null) {
        NoticeBar({ text: this.store.t('onboarding.rebootstrapWarning'), tone: 'warn' })
      }
      if (this.store.onboardingPreviewSim) {
        NoticeBar({ text: this.store.t('onboarding.previewSimNote'), tone: 'warn' })
      }
      if (!this.signatureOk() && this.store.pendingBundle !== null) {
        NoticeBar({ text: this.store.t('onboarding.nativeTrustMissing'), tone: 'danger' })
      }
      if (this.store.onboardingError.length > 0) {
        NoticeBar({ text: this.store.t(this.store.onboardingError), tone: 'danger' })
      }
      OmButton({
        label: this.store.t('onboarding.continueLabel'),
        kind: 'primary',
        active: this.canContinue(),
        onTap: () => {
          this.store.confirmApplyBundle();
        },
      })
      OmButton({
        label: this.store.t('onboarding.cancelSetup'),
        kind: 'ghost',
        onTap: () => {
          this.store.onboardingCancel();
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  applyingSection() {
    Column({ space: SPACE_4 }) {
      if (this.store.onboarding.stage === 'pending_activation') {
        Text(this.store.t('onboarding.pendingTitle'))
          .fontSize(FONT_TITLE2)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.om_ink_primary'))
          .width('100%')
        NoticeBar({ text: this.store.t('onboarding.pendingBody'), tone: 'warn' })
        OmButton({
          label: this.store.t('onboarding.retryPoll'),
          kind: 'primary',
          onTap: () => {
            this.store.onboardingRetryPoll();
          },
        })
      } else {
        Row({ space: SPACE_3 }) {
          LoadingProgress().width(26).height(26).color($r('app.color.om_accent'))
          Text(this.store.t('onboarding.applyTitle'))
            .fontSize(FONT_TITLE2)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .layoutWeight(1)
        }
        .width('100%')
        if (this.store.onboardingPreviewSim) {
          NoticeBar({ text: this.store.t('onboarding.previewSimNote'), tone: 'warn' })
        }
        Column({ space: SPACE_3 }) {
          SectionTitle({ text: this.store.t('onboarding.progressTitle') })
          ForEach(this.applyStepKeys(), (key: string, index: number) => {
            Row({ space: SPACE_3 }) {
              Row()
                .width(9)
                .height(9)
                .backgroundColor(index < this.applyStepDone() ? $r('app.color.om_status_ok_dot') :
                  (index === this.applyStepDone() ? $r('app.color.om_accent') : $r('app.color.om_border_strong')))
                .borderRadius(4.5)
              Text(this.store.t(key))
                .fontSize(FONT_CALLOUT)
                .fontColor(index <= this.applyStepDone() ? $r('app.color.om_ink_primary') : $r('app.color.om_ink_tertiary'))
                .layoutWeight(1)
              if (index < this.applyStepDone()) {
                StatusPill({ text: this.store.t('common.done'), tone: 'ok' })
              } else if (index === this.applyStepDone()) {
                StatusPill({ text: this.store.t('common.working'), tone: 'info' })
              }
            }
            .width('100%')
          }, (key: string, index: number) => key + index.toString())
        }
        .width('100%')
        .padding(SPACE_4)
        .backgroundColor($r('app.color.om_surface_subtle'))
        .borderRadius(RADIUS_MD)
        if (this.bundle() !== null) {
          Text(this.store.t('onboarding.evidence', { 'origin': this.bundleField('admin') }))
            .fontSize(FONT_CAPTION)
            .fontColor($r('app.color.om_ink_tertiary'))
            .lineHeight(18)
            .width('100%')
        }
        if (this.applyStepDone() >= 3 && this.store.onboarding.stage === 'restarting_vpn') {
          NoticeBar({ text: this.store.t('onboarding.stepRestartVpn'), tone: 'info' })
        }
      }
      OmButton({
        label: this.store.t('onboarding.cancelSetup'),
        kind: 'ghost',
        active: !this.store.actionBusy,
        onTap: () => {
          this.store.onboardingCancel();
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  resultSection() {
    Column({ space: SPACE_4 }) {
      Text(this.store.t(this.resultTitleKey()))
        .fontSize(FONT_TITLE2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      NoticeBar({ text: this.store.t(this.resultBodyKey()), tone: this.resultTone() })
      if (this.store.onboardingReason.length > 0) {
        Text(this.store.onboardingReason)
          .fontSize(FONT_CAPTION)
          .fontFamily(FONT_FAMILY_MONO)
          .fontColor($r('app.color.om_ink_tertiary'))
          .width('100%')
      }
      if (this.showRetryFetch()) {
        Text(this.store.t('onboarding.fetchFailedBody'))
          .fontSize(FONT_CALLOUT)
          .fontColor($r('app.color.om_ink_secondary'))
          .lineHeight(20)
          .width('100%')
        OmButton({
          label: this.store.t('onboarding.retryFetch'),
          kind: 'primary',
          onTap: () => {
            this.store.onboardingRetryFetch();
          },
        })
      }
      if (this.showRetryPoll()) {
        OmButton({
          label: this.store.t('onboarding.retryPoll'),
          kind: 'primary',
          onTap: () => {
            this.store.onboardingRetryPoll();
          },
        })
      }
      if (this.store.onboardingPreviewSim && this.store.onboarding.stage !== 'connected' && this.store.onboarding.stage !== 'overlay_only') {
        NoticeBar({ text: this.store.t('onboarding.previewSimNote'), tone: 'warn' })
      }
      OmButton({
        label: this.store.t('common.back'),
        kind: 'secondary',
        onTap: () => {
          this.store.onboardingBackToEntry();
        },
      })
      OmButton({
        label: this.store.t('onboarding.cancelSetup'),
        kind: 'ghost',
        onTap: () => {
          this.store.onboardingCancel();
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  doneSection() {
    Column({ space: SPACE_4 }) {
      Image($r('app.media.ownmesh_mark')).width(48).height(48).objectFit(ImageFit.Contain).alignSelf(ItemAlign.Start)
      Text(this.store.t('onboarding.doneTitle'))
        .fontSize(FONT_TITLE2)
        .fontWeight(FontWeight.Bold)
        .fontColor($r('app.color.om_ink_primary'))
        .width('100%')
      Text(this.store.t('onboarding.doneBody'))
        .fontSize(FONT_BODY)
        .fontColor($r('app.color.om_ink_secondary'))
        .lineHeight(22)
        .width('100%')
      if (this.store.previewMode) {
        NoticeBar({ text: this.store.t('onboarding.previewSimNote'), tone: 'warn' })
      }
      OmButton({
        label: this.store.t('onboarding.doneAction'),
        kind: 'primary',
        onTap: () => {
          this.store.onboardingCancel();
        },
      })
    }
    .width('100%')
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  body() {
    if (this.store.onboardingMode === 'manual') {
      this.manualSection()
    } else if (this.store.onboardingMode === 'review') {
      this.reviewSection()
    } else if (this.store.onboardingMode === 'fetching') {
      this.fetchingSection()
    } else if (this.store.onboardingMode === 'confirm') {
      this.confirmSection()
    } else if (this.store.onboardingMode === 'applying') {
      this.applyingSection()
    } else if (this.store.onboardingMode === 'result') {
      this.resultSection()
    } else if (this.store.onboardingMode === 'done') {
      this.doneSection()
    } else {
      this.entrySection()
    }
  }

  build() {
    Scroll() {
      Column({ space: SPACE_4 }) {
        Row({ space: SPACE_3 }) {
          Image($r('app.media.ownmesh_mark')).width(26).height(26).objectFit(ImageFit.Contain)
          Text('OwnMesh')
            .fontSize(FONT_HEADLINE)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.om_ink_primary'))
            .layoutWeight(1)
          if (this.store.onboardingMode !== 'applying' && this.store.onboardingMode !== 'done') {
            InlineButton({
              label: this.store.t('common.cancel'),
              kind: 'ghost',
              onTap: () => {
                this.store.onboardingCancel();
              },
            })
          }
        }
        .width('100%')
        if (this.store.onboardingMode !== 'done') {
          this.progressHeader()
        }
        Column({ space: SPACE_4 }) {
          this.body()
        }
        .width(this.panelWidth())
        .padding(this.store.widthVp >= BREAKPOINT_MEDIUM ? SPACE_6 : SPACE_5)
        .backgroundColor($r('app.color.om_surface_card'))
        .borderRadius(RADIUS_LG)
        .border({ width: 1, color: $r('app.color.om_border_subtle') })
      }
      .width('100%')
      .constraintSize({ maxWidth: 760 })
      .padding({ left: this.pagePadding(), right: this.pagePadding(), top: SPACE_5, bottom: 40 })
      .alignItems(HorizontalAlign.Center)
    }
    .width('100%')
    .height('100%')
    .align(Alignment.Top)
    .scrollBar(BarState.Off)
    .edgeEffect(EdgeEffect.Spring)
    .backgroundColor($r('app.color.om_surface_canvas'))
  }
}
