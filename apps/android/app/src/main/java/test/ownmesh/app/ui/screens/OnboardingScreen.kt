// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.domain.BootstrapBundle
import test.ownmesh.app.domain.BundlePurpose
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.OnboardingError
import test.ownmesh.app.domain.OnboardingForm
import test.ownmesh.app.domain.OnboardingStage
import test.ownmesh.app.domain.OnboardingState
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.BrandLockup
import test.ownmesh.app.ui.components.BrandMark
import test.ownmesh.app.ui.components.KeyValueRow
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.OwnTextField
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.SectionLabel
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.stringResFor
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

@Composable
private fun kindLabel(kind: DeviceKind): String = when (kind) {
    DeviceKind.CLIENT -> stringResource(R.string.onboarding_kind_client)
    DeviceKind.TARGET -> stringResource(R.string.onboarding_kind_target)
    DeviceKind.INFRASTRUCTURE -> stringResource(R.string.onboarding_kind_infrastructure)
    DeviceKind.PROXY_ONLY -> stringResource(R.string.onboarding_kind_proxy_only)
}

@Composable
private fun purposeLabel(purpose: BundlePurpose): String = when (purpose) {
    BundlePurpose.ENROLL -> stringResource(R.string.onboarding_purpose_enroll)
    BundlePurpose.REAUTH -> stringResource(R.string.onboarding_purpose_reauth)
}

private val timeFormatter: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC)

@Composable
fun OnboardingScreen(
    state: AppUiState,
    onOpenSetup: () -> Unit,
    onLocatorChanged: (String) -> Unit,
    onFetchBundle: () -> Unit,
    onManualChanged: (String) -> Unit,
    onVerifyManual: () -> Unit,
    onConfirmSave: () -> Unit,
    onCancel: () -> Unit,
    onDismiss: (() -> Unit)?,
    onRetry: () -> Unit,
    onImportNewBundle: () -> Unit,
    onContinue: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val form = state.onboardingForm
    val bundle = state.pendingBundle
    var manualExpanded by remember { mutableStateOf(false) }
    Box(Modifier.fillMaxSize().background(c.canvas), contentAlignment = Alignment.TopCenter) {
        Column(
            Modifier
                .widthIn(max = 720.dp)
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 20.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                BrandLockup(Modifier.weight(1f))
                if (onDismiss != null && !state.onboardingBusy) {
                    TextLink(stringResource(R.string.common_close), onClick = onDismiss)
                }
            }
            Spacer(Modifier.height(18.dp))

            when {
                bundle != null -> ReviewBundleCard(bundle = bundle, busy = state.onboardingBusy, onConfirm = onConfirmSave, onCancel = onCancel)
                form != null -> SetupFormCard(
                    state = state,
                    form = form,
                    manualExpanded = manualExpanded,
                    onToggleManual = { manualExpanded = !manualExpanded },
                    onLocatorChanged = onLocatorChanged,
                    onFetchBundle = onFetchBundle,
                    onManualChanged = onManualChanged,
                    onVerifyManual = onVerifyManual,
                )
                state.onboarding.stage != OnboardingStage.IDLE -> ActivationCard(
                    state = state,
                    onRetry = onRetry,
                    onCancel = onCancel,
                    onImportNewBundle = onImportNewBundle,
                    onContinue = onContinue,
                )
                else -> WelcomeCard(onStart = onOpenSetup)
            }
        }
    }
}

@Composable
private fun WelcomeCard(onStart: () -> Unit) {
    val c = OwnMeshTheme.colors
    Column(Modifier.fillMaxWidth().padding(top = 18.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.height(18.dp))
        Box(
            Modifier.size(108.dp).clip(CircleShape).background(c.card).border(1.dp, c.borderSubtle, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            BrandMark(size = 64.dp)
        }
        Spacer(Modifier.height(20.dp))
        Text("OwnMesh", style = OwnMeshType.display, color = c.inkPrimary)
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.onboarding_tagline), style = OwnMeshType.title3, color = c.accent, textAlign = TextAlign.Center)
        Spacer(Modifier.height(14.dp))
        Text(stringResource(R.string.onboarding_intro), style = OwnMeshType.body, color = c.inkSecondary, textAlign = TextAlign.Center)
        Spacer(Modifier.height(26.dp))
        OwnMeshCard(padding = 18.dp) {
            Text(stringResource(R.string.onboarding_startTitle), style = OwnMeshType.title3, color = c.inkPrimary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.onboarding_startBody), style = OwnMeshType.callout, color = c.inkSecondary)
            Spacer(Modifier.height(16.dp))
            PrimaryButton(stringResource(R.string.onboarding_start), onClick = onStart, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(OwnIcons.Lock, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(15.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.onboarding_trustNote), style = OwnMeshType.caption, color = c.inkTertiary)
            }
        }
    }
}

@Composable
private fun SetupFormCard(
    state: AppUiState,
    form: OnboardingForm,
    manualExpanded: Boolean,
    onToggleManual: () -> Unit,
    onLocatorChanged: (String) -> Unit,
    onFetchBundle: () -> Unit,
    onManualChanged: (String) -> Unit,
    onVerifyManual: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val locator = form.locator
    OwnMeshCard(padding = 18.dp) {
        Text(stringResource(R.string.onboarding_setupTitle), style = OwnMeshType.title2, color = c.inkPrimary)
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.onboarding_setupSubtitle), style = OwnMeshType.callout, color = c.inkSecondary)
        Spacer(Modifier.height(16.dp))
        OwnTextField(
            value = form.rawLocator,
            onValueChange = onLocatorChanged,
            label = stringResource(R.string.onboarding_linkLabel),
            placeholder = stringResource(R.string.onboarding_linkPlaceholder),
            error = if (form.locatorError != null) stringResource(R.string.onboarding_linkInvalid) else state.onboardingErrorKey?.let { keyText(it) },
            helper = if (form.locatorError == null) stringResource(R.string.onboarding_linkHelp) else null,
            singleLine = false,
            minLines = 2,
            enabled = !state.onboardingBusy,
        )
        if (form.locatorError != null) {
            Spacer(Modifier.height(6.dp))
            Text(
                stringResource(R.string.onboarding_linkErrorDetail, form.locatorError.code),
                style = OwnMeshType.caption,
                color = c.inkTertiary,
            )
        }
        if (locator != null && (form.stage == OnboardingForm.Stage.REVIEW_LOCATOR || form.stage == OnboardingForm.Stage.FETCHING)) {
            Spacer(Modifier.height(14.dp))
            ReviewLocatorCard(
                portalOrigin = locator.portalOrigin,
                portalHost = locator.portalHost,
                fingerprint = locator.fingerprint,
                summary = locator.fingerprintSummary,
                busy = state.onboardingBusy || form.stage == OnboardingForm.Stage.FETCHING,
                errorKey = state.onboardingErrorKey,
                onFetch = onFetchBundle,
            )
        }
        Spacer(Modifier.height(20.dp))
        Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
        Spacer(Modifier.height(14.dp))
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable(onClick = onToggleManual).padding(vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(OwnIcons.Files, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.onboarding_manualTitle), style = OwnMeshType.headline, color = c.inkPrimary, modifier = Modifier.weight(1f))
            Icon(if (manualExpanded) OwnIcons.ChevronRight else OwnIcons.ChevronRight, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(18.dp))
        }
        if (manualExpanded) {
            Spacer(Modifier.height(8.dp))
            Text(stringResource(R.string.onboarding_manualNote), style = OwnMeshType.caption, color = c.inkSecondary)
            Spacer(Modifier.height(10.dp))
            OwnTextField(
                value = state.manualBundleText,
                onValueChange = onManualChanged,
                label = stringResource(R.string.onboarding_manualLabel),
                placeholder = stringResource(R.string.onboarding_manualPlaceholder),
                helper = stringResource(R.string.onboarding_manualBytes, state.manualBundleText.toByteArray(Charsets.UTF_8).size),
                error = state.onboardingErrorKey?.takeIf { form.locator == null || form.stage != OnboardingForm.Stage.FETCHING }?.let { keyText(it) },
                singleLine = false,
                minLines = 4,
                enabled = !state.onboardingBusy,
            )
            Spacer(Modifier.height(10.dp))
            SecondaryButton(
                text = stringResource(R.string.onboarding_manualVerify),
                onClick = onVerifyManual,
                enabled = state.manualBundleText.isNotBlank() && !state.onboardingBusy,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
    if (form.stage == OnboardingForm.Stage.REVIEW_LOCATOR && locator == null) {
        Spacer(Modifier.height(12.dp))
        Text(stringResource(R.string.onboarding_linkEmptyHint), style = OwnMeshType.caption, color = c.inkTertiary)
    }
}

@Composable
private fun ReviewLocatorCard(
    portalOrigin: String,
    portalHost: String,
    fingerprint: String,
    summary: String,
    busy: Boolean,
    errorKey: String?,
    onFetch: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    OwnMeshCard(padding = 16.dp, containerColor = c.subtle) {
        Text(stringResource(R.string.onboarding_portalHost), style = OwnMeshType.subhead, color = c.inkSecondary)
        Spacer(Modifier.height(4.dp))
        Text(portalHost, style = OwnMeshType.title3, color = c.inkPrimary)
        Text(portalOrigin, style = OwnMeshType.mono, color = c.inkSecondary)
        Spacer(Modifier.height(12.dp))
        Text(stringResource(R.string.onboarding_fingerprintTitle), style = OwnMeshType.subhead, color = c.inkSecondary)
        Spacer(Modifier.height(4.dp))
        SelectionContainer {
            Text(summary, style = OwnMeshType.mono.copy(fontWeight = FontWeight.SemiBold), color = c.inkPrimary)
        }
        Spacer(Modifier.height(4.dp))
        SelectionContainer {
            Text(fingerprint, style = OwnMeshType.mono, color = c.inkTertiary)
        }
        Spacer(Modifier.height(8.dp))
        Text(stringResource(R.string.onboarding_fingerprintNote), style = OwnMeshType.caption, color = c.inkSecondary)
        if (errorKey != null) {
            Spacer(Modifier.height(10.dp))
            Notice(keyText(errorKey), NoticeTone.DANGER)
        }
        Spacer(Modifier.height(12.dp))
        Notice(stringResource(R.string.onboarding_fetchConfirmNote, portalHost), NoticeTone.INFO)
        Spacer(Modifier.height(12.dp))
        PrimaryButton(
            text = if (busy) stringResource(R.string.onboarding_fetching) else stringResource(R.string.onboarding_fetchBundle),
            onClick = onFetch,
            enabled = !busy,
            loading = busy,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun ReviewBundleCard(bundle: BootstrapBundle, busy: Boolean, onConfirm: () -> Unit, onCancel: () -> Unit) {
    val c = OwnMeshTheme.colors
    val fingerprintSummary = test.ownmesh.app.domain.Locator.fingerprintSummary(bundle.fingerprint)
    OwnMeshCard(padding = 18.dp) {
        Text(stringResource(R.string.onboarding_reviewTitle), style = OwnMeshType.title2, color = c.inkPrimary)
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.onboarding_reviewSubtitle), style = OwnMeshType.callout, color = c.inkSecondary)
        Spacer(Modifier.height(12.dp))
        KeyValueRow(stringResource(R.string.onboarding_purpose), "${purposeLabel(bundle.purpose)} · ${kindLabel(bundle.device.kind)}")
        KeyValueRow(stringResource(R.string.onboarding_device), "${bundle.device.name} (${bundle.device.id})")
        KeyValueRow(stringResource(R.string.onboarding_instance), bundle.instanceId, mono = true)
        KeyValueRow(stringResource(R.string.onboarding_adminOrigin), bundle.origin, mono = true)
        KeyValueRow(stringResource(R.string.onboarding_portalOrigin), bundle.portalOrigin, mono = true)
        KeyValueRow(stringResource(R.string.onboarding_internalOrigin), bundle.internalOrigin, mono = true)
        KeyValueRow(stringResource(R.string.onboarding_headscaleUrl), bundle.headscaleUrl ?: stringResource(R.string.onboarding_none), mono = true)
        KeyValueRow(stringResource(R.string.onboarding_subscription), bundle.subscriptionUrl.substringBefore("/sub/") + "/sub/…", mono = true)
        KeyValueRow(stringResource(R.string.onboarding_bootstrapId), bundle.bootstrapId, mono = true)
        KeyValueRow(stringResource(R.string.onboarding_issued), timeFormatter.format(bundle.issuedAt) + " · " + stringResource(R.string.onboarding_expires, timeFormatter.format(bundle.expires)))
        KeyValueRow(stringResource(R.string.onboarding_authorityKeys), bundle.authorityKeys.joinToString(" · ") { "${it.kid} (${it.status.wire})" }, mono = true)
        if (bundle.dnsRules.isNotEmpty()) {
            KeyValueRow(stringResource(R.string.onboarding_dnsRules), bundle.dnsRules.joinToString(" · ") { "${it.name} → ${it.address}" }, mono = true)
        }
        Spacer(Modifier.height(8.dp))
        Text(stringResource(R.string.onboarding_fingerprintTitle), style = OwnMeshType.subhead, color = c.inkSecondary)
        SelectionContainer { Text(fingerprintSummary, style = OwnMeshType.mono.copy(fontWeight = FontWeight.SemiBold), color = c.inkPrimary) }
        SelectionContainer { Text(bundle.fingerprint, style = OwnMeshType.mono, color = c.inkTertiary) }
        Spacer(Modifier.height(12.dp))
        Notice(stringResource(R.string.onboarding_reviewNotice), NoticeTone.INFO)
        Spacer(Modifier.height(14.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SecondaryButton(
                text = stringResource(R.string.common_cancel),
                onClick = onCancel,
                enabled = !busy,
                modifier = Modifier.weight(1f),
            )
            PrimaryButton(
                text = stringResource(R.string.onboarding_saveAndStart),
                onClick = onConfirm,
                enabled = !busy,
                loading = busy,
                modifier = Modifier.weight(1.3f),
            )
        }
    }
}

@Composable
fun onboardingErrorKey(error: OnboardingError?): String? = when (error) {
    null -> null
    OnboardingError.BUNDLE_CONSUMED -> "errors.bundleConsumed"
    OnboardingError.DEVICE_UNAVAILABLE, OnboardingError.REVOKED -> "errors.deviceDisabled"
    OnboardingError.NETWORK -> "errors.networkUnreachable"
    OnboardingError.PROFILE_INVALID -> "errors.profileInvalid"
    OnboardingError.CONSENT_REQUIRED, OnboardingError.CONSENT_DENIED -> "errors.vpnConsentRequired"
    OnboardingError.VPN_CONFLICT -> "errors.vpnConflict"
    OnboardingError.VPN_ENGINE_UNAVAILABLE -> "errors.vpnEngineUnavailable"
    OnboardingError.STORAGE_LOCKED -> "errors.storageUnavailable"
    OnboardingError.JOIN_START_FAILED, OnboardingError.FINAL_APPLY_FAILED -> "errors.vpnConflict"
    OnboardingError.UNKNOWN -> "errors.generic"
}

/**
 * Activation progress card shared by the onboarding screen and the Overview VPN card.
 * Shows the real reducer state (join -> final polling -> apply) without inventing progress.
 */
@Composable
fun ActivationCard(
    state: AppUiState,
    onRetry: () -> Unit,
    onCancel: () -> Unit,
    onImportNewBundle: () -> Unit,
    onContinue: (() -> Unit)? = null,
) {
    val c = OwnMeshTheme.colors
    val ob = state.onboarding
    val overlayEnroll = ob.kind?.isOverlay == true && ob.purpose == BundlePurpose.ENROLL
    val steps: List<String>
    val currentIndex: Int
    if (overlayEnroll) {
        steps = listOf(
            stringResource(R.string.onboarding_step_join_fetch),
            stringResource(R.string.onboarding_step_join_start),
            stringResource(R.string.onboarding_step_poll_final),
            stringResource(R.string.onboarding_step_final_apply),
        )
        currentIndex = when (ob.stage) {
            OnboardingStage.FETCHING_JOIN -> 0
            OnboardingStage.STARTING_JOIN -> 1
            OnboardingStage.POLLING_FINAL -> 2
            OnboardingStage.FETCHING_FINAL, OnboardingStage.VALIDATING_FINAL, OnboardingStage.APPLYING_FINAL -> 3
            OnboardingStage.RUNNING -> 4
            else -> 0
        }
    } else {
        steps = listOf(
            stringResource(R.string.onboarding_step_final_fetch),
            stringResource(R.string.onboarding_step_final_apply),
        )
        currentIndex = when (ob.stage) {
            OnboardingStage.FETCHING_FINAL -> 0
            OnboardingStage.VALIDATING_FINAL, OnboardingStage.APPLYING_FINAL -> 1
            OnboardingStage.RUNNING -> 2
            else -> 0
        }
    }

    OwnMeshCard(padding = 18.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.onboarding_activationTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
            when {
                ob.stage == OnboardingStage.RUNNING -> StatusPill(
                    if (ob.egressAvailable) stringResource(R.string.vpn_state_connected) else stringResource(R.string.onboarding_overlayOnlyPill),
                    if (ob.egressAvailable) PillTone.OK else PillTone.INFO,
                )
                ob.stage == OnboardingStage.FAILED || ob.stage == OnboardingStage.NEEDS_NEW_BUNDLE -> StatusPill(stringResource(R.string.onboarding_statusActionNeeded), PillTone.WARN)
                ob.stage == OnboardingStage.STOPPED -> StatusPill(stringResource(R.string.vpn_state_stopped), PillTone.NEUTRAL)
                else -> StatusPill(stringResource(R.string.onboarding_statusInProgress), PillTone.INFO)
            }
        }
        Spacer(Modifier.height(14.dp))
        steps.forEachIndexed { index, label ->
            val done = currentIndex > index || ob.stage == OnboardingStage.RUNNING
            val active = currentIndex == index && ob.stage != OnboardingStage.RUNNING
            Row(Modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .size(24.dp)
                        .clip(CircleShape)
                        .background(if (done) c.statusOkSoft else if (active) c.accentSoft else c.subtle)
                        .border(1.dp, if (active) c.accent else c.borderSubtle, CircleShape),
                    contentAlignment = Alignment.Center,
                ) {
                    if (done) {
                        Icon(OwnIcons.Check, contentDescription = null, tint = c.statusOk, modifier = Modifier.size(14.dp))
                    } else if (active) {
                        CircularProgressIndicator(Modifier.size(12.dp), color = c.accent, strokeWidth = 2.dp)
                    } else {
                        Text("${index + 1}", style = OwnMeshType.caption, color = c.inkTertiary)
                    }
                }
                Spacer(Modifier.width(10.dp))
                Text(
                    label,
                    style = if (active) OwnMeshType.callout.copy(fontWeight = FontWeight.SemiBold) else OwnMeshType.callout,
                    color = if (done || active) c.inkPrimary else c.inkSecondary,
                )
            }
        }
        if (ob.stage == OnboardingStage.POLLING_FINAL) {
            Spacer(Modifier.height(10.dp))
            Notice(
                text = if (ob.pendingActivation) stringResource(R.string.onboarding_pendingActivationBody, ob.elapsedPollingSeconds)
                else stringResource(R.string.onboarding_waitingFinal, ob.elapsedPollingSeconds),
                tone = if (ob.pendingActivation) NoticeTone.WARN else NoticeTone.INFO,
            )
            if (ob.pendingActivation) {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.onboarding_pendingActivation), style = OwnMeshType.callout.copy(fontWeight = FontWeight.SemiBold), color = c.statusWarn)
            }
        }
        if (ob.stage == OnboardingStage.RUNNING) {
            Spacer(Modifier.height(10.dp))
            if (ob.overlayOnly && ob.kind?.isOverlay == true) {
                Notice(stringResource(R.string.onboarding_overlayOnlyNote), NoticeTone.INFO)
            } else {
                Notice(stringResource(R.string.onboarding_activatedBody), NoticeTone.OK)
            }
            Spacer(Modifier.height(12.dp))
            if (onContinue != null) {
                PrimaryButton(stringResource(R.string.onboarding_continue), onClick = onContinue, modifier = Modifier.fillMaxWidth())
            }
        }
        val errorKey = onboardingErrorKey(ob.error)
        if (ob.stage == OnboardingStage.FAILED || ob.stage == OnboardingStage.NEEDS_NEW_BUNDLE || ob.stage == OnboardingStage.STOPPED) {
            if (errorKey != null) {
                Spacer(Modifier.height(12.dp))
                Notice(keyText(errorKey), if (ob.error == OnboardingError.VPN_ENGINE_UNAVAILABLE || ob.error == OnboardingError.CONSENT_DENIED || ob.error == OnboardingError.BUNDLE_CONSUMED) NoticeTone.DANGER else NoticeTone.WARN)
            }
            val detail = state.onboardingErrorDetail
            if (ob.error == OnboardingError.VPN_ENGINE_UNAVAILABLE) {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.onboarding_engineMissingDetail), style = OwnMeshType.caption, color = c.inkSecondary)
            }
            if (ob.error == OnboardingError.PROFILE_INVALID && detail != null) {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.onboarding_profileRejectedDetail, detail), style = OwnMeshType.caption, color = c.inkTertiary)
            }
            if (ob.needsNewBundle) {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.onboarding_needNewBundle), style = OwnMeshType.caption, color = c.inkSecondary)
            }
            Spacer(Modifier.height(12.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (ob.retryable) {
                    PrimaryButton(stringResource(R.string.common_retry), onClick = onRetry, modifier = Modifier.weight(1f))
                }
                if (ob.needsNewBundle) {
                    if (ob.retryable) {
                        SecondaryButton(stringResource(R.string.onboarding_importNewBundle), onClick = onImportNewBundle, modifier = Modifier.weight(1f))
                    } else {
                        PrimaryButton(stringResource(R.string.onboarding_importNewBundle), onClick = onImportNewBundle, modifier = Modifier.fillMaxWidth())
                    }
                }
                if (!ob.needsNewBundle || ob.retryable) {
                    if (ob.retryable || ob.needsNewBundle) {
                        SecondaryButton(stringResource(R.string.common_cancel), onClick = onCancel, modifier = Modifier.weight(1f))
                    } else {
                        SecondaryButton(stringResource(R.string.common_cancel), onClick = onCancel, modifier = Modifier.fillMaxWidth())
                    }
                }
            }
            if (!ob.needsNewBundle && ob.retryable) {
                Spacer(Modifier.height(8.dp))
                Text(stringResource(R.string.onboarding_retryHint), style = OwnMeshType.caption, color = c.inkTertiary)
            }
        }
        if (ob.isBusy) {
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(16.dp), color = c.accent, strokeWidth = 2.dp)
                Spacer(Modifier.width(10.dp))
                Text(
                    when (ob.stage) {
                        OnboardingStage.FETCHING_JOIN, OnboardingStage.FETCHING_FINAL -> stringResource(R.string.onboarding_fetchingProfile)
                        OnboardingStage.STARTING_JOIN -> stringResource(R.string.onboarding_startingTunnel)
                        OnboardingStage.APPLYING_FINAL -> stringResource(R.string.onboarding_applyingProfile)
                        else -> stringResource(R.string.common_working)
                    },
                    style = OwnMeshType.callout,
                    color = c.inkSecondary,
                )
            }
            Spacer(Modifier.height(8.dp))
            SecondaryButton(stringResource(R.string.common_cancel), onClick = onCancel, modifier = Modifier.fillMaxWidth(), enabled = ob.stage != OnboardingStage.APPLYING_FINAL)
        }
        if (ob.stage == OnboardingStage.STOPPED && ob.error == null) {
            Spacer(Modifier.height(10.dp))
            SecondaryButton(stringResource(R.string.common_close), onClick = onCancel, modifier = Modifier.fillMaxWidth())
        }
    }
}

@Suppress("unused")
private fun unusedInstant(instant: Instant): String = instant.toString()
