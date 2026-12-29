// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import test.ownmesh.app.data.api.SessionDto
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.UserPreferences
import test.ownmesh.app.domain.AccessMatrix
import test.ownmesh.app.domain.BootstrapBundle
import test.ownmesh.app.domain.BundlePurpose
import test.ownmesh.app.domain.Device
import test.ownmesh.app.domain.DeviceAction
import test.ownmesh.app.domain.GrantDraft
import test.ownmesh.app.domain.InstanceInfo
import test.ownmesh.app.domain.InventoryTrustState
import test.ownmesh.app.domain.OnboardingForm
import test.ownmesh.app.domain.OnboardingStage
import test.ownmesh.app.domain.OnboardingState
import test.ownmesh.app.domain.RemoteSessionState
import test.ownmesh.app.domain.SessionFreshness
import test.ownmesh.app.domain.SessionsInfo
import test.ownmesh.app.domain.StepUpDialogState
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.domain.TrafficSnapshot
import test.ownmesh.app.domain.TransferItem
import test.ownmesh.app.domain.TrustedDevicesInfo
import test.ownmesh.app.vpn.VpnUiState
import java.time.Instant

enum class VpnConsentPurpose { ONBOARDING, MANUAL }

data class VpnConsentPrompt(val nonce: Int, val purpose: VpnConsentPurpose, val revision: Long)

sealed interface ActionNotice {
    /** One-time bundle locator (enroll / rotate-token); shown once, never persisted to logs. */
    data class BundleLocator(
        val deviceId: String,
        val deviceName: String,
        val purpose: BundlePurpose,
        val locator: String?,
        val fingerprint: String?,
        val expires: Instant?,
    ) : ActionNotice

    /** rotate-credential: metadata only; no bundle or token exists. */
    data class CredentialRotated(val credentialEpoch: Long?, val subscriptionRev: Long?) : ActionNotice

    /** enable returned 409 device_state_invalid: offer Reset enrollment (Fresh), never Enroll. */
    data class EnableRecovery(val deviceId: String, val deviceName: String) : ActionNotice

    data class Message(val key: String) : ActionNotice
}

sealed interface ConfirmAction {
    data class RevokeDevice(val deviceId: String, val immutableName: String) : ConfirmAction
    data class DisableDevice(val deviceId: String) : ConfirmAction
    data class ResetEnrollment(val deviceId: String, val displayName: String) : ConfirmAction
    data class RotateToken(val deviceId: String) : ConfirmAction
    data class RevokeSession(val sessionId: String?) : ConfirmAction
    data class RevokeTrustedDevice(val keyId: String) : ConfirmAction
    data object Logout : ConfirmAction
    data object ForgetLocal : ConfirmAction
}

data class ConfirmDialogState(
    val action: ConfirmAction,
    val titleKey: String,
    val bodyKey: String,
    val confirmKey: String,
    val destructive: Boolean,
    val typedLabelKey: String? = null,
    val requiredText: String? = null,
    val typed: String = "",
) {
    val typedMatches: Boolean get() = requiredText == null || typed.trim() == requiredText
}

data class LoginUi(
    val busy: Boolean = false,
    val errorKey: String? = null,
    val retryAfterSeconds: Int? = null,
    /** Incremented on any failed login so the screen clears the password draft. */
    val failureNonce: Int = 0,
)

data class RemoteEntry(
    val name: String,
    val isDirectory: Boolean,
    val size: Long?,
    val modifiedAt: Instant?,
)

data class FilesUiState(
    val targetId: String? = null,
    val remotePath: String = "",
    val entries: List<RemoteEntry> = emptyList(),
    val browsing: Boolean = false,
    val browseErrorKey: String? = null,
    /** A failed navigation leaves the successful breadcrumb and entries intact. */
    val retryDirectory: String? = null,
    val readOnly: Boolean = true,
    val queue: List<TransferItem> = emptyList(),
    val rateLimitBps: Long = 0,
    val engineAvailable: Boolean = false,
    val noticeKey: String? = null,
    val pausedWhileAway: Boolean = false,
    /** Completed download id -> picker document URI, so the row can offer "打开". */
    val savedDownloads: Map<String, String> = emptyMap(),
)

data class AppUiState(
    val booting: Boolean = true,
    val prefs: UserPreferences = UserPreferences(),
    val record: OnboardingRecord? = null,
    val apiBaseOverrideDraft: String = "",
    val deepLinkLocator: String? = null,
    val session: SessionDto? = null,
    val sessionFreshness: SessionFreshness = SessionFreshness(),
    val authenticated: Boolean = false,
    val sessionNoticeKey: String? = null,
    // Onboarding
    val onboarding: OnboardingState = OnboardingState(),
    val onboardingForm: OnboardingForm? = null,
    val manualBundleText: String = "",
    val pendingBundle: BootstrapBundle? = null,
    val onboardingBusy: Boolean = false,
    val onboardingErrorKey: String? = null,
    val onboardingErrorDetail: String? = null,
    val vpnConsentPrompt: VpnConsentPrompt? = null,
    val vpnConsentNonce: Int = 0,
    // Login
    val login: LoginUi = LoginUi(),
    // Main data
    val devices: List<Device> = emptyList(),
    val devicesStale: Boolean = false,
    val devicesFetchedAt: Instant? = null,
    val devicesLoading: Boolean = false,
    val devicesErrorKey: String? = null,
    val inventory: InventoryTrustState = InventoryTrustState(),
    val inventoryErrorKey: String? = null,
    val inventoryVerifiedAt: Instant? = null,
    val access: AccessMatrix? = null,
    val accessLoading: Boolean = false,
    val accessErrorKey: String? = null,
    val grantDrafts: Map<String, GrantDraft> = emptyMap(),
    val selectedSourceId: String? = null,
    val selectedTargetId: String? = null,
    val accessSaveBusy: Boolean = false,
    val accessMessageKey: String? = null,
    val sessions: SessionsInfo? = null,
    val trustedDevices: TrustedDevicesInfo? = null,
    val pairedLogin: Boolean? = null,
    val pairedAccess: Boolean? = null,
    val securityLoading: Boolean = false,
    val securityErrorKey: String? = null,
    val instanceInfo: InstanceInfo? = null,
    val instanceInfoErrorKey: String? = null,
    val traffic: TrafficSnapshot? = null,
    val trafficLoading: Boolean = false,
    val restoreQuarantined: Boolean = false,
    // VPN
    val vpn: VpnUiState = VpnUiState(),
    // Dialogs / notices
    val stepUp: StepUpDialogState = StepUpDialogState(),
    val confirm: ConfirmDialogState? = null,
    val actionNotice: ActionNotice? = null,
    val deviceActionBusy: String? = null,
    val createDeviceDoneNonce: Int = 0,
    // Remote desktop
    val remote: RemoteSessionState = RemoteSessionState(),
    val remoteNoticeKey: String? = null,
    val remoteTargets: List<TargetBinding> = emptyList(),
    // Files
    val files: FilesUiState = FilesUiState(),
    val clockSkewHint: Boolean = false,
    val connectRequestNonce: Int = 0,
    val refreshing: Boolean = false,
) {
    val hasConfirmedProfile: Boolean get() = record?.confirmed != null || record?.candidate != null
    // STOPPED also represents an ordinary cancellation. Only a terminal error needs a card.
    val showActivation: Boolean get() = onboarding.stage != OnboardingStage.IDLE &&
        (onboarding.stage != OnboardingStage.STOPPED || onboarding.error != null)
    val canCloseSetup: Boolean get() = onboardingForm != null &&
        (!onboardingBusy || onboardingForm.stage == OnboardingForm.Stage.FETCHING)
    val verifiedTargets: List<TargetBinding> get() = remoteTargets
    val hotOk: Boolean get() = !restoreQuarantined
    // A cached presence hint never blocks a manual attempt with a valid grant.
    fun reportsOffline(device: Device?) = !devicesStale && device?.online == false
}

/** Typed navigation destinations (Navigation Compose route strings). */
object Routes {
    const val OVERVIEW = "overview"
    const val DEVICES = "devices"
    const val PERMISSIONS = "permissions"
    const val REMOTE = "remote"
    const val FILES = "files"
    const val SETTINGS = "settings"
    const val ARG_TARGET = "targetId"
    /** Immersive per-computer surfaces: no bottom bar, no page scroll. */
    const val REMOTE_FOR = "remote/{targetId}"
    const val FILES_FOR = "files/{targetId}"
    fun remoteFor(targetId: String) = "remote/" + android.net.Uri.encode(targetId)
    fun filesFor(targetId: String) = "files/" + android.net.Uri.encode(targetId)
}
