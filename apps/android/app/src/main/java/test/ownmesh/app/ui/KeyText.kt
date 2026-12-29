// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import test.ownmesh.app.R
import test.ownmesh.app.domain.RelativeTime
import java.time.Instant

/**
 * Machine-code/logical key -> string resource mapping. Server prose and exception messages are
 * never rendered; every user-visible error passes through this catalog (en + zh-CN parity).
 */
@StringRes
fun stringResFor(key: String): Int = when (key) {
    // Errors
    "errors.generic" -> R.string.errors_generic
    "errors.invalidRequest" -> R.string.errors_invalidRequest
    "errors.sessionInvalid" -> R.string.errors_sessionInvalid
    "errors.wrongPassword" -> R.string.errors_wrongPassword
    "errors.forbidden" -> R.string.errors_forbidden
    "errors.securityCheckFailed" -> R.string.errors_securityCheckFailed
    "errors.freshLoginRequired" -> R.string.errors_freshLoginRequired
    "errors.pairingConflict" -> R.string.errors_pairingConflict
    "errors.pairingUnknown" -> R.string.errors_pairingUnknown
    "errors.pairingUncertain" -> R.string.errors_pairingUncertain
    "errors.stepUpFailed" -> R.string.errors_stepUpFailed
    "errors.permissionDenied" -> R.string.errors_permissionDenied
    "errors.bundleInvalid" -> R.string.errors_bundleInvalid
    "errors.bundleUnavailable" -> R.string.errors_bundleUnavailable
    "errors.bundleFetchFailed" -> R.string.errors_bundleFetchFailed
    "errors.bundleConsumed" -> R.string.errors_bundleConsumed
    "errors.notFound" -> R.string.errors_notFound
    "errors.nameTaken" -> R.string.errors_nameTaken
    "errors.deviceStateInvalid" -> R.string.errors_deviceStateInvalid
    "errors.preconditionFailed" -> R.string.errors_preconditionFailed
    "errors.validationFailed" -> R.string.errors_validationFailed
    "errors.rateLimited" -> R.string.errors_rateLimited
    "errors.serverError" -> R.string.errors_serverError
    "errors.serviceUnavailable" -> R.string.errors_serviceUnavailable
    "errors.restoreQuarantined" -> R.string.errors_restoreQuarantined
    "errors.verifierUpgradeFailed" -> R.string.errors_verifierUpgradeFailed
    "errors.maintenance" -> R.string.errors_maintenance
    "errors.timeout" -> R.string.errors_timeout
    "errors.trustAnchorMismatch" -> R.string.errors_trustAnchorMismatch
    "errors.signatureVerifierUnavailable" -> R.string.errors_signatureVerifierUnavailable
    "errors.networkUnreachable" -> R.string.errors_networkUnreachable
    "errors.tlsFailed" -> R.string.errors_tlsFailed
    "errors.redirectBlocked" -> R.string.errors_redirectBlocked
    "errors.responseTooLarge" -> R.string.errors_responseTooLarge
    "errors.invalidResponse" -> R.string.errors_invalidResponse
    "errors.storageUnavailable" -> R.string.errors_storageUnavailable
    "errors.vpnConsentRequired" -> R.string.errors_vpnConsentRequired
    "errors.vpnConflict" -> R.string.errors_vpnConflict
    "errors.exitSwitchFailed" -> R.string.home_exitSwitchFailed
    "errors.vpnEngineUnavailable" -> R.string.errors_vpnEngineUnavailable
    "errors.noProfile" -> R.string.errors_noProfile
    "errors.profileInvalid" -> R.string.errors_profileInvalid
    "errors.deviceKeyUnavailable" -> R.string.errors_deviceKeyUnavailable
    "errors.remoteNativeUnavailable" -> R.string.errors_remoteNativeUnavailable
    "errors.deviceDisabled" -> R.string.errors_deviceDisabled
    "errors.remoteOpNotRegistered" -> R.string.errors_remoteNativeUnavailable
    "errors.aborted" -> R.string.errors_generic
    "errors.consent_required" -> R.string.errors_vpnConsentRequired
    "errors.vpn_consent_required" -> R.string.errors_vpnConsentRequired
    // Device actions (also used as step-up action labels)
    "devices.action.enroll" -> R.string.devices_action_enroll
    "devices.action.recheck" -> R.string.devices_action_recheck
    "devices.action.set_egress" -> R.string.devices_action_set_egress
    "devices.action.rename" -> R.string.devices_action_rename
    "devices.action.disable" -> R.string.devices_action_disable
    "devices.action.enable" -> R.string.devices_action_enable
    "devices.action.reset_enrollment" -> R.string.devices_action_reset_enrollment
    "devices.action.rotate_token" -> R.string.devices_action_rotate_token
    "devices.action.rotate_credential" -> R.string.devices_action_rotate_credential
    "devices.action.revoke" -> R.string.devices_action_revoke
    "devices.action.issue_certificate" -> R.string.devices_action_issue_certificate
    "devices.action.enroll_target" -> R.string.devices_action_enroll_target
    "devices.action.rotate_host_key" -> R.string.devices_action_rotate_host_key
    "devices.action.create" -> R.string.devices_action_create
    // Device confirmations
    "devices.confirm.revoke.title" -> R.string.devices_confirm_revoke_title
    "devices.confirm.revoke.body" -> R.string.devices_confirm_revoke_body
    "devices.confirm.revoke.typed" -> R.string.devices_confirm_revoke_typed
    "devices.confirm.disable.title" -> R.string.devices_confirm_disable_title
    "devices.confirm.disable.body" -> R.string.devices_confirm_disable_body
    "devices.confirm.reset.title" -> R.string.devices_confirm_reset_title
    "devices.confirm.reset.body" -> R.string.devices_confirm_reset_body
    "devices.confirm.rotate_token.title" -> R.string.devices_confirm_rotate_token_title
    "devices.confirm.rotate_token.body" -> R.string.devices_confirm_rotate_token_body
    // Device notices & labels
    "devices.notice.resetDone" -> R.string.devices_notice_resetDone
    "devices.notice.bundleSecretOmitted" -> R.string.devices_notice_bundleSecretOmitted
    "devices.notice.importReauth" -> R.string.devices_notice_importReauth
    "devices.notice.renamed" -> R.string.devices_notice_renamed
    "devices.notice.rechecked" -> R.string.devices_notice_rechecked
    "devices.notice.renameInvalid" -> R.string.devices_notice_renameInvalid
    "devices.notice.created" -> R.string.devices_notice_created
    // Permissions
    "permissions.save" -> R.string.permissions_save
    "permissions.saved" -> R.string.permissions_saved
    // Security
    "security.revokeSession" -> R.string.security_revokeSession
    "security.revokeTrustedDevice" -> R.string.security_revokeTrustedDevice
    "security.registerDeviceKey" -> R.string.security_registerDeviceKey
    "security.notice.deviceKeyRegistered" -> R.string.security_notice_deviceKeyRegistered
    "security.confirm.revoke_session.title" -> R.string.security_confirm_revoke_session_title
    "security.confirm.revoke_session.body" -> R.string.security_confirm_revoke_session_body
    "security.confirm.revoke_device.title" -> R.string.security_confirm_revoke_device_title
    "security.confirm.revoke_device.body" -> R.string.security_confirm_revoke_device_body
    "security.confirm.revoke_login.title" -> R.string.security_confirm_revoke_login_title
    "security.confirm.revoke_login.body" -> R.string.security_confirm_revoke_login_body
    "security.confirm.revoke_access.title" -> R.string.security_confirm_revoke_access_title
    "security.confirm.revoke_access.body" -> R.string.security_confirm_revoke_access_body
    // Settings
    "settings.apiBase.saved" -> R.string.settings_apiBase_saved
    "settings.apiBase.invalid" -> R.string.settings_apiBase_invalid
    "settings.confirm.logout.title" -> R.string.settings_confirm_logout_title
    "settings.confirm.logout.body" -> R.string.settings_confirm_logout_body
    "settings.confirm.forget.title" -> R.string.settings_confirm_forget_title
    "settings.confirm.forget.body" -> R.string.settings_confirm_forget_body
    "settings.signOut" -> R.string.settings_signOut
    "settings.forgetLocal" -> R.string.settings_forgetLocal
    "settings.notice.localDataRemoved" -> R.string.settings_notice_localDataRemoved
    // Remote desktop
    "remote.error.noGrant" -> R.string.remote_error_noGrant
    "remote.error.targetOffline" -> R.string.remote_error_targetOffline
    "remote.error.targetUnverified" -> R.string.remote_error_targetUnverified
    "remote.error.sshKey" -> R.string.remote_error_sshKey
    "remote.error.dataStale" -> R.string.remote_error_dataStale
    "remote.error.policyDenied" -> R.string.remote_error_policyDenied
    "remote.error.viewOnly" -> R.string.remote_error_viewOnly
    "remote.error.notConnected" -> R.string.remote_error_notConnected
    "remote.error.notConfigured" -> R.string.remote_error_notConfigured
    "remote.error.passwordRequired" -> R.string.remote_error_passwordRequired
    "remote.error.vncAuthFailed" -> R.string.remote_error_vncAuthFailed
    "remote.error.leaseExpired" -> R.string.remote_error_leaseExpired
    "remote.error.unsupportedPixelFormat" -> R.string.remote_error_unsupportedPixelFormat
    "remote.error.unsupportedEncoding" -> R.string.remote_error_unsupportedEncoding
    "remote.error.grantChanged" -> R.string.remote_error_grantChanged
    "remote.error.transport" -> R.string.remote_error_transport
    "remote.error.invalidInput" -> R.string.remote_error_invalidInput
    "remote.error.clipboardNotGranted" -> R.string.remote_error_clipboardNotGranted
    "remote.error.takeControlFirst" -> R.string.remote_error_takeControlFirst
    "remote.error.clipboardTooLarge" -> R.string.remote_error_clipboardTooLarge
    "remote.error.clipboardInvalid" -> R.string.remote_error_clipboardInvalid
    "remote.error.clipboardEmpty" -> R.string.remote_error_clipboardEmpty
    "remote.error.sessionEnded" -> R.string.remote_error_notConnected
    "remote.clipboard.available" -> R.string.remote_clipboard_available
    "remote.clipboard.sent" -> R.string.remote_clipboard_sent
    // Files
    "files.error.noGrant" -> R.string.files_error_noGrant
    "files.error.readOnly" -> R.string.files_error_readOnly
    "files.error.queueFull" -> R.string.files_error_queueFull
    "files.error.conflict" -> R.string.files_error_conflict
    "files.error.unauthorizedBinding" -> R.string.files_error_unauthorizedBinding
    "files.error.transferNotFound" -> R.string.files_error_transferNotFound
    "files.error.prefixMismatch" -> R.string.files_error_prefixMismatch
    "files.error.sourceChanged" -> R.string.files_error_sourceChanged
    "files.error.digestMismatch" -> R.string.files_error_digestMismatch
    "files.error.uploadUnconfirmed" -> R.string.files_error_uploadUnconfirmed
    "files.error.notRetryable" -> R.string.files_error_notRetryable
    "files.error.invalidName" -> R.string.files_error_invalidName
    "files.error.generic" -> R.string.files_error_generic
    "files.error.fdUnavailable" -> R.string.files_error_fdUnavailable
    "files.notice.selectTarget" -> R.string.files_notice_selectTarget
    "files.notice.noViewer" -> R.string.files_notice_noViewer
    "files.notice.finishTransfers" -> R.string.files_notice_finishTransfers
    "files.notice.hostAbortRequested" -> R.string.files_notice_hostAbortRequested
    "files.notice.reselectUnavailable" -> R.string.files_notice_reselectUnavailable
    "common.ok" -> R.string.common_ok
    else -> R.string.errors_generic
}

@Composable
fun keyText(key: String?): String = stringResource(stringResFor(key ?: "errors.generic"))

/** Localized action description shown in the step-up dialog title/body. */
@Composable
fun actionLabel(key: String?): String = stringResource(stringResFor(key ?: "devices.action.revoke"))

@Composable
fun relativeTimeText(instant: Instant?, now: Instant = Instant.now()): String {
    val value = RelativeTime.since(instant, now) ?: return stringResource(R.string.time_never)
    return when (value.unit) {
        RelativeTime.Unit.SECONDS -> if (value.amount < 5) stringResource(R.string.time_just_now) else pluralStringResource(R.plurals.time_seconds_ago, value.amount.toInt(), value.amount)
        RelativeTime.Unit.MINUTES -> pluralStringResource(R.plurals.time_minutes_ago, value.amount.toInt(), value.amount)
        RelativeTime.Unit.HOURS -> pluralStringResource(R.plurals.time_hours_ago, value.amount.toInt(), value.amount)
        RelativeTime.Unit.DAYS -> pluralStringResource(R.plurals.time_days_ago, value.amount.toInt(), value.amount)
    }
}
