// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Device lifecycle action classification and recovery rules
 * (contracts/protocol/actions.json, contracts/protocol/state-machines.md §1, 09 §5.5 rule 7).
 *
 * Fresh actions (server requires fresh_until > now, 403 fresh_login_required otherwise):
 *   enroll, disable, enable, reset-enrollment, rotate-token, rotate-credential, revoke,
 *   issue-certificate, enroll-target, rotate-host-key.
 * Write actions (no step-up): recheck, set-egress, rename.
 */
enum class DeviceAction(
    val wire: String,
    val fresh: Boolean,
    val requiresIdempotencyKey: Boolean = true,
    val oneTimeBundle: Boolean = false,
) {
    ENROLL("enroll", fresh = true, oneTimeBundle = true),
    RECHECK("recheck", fresh = false),
    SET_EGRESS("set-egress", fresh = false),
    RENAME("rename", fresh = false),
    DISABLE("disable", fresh = true),
    ENABLE("enable", fresh = true),
    RESET_ENROLLMENT("reset-enrollment", fresh = true),
    ROTATE_TOKEN("rotate-token", fresh = true, oneTimeBundle = true),
    ROTATE_CREDENTIAL("rotate-credential", fresh = true),
    REVOKE("revoke", fresh = true),
    ISSUE_CERTIFICATE("issue-certificate", fresh = true),
    ENROLL_TARGET("enroll-target", fresh = true),
    ROTATE_HOST_KEY("rotate-host-key", fresh = true),
    ;

    companion object {
        fun fromWire(value: String): DeviceAction? = entries.firstOrNull { it.wire == value }
    }
}

/** What the UI should do after a successful device action. */
sealed interface PostActionHint {
    data object SecretOmitted : PostActionHint
    /** enroll: show the one-time enroll bundle locator and start onboarding on this device. */
    data class ShowEnrollBundle(val locator: String?) : PostActionHint
    /** rotate-token: old token revoked; show the reauth bundle locator for this device. */
    data class ShowReauthBundle(val locator: String?) : PostActionHint
    /** rotate-credential: metadata only; the device refreshes its profile with the existing token. */
    data class CredentialMetadataOnly(val credentialEpoch: Long?, val subscriptionRev: Long?) : PostActionHint
    /** enable: the device was disabled and stopped polling; import a new reauth bundle. */
    data object ImportReauthBundle : PostActionHint
    /** reset-enrollment: device is pending again; the next step is enroll (never enable). */
    data object EnrollFromPending : PostActionHint
    data class Plain(val action: DeviceAction) : PostActionHint
}

/** 409 device_state_invalid on enable for a disabled overlay device with an invalid node. */
data class EnableRecovery(
    val recovery: String?,
    val resetEnrollmentRequired: Boolean,
    val offeredAction: DeviceAction?,
) {
    companion object {
        fun fromProblem(code: String?, recovery: String?, kind: DeviceKind): EnableRecovery {
            val invalidNode = code == "device_state_invalid" && kind.isOverlay
            return EnableRecovery(
                recovery = if (invalidNode) "reset-enrollment" else recovery,
                resetEnrollmentRequired = invalidNode,
                // Never offer an impossible enroll while disabled; only reset-enrollment.
                offeredAction = if (invalidNode) DeviceAction.RESET_ENROLLMENT else null,
            )
        }
    }
}

object DeviceActionPolicy {
    private val ENROLL_FROM = setOf(DeviceStatus.PENDING)
    private val RECHECK_FROM = setOf(DeviceStatus.PENDING, DeviceStatus.ACTIVE, DeviceStatus.DISABLED)
    private val SET_EGRESS_FROM = setOf(DeviceStatus.ACTIVE)
    private val RENAME_FROM = setOf(DeviceStatus.PENDING, DeviceStatus.ACTIVE, DeviceStatus.DISABLED)
    private val DISABLE_FROM = setOf(DeviceStatus.ACTIVE)
    private val ENABLE_FROM = setOf(DeviceStatus.DISABLED)
    private val RESET_ENROLLMENT_FROM = setOf(DeviceStatus.DISABLED)
    private val ROTATE_TOKEN_FROM = setOf(DeviceStatus.ACTIVE, DeviceStatus.DISABLED)
    private val ROTATE_CREDENTIAL_FROM = setOf(DeviceStatus.ACTIVE)
    private val REVOKE_FROM = setOf(DeviceStatus.PENDING, DeviceStatus.ACTIVE, DeviceStatus.DISABLED)
    private val ISSUE_CERTIFICATE_FROM = setOf(DeviceStatus.ACTIVE)
    private val ENROLL_TARGET_FROM = setOf(DeviceStatus.ACTIVE)
    private val ROTATE_HOST_KEY_FROM = setOf(DeviceStatus.ACTIVE)

    val ALL_OVERLAY_KINDS = setOf(DeviceKind.CLIENT, DeviceKind.TARGET, DeviceKind.INFRASTRUCTURE)
    val TARGETABLE_KINDS = setOf(DeviceKind.CLIENT, DeviceKind.TARGET)

    fun allowedFrom(action: DeviceAction): Set<DeviceStatus> = when (action) {
        DeviceAction.ENROLL -> ENROLL_FROM
        DeviceAction.RECHECK -> RECHECK_FROM
        DeviceAction.SET_EGRESS -> SET_EGRESS_FROM
        DeviceAction.RENAME -> RENAME_FROM
        DeviceAction.DISABLE -> DISABLE_FROM
        DeviceAction.ENABLE -> ENABLE_FROM
        DeviceAction.RESET_ENROLLMENT -> RESET_ENROLLMENT_FROM
        DeviceAction.ROTATE_TOKEN -> ROTATE_TOKEN_FROM
        DeviceAction.ROTATE_CREDENTIAL -> ROTATE_CREDENTIAL_FROM
        DeviceAction.REVOKE -> REVOKE_FROM
        DeviceAction.ISSUE_CERTIFICATE, DeviceAction.ENROLL_TARGET, DeviceAction.ROTATE_HOST_KEY -> setOf(DeviceStatus.ACTIVE)
    }

    fun kindAllowed(action: DeviceAction, kind: DeviceKind): Boolean = when (action) {
        DeviceAction.ENROLL -> true
        DeviceAction.SET_EGRESS -> kind.isOverlay
        DeviceAction.RESET_ENROLLMENT -> kind.isOverlay
        DeviceAction.ISSUE_CERTIFICATE, DeviceAction.ENROLL_TARGET, DeviceAction.ROTATE_HOST_KEY -> kind in TARGETABLE_KINDS
        else -> true
    }

    /** revoked is terminal: only presentation title edits (PATCH), never lifecycle actions. */
    fun isAvailable(action: DeviceAction, status: DeviceStatus, kind: DeviceKind): Boolean =
        status != DeviceStatus.REVOKED && status in allowedFrom(action) && kindAllowed(action, kind)

    fun availableActions(status: DeviceStatus, kind: DeviceKind): List<DeviceAction> =
        DeviceAction.entries.filter { isAvailable(it, status, kind) }

    /** The disabled overlay device with an invalid node must be reset, never "enrolled" directly. */
    fun resetEnrollmentEligible(status: DeviceStatus, kind: DeviceKind): Boolean =
        status == DeviceStatus.DISABLED && kind.isOverlay

    /** enable is allowed for proxy_only without any Headscale node. */
    fun enableNeedsHeadscaleNode(kind: DeviceKind): Boolean = kind.isOverlay

    fun postActionHint(action: DeviceAction, outcome: DeviceActionOutcome): PostActionHint = when (action) {
        DeviceAction.ENROLL, DeviceAction.ROTATE_TOKEN -> when {
            outcome.replayed || outcome.replaySecretOmitted || outcome.bundle?.locator.isNullOrBlank() -> PostActionHint.SecretOmitted
            action == DeviceAction.ENROLL -> PostActionHint.ShowEnrollBundle(outcome.bundle?.locator)
            else -> PostActionHint.ShowReauthBundle(outcome.bundle?.locator)
        }
        DeviceAction.ROTATE_CREDENTIAL -> PostActionHint.CredentialMetadataOnly(
            outcome.credential?.credentialEpoch,
            outcome.credential?.subscriptionRev,
        )
        DeviceAction.ENABLE -> PostActionHint.ImportReauthBundle
        DeviceAction.RESET_ENROLLMENT -> if (outcome.replayed) PostActionHint.Plain(action) else PostActionHint.EnrollFromPending
        else -> PostActionHint.Plain(action)
    }

    /** Server-enforced Fresh operations listed in 02 §4.1 (beyond device actions). */
    fun accessWriteRequiresFresh(): Boolean = true
    fun trustedDeviceRevokeRequiresFresh(): Boolean = true
    fun sessionRevokeRequiresFresh(): Boolean = false
    fun logoutRequiresFresh(): Boolean = false
}
