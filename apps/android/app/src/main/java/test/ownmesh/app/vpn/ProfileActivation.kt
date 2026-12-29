// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.data.store.identity
import test.ownmesh.app.domain.MobileBinding

/** Slot promotion and metadata-only refreshes rotate the revision without changing the tunnel. */
internal fun OnboardingRecord.tunnelKey(slot: StoredProfileSlot): String? =
    if (slot.phase == "final") MobileBinding.digest(identity() + fingerprint + slot.rawJson) else null

/** Called only by the service after checking the live fd, OS consent and revocation mailbox. */
internal fun VpnSnapshot.reusedFinal(
    record: OnboardingRecord, activeKey: String?, requestedExit: Boolean?, now: Long,
): VpnSnapshot? {
    if (state != VpnSnapshot.CONNECTED || phase != "final" || activeKey == null || requestedExit != null ||
        record.candidate != null || record.revokedOrDisabled || record.profilesPurged || record.needsNewBundle ||
        record.tunnelKey(record.confirmed ?: return null) != activeKey
    ) return null
    return copy(profileRevision = record.revision, updatedAtMs = now, reason = null)
}

internal data class ActivationFailure(val reason: String, val key: String, val allowRollback: Boolean = false)

/** A replacement or exit failure may retry only the current confirmed final, mesh-only. */
internal fun activateProfile(
    record: OnboardingRecord,
    alwaysOn: Boolean,
    useExit: Boolean = false,
    attempt: (StoredProfileSlot, Boolean, Boolean) -> ActivationFailure?,
): ActivationFailure? {
    val confirmed = record.confirmed?.takeIf { it.phase == "final" }
    val candidate = record.candidate?.takeUnless { alwaysOn }
    val primary = candidate ?: confirmed
        ?: return ActivationFailure(VpnSnapshot.REASON_NO_CONFIRMED_PROFILE, "errors.noProfile")
    if (useExit && (alwaysOn || candidate != null)) return ActivationFailure("profile_changed", "errors.profileInvalid")
    val failure = attempt(primary, false, useExit) ?: return null
    if (!failure.allowRollback || confirmed == null || (!useExit && candidate?.phase != "final")) return failure
    return attempt(confirmed, true, false)
}
