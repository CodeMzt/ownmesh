// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.StoredProfileSlot

internal data class ActivationFailure(val reason: String, val key: String, val allowRollback: Boolean = false)

/** A failed replacement never promotes the candidate. Retry only the current confirmed final. */
internal fun activateProfile(
    record: OnboardingRecord,
    alwaysOn: Boolean,
    attempt: (StoredProfileSlot, Boolean) -> ActivationFailure?,
): ActivationFailure? {
    val confirmed = record.confirmed?.takeIf { it.phase == "final" }
    val candidate = record.candidate?.takeUnless { alwaysOn }
    val primary = candidate ?: confirmed
        ?: return ActivationFailure(VpnSnapshot.REASON_NO_CONFIRMED_PROFILE, "errors.noProfile")
    val failure = attempt(primary, false) ?: return null
    if (!failure.allowRollback || candidate?.phase != "final" || confirmed == null) return failure
    return attempt(confirmed, true)
}
