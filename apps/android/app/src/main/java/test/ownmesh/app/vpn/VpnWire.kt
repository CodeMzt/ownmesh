// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

/** Closed numeric protocol. No dynamic strings, addresses, server ETags or JSON on Binder. */
internal object VpnWire {
    private val states = listOf("idle", "preparing", "connecting", "connected", "reconnecting", "failed", "stopped", "unknown")
    private val phases = listOf(null, "join", "final")
    private val reasons = listOf(null, "preparing_profile", "starting_engine", "libbox_not_linked",
        "consent_required", "establish_failed", "vpn_conflict", "storage_locked", "no_confirmed_profile",
        "profile_invalid", "user_disconnect", "revoked_by_system", "libbox_start_failed", "libbox_config_invalid",
        "libbox_permission_denied", "libbox_network_unreachable", "libbox_platform_unsupported", "libbox_tun_start_failed",
        "restored_previous", "subscription_revoked", "profile_changed", "candidate_active", "exit_unavailable")
    private val errors = listOf(null, "errors.storageUnavailable", "errors.profileInvalid", "errors.vpnEngineUnavailable",
        "errors.vpnConsentRequired", "errors.vpnConflict", "errors.noProfile")
    private val engines = listOf(null, "1.14.3")

    fun checkUid(caller: Int, own: Int) {
        if (caller != own) throw SecurityException("caller rejected")
    }

    fun encode(snapshot: VpnSnapshot): LongArray = with(snapshot) {
        val flags = (if (egressAvailable) 1 else 0) or (if (overlayOnly) 2 else 0) or (if (userInitiated) 4 else 0)
        longArrayOf(1, states.indexOf(state).toLong(), phases.indexOf(phase).toLong(),
            reasons.indexOf(reason).toLong(), errors.indexOf(errorKey).toLong(), engines.indexOf(engineVersion).toLong(),
            flags.toLong(), profileRevision, updatedAtMs, connectedSinceMs ?: 0L, reconnectAttempts.toLong())
    }

    fun decode(fields: LongArray?): VpnSnapshot? {
        val a = fields ?: return null
        if (a.size != 11 || a[0] != 1L || a.any { it < 0 } || a[1] >= states.size ||
            a[2] >= phases.size || a[3] >= reasons.size || a[4] >= errors.size || a[5] >= engines.size ||
            a[6] > 7 || a[9] > a[8] + 1000 || a[10] > 3
        ) return null
        val flags = a[6].toInt()
        return VpnSnapshot(
            state = states[a[1].toInt()], phase = phases[a[2].toInt()], reason = reasons[a[3].toInt()],
            errorKey = errors[a[4].toInt()], engineVersion = engines[a[5].toInt()],
            egressAvailable = flags and 1 != 0, overlayOnly = flags and 2 != 0, userInitiated = flags and 4 != 0,
            profileRevision = a[7], updatedAtMs = a[8], connectedSinceMs = a[9].takeIf { it > 0 },
            reconnectAttempts = a[10].toInt(),
        )
    }
}
