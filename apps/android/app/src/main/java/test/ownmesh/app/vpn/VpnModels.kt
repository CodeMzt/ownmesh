// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.vpn

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import test.ownmesh.app.domain.Freshness

/**
 * Honest VPN state snapshot exchanged across the :vpn process boundary and persisted so the
 * UI never claims "connected" from a stale or missing binding (docs/design/09 §5.4, §4.3).
 */
@Serializable
data class VpnSnapshot(
    val schemaVersion: Int = 1,
    /** idle | preparing | connecting | connected | reconnecting | failed | stopped | unknown */
    val state: String = "idle",
    val reason: String? = null,
    val errorKey: String? = null,
    val profileRevision: Long = 0,
    val phase: String? = null,
    /** Capability from the original validated profile, independent of the active mode. */
    val egressAvailable: Boolean = false,
    /** Runtime mode. Even an exit-capable profile starts with this set. */
    val overlayOnly: Boolean = false,
    val engineVersion: String? = null,
    val updatedAtMs: Long = 0,
    val connectedSinceMs: Long? = null,
    val userInitiated: Boolean = false,
    val reconnectAttempts: Int = 0,
) {
    /**
     * A snapshot older than 10 s, or a lost binding while active, is reported as "unknown"
     * rather than "connected" (09 §5.4).
     */
    fun effectiveState(nowMs: Long, bindingLost: Boolean = false): String {
        val active = state == CONNECTED || state == RECONNECTING || state == CONNECTING || state == PREPARING
        if (active && (bindingLost || nowMs - updatedAtMs !in 0..Freshness.VPN_SNAPSHOT_STALE_AFTER_MS)) return UNKNOWN
        return state
    }

    /** Only fresh, live callbacks for this exact encrypted slot can drive onboarding. */
    internal fun appliesTo(revision: Long, bound: Boolean, nowMs: Long): Boolean =
        bound && revision > 0 && profileRevision == revision &&
            nowMs - updatedAtMs in 0..Freshness.VPN_SNAPSHOT_STALE_AFTER_MS

    val isRunning: Boolean get() = state == CONNECTED || state == RECONNECTING

    /** Only the live service can confirm its TUN. Reading the on-disk snapshot must never renew it. */
    internal fun sampled(nowMs: Long, tunOpen: Boolean): VpnSnapshot = when {
        state != CONNECTED -> this
        !tunOpen -> copy(state = UNKNOWN)
        else -> copy(updatedAtMs = nowMs)
    }

    companion object {
        const val IDLE = "idle"
        const val PREPARING = "preparing"
        const val CONNECTING = "connecting"
        const val CONNECTED = "connected"
        const val RECONNECTING = "reconnecting"
        const val FAILED = "failed"
        const val STOPPED = "stopped"
        const val UNKNOWN = "unknown"

        const val REASON_LIBBOX_NOT_LINKED = "libbox_not_linked"
        const val REASON_CONSENT_REQUIRED = "consent_required"
        const val REASON_ESTABLISH_FAILED = "establish_failed"
        const val REASON_VPN_CONFLICT = "vpn_conflict"
        const val REASON_STORAGE_LOCKED = "storage_locked"
        const val REASON_NO_CONFIRMED_PROFILE = "no_confirmed_profile"
        const val REASON_PROFILE_INVALID = "profile_invalid"
        const val REASON_USER_DISCONNECT = "user_disconnect"
        const val REASON_REVOKED_BY_SYSTEM = "revoked_by_system"
        const val ALERT_CHANNEL_ID = "vpn_alerts"
        const val STATUS_CHANNEL_ID = "vpn_status"

        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true; explicitNulls = false }
        fun parse(text: String?): VpnSnapshot? {
            if (text.isNullOrBlank()) return null
            return try {
                json.decodeFromString(serializer(), text)
            } catch (e: Exception) {
                null
            }
        }

        fun encode(snapshot: VpnSnapshot): String = json.encodeToString(serializer(), snapshot)

        fun idle() = VpnSnapshot(state = IDLE, updatedAtMs = System.currentTimeMillis())
    }
}

/** Immutable snapshot of what the UI may show about the tunnel. */
data class VpnUiState(
    val snapshot: VpnSnapshot = VpnSnapshot(),
    val binding: Boolean = false,
    val nowMs: Long = System.currentTimeMillis(),
) {
    val state: String get() = snapshot.effectiveState(nowMs, bindingLost = !binding)
    val isUnknown: Boolean get() = state == VpnSnapshot.UNKNOWN
    val isConnected: Boolean get() = state == VpnSnapshot.CONNECTED
    val isFinalRunning: Boolean get() = isConnected && snapshot.phase == "final"
    val exitActive: Boolean get() = isFinalRunning && snapshot.egressAvailable && !snapshot.overlayOnly
}

/** Error key mapping for VPN failure reasons. */
object VpnReasons {
    fun errorKey(snapshot: VpnSnapshot): String? = snapshot.errorKey ?: when (snapshot.reason) {
        VpnSnapshot.REASON_LIBBOX_NOT_LINKED -> "errors.vpnEngineUnavailable"
        VpnSnapshot.REASON_CONSENT_REQUIRED -> "errors.vpnConsentRequired"
        VpnSnapshot.REASON_VPN_CONFLICT, VpnSnapshot.REASON_ESTABLISH_FAILED -> "errors.vpnConflict"
        VpnSnapshot.REASON_STORAGE_LOCKED -> "errors.storageUnavailable"
        VpnSnapshot.REASON_NO_CONFIRMED_PROFILE -> "errors.noProfile"
        VpnSnapshot.REASON_PROFILE_INVALID -> "errors.profileInvalid"
        else -> null
    }

    fun keyFor(snapshot: VpnSnapshot): String = when (snapshot.state) {
        VpnSnapshot.CONNECTED -> "vpn.state.connected"
        VpnSnapshot.CONNECTING, VpnSnapshot.PREPARING -> "vpn.state.connecting"
        VpnSnapshot.RECONNECTING -> "vpn.state.reconnecting"
        VpnSnapshot.FAILED -> "vpn.state.failed"
        VpnSnapshot.STOPPED -> "vpn.state.stopped"
        VpnSnapshot.UNKNOWN -> "vpn.state.unknown"
        else -> "vpn.state.idle"
    }
}
