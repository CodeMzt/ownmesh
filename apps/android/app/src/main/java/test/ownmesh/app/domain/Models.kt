// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.time.Instant

enum class DeviceStatus(val wire: String) {
    PENDING("pending"), ACTIVE("active"), DISABLED("disabled"), REVOKED("revoked");

    companion object {
        fun fromWire(value: String?): DeviceStatus = entries.firstOrNull { it.wire == value } ?: PENDING
    }
}

enum class EgressPhase(val wire: String) {
    PENDING("pending"), ACTIVE("active"), DEGRADED("degraded"), UNKNOWN("unknown");

    val available: Boolean get() = this == ACTIVE || this == DEGRADED

    companion object {
        fun fromWire(value: String?): EgressPhase = entries.firstOrNull { it.wire == value } ?: UNKNOWN
    }
}

data class TargetInfo(
    val transport: String? = null,
    val sshHostFingerprint: String? = null,
    val certificateRevision: Long? = null,
    val certificateId: String? = null,
    val addresses: List<String> = emptyList(),
)

/** Display read model from GET /api/v1/devices (never used for authorization). */
data class Device(
    val id: String,
    val name: String,
    val title: String,
    val kind: DeviceKind,
    val status: DeviceStatus,
    val platform: String? = null,
    val displayModel: String? = null,
    val online: Boolean = false,
    val addresses: List<String> = emptyList(),
    val lastSeen: Instant? = null,
    val manageable: Boolean = false,
    val sourceEligible: Boolean = false,
    val targetEligible: Boolean = false,
    val canChangeEgress: Boolean = false,
    val egressPref: String? = null,
    val access: AccessGrant? = null,
    val target: TargetInfo? = null,
) {
    val displayName: String get() = title.ifBlank { name }
}

data class DeviceListSnapshot(
    val devices: List<Device>,
    val inventoryRevision: Long? = null,
    val stale: Boolean = false,
    val fetchedAt: Instant,
    /** HTTP Date, only for the clock warning. Never a trust or session clock. */
    val serverTime: Instant? = null,
)

data class BundleEnvelope(
    /** Locator string for the one-time bundle (enroll/rotate-token); null for manual-only payloads. */
    val locator: String?,
    val fingerprint: String?,
    val purpose: BundlePurpose?,
    val expires: Instant?,
)

data class CredentialRotation(
    val credentialEpoch: Long?,
    val subscriptionRev: Long?,
)

data class DeviceActionOutcome(
    val ok: Boolean,
    val device: Device? = null,
    val bundle: BundleEnvelope? = null,
    val credential: CredentialRotation? = null,
    val cleanupPending: Boolean = false,
    val replayed: Boolean = false,
    val replaySecretOmitted: Boolean = false,
)

data class OverviewService(val id: String, val status: String)

data class OverviewEgress(
    val phase: EgressPhase,
    val registeredAt: Instant? = null,
    val metricsUrl: String? = null,
    val selectedPin: String? = null,
)

data class OverviewTraffic(
    val available: Boolean,
    val source: String? = null,
    val range: String? = null,
    val uploadBytes: Long? = null,
    val downloadBytes: Long? = null,
    val stale: Boolean = true,
    val at: Instant? = null,
)

data class ActivityItem(
    val id: String?,
    val at: Instant?,
    val action: String,
    val actor: String?,
    val device: String?,
    val deviceId: String?,
    val summary: String?,
)

data class Overview(
    val collectedAt: Instant?,
    val services: List<OverviewService>,
    val egress: OverviewEgress,
    val traffic: OverviewTraffic?,
    val inventoryRevision: Long?,
    val inventoryStale: Boolean,
    val counts: Map<DeviceStatus, Int>,
    val activity: List<ActivityItem>,
    val fetchedAt: Instant,
) {
    /** Traffic summary is stale when flagged by the server or older than 10 s (§1.2). */
    fun isTrafficStale(now: Instant): Boolean =
        traffic == null || !traffic.available || traffic.stale || Freshness.isStale(fetchedAt, now, Freshness.LIVE_STALE_AFTER_MS)
}

data class TrafficPoint(
    val at: Instant?,
    val uploadBps: Long?,
    val downloadBps: Long?,
    val gap: Boolean,
)

data class TrafficSnapshot(
    val range: String,
    val stale: Boolean,
    val totalUploadBytes: Long?,
    val totalDownloadBytes: Long?,
    val points: List<TrafficPoint>,
    val deviceUsage: List<Pair<String, Pair<Long?, Long?>>>,
    val generatedAt: Instant?,
    val fetchedAt: Instant,
)

data class InstanceInfo(
    val instanceId: String? = null,
    val apiBase: String? = null,
    val contractVersion: String? = null,
    val minClientVersion: String? = null,
    val origin: String? = null,
    val portalOrigin: String? = null,
    val internalOrigin: String? = null,
    val headscaleUrl: String? = null,
    val updatedAt: Instant? = null,
)

data class SessionRow(
    val id: String,
    val address: String?,
    val device: String?,
    val deviceId: String?,
    val kind: String?,
    val createdAt: Instant?,
    val lastUsedAt: Instant?,
    val fresh: Boolean,
    val freshUntil: Instant?,
    val current: Boolean,
)

data class SessionsInfo(val sessions: List<SessionRow>, val totpEnabled: Boolean, val https: Boolean)

data class TrustedDeviceKey(
    val id: String,
    val device: String?,
    val deviceId: String?,
    val kind: String?,
    val label: String?,
    val createdAt: Instant?,
    val lastUsedAt: Instant?,
)

data class TrustedDevicesInfo(val keys: List<TrustedDeviceKey>, val limit: Int?)

data class RestoreStatus(val quarantined: Boolean, val restoreId: String?, val restoredAt: Instant?, val inventoryRev: Long?)

data class AccessRule(
    val source: String,
    val target: String,
    val sourceId: String? = null,
    val targetId: String? = null,
    val grant: AccessGrant = AccessGrant.DENY_ALL,
)

data class AccessMatrix(
    val sources: List<AccessParty>,
    val targets: List<AccessParty>,
    val rules: List<AccessRule>,
    val policyRevision: Long?,
)

/** Names of the four top-level sections used by navigation and step-up descriptions. */
enum class TopDestination(val key: String) {
    OVERVIEW("overview"), DEVICES("devices"), PERMISSIONS("permissions"),
    REMOTE("remote"), FILES("files"),
}
