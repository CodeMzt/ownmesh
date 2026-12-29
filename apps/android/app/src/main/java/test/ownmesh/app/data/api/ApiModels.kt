// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.AccessMatrix
import test.ownmesh.app.domain.AccessParty
import test.ownmesh.app.domain.AccessRule
import test.ownmesh.app.domain.ActivityItem
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.BundleEnvelope
import test.ownmesh.app.domain.BundlePurpose
import test.ownmesh.app.domain.CredentialRotation
import test.ownmesh.app.domain.Device
import test.ownmesh.app.domain.DeviceActionOutcome
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.DeviceListSnapshot
import test.ownmesh.app.domain.DeviceStatus
import test.ownmesh.app.domain.EgressPhase
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.InstanceInfo
import test.ownmesh.app.domain.Overview
import test.ownmesh.app.domain.OverviewEgress
import test.ownmesh.app.domain.OverviewService
import test.ownmesh.app.domain.OverviewTraffic
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RestoreStatus
import test.ownmesh.app.domain.SessionRow
import test.ownmesh.app.domain.SessionsInfo
import test.ownmesh.app.domain.TargetInfo
import test.ownmesh.app.domain.TrafficPoint
import test.ownmesh.app.domain.TrafficSnapshot
import test.ownmesh.app.domain.TransportError
import test.ownmesh.app.domain.TrustedDeviceKey
import test.ownmesh.app.domain.TrustedDevicesInfo
import java.time.Instant
import java.time.OffsetDateTime

/**
 * Tolerant JSON helpers and response normalizers for control-plane API v1.
 * `contracts/api/openapi.json` is not available yet (contracts/api/README.md), so fields follow
 * docs/design/02 §4.2 with defensive aliases; unknown response fields are ignored.
 */
object ApiJson {
    val json: Json = Json {
        ignoreUnknownKeys = true
        isLenient = true
        explicitNulls = false
        encodeDefaults = true
    }
}

data class SessionDto(
    val authenticated: Boolean,
    val csrf: String?,
    val fresh: Boolean,
    val freshUntil: Instant?,
    val sessionId: String?,
    val deviceId: String?,
    val deviceName: String?,
    val totpRequired: Boolean,
    val https: Boolean,
    /** Expiry from `session.expires_at` (GET /session) or top-level `expires_at` (login). */
    val sessionExpiresAt: Instant? = null,
)

data class StepUpDto(val fresh: Boolean, val freshUntil: Instant?)

fun parseInstantLoose(value: String?): Instant? {
    if (value.isNullOrBlank()) return null
    return try {
        Instant.parse(value)
    } catch (e: Exception) {
        try {
            OffsetDateTime.parse(value).toInstant()
        } catch (e2: Exception) {
            null
        }
    }
}

fun JsonObject.str(vararg keys: String): String? {
    for (k in keys) {
        val p = this[k] as? JsonPrimitive ?: continue
        if (p.isString) return p.content
        if (p.content == "null") continue
    }
    return null
}

fun JsonObject.long(vararg keys: String): Long? {
    for (k in keys) {
        val p = this[k] as? JsonPrimitive ?: continue
        if (p.isString) continue
        p.content.toLongOrNull()?.let { return it }
        p.content.toDoubleOrNull()?.let { return it.toLong() }
    }
    return null
}

fun JsonObject.int(vararg keys: String): Int? = long(*keys)?.toInt()

fun JsonObject.bool(vararg keys: String): Boolean? {
    for (k in keys) {
        val p = this[k] as? JsonPrimitive ?: continue
        if (p.isString) continue
        when (p.content) {
            "true", "1" -> return true
            "false", "0" -> return false
        }
    }
    return null
}

fun JsonObject.obj(vararg keys: String): JsonObject? {
    for (k in keys) {
        val o = this[k] as? JsonObject ?: continue
        return o
    }
    return null
}

fun JsonObject.arr(vararg keys: String): JsonArray? {
    for (k in keys) {
        val a = this[k] as? JsonArray ?: continue
        return a
    }
    return null
}

fun JsonObject.instant(vararg keys: String): Instant? = parseInstantLoose(str(*keys))

fun JsonObject.rev(vararg keys: String): String? = str(*keys) ?: long(*keys)?.toString()

fun JsonObject.stringList(vararg keys: String): List<String> {
    for (k in keys) {
        when (val v = this[k]) {
            is JsonArray -> return v.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
            is JsonPrimitive -> if (v.isString) return listOf(v.content)
            else -> Unit
        }
    }
    return emptyList()
}

fun normalizeSession(raw: JsonObject): SessionDto {
    val session = raw.obj("session")
    return SessionDto(
        authenticated = raw.bool("authenticated") ?: (raw.obj("device") != null),
        csrf = raw.str("csrf"),
        fresh = raw.bool("fresh") ?: false,
        freshUntil = raw.instant("fresh_until"),
        sessionId = session?.str("id") ?: raw.str("session_id"),
        sessionExpiresAt = session?.instant("expires_at") ?: raw.instant("expires_at"),
        deviceId = raw.obj("device")?.str("id") ?: raw.str("device_id"),
        deviceName = raw.obj("device")?.str("name"),
        totpRequired = raw.bool("totp_required", "totp_enabled") ?: false,
        https = raw.bool("https") ?: true,
    )
}

fun normalizeStepUp(raw: JsonObject): StepUpDto = StepUpDto(
    fresh = raw.bool("fresh") ?: true,
    freshUntil = raw.instant("fresh_until"),
)

private fun extractAddresses(element: JsonElement?): List<String> {
    return when (element) {
        is JsonArray -> element.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
        is JsonPrimitive -> if (element.isString && element.content.isNotBlank()) listOf(element.content) else emptyList()
        is JsonObject -> {
            val out = ArrayList<String>()
            for (key in listOf("ipv4", "ipv6", "ipv4s", "ipv6s", "addresses", "all", "values")) {
                out.addAll(extractAddresses(element[key]))
            }
            out
        }
        else -> emptyList()
    }
}

fun normalizeGrant(element: JsonElement?): AccessGrant? {
    val o = element as? JsonObject ?: return null
    val remote = o.str("remote")
    val files = o.str("files")
    val clipboardElement = o["clipboard"]
    val clipboard = when (val c = clipboardElement) {
        is JsonPrimitive -> if (c.isString) false else c.content == "true"
        is JsonObject -> listOf("remote", "local", "both", "send", "receive").any { k -> c[k].toString() == "true" }
        else -> false
    }
    return AccessGrant(RemoteAccess.fromWire(remote), FilesAccess.fromWire(files), clipboard)
}

private fun normalizeTargetInfo(device: JsonObject): TargetInfo? {
    val targetObj = device.obj("target_identity", "target") ?: device["target_identity"] as? JsonObject
    val transport = device.str("transport") ?: targetObj?.str("transport")
    val ssh = device.str("ssh_fingerprint", "ssh_host_fingerprint") ?: targetObj?.str("ssh_host_fingerprint", "ssh_fingerprint")
    val revision = device.long("certificate_revision") ?: targetObj?.long("certificate_revision")
    val certId = device.str("certificate_id") ?: targetObj?.str("certificate_id")
    var addresses = extractAddresses(device["addresses"])
    if (addresses.isEmpty() && targetObj != null) addresses = extractAddresses(targetObj["addresses"])
    if (transport == null && ssh == null && revision == null && certId == null && addresses.isEmpty()) return null
    return TargetInfo(transport, ssh, revision, certId, addresses)
}

fun normalizeDevice(raw: JsonObject, inventoryStale: Boolean, fetchedAt: Instant): Device {
    val presentation = raw.obj("presentation")
    val kind = raw.str("kind")?.let { DeviceKind.fromWire(it) } ?: DeviceKind.CLIENT
    val status = DeviceStatus.fromWire(raw.str("status"))
    var addresses = extractAddresses(raw["addresses"] ?: raw["addresses_adopted"] ?: raw["adopted_addresses"])
    val target = normalizeTargetInfo(raw)
    if (addresses.isEmpty() && !target?.addresses.isNullOrEmpty()) addresses = target!!.addresses
    val name = raw.str("name") ?: ""
    return Device(
        id = raw.str("id") ?: name,
        name = name,
        title = raw.str("display_title") ?: presentation?.str("title") ?: name,
        kind = kind,
        status = status,
        platform = raw.str("platform"),
        displayModel = presentation?.str("model") ?: raw.str("display_model", "model"),
        online = raw.bool("online") ?: false,
        addresses = addresses,
        lastSeen = raw.instant("last_seen", "last_seen_at"),
        manageable = raw.bool("manageable") ?: false,
        sourceEligible = raw.bool("source_eligible") ?: (status == DeviceStatus.ACTIVE && (kind == DeviceKind.CLIENT || kind == DeviceKind.TARGET)),
        targetEligible = raw.bool("target_eligible") ?: (status == DeviceStatus.ACTIVE && (kind == DeviceKind.CLIENT || kind == DeviceKind.TARGET)),
        canChangeEgress = raw.bool("can_change_egress") ?: false,
        egressPref = raw.str("egress_pref") ?: raw.obj("egress")?.str("pref", "preference", "mode"),
        access = normalizeGrant(raw["access"]),
        target = target,
    )
}

fun normalizeActivity(array: JsonArray?): List<ActivityItem> = array?.mapNotNull { e ->
    val o = e as? JsonObject ?: return@mapNotNull null
    ActivityItem(
        id = o.str("id"),
        at = o.instant("at", "created_at", "timestamp"),
        action = o.str("action", "kind") ?: "unknown",
        actor = o.str("actor"),
        device = o.str("device"),
        deviceId = o.str("device_id"),
        summary = o.str("summary"),
    )
} ?: emptyList()

fun normalizeDeviceList(raw: JsonElement, fetchedAt: Instant, serverTime: Instant? = null): DeviceListSnapshot {
    val root = raw as? JsonObject
    val inventory = root?.obj("inventory")
    val stale = inventory?.bool("stale") ?: false
    val array = when (raw) {
        is JsonArray -> raw
        is JsonObject -> raw.arr("devices") ?: JsonArray(emptyList())
        else -> JsonArray(emptyList())
    }
    val devices = array.mapNotNull { e -> (e as? JsonObject)?.let { normalizeDevice(it, stale, fetchedAt) } }
    return DeviceListSnapshot(devices, inventory?.long("revision"), stale, fetchedAt, serverTime)
}

fun normalizeBundleEnvelope(raw: JsonObject?): BundleEnvelope? {
    if (raw == null) return null
    val inner = raw.obj("bundle") ?: raw
    val locator = raw.str("locator", "bundle_locator") ?: inner.str("locator")
    val fingerprint = raw.str("fingerprint") ?: inner.str("fingerprint")
    val purpose = (raw.str("purpose") ?: inner.str("purpose"))?.let { BundlePurpose.fromWire(it) }
    val expires = raw.instant("expires_at", "expires") ?: inner.instant("expires", "expires_at")
    if (locator == null && fingerprint == null && purpose == null && expires == null) return null
    return BundleEnvelope(locator, fingerprint, purpose, expires)
}

fun normalizeDeviceAction(raw: JsonObject, now: Instant = Instant.now(), replayed: Boolean = false): DeviceActionOutcome {
    // Fail closed if a server combines a replay marker with a stale bundle.
    val omitted = raw.containsKey("replay_secret_omitted") && raw.bool("replay_secret_omitted") != false
    val device = raw.obj("device")?.let { normalizeDevice(it, inventoryStale = false, fetchedAt = now) }
    val credential = raw.obj("credential")
    val epoch = raw.long("credential_epoch") ?: credential?.long("credential_epoch")
    val subRev = raw.long("subscription_rev") ?: credential?.long("subscription_rev")
    val credentialRotation = if (epoch != null || subRev != null) CredentialRotation(epoch, subRev) else null
    return DeviceActionOutcome(
        ok = raw.bool("ok") ?: true,
        device = device,
        bundle = if (replayed || omitted) null else normalizeBundleEnvelope(raw),
        replayed = replayed || omitted,
        replaySecretOmitted = omitted,
        credential = credentialRotation,
        cleanupPending = raw.bool("cleanup_pending") ?: false,
    )
}

/** DELETE /devices/{device} returns the revoked device projection directly, not an action envelope. */
fun normalizeRevokedDevice(raw: JsonObject, now: Instant = Instant.now(), replayed: Boolean = false): DeviceActionOutcome =
    DeviceActionOutcome(
        ok = true,
        device = normalizeDevice(raw, inventoryStale = false, fetchedAt = now),
        cleanupPending = raw.bool("cleanup_pending") ?: false,
        replayed = replayed,
    )

fun normalizeOverview(raw: JsonObject, fetchedAt: Instant): Overview {
    val egressObj = raw.obj("egress")
    val trafficObj = raw.obj("traffic")
    val inventory = raw.obj("inventory")
    val counts = DeviceStatus.entries.associateWith { status ->
        inventory?.obj("counts")?.int(status.wire) ?: 0
    }
    val services = raw.arr("services")?.mapNotNull { e ->
        val o = e as? JsonObject ?: return@mapNotNull null
        OverviewService(o.str("id") ?: "service", o.str("status") ?: "unknown")
    } ?: emptyList()
    val traffic = if (trafficObj != null) {
        OverviewTraffic(
            available = trafficObj.bool("available") ?: (trafficObj.long("upload_bytes", "download_bytes") != null),
            source = trafficObj.str("source"),
            range = trafficObj.str("range"),
            uploadBytes = trafficObj.long("upload_bytes"),
            downloadBytes = trafficObj.long("download_bytes"),
            stale = trafficObj.bool("stale") ?: true,
            at = trafficObj.instant("at", "collected_at"),
        )
    } else null
    return Overview(
        collectedAt = raw.instant("collected_at"),
        services = services,
        egress = OverviewEgress(
            phase = EgressPhase.fromWire(egressObj?.str("phase")),
            registeredAt = egressObj?.instant("registered_at"),
            metricsUrl = egressObj?.str("metrics_url"),
            selectedPin = egressObj?.str("selected_pin"),
        ),
        traffic = traffic,
        inventoryRevision = inventory?.long("revision"),
        inventoryStale = inventory?.bool("stale") ?: false,
        counts = counts,
        activity = normalizeActivity(raw.arr("activity")),
        fetchedAt = fetchedAt,
    )
}

private fun normalizeParty(raw: JsonObject): AccessParty? {
    val name = raw.str("name", "id") ?: return null
    return AccessParty(
        id = raw.str("id") ?: name,
        name = name,
        title = raw.str("title", "display_title") ?: name,
        kind = raw.str("kind")?.let { DeviceKind.fromWire(it) } ?: DeviceKind.CLIENT,
        status = DeviceStatus.fromWire(raw.str("status") ?: "active"),
        online = raw.bool("online") ?: false,
    )
}

fun normalizeAccess(raw: JsonObject): AccessMatrix {
    fun parties(key: String, fallbackParties: List<AccessParty>): List<AccessParty> {
        val arr = raw.arr(key) ?: return fallbackParties
        return arr.mapNotNull { (it as? JsonObject)?.let { p -> normalizeParty(p) } }
    }
    val rulesArr = raw.arr("rules")
    val parsedRules = rulesArr?.mapNotNull { e ->
        val o = e as? JsonObject ?: return@mapNotNull null
        val source = o.str("source") ?: return@mapNotNull null
        val target = o.str("target") ?: return@mapNotNull null
        AccessRule(
            source = source,
            target = target,
            sourceId = o.str("source_id"),
            targetId = o.str("target_id"),
            grant = AccessGrant(
                RemoteAccess.fromWire(o.str("remote")),
                FilesAccess.fromWire(o.str("files")),
                o.bool("clipboard") ?: false,
            ).normalized(),
        )
    } ?: emptyList()
    val sources = parties("sources", parsedRules.map { it.source }.distinct().map { AccessParty(it, it, it, DeviceKind.CLIENT, DeviceStatus.ACTIVE, false) })
    val targets = parties("targets", parsedRules.map { it.target }.distinct().map { AccessParty(it, it, it, DeviceKind.CLIENT, DeviceStatus.ACTIVE, false) })
    return AccessMatrix(sources, targets, parsedRules, raw.long("policy_revision"))
}

fun normalizeSessions(raw: JsonObject): SessionsInfo {
    val rows = raw.arr("sessions")?.mapNotNull { e ->
        val o = e as? JsonObject ?: return@mapNotNull null
        val id = o.str("id") ?: return@mapNotNull null
        SessionRow(
            id = id,
            address = o.str("address"),
            device = o.str("device"),
            deviceId = o.str("device_id"),
            kind = o.str("kind"),
            createdAt = o.instant("created_at"),
            lastUsedAt = o.instant("last_used_at"),
            fresh = o.bool("fresh") ?: false,
            freshUntil = o.instant("fresh_until"),
            current = o.bool("current") ?: false,
        )
    } ?: emptyList()
    return SessionsInfo(rows, raw.bool("totp_enabled") ?: false, raw.bool("https") ?: true)
}

fun normalizeTrustedDevices(raw: JsonObject): TrustedDevicesInfo {
    // Absence from this list can retire a local key. Never turn a malformed list into an empty one.
    fun invalid(): Nothing = throw ApiException(transport = TransportError.INVALID_RESPONSE)
    val keys = (raw.arr("keys") ?: invalid()).map { e ->
        val o = e as? JsonObject ?: invalid()
        val id = o.str("id")?.takeIf { it.isNotBlank() } ?: invalid()
        TrustedDeviceKey(
            id = id,
            device = o.str("device"),
            deviceId = o.str("device_id"),
            kind = o.str("kind"),
            label = o.str("label"),
            createdAt = o.instant("created_at"),
            lastUsedAt = o.instant("last_used_at"),
        )
    }
    return TrustedDevicesInfo(keys, raw.int("limit"))
}

fun normalizeInstanceInfo(raw: JsonObject): InstanceInfo = InstanceInfo(
    instanceId = raw.str("instance_id"),
    apiBase = raw.str("api_base"),
    contractVersion = raw.str("contract_version"),
    minClientVersion = raw.str("min_client_version"),
    origin = raw.str("origin"),
    portalOrigin = raw.str("portal_origin"),
    internalOrigin = raw.str("internal_origin"),
    headscaleUrl = raw.str("headscale_url"),
    updatedAt = raw.instant("updated_at"),
)

fun normalizeRestoreStatus(raw: JsonObject): RestoreStatus = RestoreStatus(
    quarantined = raw.bool("quarantined") ?: false,
    restoreId = raw.str("restore_id"),
    restoredAt = raw.instant("restored_at"),
    inventoryRev = raw.long("inventory_rev"),
)

fun normalizeTraffic(raw: JsonObject, range: String, fetchedAt: Instant): TrafficSnapshot {
    if (range == "live") {
        val current = raw.obj("current")
        val upload = current?.long("upload_bps") ?: raw.long("upload_bps")
        val download = current?.long("download_bps") ?: raw.long("download_bps")
        val at = current?.instant("at") ?: raw.instant("generated_at")
        return TrafficSnapshot(
            range = "live",
            stale = raw.bool("stale") ?: true,
            totalUploadBytes = null,
            totalDownloadBytes = null,
            points = listOf(TrafficPoint(at, upload, download, gap = upload == null && download == null)),
            deviceUsage = emptyList(),
            generatedAt = raw.instant("generated_at"),
            fetchedAt = fetchedAt,
        )
    }
    val total = raw.obj("total")
    val points = raw.arr("points")?.mapNotNull { e ->
        if (e is JsonPrimitive && (e.content == "null" || e.isString)) {
            TrafficPoint(null, null, null, gap = true)
        } else {
            val o = e as? JsonObject ?: return@mapNotNull null
            val up = o.long("upload_bps")
            val down = o.long("download_bps")
            TrafficPoint(o.instant("at"), up, down, gap = up == null && down == null)
        }
    } ?: emptyList()
    val devices = raw.arr("devices")?.mapNotNull { e ->
        val o = e as? JsonObject ?: return@mapNotNull null
        val device = o.str("device") ?: return@mapNotNull null
        device to (o.long("upload_bytes") to o.long("download_bytes"))
    } ?: emptyList()
    return TrafficSnapshot(
        range = raw.str("range") ?: range,
        stale = raw.bool("stale") ?: false,
        totalUploadBytes = total?.long("upload_bytes"),
        totalDownloadBytes = total?.long("download_bytes"),
        points = points,
        deviceUsage = devices,
        generatedAt = raw.instant("generated_at"),
        fetchedAt = fetchedAt,
    )
}
