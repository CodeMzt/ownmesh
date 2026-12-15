// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.GeneralSecurityException
import java.security.Signature
import java.time.Instant

/** Target-authority key status (contracts/bootstrap/bootstrap-bundle.schema.json, 04 §3.3). */
enum class KeyStatus(val wire: String) {
    ACTIVE("active"),
    NEXT("next"),
    RETIRING("retiring"),
    VERIFY_ONLY("verify_only"),
    RETIRED("retired");

    val canSignInventory: Boolean get() = this == ACTIVE || this == RETIRING
    val canVerifyCertificate: Boolean get() = this == ACTIVE || this == RETIRING || this == VERIFY_ONLY

    companion object {
        fun fromWire(value: String): KeyStatus? = entries.firstOrNull { it.wire == value }

        /**
         * Forward-only key-status transitions (04 §3.3, contracts/protocol/state-machines.md §3).
         * `verify_only` and `retired` are permanent tombstones; next -> active, active -> retiring,
         * active|retiring -> verify_only, any -> retired.
         */
        fun allowedTransition(from: KeyStatus, to: KeyStatus): Boolean = when (from) {
            NEXT -> to == ACTIVE || to == RETIRED
            ACTIVE -> to == RETIRING || to == VERIFY_ONLY || to == RETIRED
            RETIRING -> to == VERIFY_ONLY || to == RETIRED
            VERIFY_ONLY -> to == RETIRED
            RETIRED -> false
        }
    }
}

enum class BundlePurpose(val wire: String) {
    ENROLL("enroll"), REAUTH("reauth");

    companion object {
        fun fromWire(value: String): BundlePurpose? = entries.firstOrNull { it.wire == value }
    }
}

enum class DeviceKind(val wire: String) {
    CLIENT("client"), TARGET("target"), INFRASTRUCTURE("infrastructure"), PROXY_ONLY("proxy_only");

    val isOverlay: Boolean get() = this != PROXY_ONLY

    companion object {
        fun fromWire(value: String): DeviceKind? = entries.firstOrNull { it.wire == value }
    }
}

data class AuthorityKey(
    val kid: String,
    val purpose: String,
    val publicKey: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val status: KeyStatus,
)

data class EnvelopeKey(
    val kid: String,
    val purpose: String,
    val publicKey: String,
    val notBefore: Instant,
    val notAfter: Instant,
)

data class BundleDevice(val id: String, val name: String, val kind: DeviceKind)

data class DnsRule(val name: String, val address: String)

data class BundleMetadata(
    val minClientVersion: String? = null,
    val features: Map<String, Boolean> = emptyMap(),
    val gates: Map<String, Boolean> = emptyMap(),
)

/** Verified in-memory bootstrap bundle (never persisted until full confirmation). */
data class BootstrapBundle(
    val v: Int,
    val purpose: BundlePurpose,
    val instanceId: String,
    val origin: String,
    val portalOrigin: String,
    val internalOrigin: String,
    val headscaleUrl: String?,
    val subscriptionUrl: String,
    val token: String,
    val membershipKey: String?,
    val device: BundleDevice,
    val authorityKeys: List<AuthorityKey>,
    val hostPolicyKeys: List<EnvelopeKey>,
    val passwordTicketKeys: List<EnvelopeKey>,
    val dnsRules: List<DnsRule>,
    val controlCa: String?,
    val bootstrapId: String,
    val issuedAt: Instant,
    val expires: Instant,
    val signature: String,
    val metadata: BundleMetadata?,
    val fingerprint: String,
    val canonicalSignedBytes: ByteArray,
    val signingInputBytes: ByteArray,
) {
    val isOverlay: Boolean get() = device.kind.isOverlay
    val eligibleSignerKids: List<String>
        get() = authorityKeys.filter { it.status == KeyStatus.ACTIVE || it.status == KeyStatus.RETIRING }.map { it.kid }
}

/** Binding expected by a locator: bundle.portal_origin == s, bootstrap_id == b, fingerprint == f. */
data class BundleBinding(
    val portalOrigin: String,
    val bootstrapId: String,
    val fingerprint: String,
) {
    companion object {
        fun from(locator: BootstrapLocator): BundleBinding =
            BundleBinding(locator.portalOrigin, locator.bootstrapId, locator.fingerprint)
    }
}

sealed interface BundleVerification {
    data class Verified(val bundle: BootstrapBundle) : BundleVerification
    /** Neutral rejection: the UI maps every code to `bootstrap_invalid` without leaking state. */
    data class Rejected(val code: String) : BundleVerification
}

/**
 * The app selects a single provider before any signature is processed. Android's Ed25519
 * Signature API alone does not imply an available public-key import provider.
 */
fun interface Ed25519Verify {
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean
}

class SignatureVerifierUnavailable : Exception("ed25519_verifier_unavailable")

/** JCA Ed25519 verifier for JVM unit tests and Android builds without JNI. */
object JcaEd25519Verify : Ed25519Verify {
    override fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val verifier: Signature
        val factory: java.security.KeyFactory
        try {
            verifier = Signature.getInstance("Ed25519")
            factory = try {
                java.security.KeyFactory.getInstance("Ed25519")
            } catch (_: java.security.NoSuchAlgorithmException) {
                java.security.KeyFactory.getInstance("EdDSA")
            }
            // AndroidKeyStoreKeyFactorySpi.engineGeneratePublic rejects external X.509
            // keys, even when getInstance("Ed25519") found a registered implementation.
            if (factory.provider.name == "AndroidKeyStore") throw SignatureVerifierUnavailable()
        } catch (e: GeneralSecurityException) {
            throw SignatureVerifierUnavailable()
        }
        return try {
            // X.509 SubjectPublicKeyInfo prefix for a raw 32-byte Ed25519 public key.
            val prefix = byteArrayOf(
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            )
            val encoded = prefix + publicKey
            verifier.initVerify(factory.generatePublic(java.security.spec.X509EncodedKeySpec(encoded)))
            verifier.update(message)
            verifier.verify(signature)
        } catch (e: Exception) {
            false
        }
    }
}

object BundleVerifier {
    const val MAX_BUNDLE_BYTES = 8192
    const val MAX_LIFETIME_SECONDS = 900L
    const val MAX_VALIDATION_WINDOW_SECONDS = 1200L
    const val MAX_CLOCK_SKEW_SECONDS = 300L
    const val FINGERPRINT_PREFIX = "OwnMesh bootstrap v1\n"
    const val SUBSCRIPTION_TOKEN_LENGTH = 43

    private val REQUIRED_FIELDS = setOf(
        "v", "purpose", "instance_id", "origin", "portal_origin", "internal_origin",
        "subscription_url", "token", "device", "authority_keys", "host_policy_keys",
        "password_ticket_keys", "bootstrap_id", "issued_at", "expires", "signature",
    )
    private val OPTIONAL_FIELDS = setOf("headscale_url", "membership_key", "dns_rules", "control_ca", "metadata")
    private val ID_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    private val DEVICE_NAME_REGEX = Regex("^[a-z0-9][a-z0-9-]{1,31}$")
    private val KID_REGEX = Regex("^[a-z0-9_-]{1,32}$")
    private val TOKEN_REGEX = Regex("^[A-Za-z0-9_-]{43}$")
    private val SIGNATURE_REGEX = Regex("^[A-Za-z0-9_-]{86}$")
    private val MEMBERSHIP_KEY_REGEX = Regex("^[!-~]{8,256}$")
    private val TIMESTAMP_REGEX = Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
    private val DNS_NAME_REGEX = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")
    private val SEMVER_REGEX = Regex("^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$")
    private val CA_REGEX = Regex("^[A-Za-z0-9_-]{16,4096}$")
    private val IPV4_REGEX = Regex("^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$")

    /**
     * Verifies a complete signed bundle JSON text.
     * @param binding expected s/b/f when delivered through a locator; null for manual import.
     */
    fun verify(
        jsonText: String,
        binding: BundleBinding?,
        now: Instant,
        ed25519: Ed25519Verify = JcaEd25519Verify,
    ): BundleVerification {
        if (jsonText.toByteArray(Charsets.UTF_8).size > MAX_BUNDLE_BYTES) return BundleVerification.Rejected("bundle_too_large")
        val element = try {
            StrictJson.parse(jsonText, MAX_BUNDLE_BYTES)
        } catch (e: StrictJsonException) {
            return BundleVerification.Rejected("bundle_json_invalid")
        }
        val obj = element as? JsonObject ?: return BundleVerification.Rejected("bundle_not_object")
        val keys = obj.keys
        if (!keys.containsAll(REQUIRED_FIELDS)) return BundleVerification.Rejected("bundle_missing_field")
        if (!(REQUIRED_FIELDS + OPTIONAL_FIELDS).containsAll(keys)) return BundleVerification.Rejected("bundle_unknown_field")

        val v = obj.int("v") ?: return reject("bundle_v_invalid")
        if (v != 1L) return reject("bundle_v_unsupported")
        val purpose = obj.text("purpose")?.let { BundlePurpose.fromWire(it) } ?: return reject("bundle_purpose_invalid")
        val instanceId = obj.text("instance_id")?.takeIf { ID_REGEX.matches(it) } ?: return reject("bundle_instance_invalid")
        val origin = obj.text("origin")?.takeIf { Locator.isCanonicalOrigin(it) } ?: return reject("bundle_origin_invalid")
        val portalOrigin = obj.text("portal_origin")?.takeIf { Locator.isCanonicalOrigin(it) } ?: return reject("bundle_portal_invalid")
        val internalOrigin = obj.text("internal_origin")?.takeIf { Locator.isCanonicalOrigin(it) } ?: return reject("bundle_internal_invalid")
        val headscaleUrl = if (keys.contains("headscale_url")) {
            obj.text("headscale_url")?.takeIf { Locator.isCanonicalOrigin(it) } ?: return reject("bundle_headscale_invalid")
        } else null
        val distinct = setOf(origin, portalOrigin, internalOrigin)
        if (distinct.size != 3) return reject("bundle_origins_not_distinct")
        if (headscaleUrl != null && (headscaleUrl in distinct)) return reject("bundle_origins_not_distinct")

        val token = obj.text("token")?.takeIf { TOKEN_REGEX.matches(it) } ?: return reject("bundle_token_invalid")
        val subscriptionUrl = obj.text("subscription_url") ?: return reject("bundle_subscription_url_invalid")
        if (subscriptionUrl.length > 512) return reject("bundle_subscription_url_invalid")
        if (subscriptionUrl != "$portalOrigin/sub/$token") return reject("bundle_subscription_url_invalid")

        val device = parseDevice(obj["device"] as? JsonObject ?: return reject("bundle_device_invalid"))
            ?: return reject("bundle_device_invalid")

        // Conditional fields: headscale_url and membership_key (docs/design/09 §2.3, schema allOf).
        if (device.kind.isOverlay) {
            if (headscaleUrl == null) return reject("bundle_headscale_required")
            if (purpose == BundlePurpose.ENROLL && !keys.contains("membership_key")) return reject("bundle_membership_required")
        } else {
            if (keys.contains("headscale_url")) return reject("bundle_headscale_forbidden")
        }
        val membershipKey = if (keys.contains("membership_key")) {
            obj.text("membership_key")?.takeIf { MEMBERSHIP_KEY_REGEX.matches(it) } ?: return reject("bundle_membership_invalid")
        } else null
        if (purpose == BundlePurpose.REAUTH && membershipKey != null) return reject("bundle_membership_forbidden")
        if (device.kind == DeviceKind.PROXY_ONLY && membershipKey != null) return reject("bundle_membership_forbidden")

        val authorityKeys = parseAuthorityKeys(obj["authority_keys"]) ?: return reject("bundle_authority_keys_invalid")
        if (authorityKeys.none { it.status == KeyStatus.ACTIVE || it.status == KeyStatus.RETIRING }) {
            return reject("bundle_no_eligible_signer")
        }
        val hostPolicyKeys = parseEnvelopeKeys(obj["host_policy_keys"], "host-policy") ?: return reject("bundle_host_policy_keys_invalid")
        val passwordTicketKeys = parseEnvelopeKeys(obj["password_ticket_keys"], "password-ticket")
            ?: return reject("bundle_password_ticket_keys_invalid")
        val dnsRules = if (keys.contains("dns_rules")) {
            parseDnsRules(obj["dns_rules"]) ?: return reject("bundle_dns_rules_invalid")
        } else emptyList()
        val controlCa = if (keys.contains("control_ca")) {
            obj.text("control_ca")?.takeIf { CA_REGEX.matches(it) } ?: return reject("bundle_control_ca_invalid")
        } else null
        val metadata = if (keys.contains("metadata")) {
            parseMetadata(obj["metadata"]) ?: return reject("bundle_metadata_invalid")
        } else null

        val bootstrapId = obj.text("bootstrap_id")?.takeIf { Hex.isLowerHex(it, 32) } ?: return reject("bundle_bootstrap_id_invalid")
        val issuedAt = obj.text("issued_at")?.let { parseTimestamp(it) } ?: return reject("bundle_issued_at_invalid")
        val expires = obj.text("expires")?.let { parseTimestamp(it) } ?: return reject("bundle_expires_invalid")
        if (!expires.isAfter(issuedAt)) return reject("bundle_lifetime_invalid")
        if (expires.epochSecond - issuedAt.epochSecond > MAX_LIFETIME_SECONDS) return reject("bundle_lifetime_invalid")
        val signature = obj.text("signature") ?: return reject("bundle_signature_invalid")
        val signatureBytes = Base64Url.decodeStrict(signature, 64) ?: return reject("bundle_signature_invalid")
        if (!SIGNATURE_REGEX.matches(signature)) return reject("bundle_signature_invalid")

        // Full fingerprint over the complete signed bundle including `signature`.
        val canonicalSigned = CanonicalJson.encodeBytes(obj)
        val fingerprint = Hex.sha256Hex(FINGERPRINT_PREFIX.toByteArray(Charsets.UTF_8) + canonicalSigned)

        // Signature over canonical JSON of the bundle excluding `signature` (no prefix).
        val unsigned = JsonObject(obj.filterKeys { it != "signature" })
        val signingInput = try {
            CanonicalJson.encodeBytes(unsigned)
        } catch (e: CanonicalJsonException) {
            return reject("bundle_json_invalid")
        }
        var signatureValid = false
        var verifierUnavailable = false
        for (key in authorityKeys.filter { it.status == KeyStatus.ACTIVE || it.status == KeyStatus.RETIRING }) {
            val rawKey = Base64Url.decodeStrict(key.publicKey, 32) ?: return reject("bundle_authority_keys_invalid")
            try {
                if (ed25519.verify(rawKey, signingInput, signatureBytes)) {
                    signatureValid = true
                    break
                }
            } catch (e: SignatureVerifierUnavailable) {
                verifierUnavailable = true
            }
        }
        if (!signatureValid) {
            return reject(if (verifierUnavailable) "bundle_signature_verifier_unavailable" else "bundle_signature_invalid")
        }

        // Expiry / clock sanity (20-minute validation window, 5-minute future skew).
        if (!now.isBefore(expires)) return reject("bundle_expired")
        if (issuedAt.isAfter(now.plusSeconds(MAX_CLOCK_SKEW_SECONDS))) return reject("bundle_issued_in_future")
        if (now.isAfter(expires.plusSeconds(MAX_VALIDATION_WINDOW_SECONDS))) return reject("bundle_expired")

        // Locator binding (s/b/f) — every mismatch is a neutral bootstrap_invalid.
        if (binding != null) {
            if (portalOrigin != binding.portalOrigin) return reject("bundle_binding_mismatch")
            if (bootstrapId != binding.bootstrapId) return reject("bundle_binding_mismatch")
            if (fingerprint != binding.fingerprint) return reject("bundle_fingerprint_mismatch")
        }

        return BundleVerification.Verified(
            BootstrapBundle(
                v = v.toInt(),
                purpose = purpose,
                instanceId = instanceId,
                origin = origin,
                portalOrigin = portalOrigin,
                internalOrigin = internalOrigin,
                headscaleUrl = headscaleUrl,
                subscriptionUrl = subscriptionUrl,
                token = token,
                membershipKey = membershipKey,
                device = device,
                authorityKeys = authorityKeys,
                hostPolicyKeys = hostPolicyKeys,
                passwordTicketKeys = passwordTicketKeys,
                dnsRules = dnsRules,
                controlCa = controlCa,
                bootstrapId = bootstrapId,
                issuedAt = issuedAt,
                expires = expires,
                signature = signature,
                metadata = metadata,
                fingerprint = fingerprint,
                canonicalSignedBytes = canonicalSigned,
                signingInputBytes = signingInput,
            ),
        )
    }

    private fun reject(code: String): BundleVerification = BundleVerification.Rejected(code)

    private fun parseDevice(obj: JsonObject): BundleDevice? {
        if (obj.keys != setOf("id", "name", "kind")) return null
        val id = obj.text("id")?.takeIf { ID_REGEX.matches(it) } ?: return null
        val name = obj.text("name")?.takeIf { DEVICE_NAME_REGEX.matches(it) } ?: return null
        val kind = obj.text("kind")?.let { DeviceKind.fromWire(it) } ?: return null
        return BundleDevice(id, name, kind)
    }

    private fun parseAuthorityKeys(element: JsonElement?): List<AuthorityKey>? {
        val array = element as? JsonArray ?: return null
        if (array.size !in 1..16) return null
        val out = ArrayList<AuthorityKey>(array.size)
        val seen = HashSet<String>()
        for (item in array) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != setOf("kid", "purpose", "public_key", "not_before", "not_after", "status")) return null
            val key = parseKeyBody(obj) ?: return null
            if (key.purpose != "target-authority") return null
            val status = obj.text("status")?.let { KeyStatus.fromWire(it) } ?: return null
            if (!seen.add(key.kid)) return null
            out.add(AuthorityKey(key.kid, key.purpose, key.publicKey, key.notBefore, key.notAfter, status))
        }
        return out
    }

    private fun parseEnvelopeKeys(element: JsonElement?, purpose: String): List<EnvelopeKey>? {
        val array = element as? JsonArray ?: return null
        if (array.size !in 1..16) return null
        val out = ArrayList<EnvelopeKey>(array.size)
        val seen = HashSet<String>()
        for (item in array) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != setOf("kid", "purpose", "public_key", "not_before", "not_after")) return null
            val key = parseKeyBody(obj) ?: return null
            if (key.purpose != purpose) return null
            if (!seen.add(key.kid)) return null
            out.add(key)
        }
        return out
    }

    private fun parseKeyBody(obj: JsonObject): EnvelopeKey? {
        val kid = obj.text("kid")?.takeIf { KID_REGEX.matches(it) } ?: return null
        val purpose = obj.text("purpose") ?: return null
        val publicKey = obj.text("public_key") ?: return null
        if (Base64Url.decodeStrict(publicKey, 32) == null) return null
        val notBefore = obj.text("not_before")?.let { parseTimestamp(it) } ?: return null
        val notAfter = obj.text("not_after")?.let { parseTimestamp(it) } ?: return null
        if (!notAfter.isAfter(notBefore)) return null
        return EnvelopeKey(kid, purpose, publicKey, notBefore, notAfter)
    }

    private fun parseDnsRules(element: JsonElement?): List<DnsRule>? {
        val array = element as? JsonArray ?: return null
        if (array.size !in 1..32) return null
        val out = ArrayList<DnsRule>(array.size)
        for (item in array) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != setOf("name", "address")) return null
            val name = obj.text("name")?.takeIf { it.length <= 253 && DNS_NAME_REGEX.matches(it) } ?: return null
            val address = obj.text("address") ?: return null
            val validAddress = IPV4_REGEX.matches(address) ||
                (address.length in 2..39 && address.all { it in '0'..'9' || it in 'a'..'f' || it == ':' } && address.count { it == ':' } >= 2)
            if (!validAddress) return null
            out.add(DnsRule(name, address))
        }
        return out
    }

    private fun parseMetadata(element: JsonElement?): BundleMetadata? {
        val obj = element as? JsonObject ?: return null
        if (!setOf("min_client_version", "features", "gates").containsAll(obj.keys)) return null
        val minVersion = if (obj.keys.contains("min_client_version")) {
            obj.text("min_client_version")?.takeIf { SEMVER_REGEX.matches(it) } ?: return null
        } else null
        val features = if (obj.keys.contains("features")) parseBoolMap(obj["features"]) ?: return null else emptyMap()
        val gates = if (obj.keys.contains("gates")) parseBoolMap(obj["gates"]) ?: return null else emptyMap()
        return BundleMetadata(minVersion, features, gates)
    }

    private fun parseBoolMap(element: JsonElement?): Map<String, Boolean>? {
        val obj = element as? JsonObject ?: return null
        if (obj.size > 64) return null
        val out = LinkedHashMap<String, Boolean>()
        for ((k, v) in obj) {
            val p = v as? JsonPrimitive ?: return null
            if (p.isString) return null
            val b = when (p.content) {
                "true" -> true
                "false" -> false
                else -> return null
            }
            out[k] = b
        }
        return out
    }

    private fun parseTimestamp(value: String): Instant? {
        if (!TIMESTAMP_REGEX.matches(value)) return null
        return try {
            Instant.parse(value)
        } catch (e: Exception) {
            null
        }
    }

    private fun JsonObject.text(key: String): String? {
        val p = this[key] as? JsonPrimitive ?: return null
        return if (p.isString) p.content else null
    }

    private fun JsonObject.int(key: String): Long? {
        val p = this[key] as? JsonPrimitive ?: return null
        if (p.isString) return null
        return p.content.toLongOrNull()
    }
}
