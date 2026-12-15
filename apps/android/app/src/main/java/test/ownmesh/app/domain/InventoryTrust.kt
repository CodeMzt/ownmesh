// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Per-subject signed inventory verification (docs/design/09 §2.3, 04 §3.3, ADR-0011,
 * contracts/protocol/state-machines.md §3).
 *
 * Pure Kotlin trust-state machine; Ed25519 verification is delegated to [Ed25519Verify]
 * (JCA on JVM unit tests, native remote-go engine on device). Security decisions use only this
 * verified document — never the /devices display read model.
 */
data class TrustedAuthorityKey(
    val kid: String,
    val purpose: String,
    val publicKey: String,
    val notBefore: Instant,
    val notAfter: Instant,
    val status: KeyStatus,
    val addedRevision: Long,
)

data class TrustedTarget(
    val targetId: String,
    val name: String,
    val addresses: List<String>,
    val transport: String,
    val sshHostFingerprint: String,
    val certificateRevision: Long,
    val certificateId: String,
    val certificateNotBefore: Instant,
    val certificateNotAfter: Instant,
    val certificateKid: String,
    val grant: AccessGrant,
    /** SHA-256 of the verified canonical certificate document (no signature envelope). */
    val certificateDocumentSha256: String? = null,
)

/** Persisted per-target certificate high-water, including targets absent from the latest payload. */
data class AcceptedTargetCertificate(
    val revision: Long,
    val certificateId: String,
    val documentSha256: String,
    val kid: String,
)

data class InventoryTrustState(
    val subjectDeviceId: String? = null,
    val highestSequence: Long? = null,
    val highestRevision: Long? = null,
    val contentDigest: String? = null,
    val expires: Instant? = null,
    val lastAcceptedCanonical: ByteArray? = null,
    val keys: Map<String, TrustedAuthorityKey> = emptyMap(),
    val targets: Map<String, TrustedTarget> = emptyMap(),
    val revokedTargetIds: Set<String> = emptySet(),
    val targetRevisions: Map<String, Long> = emptyMap(),
    val targetCertificates: Map<String, AcceptedTargetCertificate> = emptyMap(),
)

sealed interface InventoryVerification {
    data class Verified(val newState: InventoryTrustState, val relevantChange: Boolean) : InventoryVerification
    /** Fail closed: purge cached target material / terminate sessions on any rejection. */
    data class Rejected(val code: String) : InventoryVerification
}

object InventoryTrust {
    const val SIGNING_PREFIX = "OwnMesh inventory v1\n"
    const val CERTIFICATE_PREFIX = "OwnMesh target-certificate v1\n"
    const val MAX_VALIDATION_WINDOW_SECONDS = 1200L
    const val MAX_CLOCK_SKEW_SECONDS = 300L
    const val INVENTORY_ETAG_PREFIX = "rev-"
    private val WIRE_INSTANT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC)

    private val KID_REGEX = Regex("^[a-z0-9_-]{1,32}$")
    private val DEVICE_ID_REGEX = Regex("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    private val ENVELOPE_FIELDS = setOf("payload", "signatures")
    private val PAYLOAD_FIELDS = setOf(
        "v", "sequence", "revision", "issued_at", "expires", "subject_device_id", "targets",
        "revoked_targets", "authority_keys", "host_policy_keys", "password_ticket_keys",
    )
    private val AUTHORITY_KEY_FIELDS = setOf("kid", "purpose", "public_key", "not_before", "not_after", "status")
    private val ENVELOPE_KEY_FIELDS = setOf("kid", "purpose", "public_key", "not_before", "not_after")
    private val TARGET_FIELDS = setOf("target_id", "name", "addresses", "transport", "ssh_host_fingerprint", "certificate", "grant")
    private val REVOKED_TARGET_FIELDS = setOf("target_id", "revoked_at")
    private val CERT_FIELDS = setOf("document", "signature", "kid")
    private val CERT_DOC_FIELDS = setOf(
        "v", "target_id", "addresses", "transport", "ssh_host_fingerprint",
        "not_before", "not_after", "revision", "certificate_id",
    )

    fun etag(revision: Long, sequence: Long): String = "\"$INVENTORY_ETAG_PREFIX$revision-seq-$sequence\""

    fun contentDigest(payload: JsonObject): String {
        val reduced = JsonObject(payload.filterKeys { it != "sequence" && it != "issued_at" && it != "expires" })
        return Hex.sha256Hex(CanonicalJson.encodeBytes(reduced))
    }

    fun evaluate(
        envelopeText: String,
        prior: InventoryTrustState,
        expectedSubjectDeviceId: String,
        now: Instant,
        ed25519: Ed25519Verify = JcaEd25519Verify,
    ): InventoryVerification {
        val element = try {
            StrictJson.parse(envelopeText, 1024 * 1024)
        } catch (e: StrictJsonException) {
            return reject("inventory_json_invalid")
        }
        val envelope = element as? JsonObject ?: return reject("inventory_envelope_invalid")
        if (envelope.keys != ENVELOPE_FIELDS) return reject("inventory_unknown_field")
        val payload = envelope["payload"] as? JsonObject ?: return reject("inventory_payload_invalid")
        if (!PAYLOAD_FIELDS.containsAll(payload.keys)) return reject("inventory_unknown_field")
        if (!payload.keys.containsAll(PAYLOAD_FIELDS - setOf())) {
            // targets/revoked_targets/etc. are all required by the contract.
            val missing = PAYLOAD_FIELDS - payload.keys
            if (missing.isNotEmpty()) return reject("inventory_missing_field")
        }
        val signatures = parseSignatures(envelope["signatures"]) ?: return reject("inventory_signature_malformed")
        val payloadBytes = try {
            CanonicalJson.encodeBytes(payload)
        } catch (e: CanonicalJsonException) {
            return reject("inventory_payload_invalid")
        }

        // Parse the payload authority key list first so signatures made by payload-introduced
        // keys (mandatory dual signing during overlap) can be checked cryptographically. This
        // never grants trust: authentication below uses the pre-existing state only.
        val payloadKeys = parseAuthorityKeys(payload["authority_keys"]) ?: return reject("inventory_authority_keys_invalid")

        // --- Cryptographically check every envelope signature whose kid has a known key
        //     (persisted binding wins for seen kids; payload binding only for unseen kids).
        val eligiblePrior = prior.keys.values.filter { it.status == KeyStatus.ACTIVE || it.status == KeyStatus.RETIRING }
        val verifiedKids = HashSet<String>()
        var verifierUnavailable = false
        val message = SIGNING_PREFIX.toByteArray(Charsets.UTF_8) + payloadBytes
        for ((kid, sigElement) in signatures) {
            val publicKeyB64 = prior.keys[kid]?.publicKey
                ?: payloadKeys.firstOrNull { it.kid == kid }?.publicKey
                ?: continue // unknown kids are witnesses only
            val sigBytes = Base64Url.decodeStrict((sigElement as JsonPrimitive).content, 64) ?: return reject("inventory_signature_malformed")
            val keyBytes = Base64Url.decodeStrict(publicKeyB64, 32) ?: return reject("inventory_key_invalid")
            try {
                if (ed25519.verify(keyBytes, message, sigBytes)) {
                    verifiedKids.add(kid)
                }
            } catch (e: SignatureVerifierUnavailable) {
                verifierUnavailable = true
            }
        }
        val authenticatedByPrior = eligiblePrior.any { it.kid in verifiedKids && keyWindowCovers(it, now) }
        if (!authenticatedByPrior) {
            return reject(if (verifierUnavailable) "signature_verifier_unavailable" else "inventory_no_pretrusted_signature")
        }

        // --- Payload basics and clock checks.
        if (payload.long("v") != 1L) return reject("inventory_version_invalid")
        val subject = payload.text("subject_device_id")?.takeIf { DEVICE_ID_REGEX.matches(it) }
            ?: return reject("inventory_subject_invalid")
        val priorSubject = prior.subjectDeviceId?.takeIf { it.isNotEmpty() }
        if (subject != expectedSubjectDeviceId ||
            (priorSubject != null && (priorSubject != expectedSubjectDeviceId || priorSubject != subject))
        ) {
            return reject("inventory_subject_mismatch")
        }
        val sequence = payload.long("sequence") ?: return reject("inventory_sequence_invalid")
        val revision = payload.long("revision") ?: return reject("inventory_revision_invalid")
        if (sequence < 1) return reject("inventory_sequence_invalid")
        if (revision < 0) return reject("inventory_revision_invalid")
        val issuedAt = payload.text("issued_at")?.let { parseInstant(it) } ?: return reject("inventory_timestamp_invalid")
        val expires = payload.text("expires")?.let { parseInstant(it) } ?: return reject("inventory_timestamp_invalid")
        if (!expires.isAfter(issuedAt)) return reject("inventory_timestamp_invalid")
        if (expires.epochSecond - issuedAt.epochSecond > MAX_VALIDATION_WINDOW_SECONDS) return reject("inventory_window_invalid")
        if (!now.isBefore(expires)) return reject("inventory_expired")
        if (issuedAt.isAfter(now.plusSeconds(MAX_CLOCK_SKEW_SECONDS))) return reject("inventory_issued_in_future")

        val digest = try {
            contentDigest(payload)
        } catch (e: CanonicalJsonException) {
            return reject("inventory_payload_invalid")
        }

        // --- Per-subject monotonicity (sequence, revision, content_digest, canonical bytes).
        val priorSeq = prior.highestSequence
        val priorRev = prior.highestRevision
        if (priorSeq != null && priorRev != null) {
            when {
                sequence < priorSeq -> return reject("inventory_sequence_rollback")
                revision < priorRev -> return reject("inventory_revision_rollback")
                revision > priorRev && sequence <= priorSeq -> return reject("inventory_revision_sequence_invalid")
                sequence == priorSeq -> {
                    val sameBytes = prior.lastAcceptedCanonical?.contentEquals(payloadBytes) == true
                    if (!sameBytes) return reject("inventory_equivocation")
                    // Idempotent replay of the identical accepted document.
                    return InventoryVerification.Verified(prior, relevantChange = false)
                }
                revision == priorRev && digest != prior.contentDigest -> return reject("inventory_digest_conflict")
            }
        }

        // --- Authority key objects + forward-only transitions (before certificate verification).
        val newKeys = LinkedHashMap(prior.keys)
        for (key in payloadKeys) {
            val existing = prior.keys[key.kid]
            if (existing != null) {
                if (existing.publicKey != key.publicKey || existing.purpose != key.purpose ||
                    existing.notBefore != key.notBefore || existing.notAfter != key.notAfter
                ) {
                    return reject("inventory_key_binding_changed")
                }
                if (existing.status != key.status && !KeyStatus.allowedTransition(existing.status, key.status)) {
                    return reject("inventory_key_status_transition_forbidden")
                }
                newKeys[key.kid] = existing.copy(status = key.status)
            } else {
                // Authenticated catch-up: a pre-existing eligible signer may introduce an unseen kid
                // as active/retiring/verify_only/next, or record a retired tombstone.
                newKeys[key.kid] = TrustedAuthorityKey(
                    key.kid, key.purpose, key.publicKey, key.notBefore, key.notAfter, key.status, addedRevision = revision,
                )
            }
        }
        // Seen keys stay persisted; active/retiring signers may not be silently dropped.
        // Non-signing tombstones (next/verify_only/retired) may be omitted from the payload
        // and remain remembered from persisted trust state (02 §4.6).
        val payloadKids = payloadKeys.mapTo(HashSet()) { it.kid }
        for (old in prior.keys.values) {
            if (newKeys[old.kid]?.publicKey != old.publicKey ||
                (old.kid !in payloadKids && old.status.canSignInventory)
            ) {
                return reject("inventory_key_removed")
            }
        }
        // Mandatory multi-signing: every active/retiring authority key in the new payload must sign.
        for (key in payloadKeys.filter { it.status == KeyStatus.ACTIVE || it.status == KeyStatus.RETIRING }) {
            if (!keyWindowCovers(newKeys.getValue(key.kid), now)) return reject("inventory_key_not_yet_valid")
            if (key.kid !in verifiedKids) return reject("inventory_missing_mandatory_signature")
        }
        if (payloadKeys.none { it.status == KeyStatus.ACTIVE || it.status == KeyStatus.RETIRING }) {
            return reject("inventory_no_eligible_signer")
        }

        // --- Host-policy / password-ticket key objects (validated, no signer-status field).
        parseEnvelopeKeyList(payload["host_policy_keys"], "host-policy") ?: return reject("inventory_host_policy_keys_invalid")
        parseEnvelopeKeyList(payload["password_ticket_keys"], "password-ticket") ?: return reject("inventory_password_ticket_keys_invalid")

        // --- Revoked targets + targets with embedded certificates and grants.
        val revokedSet = parseRevokedTargets(payload["revoked_targets"])
            ?: return reject("inventory_revoked_targets_invalid")
        val effectiveRevoked = prior.revokedTargetIds + revokedSet
        val targetsArray = payload["targets"] as? JsonArray ?: return reject("inventory_targets_invalid")
        val newTargets = LinkedHashMap(prior.targets)
        val newTargetRevisions = HashMap(prior.targetRevisions)
        // Resolve every prior high-water once per evaluation, not once per current target.
        val priorHighWaters = priorHighWaterMap(prior)
        // Carry forward every previously accepted certificate high-water, including targets
        // temporarily absent from the payload. Legacy states with a verified TrustedTarget but
        // no digest map can reconstruct the canonical document hash from those prior fields only.
        val newTargetCertificates = LinkedHashMap<String, AcceptedTargetCertificate>()
        for ((priorTargetId, high) in priorHighWaters) {
            if (high.documentSha256 != null && high.certificateId != null) {
                newTargetCertificates[priorTargetId] = AcceptedTargetCertificate(
                    revision = high.revision,
                    certificateId = high.certificateId,
                    documentSha256 = high.documentSha256,
                    kid = high.kid ?: prior.targets[priorTargetId]?.certificateKid ?: "",
                )
            }
        }
        var relevantChange = false
        val seenTargetIds = HashSet<String>()
        for (item in targetsArray) {
            val obj = item as? JsonObject ?: return reject("inventory_target_invalid")
            if (obj.keys != TARGET_FIELDS) return reject("inventory_target_invalid")
            val targetId = obj.text("target_id")?.takeIf { DEVICE_ID_REGEX.matches(it) }
                ?: return reject("inventory_target_invalid")
            if (targetId in effectiveRevoked) return reject("inventory_target_revoked")
            if (!seenTargetIds.add(targetId)) return reject("inventory_target_duplicate")
            val name = obj.text("name") ?: return reject("inventory_target_invalid")
            val addresses = obj.stringList("addresses") ?: return reject("inventory_target_invalid")
            if (addresses.isEmpty() || addresses.any { Ip.parseAddress(it) == null }) return reject("inventory_target_invalid")
            val transport = obj.text("transport") ?: return reject("inventory_target_invalid")
            if (transport != "exchange" && transport != "linux-ssh") return reject("inventory_target_invalid")
            val sshFp = obj.text("ssh_host_fingerprint")?.takeIf { it.isNotBlank() } ?: return reject("inventory_target_invalid")
            val grantObj = obj["grant"] as? JsonObject ?: return reject("inventory_grant_invalid")
            if (grantObj.keys != setOf("remote", "files", "clipboard")) return reject("inventory_grant_invalid")
            val remote = RemoteAccess.fromWire(grantObj.text("remote"))
            if (grantObj.text("remote") !in setOf("deny", "view", "control")) return reject("inventory_grant_invalid")
            val files = FilesAccess.fromWire(grantObj.text("files"))
            if (grantObj.text("files") !in setOf("deny", "read", "write")) return reject("inventory_grant_invalid")
            val clipboardRaw = (grantObj["clipboard"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toBooleanStrictOrNull()
                ?: return reject("inventory_grant_invalid")
            // Server-issued grants must already satisfy clipboard => control; fail closed otherwise.
            if (clipboardRaw && remote != RemoteAccess.CONTROL) return reject("inventory_grant_invalid")
            val grant = AccessGrant(remote, files, clipboardRaw)

            val cert = obj["certificate"] as? JsonObject ?: return reject("inventory_certificate_invalid")
            if (cert.keys != CERT_FIELDS) return reject("inventory_certificate_invalid")
            val doc = cert["document"] as? JsonObject ?: return reject("inventory_certificate_invalid")
            if (doc.keys != CERT_DOC_FIELDS) return reject("inventory_certificate_invalid")
            val certKid = cert.text("kid") ?: return reject("inventory_certificate_invalid")
            val key = newKeys[certKid] ?: return reject("inventory_certificate_key_unknown")
            if (!key.status.canVerifyCertificate) return reject("inventory_certificate_key_ineligible")
            if (!keyWindowCovers(key, now)) return reject("inventory_certificate_key_expired")
            if (doc.long("v") != 1L) return reject("inventory_certificate_invalid")
            if (doc.text("target_id") != targetId || doc.stringList("addresses") != addresses ||
                doc.text("transport") != transport || doc.text("ssh_host_fingerprint") != sshFp
            ) {
                return reject("inventory_certificate_mismatch")
            }
            val certRevision = doc.long("revision") ?: return reject("inventory_certificate_invalid")
            if (certRevision < 1) return reject("inventory_certificate_invalid")
            val certId = doc.text("certificate_id") ?: return reject("inventory_certificate_invalid")
            if (!Hex.isLowerHex(certId, 32)) return reject("inventory_certificate_invalid")
            val notBefore = doc.text("not_before")?.let { parseInstant(it) } ?: return reject("inventory_certificate_invalid")
            val notAfter = doc.text("not_after")?.let { parseInstant(it) } ?: return reject("inventory_certificate_invalid")
            if (!notAfter.isAfter(notBefore) || now.isBefore(notBefore) || !now.isBefore(notAfter)) return reject("inventory_certificate_expired")
            val sigValue = cert.text("signature") ?: return reject("inventory_certificate_invalid")
            val sigBytes = Base64Url.decodeStrict(sigValue, 64) ?: return reject("inventory_certificate_invalid")
            val certMessage = CERTIFICATE_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(doc)
            val keyBytes = Base64Url.decodeStrict(key.publicKey, 32) ?: return reject("inventory_key_invalid")
            val certValid = try {
                ed25519.verify(keyBytes, certMessage, sigBytes)
            } catch (e: SignatureVerifierUnavailable) {
                return reject("signature_verifier_unavailable")
            }
            if (!certValid) return reject("inventory_certificate_signature_invalid")

            val previousTarget = prior.targets[targetId]
            val documentSha256 = Hex.sha256Hex(CanonicalJson.encodeBytes(doc))
            val priorHigh = priorHighWaters[targetId]
            if (priorHigh != null) {
                if (certRevision < priorHigh.revision) return reject("inventory_certificate_rollback")
                if (certRevision == priorHigh.revision) {
                    // Same target/revision is valid only for the exact previously verified
                    // canonical certificate document. A legacy high-water without a trusted
                    // digest cannot be satisfied by this candidate's own digest.
                    val knownDigest = priorHigh.documentSha256
                    val sameDocument = knownDigest != null &&
                        knownDigest == documentSha256 &&
                        (priorHigh.certificateId == null || priorHigh.certificateId == certId)
                    if (!sameDocument) return reject("inventory_certificate_equivocation")
                }
            }
            val trusted = TrustedTarget(
                targetId, name, addresses, transport, sshFp, certRevision, certId, notBefore, notAfter, certKid, grant,
                certificateDocumentSha256 = documentSha256,
            )
            if (previousTarget != null && PermissionPolicy.relevantChange(previousTarget.toBinding(), trusted.toBinding())) {
                relevantChange = true
            }
            newTargets[targetId] = trusted
            newTargetRevisions[targetId] = certRevision
            val sameAccepted = priorHigh != null &&
                priorHigh.revision == certRevision &&
                priorHigh.certificateId == certId &&
                priorHigh.documentSha256 == documentSha256
            newTargetCertificates[targetId] = AcceptedTargetCertificate(
                revision = certRevision,
                certificateId = certId,
                documentSha256 = documentSha256,
                kid = if (sameAccepted) (priorHigh?.kid ?: certKid) else certKid,
            )
        }
        // Targets absent from a newer document or explicitly revoked are removed and count as a
        // relevant change (active sessions to them must close).
        for (oldId in prior.targets.keys) {
            if (oldId !in seenTargetIds) {
                newTargets.remove(oldId)
                relevantChange = true
            }
        }
        for (revokedId in effectiveRevoked) {
            if (newTargets.remove(revokedId) != null) relevantChange = true
        }

        val newState = InventoryTrustState(
            subjectDeviceId = subject,
            highestSequence = sequence,
            highestRevision = revision,
            contentDigest = digest,
            expires = expires,
            lastAcceptedCanonical = payloadBytes,
            keys = newKeys,
            targets = newTargets,
            revokedTargetIds = effectiveRevoked,
            targetRevisions = newTargetRevisions,
            targetCertificates = newTargetCertificates,
        )
        return InventoryVerification.Verified(newState, relevantChange)
    }

    private fun TrustedTarget.toBinding(): TargetBinding = TargetBinding(
        targetId, name, addresses, transport, sshHostFingerprint, certificateRevision, certificateId, grant,
    )

    private fun keyWindowCovers(key: TrustedAuthorityKey, now: Instant): Boolean =
        !now.isBefore(key.notBefore) && now.isBefore(key.notAfter)

    private fun keyWindowCovers(key: AuthorityKey, now: Instant): Boolean =
        !now.isBefore(key.notBefore) && now.isBefore(key.notAfter)

    private fun reject(code: String): InventoryVerification = InventoryVerification.Rejected(code)

    private data class PriorCertificateHighWater(
        val revision: Long,
        val certificateId: String?,
        val documentSha256: String?,
        val kid: String?,
    )

    private fun priorHighWaterMap(prior: InventoryTrustState): Map<String, PriorCertificateHighWater> {
        val ids = prior.targets.keys + prior.targetRevisions.keys + prior.targetCertificates.keys
        if (ids.isEmpty()) return emptyMap()
        val highWaters = LinkedHashMap<String, PriorCertificateHighWater>(ids.size)
        for (id in ids) {
            priorCertificateHighWater(prior, id)?.let { highWaters[id] = it }
        }
        return highWaters
    }

    /**
     * Resolve the accepted certificate high-water for a target from persisted trust state only.
     * Never uses the current candidate to fill a missing digest. Legacy states that have a
     * verified [TrustedTarget] can reconstruct the canonical document SHA-256 from those prior
     * verified fields; legacy revision-only entries stay digest-less and reject same-revision
     * candidates until a strictly higher certificate revision is accepted.
     */
    private fun priorCertificateHighWater(
        prior: InventoryTrustState,
        targetId: String,
    ): PriorCertificateHighWater? {
        val target = prior.targets[targetId]
        val stored = prior.targetCertificates[targetId]
        val revisions = listOfNotNull(
            prior.targetRevisions[targetId],
            target?.certificateRevision,
            stored?.revision,
        )
        if (revisions.isEmpty()) return null
        val highRevision = revisions.maxOrNull() ?: return null
        var certificateId: String? = null
        var documentSha256: String? = null
        var kid: String? = null

        val targetAtHigh = target?.takeIf { it.certificateRevision == highRevision }
        if (targetAtHigh != null) {
            val reconstructed = reconstructCertificateDocumentSha256(targetAtHigh)
            val stated = targetAtHigh.certificateDocumentSha256
            if (stated != null && (reconstructed == null || stated != reconstructed)) {
                return PriorCertificateHighWater(highRevision, null, null, null)
            }
            if (reconstructed != null && Hex.isLowerHex(targetAtHigh.certificateId, 32)) {
                certificateId = targetAtHigh.certificateId
                documentSha256 = reconstructed
                kid = targetAtHigh.certificateKid
            }
        }

        val storedAtHigh = stored?.takeIf { it.revision == highRevision }
        if (storedAtHigh != null) {
            val validStored = Hex.isLowerHex(storedAtHigh.certificateId, 32) &&
                Hex.isLowerHex(storedAtHigh.documentSha256, 64) &&
                KID_REGEX.matches(storedAtHigh.kid)
            if (!validStored) return PriorCertificateHighWater(highRevision, null, null, null)
            if (documentSha256 != null &&
                (documentSha256 != storedAtHigh.documentSha256 || certificateId != storedAtHigh.certificateId)
            ) {
                return PriorCertificateHighWater(highRevision, null, null, null)
            }
            certificateId = storedAtHigh.certificateId
            documentSha256 = storedAtHigh.documentSha256
            kid = storedAtHigh.kid
        }
        return PriorCertificateHighWater(highRevision, certificateId, documentSha256, kid)
    }

    private fun reconstructCertificateDocumentSha256(target: TrustedTarget): String? {
        val document = buildJsonObject {
            put("v", 1)
            put("target_id", target.targetId)
            put("addresses", buildJsonArray { target.addresses.forEach { add(it) } })
            put("transport", target.transport)
            put("ssh_host_fingerprint", target.sshHostFingerprint)
            put("not_before", WIRE_INSTANT.format(target.certificateNotBefore))
            put("not_after", WIRE_INSTANT.format(target.certificateNotAfter))
            put("revision", target.certificateRevision)
            put("certificate_id", target.certificateId)
        }
        return try {
            Hex.sha256Hex(CanonicalJson.encodeBytes(document))
        } catch (_: Exception) {
            null
        }
    }

    /** 02 §4.6 / OpenAPI RevokedTarget: exact object {target_id, revoked_at}, unique IDs. */
    private fun parseRevokedTargets(element: JsonElement?): Set<String>? {
        val array = element as? JsonArray ?: return null
        val revoked = LinkedHashSet<String>()
        for (item in array) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != REVOKED_TARGET_FIELDS) return null
            val targetId = obj.text("target_id")?.takeIf { DEVICE_ID_REGEX.matches(it) } ?: return null
            if (obj.text("revoked_at")?.let { parseInstant(it) } == null) return null
            if (!revoked.add(targetId)) return null
        }
        return revoked
    }

    private fun parseSignatures(element: JsonElement?): List<Pair<String, JsonElement>>? {
        val arr = element as? JsonArray ?: return null
        if (arr.isEmpty() || arr.size > 32) return null
        val out = ArrayList<Pair<String, JsonElement>>(arr.size)
        val seen = HashSet<String>()
        for (item in arr) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != setOf("kid", "signature")) return null
            val kid = obj.text("kid")?.takeIf { KID_REGEX.matches(it) } ?: return null
            if (!seen.add(kid)) return null
            val sig = obj["signature"] as? JsonPrimitive ?: return null
            if (!sig.isString) return null
            val raw = Base64Url.decodeStrict(sig.content, 64) ?: return null
            if (raw.isEmpty()) return null
            out.add(kid to sig)
        }
        return out
    }

    private data class ParsedKey(
        val kid: String, val purpose: String, val publicKey: String,
        val notBefore: Instant, val notAfter: Instant, val status: KeyStatus,
    )

    private fun parseAuthorityKeys(element: JsonElement?): List<ParsedKey>? {
        val arr = element as? JsonArray ?: return null
        if (arr.isEmpty() || arr.size > 16) return null
        val out = ArrayList<ParsedKey>(arr.size)
        val seen = HashSet<String>()
        for (item in arr) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != AUTHORITY_KEY_FIELDS) return null
            val kid = obj.text("kid")?.takeIf { KID_REGEX.matches(it) } ?: return null
            if (!seen.add(kid)) return null
            if (obj.text("purpose") != "target-authority") return null
            val pub = obj.text("public_key")?.takeIf { Base64Url.decodeStrict(it, 32) != null } ?: return null
            val nb = obj.text("not_before")?.let { parseInstant(it) } ?: return null
            val na = obj.text("not_after")?.let { parseInstant(it) } ?: return null
            if (!na.isAfter(nb)) return null
            val status = obj.text("status")?.let { KeyStatus.fromWire(it) } ?: return null
            out.add(ParsedKey(kid, "target-authority", pub, nb, na, status))
        }
        return out
    }

    private fun parseEnvelopeKeyList(element: JsonElement?, purpose: String): List<String>? {
        val arr = element as? JsonArray ?: return null
        if (arr.isEmpty() || arr.size > 16) return null
        val seen = HashSet<String>()
        for (item in arr) {
            val obj = item as? JsonObject ?: return null
            if (obj.keys != ENVELOPE_KEY_FIELDS) return null
            val kid = obj.text("kid")?.takeIf { KID_REGEX.matches(it) } ?: return null
            if (!seen.add(kid)) return null
            if (obj.text("purpose") != purpose) return null
            obj.text("public_key")?.takeIf { Base64Url.decodeStrict(it, 32) != null } ?: return null
            val nb = obj.text("not_before")?.let { parseInstant(it) } ?: return null
            val na = obj.text("not_after")?.let { parseInstant(it) } ?: return null
            if (!na.isAfter(nb)) return null
        }
        return seen.toList()
    }

    private fun parseInstant(value: String): Instant? {
        if (!Regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$").matches(value)) return null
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

    private fun JsonObject.long(key: String): Long? {
        val p = this[key] as? JsonPrimitive ?: return null
        if (p.isString) return null
        return p.content.toLongOrNull()
    }

    private fun JsonObject.stringList(key: String): List<String>? {
        val arr = this[key] as? JsonArray ?: return null
        val out = ArrayList<String>(arr.size)
        for (item in arr) {
            val p = item as? JsonPrimitive ?: return null
            if (!p.isString) return null
            out.add(p.content)
        }
        return out
    }
}
