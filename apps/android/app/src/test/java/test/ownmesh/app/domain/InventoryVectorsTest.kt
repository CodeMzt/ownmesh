// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.io.File
import java.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Independent consumer of the shared repository vectors at
 * `contracts/protocol/vectors/inventory.json` (all 13 cases, including revoked target cases).
 *
 * The Kotlin verifier returns a trust state and a UI-oriented rejection code, not the Python
 * verifier's diagnostic detail fields. The explicit [ANDROID_REASON_BY_VECTOR_REASON] table maps
 * the vector reasons to the Kotlin codes; all other existing Kotlin-observable result fields
 * (acceptance, canonical bytes/signature input, content digest, trust state, key transitions,
 * learned keys, target certificates and revocations) are checked directly against the vectors.
 */
class InventoryVectorsTest {
    private val root: File = findProjectRoot()
    private val doc: JsonObject = Json.parseToJsonElement(
        File(root, "contracts/protocol/vectors/inventory.json").readText(Charsets.UTF_8),
    ).jsonObject
    private val historyDoc: JsonObject by lazy {
        Json.parseToJsonElement(
            File(root, "contracts/protocol/vectors/inventory-history.json").readText(Charsets.UTF_8),
        ).jsonObject
    }

    private data class VectorResult(
        val vector: JsonObject,
        val payload: JsonObject,
        val canonicalPayload: String,
        val prior: InventoryTrustState,
        val result: InventoryVerification,
    )

    @Test
    fun allSharedInventoryVectorsMatchVerifierResults() {
        val vectors = doc.getValue("vectors").jsonArray.map { it.jsonObject }
        assertTrue("inventory vectors must not be empty", vectors.isNotEmpty())
        val ids = vectors.map { it.str("id") }
        assertTrue("inventory vector ids must not be blank", ids.all { it.isNotBlank() })
        assertEquals("inventory vector ids must be unique", ids.size, ids.toSet().size)
        val missingRequired = REQUIRED_KEY_SCENARIOS - ids.toSet()
        assertTrue("missing required inventory scenarios: $missingRequired", missingRequired.isEmpty())
        assertEquals(InventoryTrust.SIGNING_PREFIX, doc.str("signing_prefix"))

        val results = LinkedHashMap<String, VectorResult>()
        for (vector in vectors) {
            val id = vector.str("id")
            val envelope = vector.getValue("envelope").jsonObject
            val payload = envelope.getValue("payload").jsonObject
            val canonicalPayload = CanonicalJson.encode(payload)
            assertEquals("$id canonical_payload", vector.str("canonical_payload"), canonicalPayload)
            assertEquals("$id signing_prefix", InventoryTrust.SIGNING_PREFIX, vector.str("signing_prefix"))
            val signingInput = InventoryTrust.SIGNING_PREFIX.toByteArray(Charsets.UTF_8) +
                CanonicalJson.encodeBytes(payload)
            assertEquals("$id signing_input_utf8", vector.str("signing_input_utf8"), InventoryTrust.SIGNING_PREFIX + canonicalPayload)
            assertEquals("$id signing_input_sha256_hex", vector.str("signing_input_sha256_hex"), Hex.sha256Hex(signingInput))

            val reduced = JsonObject(payload.filterKeys { it != "sequence" && it != "issued_at" && it != "expires" })
            val reducedCanonical = CanonicalJson.encode(reduced)
            assertEquals("$id content_digest_canonical_utf8", vector.str("content_digest_canonical_utf8"), reducedCanonical)
            assertEquals(
                "$id content_digest_sha256_input_hex",
                vector.str("content_digest_sha256_input_hex"),
                Hex.sha256Hex(CanonicalJson.encodeBytes(reduced)),
            )
            assertEquals("$id content_digest", vector.str("content_digest"), InventoryTrust.contentDigest(payload))

            val prior = trustState(vector.getValue("trust_state").jsonObject)
            val now = Instant.parse(payload.str("issued_at"))
            val result = InventoryTrust.evaluate(
                envelope.toString(),
                prior,
                TRUSTED_SUBJECT,
                now,
                JcaEd25519Verify,
            )
            results[id] = VectorResult(vector, payload, canonicalPayload, prior, result)
        }

        for ((id, entry) in results) {
            val expect = entry.vector.getValue("expect").jsonObject
            val expectedAccepted = expect.str("accepted").toBooleanStrict()
            when (val result = entry.result) {
                is InventoryVerification.Verified -> {
                    assertTrue("$id was verified but the vector expects rejection", expectedAccepted)
                    verifyAccepted(id, entry, result, results)
                }
                is InventoryVerification.Rejected -> {
                    assertFalse("$id was rejected (${result.code}) but the vector expects acceptance", expectedAccepted)
                    val vectorReason = expect.str("reason").takeIf { it.isNotBlank() }
                        ?: error("$id rejected vector has no reason")
                    val mapped = ANDROID_REASON_BY_VECTOR_REASON[vectorReason]
                        ?: error("$id has no explicit Kotlin reason mapping for '$vectorReason'")
                    assertEquals("$id rejection reason", mapped, result.code)
                }
            }
            verifyCrossReferences(id, entry, results)
        }
        assertEquals("every vector must be evaluated", vectors.size, results.size)
    }

    @Test
    fun sharedInventoryHistoryContinuesFromSeedAndNeverAdvancesOnRejection() {
        val history = historyDoc
        assertEquals("history schema", 1L, history.long("schema"))
        assertEquals("history protocol", "ownmesh-inventory-history-v1", history.str("protocol"))
        assertEquals("history trusted subject", TRUSTED_SUBJECT, history.str("subject_device_id"))
        assertEquals("history signing prefix", InventoryTrust.SIGNING_PREFIX, history.str("signing_prefix"))
        val targetId = history.str("target_id").takeIf { it.isNotBlank() }
            ?: error("history target_id must not be blank")
        val seedId = history.str("seed_vector_id").takeIf { it.isNotBlank() }
            ?: error("history seed_vector_id must not be blank")

        // Independently verify the designated seed vector from inventory.json, then cache its state.
        val seedVector = doc.getValue("vectors").jsonArray.map { it.jsonObject }
            .firstOrNull { it.str("id") == seedId }
            ?: error("history seed vector '$seedId' not found in inventory.json")
        val seedEnvelope = seedVector.getValue("envelope").jsonObject
        val seedPayload = seedEnvelope.getValue("payload").jsonObject
        val seedClock = Instant.parse(seedPayload.str("issued_at"))
        val seedResult = InventoryTrust.evaluate(
            seedEnvelope.toString(),
            trustState(seedVector.getValue("trust_state").jsonObject),
            TRUSTED_SUBJECT,
            seedClock,
            JcaEd25519Verify,
        )
        val seedVerified = seedResult as? InventoryVerification.Verified
            ?: error("history seed vector '$seedId' was rejected: $seedResult")
        val seedTarget = requireNotNull(seedVerified.newState.targets[targetId]) {
            "seed vector '$seedId' does not contain target $targetId"
        }
        val seedHighWater = requireNotNull(seedVerified.newState.targetCertificates[targetId]) {
            "seed vector '$seedId' has no certificate high-water for $targetId"
        }
        assertEquals("seed trust subject", TRUSTED_SUBJECT, seedVerified.newState.subjectDeviceId)
        assertEquals("seed certificate revision", seedTarget.certificateRevision, seedHighWater.revision)
        assertEquals("seed certificate digest", seedTarget.certificateDocumentSha256, seedHighWater.documentSha256)
        var lastTrustedState = seedVerified.newState

        val steps = history.getValue("steps").jsonArray.map { it.jsonObject }
        assertTrue("history steps must not be empty", steps.isNotEmpty())
        val stepIds = steps.map { it.str("id") }
        assertTrue("history step ids must not be blank", stepIds.all { it.isNotBlank() })
        assertEquals("history step ids must be unique", stepIds.size, stepIds.toSet().size)

        for (step in steps) {
            val id = step.str("id")
            val envelope = step.getValue("envelope").jsonObject
            val payload = envelope.getValue("payload").jsonObject
            val expect = step.getValue("expect").jsonObject
            for (field in REQUIRED_HISTORY_EXPECT_FIELDS) {
                assertTrue("$id expect is missing $field", expect.containsKey(field))
            }
            val expectedAccepted = expect.str("accepted").toBooleanStrict()
            val expectedDigest = expect.str("document_sha256")
            assertTrue("$id document_sha256 must be 64 lowercase hex", SHA256_HEX.matches(expectedDigest))
            val now = Instant.parse(payload.str("issued_at"))
            val before = lastTrustedState
            val beforeTargets = before.targets.toMap()
            val beforeRevisions = before.targetRevisions.toMap()
            val beforeCertificates = before.targetCertificates.toMap()
            val candidate = InventoryTrust.evaluate(
                envelope.toString(),
                before,
                TRUSTED_SUBJECT,
                now,
                JcaEd25519Verify,
            )
            when (candidate) {
                is InventoryVerification.Verified -> {
                    assertTrue("$id was verified but expects rejection", expectedAccepted)
                    assertEquals("$id accepted reason must be null", JsonNull, expect["reason"])
                    val after = candidate.newState
                    assertTrustedHistoryState(id, expect, after, targetId)
                    assertEquals(
                        "$id lastAcceptedCanonical",
                        CanonicalJson.encode(payload),
                        String(requireNotNull(after.lastAcceptedCanonical), Charsets.UTF_8),
                    )
                    lastTrustedState = after
                }
                is InventoryVerification.Rejected -> {
                    assertFalse("$id was rejected (${candidate.code}) but expects acceptance", expectedAccepted)
                    val reasonElement = expect["reason"]
                    assertTrue(
                        "$id rejected reason must be a non-empty string",
                        reasonElement is JsonPrimitive && reasonElement.isString && reasonElement.content.isNotBlank(),
                    )
                    val reason = (reasonElement as JsonPrimitive).content
                    val expectedLocal = mapHistoryReason(id, reason, before, payload, targetId)
                    assertEquals("$id rejection reason", expectedLocal, candidate.code)
                    assertTrustedHistoryState(id, expect, before, targetId)
                    assertEquals("$id rejection must not mutate targets", beforeTargets, before.targets)
                    assertEquals("$id rejection must not mutate targetRevisions", beforeRevisions, before.targetRevisions)
                    assertEquals("$id rejection must not mutate targetCertificates", beforeCertificates, before.targetCertificates)
                    assertTrue("$id rejection must not advance the cached trusted state", lastTrustedState === before)
                }
            }
        }
        val finalExpect = steps.last().getValue("expect").jsonObject
        assertTrustedHistoryState("final trusted state", finalExpect, lastTrustedState, targetId)
    }

    private fun assertTrustedHistoryState(
        id: String,
        expect: JsonObject,
        state: InventoryTrustState,
        targetId: String,
    ) {
        assertEquals("$id subject", TRUSTED_SUBJECT, state.subjectDeviceId)
        assertEquals("$id highest_sequence", expect.long("highest_sequence"), state.highestSequence)
        assertEquals("$id highest_revision", expect.long("highest_revision"), state.highestRevision)
        val expectedPresent = expect.str("target_present").toBooleanStrict()
        val visible = state.targets[targetId]
        assertEquals("$id target_present", expectedPresent, visible != null)
        val expectedCertRevision = expect.long("certificate_revision")
        val expectedDigest = expect.str("document_sha256")
        val highWater = requireNotNull(state.targetCertificates[targetId]) {
            "$id missing trusted certificate high-water for $targetId"
        }
        assertEquals("$id certificate_revision", expectedCertRevision, highWater.revision)
        assertEquals("$id document_sha256", expectedDigest, highWater.documentSha256)
        assertEquals("$id targetRevisions high-water", expectedCertRevision, state.targetRevisions[targetId])
        if (expectedPresent) {
            val target = requireNotNull(visible) { "$id expected visible target $targetId" }
            assertEquals("$id visible target_id", targetId, target.targetId)
            assertEquals("$id visible certificate revision", expectedCertRevision, target.certificateRevision)
            assertEquals("$id visible certificate digest", expectedDigest, target.certificateDocumentSha256)
            assertEquals("$id visible certificate id", highWater.certificateId, target.certificateId)
        } else {
            assertNull("$id target must not be visible", visible)
            assertFalse("$id target must not be active", state.targets.containsKey(targetId))
        }
    }

    private fun mapHistoryReason(
        id: String,
        reason: String,
        prior: InventoryTrustState,
        candidatePayload: JsonObject,
        targetId: String,
    ): String = when (reason) {
        "subject_mismatch" -> "inventory_subject_mismatch"
        "certificate_revision_replay" -> {
            val priorRevision = prior.targetCertificates[targetId]?.revision ?: prior.targetRevisions[targetId]
            val candidateRevision = candidateCertificateRevision(candidatePayload, targetId)
            if (priorRevision != null && candidateRevision != null && candidateRevision < priorRevision) {
                "inventory_certificate_rollback"
            } else {
                "inventory_certificate_equivocation"
            }
        }
        else -> error("$id has unknown inventory history reason '$reason'")
    }

    private fun candidateCertificateRevision(payload: JsonObject, targetId: String): Long? {
        val targets = payload["targets"] as? JsonArray ?: return null
        for (element in targets) {
            val target = element as? JsonObject ?: continue
            if (target.optString("target_id") != targetId) continue
            val certificate = target["certificate"] as? JsonObject ?: return null
            val document = certificate["document"] as? JsonObject ?: return null
            val revision = document["revision"] as? JsonPrimitive ?: return null
            if (revision.isString) return null
            return revision.content.toLongOrNull()
        }
        return null
    }

    private fun verifyAccepted(
        id: String,
        entry: VectorResult,
        verified: InventoryVerification.Verified,
        results: Map<String, VectorResult>,
    ) {
        val payload = entry.payload
        val state = verified.newState
        val expect = entry.vector.getValue("expect").jsonObject
        assertEquals("$id subject", TRUSTED_SUBJECT, state.subjectDeviceId)
        assertEquals("$id sequence", payload.long("sequence"), state.highestSequence)
        assertEquals("$id revision", payload.long("revision"), state.highestRevision)
        assertEquals("$id content_digest", entry.vector.str("content_digest"), state.contentDigest)
        assertEquals("$id expires", Instant.parse(payload.str("expires")), state.expires)
        assertTrue(
            "$id lastAcceptedCanonical",
            state.lastAcceptedCanonical?.contentEquals(entry.canonicalPayload.toByteArray(Charsets.UTF_8)) == true,
        )

        val payloadKeys = payload.getValue("authority_keys").jsonArray.associate { element ->
            val key = element.jsonObject
            key.str("kid") to key
        }
        assertEquals(
            "$id retained authority key set",
            entry.prior.keys.keys + payloadKeys.keys,
            state.keys.keys,
        )
        for (key in payloadKeys.values) {
            val kid = key.str("kid")
            val stored = requireNotNull(state.keys[kid]) { "$id missing payload key $kid" }
            assertEquals("$id key $kid purpose", key.str("purpose"), stored.purpose)
            assertEquals("$id key $kid public_key", key.str("public_key"), stored.publicKey)
            assertEquals("$id key $kid not_before", Instant.parse(key.str("not_before")), stored.notBefore)
            assertEquals("$id key $kid not_after", Instant.parse(key.str("not_after")), stored.notAfter)
            assertEquals("$id key $kid status", key.str("status"), stored.status.wire)
        }
        for (priorKey in entry.prior.keys.values) {
            val stored = requireNotNull(state.keys[priorKey.kid]) { "$id dropped prior key ${priorKey.kid}" }
            assertEquals("$id prior key ${priorKey.kid} public_key", priorKey.publicKey, stored.publicKey)
            val expectedStatus = payloadKeys[priorKey.kid]?.str("status") ?: priorKey.status.wire
            assertEquals("$id prior key ${priorKey.kid} status", expectedStatus, stored.status.wire)
        }

        val revokedIds = payload.getValue("revoked_targets").jsonArray.map { it.jsonObject.str("target_id") }
        assertEquals(
            "$id revoked target tombstones",
            entry.prior.revokedTargetIds + revokedIds,
            state.revokedTargetIds,
        )
        val activeTargetIds = HashSet<String>()
        for (targetElement in payload.getValue("targets").jsonArray) {
            val target = targetElement.jsonObject
            val targetId = target.str("target_id")
            activeTargetIds.add(targetId)
            val stored = requireNotNull(state.targets[targetId]) { "$id missing active target $targetId" }
            assertFalse("$id revoked target $targetId must not be active", targetId in revokedIds)
            assertEquals("$id target $targetId transport", target.str("transport"), stored.transport)
            assertEquals("$id target $targetId ssh_host_fingerprint", target.str("ssh_host_fingerprint"), stored.sshHostFingerprint)
            assertEquals(
                "$id target $targetId addresses",
                target.getValue("addresses").jsonArray.map { it.jsonPrimitive.content },
                stored.addresses,
            )
            val certificate = target.getValue("certificate").jsonObject
            val certDoc = certificate.getValue("document").jsonObject
            assertEquals("$id target $targetId certificate kid", certificate.str("kid"), stored.certificateKid)
            assertEquals("$id target $targetId certificate revision", certDoc.long("revision"), stored.certificateRevision)
            assertEquals("$id target $targetId certificate id", certDoc.str("certificate_id"), stored.certificateId)
            val documentSha256 = Hex.sha256Hex(CanonicalJson.encodeBytes(certDoc))
            assertEquals(
                "$id target $targetId certificate document sha256",
                documentSha256,
                stored.certificateDocumentSha256,
            )
            assertEquals(
                "$id target $targetId target revision high-water",
                certDoc.long("revision"),
                state.targetRevisions[targetId],
            )
            val certificateHighWater = requireNotNull(state.targetCertificates[targetId]) {
                "$id target $targetId certificate high-water missing"
            }
            assertEquals("$id target $targetId high-water revision", certDoc.long("revision"), certificateHighWater.revision)
            assertEquals("$id target $targetId high-water certificate id", certDoc.str("certificate_id"), certificateHighWater.certificateId)
            assertEquals("$id target $targetId high-water document sha256", documentSha256, certificateHighWater.documentSha256)
            val grant = target.getValue("grant").jsonObject
            assertEquals(
                "$id target $targetId grant",
                AccessGrant(
                    RemoteAccess.fromWire(grant.str("remote")),
                    FilesAccess.fromWire(grant.str("files")),
                    grant.getValue("clipboard").jsonPrimitive.content.toBooleanStrict(),
                ),
                stored.grant,
            )
        }
        for (revokedId in revokedIds) {
            assertFalse("$id revoked target $revokedId must not be active", state.targets.containsKey(revokedId))
        }
        assertEquals("$id active target set", activeTargetIds, state.targets.keys)

        expect["certificate_verified"]?.let { element ->
            val expected = element.jsonObject
            val targetId = expected.str("target_id")
            val stored = requireNotNull(state.targets[targetId]) { "$id certificate_verified target $targetId missing" }
            assertEquals("$id certificate_verified kid", expected.str("kid"), stored.certificateKid)
            assertEquals("$id certificate_verified revision", expected.long("revision"), stored.certificateRevision)
        }
        expect["key_transitions"]?.let { element ->
            for (item in element.jsonArray) {
                val transition = item.jsonObject
                val kid = transition.str("kid")
                val stored = requireNotNull(state.keys[kid]) { "$id transition key $kid missing" }
                assertEquals("$id transition $kid to", transition.str("to"), stored.status.wire)
                entry.prior.keys[kid]?.let { priorKey ->
                    assertEquals("$id transition $kid from", transition.str("from"), priorKey.status.wire)
                }
            }
        }
        expect["learned_keys"]?.let { element ->
            for (item in element.jsonArray) {
                val learned = item.jsonObject
                val kid = learned.str("kid")
                val stored = requireNotNull(state.keys[kid]) { "$id learned key $kid missing" }
                assertEquals("$id learned key $kid status", learned.str("status"), stored.status.wire)
                assertNull("$id learned key $kid was already trusted", entry.prior.keys[kid])
            }
        }
        expect.optString("content_digest_same_as")?.let { referenceId ->
            val reference = results.getValue(referenceId).result as? InventoryVerification.Verified
            assertNotNull("$id content_digest_same_as reference must verify", reference)
            assertEquals("$id content_digest_same_as", reference!!.newState.contentDigest, state.contentDigest)
        }
    }

    private fun verifyCrossReferences(
        id: String,
        entry: VectorResult,
        results: Map<String, VectorResult>,
    ) {
        val vector = entry.vector
        vector.optString("same_payload_as")?.let { referenceId ->
            val reference = results.getValue(referenceId)
            assertEquals("$id same_payload_as", reference.canonicalPayload, entry.canonicalPayload)
        }
        vector.optString("same_content_digest_as")?.let { referenceId ->
            val reference = results.getValue(referenceId)
            assertEquals("$id same_content_digest_as", reference.vector.str("content_digest"), vector.str("content_digest"))
        }
        val expect = vector.getValue("expect").jsonObject
        expect.optString("signature_bytes_changed_vs")?.let { referenceId ->
            val reference = results.getValue(referenceId)
            val mine = vector.getValue("envelope").jsonObject.getValue("signatures").toString()
            val other = reference.vector.getValue("envelope").jsonObject.getValue("signatures").toString()
            assertFalse("$id signature must differ from $referenceId", mine == other)
        }
        expect["changed_fields"]?.let { fieldsElement ->
            val fields = fieldsElement.jsonArray.map { it.jsonPrimitive.content }.toSet()
            val referenceId = vector.optString("same_payload_as") ?: vector.optString("same_content_digest_as")
                ?: error("$id changed_fields requires a reference vector")
            val referencePayload = results.getValue(referenceId).payload
            val changed = (entry.payload.keys + referencePayload.keys)
                .filter { entry.payload[it] != referencePayload[it] }
                .toSet()
            assertEquals("$id changed_fields", fields, changed)
        }
    }

    private fun trustState(trust: JsonObject): InventoryTrustState {
        val highestSequence = trust.getValue("highest_sequence").jsonPrimitive.content.toLong()
        val highestRevision = trust.getValue("highest_revision").jsonPrimitive.content.toLong()
        val keys = trust.getValue("keys").jsonArray.associate { element ->
            val key = element.jsonObject
            val kid = key.str("kid")
            val status = KeyStatus.fromWire(key.str("status"))
                ?: error("unknown vector key status ${key.str("status")} for $kid")
            kid to TrustedAuthorityKey(
                kid = kid,
                purpose = key.str("purpose"),
                publicKey = key.str("public_key"),
                notBefore = Instant.parse(key.str("not_before")),
                notAfter = Instant.parse(key.str("not_after")),
                status = status,
                addedRevision = highestRevision,
            )
        }
        return InventoryTrustState(
            subjectDeviceId = TRUSTED_SUBJECT,
            highestSequence = highestSequence,
            highestRevision = highestRevision,
            contentDigest = trust.optString("content_digest"),
            keys = keys,
        )
    }

    private fun JsonObject.str(key: String): String =
        getValue(key).jsonPrimitive.content

    private fun JsonObject.long(key: String): Long =
        getValue(key).jsonPrimitive.content.toLong()

    private fun JsonObject.optString(key: String): String? =
        (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun findProjectRoot(): File {
        var current: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (current != null) {
            if (File(current, "contracts/protocol/vectors/inventory.json").isFile) return current
            current = current.parentFile
        }
        error("contracts/protocol/vectors/inventory.json not found from ${System.getProperty("user.dir")}")
    }

    private companion object {
        const val TRUSTED_SUBJECT = "dev_phone_a"
        val SHA256_HEX = Regex("^[0-9a-f]{64}$")
        val REQUIRED_HISTORY_EXPECT_FIELDS = setOf(
            "accepted",
            "reason",
            "highest_sequence",
            "highest_revision",
            "certificate_revision",
            "document_sha256",
            "target_present",
        )

        /** Key protocol scenarios that must remain present; the file may freely add more vectors. */
        val REQUIRED_KEY_SCENARIOS: Set<String> = setOf(
            "initial_issuance",
            "expiry_only_refresh",
            "overlap_dual_signed",
            "missed_successor_catch_up",
            "verify_only_retired_tombstone_non_resurrection",
            "appended_retired_witness_signatures_ignored",
            "witness_only_new_active_rejected",
            "revoked_targets_objects_accepted",
            "revoked_targets_legacy_string_rejected",
            "revoked_targets_missing_revoked_at_rejected",
            "revoked_targets_invalid_revoked_at_type_rejected",
        )

        /**
         * Kotlin's UI-facing rejection codes are stable client codes; these are the explicit
         * equivalents of the Python verifier reason names in the shared vectors.
         */
        val ANDROID_REASON_BY_VECTOR_REASON: Map<String, String> = mapOf(
            "key_status_resurrection" to "inventory_key_status_transition_forbidden",
            "no_pre_existing_eligible_signer" to "inventory_no_pretrusted_signature",
            "invalid_payload" to "inventory_revoked_targets_invalid",
            "missing_field" to "inventory_revoked_targets_invalid",
            "invalid_timestamp" to "inventory_revoked_targets_invalid",
        )
    }
}
