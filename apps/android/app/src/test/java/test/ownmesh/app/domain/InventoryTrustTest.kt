// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.time.Instant

/** Signed inventory trust state machine tests using real Ed25519 keys generated in-test. */
class InventoryTrustTest {
    private val now = Instant.parse("2026-01-01T00:00:00Z")
    private val subject = "dev_client_1"

    private class TestKey(val kid: String) {
        private val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        private val rawPublic: ByteArray = keyPair.public.encoded.takeLast(32).toByteArray()
        val publicB64: String = Base64Url.encodeNoPad(rawPublic)

        fun signB64(message: String): String {
            val signer = Signature.getInstance("Ed25519")
            signer.initSign(keyPair.private)
            signer.update(message.toByteArray(Charsets.UTF_8))
            return Base64Url.encodeNoPad(signer.sign())
        }
    }

    private val k0 = TestKey("k0")
    private val k1 = TestKey("k1")
    private val k2 = TestKey("k2")
    private val hostKey = TestKey("hp0")
    private val ticketKey = TestKey("pt0")

    private fun authorityKeyJson(key: TestKey, status: KeyStatus): JsonObject = buildJsonObject {
        put("kid", key.kid)
        put("purpose", "target-authority")
        put("public_key", key.publicB64)
        put("not_before", "2025-01-01T00:00:00Z")
        put("not_after", "2030-01-01T00:00:00Z")
        put("status", status.wire)
    }

    private fun envelopeKeyJson(key: TestKey, purpose: String): JsonObject = buildJsonObject {
        put("kid", key.kid)
        put("purpose", purpose)
        put("public_key", key.publicB64)
        put("not_before", "2025-01-01T00:00:00Z")
        put("not_after", "2030-01-01T00:00:00Z")
    }

    private fun targetJson(
        targetId: String = "dev_target",
        certKey: TestKey = k0,
        certKid: String = certKey.kid,
        certRevision: Long = 1,
        certificateId: String = "0123456789abcdef0123456789abcdef",
        certNotBefore: String = "2025-06-01T00:00:00Z",
        certNotAfter: String = "2026-06-01T00:00:00Z",
        transport: String = "linux-ssh",
        remote: String = "control",
        files: String = "read",
        clipboard: Boolean = true,
        name: String = "workstation",
    ): JsonObject {
        val doc = buildJsonObject {
            put("v", 1)
            put("target_id", targetId)
            put("addresses", buildJsonArray { add("100.64.0.20") })
            put("transport", transport)
            put("ssh_host_fingerprint", "SHA256:target-fingerprint")
            put("not_before", certNotBefore)
            put("not_after", certNotAfter)
            put("revision", certRevision)
            put("certificate_id", certificateId)
        }
        val certSig = certKey.signB64(InventoryTrust.CERTIFICATE_PREFIX + CanonicalJson.encode(doc))
        return buildJsonObject {
            put("target_id", targetId)
            put("name", name)
            put("addresses", buildJsonArray { add("100.64.0.20") })
            put("transport", transport)
            put("ssh_host_fingerprint", "SHA256:target-fingerprint")
            put("certificate", buildJsonObject {
                put("document", doc)
                put("signature", certSig)
                put("kid", certKid)
            })
            put("grant", buildJsonObject {
                put("remote", remote)
                put("files", files)
                put("clipboard", clipboard)
            })
        }
    }

    private fun envelope(
        keys: List<JsonObject>,
        signers: List<TestKey>,
        targets: List<JsonObject> = listOf(targetJson()),
        sequence: Long = 1,
        revision: Long = 1,
        issuedAt: String = "2026-01-01T00:00:00Z",
        expires: String = "2026-01-01T00:20:00Z",
        subjectId: String = subject,
        revoked: List<JsonObject> = emptyList(),
        revokedRaw: JsonElement? = null,
        includeRevokedTargets: Boolean = true,
        hostKeys: List<JsonObject> = listOf(envelopeKeyJson(hostKey, "host-policy")),
        ticketKeys: List<JsonObject> = listOf(envelopeKeyJson(ticketKey, "password-ticket")),
        signerKids: List<String>? = null,
    ): String {
        val payload = buildJsonObject {
            put("v", 1)
            put("sequence", sequence)
            put("revision", revision)
            put("issued_at", issuedAt)
            put("expires", expires)
            put("subject_device_id", subjectId)
            put("targets", buildJsonArray { targets.forEach { add(it) } })
            if (includeRevokedTargets) {
                put("revoked_targets", revokedRaw ?: buildJsonArray { revoked.forEach { add(it) } })
            }
            put("authority_keys", buildJsonArray { keys.forEach { add(it) } })
            put("host_policy_keys", buildJsonArray { hostKeys.forEach { add(it) } })
            put("password_ticket_keys", buildJsonArray { ticketKeys.forEach { add(it) } })
        }
        val message = InventoryTrust.SIGNING_PREFIX + CanonicalJson.encode(payload)
        val kids = signerKids ?: signers.map { it.kid }
        val signatures = buildJsonArray {
            signers.forEachIndexed { index, key ->
                add(buildJsonObject {
                    put("kid", kids[index])
                    put("signature", key.signB64(message))
                })
            }
        }
        return buildJsonObject {
            put("payload", payload)
            put("signatures", signatures)
        }.toString()
    }

    private fun certificateDocument(target: JsonObject): JsonObject =
        target.getValue("certificate").jsonObject.getValue("document").jsonObject

    private fun certificateDocumentSha(target: JsonObject): String =
        Hex.sha256Hex(CanonicalJson.encodeBytes(certificateDocument(target)))

    private fun revokedTargetJson(
        targetId: String = "dev_target",
        revokedAt: String = "2025-12-31T23:59:00Z",
    ): JsonObject = buildJsonObject {
        put("target_id", targetId)
        put("revoked_at", revokedAt)
    }

    private fun trustedKey(key: TestKey, status: KeyStatus, addedRevision: Long = 1) = TrustedAuthorityKey(
        kid = key.kid,
        purpose = "target-authority",
        publicKey = key.publicB64,
        notBefore = Instant.parse("2025-01-01T00:00:00Z"),
        notAfter = Instant.parse("2030-01-01T00:00:00Z"),
        status = status,
        addedRevision = addedRevision,
    )

    private fun prior(vararg keys: TrustedAuthorityKey, targets: Map<String, TrustedTarget> = emptyMap()): InventoryTrustState =
        InventoryTrustState(subjectDeviceId = subject, keys = keys.associateBy { it.kid }, targets = targets)

    private fun assertRejected(code: String, result: InventoryVerification) {
        assertEquals("expected $code but got $result", InventoryVerification.Rejected(code), result)
    }

    private fun verified(result: InventoryVerification): InventoryVerification.Verified {
        assertTrue("expected Verified but got $result", result is InventoryVerification.Verified)
        return result as InventoryVerification.Verified
    }

    private fun seedK0(): InventoryTrustState = prior(trustedKey(k0, KeyStatus.ACTIVE))

    @Test
    fun initialIssuanceVerifiesSignatureGrantAndContentDigest() {
        val text = envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE)), listOf(k0))
        val result = verified(InventoryTrust.evaluate(text, seedK0(), subject, now))
        assertEquals(1L, result.newState.highestSequence)
        assertEquals(1L, result.newState.highestRevision)
        val target = result.newState.targets.getValue("dev_target")
        assertEquals("100.64.0.20", target.addresses.single())
        assertEquals("linux-ssh", target.transport)
        assertEquals("SHA256:target-fingerprint", target.sshHostFingerprint)
        assertEquals(AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true), target.grant)
        assertEquals(1L, target.certificateRevision)
        assertEquals("0123456789abcdef0123456789abcdef", target.certificateId)
        assertEquals(AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, true), target.grant)
        assertTrue(result.newState.contentDigest!!.length == 64)
        assertEquals("\"rev-1-seq-1\"", InventoryTrust.etag(1, 1))
        // Stored target binding is what the remote/files screens will authorize against.
        val binding = TargetBinding("dev_target", target.name, target.addresses, target.transport, target.sshHostFingerprint, target.certificateRevision, target.certificateId, target.grant)
        assertTrue(PermissionPolicy.relevantChange(null, binding))
    }

    @Test
    fun signaturesFromUnknownKeysOrWrongKeyDoNotAuthenticate() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        assertRejected("inventory_no_pretrusted_signature", InventoryTrust.evaluate(envelope(keys, listOf(k1)), seedK0(), subject, now))
        // Signature claims kid k0 but was produced by k1.
        assertRejected(
            "inventory_no_pretrusted_signature",
            InventoryTrust.evaluate(envelope(keys, listOf(k1), signerKids = listOf("k0")), seedK0(), subject, now),
        )
        // Empty trust state (before onboarding trust is established) never authenticates.
        assertRejected("inventory_no_pretrusted_signature", InventoryTrust.evaluate(envelope(keys, listOf(k0)), InventoryTrustState(), subject, now))
    }

    @Test
    fun subjectClockAndWindowRulesFailClosed() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        assertRejected("inventory_subject_mismatch", InventoryTrust.evaluate(envelope(keys, listOf(k0), subjectId = "other"), seedK0(), subject, now))
        assertRejected("inventory_expired", InventoryTrust.evaluate(envelope(keys, listOf(k0)), seedK0(), subject, Instant.parse("2026-01-01T00:20:00Z")))
        assertRejected("inventory_issued_in_future", InventoryTrust.evaluate(envelope(keys, listOf(k0)), seedK0(), subject, Instant.parse("2025-12-31T23:50:00Z")))
        assertRejected(
            "inventory_window_invalid",
            InventoryTrust.evaluate(envelope(keys, listOf(k0), expires = "2026-01-01T00:30:00Z"), seedK0(), subject, now),
        )
        assertRejected(
            "inventory_unknown_field",
            InventoryTrust.evaluate(envelope(keys, listOf(k0)).replace("\"payload\"", "\"unknown\":1,\"payload\""), seedK0(), subject, now),
        )
    }

    @Test
    fun priorSubjectBindingMismatchIsRejectedAndUnboundSeedInitializes() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        val valid = envelope(keys, listOf(k0), sequence = 1, revision = 1)

        // A non-empty prior binding for another device must not be carried into this subject,
        // even when the signed payload and expected subject agree with each other.
        val wrongPrior = seedK0().copy(subjectDeviceId = "dev_other")
        assertRejected("inventory_subject_mismatch", InventoryTrust.evaluate(valid, wrongPrior, subject, now))
        assertEquals("dev_other", wrongPrior.subjectDeviceId)

        // A prior bound to the trusted subject cannot consume a payload for another subject.
        val otherPayload = envelope(keys, listOf(k0), subjectId = "dev_other", sequence = 1, revision = 1)
        assertRejected("inventory_subject_mismatch", InventoryTrust.evaluate(otherPayload, seedK0(), subject, now))
        // A prior bound to the trusted subject also cannot satisfy another caller's expected subject.
        assertRejected("inventory_subject_mismatch", InventoryTrust.evaluate(otherPayload, seedK0(), "dev_other", now))

        // Unbound legacy seeds initialize the local subject binding after successful verification.
        for (unbound in listOf(seedK0().copy(subjectDeviceId = null), seedK0().copy(subjectDeviceId = ""))) {
            val initialized = verified(InventoryTrust.evaluate(valid, unbound, subject, now))
            assertEquals(subject, initialized.newState.subjectDeviceId)
        }
    }

    @Test
    fun expiryOnlyRefreshKeepsDigestAndHigherRevisionRequiresHigherSequence() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        val first = envelope(keys, listOf(k0), sequence = 1, revision = 1)
        val s1 = verified(InventoryTrust.evaluate(first, seedK0(), subject, now)).newState

        // Idempotent replay of identical bytes is accepted without change.
        val replay = verified(InventoryTrust.evaluate(first, s1, subject, now))
        assertFalse(replay.relevantChange)
        assertEquals(1L, replay.newState.highestSequence)

        // Equal sequence with different signed bytes is equivocation.
        assertRejected("inventory_equivocation", InventoryTrust.evaluate(envelope(keys, listOf(k0), sequence = 1, revision = 1, issuedAt = "2026-01-01T00:00:01Z"), s1, subject, now))

        // Expiry-only refresh: higher sequence, same revision/content digest.
        val refreshed = verified(InventoryTrust.evaluate(envelope(keys, listOf(k0), sequence = 2, revision = 1, issuedAt = "2026-01-01T00:01:00Z", expires = "2026-01-01T00:20:00Z"), s1, subject, now)).newState
        assertEquals(2L, refreshed.highestSequence)
        assertEquals(1L, refreshed.highestRevision)
        assertEquals(s1.contentDigest, refreshed.contentDigest)

        // Higher revision with same sequence is rejected.
        assertRejected("inventory_revision_sequence_invalid", InventoryTrust.evaluate(envelope(keys, listOf(k0), targets = listOf(targetJson(name = "renamed")), sequence = 2, revision = 2), refreshed, subject, now))
        // Higher revision + higher sequence but different content at equal revision is a digest conflict.
        assertRejected("inventory_digest_conflict", InventoryTrust.evaluate(envelope(keys, listOf(k0), targets = listOf(targetJson(name = "renamed")), sequence = 3, revision = 1), refreshed, subject, now))
        // Lower sequence is a rollback.
        assertRejected("inventory_sequence_rollback", InventoryTrust.evaluate(first, refreshed, subject, now))
        // Higher revision + higher sequence with consistent content (same revision keeps digest).
        val s3 = verified(InventoryTrust.evaluate(envelope(keys, listOf(k0), targets = listOf(targetJson(certRevision = 2)), sequence = 3, revision = 2), refreshed, subject, now)).newState
        assertEquals(2L, s3.highestRevision)
        assertEquals(2L, s3.targets.getValue("dev_target").certificateRevision)
        // Certificate revision rollback under a newer inventory is rejected.
        assertRejected("inventory_certificate_rollback", InventoryTrust.evaluate(envelope(keys, listOf(k0), targets = listOf(targetJson(certRevision = 1)), sequence = 4, revision = 3), s3, subject, now))
    }

    @Test
    fun authenticatedCatchUpIntroducesSuccessorAndRequiresMandatoryDualSigning() {
        val s1 = verified(InventoryTrust.evaluate(envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE)), listOf(k0)), seedK0(), subject, now)).newState

        // K1 is announced as next by K0 only; next never signs inventory.
        val announced = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), authorityKeyJson(k1, KeyStatus.NEXT)), listOf(k0), sequence = 2, revision = 2),
            s1, subject, now,
        )).newState
        assertEquals(KeyStatus.NEXT, announced.keys.getValue("k1").status)
        assertRejected("inventory_no_pretrusted_signature", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), authorityKeyJson(k1, KeyStatus.NEXT)), listOf(k1), sequence = 3, revision = 3),
            announced, subject, now,
        ))

        // Overlap: K1 becomes active, certificates are reissued under K1. Both active keys must sign.
        val overlapKeys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), authorityKeyJson(k1, KeyStatus.ACTIVE))
        val overlapTargets = listOf(targetJson(certKey = k1))
        assertRejected("inventory_missing_mandatory_signature", InventoryTrust.evaluate(
            envelope(overlapKeys, listOf(k0), targets = overlapTargets, sequence = 3, revision = 3),
            announced, subject, now,
        ))
        val overlap = verified(InventoryTrust.evaluate(
            envelope(overlapKeys, listOf(k0, k1), targets = overlapTargets, sequence = 3, revision = 3),
            announced, subject, now,
        ))
        assertEquals(KeyStatus.ACTIVE, overlap.newState.keys.getValue("k1").status)
        assertEquals("k1", overlap.newState.targets.getValue("dev_target").certificateKid)
        // The signed certificate document content (revision, id, grant, addresses, host key) is
        // unchanged — only the signer rotated — so active sessions stay connected.
        assertFalse(overlap.relevantChange)

        // K0 retires; K0 (pre-existing eligible) + K1 both sign this transition.
        val retired = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.RETIRING), authorityKeyJson(k1, KeyStatus.ACTIVE)), listOf(k0, k1), targets = overlapTargets, sequence = 4, revision = 4),
            overlap.newState, subject, now,
        )).newState
        assertEquals(KeyStatus.RETIRING, retired.keys.getValue("k0").status)

        // After retirement K1 alone authenticates; K0-only inventory is rejected.
        val changedTargets = listOf(targetJson(certKey = k1, files = "write"))
        val afterK0 = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.VERIFY_ONLY), authorityKeyJson(k1, KeyStatus.ACTIVE)), listOf(k1), targets = changedTargets, sequence = 5, revision = 5),
            retired, subject, now,
        )).newState
        assertEquals(KeyStatus.VERIFY_ONLY, afterK0.keys.getValue("k0").status)
        // A grant change in the verified inventory is a relevant change (sessions must close).
        assertTrue(afterK0.targets.getValue("dev_target").grant.canWriteFiles)
        assertRejected("inventory_no_pretrusted_signature", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.VERIFY_ONLY), authorityKeyJson(k1, KeyStatus.ACTIVE)), listOf(k0), targets = changedTargets, sequence = 6, revision = 6),
            afterK0, subject, now,
        ))
        // verify_only key can still verify unexpired certificates it signed.
        val verifyOnlyCert = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.VERIFY_ONLY), authorityKeyJson(k1, KeyStatus.ACTIVE)), listOf(k1), targets = listOf(targetJson(certKey = k0, certRevision = 2, files = "write")), sequence = 6, revision = 6),
            afterK0, subject, now,
        ))
        assertEquals("k0", verifyOnlyCert.newState.targets.getValue("dev_target").certificateKid)
    }

    @Test
    fun tombstonesArePermanentAndKeysCannotBeRemovedOrRebound() {
        val activeK0 = authorityKeyJson(k0, KeyStatus.ACTIVE)
        val k1Active = authorityKeyJson(k1, KeyStatus.ACTIVE)
        val overlap = verified(InventoryTrust.evaluate(
            envelope(listOf(activeK0, k1Active), listOf(k0, k1), sequence = 2, revision = 2),
            seedK0(), subject, now,
        )).newState
        assertTrue(overlap.keys.containsKey("k1"))

        // Active K1 cannot be silently dropped.
        assertRejected("inventory_key_removed", InventoryTrust.evaluate(
            envelope(listOf(activeK0), listOf(k0), sequence = 3, revision = 3), overlap, subject, now,
        ))
        // Key material for an existing kid is immutable.
        val rebound = buildJsonObject {
            put("kid", "k1"); put("purpose", "target-authority"); put("public_key", k2.publicB64)
            put("not_before", "2025-01-01T00:00:00Z"); put("not_after", "2030-01-01T00:00:00Z"); put("status", "active")
        }
        assertRejected("inventory_key_binding_changed", InventoryTrust.evaluate(
            envelope(listOf(activeK0, rebound), listOf(k0, k1), sequence = 3, revision = 3, signerKids = listOf("k0", "k1")), overlap, subject, now,
        ))

        // Retire K0, then K1 -> retired; no later document may resurrect either.
        val k0Retired = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.RETIRED), k1Active), listOf(k0, k1), targets = listOf(targetJson(certKey = k1)), sequence = 3, revision = 3), overlap, subject, now,
        )).newState
        val k1RetiredState = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.RETIRED), authorityKeyJson(k1, KeyStatus.RETIRED), authorityKeyJson(k2, KeyStatus.ACTIVE)), listOf(k1, k2), targets = listOf(targetJson(certKey = k2)), sequence = 4, revision = 4),
            k0Retired, subject, now,
        )).newState
        assertEquals(KeyStatus.RETIRED, k1RetiredState.keys.getValue("k1").status)
        // K1 retired -> active is rejected (signed by K2 active, pre-existing).
        assertRejected("inventory_key_status_transition_forbidden", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.RETIRED), k1Active, authorityKeyJson(k2, KeyStatus.ACTIVE)), listOf(k1, k2), sequence = 5, revision = 5),
            k1RetiredState, subject, now,
        ))
        // A tombstoned kid can never be rebound to different key material.
        val k1Reborn = buildJsonObject {
            put("kid", "k1"); put("purpose", "target-authority"); put("public_key", k2.publicB64)
            put("not_before", "2025-01-01T00:00:00Z"); put("not_after", "2030-01-01T00:00:00Z"); put("status", "active")
        }
        assertRejected("inventory_key_binding_changed", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.RETIRED), k1Reborn, authorityKeyJson(k2, KeyStatus.ACTIVE)), listOf(k2), sequence = 5, revision = 5),
            k1RetiredState, subject, now,
        ))

        // verify_only -> active is always forbidden.
        val verifyOnlyState = prior(
            trustedKey(k0, KeyStatus.VERIFY_ONLY),
            trustedKey(k1, KeyStatus.ACTIVE),
            targets = overlap.targets,
        )
        assertRejected("inventory_key_status_transition_forbidden", InventoryTrust.evaluate(
            envelope(
                listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), k1Active),
                listOf(k0, k1),
                targets = listOf(targetJson(certKey = k1)),
                sequence = 3, revision = 3,
            ),
            verifyOnlyState, subject, now,
        ))
    }

    @Test
    fun retiredKeyCannotVerifyCertificatesAndRevokedTargetsDisappear() {
        val k1Active = authorityKeyJson(k1, KeyStatus.ACTIVE)
        val s2 = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), k1Active), listOf(k0, k1), sequence = 2, revision = 2),
            seedK0(), subject, now,
        )).newState
        // K0 retired: new certificate still signed by K0 must be rejected.
        assertRejected("inventory_certificate_key_ineligible", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.RETIRED), k1Active), listOf(k0, k1), targets = listOf(targetJson(certKey = k0, certRevision = 2)), sequence = 3, revision = 3),
            s2, subject, now,
        ))
        // Certificate signed by a next key is rejected (k1 was announced as next, not active).
        val announced = prior(trustedKey(k0, KeyStatus.ACTIVE), trustedKey(k1, KeyStatus.NEXT))
        assertRejected("inventory_certificate_key_ineligible", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), authorityKeyJson(k1, KeyStatus.NEXT)), listOf(k0), targets = listOf(targetJson(certKey = k1)), sequence = 3, revision = 3),
            announced, subject, now,
        ))
        // Revoking the target removes it and signals a relevant change (sessions must close).
        val revoked = verified(InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), k1Active), listOf(k0, k1), targets = emptyList(), revoked = listOf(revokedTargetJson("dev_target")), sequence = 3, revision = 3),
            s2, subject, now,
        ))
        assertTrue(revoked.relevantChange)
        assertTrue(revoked.newState.targets.isEmpty())
        assertTrue("dev_target" in revoked.newState.revokedTargetIds)
        // A revoked target can never be re-listed in a later document.
        assertRejected("inventory_target_revoked", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE), k1Active), listOf(k0, k1), targets = listOf(targetJson()), revoked = listOf(revokedTargetJson("dev_target")), sequence = 4, revision = 4),
            revoked.newState, subject, now,
        ))
        // Server-issued grant with clipboard=true but remote!=control fails closed.
        assertRejected("inventory_grant_invalid", InventoryTrust.evaluate(
            envelope(listOf(authorityKeyJson(k0, KeyStatus.ACTIVE)), listOf(k0), targets = listOf(targetJson(remote = "view", clipboard = true)), sequence = 2, revision = 2),
            seedK0(), subject, now,
        ))
    }

    @Test
    fun validRevokedOtherTargetKeepsActiveTargetAndPreservesSignedBytesAndDigest() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        val s1 = verified(InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_active"), targetJson("dev_other")),
                sequence = 1, revision = 1,
            ),
            seedK0(), subject, now,
        )).newState
        val secondText = envelope(
            keys, listOf(k0),
            targets = listOf(targetJson("dev_active")),
            revoked = listOf(revokedTargetJson("dev_other", "2025-12-31T23:00:00Z")),
            sequence = 2, revision = 2,
        )
        val result = verified(InventoryTrust.evaluate(secondText, s1, subject, now))
        assertTrue(result.relevantChange)
        assertEquals(setOf("dev_active"), result.newState.targets.keys)
        assertEquals(setOf("dev_other"), result.newState.revokedTargetIds)
        assertTrue("dev_active" in result.newState.targets)
        assertFalse("dev_other" in result.newState.targets)

        // Original signed payload bytes, signature and content digest include the revoked object array.
        val payloadObj = Json.parseToJsonElement(secondText).jsonObject.getValue("payload").jsonObject
        val canonical = CanonicalJson.encodeBytes(payloadObj)
        assertTrue(canonical.contentEquals(requireNotNull(result.newState.lastAcceptedCanonical)))
        val reduced = JsonObject(payloadObj.filterKeys { it != "sequence" && it != "issued_at" && it != "expires" })
        assertEquals(Hex.sha256Hex(CanonicalJson.encodeBytes(reduced)), result.newState.contentDigest)
        assertEquals(InventoryTrust.contentDigest(payloadObj), result.newState.contentDigest)
        assertNotEquals(s1.contentDigest, result.newState.contentDigest)

        // Idempotent replay of the exact bytes stays accepted and keeps the active target.
        val replay = verified(InventoryTrust.evaluate(secondText, result.newState, subject, now))
        assertFalse(replay.relevantChange)
        assertEquals(setOf("dev_active"), replay.newState.targets.keys)

        // A non-empty revoked_targets object array not naming an active target is accepted on first issuance.
        val fresh = verified(InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_active")),
                revoked = listOf(revokedTargetJson("dev_other")),
                sequence = 1, revision = 1,
            ),
            seedK0(), subject, now,
        ))
        assertEquals(setOf("dev_active"), fresh.newState.targets.keys)
        assertEquals(setOf("dev_other"), fresh.newState.revokedTargetIds)
    }

    @Test
    fun malformedRevokedTargetsAreRejected() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        fun evaluateRevoked(raw: JsonElement): InventoryVerification =
            InventoryTrust.evaluate(envelope(keys, listOf(k0), revokedRaw = raw), seedK0(), subject, now)
        fun rejected(raw: JsonElement) =
            assertRejected("inventory_revoked_targets_invalid", evaluateRevoked(raw))

        // Legacy string arrays and non-array shapes are not the contract.
        rejected(buildJsonArray { add("dev_other") })
        rejected(JsonPrimitive("dev_other"))
        rejected(JsonObject(emptyMap()))
        rejected(buildJsonArray { add(JsonPrimitive("dev_other")) })
        rejected(buildJsonArray { add(JsonPrimitive(123)) })

        // Exact {target_id, revoked_at} object: missing and unknown fields are rejected.
        val valid = revokedTargetJson("dev_other")
        rejected(buildJsonArray { add(JsonObject(valid - "target_id")) })
        rejected(buildJsonArray { add(JsonObject(valid - "revoked_at")) })
        rejected(buildJsonArray { add(JsonObject(valid + ("extra" to JsonPrimitive("x")))) })

        // Device ID validation.
        for (badId in listOf("", "bad id", "-leading", "dev/target", "a".repeat(65), "dev\u0000x")) {
            rejected(buildJsonArray { add(revokedTargetJson(targetId = badId)) })
        }
        rejected(buildJsonArray {
            add(buildJsonObject {
                put("target_id", 123)
                put("revoked_at", "2025-12-31T23:00:00Z")
            })
        })

        // Timestamp must be a valid canonical UTC instant.
        for (badTime in listOf(
            "", "not-a-time", "2025-12-31T23:00:00+00:00", "2025-12-31T23:00:00.000Z",
            "2025-02-30T00:00:00Z", "2025-12-31 23:00:00Z",
        )) {
            rejected(buildJsonArray { add(revokedTargetJson(revokedAt = badTime)) })
        }
        rejected(buildJsonArray {
            add(buildJsonObject {
                put("target_id", "dev_other")
                put("revoked_at", 1735686000)
            })
        })

        // Duplicate revoked IDs are rejected even when the timestamps differ.
        rejected(buildJsonArray {
            add(revokedTargetJson("dev_other", "2025-12-31T23:00:00Z"))
            add(revokedTargetJson("dev_other", "2025-12-31T23:01:00Z"))
        })

        // Required array field must be present; active target IDs follow the same device ID rule.
        assertRejected("inventory_missing_field", InventoryTrust.evaluate(
            envelope(keys, listOf(k0), includeRevokedTargets = false), seedK0(), subject, now,
        ))
        assertRejected("inventory_target_invalid", InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(targetJson("bad id"))), seedK0(), subject, now,
        ))
    }

    @Test
    fun revokedTargetsTakePrecedenceOverActiveTargetsAndPriorTombstones() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        // The same document cannot list a target as both active and revoked.
        assertRejected("inventory_target_revoked", InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_target")),
                revoked = listOf(revokedTargetJson("dev_target")),
                sequence = 1, revision = 1,
            ),
            seedK0(), subject, now,
        ))
        val s1 = verified(InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_target"), targetJson("dev_other")),
                sequence = 1, revision = 1,
            ),
            seedK0(), subject, now,
        )).newState
        val s2 = verified(InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_other")),
                revoked = listOf(revokedTargetJson("dev_target")),
                sequence = 2, revision = 2,
            ),
            s1, subject, now,
        ))
        assertTrue(s2.relevantChange)
        assertEquals(setOf("dev_other"), s2.newState.targets.keys)
        assertEquals(setOf("dev_target"), s2.newState.revokedTargetIds)
        assertFalse("dev_target" in s2.newState.targets)
        assertEquals("dev_other", s2.newState.targets.getValue("dev_other").targetId)

        // A prior revoked tombstone cannot be resurrected even if the new revoked_targets array omits it.
        assertRejected("inventory_target_revoked", InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_target"), targetJson("dev_other")),
                revoked = emptyList(),
                sequence = 3, revision = 3,
            ),
            s2.newState, subject, now,
        ))
        // Nor while it is still named in revoked_targets.
        assertRejected("inventory_target_revoked", InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson("dev_target")),
                revoked = listOf(revokedTargetJson("dev_target")),
                sequence = 3, revision = 3,
            ),
            s2.newState, subject, now,
        ))
    }

    @Test
    fun certificateDocumentDigestIsStableAndSameRevisionChangesAreRejected() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        val baseTarget = targetJson(certRevision = 1)
        val expectedDigest = certificateDocumentSha(baseTarget)
        val s1 = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(baseTarget), sequence = 1, revision = 1),
            seedK0(), subject, now,
        )).newState
        val stored = s1.targets.getValue("dev_target")
        assertEquals(expectedDigest, stored.certificateDocumentSha256)
        assertEquals(expectedDigest, certificateDocumentSha(baseTarget))
        val highWater = s1.targetCertificates.getValue("dev_target")
        assertEquals(1L, highWater.revision)
        assertEquals("0123456789abcdef0123456789abcdef", highWater.certificateId)
        assertEquals(expectedDigest, highWater.documentSha256)
        assertEquals("k0", highWater.kid)
        assertEquals(1L, s1.targetRevisions.getValue("dev_target"))

        // Global inventory advances while the original canonical certificate document replays.
        val replay = InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(baseTarget), sequence = 2, revision = 2),
            s1, subject, now,
        )
        val replayVerified = verified(replay)
        assertFalse(replayVerified.relevantChange)
        val s2 = replayVerified.newState
        assertEquals(expectedDigest, s2.targets.getValue("dev_target").certificateDocumentSha256)
        assertEquals(highWater, s2.targetCertificates.getValue("dev_target"))
        assertEquals(1L, s2.targetCertificates.getValue("dev_target").revision)

        // A validly signed same-revision/id certificate with changed validity, transport or id is rejected.
        val changed = listOf(
            "not_after" to targetJson(certRevision = 1, certNotAfter = "2026-07-01T00:00:00Z"),
            "not_before" to targetJson(certRevision = 1, certNotBefore = "2025-07-01T00:00:00Z"),
            "transport" to targetJson(certRevision = 1, transport = "exchange"),
            "certificate_id" to targetJson(certRevision = 1, certificateId = "b".repeat(32)),
        )
        val priorTargets = s1.targets.toMap()
        val priorRevisions = s1.targetRevisions.toMap()
        val priorCertificates = s1.targetCertificates.toMap()
        for ((label, candidate) in changed) {
            assertNotEquals("$label must change the document digest", expectedDigest, certificateDocumentSha(candidate))
            val rejected = InventoryTrust.evaluate(
                envelope(keys, listOf(k0), targets = listOf(candidate), sequence = 2, revision = 2),
                s1, subject, now,
            )
            assertRejected("inventory_certificate_equivocation", rejected)
            // Rejection never mutates or fills the prior trust state.
            assertEquals(priorTargets, s1.targets)
            assertEquals(priorRevisions, s1.targetRevisions)
            assertEquals(priorCertificates, s1.targetCertificates)
        }

        // Higher certificate revision remains allowed after rejected candidates and records its new digest.
        val higherTarget = targetJson(
            certRevision = 2,
            certificateId = "c".repeat(32),
            certNotAfter = "2026-07-01T00:00:00Z",
            transport = "exchange",
        )
        val higher = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(higherTarget), sequence = 2, revision = 2),
            s1, subject, now,
        ))
        assertTrue(higher.relevantChange)
        val higherDigest = certificateDocumentSha(higherTarget)
        val higherStored = higher.newState.targets.getValue("dev_target")
        assertEquals(2L, higherStored.certificateRevision)
        assertEquals(higherDigest, higherStored.certificateDocumentSha256)
        val higherHighWater = higher.newState.targetCertificates.getValue("dev_target")
        assertEquals(2L, higherHighWater.revision)
        assertEquals("c".repeat(32), higherHighWater.certificateId)
        assertEquals(higherDigest, higherHighWater.documentSha256)
        assertEquals(2L, higher.newState.targetRevisions.getValue("dev_target"))
    }

    @Test
    fun certificateHighWaterSurvivesAbsenceAndLegacyStatesFailClosed() {
        val keys = listOf(authorityKeyJson(k0, KeyStatus.ACTIVE))
        val certV2 = targetJson(certRevision = 2, certificateId = "a".repeat(32))
        val digest = certificateDocumentSha(certV2)
        val s1 = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(certV2), sequence = 1, revision = 1),
            seedK0(), subject, now,
        )).newState

        // Target temporarily disappears: accepted high-water survives though targets map is empty.
        val removed = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = emptyList(), sequence = 2, revision = 2),
            s1, subject, now,
        ))
        assertTrue(removed.relevantChange)
        val s2 = removed.newState
        assertTrue(s2.targets.isEmpty())
        assertEquals(2L, s2.targetRevisions.getValue("dev_target"))
        assertEquals(digest, s2.targetCertificates.getValue("dev_target").documentSha256)

        // Reappearing with the exact original canonical document is accepted.
        val reappeared = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(certV2), sequence = 3, revision = 3),
            s2, subject, now,
        ))
        assertEquals(digest, reappeared.newState.targets.getValue("dev_target").certificateDocumentSha256)
        assertEquals(digest, reappeared.newState.targetCertificates.getValue("dev_target").documentSha256)
        assertEquals(2L, reappeared.newState.targetCertificates.getValue("dev_target").revision)

        // Reappearing with same revision but changed document or lower revision is rejected.
        assertRejected("inventory_certificate_equivocation", InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson(certRevision = 2, certificateId = "a".repeat(32), certNotAfter = "2026-07-01T00:00:00Z")),
                sequence = 3, revision = 3,
            ),
            s2, subject, now,
        ))
        assertRejected("inventory_certificate_rollback", InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson(certRevision = 1, certificateId = "d".repeat(32))),
                sequence = 3, revision = 3,
            ),
            s2, subject, now,
        ))

        // Legacy verified target without stored digest reconstructs from prior trusted fields only.
        val legacyPresent = s1.copy(
            targets = mapOf("dev_target" to s1.targets.getValue("dev_target").copy(certificateDocumentSha256 = null)),
            targetCertificates = emptyMap(),
        )
        val legacyReplay = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(certV2), sequence = 2, revision = 2),
            legacyPresent, subject, now,
        ))
        assertEquals(digest, legacyReplay.newState.targets.getValue("dev_target").certificateDocumentSha256)
        assertEquals(digest, legacyReplay.newState.targetCertificates.getValue("dev_target").documentSha256)
        assertRejected("inventory_certificate_equivocation", InventoryTrust.evaluate(
            envelope(
                keys, listOf(k0),
                targets = listOf(targetJson(certRevision = 2, certificateId = "a".repeat(32), transport = "exchange")),
                sequence = 2, revision = 2,
            ),
            legacyPresent, subject, now,
        ))
        // Legacy target disappearance materializes its reconstructed digest before removal.
        val legacyRemoved = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = emptyList(), sequence = 2, revision = 2),
            legacyPresent, subject, now,
        )).newState
        assertEquals(digest, legacyRemoved.targetCertificates.getValue("dev_target").documentSha256)
        assertEquals(digest, verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(certV2), sequence = 3, revision = 3),
            legacyRemoved, subject, now,
        )).newState.targets.getValue("dev_target").certificateDocumentSha256)

        // Legacy revision-only high-water has no trusted digest and must not trust the candidate's digest.
        val legacyAbsent = s2.copy(targets = emptyMap(), targetCertificates = emptyMap())
        assertRejected("inventory_certificate_equivocation", InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(certV2), sequence = 3, revision = 3),
            legacyAbsent, subject, now,
        ))
        assertTrue(legacyAbsent.targetCertificates.isEmpty())
        val higherTarget = targetJson(certRevision = 3, certificateId = "e".repeat(32))
        val higher = verified(InventoryTrust.evaluate(
            envelope(keys, listOf(k0), targets = listOf(higherTarget), sequence = 3, revision = 3),
            legacyAbsent, subject, now,
        ))
        assertEquals(3L, higher.newState.targetCertificates.getValue("dev_target").revision)
        assertEquals(
            certificateDocumentSha(higherTarget),
            higher.newState.targetCertificates.getValue("dev_target").documentSha256,
        )
        assertEquals(
            mapOf("dev_target" to s1.targets.getValue("dev_target").copy(certificateDocumentSha256 = null)),
            legacyPresent.targets,
        )
        assertTrue(legacyPresent.targetCertificates.isEmpty())
    }
}
