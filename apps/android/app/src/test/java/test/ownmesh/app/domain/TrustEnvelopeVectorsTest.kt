// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.io.File
import java.time.Duration
import java.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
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
 * Client-side M1/E5 wire consumption for frozen host-policy and desktop-password
 * vectors. Android is a client, not a host: this test only checks exact canonical
 * bytes/hashes and independent Ed25519 primitive results with fixed test-only
 * public keys. It deliberately does not implement or claim the host policy/pin
 * state machine, witness selection, lease deadlines, or runtime trust roles.
 */
class TrustEnvelopeVectorsTest {
    private val root: File = findProjectRoot()
    private val fixedPublicKeys: Map<String, String> by lazy {
        val keys = parseObject(File(root, "contracts/protocol/vectors/test-keys.json").readText(Charsets.UTF_8))
            .getValue("keys").jsonArray
        val out = LinkedHashMap<String, String>()
        for (entry in keys) {
            val key = entry.jsonObject
            val kid = key.str("kid")
            val publicKey = key.str("public_key")
            assertNotNull("fixed key $kid must decode", Base64Url.decodeStrict(publicKey, 32))
            out[kid] = publicKey
        }
        out
    }

    @Test
    fun hostPolicyVectorsMatchExactBytesHashesAndPrimitiveSignatures() {
        val doc = parseObject(File(root, "contracts/protocol/vectors/host-policy.json").readText(Charsets.UTF_8))
        assertEquals("ownmesh-host-policy-v1", doc.str("protocol"))
        assertEquals(1L, doc.getValue("schema").jsonPrimitive.content.toLong())
        val prefix = doc.str("signing_prefix")
        assertEquals(HOST_POLICY_PREFIX, prefix)
        val vectors = doc.getValue("vectors").jsonArray.map { it.jsonObject }
        assertTrue(vectors.isNotEmpty())
        for (vector in vectors) {
            val id = vector.str("id")
            assertEquals("$id domain prefix", HOST_POLICY_PREFIX, vector.str("signing_prefix"))
            val envelope = vector.getValue("envelope").jsonObject
            assertEquals("$id envelope fields", setOf("payload", "signatures"), envelope.keys)
            val payload = envelope.getValue("payload").jsonObject
            assertFixedPins(vector, "pins")

            val requiredPayloadFields = setOf(
                "v", "target_id", "target", "nonce", "issued_at", "expires_at",
                "policy_revision", "peers", "grants", "host_policy_keys", "password_ticket_keys",
            )
            assertTrue("$id required payload fields", payload.keys.containsAll(requiredPayloadFields))
            val expect = vector.getValue("expect").jsonObject
            if (expect.optString("reason") == "unknown_field") {
                assertEquals("$id unknown field", setOf(expect.str("field")), payload.keys - requiredPayloadFields)
            } else {
                assertEquals("$id payload fields", requiredPayloadFields, payload.keys)
            }
            val issued = Instant.parse(payload.str("issued_at"))
            val expires = Instant.parse(payload.str("expires_at"))
            assertTrue("$id expires after issued_at", expires.isAfter(issued))
            expect["signed_duration_s"]?.let {
                assertEquals("$id signed duration", it.jsonPrimitive.content.toLong(), Duration.between(issued, expires).seconds)
            }
            expect["policy_revision"]?.let {
                assertEquals("$id policy revision", it.jsonPrimitive.content.toLong(), payload.getValue("policy_revision").jsonPrimitive.content.toLong())
            }

            val canonical = CanonicalJson.encode(payload)
            assertEquals("$id canonical_payload", vector.str("canonical_payload"), canonical)
            val signingInput = HOST_POLICY_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(payload)
            assertTrue(
                "$id exact signing bytes",
                signingInput.contentEquals(vector.str("signing_input_utf8").toByteArray(Charsets.UTF_8)),
            )
            assertEquals("$id signing_input_sha256_hex", vector.str("signing_input_sha256_hex"), Hex.sha256Hex(signingInput))

            val signatureResults = verifyEnvelopeSignatures(envelope, signingInput, id)
            assertHostSignatureFacts(id, expect, signatureResults)
        }
    }

    @Test
    fun desktopPasswordVectorsMatchExactBytesHashesAndPrimitiveSignatures() {
        val doc = parseObject(File(root, "contracts/protocol/vectors/desktop-password.json").readText(Charsets.UTF_8))
        assertEquals("ownmesh-desktop-password-v1", doc.str("protocol"))
        assertEquals(1L, doc.getValue("schema").jsonPrimitive.content.toLong())
        val prefix = doc.str("signing_prefix")
        assertEquals(DESKTOP_PASSWORD_PREFIX, prefix)
        val vectors = doc.getValue("vectors").jsonArray.map { it.jsonObject }
        assertTrue(vectors.isNotEmpty())
        for (vector in vectors) {
            val id = vector.str("id")
            assertEquals("$id domain prefix", DESKTOP_PASSWORD_PREFIX, vector.str("signing_prefix"))
            val response = vector.getValue("response").jsonObject
            assertEquals("$id response fields", setOf("ticket", "expires_at"), response.keys)
            val ticket = response.getValue("ticket").jsonObject
            assertEquals("$id ticket fields", setOf("payload", "signatures"), ticket.keys)
            val payload = ticket.getValue("payload").jsonObject
            assertEquals(
                "$id ticket payload fields",
                setOf("v", "source_id", "target_id", "challenge", "issued_at", "expires"),
                payload.keys,
            )
            assertFixedPins(vector, "pins")
            assertEquals("$id response expires_at == payload.expires", payload.str("expires"), response.str("expires_at"))
            val issued = Instant.parse(payload.str("issued_at"))
            val expires = Instant.parse(payload.str("expires"))
            assertTrue("$id expires after issued_at", expires.isAfter(issued))
            val expect = vector.getValue("expect").jsonObject
            expect["ticket_lifetime_s"]?.let {
                assertEquals("$id ticket lifetime", it.jsonPrimitive.content.toLong(), Duration.between(issued, expires).seconds)
            }
            expect["challenge_hex_chars"]?.let {
                val challenge = payload.str("challenge")
                assertEquals("$id challenge length", it.jsonPrimitive.content.toInt(), challenge.length)
                assertTrue("$id challenge lowercase hex", Regex("^[0-9a-f]+$").matches(challenge))
            }

            val canonical = CanonicalJson.encode(payload)
            assertEquals("$id canonical_payload", vector.str("canonical_payload"), canonical)
            val signingInput = DESKTOP_PASSWORD_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(payload)
            assertTrue(
                "$id exact signing bytes",
                signingInput.contentEquals(vector.str("signing_input_utf8").toByteArray(Charsets.UTF_8)),
            )
            assertEquals("$id signing_input_sha256_hex", vector.str("signing_input_sha256_hex"), Hex.sha256Hex(signingInput))

            val signatureResults = verifyEnvelopeSignatures(ticket, signingInput, id)
            assertTicketSignatureFacts(id, expect, signatureResults)
        }
    }

    @Test
    fun clientWireTamperingAndCrossDomainSignaturesFailIndependentVerification() {
        val hostDoc = parseObject(File(root, "contracts/protocol/vectors/host-policy.json").readText(Charsets.UTF_8))
        val ticketDoc = parseObject(File(root, "contracts/protocol/vectors/desktop-password.json").readText(Charsets.UTF_8))
        val host = hostDoc.getValue("vectors").jsonArray.map { it.jsonObject }
            .first { it.str("id") == "single_signer_active" }
        val ticket = ticketDoc.getValue("vectors").jsonArray.map { it.jsonObject }
            .first { it.str("id") == "dual_overlap_signed" }

        val hostPayload = host.getValue("envelope").jsonObject.getValue("payload").jsonObject
        val hostSig = host.getValue("envelope").jsonObject.getValue("signatures").jsonArray[0].jsonObject
        val hostKid = hostSig.str("kid")
        val hostInput = HOST_POLICY_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(hostPayload)
        val hostKey = decodeFixedKey(hostKid)
        val hostSigBytes = decodeSignature(hostSig.str("signature"))
        assertTrue(JcaEd25519Verify.verify(hostKey, hostInput, hostSigBytes))

        // Same signature/input in another trust domain must not verify.
        val crossTicketInput = DESKTOP_PASSWORD_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(hostPayload)
        assertFalse(JcaEd25519Verify.verify(hostKey, crossTicketInput, hostSigBytes))
        val crossInventoryInput = "OwnMesh inventory v1\n".toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(hostPayload)
        assertFalse(JcaEd25519Verify.verify(hostKey, crossInventoryInput, hostSigBytes))

        // Tampered payload and expiry field change the canonical bytes and signature fails.
        val tamperedPayload = JsonObject(hostPayload + ("policy_revision" to JsonPrimitive(999)))
        val tamperedInput = HOST_POLICY_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(tamperedPayload)
        assertFalse(JcaEd25519Verify.verify(hostKey, tamperedInput, hostSigBytes))
        val changedExpiry = JsonObject(hostPayload + ("expires_at" to JsonPrimitive("2026-01-01T00:03:00Z")))
        val expiryInput = HOST_POLICY_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(changedExpiry)
        assertFalse(JcaEd25519Verify.verify(hostKey, expiryInput, hostSigBytes))

        // Tampered signature bytes fail; wrong fixed public key fails; non-strict base64url is rejected.
        val rawSig = hostSig.str("signature")
        val flipped = rawSig.substring(0, 10) + (if (rawSig[10] == 'A') 'B' else 'A') + rawSig.substring(11)
        assertTrue(JcaEd25519Verify.verify(hostKey, hostInput, decodeSignature(rawSig)))
        assertFalse(JcaEd25519Verify.verify(hostKey, hostInput, decodeSignature(flipped)))
        assertFalse(JcaEd25519Verify.verify(decodeFixedKey("hp_k1"), hostInput, hostSigBytes))
        assertNull(Base64Url.decodeStrict("$rawSig=", 64))
        assertNull(Base64Url.decodeStrict(rawSig.substring(0, 10) + "!" + rawSig.substring(11), 64))

        val ticketPayload = ticket.getValue("response").jsonObject.getValue("ticket").jsonObject.getValue("payload").jsonObject
        val ticketSig = ticket.getValue("response").jsonObject.getValue("ticket").jsonObject
            .getValue("signatures").jsonArray[0].jsonObject
        val ticketKid = ticketSig.str("kid")
        val ticketInput = DESKTOP_PASSWORD_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(ticketPayload)
        val ticketKey = decodeFixedKey(ticketKid)
        val ticketSigBytes = decodeSignature(ticketSig.str("signature"))
        assertTrue(JcaEd25519Verify.verify(ticketKey, ticketInput, ticketSigBytes))
        val wrongTicketPrefix = HOST_POLICY_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(ticketPayload)
        assertFalse(JcaEd25519Verify.verify(ticketKey, wrongTicketPrefix, ticketSigBytes))
        val changedTicketPayload = JsonObject(ticketPayload + ("challenge" to JsonPrimitive("ff".repeat(32))))
        val changedTicketInput = DESKTOP_PASSWORD_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(changedTicketPayload)
        assertFalse(JcaEd25519Verify.verify(ticketKey, changedTicketInput, ticketSigBytes))
        val changedTicketExpiry = JsonObject(ticketPayload + ("expires" to JsonPrimitive("2026-01-01T00:01:00Z")))
        val changedTicketExpiryInput = DESKTOP_PASSWORD_PREFIX.toByteArray(Charsets.UTF_8) + CanonicalJson.encodeBytes(changedTicketExpiry)
        assertFalse(JcaEd25519Verify.verify(ticketKey, changedTicketExpiryInput, ticketSigBytes))
    }

    private fun assertFixedPins(vector: JsonObject, pinsKey: String) {
        val pins = vector.getValue(pinsKey).jsonObject
        for (field in listOf("host_policy_keys", "password_ticket_keys")) {
            val array = pins[field] as? JsonArray ?: continue
            for (entry in array) {
                val key = entry.jsonObject
                val kid = key.str("kid")
                assertEquals("fixed public key for pin $kid", fixedPublicKeys[kid], key.str("public_key"))
            }
        }
    }

    private fun verifyEnvelopeSignatures(
        envelope: JsonObject,
        signingInput: ByteArray,
        vectorId: String,
    ): List<Pair<String, Boolean>> {
        val signatures = envelope.getValue("signatures").jsonArray
        assertTrue("$vectorId signatures nonempty", signatures.isNotEmpty())
        return signatures.map { element ->
            val entry = element.jsonObject
            assertEquals("$vectorId signature fields", setOf("kid", "signature"), entry.keys)
            val kid = entry.str("kid")
            val signature = entry.str("signature")
            val publicKey = fixedPublicKeys[kid]
            assertNotNull("$vectorId fixed public key for $kid", publicKey)
            val keyBytes = decodeFixedKey(kid)
            val sigBytes = decodeSignature(signature)
            kid to JcaEd25519Verify.verify(keyBytes, signingInput, sigBytes)
        }
    }

    private fun assertHostSignatureFacts(
        id: String,
        expect: JsonObject,
        results: List<Pair<String, Boolean>>,
    ) {
        val reason = expect.optString("reason")
        when (reason) {
            "signature_verification_failed" -> {
                val offending = expect.str("offending_kid")
                assertTrue("$id offending signature fails", results.any { it.first == offending && !it.second })
                assertTrue("$id other signatures verify", results.filter { it.first != offending }.all { it.second })
            }
            "duplicate_kid" -> {
                val offending = expect.str("offending_kid")
                assertTrue("$id duplicate signature entry", results.count { it.first == offending } >= 2)
                assertTrue("$id duplicate signatures verify", results.all { it.second })
            }
            "unknown_field" -> assertTrue("$id signed signatures verify", results.all { it.second })
            "no_pinned_signature" -> {
                assertEquals("$id signer", expect.str("signer_kid"), results.single().first)
                assertTrue("$id independent signature verifies", results.single().second)
            }
            else -> {
                assertTrue("$id all fixture signatures verify", results.all { it.second })
                assertAuthenticatedAndWitnesses(id, expect, results)
            }
        }
    }

    private fun assertTicketSignatureFacts(
        id: String,
        expect: JsonObject,
        results: List<Pair<String, Boolean>>,
    ) {
        val reason = expect.optString("reason")
        when (reason) {
            "signature_verification_failed" -> {
                val offending = expect.str("offending_kid")
                assertTrue("$id offending signature fails", results.any { it.first == offending && !it.second })
                assertTrue("$id other signatures verify", results.filter { it.first != offending }.all { it.second })
            }
            "duplicate_kid" -> {
                val offending = expect.str("offending_kid")
                assertTrue("$id duplicate signature entry", results.count { it.first == offending } >= 2)
                assertTrue("$id duplicate signatures verify", results.all { it.second })
            }
            else -> {
                assertTrue("$id all fixture signatures verify", results.all { it.second })
                assertAuthenticatedAndWitnesses(id, expect, results)
            }
        }
    }

    private fun assertAuthenticatedAndWitnesses(
        id: String,
        expect: JsonObject,
        results: List<Pair<String, Boolean>>,
    ) {
        for (field in listOf("authenticated_kids", "ignored_witness_kids", "ignored_unpinned_witness_kids")) {
            val array = expect[field] as? JsonArray ?: continue
            for (element in array) {
                val kid = element.jsonPrimitive.content
                assertTrue("$id $field $kid verifies", results.any { it.first == kid && it.second })
            }
        }
    }

    private fun decodeFixedKey(kid: String): ByteArray {
        val publicKey = fixedPublicKeys[kid]
        assertNotNull("fixed public key for $kid", publicKey)
        return Base64Url.decodeStrict(publicKey!!, 32)!!
    }

    private fun decodeSignature(signature: String): ByteArray =
        Base64Url.decodeStrict(signature, 64) ?: error("signature must be strict 64-byte base64url")

    private fun parseObject(text: String): JsonObject =
        Json.parseToJsonElement(text).jsonObject

    private fun JsonObject.str(key: String): String =
        getValue(key).jsonPrimitive.content

    private fun JsonObject.optString(key: String): String? =
        (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun findProjectRoot(): File {
        var current: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (current != null) {
            if (File(current, "contracts/protocol/vectors/host-policy.json").isFile) return current
            current = current.parentFile
        }
        error("contracts/protocol/vectors not found from ${System.getProperty("user.dir")}")
    }

    private companion object {
        const val HOST_POLICY_PREFIX = "OwnMesh host policy v1\n"
        const val DESKTOP_PASSWORD_PREFIX = "OwnMesh desktop password v1\n"
    }
}
