// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/** Consumes contracts/protocol/vectors/bootstrap.json bundle vectors and negative cases. */
class BundleTest {
    private val doc = TestSupport.json("bootstrap.json")
    private val now = Instant.parse("2026-01-01T00:01:00Z")

    private data class Vector(
        val id: String,
        val canonical: String,
        val fingerprint: String,
        val display: String,
        val signingInputSha256: String,
        val bundleSha256: String,
        val bytes: Int,
        val locator: String,
        val binding: BundleBinding,
    )

    private fun vectors(): List<Vector> = doc["vectors"]!!.jsonArray.map { el ->
        val v = el.jsonObject
        val loc = Locator.parse(v["locator"]!!.jsonPrimitive.content) as LocatorParseResult.Valid
        Vector(
            id = v["id"]!!.jsonPrimitive.content,
            canonical = v["canonical_signed_bundle"]!!.jsonPrimitive.content,
            fingerprint = v["fingerprint"]!!.jsonPrimitive.content,
            display = v["fingerprint_display"]!!.jsonPrimitive.content,
            signingInputSha256 = v["signing_input_sha256_hex"]!!.jsonPrimitive.content,
            bundleSha256 = v["canonical_signed_bundle_sha256"]!!.jsonPrimitive.content,
            bytes = v["canonical_signed_bundle_bytes"]!!.jsonPrimitive.int,
            locator = v["locator"]!!.jsonPrimitive.content,
            binding = BundleBinding.from(loc.locator),
        )
    }

    @Test
    fun vectorsVerifyCanonicalBytesSignatureAndFingerprint() {
        val list = vectors()
        assertEquals(2, list.size)
        for (v in list) {
            val result = BundleVerifier.verify(v.canonical, v.binding, now, JcaEd25519Verify)
            assertTrue("${v.id}: $result", result is BundleVerification.Verified)
            val bundle = (result as BundleVerification.Verified).bundle
            assertEquals(v.id, v.fingerprint, bundle.fingerprint)
            assertEquals(v.id, v.display, Locator.fingerprintSummary(bundle.fingerprint))
            assertArrayEquals(v.id, v.canonical.toByteArray(Charsets.UTF_8), bundle.canonicalSignedBytes)
            assertEquals(v.id, v.bytes, bundle.canonicalSignedBytes.size)
            assertEquals(v.id, v.bundleSha256, Hex.sha256Hex(bundle.canonicalSignedBytes))
            assertEquals(v.id, v.signingInputSha256, Hex.sha256Hex(bundle.signingInputBytes))
            assertEquals(v.id, v.canonical, String(bundle.canonicalSignedBytes, Charsets.UTF_8))
            assertEquals(v.id, v.canonical, CanonicalJson.encode(StrictJson.parse(v.canonical)))
            assertTrue(bundle.eligibleSignerKids.contains("ta_k0"))
            assertTrue(bundle.expires.isAfter(bundle.issuedAt))
        }
    }

    @Test
    fun vectorPurposeAndConditionalFieldsAreEnforced() {
        val list = vectors()
        val enroll = (BundleVerifier.verify(list[0].canonical, list[0].binding, now) as BundleVerification.Verified).bundle
        assertEquals(BundlePurpose.ENROLL, enroll.purpose)
        assertEquals(DeviceKind.TARGET, enroll.device.kind)
        assertEquals("https://hs.example.test", enroll.headscaleUrl)
        assertEquals("hskey-auth-example-test-only-0001", enroll.membershipKey)
        assertEquals(listOf("ta_k0", "ta_k1"), enroll.authorityKeys.map { it.kid })
        assertEquals(KeyStatus.NEXT, enroll.authorityKeys.first { it.kid == "ta_k1" }.status)
        assertEquals("https://admin.example.test", enroll.origin)
        assertEquals("https://mesh.example.test", enroll.portalOrigin)
        assertEquals("https://internal.example.test", enroll.internalOrigin)
        assertEquals(2, enroll.dnsRules.size)

        val reauth = (BundleVerifier.verify(list[1].canonical, list[1].binding, now) as BundleVerification.Verified).bundle
        assertEquals(BundlePurpose.REAUTH, reauth.purpose)
        assertEquals(DeviceKind.PROXY_ONLY, reauth.device.kind)
        assertNull(reauth.headscaleUrl)
        assertNull(reauth.membershipKey)
        assertTrue(reauth.dnsRules.isEmpty())
        assertFalse(reauth.isOverlay)
    }

    @Test
    fun locatorBindingMismatchesFailClosed() {
        val v = vectors()[0]
        val wrongOrigin = v.binding.copy(portalOrigin = "https://other.example.test")
        assertEquals(BundleVerification.Rejected("bundle_binding_mismatch"), BundleVerifier.verify(v.canonical, wrongOrigin, now))
        val wrongId = v.binding.copy(bootstrapId = "0".repeat(32))
        assertEquals(BundleVerification.Rejected("bundle_binding_mismatch"), BundleVerifier.verify(v.canonical, wrongId, now))
        val wrongFingerprint = v.binding.copy(fingerprint = "0".repeat(64))
        assertEquals(BundleVerification.Rejected("bundle_fingerprint_mismatch"), BundleVerifier.verify(v.canonical, wrongFingerprint, now))
        // Manual JSON import has no locator binding and verifies on its own signature/fingerprint.
        assertTrue(BundleVerifier.verify(v.canonical, null, now) is BundleVerification.Verified)
    }

    @Test
    fun tamperedContentAndSignatureAreRejected() {
        val v = vectors()[0]
        val tamperedSignature = v.canonical.replace(
            Regex("\"signature\":\"[A-Za-z0-9_-]{86}\""),
            "\"signature\":\"" + "A".repeat(86) + "\"",
        )
        assertEquals(BundleVerification.Rejected("bundle_signature_invalid"), BundleVerifier.verify(tamperedSignature, null, now))

        val tamperedPortal = v.canonical.replace("https://mesh.example.test", "https://evil.example.test")
        val result = BundleVerifier.verify(tamperedPortal, v.binding, now)
        assertTrue(result is BundleVerification.Rejected)
    }

    @Test
    fun signatureByNextOrUnknownKeyDoesNotAuthenticate() {
        // The vector bundle is signed by ta_k0 (active). Removing ta_k0 leaves only the next key.
        val v = vectors()[0]
        val stripped = v.canonical.replace(
            Regex("\"kid\":\"ta_k0\",\"not_after\":\"2027-01-01T00:00:00Z\",\"not_before\":\"2025-01-01T00:00:00Z\",\"public_key\":\"[A-Za-z0-9_-]{43}\",\"purpose\":\"target-authority\",\"status\":\"active\""),
            "\"kid\":\"ta_k0\",\"not_after\":\"2027-01-01T00:00:00Z\",\"not_before\":\"2025-01-01T00:00:00Z\",\"public_key\":\"XJxt8mHJy4QEdXdqrvzZRLQFMo-rKPmzqV70BJDT3oQ\",\"purpose\":\"target-authority\",\"status\":\"next\"",
        )
        assertEquals(BundleVerification.Rejected("bundle_no_eligible_signer"), BundleVerifier.verify(stripped, null, now))
    }

    @Test
    fun unsupportedVerifierFailsClosed() {
        val v = vectors()[0]
        val unavailable = Ed25519Verify { _, _, _ -> throw SignatureVerifierUnavailable() }
        assertEquals(BundleVerification.Rejected("bundle_signature_verifier_unavailable"), BundleVerifier.verify(v.canonical, v.binding, now, unavailable))
        val rejecting = Ed25519Verify { _, _, _ -> false }
        assertEquals(BundleVerification.Rejected("bundle_signature_invalid"), BundleVerifier.verify(v.canonical, v.binding, now, rejecting))
    }

    @Test
    fun expiryAndLifetimeRulesUseInjectedClock() {
        val v = vectors()[0]
        // issued 2026-01-01T00:00:00Z, expires 00:15:00Z
        assertEquals(BundleVerification.Rejected("bundle_expired"), BundleVerifier.verify(v.canonical, null, Instant.parse("2026-01-01T00:15:00Z")))
        assertEquals(BundleVerification.Rejected("bundle_expired"), BundleVerifier.verify(v.canonical, null, Instant.parse("2026-01-01T01:00:00Z")))
        val tooEarly = BundleVerifier.verify(v.canonical, null, Instant.parse("2025-12-31T23:50:00Z"))
        assertEquals(BundleVerification.Rejected("bundle_issued_in_future"), tooEarly)
        val okNow = BundleVerifier.verify(v.canonical, null, Instant.parse("2026-01-01T00:00:00Z"))
        assertTrue(okNow is BundleVerification.Verified)

        val longLifetime = v.canonical.replace("2026-01-01T00:15:00Z", "2026-01-01T01:15:00Z")
        assertEquals(BundleVerification.Rejected("bundle_lifetime_invalid"), BundleVerifier.verify(longLifetime, null, now))
    }

    @Test
    fun sizeCapAndStrictJsonShapeAreEnforced() {
        val v = vectors()[0]
        assertEquals(BundleVerification.Rejected("bundle_too_large"), BundleVerifier.verify(v.canonical + " ".repeat(8192), null, now))
        val unknown = v.canonical.dropLast(1) + ",\"extra\":1}"
        assertEquals(BundleVerification.Rejected("bundle_unknown_field"), BundleVerifier.verify(unknown, null, now))
        val duplicate = v.canonical.replaceFirst("{\"authority_keys\":", "{\"v\":1,\"authority_keys\":")
        assertEquals(BundleVerification.Rejected("bundle_json_invalid"), BundleVerifier.verify(duplicate, null, now))
        val float = v.canonical.replaceFirst("\"v\":1", "\"v\":1.0")
        assertEquals(BundleVerification.Rejected("bundle_json_invalid"), BundleVerifier.verify(float, null, now))
        assertNotNull(String(v.canonical.toByteArray(), Charsets.UTF_8))
    }

    @Test
    fun strictJsonCanonicalizationSortsKeysAndRejectsUnsafeNumbers() {
        val parsed = StrictJson.parse("{\"b\":1,\"a\":[true,null,\"x\\n\\u00e9\"]}")
        assertEquals("{\"a\":[true,null,\"x\\n\u00e9\"],\"b\":1}", CanonicalJson.encode(parsed))
        val duplicate = runCatching { StrictJson.parse("{\"a\":1,\"a\":2}") }.exceptionOrNull() as StrictJsonException
        assertEquals("duplicate_key", duplicate.code)
        val unsafe = runCatching { StrictJson.parse("{\"a\":9007199254740992}") }.exceptionOrNull() as StrictJsonException
        assertEquals("integer_out_of_safe_range", unsafe.code)
        val loneSurrogate = runCatching { StrictJson.parse("{\"a\":\"\\ud800\"}") }.exceptionOrNull() as StrictJsonException
        assertEquals("lone_surrogate", loneSurrogate.code)
    }

    @Test
    fun onboardingFormStageAfterVerificationRequiresReviewBeforeStore() {
        val v = vectors()[0]
        val verified = BundleVerifier.verify(v.canonical, v.binding, now) as BundleVerification.Verified
        val form = OnboardingForm.input(v.locator).copy(
            fetchConfirmed = true,
            stage = OnboardingForm.Stage.REVIEW_BUNDLE,
        )
        assertTrue(form.canStore)
        assertEquals(verified.bundle.bootstrapId, form.locator!!.bootstrapId)
        assertEquals(verified.bundle.fingerprint, form.locator!!.fingerprint)
    }
}
