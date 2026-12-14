// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Consumes contracts/protocol/vectors/bootstrap.json locators (3 valid + 22 invalid). */
class LocatorTest {
    private val doc = TestSupport.json("bootstrap.json")

    @Test
    fun validLocatorVectorsParseAndRebuildCanonically() {
        val valid = doc["locators"]!!.jsonObject["valid"]!!.jsonArray
        assertEquals(3, valid.size)
        for (entry in valid) {
            val e = entry.jsonObject
            val id = e["id"]!!.jsonPrimitive.content
            val locator = e["locator"]!!.jsonPrimitive.content
            val expect = e["expect"]!!.jsonObject
            val result = Locator.parse(locator)
            assertTrue("$id should be valid", result is LocatorParseResult.Valid)
            result as LocatorParseResult.Valid
            assertEquals(id, expect["s"]!!.jsonPrimitive.content, result.locator.portalOrigin)
            assertEquals(id, expect["b"]!!.jsonPrimitive.content, result.locator.bootstrapId)
            assertEquals(id, expect["f"]!!.jsonPrimitive.content, result.locator.fingerprint)
            assertEquals(id, expect["bytes"]!!.jsonPrimitive.int, locator.length)
            assertEquals(id, locator, Locator.build(result.locator.portalOrigin, result.locator.bootstrapId, result.locator.fingerprint))
        }
    }

    @Test
    fun invalidLocatorVectorsReturnContractErrorCodes() {
        val invalid = doc["locators"]!!.jsonObject["invalid"]!!.jsonArray
        assertEquals(22, invalid.size)
        for (entry in invalid) {
            val e = entry.jsonObject
            val id = e["id"]!!.jsonPrimitive.content
            val locator = e["locator"]!!.jsonPrimitive.content
            val expected = e["expect"]!!.jsonObject["error"]!!.jsonPrimitive.content
            val result = Locator.parse(locator)
            assertTrue("$id should be invalid", result is LocatorParseResult.Invalid)
            result as LocatorParseResult.Invalid
            assertEquals(id, expected, result.error.code)
        }
    }

    @Test
    fun fingerprintSummaryMatchesVectorAndFullFingerprintStaysCopyable() {
        val vectors = doc["vectors"]!!.jsonArray
        for (entry in vectors) {
            val v = entry.jsonObject
            val fingerprint = v["fingerprint"]!!.jsonPrimitive.content
            val locator = Locator.parse(v["locator"]!!.jsonPrimitive.content) as LocatorParseResult.Valid
            assertEquals(v["fingerprint_display"]!!.jsonPrimitive.content, locator.locator.fingerprintSummary)
            assertEquals(64, locator.locator.fingerprint.length)
            assertEquals(8, locator.locator.fingerprintSummary.split('-').size)
        }
    }

    @Test
    fun portalHostIsShownWithoutSchemeOrPath() {
        val locator = (Locator.parse("ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test%3A8443&b=3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e&f=a00af0b821b17540f97ca7bbc49096e499e276a1c50b8386f9385ca3fdcbd703") as LocatorParseResult.Valid).locator
        assertEquals("mesh.example.test", locator.portalHost)
        assertEquals("https://mesh.example.test:8443", locator.portalOrigin)
    }

    @Test
    fun developmentLoopbackHttpIsTheOnlyCleartextOrigin() {
        assertNull(Locator.validatePortalOrigin("http://127.0.0.1:8080"))
        assertNull(Locator.validatePortalOrigin("http://localhost:8080"))
        assertNull(Locator.validatePortalOrigin("http://[::1]:8080"))
        assertEquals(LocatorError.NON_HTTPS_ORIGIN, Locator.validatePortalOrigin("http://mesh.example.test"))
        assertTrue(Locator.isLoopbackOrigin("http://127.0.0.1:8080"))
        assertFalse(Locator.isLoopbackOrigin("https://mesh.example.test"))
    }

    @Test
    fun buildRejectsNonCanonicalInputs() {
        assertNull(Locator.build("https://mesh.example.test/", "3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e", "a".repeat(64)))
        assertNull(Locator.build("https://mesh.example.test", "3F9C2A7E5B1D4C6F8A0E2B4D6F8A1C3E", "a".repeat(64)))
        assertNull(Locator.build("https://mesh.example.test", "3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e", "a".repeat(63)))
        assertNotNull(Locator.build("https://mesh.example.test", "3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e", "a".repeat(64)))
    }

    @Test
    fun onboardingFormRequiresExplicitFetchConfirmationAndNeverFetchesOnInput() {
        val locator = (doc["vectors"]!!.jsonArray[0].jsonObject["locator"]!!.jsonPrimitive.content)
        val form = OnboardingForm.input(locator)
        assertEquals(OnboardingForm.Stage.REVIEW_LOCATOR, form.stage)
        assertNotNull(form.locator)
        assertFalse("no fetch before explicit confirmation", form.awaitingFetch)
        assertFalse("cannot store before the bundle is verified", form.canStore)

        val confirmed = form.copy(fetchConfirmed = true)
        assertTrue(confirmed.awaitingFetch)

        val invalid = OnboardingForm.input("ownmesh://join/v1?b=eyJ2IjoxfQ")
        assertEquals(OnboardingForm.Stage.INPUT, invalid.stage)
        assertNull(invalid.locator)
        assertEquals("bootstrap_invalid", invalid.errorKey)
        assertEquals(LocatorError.WRONG_PARAM_ORDER, invalid.locatorError)
        assertFalse(invalid.awaitingFetch)
    }

    @Test
    fun httpLoopbackLocatorIsAcceptedOnlyAsDevelopmentException() {
        val good = Locator.parse("ownmesh://join/v1?s=http%3A%2F%2F127.0.0.1%3A8080&b=3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e&f=${"a".repeat(64)}")
        assertTrue(good is LocatorParseResult.Valid)
        val bad = Locator.parse("ownmesh://join/v1?s=http%3A%2F%2F192.168.1.5%3A8080&b=3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e&f=${"a".repeat(64)}")
        assertEquals(LocatorError.NON_HTTPS_ORIGIN, (bad as LocatorParseResult.Invalid).error)
    }

    @Suppress("unused")
    private fun unusedJsonObjectType(obj: JsonObject) = obj
}
