// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Fresh action classification and lifecycle rules against contracts/protocol/actions.json. */
class DeviceActionsTest {
    @Test
    fun freshClassificationMatchesContractActionsJson() {
        val actions = TestSupport.json("actions.json")["actions"]!!.jsonObject
        var checked = 0
        for ((wire, spec) in actions) {
            val action = DeviceAction.fromWire(wire)
            assertNotNull("missing DeviceAction for $wire", action)
            val auth = spec.jsonObject["auth"]!!.jsonPrimitive.content
            assertEquals("auth class for $wire", auth == "fresh", action!!.fresh)
            val bundle = spec.jsonObject["one_time_response"]?.jsonPrimitive?.content == "true" ||
                (TestSupport.json("actions.json")["one_time_bundle_actions"]?.let { it.toString().contains("\"$wire\"") } == true)
            if (bundle) assertTrue("one-time bundle hint for $wire", action.oneTimeBundle)
            checked++
        }
        assertEquals(13, checked)
        val listed = TestSupport.json("actions.json")["one_time_bundle_actions"].toString()
        assertTrue(listed.contains("enroll") && listed.contains("rotate-token"))
    }

    @Test
    fun allowedStatesFollowLifecycleTable() {
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.ENROLL, DeviceStatus.PENDING, DeviceKind.CLIENT))
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.ENROLL, DeviceStatus.PENDING, DeviceKind.PROXY_ONLY))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.ENROLL, DeviceStatus.ACTIVE, DeviceKind.CLIENT))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.ENROLL, DeviceStatus.DISABLED, DeviceKind.CLIENT))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.ENABLE, DeviceStatus.PENDING, DeviceKind.CLIENT))
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.ENABLE, DeviceStatus.DISABLED, DeviceKind.CLIENT))
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.SET_EGRESS, DeviceStatus.ACTIVE, DeviceKind.INFRASTRUCTURE))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.SET_EGRESS, DeviceStatus.ACTIVE, DeviceKind.PROXY_ONLY))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.ENROLL_TARGET, DeviceStatus.ACTIVE, DeviceKind.INFRASTRUCTURE))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.ISSUE_CERTIFICATE, DeviceStatus.ACTIVE, DeviceKind.PROXY_ONLY))
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.ISSUE_CERTIFICATE, DeviceStatus.ACTIVE, DeviceKind.TARGET))
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.ROTATE_TOKEN, DeviceStatus.DISABLED, DeviceKind.PROXY_ONLY))
        assertFalse(DeviceActionPolicy.isAvailable(DeviceAction.ROTATE_CREDENTIAL, DeviceStatus.DISABLED, DeviceKind.CLIENT))
        assertTrue(DeviceActionPolicy.isAvailable(DeviceAction.RENAME, DeviceStatus.DISABLED, DeviceKind.CLIENT))
    }

    @Test
    fun proxyOnlyEnableDoesNotNeedHeadscaleAndResetEnrollmentIsOverlayOnly() {
        assertFalse(DeviceActionPolicy.enableNeedsHeadscaleNode(DeviceKind.PROXY_ONLY))
        assertTrue(DeviceActionPolicy.enableNeedsHeadscaleNode(DeviceKind.CLIENT))
        val proxyActions = DeviceActionPolicy.availableActions(DeviceStatus.DISABLED, DeviceKind.PROXY_ONLY)
        assertTrue(proxyActions.contains(DeviceAction.ENABLE))
        assertFalse(proxyActions.contains(DeviceAction.RESET_ENROLLMENT))
        val overlayActions = DeviceActionPolicy.availableActions(DeviceStatus.DISABLED, DeviceKind.CLIENT)
        assertTrue(overlayActions.containsAll(listOf(DeviceAction.ENABLE, DeviceAction.RESET_ENROLLMENT, DeviceAction.ROTATE_TOKEN, DeviceAction.REVOKE)))
        assertTrue(DeviceActionPolicy.resetEnrollmentEligible(DeviceStatus.DISABLED, DeviceKind.CLIENT))
        assertFalse(DeviceActionPolicy.resetEnrollmentEligible(DeviceStatus.DISABLED, DeviceKind.PROXY_ONLY))
        assertFalse(DeviceActionPolicy.resetEnrollmentEligible(DeviceStatus.PENDING, DeviceKind.CLIENT))
    }

    @Test
    fun revokedIsTerminalAndPendingHasNoDisableOrEnable() {
        for (kind in DeviceKind.entries) {
            assertTrue(DeviceActionPolicy.availableActions(DeviceStatus.REVOKED, kind).isEmpty())
        }
        val pending = DeviceActionPolicy.availableActions(DeviceStatus.PENDING, DeviceKind.CLIENT)
        assertEquals(setOf(DeviceAction.ENROLL, DeviceAction.RECHECK, DeviceAction.RENAME, DeviceAction.REVOKE), pending.toSet())
        val active = DeviceActionPolicy.availableActions(DeviceStatus.ACTIVE, DeviceKind.CLIENT)
        assertTrue(active.containsAll(listOf(DeviceAction.DISABLE, DeviceAction.ROTATE_TOKEN, DeviceAction.ROTATE_CREDENTIAL, DeviceAction.ENROLL_TARGET, DeviceAction.ROTATE_HOST_KEY)))
        assertFalse(active.contains(DeviceAction.ENROLL))
        assertFalse(active.contains(DeviceAction.ENABLE))
        assertFalse(active.contains(DeviceAction.RESET_ENROLLMENT))
    }

    @Test
    fun enableInvalidNodeOffersResetEnrollmentNeverEnroll() {
        val recovery = EnableRecovery.fromProblem("device_state_invalid", "reset-enrollment", DeviceKind.CLIENT)
        assertTrue(recovery.resetEnrollmentRequired)
        assertEquals("reset-enrollment", recovery.recovery)
        assertEquals(DeviceAction.RESET_ENROLLMENT, recovery.offeredAction)
        assertFalse(recovery.offeredAction == DeviceAction.ENROLL)

        val proxy = EnableRecovery.fromProblem("device_state_invalid", null, DeviceKind.PROXY_ONLY)
        assertFalse(proxy.resetEnrollmentRequired)
        assertNull(proxy.offeredAction)
        val other = EnableRecovery.fromProblem("device_state_invalid", "reset-enrollment", DeviceKind.CLIENT)
        assertEquals(DeviceAction.RESET_ENROLLMENT, other.offeredAction)
        val unrelated = EnableRecovery.fromProblem("precondition_failed", null, DeviceKind.CLIENT)
        assertFalse(unrelated.resetEnrollmentRequired)
    }

    @Test
    fun rotateTokenReturnsReauthBundleWhileRotateCredentialIsMetadataOnly() {
        val tokenOutcome = DeviceActionOutcome(ok = true, bundle = BundleEnvelope(locator = "ownmesh://join/v1?s=…", fingerprint = "a".repeat(64), purpose = BundlePurpose.REAUTH, expires = null))
        val tokenHint = DeviceActionPolicy.postActionHint(DeviceAction.ROTATE_TOKEN, tokenOutcome)
        assertEquals(PostActionHint.ShowReauthBundle("ownmesh://join/v1?s=…"), tokenHint)

        val enrollHint = DeviceActionPolicy.postActionHint(
            DeviceAction.ENROLL,
            DeviceActionOutcome(ok = true, bundle = BundleEnvelope(locator = "ownmesh://join/v1?s=enroll", fingerprint = null, purpose = BundlePurpose.ENROLL, expires = null)),
        )
        assertEquals(PostActionHint.ShowEnrollBundle("ownmesh://join/v1?s=enroll"), enrollHint)

        // rotate-credential never returns a bundle/token: metadata only.
        val credentialOutcome = DeviceActionOutcome(ok = true, credential = CredentialRotation(credentialEpoch = 4, subscriptionRev = 17))
        assertEquals(PostActionHint.CredentialMetadataOnly(4, 17), DeviceActionPolicy.postActionHint(DeviceAction.ROTATE_CREDENTIAL, credentialOutcome))
        assertNull(credentialOutcome.bundle)

        assertEquals(PostActionHint.ImportReauthBundle, DeviceActionPolicy.postActionHint(DeviceAction.ENABLE, DeviceActionOutcome(ok = true)))
        assertEquals(PostActionHint.EnrollFromPending, DeviceActionPolicy.postActionHint(DeviceAction.RESET_ENROLLMENT, DeviceActionOutcome(ok = true)))
        assertEquals(PostActionHint.Plain(DeviceAction.DISABLE), DeviceActionPolicy.postActionHint(DeviceAction.DISABLE, DeviceActionOutcome(ok = true)))
        // After reset-enrollment the device is pending: only enroll (not enable) is available.
        val pending = DeviceActionPolicy.availableActions(DeviceStatus.PENDING, DeviceKind.CLIENT)
        assertTrue(pending.contains(DeviceAction.ENROLL))
        assertFalse(pending.contains(DeviceAction.ENABLE))
    }

    @Test
    fun idempotencyKeysMatchContractFormat() {
        val key = Ids.idempotencyKey()
        assertTrue(Ids.isIdempotencyKey(key))
        assertTrue(key.length in 8..128)
        assertFalse(Ids.isIdempotencyKey("short"))
        assertFalse(Ids.isIdempotencyKey("bad key with spaces"))
        assertTrue(Ids.idempotencyKey() != Ids.idempotencyKey())
    }
}
