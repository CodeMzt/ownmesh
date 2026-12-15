// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Pure refresh/race rules for active Android remote sessions (docs/design/09 §1.3, §2.3). */
class RemoteSessionRefreshTest {
    private val controlGrant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true)
    private val viewGrant = AccessGrant(RemoteAccess.VIEW, FilesAccess.READ)

    private fun target(
        id: String = "t1",
        name: String = "target",
        addresses: List<String> = listOf("100.64.0.9"),
        transport: String = "linux-ssh",
        fingerprint: String = "SHA256:" + "A".repeat(43) + "=",
        certRevision: Long = 3L,
        certId: String = "a".repeat(32),
        grant: AccessGrant = controlGrant,
    ): TrustedTarget = TrustedTarget(
        targetId = id,
        name = name,
        addresses = addresses,
        transport = transport,
        sshHostFingerprint = fingerprint,
        certificateRevision = certRevision,
        certificateId = certId,
        certificateNotBefore = Instant.parse("2026-01-01T00:00:00Z"),
        certificateNotAfter = Instant.parse("2026-06-30T00:00:00Z"),
        certificateKid = "ta_k0",
        grant = grant,
    )

    private fun state(
        vararg targets: TrustedTarget,
        revoked: Set<String> = emptySet(),
    ): InventoryTrustState = InventoryTrustState(
        subjectDeviceId = "dev_phone_a",
        targets = targets.associateBy { it.targetId },
        revokedTargetIds = revoked,
    )

    private fun connected(
        grant: AccessGrant = controlGrant,
        ownership: InputOwnership = InputOwnership.VIEW_ONLY,
    ): RemoteSessionState = RemoteSessionState(
        stage = RemoteStage.CONNECTED,
        targetId = "t1",
        targetName = "target",
        grant = grant,
        ownership = ownership,
        nativeAvailable = true,
        clipboardGranted = grant.effectiveClipboard,
    )

    @Test
    fun expiryRefreshAndUnrelatedTargetChangesKeepCurrentRemote() {
        val active = target()
        val other = target(id = "t2", name = "other")
        val prior = state(active, other)

        // Expiry-only refresh: active binding identical; another target removed/revoked.
        val otherRemoved = state(active, revoked = setOf("t2"))
        val keepExpiry = RemoteSessionRefresh.decide(prior, otherRemoved, "t1", RemoteStage.CONNECTED)
        assertEquals(RemoteRefreshAction.KEEP, keepExpiry.action)
        assertEquals(RemoteRefreshReason.NONE, keepExpiry.reason)
        assertEquals("t1", keepExpiry.binding?.targetId)
        assertEquals(connected(), RemoteSessionRefresh.apply(connected(), keepExpiry))

        // Unrelated target grant/address/certificate change does not touch the active target.
        val otherChanged = state(
            active,
            other.copy(
                grant = viewGrant,
                addresses = listOf("100.64.0.99"),
                certificateRevision = 9,
                certificateId = "b".repeat(32),
            ),
        )
        val keepOther = RemoteSessionRefresh.decide(prior, otherChanged, "t1", RemoteStage.CONNECTED)
        assertEquals(RemoteRefreshAction.KEEP, keepOther.action)
        assertEquals(RemoteRefreshReason.NONE, keepOther.reason)

        // Display name is untrusted presentation data and never ends the session.
        val renamed = state(active.copy(name = "renamed"), other)
        assertEquals(
            RemoteRefreshAction.KEEP,
            RemoteSessionRefresh.decide(prior, renamed, "t1", RemoteStage.CONNECTED).action,
        )
    }

    @Test
    fun activeTargetBindingChangesEndAndReleaseSessionState() {
        val active = target()
        val prior = state(active, target(id = "t2"))
        val changes = listOf(
            active.copy(addresses = listOf("100.64.0.10")),
            active.copy(transport = "exchange"),
            active.copy(sshHostFingerprint = "SHA256:" + "B".repeat(43) + "="),
            active.copy(certificateRevision = 4),
            active.copy(certificateId = "c".repeat(32)),
        )
        for (changed in changes) {
            val decision = RemoteSessionRefresh.decide(prior, state(changed, target(id = "t2")), "t1", RemoteStage.CONNECTED)
            assertEquals(RemoteRefreshAction.END, decision.action)
            assertEquals(RemoteRefreshReason.BINDING_CHANGED, decision.reason)
            val applied = RemoteSessionRefresh.apply(connected(ownership = InputOwnership.CONTROLLING), decision)
            assertEquals(RemoteStage.ENDED, applied.stage)
            assertEquals(RemoteError.GRANT_CHANGED, applied.error)
            assertEquals(InputOwnership.VIEW_ONLY, applied.ownership)
        }
    }

    @Test
    fun activeTargetDisappearanceOrRevocationEndsAndNeverLeavesConnectedUi() {
        val active = target()
        val prior = state(active)

        val gone = RemoteSessionRefresh.decide(prior, state(), "t1", RemoteStage.CONNECTED)
        assertEquals(RemoteRefreshAction.END, gone.action)
        assertEquals(RemoteRefreshReason.TARGET_GONE, gone.reason)
        val goneState = RemoteSessionRefresh.apply(connected(), gone)
        assertEquals(RemoteStage.ENDED, goneState.stage)
        assertEquals(RemoteError.GRANT_CHANGED, goneState.error)

        // Revocation takes precedence even if a stale payload still carries the target.
        val revoked = RemoteSessionRefresh.decide(
            prior,
            state(active, revoked = setOf("t1")),
            "t1",
            RemoteStage.CONNECTED,
        )
        assertEquals(RemoteRefreshAction.END, revoked.action)
        assertEquals(RemoteRefreshReason.TARGET_REVOKED, revoked.reason)

        // Missing verified prior binding fails closed for an active target.
        val noPrior = RemoteSessionRefresh.decide(state(), state(active), "t1", RemoteStage.CONNECTED)
        assertEquals(RemoteRefreshAction.END, noPrior.action)
        assertEquals(RemoteRefreshReason.TARGET_GONE, noPrior.reason)
    }

    @Test
    fun activePermissionChangesDowngradeOrEndThroughExistingRemoteModel() {
        val prior = state(target())

        val downgraded = RemoteSessionRefresh.decide(
            prior,
            state(target(grant = viewGrant)),
            "t1",
            RemoteStage.CONNECTED,
        )
        assertEquals(RemoteRefreshAction.DOWNGRADE, downgraded.action)
        assertEquals(RemoteRefreshReason.GRANT_CHANGED, downgraded.reason)
        val controlling = connected(ownership = InputOwnership.CONTROLLING)
        val downgradedState = RemoteSessionRefresh.apply(controlling, downgraded)
        assertEquals(RemoteStage.CONNECTED, downgradedState.stage)
        assertEquals(InputOwnership.VIEW_ONLY, downgradedState.ownership)
        assertEquals(viewGrant, downgradedState.grant)
        assertFalse(downgradedState.clipboardGranted)

        val clipboardOff = RemoteSessionRefresh.decide(
            prior,
            state(target(grant = controlGrant.copy(clipboard = false))),
            "t1",
            RemoteStage.CONNECTED,
        )
        assertEquals(RemoteRefreshAction.DOWNGRADE, clipboardOff.action)
        val clipboardState = RemoteSessionRefresh.apply(controlling, clipboardOff)
        assertEquals(RemoteStage.CONNECTED, clipboardState.stage)
        assertFalse(clipboardState.clipboardGranted)

        val denied = RemoteSessionRefresh.decide(
            prior,
            state(target(grant = AccessGrant.DENY_ALL)),
            "t1",
            RemoteStage.CONNECTED,
        )
        assertEquals(RemoteRefreshAction.END, denied.action)
        assertEquals(RemoteRefreshReason.GRANT_CHANGED, denied.reason)
        val ended = RemoteSessionRefresh.apply(controlling, denied)
        assertEquals(RemoteStage.ENDED, ended.stage)
        assertEquals(RemoteError.GRANT_CHANGED, ended.error)
        assertEquals(InputOwnership.VIEW_ONLY, ended.ownership)
    }

    @Test
    fun inactiveRemoteStagesAreNotTouchedByInventoryRefresh() {
        val prior = state(target())
        val next = state()
        assertEquals(
            RemoteRefreshAction.KEEP,
            RemoteSessionRefresh.decide(prior, next, "t1", RemoteStage.IDLE).action,
        )
        assertEquals(
            RemoteRefreshAction.KEEP,
            RemoteSessionRefresh.decide(prior, next, "t1", RemoteStage.ENDED).action,
        )
        assertEquals(
            RemoteRefreshAction.KEEP,
            RemoteSessionRefresh.decide(prior, next, null, RemoteStage.CONNECTED).action,
        )
    }

    @Test
    fun bindingConversionPreservesAllVerifiedFields() {
        val verified = target(
            id = "t9", name = "work", addresses = listOf("100.64.0.10", "fd7a:115c:a1e0::10"),
            transport = "exchange", certRevision = 7, certId = "d".repeat(32), grant = viewGrant,
        )
        val binding = RemoteSessionRefresh.bindingOf(verified)
        assertEquals(verified.targetId, binding.targetId)
        assertEquals(verified.name, binding.name)
        assertEquals(verified.addresses, binding.addresses)
        assertEquals(verified.transport, binding.transport)
        assertEquals(verified.sshHostFingerprint, binding.sshHostFingerprint)
        assertEquals(verified.certificateRevision, binding.certificateRevision)
        assertEquals(verified.certificateId, binding.certificateId)
        assertEquals(verified.grant, binding.grant)
        assertEquals(binding, RemoteSessionRefresh.bindingOf(state(verified), "t9"))
        assertNull(RemoteSessionRefresh.bindingOf(state(verified), "missing"))
    }

    @Test
    fun oldSessionResponsesAndEventsAreFencedFromNewSession() {
        val fence = RemoteSessionFence()
        val oldToken = fence.begin()
        assertTrue(fence.isCurrent(oldToken))
        val newToken = fence.begin()
        assertFalse(fence.isCurrent(oldToken))
        assertTrue(fence.isCurrent(newToken))
        fence.invalidate()
        assertFalse(fence.isCurrent(newToken))
        assertFalse(fence.isCurrent(oldToken))
        val latest = fence.begin()
        assertTrue(fence.isCurrent(latest))
        assertFalse(fence.isCurrent(oldToken))
    }
}
