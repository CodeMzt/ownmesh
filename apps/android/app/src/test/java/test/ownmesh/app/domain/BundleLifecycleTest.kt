// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Bundle lifecycle reducer tests (docs/design/09 §5.5). */
class BundleLifecycleTest {
    private fun reduce(state: OnboardingState, vararg events: OnboardingEvent): OnboardingState =
        events.fold(state) { s, e -> BundleLifecycle.reduce(s, e) }

    private fun overlayJoinRunning(): OnboardingState = reduce(
        OnboardingState(),
        OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT),
        OnboardingEvent.JoinProfileFetched(true),
        OnboardingEvent.JoinStarted(true),
        OnboardingEvent.Polled(ProfilePhase.FINAL, egressAvailable = false),
        OnboardingEvent.FinalValidated(true, egressAvailable = false),
        OnboardingEvent.ApplyResult(true, egressAvailable = false),
    )

    @Test
    fun overlayEnrollRunsJoinThenFinalAndNeverStartsFinalDirectly() {
        var s = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.TARGET))
        assertEquals(OnboardingStage.FETCHING_JOIN, s.stage)
        assertEquals(DeviceKind.TARGET, s.kind)

        s = BundleLifecycle.reduce(s, OnboardingEvent.JoinProfileFetched(true))
        assertEquals(OnboardingStage.STARTING_JOIN, s.stage)
        s = BundleLifecycle.reduce(s, OnboardingEvent.JoinStarted(true))
        assertEquals(OnboardingStage.POLLING_FINAL, s.stage)
        assertTrue(s.joinConsumed)
        assertEquals(ProfilePhase.JOIN, s.activeProfilePhase)

        s = BundleLifecycle.reduce(s, OnboardingEvent.Polled(ProfilePhase.JOIN))
        assertEquals(OnboardingStage.POLLING_FINAL, s.stage)
        assertEquals(1, s.pollAttempts)
        assertEquals(1, s.nextPollDelaySeconds)
        s = BundleLifecycle.reduce(s, OnboardingEvent.Polled(ProfilePhase.JOIN))
        assertEquals(2, s.nextPollDelaySeconds)
        s = BundleLifecycle.reduce(s, OnboardingEvent.Polled(ProfilePhase.JOIN))
        s = BundleLifecycle.reduce(s, OnboardingEvent.Polled(ProfilePhase.JOIN))
        assertEquals(4, s.nextPollDelaySeconds)

        s = BundleLifecycle.reduce(s, OnboardingEvent.Polled(ProfilePhase.FINAL, egressAvailable = false))
        assertEquals(OnboardingStage.VALIDATING_FINAL, s.stage)
        s = BundleLifecycle.reduce(s, OnboardingEvent.FinalValidated(true, egressAvailable = false))
        assertEquals(OnboardingStage.APPLYING_FINAL, s.stage)
        s = BundleLifecycle.reduce(s, OnboardingEvent.ApplyResult(true, egressAvailable = true))
        assertEquals(OnboardingStage.RUNNING, s.stage)
        assertTrue(s.egressAvailable)
        assertFalse(s.overlayOnly)
        assertNull(s.error)
    }

    @Test
    fun finalNotObservedWithin60sKeepsPollingWithPendingActivation() {
        var s = reduce(
            OnboardingState(),
            OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT),
            OnboardingEvent.JoinProfileFetched(true),
            OnboardingEvent.JoinStarted(true),
        )
        s = reduce(s, OnboardingEvent.Tick(59), OnboardingEvent.Polled(ProfilePhase.JOIN))
        assertFalse(s.pendingActivation)
        s = reduce(s, OnboardingEvent.Tick(1))
        assertEquals(OnboardingStage.POLLING_FINAL, s.stage)
        assertTrue(s.pendingActivation)
        // Polling continues after 60 s and still accepts the final profile.
        s = reduce(s, OnboardingEvent.Polled(ProfilePhase.FINAL))
        assertEquals(OnboardingStage.VALIDATING_FINAL, s.stage)
        assertTrue(s.joinConsumed)
    }

    @Test
    fun finalWithEgressUnavailableIsAcceptedOverlayOnly() {
        val s = overlayJoinRunning()
        assertEquals(OnboardingStage.RUNNING, s.stage)
        assertTrue(s.overlayOnly)
        assertFalse(s.egressAvailable)
        assertEquals(ProfilePhase.FINAL, s.activeProfilePhase)
    }

    @Test
    fun egressActivationRefreshesAndReconnectsWithSameIdentity() {
        var s = overlayJoinRunning()
        s = BundleLifecycle.reduce(s, OnboardingEvent.RefreshResult(ok = true, egressAvailable = false, notModified = true))
        assertEquals(OnboardingStage.RUNNING, s.stage)
        assertTrue(s.overlayOnly)

        s = BundleLifecycle.reduce(s, OnboardingEvent.EgressBecameAvailable)
        assertEquals(OnboardingStage.FETCHING_FINAL, s.stage)
        s = reduce(
            s,
            OnboardingEvent.Polled(ProfilePhase.FINAL, egressAvailable = true),
            OnboardingEvent.FinalValidated(true, egressAvailable = true),
            OnboardingEvent.ApplyResult(true, egressAvailable = true),
        )
        assertEquals(OnboardingStage.RUNNING, s.stage)
        assertTrue(s.egressAvailable)
        assertFalse(s.overlayOnly)

        // Refresh notifying egress changed stages an apply without leaving RUNNING identity.
        s = BundleLifecycle.reduce(s, OnboardingEvent.RefreshResult(ok = true, egressAvailable = false))
        assertEquals(OnboardingStage.APPLYING_FINAL, s.stage)
        s = BundleLifecycle.reduce(s, OnboardingEvent.ApplyResult(true, egressAvailable = false))
        assertEquals(OnboardingStage.RUNNING, s.stage)
        assertTrue(s.overlayOnly)
    }

    @Test
    fun proxyOnlyIsSinglePhaseAndNeverPollsJoin() {
        var s = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.PROXY_ONLY))
        assertEquals(OnboardingStage.FETCHING_FINAL, s.stage)
        assertEquals(DeviceKind.PROXY_ONLY, s.kind)
        assertFalse(s.isOverlay)
        s = BundleLifecycle.reduce(s, OnboardingEvent.Polled(ProfilePhase.JOIN))
        assertEquals(OnboardingStage.FAILED, s.stage)
        assertEquals(OnboardingError.PROFILE_INVALID, s.error)

        var ok = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.REAUTH, DeviceKind.PROXY_ONLY))
        ok = reduce(
            ok,
            OnboardingEvent.Polled(ProfilePhase.FINAL, egressAvailable = false),
            OnboardingEvent.FinalValidated(true, egressAvailable = false),
            OnboardingEvent.ApplyResult(true, egressAvailable = false),
        )
        assertEquals(OnboardingStage.RUNNING, ok.stage)
        // proxy_only never uses the overlay, so overlayOnly stays false while egress is still absent.
        assertFalse(ok.overlayOnly)
        assertFalse(ok.egressAvailable)
    }

    @Test
    fun bootstrapConsumedStopsAttemptAndRequiresNewBundle() {
        val s = reduce(
            OnboardingState(),
            OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT),
            OnboardingEvent.JoinProfileFetched(true),
            OnboardingEvent.JoinStarted(true),
            OnboardingEvent.BootstrapConsumed,
        )
        assertEquals(OnboardingStage.NEEDS_NEW_BUNDLE, s.stage)
        assertTrue(s.needsNewBundle)
        assertEquals(OnboardingError.BUNDLE_CONSUMED, s.error)
        assertFalse(s.retryable)
        // Retry must not restart the consumed bundle.
        val afterRetry = reduce(s, OnboardingEvent.Retry)
        assertEquals(OnboardingStage.NEEDS_NEW_BUNDLE, afterRetry.stage)
        // A fresh bundle can start a new attempt.
        val fresh = BundleLifecycle.reduce(afterRetry, OnboardingEvent.BundleAccepted(BundlePurpose.REAUTH, DeviceKind.CLIENT))
        assertEquals(OnboardingStage.FETCHING_FINAL, fresh.stage)
    }

    @Test
    fun uniform404StopsPollingPurgesProfilesAndRequiresNewBundle() {
        val s = reduce(overlayJoinRunning(), OnboardingEvent.DeviceUnavailable)
        assertEquals(OnboardingStage.STOPPED, s.stage)
        assertTrue(s.purgeProfiles)
        assertTrue(s.needsNewBundle)
        assertFalse(s.retryable)
        assertEquals(OnboardingError.DEVICE_UNAVAILABLE, s.error)
        assertNull(s.activeProfilePhase)
        val afterRetry = reduce(s, OnboardingEvent.Retry)
        assertEquals(OnboardingStage.STOPPED, afterRetry.stage)
    }

    @Test
    fun invalidFinalStaysOnJoinProfileAndRetryPollsWithDurableToken() {
        var s = reduce(
            OnboardingState(),
            OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT),
            OnboardingEvent.JoinProfileFetched(true),
            OnboardingEvent.JoinStarted(true),
            OnboardingEvent.Polled(ProfilePhase.FINAL),
            OnboardingEvent.FinalValidated(false),
        )
        assertEquals(OnboardingStage.FAILED, s.stage)
        assertEquals(OnboardingError.PROFILE_INVALID, s.error)
        assertTrue(s.retryable)
        assertTrue(s.finalRejected)
        assertTrue(s.pendingActivation)
        assertEquals(ProfilePhase.JOIN, s.activeProfilePhase)

        s = BundleLifecycle.reduce(s, OnboardingEvent.Retry)
        assertEquals(OnboardingStage.POLLING_FINAL, s.stage)
        assertTrue(s.joinConsumed)
    }

    @Test
    fun engineUnavailableFailsHonestlyWithoutFakeConnectedState() {
        val s = reduce(
            OnboardingState(),
            OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT),
            OnboardingEvent.JoinProfileFetched(true),
            OnboardingEvent.JoinStarted(ok = false, engineUnavailable = true),
        )
        assertEquals(OnboardingStage.FAILED, s.stage)
        assertEquals(OnboardingError.VPN_ENGINE_UNAVAILABLE, s.error)
        assertFalse(s.retryable)
        assertFalse(s.isRunning)
    }

    @Test
    fun transientPollErrorsBackOffAndNetworkFailuresOnJoinAreRetryable() {
        var s = reduce(
            OnboardingState(),
            OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT),
            OnboardingEvent.JoinProfileFetched(true),
            OnboardingEvent.JoinStarted(true),
            OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true),
            OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true),
        )
        assertEquals(OnboardingStage.POLLING_FINAL, s.stage)
        assertEquals(2, s.pollAttempts)

        var fetching = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT))
        fetching = BundleLifecycle.reduce(fetching, OnboardingEvent.JoinProfileFetched(false))
        assertEquals(OnboardingStage.FAILED, fetching.stage)
        assertEquals(OnboardingError.PROFILE_INVALID, fetching.error)
        fetching = BundleLifecycle.reduce(fetching, OnboardingEvent.Retry)
        assertEquals(OnboardingStage.FETCHING_JOIN, fetching.stage)

        var reauth = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.REAUTH, DeviceKind.CLIENT))
        reauth = BundleLifecycle.reduce(reauth, OnboardingEvent.Failed(OnboardingError.NETWORK))
        assertEquals(OnboardingStage.FAILED, reauth.stage)
        reauth = BundleLifecycle.reduce(reauth, OnboardingEvent.Retry)
        assertEquals(OnboardingStage.FETCHING_FINAL, reauth.stage)
    }

    @Test
    fun cancelStopsSetupAndEnrolledReauthSkipsJoin() {
        val s = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.ENROLL, DeviceKind.CLIENT), OnboardingEvent.Cancel)
        assertEquals(OnboardingStage.STOPPED, s.stage)
        val reauth = reduce(OnboardingState(), OnboardingEvent.BundleAccepted(BundlePurpose.REAUTH, DeviceKind.TARGET))
        assertEquals(OnboardingStage.FETCHING_FINAL, reauth.stage)
        assertFalse(reauth.joinConsumed)
    }
}
