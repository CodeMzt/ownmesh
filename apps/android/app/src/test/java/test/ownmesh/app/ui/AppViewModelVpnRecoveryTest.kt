// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import kotlinx.coroutines.test.UnconfinedTestDispatcher
import android.app.Application
import androidx.lifecycle.viewModelScope
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.job
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import test.ownmesh.app.AppContainerBindings
import test.ownmesh.app.RemoteOnlyContainer
import test.ownmesh.app.data.api.PortalFetcher
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.store.FetchPurpose
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.ProfileRepository
import test.ownmesh.app.data.store.RecordMapper
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.domain.BundleBinding
import test.ownmesh.app.domain.BundleLifecycle
import test.ownmesh.app.domain.BundleVerification
import test.ownmesh.app.domain.BundleVerifier
import test.ownmesh.app.domain.Locator
import test.ownmesh.app.domain.LocatorParseResult
import test.ownmesh.app.domain.OnboardingError
import test.ownmesh.app.domain.OnboardingEvent
import test.ownmesh.app.domain.OnboardingStage
import test.ownmesh.app.domain.OnboardingState
import test.ownmesh.app.domain.mobileProfileFixture
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.ui.screens.HomeNetwork
import test.ownmesh.app.ui.screens.homeNetwork
import test.ownmesh.app.vpn.VpnController
import test.ownmesh.app.vpn.VpnSnapshot
import test.ownmesh.app.vpn.VpnUiState
import test.ownmesh.app.vpn.reusedFinal
import test.ownmesh.app.vpn.tunnelKey

@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModelVpnRecoveryTest {
    @Before fun setUp() { Dispatchers.setMain(Dispatchers.Unconfined) }
    @After fun tearDown() { Dispatchers.resetMain() }

    private val slot = StoredProfileSlot("final", 1, egressAvailable = false, overlayOnly = true,
        tunAddresses = emptyList(), routes = emptyList(), dnsServers = emptyList(), mtu = 1280,
        stateDirectory = null, rawJson = "{}", storedAtMs = 0)
    private val saved = OnboardingRecord(
        purpose = "reauth", deviceId = "phone", deviceName = "Phone", deviceKind = "client",
        instanceId = "demo", origin = "", portalOrigin = "", internalOrigin = "", subscriptionUrl = "",
        token = "", authorityKeys = emptyList(), fingerprint = "", issuedAt = "", expires = "",
        bundleConsumed = true, candidate = slot, revision = 11,
    )
    private val vpn = object : VpnController {
        override val snapshot = MutableStateFlow(VpnSnapshot.idle())
        override val binding = MutableStateFlow(true)
        var starts = 0
        var manual = true
        var refreshes = 0
        var response: () -> SubscriptionFetchOutcome = { SubscriptionFetchOutcome.NotModified }
        val switches = mutableListOf<Boolean>()
        override fun uiState(nowMs: Long) = VpnUiState(snapshot.value, binding.value, nowMs)
        override suspend fun refreshSnapshot() = Unit
        override suspend fun connect(userInitiated: Boolean): Boolean {
            assertEquals(manual, userInitiated)
            starts++
            return true
        }
        override suspend fun disconnect() = Unit
        override suspend fun setExit(enabled: Boolean, revision: Long): Boolean {
            switches += enabled
            snapshot.value = snapshot.value.copy(overlayOnly = !enabled, profileRevision = revision)
            return true
        }
        override suspend fun fetchSubscriptionProtected(record: OnboardingRecord, purpose: FetchPurpose): SubscriptionFetchOutcome {
            check(purpose == FetchPurpose.REFRESH) { "Resuming a saved candidate must not redeem the bundle again" }
            refreshes++
            return response()
        }
        override fun close() = Unit
    }
    private val container = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
        override var record: OnboardingRecord? = saved
        override val vpnController = vpn
        override fun profileMailboxRevoked(record: OnboardingRecord) = false
        override val profileRepository = object : ProfileRepository {
            override fun load() = record
            override fun save(record: OnboardingRecord) = Unit
            override fun clear() = Unit
        }
    }
    private fun viewModel() = OwnMeshViewModel(Application(), container, false, { error("no remote") }, false)
    private fun active(phase: String = "final") = VpnSnapshot(state = VpnSnapshot.CONNECTED,
        reason = "candidate_active", phase = phase, profileRevision = saved.revision,
        updatedAtMs = System.currentTimeMillis(), connectedSinceMs = 1L, overlayOnly = true)

    @Test fun reconnectReusesCurrentTunnelButNeverSwitchesModesOrInheritsAnotherEnrollment() {
        val live = active().copy(overlayOnly = false, egressAvailable = true)
        val key = saved.tunnelKey(slot)
        // Adoption and equivalent refreshes replace the durable revision and ETag.
        val record = saved.copy(confirmed = slot.copy(etag = "renewed"), candidate = null, revision = 12)
        assertEquals(live.copy(profileRevision = 12, updatedAtMs = 42, reason = null), live.reusedFinal(record, key, null, 42))
        for (requested in listOf(true, false)) assertNull(live.reusedFinal(record, key, requested, 42))
        for (changed in listOf(
            record.copy(deviceId = "other"), record.copy(instanceId = "other"), record.copy(token = "rotated"),
            record.copy(fingerprint = "replaced"), record.copy(revokedOrDisabled = true), record.copy(profilesPurged = true),
            record.copy(candidate = slot), record.copy(confirmed = slot.copy(rawJson = "{\"mtu\":1400}")),
        )) assertNull(live.reusedFinal(changed, key, null, 42))
        assertNull(live.copy(state = VpnSnapshot.STOPPED).reusedFinal(record, key, null, 42))
        assertNull(live.reusedFinal(record, null, null, 42))
    }

    @Test fun lostForegroundServiceRequiresOptInAndNeverOverridesAStopOrReplacement() {
        val main = UnconfinedTestDispatcher()
        Dispatchers.setMain(main)
        container.record = saved.copy(confirmed = slot, candidate = null)
        val vm = viewModel()
        vpn.manual = false
        val prior = active().copy(reason = null)
        vm.onVpnBindingLost(prior)
        main.scheduler.advanceUntilIdle()
        assertEquals(0, vpn.starts)
        vm.setAutoReconnect(true)
        vm.onVpnBindingLost(prior)
        vpn.snapshot.value = prior.copy(state = VpnSnapshot.STOPPED, reason = VpnSnapshot.REASON_REVOKED_BY_SYSTEM)
        main.scheduler.advanceUntilIdle()
        assertEquals(0, vpn.starts)
        vpn.snapshot.value = VpnSnapshot.idle()
        vm.onVpnBindingLost(prior)
        main.scheduler.advanceUntilIdle()
        assertEquals(1, vpn.starts)
        assertTrue(vpn.switches.isEmpty())
        assertNull(vm.state.value.vpnConsentPrompt)
        vm.onVpnBindingLost(prior)
        vm.disconnectVpn()
        main.scheduler.advanceUntilIdle()
        assertEquals(1, vpn.starts)
    }

    @Test fun cancellingBeforeTheFirstProfileLeavesAnImportPathAndKeepsRevocationVisible() {
        val initial = AppUiState(record = saved.copy(candidate = null, bundleConsumed = false))
        for (stage in listOf(OnboardingStage.FETCHING_JOIN, OnboardingStage.FETCHING_FINAL)) {
            val fetching = OnboardingState(stage = stage)
            val failed = BundleLifecycle.reduce(fetching, OnboardingEvent.Failed(OnboardingError.NETWORK))
            for (state in listOf(fetching, failed)) {
                assertTrue(initial.copy(onboarding = state).showActivation)
                val cancelled = initial.copy(onboarding = BundleLifecycle.reduce(state, OnboardingEvent.Cancel))
                assertFalse(cancelled.showActivation)
                assertEquals(HomeNetwork.NO_PROFILE, homeNetwork(cancelled))
            }
            val revoked = initial.copy(
                record = saved.copy(candidate = null, revokedOrDisabled = true),
                onboarding = BundleLifecycle.reduce(fetching, OnboardingEvent.DeviceUnavailable),
            )
            assertTrue(revoked.showActivation)
            assertEquals(HomeNetwork.REVOKED, homeNetwork(revoked))
        }
    }

    @Test fun backingOutOfALookupIgnoresItsLateResponseEvenWhenTheSameLinkIsReopened() = runBlocking {
        val started = CountDownLatch(1)
        val release = CountDownLatch(1)
        val lookup = object : AppContainerBindings by container {
            override val portalFetcher = PortalFetcher {
                started.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                throw java.io.IOException("offline")
            }
        }
        val vm = OwnMeshViewModel(Application(), lookup, false, { error("no remote") }, false)
        val link = "ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=" + "a".repeat(32) + "&f=" + "b".repeat(64)
        vm.handleDeepLink(link)
        vm.confirmFetchBundle()
        try {
            assertTrue(started.await(5, TimeUnit.SECONDS))
            assertTrue(vm.state.value.canCloseSetup)
            vm.closeOnboarding()
            assertNull(vm.state.value.onboardingForm)
            vm.handleDeepLink(link)
        } finally {
            release.countDown()
        }
        vm.viewModelScope.coroutineContext.job.children.toList().forEach { it.join() }
        assertFalse(vm.state.value.onboardingBusy)
        assertNull(vm.state.value.onboardingErrorKey)
        assertNull(vm.state.value.pendingBundle)
        assertTrue(vm.state.value.onboardingForm?.locator != null)
    }

    @Test fun deniedJoinRetriesLocallyThenResumesPollingAfterTheTunnelIsLive() {
        container.record = saved.copy(purpose = "enroll", candidate = slot.copy(phase = "join"))
        val vm = viewModel()
        vm.requestManualConnect()
        assertEquals(OnboardingStage.STARTING_JOIN, vm.state.value.onboarding.stage)
        vm.onVpnConsentResult(false)
        assertEquals(OnboardingError.CONSENT_DENIED, vm.state.value.onboarding.error)
        assertTrue(vm.state.value.onboarding.retryable)
        vm.retryOnboarding()
        assertEquals(0, vpn.starts)
        assertEquals(VpnConsentPurpose.ONBOARDING, vm.state.value.vpnConsentPrompt?.purpose)
        vm.onVpnConsentResult(true)
        assertEquals(1, vpn.starts)
        assertEquals(OnboardingStage.STARTING_JOIN, vm.state.value.onboarding.stage)
        vm.onVpnSnapshotChanged(active("join"))
        assertEquals(OnboardingStage.POLLING_FINAL, vm.state.value.onboarding.stage)
        vm.onVpnSnapshotChanged(active("join").copy(
            state = VpnSnapshot.STOPPED, reason = VpnSnapshot.REASON_REVOKED_BY_SYSTEM))
        assertEquals(OnboardingStage.FAILED, vm.state.value.onboarding.stage)
        assertEquals(OnboardingError.CONSENT_DENIED, vm.state.value.onboarding.error)
        vm.retryOnboarding()
        assertEquals(VpnConsentPurpose.ONBOARDING, vm.state.value.vpnConsentPrompt?.purpose)
        assertEquals(1, vpn.starts)
        vm.onAppBackground()
    }

    @Test fun cancelWhileApplyingFinalDoesNotLeaveABusyScreenOrAdoptALateResult() {
        val vm = viewModel()
        vm.requestManualConnect()
        vm.onVpnConsentResult(true)
        assertEquals(OnboardingStage.APPLYING_FINAL, vm.state.value.onboarding.stage)
        vm.disconnectVpn()
        vm.onVpnSnapshotChanged(active())
        assertEquals(OnboardingStage.STOPPED, vm.state.value.onboarding.stage)
        assertFalse(vm.state.value.onboarding.isBusy)
        assertNull(container.record?.confirmed)
        assertEquals(slot, container.record?.candidate)
        vm.requestManualConnect()
        assertEquals(VpnConsentPurpose.ONBOARDING, vm.state.value.vpnConsentPrompt?.purpose)
    }

    @Test fun savedFinalRequiresConsentAndOnlyALiveMatchingReportCanPromoteItAfterRestart() {
        val vm = viewModel()
        vm.requestManualConnect()
        assertEquals(OnboardingStage.APPLYING_FINAL, vm.state.value.onboarding.stage)
        vm.onVpnConsentResult(false)
        assertEquals(0, vpn.starts)
        vm.retryOnboarding()
        vm.onVpnConsentResult(true)
        assertEquals(1, vpn.starts)
        val fresh = viewModel()
        vpn.binding.value = false
        fresh.onVpnSnapshotChanged(active())
        vpn.binding.value = true
        fresh.onVpnSnapshotChanged(active().copy(profileRevision = 22))
        assertNull(container.record?.confirmed)
        fresh.onVpnSnapshotChanged(active())
        assertEquals(OnboardingStage.RUNNING, fresh.state.value.onboarding.stage)
        assertEquals(slot, container.record?.confirmed)
        assertNull(container.record?.candidate)
        assertEquals(1, vpn.starts)
    }

    @Test fun rollbackKeepsTheOldProfileAndLateConsentCannotStartAnotherEnrollment() {
        val previous = slot.copy(storedAtMs = 12)
        container.record = saved.copy(confirmed = previous)
        val vm = viewModel()
        vm.requestManualConnect()
        vm.onVpnConsentResult(true)
        vm.onVpnSnapshotChanged(active().copy(reason = "restored_previous"))
        assertEquals(previous, container.record?.confirmed)
        assertNull(container.record?.candidate)
        assertEquals(ActionNotice.Message("errors.profileInvalid"), vm.state.value.actionNotice)
        vm.requestManualConnect()
        container.record = saved.copy(revision = 22, instanceId = "other")
        vm.onVpnConsentResult(true)
        container.record = saved.copy(revokedOrDisabled = true)
        vm.requestManualConnect()
        assertNull(vm.state.value.vpnConsentPrompt)
        assertEquals(1, vpn.starts)
    }

    @Test fun onlyLiveTunSamplesKeepQuietComputersAvailable() {
        val connected = active().copy(updatedAtMs = 1000, connectedSinceMs = 1000)
        val state = AppUiState(record = saved.copy(confirmed = slot, candidate = null))
        fun home(s: VpnSnapshot, bound: Boolean = true) =
            homeNetwork(state.copy(vpn = VpnUiState(s, bound, 18_000)))
        assertEquals(HomeNetwork.UNKNOWN, home(connected))
        val sample = connected.sampled(16_000, tunOpen = true)
        assertEquals(HomeNetwork.CONNECTED, home(sample))
        assertEquals(connected.connectedSinceMs, sample.connectedSinceMs)
        assertEquals(HomeNetwork.UNKNOWN, home(sample, bound = false))
        assertEquals(HomeNetwork.UNKNOWN, home(sample.sampled(17_000, tunOpen = false)))
        assertFalse(sample.copy(state = VpnSnapshot.STOPPED).sampled(17_000, true).isRunning)
    }

    @Test fun meshActivationRetainsExitCapabilityButOnlyAnExplicitSwitchEnablesIt() {
        val available = slot.copy(egressAvailable = true, overlayOnly = false)
        container.record = saved.copy(candidate = available)
        vpn.snapshot.value = active().copy(egressAvailable = true, overlayOnly = true)
        val vm = viewModel()
        vm.setExit(true)
        vm.onVpnSnapshotChanged(vpn.snapshot.value)
        assertEquals(available, container.record?.confirmed)
        assertTrue(vpn.switches.isEmpty())
        assertFalse(vpn.uiState().exitActive)
        vm.setExit(true)
        assertTrue(vpn.uiState().exitActive)
        runBlocking { vm.refreshProfile(1L) }
        assertEquals(1, vpn.refreshes)
        assertEquals(0, vpn.starts)
        assertTrue(vpn.uiState().exitActive)
        vm.setExit(false)
        assertFalse(vpn.uiState().exitActive)
        vpn.binding.value = false
        vm.setExit(true)
        assertEquals(listOf(true, false), vpn.switches)
    }

    @Test fun coldRefreshIgnoresEquivalentAndLateProfilesAndActivatesNewExitCapabilityAsMeshOnly() {
        val fixture = mobileProfileFixture()
        val raw = fixture.getValue("bundle").jsonObject
        val locator = Locator.parse(fixture.getValue("locator").jsonPrimitive.content) as LocatorParseResult.Valid
        val verified = BundleVerifier.verify(raw.toString(), BundleBinding.from(locator.locator),
            Instant.parse(raw.getValue("issued_at").jsonPrimitive.content)) as BundleVerification.Verified
        val profiles = fixture.getValue("profiles").jsonObject
        val overlay = profiles.getValue("overlay").toString()
        val exit = SubscriptionFetchOutcome.Ok(profiles.getValue("hy2").toString(), null)
        val record = RecordMapper.fromBundle(verified.bundle, 1L)
        container.record = record.copy(
            confirmed = slot.copy(rawJson = overlay, stateDirectory = "mesh/" + record.deviceId),
            adoptedAddresses = listOf("100.64.0.11", "fd7a:115c:a1e0::11"), bundleConsumed = true,
        )
        vpn.snapshot.value = active()
        vpn.manual = false
        val vm = viewModel()
        runBlocking {
            vpn.response = { SubscriptionFetchOutcome.Ok(" $overlay", null) }
            vm.refreshProfile(1L)
            vpn.response = { vpn.snapshot.value = VpnSnapshot.idle(); exit }
            vm.refreshProfile(1L)
            assertEquals(0, vpn.starts)
            assertTrue(container.record?.candidate == null)
            vpn.snapshot.value = active()
            vpn.response = { exit }
            vm.refreshProfile(1L)
        }
        assertEquals(3, vpn.refreshes)
        assertEquals(1, vpn.starts)
        assertEquals(OnboardingStage.APPLYING_FINAL, vm.state.value.onboarding.stage)
        vpn.snapshot.value = active().copy(profileRevision = container.record!!.revision, egressAvailable = true)
        vm.onVpnSnapshotChanged(vpn.snapshot.value)
        assertTrue(container.record?.confirmed?.egressAvailable == true)
        assertTrue(vpn.switches.isEmpty())
        assertFalse(vpn.uiState().exitActive)
    }
}
