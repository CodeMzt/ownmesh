// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Pure reducer for the two-phase onboarding / subscription lifecycle
 * (docs/design/09 §5.5, docs/design/07 §2.5, docs/design/03 §3.2).
 *
 *  - Overlay `enroll`: FETCHING_JOIN -> STARTING_JOIN -> POLLING_FINAL -> VALIDATING_FINAL ->
 *    APPLYING_FINAL -> RUNNING (same Tailscale state directory / node identity).
 *  - Overlay `reauth` and enrolled reconnect: FETCHING_FINAL -> VALIDATING_FINAL -> APPLYING_FINAL.
 *  - `proxy_only`: FETCHING_FINAL in one phase, never joins Headscale, never POLLING_FINAL.
 *  - `egress_available=false` final profiles are validated and accepted overlay-only (RUNNING with
 *    overlayOnly=true); a later refresh with `egress_available=true` applies via
 *    APPLYING_FINAL (reconnect/restart, same node identity).
 *  - 409 bootstrap_consumed stops the attempt and requires a new bundle (never auto-retried).
 *  - A uniform 404 on /sub stops polling, purges profiles and requires a new bundle.
 *  - Final not observed within 60 s keeps bounded polling and shows "pending activation".
 */
enum class OnboardingStage {
    IDLE,
    FETCHING_JOIN,
    STARTING_JOIN,
    POLLING_FINAL,
    FETCHING_FINAL,
    VALIDATING_FINAL,
    APPLYING_FINAL,
    RUNNING,
    FAILED,
    STOPPED,
    NEEDS_NEW_BUNDLE,
}

enum class OnboardingError(val retryable: Boolean) {
    BUNDLE_CONSUMED(false),
    DEVICE_UNAVAILABLE(false),
    NETWORK(true),
    PROFILE_INVALID(true),
    CONSENT_REQUIRED(true),
    CONSENT_DENIED(false),
    VPN_CONFLICT(false),
    VPN_ENGINE_UNAVAILABLE(false),
    STORAGE_LOCKED(true),
    JOIN_START_FAILED(true),
    FINAL_APPLY_FAILED(true),
    REVOKED(false),
    UNKNOWN(true),
}

data class OnboardingState(
    val stage: OnboardingStage = OnboardingStage.IDLE,
    val purpose: BundlePurpose? = null,
    val kind: DeviceKind? = null,
    val joinConsumed: Boolean = false,
    val pollAttempts: Int = 0,
    val elapsedPollingSeconds: Int = 0,
    /** Final profile not observed within the 60 s target; polling continues bounded. */
    val pendingActivation: Boolean = false,
    val finalSeen: Boolean = false,
    val finalRejected: Boolean = false,
    val egressAvailable: Boolean = false,
    val overlayOnly: Boolean = false,
    val activeProfilePhase: ProfilePhase? = null,
    val error: OnboardingError? = null,
    val retryable: Boolean = false,
    val purgeProfiles: Boolean = false,
    val needsNewBundle: Boolean = false,
) {
    val isRunning: Boolean get() = stage == OnboardingStage.RUNNING
    val isBusy: Boolean
        get() = stage in setOf(
            OnboardingStage.FETCHING_JOIN,
            OnboardingStage.STARTING_JOIN,
            OnboardingStage.POLLING_FINAL,
            OnboardingStage.FETCHING_FINAL,
            OnboardingStage.VALIDATING_FINAL,
            OnboardingStage.APPLYING_FINAL,
        )

    /** Next poll delay in seconds (1, 2, 4, 4, ...); the coordinator adds ±20% jitter. */
    val nextPollDelaySeconds: Int
        get() = when {
            pollAttempts <= 1 -> 1
            pollAttempts == 2 -> 2
            else -> 4
        }

    val isOverlay: Boolean get() = kind?.isOverlay == true
}

sealed interface OnboardingEvent {
    /** Bundle fully confirmed by the user (locator binding + signature + review). */
    data class BundleAccepted(val purpose: BundlePurpose, val kind: DeviceKind) : OnboardingEvent

    /** Join profile response (fetched with X-OwnMesh-Bootstrap over the protected socket). */
    data class JoinProfileFetched(val valid: Boolean) : OnboardingEvent

    /** Join tunnel start result. `engineUnavailable` means libbox is not linked (no fake connect). */
    data class JoinStarted(val ok: Boolean, val engineUnavailable: Boolean = false) : OnboardingEvent

    data class Tick(val elapsedSeconds: Int = 1) : OnboardingEvent
    data class Polled(val phase: ProfilePhase?, val egressAvailable: Boolean = false) : OnboardingEvent
    data class FinalValidated(val ok: Boolean, val egressAvailable: Boolean = false) : OnboardingEvent

    /** Candidate kernel start + atomic confirm. */
    data class ApplyResult(val ok: Boolean, val egressAvailable: Boolean = false) : OnboardingEvent

    /** Explicit profile refresh while RUNNING (egress became active, subscription_rev bumped). */
    data class RefreshResult(val ok: Boolean, val egressAvailable: Boolean = false, val notModified: Boolean = false, val profileChanged: Boolean = false) : OnboardingEvent

    data class Failed(val error: OnboardingError, val retryable: Boolean = error.retryable) : OnboardingEvent
    data object BootstrapConsumed : OnboardingEvent
    data object DeviceUnavailable : OnboardingEvent
    data object Retry : OnboardingEvent
    data object Cancel : OnboardingEvent
    data object EgressBecameAvailable : OnboardingEvent
    data object Disconnect : OnboardingEvent
}

object BundleLifecycle {
    const val FINAL_PROFILE_TARGET_SECONDS = 60
    const val MAX_POLL_DELAY_SECONDS = 4

    fun reduce(state: OnboardingState, event: OnboardingEvent): OnboardingState {
        // Global terminal events valid from any non-idle stage.
        if (event is OnboardingEvent.BootstrapConsumed) {
            if (state.stage == OnboardingStage.IDLE) return state
            return state.copy(
                stage = OnboardingStage.NEEDS_NEW_BUNDLE,
                error = OnboardingError.BUNDLE_CONSUMED,
                retryable = false,
                needsNewBundle = true,
                purgeProfiles = false,
            )
        }
        if (event is OnboardingEvent.DeviceUnavailable) {
            if (state.stage == OnboardingStage.IDLE || state.stage == OnboardingStage.NEEDS_NEW_BUNDLE) return state
            return state.copy(
                stage = OnboardingStage.STOPPED,
                error = OnboardingError.DEVICE_UNAVAILABLE,
                retryable = false,
                needsNewBundle = true,
                purgeProfiles = true,
                egressAvailable = false,
                overlayOnly = false,
                activeProfilePhase = null,
            )
        }
        return when (state.stage) {
            OnboardingStage.IDLE, OnboardingStage.STOPPED, OnboardingStage.NEEDS_NEW_BUNDLE -> reduceIdle(state, event)
            OnboardingStage.FETCHING_JOIN -> reduceFetchingJoin(state, event)
            OnboardingStage.STARTING_JOIN -> reduceStartingJoin(state, event)
            OnboardingStage.POLLING_FINAL -> reducePollingFinal(state, event)
            OnboardingStage.FETCHING_FINAL -> reduceFetchingFinal(state, event)
            OnboardingStage.VALIDATING_FINAL -> reduceValidatingFinal(state, event)
            OnboardingStage.APPLYING_FINAL -> reduceApplyingFinal(state, event)
            OnboardingStage.RUNNING -> reduceRunning(state, event)
            OnboardingStage.FAILED -> reduceFailed(state, event)
        }
    }

    private fun reduceIdle(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        is OnboardingEvent.BundleAccepted -> {
            val overlayEnroll = event.kind.isOverlay && event.purpose == BundlePurpose.ENROLL
            OnboardingState(
                stage = if (overlayEnroll) OnboardingStage.FETCHING_JOIN else OnboardingStage.FETCHING_FINAL,
                purpose = event.purpose,
                kind = event.kind,
                joinConsumed = false,
                egressAvailable = false,
                overlayOnly = event.kind == DeviceKind.PROXY_ONLY,
            )
        }
        OnboardingEvent.Disconnect -> state
        else -> state
    }

    private fun reduceFetchingJoin(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        is OnboardingEvent.Failed -> fail(state, event)
        OnboardingEvent.Cancel -> stopped(state)
        is OnboardingEvent.JoinProfileFetched -> if (event.valid) {
            state.copy(stage = OnboardingStage.STARTING_JOIN)
        } else {
            fail(state, OnboardingEvent.Failed(OnboardingError.PROFILE_INVALID, retryable = true))
        }
        else -> state
    }

    private fun reduceStartingJoin(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        is OnboardingEvent.JoinStarted -> when {
            event.ok -> state.copy(
                stage = OnboardingStage.POLLING_FINAL,
                joinConsumed = true,
                pollAttempts = 0,
                elapsedPollingSeconds = 0,
                pendingActivation = false,
                activeProfilePhase = ProfilePhase.JOIN,
            )
            event.engineUnavailable -> fail(
                state.copy(joinConsumed = true),
                OnboardingEvent.Failed(OnboardingError.VPN_ENGINE_UNAVAILABLE, retryable = false),
            )
            else -> fail(state, OnboardingEvent.Failed(OnboardingError.JOIN_START_FAILED, retryable = true))
        }
        is OnboardingEvent.Failed -> fail(state, event)
        OnboardingEvent.Cancel -> stopped(state)
        else -> state
    }

    private fun reducePollingFinal(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        is OnboardingEvent.Tick -> {
            val elapsed = state.elapsedPollingSeconds + event.elapsedSeconds.coerceAtLeast(0)
            state.copy(
                elapsedPollingSeconds = elapsed,
                pendingActivation = elapsed >= FINAL_PROFILE_TARGET_SECONDS,
            )
        }
        is OnboardingEvent.Polled -> when (event.phase) {
            ProfilePhase.FINAL -> state.copy(stage = OnboardingStage.VALIDATING_FINAL, finalSeen = true)
            // Still phase=join (or an unreadable/partial body): keep bounded jittered polling.
            else -> state.copy(
                pollAttempts = state.pollAttempts + 1,
                egressAvailable = if (event.phase == null) state.egressAvailable else event.egressAvailable,
            )
        }
        is OnboardingEvent.Failed -> {
            // Transient network/5xx failures keep polling with backoff until 404/403/terminal.
            if (event.retryable && event.error != OnboardingError.CONSENT_DENIED) {
                state.copy(pollAttempts = state.pollAttempts + 1)
            } else {
                fail(state, event)
            }
        }
        OnboardingEvent.Cancel -> stopped(state)
        else -> state
    }

    private fun reduceFetchingFinal(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        is OnboardingEvent.Polled -> when (event.phase) {
            ProfilePhase.FINAL -> state.copy(stage = OnboardingStage.VALIDATING_FINAL, finalSeen = true)
            ProfilePhase.JOIN -> if (state.kind == DeviceKind.PROXY_ONLY) {
                // proxy_only must never receive a join profile.
                fail(state, OnboardingEvent.Failed(OnboardingError.PROFILE_INVALID, retryable = false))
            } else {
                // Enrolled overlay device unexpectedly got a join profile: join tunnel is not up.
                state.copy(stage = OnboardingStage.FETCHING_JOIN)
            }
            null -> fail(state, OnboardingEvent.Failed(OnboardingError.UNKNOWN, retryable = true))
        }
        is OnboardingEvent.Failed -> fail(state, event)
        OnboardingEvent.Cancel -> stopped(state)
        else -> state
    }

    private fun reduceValidatingFinal(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        is OnboardingEvent.FinalValidated -> if (event.ok) {
            state.copy(stage = OnboardingStage.APPLYING_FINAL, finalRejected = false, egressAvailable = event.egressAvailable)
        } else {
            // Rejected final: keep the join/previous profile, report pending activation, allow retry.
            fail(
                state.copy(finalRejected = true, pendingActivation = true),
                OnboardingEvent.Failed(OnboardingError.PROFILE_INVALID, retryable = true),
            )
        }
        OnboardingEvent.Cancel -> stopped(state)
        else -> state
    }

    private fun reduceApplyingFinal(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        OnboardingEvent.Cancel -> stopped(state)
        is OnboardingEvent.ApplyResult -> if (event.ok) {
            state.copy(
                stage = OnboardingStage.RUNNING,
                activeProfilePhase = ProfilePhase.FINAL,
                joinConsumed = false,
                pollAttempts = 0,
                elapsedPollingSeconds = 0,
                pendingActivation = false,
                finalRejected = false,
                egressAvailable = event.egressAvailable,
                overlayOnly = state.kind != DeviceKind.PROXY_ONLY && !event.egressAvailable,
                error = null,
                retryable = false,
                purgeProfiles = false,
            )
        } else {
            // Candidate failed: roll back to the previous profile (join stays active) and report.
            fail(state, OnboardingEvent.Failed(OnboardingError.FINAL_APPLY_FAILED, retryable = true))
        }
        is OnboardingEvent.Failed -> fail(state, event)
        else -> state
    }

    private fun reduceRunning(state: OnboardingState, event: OnboardingEvent): OnboardingState = when (event) {
        OnboardingEvent.EgressBecameAvailable -> if (state.overlayOnly) {
            state.copy(stage = OnboardingStage.FETCHING_FINAL)
        } else state
        is OnboardingEvent.RefreshResult -> when {
            // Network/5xx/304 keep the last confirmed profile untouched.
            !event.ok || event.notModified -> state
            // A credential or pin rotation can keep the same egress flag. Reconnect
            // with the same overlay identity and state directory.
            event.profileChanged || event.egressAvailable != state.egressAvailable ->
                state.copy(stage = OnboardingStage.APPLYING_FINAL, egressAvailable = event.egressAvailable)
            else -> state
        }
        is OnboardingEvent.Failed -> fail(state, event)
        OnboardingEvent.Cancel, OnboardingEvent.Disconnect -> stopped(state)
        else -> state
    }

    private fun reduceFailed(state: OnboardingState, event: OnboardingEvent): OnboardingState {
        return when (event) {
        OnboardingEvent.Retry -> {
            if (!state.retryable) return state
            val overlayEnroll = state.kind?.isOverlay == true && state.purpose == BundlePurpose.ENROLL
            when {
                // Join profile was consumed: retry never asks for the bundle again.
                overlayEnroll && state.joinConsumed && state.error != OnboardingError.CONSENT_DENIED ->
                    state.copy(
                        stage = OnboardingStage.POLLING_FINAL,
                        pollAttempts = 0,
                        elapsedPollingSeconds = 0,
                        error = null,
                        retryable = false,
                    )
                overlayEnroll && !state.joinConsumed -> state.copy(
                    stage = OnboardingStage.FETCHING_JOIN,
                    error = null,
                    retryable = false,
                )
                else -> state.copy(
                    stage = OnboardingStage.FETCHING_FINAL,
                    pollAttempts = 0,
                    elapsedPollingSeconds = 0,
                    error = null,
                    retryable = false,
                )
            }
        }
        is OnboardingEvent.Failed -> fail(state, event)
        OnboardingEvent.Cancel, OnboardingEvent.Disconnect -> stopped(state)
        else -> state
        }
    }

    private fun fail(state: OnboardingState, event: OnboardingEvent.Failed): OnboardingState =
        state.copy(
            stage = OnboardingStage.FAILED,
            error = event.error,
            retryable = event.retryable,
            needsNewBundle = state.needsNewBundle || event.error == OnboardingError.BUNDLE_CONSUMED,
        )

    private fun stopped(state: OnboardingState): OnboardingState =
        state.copy(stage = OnboardingStage.STOPPED, error = null, retryable = false)
}
