// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.time.Instant

/**
 * Fresh-session rules and step-up error dispatch (docs/design/09 §2.4, 07 §2.6, 02 §4.1).
 *
 * `Fresh` means a password+TOTP-minted session with `fresh_until > now`. A trusted-device-only
 * session is never Fresh. Step-up errors are dispatched by endpoint and stable code:
 *  - `403 step_up_failed` and `429 rate_limited` stay inline (session, CSRF basis, route and
 *    drafts are preserved);
 *  - `503 verifier_upgrade_failed` stays inline with recovery copy;
 *  - only `401 session_invalid` expires the session and returns to sign-in.
 */
enum class AuthEndpoint { LOGIN, PAIRING_LOGIN, STEP_UP, ADMIN_API, PORTAL, BOOTSTRAP_LOOKUP }

enum class AuthOutcome {
    /** Continue with the successful response. */
    SUCCESS,
    /** `403 fresh_login_required`: open the step-up dialog; keep route/selection/drafts. */
    PROMPT_STEP_UP,
    /** Step-up succeeded: retry the original request exactly once. */
    RETRY_ORIGINAL,
    /** Wrong password/TOTP/replayed TOTP on step-up: generic inline error, password cleared. */
    STEP_UP_INLINE_FAILED,
    /** Wrong credentials on POST /session (login): inline error, no session existed to expire. */
    LOGIN_INLINE_INVALID_CREDENTIALS,
    /** `429 rate_limited`: inline with retry countdown; Verify disabled until the retry time. */
    INLINE_RATE_LIMITED,
    /** `503 verifier_upgrade_failed`: inline operator-action copy; never a weaker verifier. */
    INLINE_VERIFIER_UPGRADE,
    /** Transient network/server error: inline with Retry, nothing is discarded. */
    INLINE_TRANSIENT,
    /** `401 session_invalid` from a non-login endpoint: global expiry to sign-in. */
    SESSION_EXPIRED,
    /** Any other problem code: inline error mapped by machine code. */
    INLINE_OTHER,
}

data class SessionFreshness(
    val authenticated: Boolean = false,
    val fresh: Boolean = false,
    val freshUntil: Instant? = null,
) {
    fun isFresh(now: Instant): Boolean = authenticated && fresh && freshUntil != null && freshUntil.isAfter(now)
}

object StepUpDispatcher {
    /**
     * Classifies any control-plane response for the given endpoint. [code] is the problem
     * `code` (never server prose); null when the body was not a problem document.
     */
    fun classify(endpoint: AuthEndpoint, status: Int, code: String?): AuthOutcome {
        if (status in 200..299) {
            return if (endpoint == AuthEndpoint.STEP_UP) AuthOutcome.RETRY_ORIGINAL else AuthOutcome.SUCCESS
        }
        return when (endpoint) {
            AuthEndpoint.STEP_UP -> when {
                status == 403 && code == "step_up_failed" -> AuthOutcome.STEP_UP_INLINE_FAILED
                status == 429 -> AuthOutcome.INLINE_RATE_LIMITED
                status == 401 && code == "session_invalid" -> AuthOutcome.SESSION_EXPIRED
                status == 503 && code == "verifier_upgrade_failed" -> AuthOutcome.INLINE_VERIFIER_UPGRADE
                status == 401 || status == 403 -> AuthOutcome.INLINE_OTHER
                status >= 500 -> AuthOutcome.INLINE_TRANSIENT
                else -> AuthOutcome.INLINE_OTHER
            }
            AuthEndpoint.LOGIN, AuthEndpoint.PAIRING_LOGIN -> when {
                status == 401 && code == "invalid_credentials" -> AuthOutcome.LOGIN_INLINE_INVALID_CREDENTIALS
                status == 429 -> AuthOutcome.INLINE_RATE_LIMITED
                status == 503 && code == "verifier_upgrade_failed" -> AuthOutcome.INLINE_VERIFIER_UPGRADE
                status >= 500 -> AuthOutcome.INLINE_TRANSIENT
                else -> AuthOutcome.INLINE_OTHER
            }
            AuthEndpoint.ADMIN_API -> when {
                status == 403 && code == "fresh_login_required" -> AuthOutcome.PROMPT_STEP_UP
                // Only 401 session_invalid triggers global expiry to sign-in.
                status == 401 && code == "session_invalid" -> AuthOutcome.SESSION_EXPIRED
                status == 429 -> AuthOutcome.INLINE_RATE_LIMITED
                status >= 500 -> AuthOutcome.INLINE_TRANSIENT
                else -> AuthOutcome.INLINE_OTHER
            }
            AuthEndpoint.PORTAL, AuthEndpoint.BOOTSTRAP_LOOKUP -> when {
                status == 429 -> AuthOutcome.INLINE_RATE_LIMITED
                status >= 500 -> AuthOutcome.INLINE_TRANSIENT
                else -> AuthOutcome.INLINE_OTHER
            }
        }
    }

    /** Whether a secure operation requires a Fresh session (server enforces; UI pre-checks). */
    fun requiresFresh(action: DeviceAction): Boolean = action.fresh

    /** Pre-emptive prompt: sensitive action + not Fresh now. Ordinary writes never prompt. */
    fun shouldPromptBeforeSubmit(action: DeviceAction, session: SessionFreshness, now: Instant): Boolean =
        requiresFresh(action) && !session.isFresh(now)

    /** Retry-after seconds from a problem body or Retry-After header, bounded to 0..3600. */
    fun retryAfterSeconds(problemValue: Int?, headerValue: String?): Int? {
        val value = problemValue ?: headerValue?.trim()?.toIntOrNull() ?: return null
        return value.coerceIn(0, 3600)
    }
}

/** Inline state of the single step-up dialog (docs/design/07 §2.6, 06 §8.6). */
data class StepUpDialogState(
    val visible: Boolean = false,
    val actionLabelKey: String? = null,
    val busy: Boolean = false,
    val inlineError: AuthOutcome? = null,
    val retryAfterSeconds: Int? = null,
    val passwordCleared: Boolean = false,
    /** Incremented every time the password field must be cleared (local UI state reset). */
    val clearNonce: Int = 0,
    /** Draft is frozen behind the dialog and never reset while it is open. */
    val draftPreserved: Boolean = true,
) {
    companion object {
        fun hidden(): StepUpDialogState = StepUpDialogState()
    }
}

data class StepUpTransition(
    val dialog: StepUpDialogState,
    val retryOriginalAction: Boolean = false,
    val expireSession: Boolean = false,
)

object StepUpReducer {
    /** User submitted step-up credentials. */
    fun onSubmit(state: StepUpDialogState): StepUpDialogState =
        state.copy(busy = true, inlineError = null, retryAfterSeconds = null, passwordCleared = false)

    /** Result of POST /session/step-up (or a transport error when [outcome] is INLINE_TRANSIENT). */
    fun onResult(state: StepUpDialogState, outcome: AuthOutcome, retryAfterSeconds: Int? = null): StepUpTransition {
        if (!state.visible) return StepUpTransition(state, expireSession = outcome == AuthOutcome.SESSION_EXPIRED)
        return when (outcome) {
            AuthOutcome.RETRY_ORIGINAL, AuthOutcome.SUCCESS ->
                StepUpTransition(
                    dialog = StepUpDialogState.hidden(),
                    retryOriginalAction = true,
                )
            AuthOutcome.STEP_UP_INLINE_FAILED ->
                StepUpTransition(
                    dialog = state.copy(
                        busy = false,
                        inlineError = AuthOutcome.STEP_UP_INLINE_FAILED,
                        retryAfterSeconds = null,
                        passwordCleared = true,
                        clearNonce = state.clearNonce + 1,
                        draftPreserved = true,
                    ),
                )
            AuthOutcome.INLINE_RATE_LIMITED ->
                StepUpTransition(
                    dialog = state.copy(
                        busy = false,
                        inlineError = AuthOutcome.INLINE_RATE_LIMITED,
                        retryAfterSeconds = retryAfterSeconds,
                        draftPreserved = true,
                    ),
                )
            AuthOutcome.SESSION_EXPIRED ->
                StepUpTransition(
                    dialog = StepUpDialogState.hidden(),
                    expireSession = true,
                )
            else ->
                StepUpTransition(
                    dialog = state.copy(
                        busy = false,
                        inlineError = outcome,
                        retryAfterSeconds = retryAfterSeconds,
                        draftPreserved = true,
                    ),
                )
        }
    }

    /** Cancel/Esc (when not busy): sends nothing, applies nothing, keeps drafts. */
    fun onCancel(state: StepUpDialogState): StepUpDialogState =
        if (state.busy) state else StepUpDialogState.hidden()
}
