// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/** Fresh-session and step-up error dispatch tests (docs/design/09 §2.4, 07 §2.6). */
class AuthStepUpTest {
    private val now = Instant.parse("2026-01-01T00:00:00Z")

    @Test
    fun freshLoginRequiredOnActionPromptsStepUpAndKeepsRoute() {
        assertEquals(
            AuthOutcome.PROMPT_STEP_UP,
            StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 403, "fresh_login_required"),
        )
        assertEquals(AuthOutcome.PROMPT_STEP_UP, StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 403, "fresh_login_required"))
        // fresh_login_required is never treated as session expiry.
        assertTrue(StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 403, "fresh_login_required") != AuthOutcome.SESSION_EXPIRED)
    }

    @Test
    fun stepUpWrongPasswordIsInlineAndNeverExpiresSession() {
        assertEquals(AuthOutcome.STEP_UP_INLINE_FAILED, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 403, "step_up_failed"))
        val open = StepUpDialogState(visible = true, actionLabelKey = "devices.action.revoke")
        val busy = StepUpReducer.onSubmit(open)
        assertTrue(busy.busy)
        val transition = StepUpReducer.onResult(busy, AuthOutcome.STEP_UP_INLINE_FAILED)
        assertFalse(transition.expireSession)
        assertFalse(transition.retryOriginalAction)
        assertTrue(transition.dialog.visible)
        assertEquals(AuthOutcome.STEP_UP_INLINE_FAILED, transition.dialog.inlineError)
        assertTrue(transition.dialog.passwordCleared)
        assertFalse(transition.dialog.busy)
        assertTrue(transition.dialog.draftPreserved)
        assertEquals("devices.action.revoke", transition.dialog.actionLabelKey)
    }

    @Test
    fun stepUpRateLimitedStaysInlineWithRetryCountdown() {
        assertEquals(AuthOutcome.INLINE_RATE_LIMITED, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 429, "rate_limited"))
        val open = StepUpDialogState(visible = true).let { StepUpReducer.onSubmit(it) }
        val transition = StepUpReducer.onResult(open, AuthOutcome.INLINE_RATE_LIMITED, retryAfterSeconds = 30)
        assertTrue(transition.dialog.visible)
        assertFalse(transition.expireSession)
        assertFalse(transition.retryOriginalAction)
        assertEquals(AuthOutcome.INLINE_RATE_LIMITED, transition.dialog.inlineError)
        assertEquals(30, transition.dialog.retryAfterSeconds)
        assertTrue(transition.dialog.draftPreserved)
        assertEquals(30, StepUpDispatcher.retryAfterSeconds(30, null))
        assertEquals(12, StepUpDispatcher.retryAfterSeconds(null, "12"))
        assertEquals(3600, StepUpDispatcher.retryAfterSeconds(99999, null))
        assertNull(StepUpDispatcher.retryAfterSeconds(null, null))
    }

    @Test
    fun onlySessionInvalid401ExpiresSession() {
        assertEquals(AuthOutcome.SESSION_EXPIRED, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 401, "session_invalid"))
        assertEquals(AuthOutcome.SESSION_EXPIRED, StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 401, "session_invalid"))
        val open = StepUpDialogState(visible = true).let { StepUpReducer.onSubmit(it) }
        val expired = StepUpReducer.onResult(open, AuthOutcome.SESSION_EXPIRED)
        assertTrue(expired.expireSession)
        assertFalse(expired.retryOriginalAction)
        assertFalse(expired.dialog.visible)

        // Other 401 codes and 403 step_up_failed do not trigger global expiry.
        assertEquals(AuthOutcome.INLINE_OTHER, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 401, "unauthenticated"))
        assertEquals(AuthOutcome.INLINE_OTHER, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 403, "forbidden"))
        assertEquals(AuthOutcome.INLINE_OTHER, StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 401, "invalid_credentials"))
        assertEquals(AuthOutcome.STEP_UP_INLINE_FAILED, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 403, "step_up_failed"))
    }

    @Test
    fun stepUpSuccessRetriesOriginalActionExactlyOnce() {
        assertEquals(AuthOutcome.RETRY_ORIGINAL, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 200, null))
        val open = StepUpDialogState(visible = true, actionLabelKey = "permissions.save").let { StepUpReducer.onSubmit(it) }
        val transition = StepUpReducer.onResult(open, AuthOutcome.RETRY_ORIGINAL)
        assertTrue(transition.retryOriginalAction)
        assertFalse(transition.expireSession)
        assertFalse(transition.dialog.visible)
    }

    @Test
    fun verifierUpgradeAndTransientErrorsStayInline() {
        assertEquals(AuthOutcome.INLINE_VERIFIER_UPGRADE, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 503, "verifier_upgrade_failed"))
        assertEquals(AuthOutcome.INLINE_TRANSIENT, StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 503, "unavailable"))
        val open = StepUpDialogState(visible = true).let { StepUpReducer.onSubmit(it) }
        val t = StepUpReducer.onResult(open, AuthOutcome.INLINE_TRANSIENT)
        assertTrue(t.dialog.visible)
        assertFalse(t.dialog.busy)
        assertTrue(t.dialog.draftPreserved)
        assertFalse(t.expireSession)
    }

    @Test
    fun cancelSendsNothingKeepsDraftsAndIsIgnoredWhileBusy() {
        val open = StepUpDialogState(visible = true, actionLabelKey = "devices.action.disable")
        val closed = StepUpReducer.onCancel(open)
        assertFalse(closed.visible)
        assertTrue(closed.draftPreserved)
        val busy = StepUpReducer.onSubmit(open)
        assertTrue(StepUpReducer.onCancel(busy).visible)
    }

    @Test
    fun loginInvalidCredentialsIsInlineNotSessionExpiry() {
        assertEquals(
            AuthOutcome.LOGIN_INLINE_INVALID_CREDENTIALS,
            StepUpDispatcher.classify(AuthEndpoint.LOGIN, 401, "invalid_credentials"),
        )
        assertEquals(AuthOutcome.INLINE_RATE_LIMITED, StepUpDispatcher.classify(AuthEndpoint.LOGIN, 429, "rate_limited"))
        assertTrue(StepUpDispatcher.classify(AuthEndpoint.LOGIN, 401, "invalid_credentials") != AuthOutcome.SESSION_EXPIRED)
    }

    @Test
    fun freshRulesDistinguishSensitiveActionsFromOrdinaryWrites() {
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.REVOKE))
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.DISABLE))
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.ENABLE))
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.RESET_ENROLLMENT))
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.ROTATE_TOKEN))
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.ROTATE_CREDENTIAL))
        assertTrue(StepUpDispatcher.requiresFresh(DeviceAction.ENROLL))
        assertFalse(StepUpDispatcher.requiresFresh(DeviceAction.RENAME))
        assertFalse(StepUpDispatcher.requiresFresh(DeviceAction.RECHECK))
        assertFalse(StepUpDispatcher.requiresFresh(DeviceAction.SET_EGRESS))
        assertTrue(DeviceActionPolicy.accessWriteRequiresFresh())
        assertTrue(DeviceActionPolicy.trustedDeviceRevokeRequiresFresh())
        assertFalse(DeviceActionPolicy.sessionRevokeRequiresFresh())
        assertFalse(DeviceActionPolicy.logoutRequiresFresh())
    }

    @Test
    fun sessionFreshnessUsesFreshUntilInTheFuture() {
        val expired = SessionFreshness(authenticated = true, fresh = true, freshUntil = now.minusSeconds(1))
        assertFalse(expired.isFresh(now))
        val fresh = SessionFreshness(authenticated = true, fresh = true, freshUntil = now.plusSeconds(60))
        assertTrue(fresh.isFresh(now))
        val trustedKeyOnly = SessionFreshness(authenticated = true, fresh = false, freshUntil = null)
        assertFalse(trustedKeyOnly.isFresh(now))
        assertTrue(StepUpDispatcher.shouldPromptBeforeSubmit(DeviceAction.REVOKE, trustedKeyOnly, now))
        assertTrue(StepUpDispatcher.shouldPromptBeforeSubmit(DeviceAction.REVOKE, expired, now))
        assertFalse(StepUpDispatcher.shouldPromptBeforeSubmit(DeviceAction.REVOKE, fresh, now))
        assertFalse(StepUpDispatcher.shouldPromptBeforeSubmit(DeviceAction.RENAME, trustedKeyOnly, now))
    }
}
