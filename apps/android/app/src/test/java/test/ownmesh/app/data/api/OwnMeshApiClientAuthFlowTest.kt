// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import android.app.Application
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.Cookie
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import test.ownmesh.app.AppContainerBindings
import test.ownmesh.app.RemoteOnlyContainer
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.AuthEndpoint
import test.ownmesh.app.domain.AuthOutcome
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.SessionFreshness
import test.ownmesh.app.domain.StepUpDialogState
import test.ownmesh.app.domain.StepUpDispatcher
import test.ownmesh.app.domain.StepUpReducer
import test.ownmesh.app.domain.StepUpTransition
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.ui.OwnMeshViewModel
import java.time.Instant
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private const val BASE_URL = "https://control.example/api/v1"
private const val LOGIN_PASSWORD = "synthetic-login-password"
private const val LOGIN_TOTP = "123456"
private const val STEPUP_PASSWORD = "synthetic-stepup-password"
private const val STEPUP_TOTP = "654321"
private const val SESSION_COOKIE = "mesh_admin_session=sess_1"
private const val SESSION_CSRF = "csrf_session_1"
private const val ACTION_PATH = "/api/v1/access/rules/dev_src/dev_dst"

/**
 * Exercises the real OwnMeshApiClient request/cookie/CSRF/error pipeline with an
 * in-memory OkHttp interceptor (no socket/network) plus the production step-up
 * dispatcher/reducer used by the management scheduler.
 */
class OwnMeshApiClientAuthFlowTest {
    @Test fun startupOnlyReadsAMatchingLiveSessionAndIgnoresAReplacedCookie() = runBlocking {
        val url = "$BASE_URL/session".toHttpUrl()
        val cookie = Cookie.Builder().name("mesh_admin_session").value("old").hostOnlyDomain(url.host).secure()
        var reads = 0
        lateinit var api: OwnMeshApiClient
        api = inMemoryApi { request ->
            assertEquals("/api/v1/session", request.path)
            assertEquals("GET", request.method)
            reads++
            if (reads == 1) {
                FakeHttpResponse(200, """{"authenticated":true,"csrf":"restored"}""")
            } else {
                // A normal login completes while the previous session read is in flight.
                api.cookieJar.saveFromResponse(url, listOf(cookie.value("new").build()))
                api.csrfToken = "new-session"
                FakeHttpResponse(200, """{"authenticated":false}""")
            }
        }
        assertNull(api.restoreSession())
        api.cookieJar.saveFromResponse(url, listOf(cookie.expiresAt(1L).build()))
        assertNull(api.restoreSession())
        assertEquals(0, reads)
        api.cookieJar.saveFromResponse(url, listOf(cookie.expiresAt(Long.MAX_VALUE).build()))
        assertTrue(api.restoreSession()?.authenticated == true)
        assertEquals("restored", api.csrfToken)
        assertNull(api.restoreSession())
        assertEquals("new-session", api.csrfToken)
        assertEquals(2, reads)
    }

    @Test fun deviceProofWithoutAnAuthenticatedSessionDoesNotBlameOrRetryThePassword() = runBlocking {
        val requests = mutableListOf<String>()
        val client = inMemoryApi { request ->
            requests += "${request.method} ${request.path}"
            if (request.path == "/api/v1/pairing") FakeHttpResponse(200, "{}")
            else FakeHttpResponse(200, """{"authenticated":false}""")
        }
        val bindings = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
            override val api = client
        }
        val vm = OwnMeshViewModel(Application(), bindings, false, { error("no remote") }, false)
        vm.completeDeviceLogin(buildJsonObject { put("purpose", "login") })
        val state = vm.state.value
        assertFalse(state.authenticated)
        assertFalse(state.login.busy)
        assertEquals("errors.sessionInvalid", state.login.errorKey)
        assertEquals(listOf("POST /api/v1/pairing", "GET /api/v1/session"), requests)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun loginAndResumeUseDeviceDatesWithoutFetchingOverviewOrThePermissionsEditor() = runBlocking {
        var now = Instant.parse("2025-01-01T00:00:00Z")
        var date = "Wed, 01 Jan 2025 00:03:00 GMT"
        val server = AuthFlowServer()
        val client = inMemoryApi { request ->
            val response = server.handle(request)
            if (request.path == "/api/v1/devices") {
                FakeHttpResponse(200, "[]", listOf("Date" to date))
            } else response
        }
        val bindings = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
            override val api = client
            override var record: OnboardingRecord? = null
        }
        Dispatchers.setMain(Dispatchers.Unconfined)
        try {
            val vm = OwnMeshViewModel(Application(), bindings, false, { error("no remote") }, false, clock = { now })
            vm.login(LOGIN_PASSWORD, LOGIN_TOTP)
            withTimeout(5000) { vm.state.first { it.securityErrorKey != null } }
            assertEquals(1, server.requests.count { it.path == "/api/v1/devices" })
            assertFalse(server.requests.any { it.path == "/api/v1/overview" })
            assertTrue(vm.state.value.clockSkewHint)
            vm.onAppBackground()
            now = now.plusSeconds(6)
            date = "invalid"
            vm.onAppForeground()
            val resumed = withTimeout(5000) { vm.state.first { !it.devicesLoading && !it.clockSkewHint } }
            assertNull(resumed.devicesErrorKey)
            assertEquals(2, server.requests.count { it.path == "/api/v1/devices" })
            assertFalse(server.requests.any { it.path == "/api/v1/overview" })
            assertFalse(server.requests.any { it.path == "/api/v1/access" })
            vm.loadAccess()
            assertEquals(1, server.requests.count { it.path == "/api/v1/access" })
        } finally {
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun blockedDeviceDirectoryCannotDelayOrUndoAnInventoryDenial() = runBlocking {
        val devices = CountDownLatch(1)
        val release = CountDownLatch(1)
        val server = AuthFlowServer()
        val client = inMemoryApi { request ->
            when (request.path) {
                "/api/v1/devices" -> {
                    if (server.requests.any { it.path == "/api/v1/devices" }) {
                        devices.countDown()
                        check(release.await(5, TimeUnit.SECONDS))
                    } else return@inMemoryApi server.handle(request)
                    problem(503, "unavailable")
                }
                "/api/v1/inventory" -> {
                    check(devices.await(5, TimeUnit.SECONDS))
                    problem(403, "restore_quarantined")
                }
                else -> server.handle(request)
            }
        }
        val bindings = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
            override val api = client
            override var record: OnboardingRecord? = null
        }
        Dispatchers.setMain(Dispatchers.Unconfined)
        try {
            val vm = OwnMeshViewModel(Application(), bindings, false, { error("no remote") }, false)
            vm.login(LOGIN_PASSWORD, LOGIN_TOTP)
            withTimeout(5000) { vm.state.first { it.securityErrorKey != null } }
            val before = vm.state.value.devicesErrorKey
            bindings.record = OnboardingRecord(
                purpose = "reauth", deviceId = "phone", deviceName = "Phone", deviceKind = "client",
                instanceId = "demo", origin = "", portalOrigin = "", internalOrigin = "", subscriptionUrl = "",
                token = "", authorityKeys = emptyList(), fingerprint = "", issuedAt = "", expires = "",
                bundleConsumed = true,
            )
            val refresh = async { vm.loadDevicesAndInventory() }
            withTimeout(2500) { vm.state.first { it.restoreQuarantined } }
            release.countDown()
            refresh.await()
            assertTrue(vm.state.value.restoreQuarantined)
            assertEquals(before, vm.state.value.devicesErrorKey)
        } finally {
            release.countDown()
            Dispatchers.resetMain()
        }
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test fun foregroundDoesNotSupersedeAnInFlightDenial() = runBlocking {
        val first = CountDownLatch(1)
        val release = CountDownLatch(1)
        val server = AuthFlowServer()
        val client = inMemoryApi { request ->
            val response = server.handle(request)
            if (request.path == "/api/v1/devices" && first.count > 0) {
                first.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                problem(403, "restore_quarantined")
            } else response
        }
        val bindings = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
            override val api = client
            override var record: OnboardingRecord? = null
        }
        var now = Instant.now()
        Dispatchers.setMain(Dispatchers.Unconfined)
        try {
            val vm = OwnMeshViewModel(Application(), bindings, false, { error("no remote") }, false, clock = { now })
            vm.login(LOGIN_PASSWORD, LOGIN_TOTP)
            assertTrue(first.await(5, TimeUnit.SECONDS))
            vm.onAppBackground()
            now = now.plusSeconds(6)
            vm.onAppForeground()
            release.countDown()
            val result = withTimeout(5000) { vm.state.first { !it.devicesLoading } }
            assertEquals(1, server.requests.count { it.path == "/api/v1/devices" })
            assertTrue(result.restoreQuarantined)
        } finally {
            release.countDown()
            Dispatchers.resetMain()
        }
    }

    @Test fun savedGrantSurvivesTheMatchingRefreshOnly() = checkGrantFeedback(stepUp = false)

    @Test fun stepUpSaveDoesNotConfirmTheTargetSelectedWhileWaiting() = checkGrantFeedback(stepUp = true)

    @OptIn(ExperimentalCoroutinesApi::class)
    private fun checkGrantFeedback(stepUp: Boolean) = runBlocking {
        val server = AuthFlowServer(simulateStepUpErrors = false).apply { fresh = !stepUp }
        val saving = CountDownLatch(1)
        val release = CountDownLatch(1)
        var revision = 1
        val client = inMemoryApi { request ->
            if (request.path == "/api/v1/access") {
                val grant = if (revision == 2) "control" else "view"
                FakeHttpResponse(200, """{
                  "sources":[{"name":"dev_src"}],"targets":[{"name":"dev_dst"},{"name":"lab"}],
                  "rules":[{"source":"dev_src","target":"dev_dst","remote":"$grant","files":"read","clipboard":true}],
                  "policy_revision":$revision
                }""")
            } else server.handle(request).also { response ->
                if (request.path == ACTION_PATH && response.status == 200) {
                    saving.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    revision = 2
                }
            }
        }
        val bindings = object : AppContainerBindings by RemoteOnlyContainer(FakeRemoteEngine()) {
            override val api = client
            override var record: OnboardingRecord? = null
        }
        Dispatchers.setMain(Dispatchers.Unconfined)
        try {
            val vm = OwnMeshViewModel(Application(), bindings, false, { error("no remote") }, false)
            vm.login(LOGIN_PASSWORD, LOGIN_TOTP)
            withTimeout(5000) { vm.state.first { it.authenticated } }
            vm.refreshAccess()
            withTimeout(5000) { vm.state.first { it.access?.policyRevision == 1L } }
            vm.selectSource("dev_src")
            vm.selectTarget("dev_dst")
            vm.editRemotePermission(RemoteAccess.CONTROL)
            vm.editClipboard(true)
            vm.saveGrant()
            if (stepUp) {
                withTimeout(5000) { vm.state.first { it.stepUp.visible } }
                vm.submitStepUp(STEPUP_PASSWORD, STEPUP_TOTP)
            }
            assertTrue(saving.await(5, TimeUnit.SECONDS))
            if (stepUp) vm.selectTarget("lab")
            release.countDown()
            val updated = withTimeout(5000) { vm.state.first { it.access?.policyRevision == 2L } }
            assertNull(updated.accessMessageKey)
            if (stepUp) {
                assertFalse(vm.currentDraft()!!.savedOnce)
                vm.selectTarget("dev_dst")
            }
            assertTrue(vm.currentDraft()!!.savedOnce)
            revision = 3
            vm.loadAccess()
            assertFalse(vm.currentDraft()!!.savedOnce)
        } finally {
            release.countDown()
            Dispatchers.resetMain()
        }
    }

    @Test
    fun loginFreshStepUpFailuresAndSingleRetryFlow() = runBlocking {
        val server = AuthFlowServer()
        val api = inMemoryApi(server::handle)

        // Invalid login stays inline and never creates a session or CSRF basis.
        val badLogin = expectApiException { api.login("wrong-login-password", "000000") }
        assertEquals(401, badLogin.problem?.status)
        assertEquals("invalid_credentials", badLogin.problem?.code)
        assertEquals(
            AuthOutcome.LOGIN_INLINE_INVALID_CREDENTIALS,
            StepUpDispatcher.classify(AuthEndpoint.LOGIN, 401, "invalid_credentials"),
        )
        assertNull(api.csrfToken)
        assertTrue(api.cookieJar.names().isEmpty())

        val session = api.login(LOGIN_PASSWORD, LOGIN_TOTP)
        assertTrue(session.authenticated)
        assertFalse(session.fresh)
        assertEquals(SESSION_CSRF, session.csrf)
        assertEquals(Instant.parse("2026-01-01T01:00:00Z"), session.sessionExpiresAt)
        assertSessionPresent(api)

        // GET /session uses the real `_session_payload` shape: session:{id, expires_at}, totp_required.
        val current = api.getSession()
        assertTrue(current.authenticated)
        assertEquals(SESSION_CSRF, current.csrf)
        assertFalse(current.fresh)
        assertNull(current.freshUntil)
        assertEquals("sess_1", current.sessionId)
        assertEquals(Instant.parse("2026-01-01T01:00:00Z"), current.sessionExpiresAt)
        assertEquals("dev_phone_a", current.deviceId)
        assertEquals("phone", current.deviceName)
        assertTrue(current.totpRequired)
        assertTrue(current.https)

        val draft = AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true)
        var dialog = StepUpDialogState.hidden()
        var pendingAction: (suspend () -> Unit)? = null

        // A non-fresh session gets 403 fresh_login_required on a sensitive save.
        val first = expectApiException { api.putAccessRule("dev_src", "dev_dst", draft) }
        assertEquals(403, first.problem?.status)
        assertEquals("fresh_login_required", first.problem?.code)
        assertEquals(
            AuthOutcome.PROMPT_STEP_UP,
            StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 403, "fresh_login_required"),
        )
        pendingAction = { api.putAccessRule("dev_src", "dev_dst", draft) }
        dialog = StepUpDialogState(
            visible = true,
            actionLabelKey = "permissions.save",
            draftPreserved = true,
        )
        assertEquals(AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true), draft)
        assertTrue(dialog.visible && dialog.draftPreserved)
        assertSessionPresent(api)
        assertEquals(1, server.actionAttempts)

        // Wrong step-up password: inline failure, draft/session kept, no retry.
        val busy1 = StepUpReducer.onSubmit(dialog)
        val wrongStepUp = expectApiException { api.stepUp("wrong-stepup-password", "000000") }
        assertEquals(403, wrongStepUp.problem?.status)
        assertEquals("step_up_failed", wrongStepUp.problem?.code)
        val outcome1 = StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 403, "step_up_failed")
        assertEquals(AuthOutcome.STEP_UP_INLINE_FAILED, outcome1)
        val failed = StepUpReducer.onResult(busy1, outcome1, wrongStepUp.problem?.retryAfterSeconds)
        assertInlineStepUpFailure(failed, AuthOutcome.STEP_UP_INLINE_FAILED, retryAfter = null, passwordCleared = true)
        assertSessionPresent(api)
        assertEquals(1, server.actionAttempts)
        assertEquals(draft, AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true))

        // Rate-limited step-up: inline countdown, draft/session kept, no retry.
        val busy2 = StepUpReducer.onSubmit(failed.dialog)
        val limited = expectApiException { api.stepUp(STEPUP_PASSWORD, "000001") }
        assertEquals(429, limited.problem?.status)
        assertEquals("rate_limited", limited.problem?.code)
        assertEquals(30, limited.problem?.retryAfterSeconds)
        val outcome2 = StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 429, "rate_limited")
        assertEquals(AuthOutcome.INLINE_RATE_LIMITED, outcome2)
        val rateLimited = StepUpReducer.onResult(busy2, outcome2, limited.problem?.retryAfterSeconds)
        assertInlineStepUpFailure(rateLimited, AuthOutcome.INLINE_RATE_LIMITED, retryAfter = 30, passwordCleared = false)
        assertSessionPresent(api)
        assertEquals(1, server.actionAttempts)

        // Correct password + TOTP succeeds, then the original action retries exactly once.
        val busy3 = StepUpReducer.onSubmit(rateLimited.dialog)
        val steppedUp = api.stepUp(STEPUP_PASSWORD, STEPUP_TOTP)
        assertTrue(steppedUp.fresh)
        assertEquals(Instant.parse("2026-01-01T00:05:00Z"), steppedUp.freshUntil)
        val outcome3 = StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 200, null)
        assertEquals(AuthOutcome.RETRY_ORIGINAL, outcome3)
        val retry = StepUpReducer.onResult(busy3, outcome3)
        assertTrue(retry.retryOriginalAction)
        assertFalse(retry.expireSession)
        assertFalse(retry.dialog.visible)
        val freshness = SessionFreshness(authenticated = true, fresh = steppedUp.fresh, freshUntil = steppedUp.freshUntil)
        assertTrue(freshness.isFresh(Instant.parse("2026-01-01T00:04:00Z")))
        assertSessionPresent(api)
        assertEquals(1, server.actionAttempts)

        val action = requireNotNull(pendingAction)
        pendingAction = null
        action()
        assertEquals(2, server.actionAttempts)
        assertNull(pendingAction)
        assertEquals(draft, AccessGrant(RemoteAccess.CONTROL, FilesAccess.READ, clipboard = true))
        assertSessionPresent(api)

        val recorded = server.requests
        assertEquals(8, recorded.size)
        assertEquals(listOf("/api/v1/session", "/api/v1/session"), recorded.take(2).map { it.path })
        assertNull(recorded[0].csrf)
        assertNull(recorded[0].cookie)
        assertNull(recorded[1].csrf)
        assertNull(recorded[1].cookie)
        assertEquals("GET", recorded[2].method)
        assertEquals("/api/v1/session", recorded[2].path)
        assertNull(recorded[2].csrf)
        assertEquals(SESSION_COOKIE, recorded[2].cookie)
        val actionRequests = recorded.filter { it.method == "PUT" && it.path == ACTION_PATH }
        assertEquals(2, actionRequests.size)
        assertEquals(actionRequests[0].body, actionRequests[1].body)
        assertTrue(actionRequests.all { it.csrf == SESSION_CSRF && it.cookie == SESSION_COOKIE && it.origin == "https://control.example" })
        val stepUpRequests = recorded.filter { it.path == "/api/v1/session/step-up" }
        assertEquals(3, stepUpRequests.size)
        assertTrue(stepUpRequests.all { it.csrf == SESSION_CSRF && it.cookie == SESSION_COOKIE })
        assertTrue(stepUpRequests.last().body.contains(STEPUP_PASSWORD))
        assertTrue(stepUpRequests.last().body.contains(STEPUP_TOTP))
    }

    @Test
    fun onlySessionInvalid401ExpiresSession() = runBlocking {
        val server = AuthFlowServer()
        val api = inMemoryApi(server::handle)
        assertTrue(api.login(LOGIN_PASSWORD, LOGIN_TOTP).authenticated)

        // A different 401 code is inline and does not expire the session.
        server.protectedOverride = problem(401, "unauthenticated")
        val unauthorized = expectApiException { api.revokeTrustedDevice("ta_kid") }
        assertEquals(401, unauthorized.problem?.status)
        assertEquals("unauthenticated", unauthorized.problem?.code)
        assertEquals(
            AuthOutcome.INLINE_OTHER,
            StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 401, "unauthenticated"),
        )
        assertSessionPresent(api)

        // 401 session_invalid is the only expiry trigger; the client clears on clearSession().
        server.protectedOverride = problem(401, "session_invalid")
        val expired = expectApiException { api.revokeTrustedDevice("ta_kid") }
        assertEquals(401, expired.problem?.status)
        assertEquals("session_invalid", expired.problem?.code)
        val adminOutcome = StepUpDispatcher.classify(AuthEndpoint.ADMIN_API, 401, "session_invalid")
        assertEquals(AuthOutcome.SESSION_EXPIRED, adminOutcome)
        assertTrue(StepUpReducer.onResult(StepUpDialogState(visible = true), adminOutcome).expireSession)
        api.clearSession()
        assertNull(api.csrfToken)
        assertTrue(api.cookieJar.names().isEmpty())

        // The same rule applies to the step-up endpoint itself.
        server.protectedOverride = null
        assertTrue(api.login(LOGIN_PASSWORD, LOGIN_TOTP).authenticated)
        server.stepUpOverride = problem(401, "session_invalid")
        val open = StepUpReducer.onSubmit(StepUpDialogState(visible = true, actionLabelKey = "permissions.save"))
        val stepUpExpired = expectApiException { api.stepUp(STEPUP_PASSWORD, STEPUP_TOTP) }
        assertEquals(401, stepUpExpired.problem?.status)
        assertEquals("session_invalid", stepUpExpired.problem?.code)
        val stepOutcome = StepUpDispatcher.classify(AuthEndpoint.STEP_UP, 401, "session_invalid")
        assertEquals(AuthOutcome.SESSION_EXPIRED, stepOutcome)
        val transition = StepUpReducer.onResult(open, stepOutcome)
        assertTrue(transition.expireSession)
        assertFalse(transition.retryOriginalAction)
        assertFalse(transition.dialog.visible)
        api.clearSession()
        assertNull(api.csrfToken)
        assertTrue(api.cookieJar.names().isEmpty())
    }

    private fun assertSessionPresent(api: OwnMeshApiClient) {
        assertEquals(SESSION_CSRF, api.csrfToken)
        assertEquals(setOf("mesh_admin_session"), api.cookieJar.names())
    }

    private fun assertInlineStepUpFailure(
        transition: StepUpTransition,
        inline: AuthOutcome,
        retryAfter: Int?,
        passwordCleared: Boolean,
    ) {
        assertFalse(transition.expireSession)
        assertFalse(transition.retryOriginalAction)
        assertTrue(transition.dialog.visible)
        assertTrue(transition.dialog.draftPreserved)
        assertFalse(transition.dialog.busy)
        assertEquals(inline, transition.dialog.inlineError)
        assertEquals(retryAfter, transition.dialog.retryAfterSeconds)
        assertEquals(passwordCleared, transition.dialog.passwordCleared)
    }
}

private data class FakeHttpResponse(
    val status: Int,
    val body: String = "",
    val headers: List<Pair<String, String>> = emptyList(),
)

private data class RecordedRequest(
    val method: String,
    val path: String,
    val csrf: String?,
    val cookie: String?,
    val origin: String?,
    val body: String,
)

private fun problem(status: Int, code: String, retryAfterSeconds: Int? = null): FakeHttpResponse {
    val body = buildJsonObject {
        put("type", "about:blank")
        put("title", "synthetic")
        put("status", status)
        put("code", code)
        if (retryAfterSeconds != null) put("retry_after_s", retryAfterSeconds)
    }.toString()
    return FakeHttpResponse(status, body, listOf("Content-Type" to "application/problem+json"))
}

private class AuthFlowServer(private val simulateStepUpErrors: Boolean = true) {
    val requests = java.util.concurrent.CopyOnWriteArrayList<RecordedRequest>()
    var stepUpAttempts = 0
    var actionAttempts = 0
    var fresh = false
    var protectedOverride: FakeHttpResponse? = null
    var stepUpOverride: FakeHttpResponse? = null

    fun handle(request: RecordedRequest): FakeHttpResponse {
        requests += request
        return when {
            request.method == "POST" && request.path == "/api/v1/session" -> login(request)
            request.method == "GET" && request.path == "/api/v1/session" -> session(request)
            request.method == "POST" && request.path == "/api/v1/session/step-up" -> stepUp(request)
            request.method == "PUT" && request.path == ACTION_PATH -> action(request)
            request.method == "DELETE" && request.path.startsWith("/api/v1/trusted-devices/") -> protectedCall(request)
            else -> problem(404, "not_found")
        }
    }

    private fun login(request: RecordedRequest): FakeHttpResponse {
        val body = parseObject(request.body)
        return if (body.str("password") == LOGIN_PASSWORD && body.str("code") == LOGIN_TOTP) {
            FakeHttpResponse(
                status = 200,
                body = """{"authenticated":true,"csrf":"$SESSION_CSRF","device":{"id":"dev_phone_a","name":"phone","kind":"client"},"expires_at":"2026-01-01T01:00:00Z","fresh":false,"fresh_until":null}""",
                headers = listOf(
                    "Content-Type" to "application/json",
                    "Set-Cookie" to "$SESSION_COOKIE; Path=/; HttpOnly; Secure",
                ),
            )
        } else {
            problem(401, "invalid_credentials")
        }
    }

    private fun session(request: RecordedRequest): FakeHttpResponse =
        if (request.cookie == SESSION_COOKIE) {
            FakeHttpResponse(
                status = 200,
                body = """{"authenticated":true,"csrf":"$SESSION_CSRF","device":{"id":"dev_phone_a","name":"phone","kind":"client","status":"active"},"totp_required":true,"https":true,"fresh":false,"fresh_until":null,"session":{"id":"sess_1","expires_at":"2026-01-01T01:00:00Z"}}""",
            )
        } else {
            FakeHttpResponse(
                status = 200,
                body = """{"authenticated":false,"totp_required":true,"https":true,"fresh":false,"fresh_until":null}""",
            )
        }

    private fun stepUp(request: RecordedRequest): FakeHttpResponse {
        if (!authorized(request)) return problem(403, "csrf_failed")
        stepUpOverride?.let {
            stepUpOverride = null
            return it
        }
        stepUpAttempts++
        if (simulateStepUpErrors && stepUpAttempts == 1) return problem(403, "step_up_failed")
        if (simulateStepUpErrors && stepUpAttempts == 2) return problem(429, "rate_limited", retryAfterSeconds = 30)
        val body = parseObject(request.body)
        return if (body.str("password") == STEPUP_PASSWORD && body.str("code") == STEPUP_TOTP) {
            fresh = true
            FakeHttpResponse(200, """{"fresh":true,"fresh_until":"2026-01-01T00:05:00Z"}""")
        } else {
            problem(403, "step_up_failed")
        }
    }

    private fun action(request: RecordedRequest): FakeHttpResponse {
        if (!authorized(request)) return problem(403, "csrf_failed")
        actionAttempts++
        protectedOverride?.let { return it }
        if (!fresh) return problem(403, "fresh_login_required")
        val expected = buildJsonObject {
            put("remote", "control")
            put("files", "read")
            put("clipboard", true)
        }
        return if (parseObject(request.body) == expected) FakeHttpResponse(200, "{}") else problem(422, "validation_failed")
    }

    private fun protectedCall(request: RecordedRequest): FakeHttpResponse {
        if (!authorized(request)) return problem(403, "csrf_failed")
        protectedOverride?.let { return it }
        return FakeHttpResponse(200, "{}")
    }

    private fun authorized(request: RecordedRequest): Boolean =
        request.cookie == SESSION_COOKIE && request.csrf == SESSION_CSRF
}

private fun parseObject(text: String): JsonObject =
    if (text.isBlank()) JsonObject(emptyMap()) else Json.parseToJsonElement(text) as JsonObject

private fun JsonObject.str(key: String): String? =
    (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

private suspend fun expectApiException(block: suspend () -> Unit): ApiException {
    try {
        block()
    } catch (error: ApiException) {
        return error
    }
    throw AssertionError("expected ApiException")
}

/** Test-only in-memory HTTP boundary; no socket or DNS is opened. */
private fun inMemoryApi(handler: (RecordedRequest) -> FakeHttpResponse): OwnMeshApiClient {
    val cookieJar = InMemoryCookieJar()
    val client = OkHttpClient.Builder()
        .cookieJar(cookieJar)
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .addInterceptor { chain ->
            val original = chain.request()
            val cookies = cookieJar.loadForRequest(original.url)
            val request = if (cookies.isEmpty()) original else original.newBuilder()
                .header("Cookie", cookies.joinToString("; ") { "${it.name}=${it.value}" })
                .build()
            val buffer = Buffer()
            request.body?.writeTo(buffer)
            val path = request.url.encodedPath + (request.url.encodedQuery?.let { "?$it" } ?: "")
            val spec = handler(
                RecordedRequest(
                    method = request.method,
                    path = path,
                    csrf = request.header("X-CSRF-Token"),
                    cookie = request.header("Cookie"),
                    origin = request.header("Origin"),
                    body = buffer.readUtf8(),
                )
            )
            val response = Response.Builder()
                .request(request)
                .protocol(Protocol.HTTP_1_1)
                .code(spec.status)
                .message(if (spec.status in 200..299) "OK" else "HTTP ${spec.status}")
                .apply { spec.headers.forEach { (name, value) -> addHeader(name, value) } }
                .body(spec.body.toResponseBody("application/json".toMediaType()))
                .build()
            val saved = response.headers("Set-Cookie").mapNotNull { Cookie.parse(request.url, it) }
            if (saved.isNotEmpty()) cookieJar.saveFromResponse(request.url, saved)
            response
        }
        .build()
    return OwnMeshApiClient(
        baseUrlProvider = { BASE_URL },
        cookieJar = cookieJar,
        testTransportFactory = { client },
    )
}
