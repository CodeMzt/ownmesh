// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import java.security.KeyStore
import java.time.Instant
import java.util.Base64
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import okio.Buffer
import org.junit.Assert.*
import org.junit.Test
import test.ownmesh.app.data.api.OwnMeshApiClient
import test.ownmesh.app.data.api.TlsPins
import test.ownmesh.app.data.api.normalizeDeviceAction
import test.ownmesh.app.data.api.normalizeRevokedDevice

/** Pure request construction, intent lifecycle and contract parsing with no network or Android runtime. */
class DeviceIntentTest {
    private val origin = "https://admin.example.test"
    private val pins = TlsPins()
    private val api = OwnMeshApiClient({ "$origin/api/v1" }, pins)
    private val tag = "\"17-0123456789abcdef\""

    private fun apiError(status: Int, code: String) = ApiException(problem = Problem(status, code))

    @Test fun contractFormatIsAsciiAndBounded() {
        val contract = TestSupport.json("actions.json").getValue("idempotency").jsonObject
        assertEquals("Idempotency-Key", contract.getValue("header").jsonPrimitive.content)
        assertEquals(3, contract.getValue("required_for").jsonArray.size)
        assertTrue(contract.getValue("one_time_secret_replay").jsonPrimitive.content.contains("replay_secret_omitted=true"))
        val format = Regex(contract.getValue("format").jsonPrimitive.content)
        for (key in listOf("a".repeat(7), "a".repeat(8), "a".repeat(128), "a".repeat(129),
            "12345-_A", "1234567é", "1234567中", "abcdefgh\n", "abcdefgh.", Ids.idempotencyKey())) {
            assertEquals(format.matches(key), Ids.isIdempotencyKey(key))
        }
    }

    @Test fun freshRetryPreservesExactlyOneHeaderAndRequestBody() = runBlocking {
        val create = Json.parseToJsonElement("""{"name":"client","kind":"client","platform":"android"}""")
        val revoke = Json.parseToJsonElement("""{"action":"revoke","confirmation":"client"}""")
        val seen = mutableSetOf<String>()
        for ((method, path, body) in listOf(
            Triple("POST", "/devices", create),
            Triple("POST", "/devices/client/actions", revoke),
            Triple("DELETE", "/devices/client", null),
        )) {
            val ledger = DeviceIntentLedger()
            val scope = ledger.beginSession()
            val id = DeviceWriteIntentId(
                operation = if (method == "DELETE") "delete" else if (path == "/devices") "create" else "action",
                target = if (path.startsWith("/devices/")) "client" else null,
                action = if (path.endsWith("/actions")) DeviceAction.REVOKE else null,
            )
            val conditional = if (method == "DELETE") mapOf("If-Match" to tag) else emptyMap()
            val intent = requireNotNull(ledger.intent(scope, id) { key ->
                api.prepareRequest(method, path, body, idempotencyKey = key, extraHeaders = conditional)
            })
            val first = intent.submit()
            val key = first.headers.values("Idempotency-Key").single()
            assertTrue(Ids.isIdempotencyKey(key) && seen.add(key))
            assertEquals("/api/v1$path", first.url.encodedPath)
            assertEquals(method, first.method)
            if (method == "DELETE") {
                assertEquals(tag, first.header("If-Match"))
                assertNull(first.body)
            }
            val pending = mutableListOf<DeviceIntent<Request>>()
            val stepUpSucceeded = requireNotNull(intent.afterStepUp { pending += it })
            stepUpSucceeded()
            stepUpSucceeded()
            val retried = pending.single()
            assertNull(retried.afterStepUp { fail("second step-up") })
            val second = retried.submit()
            assertTrue(second.headers.values("Idempotency-Key").single() == key)
            assertEquals(first.url, second.url)
            assertEquals(first.header("If-Match"), second.header("If-Match"))
            val a = Buffer()
            val b = Buffer()
            first.body?.writeTo(a)
            second.body?.writeTo(b)
            assertTrue(a == b)
            // The same exact intent still maps to the same key until a definite outcome settles it.
            assertEquals(key, requireNotNull(ledger.intent(scope, id) { it }).key)
            // A changed request body is a different intent and must never reuse the key.
            if (method == "POST" && path == "/devices/client/actions") {
                val changed = id.copy(fields = mapOf("confirmation" to "other"))
                assertNotEquals(key, requireNotNull(ledger.intent(scope, changed) { it }).key)
            }
            assertTrue(intent.complete())
            assertNotEquals(key, requireNotNull(ledger.intent(scope, id) { it }).key)
        }
    }

    @Test fun conflictingOrMissingHeadersNeverBuild() {
        val key = Ids.idempotencyKey()
        for (path in listOf("/devices", "/devices/name/actions")) {
            for (bad in listOf(null, "short", "1234567中", "1234567?", "a".repeat(129))) {
                assertThrows(ApiException::class.java) { api.prepareRequest("POST", path, idempotencyKey = bad) }
            }
            assertThrows(ApiException::class.java) {
                api.prepareRequest("POST", path, idempotencyKey = key, extraHeaders = mapOf("iDEMPotency-kEY" to key))
            }
        }
        for (bad in listOf("", "*", "W/$tag", "$tag, $tag")) {
            assertThrows(ApiException::class.java) {
                api.prepareRequest("DELETE", "/devices/client", idempotencyKey = key, extraHeaders = mapOf("If-Match" to bad))
            }
        }
        assertThrows(ApiException::class.java) {
            api.prepareRequest("DELETE", "/devices/client", extraHeaders = mapOf("If-Match" to tag))
        }
        assertThrows(ApiException::class.java) {
            api.prepareRequest("DELETE", "/devices/client", JsonObject(emptyMap()), idempotencyKey = key, extraHeaders = mapOf("If-Match" to tag))
        }
        assertNull(api.prepareRequest("GET", "/devices").header("Idempotency-Key"))
        assertNull(api.prepareRequest("DELETE", "/session").header("Idempotency-Key"))
    }

    @Test fun uncertainOutcomesKeepTheKeyAndTerminalOutcomesReleaseIt() {
        val ledger = DeviceIntentLedger()
        val scope = ledger.beginSession()
        val id = DeviceWriteIntentId("action", "dev-1", DeviceAction.ROTATE_TOKEN)
        fun newIntent() = requireNotNull(ledger.intent(scope, id) { "ok" })

        val retained = listOf(
            ApiException(transport = TransportError.TIMEOUT),
            ApiException(transport = TransportError.NETWORK),
            ApiException(transport = TransportError.TLS),
            ApiException(transport = TransportError.INVALID_RESPONSE),
            ApiException(transport = TransportError.OVERSIZE),
            apiError(503, "unavailable"),
            apiError(504, "headscale_timeout"),
            apiError(429, "rate_limited"),
            apiError(408, "request_timeout"),
            apiError(409, "idempotency_in_progress"),
            apiError(403, "fresh_login_required"),
            null,
        )
        for (error in retained) {
            assertTrue("keep ${error?.code}", DeviceWriteRetry.keepKey(error))
            val intent = newIntent()
            if (error != null) assertTrue(intent.fail(error)) else assertTrue(intent.isActive())
            assertTrue(intent.isActive())
            assertEquals("same key after ${error?.code}", intent.key, newIntent().key)
            assertTrue(intent.complete())
        }

        val terminal = listOf(
            apiError(400, "invalid_request"),
            apiError(401, "session_invalid"),
            apiError(403, "action_not_allowed"),
            apiError(404, "not_found"),
            apiError(409, "idempotency_conflict"),
            apiError(409, "device_state_invalid"),
            apiError(409, "conflict"),
            apiError(412, "precondition_failed"),
            apiError(422, "validation_failed"),
        )
        for (error in terminal) {
            assertFalse("release ${error.code}", DeviceWriteRetry.keepKey(error))
            val intent = newIntent()
            val oldKey = intent.key
            assertTrue(intent.fail(error))
            assertFalse(intent.isActive())
            assertNotEquals("new key after ${error.code}", oldKey, newIntent().key)
            // clear the replacement entry before the next case
            val replacement = newIntent()
            assertTrue(replacement.fail(apiError(400, "invalid_request")))
        }

        assertTrue(DeviceWriteRetry.refreshAfterFailure(apiError(409, "idempotency_conflict")))
        assertTrue(DeviceWriteRetry.refreshAfterFailure(apiError(412, "precondition_failed")))
        assertTrue(DeviceWriteRetry.refreshAfterFailure(apiError(409, "device_state_invalid")))
        assertTrue(DeviceWriteRetry.refreshAfterFailure(apiError(404, "not_found")))
        assertFalse(DeviceWriteRetry.refreshAfterFailure(ApiException(transport = TransportError.TIMEOUT)))
        assertFalse(DeviceWriteRetry.refreshAfterFailure(apiError(403, "fresh_login_required")))

        val settled = newIntent()
        val settledKey = settled.key
        assertTrue(settled.complete())
        assertFalse(settled.complete())
        assertFalse(settled.isActive())
        assertEquals(0, ledger.size())
        assertNotEquals(settledKey, newIntent().key)
    }

    @Test fun changedIntentOrFieldOrderDeterminesKeyIdentity() {
        val ledger = DeviceIntentLedger()
        val scope = ledger.beginSession()
        fun keyOf(id: DeviceWriteIntentId): String = requireNotNull(ledger.intent(scope, id) { it }).key

        val create = DeviceWriteIntentId(
            operation = "create",
            fields = mapOf("name" to "phone", "kind" to "client", "platform" to "android", "display.title" to "My phone"),
        )
        val reordered = DeviceWriteIntentId(
            operation = "create",
            fields = linkedMapOf("display.title" to "My phone", "platform" to "android", "name" to "phone", "kind" to "client"),
        )
        val createdKey = keyOf(create)
        assertEquals(createdKey, keyOf(reordered))
        assertNotEquals(createdKey, keyOf(create.copy(fields = create.fields + ("display.title" to "Other"))))
        assertNotEquals(createdKey, keyOf(create.copy(fields = create.fields + ("name" to "tablet"))))
        assertNotEquals(createdKey, keyOf(create.copy(fields = create.fields + ("kind" to "target"))))

        val rename = DeviceWriteIntentId("action", "dev-1", DeviceAction.RENAME, mapOf("display_title" to "Alpha"))
        val renameKey = keyOf(rename)
        assertNotEquals(renameKey, keyOf(rename.copy(fields = mapOf("display_title" to "Beta"))))
        assertNotEquals(renameKey, keyOf(rename.copy(action = DeviceAction.DISABLE)))
        assertNotEquals(renameKey, keyOf(rename.copy(target = "dev-2")))
        assertNotEquals(renameKey, keyOf(rename.copy(operation = "delete")))

        // Different drafts and different session attempts never share an unresolved key.
        val otherScope = ledger.beginSession()
        val fresh = requireNotNull(ledger.intent(otherScope, rename) { it })
        assertNotEquals(renameKey, fresh.key)
        assertNull(ledger.intent(null, rename) { it })
    }

    @Test fun sessionSwitchInvalidatesInFlightResponseAndLateStepUpRetry() = runBlocking {
        val ledger = DeviceIntentLedger()
        val scopeA = ledger.beginSession()
        val id = DeviceWriteIntentId("action", "dev-1", DeviceAction.ENROLL)
        val started = CompletableDeferred<String>()
        val releaseResponse = CompletableDeferred<Unit>()
        val inFlight = requireNotNull(ledger.intent(scopeA, id) { key ->
            started.complete(key)
            releaseResponse.await()
            "one-time-locator-secret"
        })
        var resumed = 0
        val lateStepUpRetry = requireNotNull(inFlight.afterStepUp { resumed++ })
        val pending = async {
            val secret = inFlight.submit()
            secret to inFlight.complete()
        }
        val oldKey = started.await()
        assertTrue(Ids.isIdempotencyKey(oldKey))

        val scopeB = ledger.beginSession()
        assertFalse(inFlight.isActive())
        assertFalse(inFlight.scopeStillCurrent())
        releaseResponse.complete(Unit)
        val (secret, accepted) = pending.await()
        assertEquals("one-time-locator-secret", secret)
        assertFalse("late secret response must be dropped", accepted)
        assertFalse(ledger.isCurrent(scopeA))

        lateStepUpRetry()
        assertEquals("late step-up callback must not resume", 0, resumed)
        assertNull(inFlight.afterStepUp { resumed++ })
        assertNull(ledger.intent(scopeA, id) { "stale-session" })
        assertFalse(inFlight.complete())
        assertFalse(inFlight.fail(ApiException(transport = TransportError.TIMEOUT)))
        try {
            inFlight.submit()
            fail("stale intent must not send")
        } catch (_: DeviceIntentCancelledException) {
        }

        val newIntent = requireNotNull(ledger.intent(scopeB, id) { "fresh-session" })
        val newKey = newIntent.key
        assertNotEquals(oldKey, newKey)
        assertTrue(newIntent.isActive())
        // A stale handle from session A can never release or disturb session B's entry.
        assertFalse(inFlight.complete())
        assertFalse(inFlight.fail(apiError(400, "invalid_request")))
        assertTrue(newIntent.isActive())
        assertEquals(newKey, requireNotNull(ledger.intent(scopeB, id) { "fresh-session" }).key)

        ledger.endSession()
        assertFalse(newIntent.isActive())
        assertNull(ledger.intent(scopeB, id) { "signed-out" })
        assertTrue(newIntent.fail(apiError(503, "unavailable")).not())
    }

    @Test fun replayNeverRevealsOneTimeLocatorAndIssuedBundleContractIsParsed() {
        val vectors = TestSupport.json("bootstrap.json").getValue("vectors").jsonArray.map { it.jsonObject }
        val enrollVector = vectors.first {
            it.getValue("bundle").jsonObject.getValue("purpose").jsonPrimitive.content == "enroll"
        }
        val reauthVector = vectors.first {
            it.getValue("bundle").jsonObject.getValue("purpose").jsonPrimitive.content == "reauth"
        }

        fun issuedResponse(vector: JsonObject, status: String): JsonObject {
            val bundle = vector.getValue("bundle").jsonObject
            return buildJsonObject {
                put("ok", true)
                put("device", buildJsonObject {
                    put("id", bundle.getValue("device").jsonObject.getValue("id"))
                    put("name", bundle.getValue("device").jsonObject.getValue("name"))
                    put("kind", bundle.getValue("device").jsonObject.getValue("kind"))
                    put("status", status)
                    put("platform", "android")
                })
                put("bundle", vector.getValue("bundle"))
                put("locator", vector.getValue("locator"))
                put("fingerprint", vector.getValue("fingerprint"))
                put("fingerprint_display", vector.getValue("fingerprint_display"))
                put("bootstrap_id", bundle.getValue("bootstrap_id"))
                put("expires_at", bundle.getValue("expires"))
            }
        }

        val enrollRaw = issuedResponse(enrollVector, "pending")
        val enroll = normalizeDeviceAction(enrollRaw, now = Instant.parse("2026-01-01T00:00:00Z"))
        assertFalse(enroll.replayed)
        assertFalse(enroll.replaySecretOmitted)
        val enrollBundle = requireNotNull(enroll.bundle)
        assertEquals(enrollVector.getValue("locator").jsonPrimitive.content, enrollBundle.locator)
        assertEquals(enrollVector.getValue("fingerprint").jsonPrimitive.content, enrollBundle.fingerprint)
        assertEquals(BundlePurpose.ENROLL, enrollBundle.purpose)
        assertEquals(Instant.parse("2026-01-01T00:15:00Z"), enrollBundle.expires)
        assertEquals(
            PostActionHint.ShowEnrollBundle(enrollBundle.locator),
            DeviceActionPolicy.postActionHint(DeviceAction.ENROLL, enroll),
        )

        val reauthRaw = issuedResponse(reauthVector, "active")
        val reauth = normalizeDeviceAction(reauthRaw, now = Instant.parse("2026-01-01T00:00:00Z"))
        val reauthBundle = requireNotNull(reauth.bundle)
        assertEquals(reauthVector.getValue("locator").jsonPrimitive.content, reauthBundle.locator)
        assertEquals(reauthVector.getValue("fingerprint").jsonPrimitive.content, reauthBundle.fingerprint)
        assertEquals(BundlePurpose.REAUTH, reauthBundle.purpose)
        assertEquals(
            PostActionHint.ShowReauthBundle(reauthBundle.locator),
            DeviceActionPolicy.postActionHint(DeviceAction.ROTATE_TOKEN, reauth),
        )

        val device = enrollRaw.getValue("device")
        val replayBody = buildJsonObject {
            put("ok", true)
            put("device", device)
            put("replay_secret_omitted", true)
            // Hostile extras must be discarded on either replay signal.
            put("bundle", enrollRaw.getValue("bundle"))
            put("locator", enrollRaw.getValue("locator"))
            put("fingerprint", enrollRaw.getValue("fingerprint"))
        }
        val replay = normalizeDeviceAction(replayBody)
        assertTrue(replay.replayed)
        assertTrue(replay.replaySecretOmitted)
        assertNull(replay.bundle)
        assertEquals(PostActionHint.SecretOmitted, DeviceActionPolicy.postActionHint(DeviceAction.ENROLL, replay))
        assertEquals(PostActionHint.SecretOmitted, DeviceActionPolicy.postActionHint(DeviceAction.ROTATE_TOKEN, replay))

        val headerReplay = normalizeDeviceAction(JsonObject(replayBody - "replay_secret_omitted"), replayed = true)
        assertTrue(headerReplay.replayed)
        assertNull(headerReplay.bundle)
        assertEquals(PostActionHint.SecretOmitted, DeviceActionPolicy.postActionHint(DeviceAction.ROTATE_TOKEN, headerReplay))

        val headerOnIssued = normalizeDeviceAction(enrollRaw, replayed = true)
        assertTrue(headerOnIssued.replayed)
        assertNull(headerOnIssued.bundle)
        assertEquals(PostActionHint.SecretOmitted, DeviceActionPolicy.postActionHint(DeviceAction.ENROLL, headerOnIssued))

        val malformedMarker = normalizeDeviceAction(JsonObject(enrollRaw + ("replay_secret_omitted" to JsonPrimitive("false"))))
        assertTrue(malformedMarker.replaySecretOmitted)
        assertNull(malformedMarker.bundle)
        assertEquals(PostActionHint.SecretOmitted, DeviceActionPolicy.postActionHint(DeviceAction.ENROLL, malformedMarker))

        val resetReplay = normalizeDeviceAction(
            buildJsonObject {
                put("ok", true)
                put("device", device)
            },
            replayed = true,
        )
        assertTrue(resetReplay.replayed)
        assertFalse(resetReplay.replaySecretOmitted)
        assertNull(resetReplay.bundle)
        assertEquals(PostActionHint.Plain(DeviceAction.RESET_ENROLLMENT), DeviceActionPolicy.postActionHint(DeviceAction.RESET_ENROLLMENT, resetReplay))

        val credentialReplay = normalizeDeviceAction(
            buildJsonObject {
                put("ok", true)
                put("credential_epoch", 9)
                put("subscription_rev", 20)
            },
            replayed = true,
        )
        assertTrue(credentialReplay.replayed)
        assertFalse(credentialReplay.replaySecretOmitted)
        assertNull(credentialReplay.bundle)
        assertEquals(
            PostActionHint.CredentialMetadataOnly(9, 20),
            DeviceActionPolicy.postActionHint(DeviceAction.ROTATE_CREDENTIAL, credentialReplay),
        )
    }

    @Test fun replayCompletesIntentAndExplicitReissueUsesNewKey() {
        val ledger = DeviceIntentLedger()
        val scope = ledger.beginSession()
        val id = DeviceWriteIntentId("action", "dev-1", DeviceAction.ENROLL)
        val first = requireNotNull(ledger.intent(scope, id) { "first" })
        val oldKey = first.key
        // A retry that replays the original receipt completes the uncertain attempt without a secret.
        assertTrue(first.complete())
        assertEquals(0, ledger.size())
        val reissue = requireNotNull(ledger.intent(scope, id) { "reissue" })
        assertNotEquals(oldKey, reissue.key)
        assertTrue(reissue.isActive())
    }

    @Test fun siblingHandlesShareSettlementAndLateStepUpRetriesBecomeInert() = runBlocking {
        val ledger = DeviceIntentLedger()
        val scope = ledger.beginSession()
        val id = DeviceWriteIntentId("action", "dev-1", DeviceAction.ROTATE_TOKEN)
        val a = requireNotNull(ledger.intent(scope, id) { "a" })
        val b = requireNotNull(ledger.intent(scope, id) { "b" })
        assertEquals(a.key, b.key)
        var resumed = 0
        val retryA = requireNotNull(a.afterStepUp { resumed++ })
        assertTrue(a.complete())
        assertFalse(b.isActive())
        assertFalse(b.complete())
        assertFalse(b.fail(ApiException(transport = TransportError.TIMEOUT)))
        assertNull(a.afterStepUp { resumed++ })
        assertNull(b.afterStepUp { resumed++ })
        try {
            b.submit()
            fail("settled sibling handle must not submit")
        } catch (_: DeviceIntentCancelledException) {
        }
        retryA()
        assertEquals("step-up closure of a settled intent must be inert", 0, resumed)
        assertNotEquals(a.key, requireNotNull(ledger.intent(scope, id) { "new" }).key)

        // A terminal failure by one handle invalidates its sibling as well.
        val c = requireNotNull(ledger.intent(scope, id) { "c" })
        val d = requireNotNull(ledger.intent(scope, id) { "d" })
        assertEquals(c.key, d.key)
        assertTrue(c.fail(apiError(409, "device_state_invalid")))
        assertFalse(d.isActive())
        assertFalse(d.complete())

        // An uncertain failure keeps both handles bound to the same unresolved key.
        val e = requireNotNull(ledger.intent(scope, id) { "e" })
        val f = requireNotNull(ledger.intent(scope, id) { "f" })
        assertTrue(e.fail(ApiException(transport = TransportError.TIMEOUT)))
        assertTrue(f.isActive())
        assertEquals(e.key, f.key)
        assertEquals(e.key, requireNotNull(ledger.intent(scope, id) { "g" }).key)
        assertTrue(f.complete())
        assertFalse(e.isActive())
    }

    @Test fun unresolvedIntentsAreNeverSilentlyEvicted() {
        var counter = 0
        val ledger = DeviceIntentLedger { "idem_test_${(++counter).toString().padStart(4, '0')}" }
        val scope = ledger.beginSession()
        val ids = (1..40).map { DeviceWriteIntentId("action", "dev-$it", DeviceAction.ROTATE_CREDENTIAL) }
        val keys = ids.map { requireNotNull(ledger.intent(scope, it) { "ok" }).key }
        assertEquals(40, keys.toSet().size)
        assertEquals(40, ledger.size())
        // Retrying each unresolved intent still uses its original key after crossing 32 entries.
        ids.forEachIndexed { index, id ->
            assertEquals(keys[index], requireNotNull(ledger.intent(scope, id) { "retry" }).key)
        }
        assertEquals(40, ledger.size())
        val oldest = requireNotNull(ledger.intent(scope, ids.first()) { "retry" })
        assertEquals(keys.first(), oldest.key)
        assertTrue(oldest.complete())
        assertEquals(39, ledger.size())
        ledger.endSession()
        assertEquals(0, ledger.size())
        assertNull(ledger.intent(scope, ids.first()) { "stale" })
        assertNull(ledger.intent(scope, ids.last()) { "stale" })
    }

    @Test fun deleteResponseIsTheRevokedDeviceProjection() {
        val raw = Json.parseToJsonElement(
            """{"id":"dev_1","name":"phone","kind":"client","status":"revoked","platform":"android","addresses":[],"cleanup_pending":true}""",
        ).jsonObject
        val revoked = normalizeRevokedDevice(raw, Instant.parse("2026-01-01T00:00:00Z"))
        assertTrue(revoked.ok)
        assertEquals("dev_1", revoked.device?.id)
        assertEquals(DeviceStatus.REVOKED, revoked.device?.status)
        assertTrue(revoked.cleanupPending)
        assertNull(revoked.bundle)
        val replayed = normalizeRevokedDevice(raw, Instant.parse("2026-01-01T00:00:00Z"), replayed = true)
        assertTrue(replayed.replayed)
        assertEquals("dev_1", replayed.device?.id)
        assertNull(replayed.bundle)
    }

    @Test fun tlsPinHandlingRejectsUnusableCaAndIsolatesCopies() {
        val local = TlsPins()
        val client = OwnMeshApiClient({ "$origin/api/v1" }, local)
        val admin = "$origin/api/v1/devices".toHttpUrl()
        // Absent control CA keeps platform trust; a supplied but blank CA fails closed.
        assertFalse(local.pin(origin, null))
        assertNull(local.pinFor(origin))
        assertNotNull(client.httpClient(admin))
        assertFalse(local.pin("https://ADMIN.example.test:443/", ""))
        val marker = requireNotNull(local.pinFor(origin))
        assertTrue(marker.isEmpty())
        val blocked = assertThrows(ApiException::class.java) { client.httpClient(admin) }
        assertEquals(TransportError.TLS, blocked.transport)
        assertNull(blocked.cause)
        local.unpin("https://admin.example.test:443/")
        assertNull(local.pinFor(origin))
        assertNotNull(client.httpClient(admin))
    }

    @Test fun brokenPinInvalidatesTheCacheWithoutAPlatformTrustFallback() {
        val admin = "$origin/api/v1/devices".toHttpUrl()
        val other = "https://mesh.example.test/api/v1/well-known/mesh".toHttpUrl()
        val system = api.httpClient(admin)
        assertSame(system, api.httpClient(admin))
        assertNotSame(system, api.httpClient(other))
        assertFalse(pins.pin("https://ADMIN.example.test:443/", "not-a-certificate"))
        repeat(2) {
            val error = assertThrows(ApiException::class.java) { api.httpClient(admin) }
            assertEquals(TransportError.TLS, error.transport)
            assertNull(error.cause)
            assertNotNull(api.httpClient(other))
        }
        pins.unpin(origin)
        assertNotNull(api.httpClient(admin))
    }

    @Test fun configuredCaLivesOnlyInItsOwnOriginCache() {
        val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(null as KeyStore?)
        }.trustManagers.filterIsInstance<X509TrustManager>().first()
        val der = tm.acceptedIssuers.first().encoded
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(der)
        assertTrue(pins.pin(origin, encoded))
        val current = api.httpClient("$origin/api/v1/devices".toHttpUrl())
        assertSame(current, api.httpClient("$origin:443/api/v1/overview".toHttpUrl()))
        val alternate = api.httpClient("$origin:444/api/v1/devices".toHttpUrl())
        assertNotSame(current, alternate)
        assertNotSame(current.sslSocketFactory, alternate.sslSocketFactory)
        // Mutating a returned copy must not alter the pinned trust material.
        val copy = requireNotNull(pins.pinFor(origin))
        copy[0] = (copy[0].toInt() xor 0xFF).toByte()
        assertFalse(requireNotNull(pins.pinFor(origin))[0] == copy[0])
        assertFalse(current.followRedirects)
        assertFalse(current.retryOnConnectionFailure)
    }
}
