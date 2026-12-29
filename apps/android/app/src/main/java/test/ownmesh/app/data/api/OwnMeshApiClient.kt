// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.AccessMatrix
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.AuthEndpoint
import test.ownmesh.app.domain.DeviceAction
import test.ownmesh.app.domain.DeviceActionOutcome
import test.ownmesh.app.domain.DeviceListSnapshot
import test.ownmesh.app.domain.InstanceInfo
import test.ownmesh.app.domain.Ids
import test.ownmesh.app.domain.Overview
import test.ownmesh.app.domain.Problem
import test.ownmesh.app.domain.RestoreStatus
import test.ownmesh.app.domain.SessionsInfo
import test.ownmesh.app.domain.TransportError
import test.ownmesh.app.domain.TrustedDevicesInfo
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.time.Instant
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException

/** In-memory-only cookie jar (session cookie never touches disk, docs/design/09 §1.3). */
class InMemoryCookieJar : CookieJar {
    private val byHost = LinkedHashMap<String, MutableList<Cookie>>()

    @Synchronized
    override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
        val list = byHost.getOrPut(url.host) { ArrayList() }
        for (cookie in cookies) {
            list.removeAll { it.name == cookie.name && it.path == cookie.path }
            list.add(cookie)
        }
    }

    @Synchronized
    override fun loadForRequest(url: HttpUrl): List<Cookie> =
        byHost[url.host]?.filter { it.expiresAt > System.currentTimeMillis() && it.matches(url) } ?: emptyList()

    @Synchronized
    fun clear() = byHost.clear()

    @Synchronized
    fun names(): Set<String> = byHost.values.flatten().map { it.name }.toSet()
}

data class ApiRawResponse(
    val status: Int,
    val body: String,
    val etag: String?,
    val replayed: Boolean = false,
    val serverTime: Instant? = null,
)

/**
 * Control-plane API v1 client (docs/design/02 §4.1-§4.2).
 *
 * Base URL: `<instance origin>/api/v1` resolved from the verified onboarding record, or an
 * explicit development override (same-origin / overlay). TLS uses system trust with an
 * optional pinned control CA from the bundle (`TlsPins`). Redirects are never followed.
 * Session cookie + CSRF live in memory only. Errors are RFC 9457 problems mapped by machine
 * code; callers dispatch them with StepUpDispatcher.
 */
class OwnMeshApiClient private constructor(
    private val baseUrlProvider: () -> String?,
    private val tlsPins: TlsPins,
    val cookieJar: InMemoryCookieJar,
    private val testTransportFactory: ((HttpUrl) -> OkHttpClient)?,
) {
    constructor(
        baseUrlProvider: () -> String?,
        tlsPins: TlsPins = TlsPins(),
        cookieJar: InMemoryCookieJar = InMemoryCookieJar(),
    ) : this(baseUrlProvider, tlsPins, cookieJar, null)

    /**
     * Kotlin-internal test seam: production clients always take the public constructor above
     * and build their OkHttpClient through [httpClient] with TLS pins and security hardening.
     * This is not exposed as a public constructor or runtime configuration option.
     */
    internal constructor(
        baseUrlProvider: () -> String?,
        cookieJar: InMemoryCookieJar,
        testTransportFactory: (HttpUrl) -> OkHttpClient,
    ) : this(baseUrlProvider, TlsPins(), cookieJar, testTransportFactory)

    private val DEVICE_ETAG = Regex("\"[0-9]+-[a-f0-9]{16}\"")
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()

    @Volatile
    var csrfToken: String? = null

    private class CachedClient(val origin: String, val version: Int, val client: OkHttpClient)
    private var cachedClient: CachedClient? = null

    /** Bind TLS selection to the actual destination even if the configured base changes. */
    internal fun httpClient(url: HttpUrl): OkHttpClient = synchronized(tlsPins) {
        testTransportFactory?.let { return it(url) }
        val origin = originHeader(url)
        val version = tlsPins.version
        cachedClient?.let { if (it.version == version && it.origin == origin) return it.client }
        val builder = OkHttpClient.Builder()
            .cookieJar(cookieJar)
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .proxy(java.net.Proxy.NO_PROXY)
            .connectTimeout(7, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .callTimeout(30, TimeUnit.SECONDS)
        val built = try {
            tlsPins.apply(builder, origin)
            builder.build()
        } catch (_: Exception) {
            throw ApiException(transport = TransportError.TLS)
        }
        cachedClient = CachedClient(origin, version, built)
        built
    }

    val baseUrl: String? get() = normalizeBase(baseUrlProvider())

    private fun normalizeBase(value: String?): String? {
        val trimmed = value?.trim()?.trimEnd('/') ?: return null
        if (trimmed.isEmpty()) return null
        val url = trimmed.toHttpUrlOrNull() ?: return null
        if (url.scheme != "https" && !(url.scheme == "http" && isLoopback(url.host))) return null
        return trimmed
    }

    private fun originHeader(url: HttpUrl): String =
        url.newBuilder().username("").password("").encodedPath("/").query(null).fragment(null)
            .build().toString().trimEnd('/')

    fun clearSession() {
        csrfToken = null
        cookieJar.clear()
    }

    // ------------------------------------------------------------------ low level

    internal fun prepareRequest(
        method: String,
        path: String,
        body: JsonElement? = null,
        query: Map<String, String?> = emptyMap(),
        login: Boolean = false,
        idempotencyKey: String? = null,
        extraHeaders: Map<String, String> = emptyMap(),
    ): Request {
        val deletion = method == "DELETE" && path.startsWith("/devices/")
        val creationOrAction = method == "POST" && (path == "/devices" ||
            path.startsWith("/devices/") && path.endsWith("/actions"))
        if (extraHeaders.keys.any { it.equals("Idempotency-Key", ignoreCase = true) } ||
            idempotencyKey != null && !Ids.isIdempotencyKey(idempotencyKey) ||
            (creationOrAction || deletion) && idempotencyKey == null ||
            deletion && (body != null || !DEVICE_ETAG.matches(extraHeaders["If-Match"].orEmpty()))
        ) throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val base = baseUrl ?: throw ApiException(transport = TransportError.NETWORK)
        val urlBuilder = (base + path).toHttpUrlOrNull()?.newBuilder()
            ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        for ((k, v) in query) if (v != null) urlBuilder.addQueryParameter(k, v)
        val url = urlBuilder.build()

        val requestBuilder = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("Origin", originHeader(url))
        val unsafe = method != "GET" && method != "HEAD"
        if (deletion) requestBuilder.method(method, null).header("Content-Type", "application/json")
        else if (body != null) requestBuilder.method(method, body.toString().toRequestBody(jsonMedia))
        else if (unsafe) requestBuilder.method(method, ByteArray(0).toRequestBody(jsonMedia))
        else requestBuilder.method(method, null)
        if (unsafe && !login) {
            csrfToken?.let { requestBuilder.header("X-CSRF-Token", it) }
        }
        if (idempotencyKey != null) requestBuilder.header("Idempotency-Key", idempotencyKey)
        for ((k, v) in extraHeaders) requestBuilder.header(k, v)
        return requestBuilder.build()
    }

    suspend fun request(
        method: String,
        path: String,
        body: JsonElement? = null,
        query: Map<String, String?> = emptyMap(),
        login: Boolean = false,
        idempotencyKey: String? = null,
        endpoint: AuthEndpoint = AuthEndpoint.ADMIN_API,
        extraHeaders: Map<String, String> = emptyMap(),
        maxBytes: Long = MAX_API_BYTES,
    ): ApiRawResponse = withContext(Dispatchers.IO) {
        val prepared = prepareRequest(method, path, body, query, login, idempotencyKey, extraHeaders)
        val response: Response = try {
            httpClient(prepared.url).newCall(prepared).execute()
        } catch (e: SocketTimeoutException) {
            throw ApiException(transport = TransportError.TIMEOUT, cause = e)
        } catch (e: SSLException) {
            throw ApiException(transport = TransportError.TLS, cause = e)
        } catch (e: IOException) {
            throw ApiException(transport = TransportError.NETWORK, cause = e)
        }
        try {
            response.use { res -> handleResponse(res, maxBytes) }
        } catch (e: ApiException) {
            throw e
        } catch (e: SocketTimeoutException) {
            throw ApiException(transport = TransportError.TIMEOUT, cause = e)
        } catch (e: SSLException) {
            throw ApiException(transport = TransportError.TLS, cause = e)
        } catch (e: IOException) {
            throw ApiException(transport = TransportError.NETWORK, cause = e)
        }
    }

    /** Read a response only after headers arrived; body I/O failures leave the write outcome uncertain. */
    internal fun handleResponse(res: Response, maxBytes: Long): ApiRawResponse {
        val status = res.code
        if (status in 300..399) throw ApiException(transport = TransportError.REDIRECT_BLOCKED)
        val text = try {
            readCapped(res, maxBytes)
        } catch (e: SocketTimeoutException) {
            throw ApiException(transport = TransportError.TIMEOUT, cause = e)
        } catch (e: SSLException) {
            throw ApiException(transport = TransportError.TLS, cause = e)
        } catch (e: IOException) {
            throw ApiException(transport = TransportError.NETWORK, cause = e)
        }
        if (status in 200..299) {
            return ApiRawResponse(status, text, res.header("ETag"),
                res.header("Idempotent-Replayed").equals("true", ignoreCase = true),
                res.headers.getInstant("Date"))
        }
        val problem = Problem.parse(status, text, res.header("Retry-After"))
        throw ApiException(problem = problem)
    }

    private fun readCapped(response: Response, maxBytes: Long): String {
        val body = response.body ?: return ""
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0L
        body.byteStream().use { input ->
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                total += n
                if (total > maxBytes) throw ApiException(transport = TransportError.OVERSIZE)
                out.write(buffer, 0, n)
            }
        }
        return out.toString("UTF-8")
    }

    private fun parseObject(text: String): JsonObject {
        if (text.isBlank()) return JsonObject(emptyMap())
        return try {
            ApiJson.json.parseToJsonElement(text) as? JsonObject ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        } catch (e: ApiException) {
            throw e
        } catch (e: Exception) {
            throw ApiException(transport = TransportError.INVALID_RESPONSE, cause = e)
        }
    }

    /** Device mutations must return a JSON object; an empty 2xx body leaves the outcome unknown. */
    private fun parseRequiredObject(text: String): JsonObject {
        if (text.isBlank()) throw ApiException(transport = TransportError.INVALID_RESPONSE)
        return parseObject(text)
    }

    // ------------------------------------------------------------------ session

    // Only an in-process UI restart can carry a session across startup.
    internal suspend fun restoreSession(): SessionDto? {
        val base = baseUrl ?: return null
        val url = "$base/session".toHttpUrlOrNull() ?: return null
        fun currentCookie() = cookieJar.loadForRequest(url).firstOrNull { it.name == "mesh_admin_session" && it.value.isNotEmpty() }
        val saved = currentCookie() ?: return null
        val dto = readSession()
        // A concurrent login or logout owns its own CSRF state.
        if (base != baseUrl || saved !== currentCookie()) return null
        return applySession(dto)
    }

    suspend fun getSession(): SessionDto = applySession(readSession())

    private suspend fun readSession(): SessionDto {
        val res = request("GET", "/session", endpoint = AuthEndpoint.ADMIN_API)
        return normalizeSession(parseObject(res.body))
    }

    private fun applySession(dto: SessionDto): SessionDto {
        if (dto.authenticated) {
            if (dto.csrf != null) csrfToken = dto.csrf
        } else {
            csrfToken = null
        }
        return dto
    }

    suspend fun login(password: String, code: String? = null): SessionDto {
        val body = buildJsonObject {
            put("password", password)
            if (!code.isNullOrBlank()) put("code", code.trim())
        }
        val res = request("POST", "/session", body = body, login = true, endpoint = AuthEndpoint.LOGIN)
        val obj = parseObject(res.body)
        val dto = normalizeSession(obj)
        dto.csrf?.let { csrfToken = it }
        return dto.copy(authenticated = true)
    }

    suspend fun stepUp(password: String, code: String? = null): StepUpDto {
        val body = buildJsonObject {
            put("password", password)
            if (!code.isNullOrBlank()) put("code", code.trim())
        }
        val res = request("POST", "/session/step-up", body = body, endpoint = AuthEndpoint.STEP_UP)
        return normalizeStepUp(parseObject(res.body))
    }

    suspend fun logout() {
        request("DELETE", "/session", endpoint = AuthEndpoint.ADMIN_API)
        clearSession()
    }

    suspend fun getRestoreStatus(): RestoreStatus =
        normalizeRestoreStatus(parseObject(request("GET", "/restore/status").body))

    // ------------------------------------------------------------------ overview / devices

    suspend fun getOverview(): Overview {
        val now = Instant.now()
        return normalizeOverview(parseObject(request("GET", "/overview").body), now)
    }

    suspend fun getDevices(): DeviceListSnapshot {
        val now = Instant.now()
        val response = request("GET", "/devices")
        val element = try {
            ApiJson.json.parseToJsonElement(response.body)
        } catch (e: Exception) {
            throw ApiException(transport = TransportError.INVALID_RESPONSE, cause = e)
        }
        return normalizeDeviceList(element, now, response.serverTime)
    }

    suspend fun deviceAction(
        deviceId: String,
        action: DeviceAction,
        extra: Map<String, String> = emptyMap(),
        idempotencyKey: String,
    ): DeviceActionOutcome {
        val body = buildJsonObject {
            put("action", action.wire)
            for ((k, v) in extra) {
                if (k == "action") throw ApiException(transport = TransportError.INVALID_RESPONSE)
                put(k, v)
            }
        }
        val res = request(
            "POST",
            "/devices/${enc(deviceId)}/actions",
            body = body,
            idempotencyKey = idempotencyKey,
            endpoint = AuthEndpoint.ADMIN_API,
        )
        val raw = parseRequiredObject(res.body)
        if (raw.bool("ok") != true) throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val outcome = normalizeDeviceAction(raw, replayed = res.replayed)
        if ((action == DeviceAction.ENROLL || action == DeviceAction.ROTATE_TOKEN) &&
            !outcome.replayed && !outcome.replaySecretOmitted && outcome.bundle?.locator.isNullOrBlank()
        ) {
            throw ApiException(transport = TransportError.INVALID_RESPONSE)
        }
        return outcome
    }

    /** Conditional soft-revoke alias. The normal UI uses the name-confirmed revoke action. */
    suspend fun deleteDevice(deviceId: String, ifMatch: String, idempotencyKey: String): DeviceActionOutcome {
        val res = request(
            "DELETE", "/devices/${enc(deviceId)}", idempotencyKey = idempotencyKey,
            extraHeaders = mapOf("If-Match" to ifMatch),
        )
        val raw = parseRequiredObject(res.body)
        if (raw.str("id").isNullOrBlank() && raw.str("name").isNullOrBlank()) {
            throw ApiException(transport = TransportError.INVALID_RESPONSE)
        }
        return normalizeRevokedDevice(raw, replayed = res.replayed)
    }

    suspend fun createDevice(
        name: String,
        kind: String,
        platform: String,
        displayTitle: String?,
        idempotencyKey: String,
    ): JsonObject {
        val body = buildJsonObject {
            put("name", name)
            put("kind", kind)
            put("platform", platform)
            if (!displayTitle.isNullOrBlank()) put("display", buildJsonObject { put("title", displayTitle.trim()) })
        }
        val raw = parseRequiredObject(request("POST", "/devices", body = body, idempotencyKey = idempotencyKey).body)
        if (raw.str("id").isNullOrBlank() && raw.str("name").isNullOrBlank()) {
            throw ApiException(transport = TransportError.INVALID_RESPONSE)
        }
        return raw
    }

    suspend fun patchDeviceTitle(deviceId: String, displayTitle: String): JsonObject {
        val body = buildJsonObject { put("display_title", displayTitle) }
        return parseObject(request("PATCH", "/devices/${enc(deviceId)}", body = body).body)
    }

    // ------------------------------------------------------------------ inventory / access

    suspend fun getInventoryRaw(): ApiRawResponse = request("GET", "/inventory")

    suspend fun getAccess(): AccessMatrix = normalizeAccess(parseObject(request("GET", "/access").body))

    suspend fun putAccessRule(source: String, target: String, grant: AccessGrant, ifMatch: String? = null): JsonObject {
        val normalized = grant.normalized()
        val body = buildJsonObject {
            put("remote", normalized.remote.wire)
            put("files", normalized.files.wire)
            put("clipboard", normalized.clipboard)
        }
        val headers = if (ifMatch != null) mapOf("If-Match" to ifMatch) else emptyMap()
        return parseObject(request("PUT", "/access/rules/${enc(source)}/${enc(target)}", body = body, extraHeaders = headers).body)
    }

    suspend fun deleteAccessRule(source: String, target: String) {
        request("DELETE", "/access/rules/${enc(source)}/${enc(target)}")
    }

    // ------------------------------------------------------------------ security

    suspend fun getSessions(): SessionsInfo = normalizeSessions(parseObject(request("GET", "/sessions").body))

    suspend fun revokeSession(sessionId: String) {
        request("DELETE", "/sessions/${enc(sessionId)}")
    }

    suspend fun getTrustedDevices(): TrustedDevicesInfo = normalizeTrustedDevices(parseObject(request("GET", "/trusted-devices").body))

    suspend fun revokeTrustedDevice(keyId: String) {
        request("DELETE", "/trusted-devices/${enc(keyId)}")
    }

    // ------------------------------------------------------------------ traffic

    suspend fun getTraffic(range: String): test.ownmesh.app.domain.TrafficSnapshot {
        val res = request("GET", "/traffic", query = mapOf("range" to range))
        return normalizeTraffic(parseObject(res.body), range, Instant.now())
    }

    // ------------------------------------------------------------------ portal discovery / pairing

    /** GET <portal_origin>/api/v1/well-known/mesh (public discovery; never trust-changing). */
    suspend fun getInstanceInfo(portalOrigin: String): InstanceInfo {
        val url = (portalOrigin.trimEnd('/') + "/api/v1/well-known/mesh").toHttpUrlOrNull()
            ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val request = Request.Builder().url(url).header("Accept", "application/json").get().build()
        val text = try {
            httpClient(request.url).newCall(request).execute().use { res ->
                if (res.code in 300..399) throw ApiException(transport = TransportError.REDIRECT_BLOCKED)
                val body = readCapped(res, MAX_API_BYTES)
                if (!res.isSuccessful) throw ApiException(problem = Problem.parse(res.code, body, res.header("Retry-After")))
                body
            }
        } catch (e: ApiException) {
            throw e
        } catch (e: SSLException) {
            throw ApiException(transport = TransportError.TLS, cause = e)
        } catch (e: IOException) {
            throw ApiException(transport = TransportError.NETWORK, cause = e)
        }
        return normalizeInstanceInfo(parseObject(text))
    }

    /** Resolve a portal fetch provider for bootstrap lookup (no cookies, no auth). */
    suspend fun fetchBootstrapLookup(portalOrigin: String, bootstrapId: String): Pair<Int, String?> {
        val url = portalOrigin.trimEnd('/') + "/api/v1/bootstrap/$bootstrapId"
        val raw = try {
            requestAbsolute(url, bodyCap = 8192, accept = "application/json")
        } catch (e: ApiException) {
            val status = e.status
            return (status ?: 0) to null
        }
        return raw.status to raw.body
    }

    private suspend fun requestAbsolute(url: String, bodyCap: Long, accept: String): ApiRawResponse = withContext(Dispatchers.IO) {
        val parsed = url.toHttpUrlOrNull() ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val plainClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .proxy(java.net.Proxy.NO_PROXY)
            .connectTimeout(7, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .callTimeout(30, TimeUnit.SECONDS)
            .build()
        val request = Request.Builder().url(parsed).header("Accept", accept).get().build()
        try {
            plainClient.newCall(request).execute().use { res ->
                if (res.code in 300..399) throw ApiException(transport = TransportError.REDIRECT_BLOCKED)
                val text = readCapped(res, bodyCap)
                if (!res.isSuccessful) throw ApiException(problem = Problem.parse(res.code, text, res.header("Retry-After")))
                ApiRawResponse(res.code, text, res.header("ETag"))
            }
        } catch (e: ApiException) {
            throw e
        } catch (e: SocketTimeoutException) {
            throw ApiException(transport = TransportError.TIMEOUT, cause = e)
        } catch (e: SSLException) {
            throw ApiException(transport = TransportError.TLS, cause = e)
        } catch (e: IOException) {
            throw ApiException(transport = TransportError.NETWORK, cause = e)
        }
    }

    private fun enc(value: String): String = java.net.URLEncoder.encode(value, "UTF-8").replace("+", "%20")

    companion object {
        const val MAX_API_BYTES = 1024 * 1024L
        fun isLoopback(host: String): Boolean = host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
    }
}
