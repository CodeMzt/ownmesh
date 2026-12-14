// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.api

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.Base64Url
import test.ownmesh.app.domain.Hex
import test.ownmesh.app.domain.Locator
import test.ownmesh.app.domain.Problem
import test.ownmesh.app.domain.TransportError
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Optional pinned control CA (bundle `control_ca`, unpadded base64url DER) for deployments
 * using `tls.provider = internal-ca`. Applied per admin origin; system trust otherwise.
 */
class TlsPins {
    private val pins = java.util.concurrent.ConcurrentHashMap<String, ByteArray>()

    @Volatile
    var version: Int = 0
        private set

    /** Registers/replaces the pinned CA for an origin; invalid input is ignored (system trust). */
    fun pin(origin: String, caBase64Url: String?): Boolean {
        if (caBase64Url.isNullOrBlank()) return false
        val der = Base64Url.decodeStrict(caBase64Url) ?: return false
        return try {
            CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream())
            pins[origin.trimEnd('/')] = der
            version++
            true
        } catch (e: Exception) {
            false
        }
    }

    fun unpin(origin: String) {
        if (pins.remove(origin.trimEnd('/')) != null) version++
    }

    fun pinFor(origin: String?): ByteArray? = origin?.let { pins[it.trimEnd('/')] }

    @Throws(Exception::class)
    fun apply(builder: OkHttpClient.Builder, origin: String?) {
        val der = pinFor(origin) ?: return
        val ssl = pinnedSsl(der)
        builder.sslSocketFactory(ssl.first, ssl.second)
    }

    companion object {
        fun pinnedSsl(caDer: ByteArray): Pair<SSLSocketFactory, X509TrustManager> {
            val cert = CertificateFactory.getInstance("X.509").generateCertificate(caDer.inputStream())
            val keyStore = KeyStore.getInstance(KeyStore.getDefaultType())
            keyStore.load(null, null)
            keyStore.setCertificateEntry("ownmesh-control-ca", cert)
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            tmf.init(keyStore)
            val trustManager = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
                ?: throw IllegalStateException("no_x509_trust_manager")
            val context = SSLContext.getInstance("TLS")
            context.init(null, arrayOf(trustManager), null)
            return context.socketFactory to trustManager
        }
    }
}

/**
 * Physical-network socket factory: every socket is handed to [protect] (VpnService.protect
 * in the :vpn process) before it connects, so portal/profile requests never traverse the
 * candidate/current tunnel. If protection fails the socket is closed and the fetch fails closed.
 */
class ProtectedSocketFactory(private val protect: (Socket) -> Boolean) : SocketFactory() {
    private val delegate: SocketFactory = getDefault()

    private fun guarded(socket: Socket): Socket {
        if (!protect(socket)) {
            runCatching { socket.close() }
            throw IOException("protect_failed")
        }
        return socket
    }

    override fun createSocket(): Socket = guarded(delegate.createSocket())

    override fun createSocket(host: String?, port: Int): Socket {
        val socket = guarded(delegate.createSocket())
        socket.connect(InetSocketAddress(host, port))
        return socket
    }

    override fun createSocket(host: String?, port: Int, localHost: java.net.InetAddress?, localPort: Int): Socket {
        val socket = guarded(delegate.createSocket())
        socket.bind(InetSocketAddress(localHost, localPort))
        socket.connect(InetSocketAddress(host, port))
        return socket
    }

    override fun createSocket(host: java.net.InetAddress?, port: Int): Socket {
        val socket = guarded(delegate.createSocket())
        socket.connect(InetSocketAddress(host, port))
        return socket
    }

    override fun createSocket(address: java.net.InetAddress?, port: Int, localAddress: java.net.InetAddress?, localPort: Int): Socket {
        val socket = guarded(delegate.createSocket())
        socket.bind(InetSocketAddress(localAddress, localPort))
        socket.connect(InetSocketAddress(address, port))
        return socket
    }
}

sealed interface BootstrapFetchOutcome {
    data class Ok(val bundleJson: String) : BootstrapFetchOutcome
    /** Uniform 404 (unknown/expired/consumed/superseded/revoked/disabled/erased) — never state-specific. */
    data object Unavailable : BootstrapFetchOutcome
    /** Network, TLS, redirect, non-200, 429, invalid content type, or oversized response. */
    data class Failed(val errorKey: String) : BootstrapFetchOutcome
}

sealed interface SubscriptionFetchOutcome {
    data class Ok(val profileJson: String, val etag: String?, val status: Int = 200) : SubscriptionFetchOutcome
    /** 304: keep the confirmed profile. */
    data object NotModified : SubscriptionFetchOutcome
    /** Uniform 404: unknown/revoked/disabled/expired token; stop polling, purge profiles, require new bundle. */
    data object Unavailable : SubscriptionFetchOutcome
    /** 409 bootstrap_consumed: stop this onboarding attempt; require a new bundle. */
    data object BootstrapConsumed : SubscriptionFetchOutcome
    /** 403 bootstrap_required / bootstrap_invalid. */
    data class BootstrapRejected(val code: String) : SubscriptionFetchOutcome
    data class RateLimited(val retryAfterSeconds: Int?) : SubscriptionFetchOutcome
    /** Network/5xx: keep the last confirmed profile and retry with jittered backoff. */
    data class Failed(val errorKey: String, val transport: TransportError? = null) : SubscriptionFetchOutcome
}

/**
 * Public portal fetcher for the non-consuming bootstrap lookup and subscription profiles
 * (docs/design/09 §2.3, §5.2; 02 §4.3). No cookies, no credentials, no proxy, redirects
 * refused, strict body caps (8 KiB lookup, 8 MiB profile), GET only.
 */
class PortalFetcher(private val socketFactory: SocketFactory? = null) {
    private fun newClient(): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .proxy(java.net.Proxy.NO_PROXY)
            .connectTimeout(7, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .callTimeout(30, TimeUnit.SECONDS)
        socketFactory?.let { builder.socketFactory(it) }
        return builder.build()
    }

    suspend fun fetchBootstrap(portalOrigin: String, bootstrapId: String): BootstrapFetchOutcome = withContext(Dispatchers.IO) {
        if (Locator.validatePortalOrigin(portalOrigin) != null) return@withContext BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
        if (!Hex.isLowerHex(bootstrapId, 32)) return@withContext BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
        val url = portalOrigin.trimEnd('/') + "/api/v1/bootstrap/$bootstrapId"
        val request = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store")
            .get()
            .build()
        try {
            newClient().newCall(request).execute().use { res ->
                val status = res.code
                if (status in 300..399) return@use BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
                val text = readCapped(res, MAX_BOOTSTRAP_BYTES) ?: return@use BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
                when {
                    status == 404 -> BootstrapFetchOutcome.Unavailable
                    status != 200 -> BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
                    !isJsonContentType(res.header("Content-Type")) -> BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
                    text.isBlank() -> BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
                    else -> BootstrapFetchOutcome.Ok(text)
                }
            }
        } catch (e: Exception) {
            BootstrapFetchOutcome.Failed("errors.bundleFetchFailed")
        }
    }

    suspend fun fetchSubscription(
        subscriptionUrl: String,
        bootstrapHeader: String? = null,
        etag: String? = null,
    ): SubscriptionFetchOutcome = withContext(Dispatchers.IO) {
        if (!isAllowedSubscriptionUrl(subscriptionUrl)) {
            return@withContext SubscriptionFetchOutcome.Failed("errors.invalidResponse")
        }
        val builder = Request.Builder()
            .url(subscriptionUrl)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store")
            .get()
        if (bootstrapHeader != null) builder.header("X-OwnMesh-Bootstrap", bootstrapHeader)
        if (etag != null) builder.header("If-None-Match", etag)
        try {
            newClient().newCall(builder.build()).execute().use { res ->
                val status = res.code
                if (status in 300..399) return@use SubscriptionFetchOutcome.Failed("errors.redirectBlocked", TransportError.REDIRECT_BLOCKED)
                when (status) {
                    304 -> SubscriptionFetchOutcome.NotModified
                    404 -> SubscriptionFetchOutcome.Unavailable
                    200 -> {
                        val text = readCapped(res, MAX_PROFILE_BYTES)
                        if (text == null) return@use SubscriptionFetchOutcome.Failed("errors.responseTooLarge", TransportError.OVERSIZE)
                        if (text.isBlank()) return@use SubscriptionFetchOutcome.Failed("errors.invalidResponse", TransportError.INVALID_RESPONSE)
                        SubscriptionFetchOutcome.Ok(text, res.header("ETag"))
                    }
                    409 -> {
                        val problem = Problem.parse(status, readCapped(res, MAX_ERROR_BYTES), res.header("Retry-After"))
                        if (problem.code == "bootstrap_consumed") SubscriptionFetchOutcome.BootstrapConsumed
                        else SubscriptionFetchOutcome.Failed("errors.deviceStateInvalid")
                    }
                    403 -> {
                        val problem = Problem.parse(status, readCapped(res, MAX_ERROR_BYTES), res.header("Retry-After"))
                        if (problem.code == "bootstrap_required" || problem.code == "bootstrap_invalid") {
                            SubscriptionFetchOutcome.BootstrapRejected(problem.code)
                        } else {
                            SubscriptionFetchOutcome.Failed("errors.bundleInvalid")
                        }
                    }
                    429 -> {
                        val problem = Problem.parse(status, readCapped(res, MAX_ERROR_BYTES), res.header("Retry-After"))
                        SubscriptionFetchOutcome.RateLimited(problem.retryAfterSeconds)
                    }
                    in 500..599 -> SubscriptionFetchOutcome.Failed("errors.serviceUnavailable")
                    else -> SubscriptionFetchOutcome.Failed("errors.invalidResponse", TransportError.INVALID_RESPONSE)
                }
            }
        } catch (e: SSLException) {
            SubscriptionFetchOutcome.Failed("errors.tlsFailed", TransportError.TLS)
        } catch (e: SocketTimeoutException) {
            SubscriptionFetchOutcome.Failed("errors.timeout", TransportError.TIMEOUT)
        } catch (e: IOException) {
            SubscriptionFetchOutcome.Failed("errors.networkUnreachable", TransportError.NETWORK)
        } catch (e: Exception) {
            SubscriptionFetchOutcome.Failed("errors.invalidResponse", TransportError.INVALID_RESPONSE)
        }
    }

    private fun readCapped(response: Response, cap: Long): String? {
        val body = response.body ?: return ""
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0L
        body.byteStream().use { input ->
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                total += n
                if (total > cap) return null
                out.write(buffer, 0, n)
            }
        }
        return out.toString("UTF-8")
    }

    private fun isJsonContentType(value: String?): Boolean {
        val v = value?.lowercase() ?: return false
        return v.startsWith("application/json") || v.contains("+json") || v.startsWith("application/problem+json")
    }

    companion object {
        const val MAX_BOOTSTRAP_BYTES = 8192L
        const val MAX_PROFILE_BYTES = 8L * 1024 * 1024
        const val MAX_ERROR_BYTES = 16 * 1024L
        private val TOKEN = Regex("^[A-Za-z0-9_-]{43}$")

        /** Only canonical HTTPS `<portal>/sub/{43-char token}` (or dev loopback http). */
        fun isAllowedSubscriptionUrl(value: String): Boolean {
            val devLoopback = value.startsWith("http://127.0.0.1:") || value.startsWith("http://localhost:") ||
                value.startsWith("http://[::1]:") || value.startsWith("http://127.0.0.1/") ||
                value.startsWith("http://localhost/") || value.startsWith("http://[::1]/")
            if (!value.startsWith("https://") && !devLoopback) return false
            val afterScheme = value.substringAfter("://")
            val hostPart = afterScheme.substringBefore('/')
            if (hostPart.isEmpty() || hostPart.contains('@') || hostPart.contains('?') || hostPart.contains('#')) return false
            val path = afterScheme.substringAfter('/', "")
            val parts = path.split('/')
            if (parts.size != 2 || parts[0] != "sub") return false
            val token = parts[1]
            if (!TOKEN.matches(token)) return false
            return true
        }
    }
}
