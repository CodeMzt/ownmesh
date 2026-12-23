// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.nativebridge

import android.os.ParcelFileDescriptor
import dev.ownmesh.remote.FrameListener
import dev.ownmesh.remote.OwnMeshSession
import dev.ownmesh.remote.SessionOpenResult
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import test.ownmesh.app.data.api.ApiJson
import test.ownmesh.app.data.api.str
import test.ownmesh.app.domain.RemoteSessionState
import test.ownmesh.app.domain.RemoteStage
import java.io.Closeable
import java.nio.ByteBuffer

/**
 * Android boundary to the shared Go remote engine (packages/remote-go, ADR-0006, 09 §6.1).
 *
 * Layering: Kotlin facade -> JNI shim (dev.ownmesh.remote.NativeEngine, ownmesh_jni.c) ->
 * C ABI v1 (include/ownmesh.h) -> Go engine. Native builds load libmeshremote.so lazily.
 * The platform adapter for SSH, RFB and files is still pending.
 *
 * Implemented Go ops in packages/remote-go/internal/transport today: ping, version, fd.hash,
 * notify. packages/remote-go/internal/remoteops registers rfb.open and rfb.close (with real
 * target SSH blocked on Android until Keystore C ABI injection lands and ownmesh_no_ssh is
 * lifted). The remaining remote desktop/files/transfer ops listed in [RemoteProtocol] are the
 * canonical Wave 3 Android-side envelopes.
 */
sealed interface RemoteCallResult {
    data class Ok(val result: JsonObject, val raw: String) : RemoteCallResult
    data class Error(val code: String, val errorKey: String, val raw: String? = null) : RemoteCallResult
}

sealed interface RemoteOpenResult {
    data class Opened(val session: RemoteSessionHandle) : RemoteOpenResult
    data class Failed(val code: String, val errorKey: String) : RemoteOpenResult
}

interface RemoteSessionHandle : Closeable, RemoteFrameSource {
    val sessionId: Long
    fun call(requestJson: String): RemoteCallResult
    /**
     * Borrow a caller fd for one call: detach -> engine call (engine duplicates internally) ->
     * close detached original in finally. The PFD must not be closed after detachFd().
     */
    fun callWithFd(pfd: ParcelFileDescriptor, requestJson: String): RemoteCallResult
    fun setEventListener(listener: ((Long, String) -> Unit)?): RemoteCallResult
    override fun pollFrame(since: Long): String? = null
    override fun copyFrame(sequence: Long, dst: ByteBuffer): Int = -1
    override fun close()
}

interface RemoteEngine {
    val id: String
    fun isAvailable(): Boolean
    fun version(): String?
    fun open(requestJson: String): RemoteOpenResult
}

/** Production JNI engine. Unavailable until libmeshremote.so is packaged with the app. */
class JniRemoteEngine : RemoteEngine {
    override val id: String = "jni"
    override fun isAvailable(): Boolean = dev.ownmesh.remote.NativeEngine.ensureLoaded()
    override fun version(): String? = OwnMeshSession.version()
    @Volatile
    private var latestHandle: JniSessionHandle? = null

    override fun open(requestJson: String): RemoteOpenResult {
        if (requestJson.toByteArray(Charsets.UTF_8).size > RemoteProtocol.MAX_REQUEST_JSON) {
            return RemoteOpenResult.Failed("request_too_large", RemoteProtocol.errorKey("request_too_large"))
        }
        return when (val result = OwnMeshSession.open(requestJson)) {
            is SessionOpenResult.Opened -> {
                val handle = JniSessionHandle(result.session)
                latestHandle = handle
                RemoteOpenResult.Opened(handle)
            }
            is SessionOpenResult.Failed -> RemoteOpenResult.Failed(result.code, RemoteProtocol.errorKey(result.code))
        }
    }

    /**
     * Instrumentation seam: polls and copies the newest published frame from
     * the most recently opened session without going through the UI sink.
     */
    fun copyLatestFrame(): CopiedFrame? = latestHandle?.copyLatestFrame()

    private class JniSessionHandle(private val session: OwnMeshSession) : RemoteSessionHandle {
        override val sessionId: Long get() = session.handle

        override fun call(requestJson: String): RemoteCallResult = RemoteProtocol.parse(session.call(requestJson))

        override fun callWithFd(pfd: ParcelFileDescriptor, requestJson: String): RemoteCallResult =
            try {
                session.withBorrowedFd(pfd, requestJson) { raw -> RemoteProtocol.parse(raw) }
            } catch (t: Throwable) {
                RemoteCallResult.Error("native_unavailable", RemoteProtocol.errorKey("native_unavailable"))
            }

        override fun setEventListener(listener: ((Long, String) -> Unit)?): RemoteCallResult {
            val result = if (listener == null) {
                session.setListener(null)
            } else {
                session.setListener(FrameListener { id, json -> listener(id, json) })
            }
            return RemoteProtocol.parse(result)
        }

        override fun pollFrame(since: Long): String? = session.pollFrame(since)

        override fun copyFrame(sequence: Long, dst: ByteBuffer): Int = session.copyFrame(sequence, dst)

        fun copyLatestFrame(): CopiedFrame? = copyLatestFrameFrom(this)

        override fun close() = session.close()
    }
}

/** Always-unavailable engine used for previews/tests where no native library exists. */
object UnavailableRemoteEngine : RemoteEngine {
    override val id: String = "unavailable"
    override fun isAvailable(): Boolean = false
    override fun version(): String? = null
    override fun open(requestJson: String): RemoteOpenResult =
        RemoteOpenResult.Failed("native_unavailable", RemoteProtocol.errorKey("native_unavailable"))
}

/**
 * Scripted engine for JVM tests and Compose previews only — never wired in production.
 * It can return canned result envelopes to exercise UI error/state handling without a kernel.
 */
class FakeRemoteEngine(
    private val openResponse: (String) -> RemoteCallResult = { RemoteCallResult.Ok(buildJsonObject { put("ok", true) }, "{\"ok\":true,\"v\":1}") },
    private val callResponse: (String) -> RemoteCallResult = { request ->
        if (request.contains("\"op\":\"ping\"")) {
            RemoteCallResult.Ok(buildJsonObject { put("pong", true) }, "{\"code\":\"\",\"ok\":true,\"result\":{\"pong\":true},\"v\":1}")
        } else {
            RemoteCallResult.Error("op_not_registered", RemoteProtocol.errorKey("op_not_registered"))
        }
    },
) : RemoteEngine {
    override val id: String = "fake"
    override fun isAvailable(): Boolean = true
    override fun version(): String = "fake-remote/0"
    @Volatile
    private var latestListener: ((Long, String) -> Unit)? = null

    /** Test helper: emits an event JSON to the last registered listener. */
    fun emitEvent(eventJson: String) {
        latestListener?.invoke(7L, eventJson)
    }

    override fun open(requestJson: String): RemoteOpenResult {
        val response = openResponse(requestJson)
        if (response is RemoteCallResult.Error) {
            return RemoteOpenResult.Failed(response.code, response.errorKey)
        }
        val session = object : RemoteSessionHandle {
            override val sessionId: Long = 7L
            var closed = false
            override fun call(requestJson: String): RemoteCallResult = callResponse(requestJson)
            override fun callWithFd(pfd: ParcelFileDescriptor, requestJson: String): RemoteCallResult {
                // Mirrors the ownership contract: detach, call, close detached fd in finally.
                val fd = pfd.detachFd()
                return try {
                    callResponse(requestJson)
                } finally {
                    runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                }
            }
            override fun setEventListener(listener: ((Long, String) -> Unit)?): RemoteCallResult =
                RemoteCallResult.Ok(buildJsonObject { put("callback", listener != null) }, "{\"ok\":true,\"v\":1}").also {
                    latestListener = listener
                }
            override fun close() { closed = true }
        }
        return RemoteOpenResult.Opened(session)
    }
}

object RemoteProtocol {
    const val ABI_VERSION = 1
    const val MAX_REQUEST_JSON = 65536
    const val MAX_SESSIONS = 4

    // Built-in ops implemented by packages/remote-go/internal/transport today.
    const val OP_PING = "ping"
    const val OP_VERSION = "version"
    const val OP_FD_HASH = "fd.hash"
    const val OP_NOTIFY = "notify"

    // Canonical Wave 3 remote/files/transfer op names shared with packages/remote-go.
    // On Android, real targets remain gated behind RemoteCapabilities.REAL_SSH_WIRED == false
    // until Keystore C ABI SSH injection is wired and ownmesh_no_ssh is lifted.
    const val OP_OPEN = "open"
    const val OP_RFB_OPEN = "rfb.open"
    const val OP_RFB_CLOSE = "rfb.close"
    const val OP_RFB_POINTER = "rfb.pointer"
    const val OP_RFB_KEY = "rfb.key"
    const val OP_RFB_CLIPBOARD_SEND = "rfb.clipboard.send"
    const val OP_RFB_CLIPBOARD_FETCH = "rfb.clipboard.fetch"
    const val OP_RFB_QUALITY = "rfb.quality"
    const val OP_RFB_DISPLAY = "rfb.display"
    const val OP_FILES_LIST = "files.list"
    const val OP_TRANSFER_UPLOAD_BEGIN = "transfer.upload.begin"
    const val OP_TRANSFER_UPLOAD_RESUME = "transfer.upload.resume"
    const val OP_TRANSFER_UPLOAD_WRITE = "transfer.upload.write"
    const val OP_TRANSFER_UPLOAD_COMMIT = "transfer.upload.commit"
    const val OP_TRANSFER_UPLOAD_ABORT = "transfer.upload.abort"
    const val OP_TRANSFER_UPLOAD_STATUS = "transfer.upload.status"
    const val OP_TRANSFER_DOWNLOAD_BEGIN = "transfer.download.begin"
    const val OP_TRANSFER_DOWNLOAD_READ = "transfer.download.read"
    const val OP_TRANSFER_DOWNLOAD_CLOSE = "transfer.download.close"

    fun request(op: String, params: JsonObject = buildJsonObject { }): String = buildJsonObject {
        put("v", ABI_VERSION)
        put("op", op)
        put("params", params)
    }.toString()

    /** Session-open request shared by the UI call sites (op is the unified `open`). */
    fun openRequest(kind: String, targetId: String): String =
        request(OP_OPEN, buildJsonObject { put("kind", kind); put("target_id", targetId) })

    fun parse(raw: String?): RemoteCallResult {
        if (raw.isNullOrBlank()) return RemoteCallResult.Error("invalid_response", errorKey("invalid_response"))
        val obj = try {
            ApiJson.json.parseToJsonElement(raw) as? JsonObject
        } catch (e: Exception) {
            null
        } ?: return RemoteCallResult.Error("invalid_response", errorKey("invalid_response"))
        val okPrimitive = obj["ok"] as? JsonPrimitive
        val ok = okPrimitive?.content == "true"
        val code = obj.str("code").orEmpty()
        if (ok) {
            val result = obj["result"] as? JsonObject ?: buildJsonObject { }
            return RemoteCallResult.Ok(result, raw)
        }
        val resolved = code.ifBlank { "internal_error" }
        return RemoteCallResult.Error(resolved, errorKey(resolved), raw)
    }

    /** Stable codes -> i18n logical keys (never engine prose). */
    fun errorKey(code: String): String = when (code) {
        "native_unavailable" -> "errors.remoteNativeUnavailable"
        "not_configured" -> "remote.error.notConfigured"
        "password_required" -> "remote.error.passwordRequired"
        "vnc_auth_failed", "auth_failed" -> "remote.error.vncAuthFailed"
        "policy_denied", "permission_denied" -> "remote.error.policyDenied"
        "lease_expired" -> "remote.error.leaseExpired"
        "unsupported_pixel_format" -> "remote.error.unsupportedPixelFormat"
        "unsupported_encoding" -> "remote.error.unsupportedEncoding"
        "op_not_registered", "unsupported" -> "errors.remoteNativeUnavailable"
        "invalid_handle", "handle_stale", "engine_destroyed" -> "remote.error.sessionEnded"
        "request_too_large", "invalid_request" -> "errors.generic"
        "fd_unavailable" -> "files.error.fdUnavailable"
        "destination_exists" -> "files.error.conflict"
        "unauthorized_binding" -> "files.error.unauthorizedBinding"
        "transfer_not_found" -> "files.error.transferNotFound"
        "prefix_mismatch" -> "files.error.prefixMismatch"
        "source_changed" -> "files.error.sourceChanged"
        "digest_mismatch" -> "files.error.digestMismatch"
        else -> "errors.generic"
    }
}

/**
 * Pure frame-event state transitions shared by AppViewModel and JVM tests.
 * `event` mirrors `kind`; legacy `type` is still accepted.
 */
object RemoteEventReducer {
    fun eventName(eventJson: String): String? {
        val obj = runCatching { ApiJson.json.parseToJsonElement(eventJson) as? JsonObject }.getOrNull() ?: return null
        return obj.str("event") ?: obj.str("type")
    }

    fun applyEvent(current: RemoteSessionState, eventJson: String, nowMs: Long): RemoteSessionState {
        val name = eventName(eventJson) ?: return current
        return onFrameEvent(current, name, nowMs) ?: current
    }

    fun onFrameEvent(current: RemoteSessionState, eventName: String?, nowMs: Long): RemoteSessionState? =
        when (eventName) {
            "first_frame", "frame_ready" -> {
                if (current.firstFrameReceived) {
                    current.copy(framesRendered = current.framesRendered + 1, connectedAtMs = nowMs)
                } else {
                    current.copy(
                        stage = RemoteStage.CONNECTED,
                        firstFrameReceived = true,
                        connectedAtMs = nowMs,
                        firstFrameAtMs = nowMs,
                        framesRendered = 1,
                        error = null,
                        errorCode = null,
                    )
                }
            }
            "frame", "tick" -> {
                if (current.stage == RemoteStage.CONNECTED) {
                    current.copy(framesRendered = current.framesRendered + 1, connectedAtMs = nowMs)
                } else current
            }
            else -> null
        }
}
