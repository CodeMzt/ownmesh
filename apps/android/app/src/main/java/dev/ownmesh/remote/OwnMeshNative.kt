// SPDX-License-Identifier: GPL-3.0-or-later
//
// Android JNI facade for the OwnMesh shared Go remote engine. Class and native method names
// match packages/remote-go/jni/ownmesh_jni.c (Java_dev_ownmesh_remote_NativeEngine_*), which
// wraps packages/remote-go/include/ownmesh.h (C ABI v1).
//
// The bridge loads lazily. A build without the native engine returns native_unavailable.
//
// File-descriptor ownership (normative, ADR-0006, 09 §6.1):
//   detachFd() -> raw fd passed to the engine (engine duplicates internally and NEVER closes
//   the caller's fd) -> caller closes the detached original in `finally` on success, error and
//   cancellation. The ParcelFileDescriptor is detached and must not be closed afterwards.
package dev.ownmesh.remote

import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.nio.ByteBuffer

/** Frame/session event listener invoked on engine threads; hand heavy work off-thread. */
fun interface FrameListener {
    fun onEvent(sessionId: Long, eventJson: String)
}

/** Called on Go workers. Neither method may generate or export a private key. */
interface SshKeyCallback {
    fun existingPublicKeySec1(): ByteArray
    fun signSha256P1363(digest: ByteArray): ByteArray
}

object NativeEngine {
    @Volatile
    private var loaded = false

    @Volatile
    private var loadError: String? = null

    /** Lazily loads libmeshremote.so; returns false (never throws) when the library is absent. */
    @Synchronized
    fun ensureLoaded(): Boolean {
        if (loaded) return true
        loadError?.let { return false }
        return try {
            System.loadLibrary("meshremote")
            loaded = true
            true
        } catch (t: Throwable) {
            loadError = t.javaClass.simpleName + ": " + (t.message ?: "load_failed")
            false
        }
    }

    fun loadError(): String? = loadError

    @JvmStatic external fun nativeVerifyEd25519(key: ByteArray, message: ByteArray, signature: ByteArray): Int
    /** Exported only by the SSH-enabled library. */
    @JvmStatic external fun nativeBindSshKey(key: SshKeyCallback): Boolean
    @JvmStatic external fun nativeVersion(): String
    @JvmStatic external fun nativeOpen(requestJson: String, fd: Int, resultHolder: Array<String?>): Long
    @JvmStatic external fun nativeCall(handle: Long, requestJson: String, fd: Int): String
    @JvmStatic external fun nativeClose(handle: Long): String
    @JvmStatic external fun nativeCallPfd(handle: Long, requestJson: String, pfd: ParcelFileDescriptor): String
    @JvmStatic external fun nativeSetCallback(handle: Long, listener: FrameListener?): String
    @JvmStatic external fun nativePollFrame(handle: Long, since: Long): String
    @JvmStatic external fun nativeCopyFrame(handle: Long, seq: Long, dst: ByteBuffer): Int
}

/** Result of opening an engine session. */
sealed interface SessionOpenResult {
    data class Opened(val session: OwnMeshSession) : SessionOpenResult
    data class Failed(val code: String, val raw: String?) : SessionOpenResult
}

/**
 * Thin Kotlin facade over one native session handle (opaque, generation checked in Go).
 * [close] is idempotent; all methods return raw result envelopes or a structured failure.
 */
class OwnMeshSession private constructor(val handle: Long) : Closeable {
    @Volatile
    private var closed = false

    companion object {
        fun version(): String? {
            if (!NativeEngine.ensureLoaded()) return null
            return runCatching { NativeEngine.nativeVersion() }.getOrNull()
        }

        fun open(requestJson: String): SessionOpenResult {
            if (!NativeEngine.ensureLoaded()) {
                return SessionOpenResult.Failed("native_unavailable", null)
            }
            val holder = arrayOfNulls<String>(1)
            return try {
                val handle = NativeEngine.nativeOpen(requestJson, NO_FD, holder)
                if (handle != 0L) SessionOpenResult.Opened(OwnMeshSession(handle))
                else SessionOpenResult.Failed(codeFrom(holder[0]), holder[0])
            } catch (t: Throwable) {
                SessionOpenResult.Failed("native_unavailable", null)
            }
        }

        private fun codeFrom(raw: String?): String {
            if (raw.isNullOrBlank()) return "internal_error"
            val match = Regex("\"code\"\\s*:\\s*\"([a-z0-9_]+)\"").find(raw)
            return match?.groupValues?.getOrNull(1) ?: "internal_error"
        }

        private const val NO_FD = -1
        private const val CLOSED_ENVELOPE = "{\"code\":\"invalid_handle\",\"ok\":false,\"v\":1}"
    }

    /** Control call without an fd. Returns the engine result envelope JSON. */
    fun call(requestJson: String): String {
        if (closed) return CLOSED_ENVELOPE
        return try {
            NativeEngine.nativeCall(handle, requestJson, NO_FD)
        } catch (t: Throwable) {
            "{\"code\":\"native_unavailable\",\"ok\":false,\"v\":1}"
        }
    }

    /**
     * Call borrowing a caller fd. The PFD's fd is detached, passed to the engine (which
     * duplicates it internally), and the detached original is closed in `finally` on every path.
     */
    fun <T> withBorrowedFd(pfd: ParcelFileDescriptor, requestJson: String, parse: (String) -> T): T {
        val fd = pfd.detachFd()
        return try {
            parse(NativeEngine.nativeCall(handle, requestJson, fd))
        } finally {
            // Caller always closes its own fd; engine failures/cancellations never close it.
            runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
        }
    }

    /** C-side detach -> engine dup -> close(original) helper; PFD must not be closed afterwards. */
    fun callPfd(pfd: ParcelFileDescriptor, requestJson: String): String {
        if (closed) return CLOSED_ENVELOPE
        return try {
            NativeEngine.nativeCallPfd(handle, requestJson, pfd)
        } catch (t: Throwable) {
            "{\"code\":\"native_unavailable\",\"ok\":false,\"v\":1}"
        }
    }

    fun setListener(listener: FrameListener?): String {
        if (closed) return CLOSED_ENVELOPE
        return try {
            NativeEngine.nativeSetCallback(handle, listener)
        } catch (t: Throwable) {
            "{\"code\":\"native_unavailable\",\"ok\":false,\"v\":1}"
        }
    }

    /** Polls the latest frame metadata newer than since (mesh_poll_frame JSON). */
    fun pollFrame(since: Long): String {
        if (closed) return CLOSED_ENVELOPE
        return try {
            NativeEngine.nativePollFrame(handle, since)
        } catch (t: Throwable) {
            "{\"code\":\"native_unavailable\",\"ok\":false,\"v\":1}"
        }
    }

    /**
     * Copies frame [sequence] into a caller-owned direct ByteBuffer.
     * Returns the copied byte count on success or a negative MESH_COPY_* code.
     */
    fun copyFrame(sequence: Long, dst: ByteBuffer): Int {
        if (closed) return -1
        return try {
            NativeEngine.nativeCopyFrame(handle, sequence, dst)
        } catch (t: Throwable) {
            -1
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        runCatching {
            if (NativeEngine.ensureLoaded()) NativeEngine.nativeClose(handle)
        }
    }

}
