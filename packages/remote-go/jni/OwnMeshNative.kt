// SPDX-License-Identifier: GPL-3.0-or-later
//
// Reference Kotlin facade for the OwnMesh remote engine JNI shim
// (jni/ownmesh_jni.c + include/ownmesh.h). File-descriptor
// ownership pattern: detachFd() -> pass raw fd to the engine (which duplicates
// it internally) -> close the detached original in a finally block on ALL
// paths. The engine never closes the caller's fd.
package dev.ownmesh.remote

import android.os.ParcelFileDescriptor
import java.io.Closeable
import java.nio.ByteBuffer

/** Called on Go workers. Neither method may generate or export a private key. */
interface SshKeyCallback {
    fun existingPublicKeySec1(): ByteArray
    fun signSha256P1363(digest: ByteArray): ByteArray
}

/** JNI entry points exported by libmeshremote.so (package dev.ownmesh.remote). */
object NativeEngine {
    init {
        System.loadLibrary("meshremote")
    }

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

/** Listener invoked on engine threads; hand heavy work off to your dispatcher. */
fun interface FrameListener {
    fun onEvent(sessionId: Long, eventJson: String)
}

/**
 * Thin Kotlin facade over one native session handle. All callbacks run outside
 * engine locks; [close] is idempotent. Handles are opaque; use-after-close
 * yields a JSON error result with code invalid_handle/handle_stale.
 */
class OwnMeshSession private constructor(val handle: Long) : Closeable {
    private var closed = false

    companion object {
        /** requestJson: {"v":1,"op":"open","params":{...}}; returns null on failure. */
        fun open(requestJson: String): OwnMeshSession? {
            val result = arrayOfNulls<String>(1)
            val handle = NativeEngine.nativeOpen(requestJson, -1, result)
            return if (handle != 0L) OwnMeshSession(handle) else null
        }
        fun version(): String = NativeEngine.nativeVersion()
    }

    /** Control call without an fd. Returns the result JSON envelope. */
    fun call(requestJson: String): String = NativeEngine.nativeCall(handle, requestJson, -1)

    /**
     * Upload/download call borrowing a caller fd. The detached fd is closed in
     * [finally] on success, failure and cancellation; the engine duplicates it
     * internally and never closes the original. The ParcelFileDescriptor must
     * not be closed after detachFd() (it no longer owns the fd).
     */
    fun <T> withBorrowedFd(pfd: ParcelFileDescriptor, requestJson: String, parse: (String) -> T): T {
        val fd = pfd.detachFd()
        return try {
            parse(NativeEngine.nativeCall(handle, requestJson, fd))
        } finally {
            // Caller always closes its own fd; engine failures/cancellations never close it.
            ParcelFileDescriptor.adoptFd(fd).close()
        }
    }

    /**
     * Equivalent helper implemented inside the C shim (detach -> engine dup ->
     * engine returns -> close detached original). Prefer withBorrowedFd when
     * you need Kotlin-side control around the call.
     */
    fun callPfd(pfd: ParcelFileDescriptor, requestJson: String): String =
        NativeEngine.nativeCallPfd(handle, requestJson, pfd)

    fun setListener(listener: FrameListener?): String = NativeEngine.nativeSetCallback(handle, listener)

    /** Polls the latest frame metadata newer than since. */
    fun pollFrame(since: Long): String = NativeEngine.nativePollFrame(handle, since)

    /** Copies sequence into a direct ByteBuffer; returns bytes copied or a negative MESH_COPY_* code. */
    fun copyFrame(sequence: Long, dst: ByteBuffer): Int = NativeEngine.nativeCopyFrame(handle, sequence, dst)

    override fun close() {
        if (closed) return
        closed = true
        // mesh_close waits for in-flight calls, clears the callback and rejects
        // later calls with invalid_handle/handle_stale.
        NativeEngine.nativeClose(handle)
    }
}
