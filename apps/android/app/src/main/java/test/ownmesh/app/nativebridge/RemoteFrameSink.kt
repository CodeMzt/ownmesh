// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.nativebridge

import android.graphics.Bitmap
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.JsonObject
import test.ownmesh.app.data.api.ApiJson
import test.ownmesh.app.data.api.bool
import test.ownmesh.app.data.api.long
import java.io.Closeable
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Pull-model frame source backed by the Go engine C ABI/JNI exports. */
interface RemoteFrameSource {
    fun pollFrame(since: Long): String? = null
    fun copyFrame(sequence: Long, dst: ByteBuffer): Int = -1
}

/** Latest published frame snapshot (RGBA bytes decoded into an ARGB_8888 Bitmap). */
data class FrameSnapshot(
    val sequence: Long,
    val width: Int,
    val height: Int,
    val bitmap: Bitmap,
)

/** ViewModel-facing sink surface (injectable for JVM tests). */
interface RemoteFrameSinkLike : Closeable {
    val snapshot: StateFlow<FrameSnapshot?>
    fun onFrameEvent()
    override fun close()
}

/** Raw copied frame used by instrumentation/unit test seams. */
class CopiedFrame(
    val sequence: Long,
    val width: Int,
    val height: Int,
    val rgba: ByteArray,
)

/**
 * Copies the newest pending frame from [source] in one pull-poll-copy attempt
 * loop. Stale-copy failures re-poll because the engine keeps only the latest
 * sequence.
 */
fun copyLatestFrameFrom(source: RemoteFrameSource, maxAttempts: Int = 8): CopiedFrame? {
    for (attempt in 0 until maxAttempts) {
        val meta = pollMetadata(source, 0) ?: return null
        val size = meta.width * meta.height * 4
        val buffer = ByteBuffer.allocateDirect(size)
        val rc = source.copyFrame(meta.sequence, buffer)
        if (rc > 0) {
            val bytes = ByteArray(rc)
            buffer.position(0)
            buffer.get(bytes, 0, rc)
            return CopiedFrame(meta.sequence, meta.width, meta.height, bytes)
        }
        if (rc == -2) {
            // Buffer too small: re-poll for current dimensions and retry.
            continue
        }
        if (rc < 0) {
            // Stale sequence (-1): a newer frame was published; re-poll.
            continue
        }
    }
    return null
}

private data class FrameMetadata(val sequence: Long, val width: Int, val height: Int)

private fun pollMetadata(source: RemoteFrameSource, since: Long): FrameMetadata? {
    val raw = source.pollFrame(since) ?: return null
    val root = runCatching { ApiJson.json.parseToJsonElement(raw) as? JsonObject }.getOrNull() ?: return null
    if (root.bool("ok") != true) return null
    val result = root["result"] as? JsonObject ?: return null
    if (result.bool("pending") != true) return null
    val seq = result.long("sequence") ?: return null
    val w = result.long("width")?.toInt() ?: return null
    val h = result.long("height")?.toInt() ?: return null
    if (w <= 0 || h <= 0 || w > 8192 || h > 8192 || w.toLong() * h.toLong() > 9_000_000L) return null
    return FrameMetadata(seq, w, h)
}

/**
 * Receives frame/first_frame event signals on the JNI callback thread, pulls the
 * newest frame on a single-thread executor into a reused direct ByteBuffer and
 * reusable ARGB_8888 Bitmap, and publishes immutable metadata snapshots.
 */
class RemoteFrameSink(
    private val source: RemoteFrameSource,
    private val executor: Executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "ownmesh-frame-sink").apply { isDaemon = true }
    },
) : RemoteFrameSinkLike {
    private val _snapshot = MutableStateFlow<FrameSnapshot?>(null)
    override val snapshot: StateFlow<FrameSnapshot?> = _snapshot.asStateFlow()

    private val scheduled = AtomicBoolean(false)
    @Volatile
    private var closed = false
    private var buffer: ByteBuffer? = null
    private var bitmap: Bitmap? = null
    private var bitmapWidth = 0
    private var bitmapHeight = 0
    private var lastSequence = 0L

    /** Called from the engine event callback: only schedules a pull, never decodes inline. */
    override fun onFrameEvent() {
        if (closed) return
        if (!scheduled.compareAndSet(false, true)) return
        executor.execute {
            scheduled.set(false)
            if (!closed) drainLatest()
        }
    }

    private fun drainLatest() {
        for (attempt in 0 until 8) {
            if (closed) return
            val meta = pollMetadata(source, lastSequence) ?: return
            val size = meta.width * meta.height * 4
            val buf = buffer?.takeIf { it.capacity() >= size } ?: ByteBuffer.allocateDirect(size).also { buffer = it }
            val rc = source.copyFrame(meta.sequence, buf)
            if (rc == -2 || rc < 0) {
                // Re-poll: stale or resized frame behind the current snapshot.
                continue
            }
            if (rc != size) return
            val bmp = bitmap?.takeIf { bitmapWidth == meta.width && bitmapHeight == meta.height }
                ?: Bitmap.createBitmap(meta.width, meta.height, Bitmap.Config.ARGB_8888).also {
                    bitmap = it
                    bitmapWidth = meta.width
                    bitmapHeight = meta.height
                }
            buf.position(0)
            buf.limit(size)
            bmp.copyPixelsFromBuffer(buf)
            lastSequence = meta.sequence
            _snapshot.value = FrameSnapshot(meta.sequence, meta.width, meta.height, bmp)
            return
        }
        // Persistent stale frames: schedule another pull if still open.
        if (!closed) onFrameEvent()
    }

    override fun close() {
        closed = true
        buffer = null
        bitmap = null
        if (executor is java.util.concurrent.ExecutorService) executor.shutdownNow()
    }
}
