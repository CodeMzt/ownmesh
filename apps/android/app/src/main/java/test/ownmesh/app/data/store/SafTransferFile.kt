// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.data.store

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import test.ownmesh.app.domain.TransferQueue
import java.io.Closeable
import java.io.File
import java.security.MessageDigest

/**
 * One transient picker grant per queue item. The queue owns the original descriptor.
 * Each JNI call gets a new duplicate positioned at the remote offset. A download
 * stages in an unlinked private file until the complete local hash has been verified.
 */
internal class SafTransferFile private constructor(
    val name: String,
    val sourceSize: Long?,
    val sourceMtimeNs: Long?,
    private val file: ParcelFileDescriptor,
    private val destination: (() -> ParcelFileDescriptor)? = null,
    /** Picker result for downloads; removed again if this transfer never published into it. */
    val destinationUri: Uri? = null,
    /** Actual SAF display name returned by the picker (may differ if SAF added a "(1)" suffix). */
    val savedDisplayName: String? = null,
    private val discardDestination: (() -> Unit)? = null,
) : Closeable {
    @Volatile
    var published: Boolean = false
        private set

    companion object {
        private fun open(resolver: ContentResolver, uri: Uri, mode: String): ParcelFileDescriptor {
            require(uri.scheme == ContentResolver.SCHEME_CONTENT)
            return requireNotNull(resolver.openFileDescriptor(uri, mode))
        }

        /**
         * A cancelled or failed download must not leave an empty picker document that looks
         * like a saved file. Only a still-empty document from ACTION_CREATE_DOCUMENT is removed.
         */
        private fun discardEmpty(resolver: ContentResolver, uri: Uri) {
            val empty = runCatching {
                resolver.openFileDescriptor(uri, "r")?.use { Os.fstat(it.fileDescriptor).st_size == 0L } ?: false
            }.getOrDefault(false)
            if (empty) runCatching { DocumentsContract.deleteDocument(resolver, uri) }
        }

        fun upload(resolver: ContentResolver, uri: Uri): SafTransferFile {
            val source = open(resolver, uri, "r")
            try {
                val stat = Os.fstat(source.fileDescriptor)
                require(OsConstants.S_ISREG(stat.st_mode) && stat.st_size >= 0)
                val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                    if (it.moveToFirst()) it.getString(0) else null
                }
                require(name != null && TransferQueue.validateNewName(name) == null)
                val modified = Math.multiplyExact(stat.st_mtime.coerceAtLeast(0L), 1_000_000_000L)
                return SafTransferFile(name, stat.st_size, modified, source)
            } catch (failure: Throwable) {
                source.close()
                throw failure
            }
        }

        fun download(context: Context, uri: Uri, name: String): SafTransferFile {
            require(uri.scheme == ContentResolver.SCHEME_CONTENT && TransferQueue.validateNewName(name) == null)
            val temp = File.createTempFile("download-", ".tmp", context.cacheDir)
            try {
                val stage = ParcelFileDescriptor.open(temp, ParcelFileDescriptor.MODE_READ_WRITE)
                if (!temp.delete()) {
                    stage.close()
                    error("cannot unlink download staging file")
                }
                val resolver = context.contentResolver
                val actualName = runCatching {
                    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                        if (it.moveToFirst()) it.getString(0)?.takeIf { s -> s.isNotBlank() } else null
                    }
                }.getOrNull() ?: name
                return SafTransferFile(
                    name, null, null, stage,
                    destination = { open(resolver, uri, "rw") },
                    destinationUri = uri,
                    savedDisplayName = actualName,
                    discardDestination = { discardEmpty(resolver, uri) },
                )
            } finally {
                if (temp.exists()) temp.delete()
            }
        }
    }

    fun borrowAt(offset: Long): ParcelFileDescriptor {
        check(offset >= 0 && Os.lseek(file.fileDescriptor, offset, OsConstants.SEEK_SET) == offset)
        return ParcelFileDescriptor.dup(file.fileDescriptor)
    }

    private inline fun readPrefix(length: Long, consume: (ByteArray, Int) -> Unit) {
        val buffer = ByteArray(TransferQueue.MAX_CHUNK_BYTES)
        var offset = 0L
        while (offset < length) {
            val count = Os.pread(file.fileDescriptor, buffer, 0, minOf(length - offset, buffer.size.toLong()).toInt(), offset)
            check(count > 0)
            consume(buffer, count)
            offset += count
        }
    }

    fun digest(length: Long, complete: Boolean = true): String {
        val stat = Os.fstat(file.fileDescriptor)
        require(length >= 0 && if (complete) stat.st_size == length else stat.st_size >= length)
        if (sourceMtimeNs != null) check(stat.st_mtime.coerceAtLeast(0L) == sourceMtimeNs / 1_000_000_000L)
        val hash = MessageDigest.getInstance("SHA-256")
        readPrefix(length) { bytes, count -> hash.update(bytes, 0, count) }
        return hash.digest().joinToString("") { "%02x".format(it) }
    }

    /** Only ACTION_CREATE_DOCUMENT results are accepted. Never truncate an existing document. */
    fun publish(length: Long, stillCommitting: () -> Boolean) {
        check(stillCommitting())
        Os.fsync(file.fileDescriptor)
        requireNotNull(destination).invoke().use { document ->
            val fd = document.fileDescriptor
            val stat = Os.fstat(fd)
            check(OsConstants.S_ISREG(stat.st_mode) && stat.st_size == 0L)
            var written = 0L
            try {
                readPrefix(length) { bytes, count ->
                    check(stillCommitting())
                    var offset = 0
                    while (offset < count) {
                        val n = Os.write(fd, bytes, offset, count - offset)
                        check(n > 0)
                        written += n
                        offset += n
                    }
                }
                Os.fsync(fd)
                check(stillCommitting() && Os.fstat(fd).st_size == length)
                published = true
            } catch (failure: Throwable) {
                // Only rewind data written by this attempt into the empty picker result.
                runCatching { if (written > 0 && Os.fstat(fd).st_size == written) Os.ftruncate(fd, 0L) }
                throw failure
            }
        }
    }

    override fun close() {
        try {
            file.close()
        } finally {
            if (!published) discardDestination?.invoke()
        }
    }
}
