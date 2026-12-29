// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.content.ContentValues
import android.os.Build
import android.os.ParcelFileDescriptor
import android.provider.MediaStore
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.ConflictChoice
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.domain.TransferQueue
import test.ownmesh.app.domain.TransferState
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteEngine
import test.ownmesh.app.nativebridge.RemoteOpenResult
import test.ownmesh.app.nativebridge.RemoteProtocol
import test.ownmesh.app.nativebridge.RemoteSessionHandle
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** Real Android content URI and file descriptors, with an in-memory host at the JNI boundary. */
class DocumentTransferTest {
    @Test
    fun downloadThenSendBackWithNewNameAndSwitchComputer() {
        assumeTrue(Build.VERSION.SDK_INT >= 29)
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as Application
        val resolver = app.contentResolver
        val source = ByteArray(TransferQueue.MAX_CHUNK_BYTES + 37) { ('a'.code + it % 26).toByte() }
        val returned = ByteArrayOutputStream()
        val sha = MessageDigest.getInstance("SHA-256").digest(source).joinToString("") { "%02x".format(it) }
        fun ok(result: kotlinx.serialization.json.JsonObject = buildJsonObject {}) = RemoteCallResult.Ok(result, "")
        val host = object : RemoteEngine by FakeRemoteEngine(), RemoteSessionHandle {
            override val sessionId = 1L
            override fun open(requestJson: String) = RemoteOpenResult.Opened(this)
            override fun close() = Unit
            override fun setEventListener(listener: ((Long, String) -> Unit)?) = ok()
            override fun call(requestJson: String): RemoteCallResult {
                val req = Json.parseToJsonElement(requestJson).jsonObject
                return when (req["op"]!!.jsonPrimitive.content) {
                    RemoteProtocol.OP_TRANSFER_DOWNLOAD_BEGIN -> ok(buildJsonObject {
                        put("transfer_id", "download"); put("size", source.size); put("sha256", sha)
                    })
                    RemoteProtocol.OP_TRANSFER_UPLOAD_BEGIN ->
                        if (req["params"]!!.jsonObject["dest_name"]!!.jsonPrimitive.content == "returned.txt") {
                            ok(buildJsonObject { put("transfer_id", "upload") })
                        } else RemoteCallResult.Error("destination_exists", "files.error.conflict")
                    RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT -> ok(buildJsonObject {
                        put("committed_bytes", returned.size()); put("sha256", sha)
                    })
                    else -> ok()
                }
            }
            override fun callWithFd(pfd: ParcelFileDescriptor, requestJson: String): RemoteCallResult {
                val args = Json.parseToJsonElement(requestJson).jsonObject["params"]!!.jsonObject
                val start = args["offset"]!!.jsonPrimitive.int
                val count = args["length"]!!.jsonPrimitive.int
                return if (args["transfer_id"]!!.jsonPrimitive.content == "download") {
                    ParcelFileDescriptor.AutoCloseOutputStream(pfd).use { it.write(source, start, count) }
                    ok(buildJsonObject { put("next_offset", start + count); put("eof", start + count == source.size) })
                } else {
                    val chunk = ByteArray(count)
                    java.io.DataInputStream(ParcelFileDescriptor.AutoCloseInputStream(pfd)).use { it.readFully(chunk) }
                    returned.write(chunk)
                    ok(buildJsonObject { put("bytes_committed", returned.size()) })
                }
            }
        }
        val vm = OwnMeshViewModel(app, host, fixtureTransport = true)
        val target = TargetBinding("desk", "Desk", listOf("127.0.0.1"), "linux-ssh", "SHA256:fixture", 1L,
            "c".repeat(32), AccessGrant(RemoteAccess.DENY, FilesAccess.WRITE, false))
        vm.seedFilesTargetForTest(target)
        val uri = requireNotNull(resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, "report-${System.nanoTime()}.txt")
            put(MediaStore.MediaColumns.IS_PENDING, 1)
        }))
        try {
            runBlocking {
                withTimeout(10_000) {
                    vm.saveDownloadDocument("report.txt", uri)
                    val saved = vm.state.first { it.files.savedDownloads.isNotEmpty() }.files
                    assertEquals(uri.toString(), saved.savedDownloads.values.single())
                    assertEquals("text/plain", resolver.getType(uri))
                    assertArrayEquals(source, resolver.openInputStream(uri)!!.use { it.readBytes() })
                    vm.openUploadDocument(uri)
                    val conflict = vm.state.first { it.files.queue.last().conflict }.files.queue.last()
                    vm.resolveTransferConflict(conflict.id, ConflictChoice.RENAME, "returned.txt")
                    vm.state.first { it.files.queue.last().state == TransferState.COMPLETED }
                    assertArrayEquals(source, returned.toByteArray())
                    assertTrue(vm.state.value.files.entries.any { it.name == "returned.txt" })
                    vm.seedRemoteTargetForTest(target.copy(targetId = "other"))
                    vm.openFilesFor("other")
                    assertTrue(vm.state.value.files.queue.isEmpty())
                    assertTrue(vm.state.value.files.savedDownloads.isEmpty())
                }
            }
        } finally {
            resolver.delete(uri, null, null)
        }
    }
}
