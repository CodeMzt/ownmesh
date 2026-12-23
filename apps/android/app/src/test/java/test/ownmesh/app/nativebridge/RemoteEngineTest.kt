// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.nativebridge

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import test.ownmesh.app.domain.RemoteSessionState
import test.ownmesh.app.domain.RemoteStage
import java.nio.ByteBuffer

/** JVM coverage for the unified open envelope, event mapping and frame pull seam. */
class RemoteEngineTest {
    @Test
    fun openOpNameAndKindMappingUseFakeRemoteEngine() {
        var captured: String? = null
        val engine = FakeRemoteEngine(
            openResponse = { request ->
                captured = request
                RemoteCallResult.Ok(buildJsonObject { put("id", 7L) }, "{\"ok\":true,\"result\":{\"id\":7},\"v\":1}")
            },
        )
        val request = RemoteProtocol.openRequest("rfb", "target-1")
        assertEquals("open", RemoteProtocol.OP_OPEN)
        val opened = engine.open(request) as RemoteOpenResult.Opened
        assertEquals(7L, opened.session.sessionId)
        val obj = Json.parseToJsonElement(captured!!).jsonObject
        assertEquals(1, obj["v"]!!.jsonPrimitive.int)
        assertEquals("open", obj["op"]!!.jsonPrimitive.content)
        assertFalse(captured!!.contains("\"op\":\"ssh.open\""))
        val params = obj["params"]!!.jsonObject
        assertEquals("rfb", params["kind"]!!.jsonPrimitive.content)
        assertEquals("target-1", params["target_id"]!!.jsonPrimitive.content)
    }

    @Test
    fun firstFrameEventMovesStateToConnected() {
        val engine = FakeRemoteEngine()
        val opened = engine.open(RemoteProtocol.openRequest("rfb", "target-1")) as RemoteOpenResult.Opened
        var state = RemoteSessionState(
            stage = RemoteStage.WAITING_DESKTOP,
            targetId = "target-1",
            nativeAvailable = true,
        )
        val registered = opened.session.setEventListener { _, json ->
            state = RemoteEventReducer.applyEvent(state, json, 5_000L)
        }
        assertTrue(registered is RemoteCallResult.Ok)
        // The event schema carries both event and kind with the same value.
        engine.emitEvent(
            """{"handle":7,"kind":"first_frame","event":"first_frame","code":"","sequence":1,"width":64,"height":48}""",
        )
        assertEquals(RemoteStage.CONNECTED, state.stage)
        assertTrue(state.firstFrameReceived)
        assertEquals(1, state.framesRendered)
        assertEquals(5_000L, state.firstFrameAtMs)
        assertEquals(5_000L, state.connectedAtMs)
        assertNull(state.error)
        assertNull(state.errorCode)

        engine.emitEvent(
            """{"handle":7,"kind":"frame","event":"frame","code":"","sequence":2,"width":64,"height":48}""",
        )
        assertEquals(RemoteStage.CONNECTED, state.stage)
        assertEquals(2, state.framesRendered)

        // A frame before first_frame never flips WAITING_DESKTOP to CONNECTED.
        val waiting = RemoteSessionState(stage = RemoteStage.WAITING_DESKTOP, firstFrameReceived = false)
        val unchanged = RemoteEventReducer.applyEvent(waiting, """{"handle":7,"kind":"frame","event":"frame"}""", 10L)
        assertEquals(waiting, unchanged)
        assertEquals("frame", RemoteEventReducer.eventName("""{"event":"frame","kind":"frame"}"""))
    }

    @Test
    fun copyLatestFrameRePollsStaleSequence() {
        val expected = byteArrayOf(
            16, 32, 48, 255.toByte(), 200.toByte(), 100, 50, 255.toByte(),
        )
        var polls = 0
        val source = object : RemoteFrameSource {
            override fun pollFrame(since: Long): String {
                polls++
                return """{"v":1,"ok":true,"code":"","result":{"pending":true,"sequence":1,"width":2,"height":1,"size":8}}"""
            }

            override fun copyFrame(sequence: Long, dst: ByteBuffer): Int {
                if (polls == 1) return -1 // stale frame_not_available
                dst.put(0, expected)
                return expected.size
            }
        }
        val frame = copyLatestFrameFrom(source)
        assertNotNull(frame)
        assertEquals(1L, frame!!.sequence)
        assertEquals(2, frame.width)
        assertEquals(1, frame.height)
        assertArrayEquals(expected, frame.rgba)
        assertEquals(2, polls)
    }

    @Test
    fun canonicalWave3OpNamesAndTransferErrorKeysMatchContract() {
        assertEquals("rfb.close", RemoteProtocol.OP_RFB_CLOSE)
        assertEquals("rfb.clipboard.fetch", RemoteProtocol.OP_RFB_CLIPBOARD_FETCH)
        assertEquals("files.list", RemoteProtocol.OP_FILES_LIST)
        assertEquals("transfer.upload.begin", RemoteProtocol.OP_TRANSFER_UPLOAD_BEGIN)
        assertEquals("transfer.upload.resume", RemoteProtocol.OP_TRANSFER_UPLOAD_RESUME)
        assertEquals("transfer.upload.write", RemoteProtocol.OP_TRANSFER_UPLOAD_WRITE)
        assertEquals("transfer.upload.commit", RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT)
        assertEquals("transfer.upload.abort", RemoteProtocol.OP_TRANSFER_UPLOAD_ABORT)
        assertEquals("transfer.upload.status", RemoteProtocol.OP_TRANSFER_UPLOAD_STATUS)
        assertEquals("transfer.download.begin", RemoteProtocol.OP_TRANSFER_DOWNLOAD_BEGIN)
        assertEquals("transfer.download.read", RemoteProtocol.OP_TRANSFER_DOWNLOAD_READ)
        assertEquals("transfer.download.close", RemoteProtocol.OP_TRANSFER_DOWNLOAD_CLOSE)

        assertEquals("files.error.conflict", RemoteProtocol.errorKey("destination_exists"))
        assertEquals("files.error.unauthorizedBinding", RemoteProtocol.errorKey("unauthorized_binding"))
        assertEquals("files.error.transferNotFound", RemoteProtocol.errorKey("transfer_not_found"))
        assertEquals("files.error.prefixMismatch", RemoteProtocol.errorKey("prefix_mismatch"))
        assertEquals("files.error.sourceChanged", RemoteProtocol.errorKey("source_changed"))
        assertEquals("files.error.digestMismatch", RemoteProtocol.errorKey("digest_mismatch"))
        assertEquals("remote.error.notConfigured", RemoteProtocol.errorKey("not_configured"))
        assertEquals("errors.remoteNativeUnavailable", RemoteProtocol.errorKey("native_unavailable"))
    }
}
