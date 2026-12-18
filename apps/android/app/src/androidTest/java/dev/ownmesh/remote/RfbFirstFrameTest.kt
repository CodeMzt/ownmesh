// SPDX-License-Identifier: GPL-3.0-or-later
package dev.ownmesh.remote

import android.graphics.Bitmap
import android.graphics.Color
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import test.ownmesh.app.BuildConfig
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.nativebridge.JniRemoteEngine
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteFrameSink
import test.ownmesh.app.nativebridge.RemoteOpenResult
import test.ownmesh.app.nativebridge.RemoteProtocol
import java.nio.ByteBuffer
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.CRC32

/**
 * Emulator acceptance for the shared Go RFB engine: connects to the host
 * rfbfixture over adb reverse (tcp transport, fixture-only build tag), checks
 * the non-uniform first frame byte-for-byte, and proves the ARGB_8888 byte
 * order used by RemoteFrameSink on a real device.
 */
class RfbFirstFrameTest {
    private val tag = "RfbFirstFrameTest"

    @Before
    fun requireFixtureBuild() {
        assumeTrue(BuildConfig.BUNDLED_REMOTE && BuildConfig.RFB_FIXTURE)
        assertTrue(NativeEngine.ensureLoaded())
        assertEquals("ownmesh-remote-go/1", OwnMeshSession.version())
    }

    private data class GradientRow(
        val y: Int, val rMult: Int, val gMult: Int, val bBase: Int, val bMult: Int, val mask: Int,
    )

    private data class GradientCol(
        val x: Int, val yMin: Int, val rMult: Int, val gMult: Int, val bBase: Int, val bMult: Int, val mask: Int,
    )

    private data class Expected(
        val targetId: String,
        val password: String,
        val width: Int,
        val height: Int,
        val rgb: Triple<Int, Int, Int>,
        val rgba: IntArray,
        val alpha: Int,
        val centerX: Int,
        val centerY: Int,
        val corners: Map<Pair<Int, Int>, Triple<Int, Int, Int>>,
        val row: GradientRow,
        val col: GradientCol,
        val frameCrc32: String,
        val encodings: List<Int>,
        val forbidden: List<Int>,
    )

    private fun loadExpected(): Expected {
        val ctx = InstrumentationRegistry.getInstrumentation().context
        val raw = ctx.assets.open("expected.json").bufferedReader().use { it.readText() }
        val obj = JSONObject(raw)
        val fixture = obj.getJSONObject("fixture")
        val width = obj.getInt("width")
        val height = obj.getInt("height")
        val rgbArr = obj.getJSONArray("rgb")
        val rgbaArr = obj.getJSONArray("rgba")
        val center = obj.getJSONObject("center")
        val corners = mutableMapOf<Pair<Int, Int>, Triple<Int, Int, Int>>()
        val cornersArr = obj.getJSONArray("corners")
        for (i in 0 until cornersArr.length()) {
            val c = cornersArr.getJSONObject(i)
            val cRGB = c.getJSONArray("rgb")
            corners[c.getInt("x") to c.getInt("y")] =
                Triple(cRGB.getInt(0), cRGB.getInt(1), cRGB.getInt(2))
        }
        val rowObj = obj.getJSONObject("gradient_row")
        val colObj = obj.getJSONObject("gradient_col")
        val encArr = obj.getJSONArray("encodings")
        val forbArr = obj.getJSONArray("forbidden_messages")
        return Expected(
            targetId = fixture.getString("target_id"),
            password = fixture.getString("desktop_password"),
            width = width,
            height = height,
            rgb = Triple(rgbArr.getInt(0), rgbArr.getInt(1), rgbArr.getInt(2)),
            rgba = IntArray(4) { rgbaArr.getInt(it) },
            alpha = obj.getInt("alpha"),
            centerX = center.getInt("x"),
            centerY = center.getInt("y"),
            corners = corners,
            row = GradientRow(
                rowObj.getInt("y"), rowObj.getInt("r_mult"), rowObj.getInt("g_mult"),
                rowObj.getInt("b_base"), rowObj.getInt("b_mult"), rowObj.getInt("mask"),
            ),
            col = GradientCol(
                colObj.getInt("x"), colObj.getInt("y_min"), colObj.getInt("r_mult"),
                colObj.getInt("g_mult"), colObj.getInt("b_base"), colObj.getInt("b_mult"),
                colObj.getInt("mask"),
            ),
            frameCrc32 = obj.getString("frame_crc32"),
            encodings = (0 until encArr.length()).map { encArr.getInt(it) },
            forbidden = (0 until forbArr.length()).map { forbArr.getInt(it) },
        )
    }

    private fun expectedPixel(e: Expected, x: Int, y: Int): Triple<Int, Int, Int> {
        e.corners[x to y]?.let { return it }
        if (y == e.row.y) {
            val m = e.row.mask
            return Triple(
                (x * e.row.rMult) and m,
                (x * e.row.gMult) and m,
                (e.row.bBase - x * e.row.bMult) and m,
            )
        }
        if (x == e.col.x && y >= e.col.yMin) {
            val m = e.col.mask
            return Triple(
                (y * e.col.rMult) and m,
                (y * e.col.gMult) and m,
                (e.col.bBase - y * e.col.bMult) and m,
            )
        }
        return e.rgb
    }

    private fun expectedRGBA(e: Expected): ByteArray {
        val out = ByteArray(e.width * e.height * 4)
        var off = 0
        for (y in 0 until e.height) {
            for (x in 0 until e.width) {
                val c = expectedPixel(e, x, y)
                out[off++] = c.first.toByte()
                out[off++] = c.second.toByte()
                out[off++] = c.third.toByte()
                out[off++] = e.alpha.toByte()
            }
        }
        return out
    }

    @Test
    fun firstFrameMatchesPatternAndRgbaBitmapOrder() {
        val expected = loadExpected()
        val host = InstrumentationRegistry.getArguments().getString("rfbHost") ?: "127.0.0.1"
        val port = InstrumentationRegistry.getArguments().getString("rfbPort")?.toIntOrNull() ?: 5901
        val engine = JniRemoteEngine()
        val opened = engine.open(RemoteProtocol.openRequest("rfb", expected.targetId))
        assertTrue(
            "open failed: ${(opened as? RemoteOpenResult.Failed)?.code}",
            opened is RemoteOpenResult.Opened,
        )
        val session = (opened as RemoteOpenResult.Opened).session
        val firstFrame = CountDownLatch(1)
        val closed = CountDownLatch(1)
        val errorEvent = AtomicReference<String?>(null)
        try {
            val listener = session.setEventListener { _, eventJson ->
                val obj = runCatching { JSONObject(eventJson) }.getOrNull() ?: return@setEventListener
                when (obj.optString("event", obj.optString("type"))) {
                    "first_frame" -> firstFrame.countDown()
                    "error" -> errorEvent.compareAndSet(null, eventJson)
                    "closed" -> closed.countDown()
                }
            }
            assertTrue("setEventListener failed", listener is RemoteCallResult.Ok)
            val params = buildJsonObject {
                put("transport", "tcp")
                put("host", host)
                put("port", port)
                put("target_id", expected.targetId)
                put("desktop_password", expected.password)
                put("ssh_host_fingerprint", "SHA256:fixture")
                put("remote_grant", "view")
                put("clipboard", false)
                put("requested_fps", 15)
            }
            val openStartNs = System.nanoTime()
            val openCall = session.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_OPEN, params))
            val openCallMs = (System.nanoTime() - openStartNs) / 1_000_000
            val openError = openCall as? RemoteCallResult.Error
            if (openError != null) {
                Log.e(tag, "rfb.open failed code=${openError.code} raw=${openError.raw}")
            }
            assertTrue("rfb.open failed: ${openError?.code} ${openError?.raw}", openCall is RemoteCallResult.Ok)
            assertTrue("timed out waiting for first_frame", firstFrame.await(15, TimeUnit.SECONDS))
            val firstFrameWaitMs = (System.nanoTime() - openStartNs) / 1_000_000 - openCallMs
            Log.i(
                tag,
                "RFB_TIMING open_call_ms=$openCallMs first_frame_wait_ms=$firstFrameWaitMs " +
                    "target_id=${expected.targetId} encoding_encodings=${expected.encodings} forbidden=${expected.forbidden}",
            )
            assertTrue(
                "engine reported error event: ${errorEvent.get()}",
                errorEvent.get() == null,
            )
            val copied = engine.copyLatestFrame()
            assertNotNull("engine.copyLatestFrame() returned null", copied)
            val frame = copied!!
            assertEquals(expected.width, frame.width)
            assertEquals(expected.height, frame.height)
            val want = expectedRGBA(expected)
            assertEquals(want.size, frame.rgba.size)
            // Per-pixel assertion over the whole non-uniform pattern.
            for (y in 0 until expected.height) {
                for (x in 0 until expected.width) {
                    val off = (y * expected.width + x) * 4
                    val c = expectedPixel(expected, x, y)
                    val got = "${frame.rgba[off].toInt() and 0xff},${frame.rgba[off + 1].toInt() and 0xff}," +
                        "${frame.rgba[off + 2].toInt() and 0xff},${frame.rgba[off + 3].toInt() and 0xff}"
                    val exp = "${c.first},${c.second},${c.third},${expected.alpha}"
                    assertTrue("pixel($x,$y) RGBA=$got expected=$exp", got == exp)
                }
            }
            assertTrue("frame bytes differ from expected pattern", want.contentEquals(frame.rgba))
            val crc = CRC32().apply { update(frame.rgba) }.value
            val crcHex = "%08x".format(crc)
            assertEquals("frame crc32 mismatch", expected.frameCrc32, crcHex)
            val centerOff = (expected.centerY * expected.width + expected.centerX) * 4
            val centerHex = "%02x%02x%02x%02x".format(
                frame.rgba[centerOff].toInt() and 0xff,
                frame.rgba[centerOff + 1].toInt() and 0xff,
                frame.rgba[centerOff + 2].toInt() and 0xff,
                frame.rgba[centerOff + 3].toInt() and 0xff,
            )
            assertEquals("102030ff", centerHex)
            assertEquals(expected.rgb.first, frame.rgba[centerOff].toInt() and 0xff)
            assertEquals(expected.rgb.second, frame.rgba[centerOff + 1].toInt() and 0xff)
            assertEquals(expected.rgb.third, frame.rgba[centerOff + 2].toInt() and 0xff)
            assertEquals(expected.alpha, frame.rgba[centerOff + 3].toInt() and 0xff)

            // Prove the RGBA byte order maps correctly to Bitmap.ARGB_8888 on device.
            val bitmap = Bitmap.createBitmap(expected.width, expected.height, Bitmap.Config.ARGB_8888)
            val buffer = ByteBuffer.allocateDirect(frame.rgba.size)
            buffer.put(frame.rgba)
            buffer.position(0)
            bitmap.copyPixelsFromBuffer(buffer)
            fun assertBitmapPixel(x: Int, y: Int) {
                val c = expectedPixel(expected, x, y)
                val px = bitmap.getPixel(x, y)
                assertEquals("bitmap red($x,$y)", c.first, Color.red(px))
                assertEquals("bitmap green($x,$y)", c.second, Color.green(px))
                assertEquals("bitmap blue($x,$y)", c.third, Color.blue(px))
                assertEquals("bitmap alpha($x,$y)", expected.alpha, Color.alpha(px))
            }
            assertBitmapPixel(expected.centerX, expected.centerY)
            for ((xy, _) in expected.corners) assertBitmapPixel(xy.first, xy.second)

            // Exercise the production RemoteFrameSink path end to end.
            val sink = RemoteFrameSink(session)
            try {
                sink.onFrameEvent()
                var snap: FrameSnapshot? = null
                val deadline = System.currentTimeMillis() + 5_000
                while (snap == null && System.currentTimeMillis() < deadline) {
                    snap = sink.snapshot.value
                    if (snap == null) Thread.sleep(20)
                }
                assertNotNull("RemoteFrameSink produced no snapshot", snap)
                val snapshot = snap!!
                assertTrue(snapshot.sequence > 0)
                assertEquals(expected.width, snapshot.width)
                assertEquals(expected.height, snapshot.height)
                val centerPx = snapshot.bitmap.getPixel(expected.centerX, expected.centerY)
                assertEquals(16, Color.red(centerPx))
                assertEquals(32, Color.green(centerPx))
                assertEquals(48, Color.blue(centerPx))
                assertEquals(255, Color.alpha(centerPx))
                Log.i(
                    tag,
                    "RFB_FRAME_SINK_OK seq=${snapshot.sequence} w=${snapshot.width} h=${snapshot.height} " +
                        "center=%02x%02x%02x%02x".format(
                            Color.red(centerPx), Color.green(centerPx), Color.blue(centerPx), Color.alpha(centerPx),
                        ),
                )
            } finally {
                sink.close()
            }

            val line = "RFB_FIRST_FRAME_OK w=${frame.width} h=${frame.height} center=$centerHex checksum=$crcHex"
            Log.i(tag, line)
            InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                putString("stream", "$line\n")
            })
        } finally {
            runCatching { session.call("""{"v":1,"op":"rfb.close"}""") }
            runCatching { session.setEventListener(null) }
            runCatching { session.close() }
        }
    }
}
