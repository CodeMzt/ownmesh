// SPDX-License-Identifier: GPL-3.0-or-later
package dev.ownmesh.remote

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import test.ownmesh.app.BuildConfig

/** Exercises the real ART -> JNI -> cgo -> engine path without a VPN or network access. */
class NativeEngineTest {
    private val open = """{"v":1,"op":"open","params":{}}"""
    private val ping = """{"v":1,"op":"ping"}"""
    private val notify = """{"v":1,"op":"notify","params":{"kind":"帧🛰"}}"""
    private val hash = """{"v":1,"op":"fd.hash"}"""

    @Before
    fun load() {
        assumeTrue(BuildConfig.BUNDLED_REMOTE)
        assertTrue(NativeEngine.ensureLoaded())
        assertEquals("ownmesh-remote-go/1", OwnMeshSession.version())
    }

    private fun openSession() = (OwnMeshSession.open(open) as SessionOpenResult.Opened).session

    @Test
    fun ed25519RejectsWrongSignatureAndBadLengths() {
        val key = ByteArray(32)
        val signature = ByteArray(64)
        val message = "OwnMesh test".toByteArray()
        assertEquals(0, NativeEngine.nativeVerifyEd25519(key, message, signature))
        assertEquals(0, NativeEngine.nativeVerifyEd25519(ByteArray(31), message, signature))
        assertEquals(0, NativeEngine.nativeVerifyEd25519(key, message, ByteArray(63)))
        assertEquals(0, NativeEngine.nativeVerifyEd25519(key, ByteArray(1_048_577), signature))
        assertEquals(0, NativeEngine.nativeVerifyEd25519(key, ByteArray(0), signature))
    }

    @Test
    fun handleGenerationAndInputBounds() {
        val first = openSession()
        val old = first.handle
        first.use {
            assertTrue(JSONObject(it.call(ping)).getJSONObject("result").getBoolean("pong"))
            assertFalse(JSONObject(it.call("""{"v":1,"op":"rfb.unimplemented"}""")).getBoolean("ok"))
        }
        first.close()
        openSession().use {
            assertNotEquals(old, it.handle)
            assertFalse(JSONObject(NativeEngine.nativeCall(old, ping, -1)).getBoolean("ok"))
            assertFalse(JSONObject(NativeEngine.nativeSetCallback(old, null)).getBoolean("ok"))
        }
        assertTrue(OwnMeshSession.open(open + "\u0000") is SessionOpenResult.Failed)
        assertTrue(OwnMeshSession.open(" ".repeat(65537)) is SessionOpenResult.Failed)
    }

    @Test
    fun callbackReplacementReentryAndClose() {
        openSession().use { session ->
            val events = mutableListOf<String>()
            repeat(64) {
                assertTrue(JSONObject(session.setListener { _, _ -> error("callback test") }).getBoolean("ok"))
            }
            assertTrue(JSONObject(session.call(notify)).getBoolean("ok"))
            session.setListener { id, event ->
                if (id == session.handle && JSONObject(session.call(ping)).getBoolean("ok")) {
                    events += JSONObject(event).getString("kind")
                }
            }
            session.call(notify)
            session.setListener(null)
            session.call(notify)
            assertEquals(listOf("帧🛰"), events)
            session.setListener { _, _ -> session.close() }
            session.call(notify)
            assertFalse(JSONObject(session.call(ping)).getBoolean("ok"))
        }
    }

    @Test
    fun closeWhileCallbackInFlight() {
        val session = openSession()
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val count = AtomicInteger()
        session.setListener { _, _ ->
            entered.countDown()
            if (resume.await(5, TimeUnit.SECONDS)) count.incrementAndGet()
        }
        val sender = thread { session.call(notify) }
        try {
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            session.close()
        } finally {
            resume.countDown()
            sender.join(5000)
        }
        assertFalse(sender.isAlive)
        assertEquals(1, count.get())
        assertFalse(JSONObject(NativeEngine.nativeCall(session.handle, notify, -1)).getBoolean("ok"))
    }

    @Test
    fun fileOwnershipOnSuccessAndFailure() {
        val file = File.createTempFile("native-", ".bin", InstrumentationRegistry.getInstrumentation().targetContext.cacheDir)
        val bytes = "OwnMesh JNI\n".toByteArray()
        val expected = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        try {
            file.writeBytes(bytes)
            fun pfd() = ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
            openSession().use { session ->
                val detached = pfd()
                val result = JSONObject(session.callPfd(detached, hash))
                assertEquals(expected, result.getJSONObject("result").getString("sha256"))
                assertFalse(detached.fileDescriptor.valid())
                pfd().use { borrowed ->
                    assertTrue(JSONObject(NativeEngine.nativeCall(session.handle, hash, borrowed.fd)).getBoolean("ok"))
                    assertTrue(borrowed.fileDescriptor.valid())
                }
                val pipe = ParcelFileDescriptor.createPipe()
                pipe[1].close()
                assertFalse(JSONObject(session.callPfd(pipe[0], hash)).getBoolean("ok"))
                assertFalse(pipe[0].fileDescriptor.valid())
                val invalid = pfd()
                session.callPfd(invalid, " ".repeat(65537))
                assertFalse(invalid.fileDescriptor.valid())
            }
        } finally {
            file.delete()
        }
    }

    @Test
    fun frameCopyWithoutSessionReturnsNegative() {
        val direct = ByteBuffer.allocateDirect(64)
        assertTrue(NativeEngine.nativeCopyFrame(0L, 1L, direct) < 0)
        assertTrue(NativeEngine.nativeCopyFrame(999_999L, 1L, direct) < 0)
        val heap = ByteBuffer.allocate(64)
        assertTrue(NativeEngine.nativeCopyFrame(0L, 1L, heap) < 0)
        val poll = JSONObject(NativeEngine.nativePollFrame(0L, 0L))
        assertFalse(poll.getBoolean("ok"))
    }
}
