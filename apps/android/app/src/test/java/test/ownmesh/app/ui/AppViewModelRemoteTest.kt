// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.graphics.Bitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RemoteCapabilities
import test.ownmesh.app.domain.RemoteDesktopPolicy
import test.ownmesh.app.domain.RemoteError
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteFrameSinkLike
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModelRemoteTest {
    @Before
    fun setUp() {
        Dispatchers.setMain(Dispatchers.Unconfined)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun dummyBitmap(): Bitmap {
        val ctor = Bitmap::class.java.getDeclaredConstructor()
        ctor.isAccessible = true
        return ctor.newInstance()
    }

    private fun binding() = TargetBinding(
        targetId = "fixture-target-01",
        name = "Fixture Target",
        addresses = listOf("100.64.0.10"),
        transport = "linux-ssh",
        sshHostFingerprint = "SHA256:fixture",
        certificateRevision = 1L,
        certificateId = "c".repeat(32),
        grant = AccessGrant(RemoteAccess.VIEW, FilesAccess.DENY, clipboard = false),
    )

    private class FakeFrameSink(private val bitmap: Bitmap) : RemoteFrameSinkLike {
        val flow = MutableStateFlow<FrameSnapshot?>(null)
        override val snapshot: StateFlow<FrameSnapshot?> = flow
        var closed = false
        var frameEvents = 0
        override fun onFrameEvent() {
            frameEvents++
            flow.value = FrameSnapshot(1L, 64, 48, bitmap)
        }
        override fun close() {
            closed = true
        }
        fun emit(snapshot: FrameSnapshot) {
            flow.value = snapshot
        }
    }

    private fun fakeEngine(openCalls: AtomicInteger = AtomicInteger()) = FakeRemoteEngine(
        openResponse = {
            openCalls.incrementAndGet()
            RemoteCallResult.Ok(buildJsonObject { put("id", 7L) }, "{\"ok\":true,\"result\":{\"id\":7},\"v\":1}")
        },
        callResponse = {
            RemoteCallResult.Ok(buildJsonObject { put("opened", true) }, "{\"code\":\"\",\"ok\":true,\"result\":{\"opened\":true},\"v\":1}")
        },
    )

    private fun waitUntil(message: String, timeoutMs: Long = 4_000, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            Thread.sleep(5)
        }
        throw AssertionError(message)
    }

    @Test
    fun firstFramePopulatesRemoteFrameAndCloseClearsIt() {
        val bitmap = dummyBitmap()
        val sink = FakeFrameSink(bitmap)
        val engine = fakeEngine()
        val vm = OwnMeshViewModel(
            application = Application(),
            remoteEngine = engine,
            fixtureTransport = true,
            frameSinkFactory = { sink },
        )
        val target = binding()
        vm.seedRemoteTargetForTest(target)
        vm.selectRemoteTarget(target.targetId)
        vm.connectRemote(target.targetId)
        waitUntil("remote session did not reach WAITING_DESKTOP") {
            vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP
        }
        engine.emitEvent(
            """{"handle":7,"kind":"first_frame","event":"first_frame","code":"","sequence":1,"width":64,"height":48}""",
        )
        waitUntil("remoteFrame was not populated by first_frame") {
            vm.remoteFrame.value != null
        }
        val frame = vm.remoteFrame.value
        assertNotNull(frame)
        assertEquals(1L, frame!!.sequence)
        assertEquals(RemoteStage.CONNECTED, vm.state.value.remote.stage)
        assertEquals(1, sink.frameEvents)

        vm.endRemote()
        assertNull("remoteFrame must be cleared on close", vm.remoteFrame.value)
        assertTrue("frame sink must be closed on close", sink.closed)
        // A late snapshot after close cannot repopulate the UI (collector cancelled + token invalidated).
        sink.emit(FrameSnapshot(9L, 64, 48, bitmap))
        assertNull(vm.remoteFrame.value)
    }

    @Test
    fun realTargetConnectFailsAsNotConfiguredWithoutOpeningNativeSession() {
        val openCalls = AtomicInteger()
        val engine = fakeEngine(openCalls)
        val vm = OwnMeshViewModel(application = Application(), remoteEngine = engine, fixtureTransport = false)
        val target = binding()
        vm.seedRemoteTargetForTest(target)
        vm.selectRemoteTarget(target.targetId)
        vm.connectRemote(target.targetId)

        assertEquals("real target must not call engine.open", 0, openCalls.get())
        assertEquals(RemoteStage.FAILED, vm.state.value.remote.stage)
        assertEquals(RemoteCapabilities.NOT_CONFIGURED_CODE, vm.state.value.remote.errorCode)
        assertEquals(RemoteError.NOT_CONFIGURED, vm.state.value.remote.error)
        assertEquals(RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY, vm.state.value.remoteNoticeKey)
        assertFalse(RemoteCapabilities.REAL_SSH_WIRED)
        assertTrue(RemoteCapabilities.FIXTURE_FIRST_FRAME_ONLY)
        assertTrue(RemoteCapabilities.productionConnectBlocked())
        assertEquals(RemoteError.NOT_CONFIGURED, RemoteDesktopPolicy.mapError("not_configured"))
    }
}
