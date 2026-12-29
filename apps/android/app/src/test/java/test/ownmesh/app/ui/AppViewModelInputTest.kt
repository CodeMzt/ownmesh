// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.graphics.Bitmap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import test.ownmesh.app.data.api.ApiJson
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.DesktopPoint
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RemoteInput
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteFrameSinkLike
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** Mobile trackpad/IME input paths: what reaches the engine, in which order, and what never does. */
@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModelInputTest {
    @Before fun setUp() { Dispatchers.setMain(Dispatchers.Unconfined) }
    @After fun tearDown() { Dispatchers.resetMain() }

    private class Sink : RemoteFrameSinkLike {
        override val snapshot = MutableStateFlow<FrameSnapshot?>(null)
        override fun onFrameEvent() {
            val bitmap = Bitmap::class.java.getDeclaredConstructor().apply { isAccessible = true }.newInstance()
            snapshot.value = FrameSnapshot(1L, 64, 48, bitmap)
        }
        override fun close() = Unit
    }

    private fun binding(remote: RemoteAccess = RemoteAccess.CONTROL) = TargetBinding(
        targetId = "fixture-target-01",
        name = "Fixture Target",
        addresses = listOf("100.64.0.10"),
        transport = "linux-ssh",
        sshHostFingerprint = "SHA256:fixture",
        certificateRevision = 1L,
        certificateId = "c".repeat(32),
        grant = AccessGrant(remote, FilesAccess.DENY, clipboard = false),
    )

    private val calls: MutableList<JsonObject> = Collections.synchronizedList(mutableListOf())
    private val opens = AtomicInteger()
    private var beforeReply: (JsonObject) -> Unit = {}

    private fun engine() = FakeRemoteEngine(
        openResponse = { opens.incrementAndGet(); RemoteCallResult.Ok(buildJsonObject { put("id", 7L) }, "{\"ok\":true,\"v\":1}") },
        callResponse = { raw ->
            val obj = ApiJson.json.parseToJsonElement(raw).jsonObject
            calls += obj
            beforeReply(obj)
            val result = if (obj["op"]?.jsonPrimitive?.content == "rfb.pointer") buildJsonObject { put("x", 10); put("y", 20); put("buttons", 0) } else buildJsonObject { put("ok", true) }
            RemoteCallResult.Ok(result, "{\"ok\":true,\"v\":1}")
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

    private fun connected(remote: RemoteAccess = RemoteAccess.CONTROL): Pair<OwnMeshViewModel, FakeRemoteEngine> {
        val engine = engine()
        val vm = OwnMeshViewModel(Application(), engine, fixtureTransport = true, frameSinkFactory = { Sink() })
        val target = binding(remote)
        vm.seedRemoteTargetForTest(target)
        vm.openRemoteFor(target.targetId)
        waitUntil("no WAITING_DESKTOP") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        engine.emitEvent("""{"event":"first_frame","sequence":1,"width":64,"height":48}""")
        waitUntil("no CONNECTED") { vm.state.value.remote.stage == RemoteStage.CONNECTED }
        calls.clear()
        return vm to engine
    }

    private fun ops(): List<JsonObject> = synchronized(calls) { calls.filter { it["op"]?.jsonPrimitive?.content?.startsWith("rfb.") == true && it["op"]?.jsonPrimitive?.content != "rfb.open" } }
    private fun JsonObject.p(name: String) = this["params"]!!.jsonObject[name]?.jsonPrimitive

    private fun OwnMeshViewModel.takeControlWithPointer() {
        takeRemoteControl()
        sendRemotePointerAbsolute(DesktopPoint(10, 20), 0)
        waitUntil("pointer not accepted") { remotePointer.value != null }
        calls.clear()
    }

    @Test
    fun relativeButtonsWaitForTheInitialPointerPosition() {
        val (vm, _) = connected()
        vm.takeRemoteControl()
        val reply = CountDownLatch(1)
        beforeReply = { check(reply.await(5, TimeUnit.SECONDS)) }
        try {
            vm.sendRemotePointerAbsolute(DesktopPoint(10, 20), 0)
            waitUntil("position not sent") { ops().isNotEmpty() }
            vm.sendRemotePointerClick(null, RemoteInput.BUTTON_LEFT)
            vm.sendRemoteButtons(RemoteInput.BUTTON_LEFT)
            vm.sendRemoteScroll(RemoteInput.WHEEL_DOWN, 1)
        } finally {
            reply.countDown()
        }
        waitUntil("position not acknowledged") { vm.remotePointer.value != null }
        vm.sendRemotePointerClick(null, RemoteInput.BUTTON_RIGHT)
        waitUntil("no button up") { ops().size >= 3 }
        assertEquals(listOf(0, RemoteInput.BUTTON_RIGHT, 0), ops().map { it.p("buttons")!!.int })
    }

    @Test
    fun reopeningTheSameComputerKeepsTheLiveSession() {
        val (vm, _) = connected()
        assertEquals(1, opens.get())
        vm.openRemoteFor("fixture-target-01")
        Thread.sleep(50)
        assertEquals(1, opens.get())
        assertEquals(RemoteStage.CONNECTED, vm.state.value.remote.stage)
        assertEquals(listOf("fixture-target-01"), vm.state.value.prefs.recentTargetIds)
    }

    @Test
    fun viewOnlyNeverSendsPointerKeysOrText() {
        val (vm, _) = connected()
        vm.sendRemotePointerRelative(5, 5)
        vm.sendRemoteButtons(RemoteInput.BUTTON_LEFT)
        vm.sendRemoteScroll(RemoteInput.WHEEL_DOWN, 2)
        vm.sendRemoteText(RemoteInput.TextEdit(0, "你好"))
        vm.sendRemoteKeyEvent(0x61, true)
        Thread.sleep(100)
        assertTrue(ops().toString(), ops().isEmpty())
    }

    @Test
    fun committedChineseCorrectionSendsBackspaceThenUnicodeKeysyms() {
        val (vm, _) = connected()
        vm.takeRemoteControl()
        vm.sendRemoteText(RemoteInput.TextEdit(1, "好"))
        waitUntil("text not sent") { ops().size == 4 }
        val keys = ops().map { it.p("keysym")!!.int to it.p("down")!!.content.toBoolean() }
        assertEquals(
            listOf(RemoteInput.KEY_BACKSPACE to true, RemoteInput.KEY_BACKSPACE to false, 0x01000000 + 0x597D to true, 0x01000000 + 0x597D to false),
            keys,
        )
    }

    @Test
    fun ctrlLatchWrapsOnlyTheNextKeyAndResets() {
        val (vm, _) = connected()
        vm.takeRemoteControl()
        vm.sendRemoteKey(RemoteInput.KEY_CTRL_L)
        assertTrue(vm.state.value.remote.modifiers.ctrl)
        vm.sendRemoteText(RemoteInput.TextEdit(0, "cv"))
        waitUntil("keys not sent") { ops().size == 6 }
        val keys = ops().map { it.p("keysym")!!.int to it.p("down")!!.content.toBoolean() }
        assertEquals(
            listOf(RemoteInput.KEY_CTRL_L to true, 0x63 to true, 0x63 to false, RemoteInput.KEY_CTRL_L to false, 0x76 to true, 0x76 to false),
            keys,
        )
        assertTrue(!vm.state.value.remote.modifiers.any)
    }

    @Test
    fun releasingControlMidDragReleasesButtonAndHeldKeys() {
        val (vm, _) = connected()
        vm.takeControlWithPointer()
        vm.sendRemoteButtons(RemoteInput.BUTTON_LEFT)
        vm.sendRemotePointerRelative(3, 4)
        vm.sendRemoteKeyEvent(RemoteInput.KEY_SHIFT_L, true)
        waitUntil("drag not sent") { ops().size == 3 }
        // The relative move keeps the held button and reports the host pointer position.
        assertEquals(RemoteInput.BUTTON_LEFT, ops()[1].p("buttons")!!.int)
        waitUntil("pointer not reported") { vm.remotePointer.value != null }
        vm.releaseRemoteControl()
        waitUntil("release not sent") { ops().size == 5 }
        assertEquals(0, ops()[3].p("buttons")!!.int)
        assertEquals(RemoteInput.KEY_SHIFT_L, ops()[4].p("keysym")!!.int)
        assertEquals("false", ops()[4].p("down")!!.content)
        assertEquals(InputOwnership.VIEW_ONLY, vm.state.value.remote.ownership)
        // Nothing more after control is gone.
        vm.sendRemotePointerRelative(1, 1)
        Thread.sleep(50)
        assertEquals(5, ops().size)
    }

    @Test
    fun releasingControlWithQueuedKeyAndMouseUpsDoesNotLeaveInputHeld() {
        val (vm, _) = connected()
        val keyDown = CountDownLatch(1)
        val reply = CountDownLatch(1)
        beforeReply = { op ->
            if (op.p("down")?.content == "true") {
                keyDown.countDown()
                check(reply.await(5, TimeUnit.SECONDS))
            }
        }
        vm.takeControlWithPointer()
        vm.sendRemoteButtons(RemoteInput.BUTTON_LEFT)
        vm.sendRemoteKeyEvent(RemoteInput.KEY_SHIFT_L, true)
        try {
            assertTrue(keyDown.await(4, TimeUnit.SECONDS))
            // The user lifts both before the host acknowledges Shift, then leaves control.
            vm.sendRemotePointerRelative(40, 20)
            vm.sendRemoteButtons(0)
            vm.sendRemoteKeyEvent(RemoteInput.KEY_SHIFT_L, false)
            vm.releaseRemoteControl()
        } finally {
            reply.countDown()
        }
        waitUntil("queued mouse and key releases never reached host") { ops().size >= 4 }
        assertEquals(0, ops()[2].p("buttons")!!.int)
        assertEquals(RemoteInput.KEY_SHIFT_L, ops()[3].p("keysym")!!.int)
        assertEquals("false", ops()[3].p("down")!!.content)
    }

    @Test
    fun backgroundReleasesHeldButtonAndRequiresContinueControl() {
        val (vm, _) = connected()
        vm.takeControlWithPointer()
        vm.sendRemoteButtons(RemoteInput.BUTTON_LEFT)
        waitUntil("press not sent") { ops().size == 1 }
        vm.onAppBackground()
        waitUntil("release not sent") { ops().size == 2 }
        assertEquals(0, ops()[1].p("buttons")!!.int)
        assertTrue(vm.state.value.remote.controlReconfirmRequired)
        assertEquals(InputOwnership.VIEW_ONLY, vm.state.value.remote.ownership)
    }

    @Test
    fun scrollSendsWheelPressReleasePairs() {
        val (vm, _) = connected()
        vm.takeControlWithPointer()
        vm.sendRemoteScroll(RemoteInput.WHEEL_DOWN, 2)
        waitUntil("scroll not sent") { ops().size == 4 }
        assertEquals(listOf(RemoteInput.WHEEL_DOWN, 0, RemoteInput.WHEEL_DOWN, 0), ops().map { it.p("buttons")!!.int })
    }
}
