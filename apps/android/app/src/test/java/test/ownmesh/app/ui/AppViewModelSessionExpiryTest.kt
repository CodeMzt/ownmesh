// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.graphics.Bitmap
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import test.ownmesh.app.RemoteOnlyContainer
import test.ownmesh.app.data.secure.DesktopPasswordStore
import test.ownmesh.app.data.secure.FileCipher
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.InventoryTrustState
import test.ownmesh.app.domain.Problem
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RemoteError
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TransportError
import test.ownmesh.app.domain.TrustedTarget
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteEngine
import test.ownmesh.app.nativebridge.RemoteFrameSinkLike
import test.ownmesh.app.nativebridge.RemoteOpenResult
import test.ownmesh.app.nativebridge.RemoteProtocol
import test.ownmesh.app.nativebridge.RemoteSessionHandle
import java.io.File
import java.time.Instant
import java.util.Collections
import java.util.concurrent.atomic.AtomicReference

/**
 * Reviewer Finding #2: client-side hard expiry deadline = min(inventory.expires, target.certificateNotAfter),
 * automatic cutoff even when control-plane refreshes fail, and shorten-only semantics on subsequent refreshes.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModelSessionExpiryTest {
    @get:Rule val temp = TemporaryFolder()

    @Before fun setUp() { Dispatchers.setMain(Dispatchers.Unconfined) }
    @After fun tearDown() { Dispatchers.resetMain() }

    private fun dummyBitmap(): Bitmap {
        val ctor = Bitmap::class.java.getDeclaredConstructor()
        ctor.isAccessible = true
        return ctor.newInstance()
    }

    private class FakeSink(private val bitmap: Bitmap) : RemoteFrameSinkLike {
        private val flow = MutableStateFlow<FrameSnapshot?>(null)
        override val snapshot: StateFlow<FrameSnapshot?> = flow
        @Volatile var closed = false
        override fun onFrameEvent() { flow.value = FrameSnapshot(1L, 64, 48, bitmap) }
        override fun close() { closed = true }
    }

    private class RecordingHandle(
        override val sessionId: Long,
        private val onCall: (String) -> RemoteCallResult,
    ) : RemoteSessionHandle {
        @Volatile var closed = false
        @Volatile var listener: ((Long, String) -> Unit)? = null
        @Volatile var unregisteredBeforeClose = false
        val ops: MutableList<String> = Collections.synchronizedList(mutableListOf())
        override fun call(requestJson: String): RemoteCallResult {
            ops.add(Json.parseToJsonElement(requestJson).jsonObject["op"]!!.jsonPrimitive.content)
            return onCall(requestJson)
        }
        override fun callWithFd(pfd: ParcelFileDescriptor, requestJson: String): RemoteCallResult {
            ops.add(Json.parseToJsonElement(requestJson).jsonObject["op"]!!.jsonPrimitive.content)
            return onCall(requestJson)
        }
        override fun setEventListener(listener: ((Long, String) -> Unit)?): RemoteCallResult {
            if (listener == null && !closed) unregisteredBeforeClose = true
            this.listener = listener
            return RemoteCallResult.Ok(buildJsonObject { }, "{\"ok\":true,\"v\":1}")
        }
        fun emit(json: String) { listener?.invoke(sessionId, json) }
        override fun close() { closed = true; listener = null }
    }

    private class RecordingEngine(
        private val onCall: (String) -> RemoteCallResult,
    ) : RemoteEngine {
        override val id: String = "recording-expiry"
        override val sshBound: Boolean = true
        override fun isAvailable(): Boolean = true
        override fun version(): String = "recording/1"
        val handles: MutableList<RecordingHandle> = Collections.synchronizedList(mutableListOf())
        override fun open(requestJson: String): RemoteOpenResult {
            val h = RecordingHandle(handles.size + 1L, onCall)
            handles.add(h)
            return RemoteOpenResult.Opened(h)
        }
    }

    private fun engine(): RecordingEngine = RecordingEngine { req ->
        val op = Json.parseToJsonElement(req).jsonObject["op"]!!.jsonPrimitive.content
        val result: JsonObject = when (op) {
            RemoteProtocol.OP_RFB_PREPARE -> buildJsonObject { put("prepared", true) }
            RemoteProtocol.OP_FILES_LIST -> buildJsonObject {
                put("path", "")
                put("entries", buildJsonArray {
                    addJsonObject {
                        put("name", "notes.txt")
                        put("kind", "file")
                        put("size", 14L)
                    }
                })
            }
            else -> buildJsonObject { put("ok", true) }
        }
        RemoteCallResult.Ok(result, "{\"ok\":true,\"v\":1}")
    }

    private fun inventoryState(
        inventoryExpires: Instant,
        certNotAfter: Instant,
        targetId: String = "t-office",
        sequence: Long = 1L,
    ): InventoryTrustState {
        val target = TrustedTarget(
            targetId = targetId,
            name = "Office PC",
            addresses = listOf("100.64.0.10"),
            transport = "linux-ssh",
            sshHostFingerprint = "SHA256:fixture",
            certificateRevision = 1L,
            certificateId = "c".repeat(32),
            certificateNotBefore = inventoryExpires.minusSeconds(3600),
            certificateNotAfter = certNotAfter,
            certificateKid = "k1",
            grant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.WRITE, clipboard = true),
        )
        return InventoryTrustState(
            subjectDeviceId = "dev-phone",
            highestSequence = sequence,
            highestRevision = 1L,
            expires = inventoryExpires,
            targets = mapOf(targetId to target),
        )
    }

    private fun waitUntil(message: String, timeoutMs: Long = 4_000, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            Thread.sleep(10)
        }
        throw AssertionError(message)
    }

    @Test
    fun remoteSessionRecordsMinOfInventoryExpiresAndCertificateNotAfter() {
        val now = Instant.now()
        val eng1 = engine()
        val vm1 = OwnMeshViewModel(Application(), eng1, fixtureTransport = true, frameSinkFactory = { FakeSink(dummyBitmap()) }, clock = { now })
        val invEarlier = now.plusSeconds(30)
        val certLater = now.plusSeconds(120)
        vm1.seedInventoryForTest(inventoryState(invEarlier, certLater), verifiedAt = now)
        vm1.openRemoteFor("t-office")
        waitUntil("remote did not open") { vm1.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        assertEquals(invEarlier, vm1.activeRemoteDeadline)
        vm1.endRemote()

        val eng2 = engine()
        val vm2 = OwnMeshViewModel(Application(), eng2, fixtureTransport = true, frameSinkFactory = { FakeSink(dummyBitmap()) }, clock = { now })
        val invLater = now.plusSeconds(120)
        val certEarlier = now.plusSeconds(45)
        vm2.seedInventoryForTest(inventoryState(invLater, certEarlier), verifiedAt = now)
        vm2.openRemoteFor("t-office")
        waitUntil("remote did not open (cert earlier)") { vm2.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        assertEquals(certEarlier, vm2.activeRemoteDeadline)
        vm2.endRemote()
    }

    @Test
    fun remoteSessionCutsOffAutomaticallyWhenDeadlineElapsesWithoutRefresh() {
        val eng = engine()
        val sink = FakeSink(dummyBitmap())
        val vm = OwnMeshViewModel(Application(), eng, fixtureTransport = true, frameSinkFactory = { sink })
        val now = Instant.now()
        val deadline = now.plusMillis(180)
        vm.seedInventoryForTest(inventoryState(inventoryExpires = deadline, certNotAfter = now.plusSeconds(60)), verifiedAt = now)
        vm.openRemoteFor("t-office")
        waitUntil("remote did not reach WAITING_DESKTOP") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        eng.handles.single().emit("""{"event":"first_frame","sequence":1,"width":64,"height":48}""")
        waitUntil("remote did not connect with frame") {
            vm.state.value.remote.stage == RemoteStage.CONNECTED && vm.remoteFrame.value != null
        }
        vm.takeRemoteControl()
        assertEquals(InputOwnership.CONTROLLING, vm.state.value.remote.ownership)

        // Control plane stays unreachable (no inventory refresh); timer must still cut off cleanly.
        waitUntil("remote session did not cut off at hard deadline") {
            vm.state.value.remote.stage == RemoteStage.ENDED && eng.handles.single().closed
        }
        assertEquals(RemoteError.LEASE_EXPIRED, vm.state.value.remote.error)
        assertEquals(RemoteError.LEASE_EXPIRED.noticeKey, vm.state.value.remoteNoticeKey)
        assertEquals(InputOwnership.VIEW_ONLY, vm.state.value.remote.ownership)
        assertNull(vm.remoteFrame.value)
        assertTrue(sink.closed)
        assertNull(vm.activeRemoteDeadline)
    }

    @Test
    fun filesSessionCutsOffAutomaticallyWhenDeadlineElapsesWithoutRefresh() {
        val eng = engine()
        val vm = OwnMeshViewModel(Application(), eng, fixtureTransport = true)
        val now = Instant.now()
        val deadline = now.plusMillis(180)
        vm.seedInventoryForTest(inventoryState(inventoryExpires = now.plusSeconds(60), certNotAfter = deadline), verifiedAt = now)
        vm.openFilesFor("t-office")
        waitUntil("files browse did not complete") {
            !vm.state.value.files.browsing && vm.state.value.files.entries.size == 1
        }
        assertEquals(deadline, vm.activeFilesDeadline)
        assertFalse(eng.handles.single().closed)

        waitUntil("files session did not cut off at hard deadline") {
            eng.handles.single().closed && vm.state.value.files.entries.isEmpty()
        }
        assertEquals(RemoteError.LEASE_EXPIRED.noticeKey, vm.state.value.files.browseErrorKey)
        assertEquals(RemoteError.LEASE_EXPIRED.noticeKey, vm.state.value.files.noticeKey)
        assertNull(vm.activeFilesDeadline)
    }

    // Record decrypt calls without writing even the synthetic password to disk.
    private fun passwordStore(dir: File, onRead: () -> Unit) =
        DesktopPasswordStore(dir, { ByteArray(65) { 4 } }) {
            object : FileCipher {
                override fun encrypt(plaintext: ByteArray) = byteArrayOf(1)
                override fun decrypt(ciphertext: ByteArray): ByteArray {
                    onRead()
                    return "fixture".encodeToByteArray()
                }
            }
        }

    @Test
    fun rememberedPasswordNeedsVerifiedHandleAndExplicitConsentAndNeverLoops() {
        val dir = temp.newFolder()
        var reads = 0
        val store = passwordStore(dir) { reads++ }
        val rejected = AtomicReference<String?>(null)
        val eng = RecordingEngine { raw ->
            val request = Json.parseToJsonElement(raw).jsonObject
            val preparing = request["op"]!!.jsonPrimitive.content == RemoteProtocol.OP_RFB_PREPARE
            val params = request["params"]!!.jsonObject
            assertTrue(if (preparing) "desktop_password" !in params else params["desktop_password"]?.jsonPrimitive?.content == "fixture")
            val failure = rejected.get()
            if (failure != null && preparing == (failure == "host_key_mismatch")) RemoteCallResult.Error(failure, "")
            else RemoteCallResult.Ok(buildJsonObject { put("prepared", preparing) }, "")
        }
        val vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) }, desktopPasswords = store)
        val deadline = Instant.now().plusSeconds(120)
        val inventory = inventoryState(deadline, deadline)
        vm.seedInventoryForTest(inventory)
        fun awaitPrompt() = waitUntil("password prompt") { vm.state.value.remote.passwordPromptVisible }
        fun awaitOpen() = waitUntil("desktop ready") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        vm.openRemoteFor("t-office")
        awaitPrompt()
        vm.submitRemotePassword("fixture")
        awaitOpen()
        assertTrue(dir.listFiles()!!.isEmpty())
        vm.endRemote()
        vm.openRemoteFor("t-office")
        awaitPrompt()
        rejected.set("vnc_auth_failed")
        vm.submitRemotePassword("fixture", remember = true)
        awaitPrompt()
        assertTrue(dir.listFiles()!!.isEmpty())
        rejected.set(null)
        vm.submitRemotePassword("fixture", remember = true)
        awaitOpen()
        assertTrue(vm.state.value.remote.passwordSaved)
        vm.endRemote()

        rejected.set("host_key_mismatch")
        vm.openRemoteFor("t-office")
        waitUntil("host mismatch") { vm.state.value.remote.error == RemoteError.HOST_UNVERIFIED }
        assertEquals(0, reads)
        assertTrue(eng.handles.last().closed)
        rejected.set(null)
        // Recreating the route cannot implicitly retry a failed session.
        vm.openRemoteFor("t-office")
        assertEquals(RemoteStage.FAILED, vm.state.value.remote.stage)
        vm.connectRemote("t-office")
        awaitOpen()
        assertEquals(listOf("rfb.prepare", "rfb.open"), eng.handles.last().ops)
        assertEquals(1, reads)
        eng.handles.last().emit("""{"event":"closed","code":"io_error"}""")
        awaitPrompt()
        assertTrue(vm.state.value.remote.passwordSaved)
        assertEquals(1, reads)

        rejected.set("vnc_auth_failed")
        vm.submitRemotePassword("")
        awaitPrompt()
        assertEquals(2, reads)
        assertFalse(vm.state.value.remote.passwordSaved)
        assertTrue(eng.handles.last().closed)
        assertEquals(deadline, vm.activeRemoteDeadline)
        waitUntil("deleted refused password") { dir.listFiles()!!.isEmpty() }

        rejected.set(null)
        vm.submitRemotePassword("fixture", remember = true)
        awaitOpen()
        vm.forgetDesktopPassword()
        waitUntil("user forget") { !vm.state.value.remote.passwordSaved && dir.listFiles()!!.isEmpty() }
        vm.endRemote()
        vm.openRemoteFor("t-office")
        awaitPrompt()
        vm.submitRemotePassword("fixture", remember = true)
        awaitOpen()
        vm.applyVerifiedInventory(inventory.copy(targets = emptyMap(), revokedTargetIds = setOf("t-office")))
        waitUntil("revocation") { dir.listFiles()!!.isEmpty() }
        assertTrue(eng.handles.last().closed)
        vm.endRemote()
    }

    @Test
    fun savedDesktopRecoversOnlyOnceViewOnlyAndRevocationCancelsPendingRecovery() {
        val main = UnconfinedTestDispatcher()
        Dispatchers.setMain(main)
        val eng = engine()
        var reads = 0
        val store = passwordStore(temp.newFolder()) {
            assertEquals(listOf("rfb.prepare"), eng.handles.last().ops)
            reads++
        }
        val vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) }, desktopPasswords = store)
        val deadline = Instant.now().plusSeconds(90)
        vm.seedInventoryForTest(inventoryState(deadline, deadline))
        vm.openRemoteFor("t-office")
        waitUntil("password prompt") { vm.state.value.remote.passwordPromptVisible }
        vm.submitRemotePassword("fixture", remember = true)
        waitUntil("first open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        val original = eng.handles.single()
        original.emit("""{"event":"first_frame"}""")
        vm.takeRemoteControl()
        assertTrue(vm.state.value.remote.isControlling)
        original.emit("""{"event":"error","code":"transport_lost"}""")
        assertTrue(original.closed)
        assertNull(vm.remoteFrame.value)
        assertEquals(RemoteStage.RECONNECTING, vm.state.value.remote.stage)
        assertFalse(vm.state.value.remote.isControlling)
        assertEquals(0, reads)
        val later = deadline.plusSeconds(90)
        val refreshed = inventoryState(later, later, sequence = 2)
        vm.applyVerifiedInventory(refreshed)
        vm.openRemoteFor("t-office") // rotation while backing off
        main.scheduler.advanceTimeBy(1_001)
        waitUntil("one recovery") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        assertEquals(2, eng.handles.size)
        val restored = eng.handles.last()
        assertEquals(listOf("rfb.prepare", "rfb.open"), restored.ops)
        assertEquals(1, reads)
        assertEquals(deadline, vm.activeRemoteDeadline)
        restored.emit("""{"event":"first_frame"}""")
        assertEquals(RemoteStage.CONNECTED, vm.state.value.remote.stage)
        assertFalse(vm.state.value.remote.isControlling)
        assertTrue(vm.state.value.remote.controlReconfirmRequired)
        restored.emit("""{"event":"closed","code":"io_error"}""")
        main.scheduler.advanceTimeBy(2_000)
        assertTrue(vm.state.value.remote.passwordPromptVisible)
        assertEquals(2, eng.handles.size)
        assertEquals(1, reads)

        vm.submitRemotePassword("")
        waitUntil("manual retry") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        eng.handles.last().emit("""{"event":"first_frame"}""")
        eng.handles.last().emit("""{"event":"closed","code":"io_error"}""")
        assertEquals(RemoteStage.RECONNECTING, vm.state.value.remote.stage)
        vm.applyVerifiedInventory(refreshed.copy(targets = emptyMap(), revokedTargetIds = setOf("t-office")))
        main.scheduler.advanceTimeBy(2_000)
        assertEquals(RemoteStage.ENDED, vm.state.value.remote.stage)
        assertFalse(vm.state.value.remote.passwordPromptVisible)
        assertEquals(3, eng.handles.size)
        assertEquals(2, reads)
        vm.endRemote()
    }

    @Test
    fun interruptedDesktopClearsCaptureAndWaitsForExplicitPasswordWithoutExtendingTheLease() {
        val eng = engine()
        val vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) })
        val now = Instant.now()
        val deadline = now.plusSeconds(30)
        vm.seedInventoryForTest(inventoryState(deadline, now.plusSeconds(90)))
        vm.openRemoteFor("t-office")
        vm.submitRemotePassword("test-only")
        waitUntil("remote open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        val first = eng.handles.single()
        first.emit("""{"event":"first_frame"}""")
        vm.takeRemoteControl()
        assertTrue(vm.state.value.remote.isControlling)
        val lateCallback = first.listener!!
        first.emit("""{"event":"error","code":"transport_lost"}""")
        assertTrue(first.closed)
        assertNull(vm.remoteFrame.value)
        assertFalse(vm.state.value.remote.isControlling)
        assertTrue(vm.state.value.remote.passwordPromptVisible)
        assertEquals(1, eng.handles.size)
        vm.applyVerifiedInventory(inventoryState(now.plusSeconds(90), now.plusSeconds(90), sequence = 2L))
        vm.submitRemotePassword("new-input")
        waitUntil("second remote open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        lateCallback(first.sessionId, """{"event":"closed","code":"transport_lost"}""")
        eng.handles.last().emit("""{"event":"first_frame"}""")
        assertEquals(RemoteStage.CONNECTED, vm.state.value.remote.stage)
        assertEquals(deadline, vm.activeRemoteDeadline)
        assertFalse(vm.state.value.remote.isControlling)
        assertTrue(vm.state.value.remote.controlReconfirmRequired)
        vm.endRemote()
    }

    @Test
    fun interruptedInputImmediatelyClosesTheSessionEvenWithoutAReaderEvent() {
        val eng = RecordingEngine { raw ->
            val op = Json.parseToJsonElement(raw).jsonObject["op"]!!.jsonPrimitive.content
            if (op == "rfb.key") RemoteCallResult.Error("io_error", "")
            else RemoteCallResult.Ok(buildJsonObject { put("prepared", true) }, "")
        }
        val vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) })
        val limit = Instant.now().plusSeconds(90)
        vm.seedInventoryForTest(inventoryState(limit, limit))
        vm.openRemoteFor("t-office")
        vm.submitRemotePassword("test-only")
        waitUntil("desktop ready") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        val handle = eng.handles.single()
        handle.emit("""{"event":"first_frame"}""")
        vm.takeRemoteControl()
        vm.sendRemoteKey('x'.code)
        waitUntil("failed write must stop the session") { vm.state.value.remote.passwordPromptVisible }
        assertEquals(listOf("rfb.prepare", "rfb.open", "rfb.key"), handle.ops)
        assertTrue(handle.closed)
        assertNull(vm.remoteFrame.value)
        assertFalse(vm.state.value.remote.isControlling)
        vm.endRemote()
    }

    @Test
    fun cancelledPrepareClosesDirectlyAndNeverSubmitsPassword() {
        lateinit var vm: OwnMeshViewModel
        val eng = RecordingEngine {
            vm.onAppBackground()
            RemoteCallResult.Ok(buildJsonObject { put("prepared", true) }, "")
        }
        vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) })
        val limit = Instant.now().plusSeconds(90)
        vm.seedInventoryForTest(inventoryState(limit, limit))
        vm.openRemoteFor("t-office")
        vm.submitRemotePassword("test-only")
        waitUntil("cannot authenticate after backgrounding") { vm.state.value.remote.stage == RemoteStage.FAILED }
        val handle = eng.handles.single()
        assertEquals(listOf("rfb.prepare"), handle.ops)
        assertTrue(handle.closed)
        // JNI deregistration waits behind the current operation. Native close itself
        // triggers cancellation first and releases the listener on completion.
        assertFalse(handle.unregisteredBeforeClose)
        vm.endRemote()
    }

    @Test
    fun slowScreenCanConnectFromALaterFrameAndStayIdle() {
        val main = UnconfinedTestDispatcher()
        Dispatchers.setMain(main)
        val eng = engine()
        val vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) })
        val limit = Instant.now().plusSeconds(90)
        vm.seedInventoryForTest(inventoryState(limit, limit))
        vm.openRemoteFor("t-office")
        vm.submitRemotePassword("test-only")
        waitUntil("remote open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        main.scheduler.advanceTimeBy(28_000)
        assertEquals(RemoteStage.WAITING_DESKTOP, vm.state.value.remote.stage)
        val handle = eng.handles.single()
        handle.emit("""{"event":"frame"}""")
        main.scheduler.advanceTimeBy(40_000)
        assertEquals(RemoteStage.CONNECTED, vm.state.value.remote.stage)
        assertFalse(handle.closed)
        assertEquals(listOf("rfb.prepare", "rfb.open"), handle.ops)
        vm.endRemote()
    }

    @Test
    fun missingFirstScreenUpdateEndsTheWaitWithoutReplayingTheOpen() {
        val main = UnconfinedTestDispatcher()
        Dispatchers.setMain(main)
        val eng = engine()
        val vm = OwnMeshViewModel(Application(), eng, frameSinkFactory = { FakeSink(dummyBitmap()) })
        val limit = Instant.now().plusSeconds(90)
        vm.seedInventoryForTest(inventoryState(limit, limit))
        vm.openRemoteFor("t-office")
        vm.submitRemotePassword("test-only")
        waitUntil("remote open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        waitUntil("first frame deadline") {
            main.scheduler.advanceTimeBy(35_001)
            vm.state.value.remote.passwordPromptVisible
        }
        assertEquals("first_frame_timeout", vm.state.value.remote.errorCode)
        assertTrue(eng.handles.single().closed)
        assertEquals(listOf("rfb.prepare", "rfb.open"), eng.handles.single().ops)
        vm.endRemote()
    }

    @Test
    fun inventoryRefreshShortensOnlyAndNeverExtendsActiveSessionDeadlines() {
        val eng = engine()
        val timer = StandardTestDispatcher()
        val now = Instant.parse("2026-12-25T12:00:00Z")
        val vm = OwnMeshViewModel(
            Application(), RemoteOnlyContainer(eng), startBackground = false, fixtureTransport = true,
            frameSinkFactory = { FakeSink(dummyBitmap()) },
            clock = { now.plusMillis(timer.scheduler.currentTime) }, expiryDispatcher = timer,
        )
        val initialDeadline = now.plusSeconds(30)
        vm.seedInventoryForTest(inventoryState(inventoryExpires = initialDeadline, certNotAfter = now.plusSeconds(60)), verifiedAt = now)

        vm.openRemoteFor("t-office")
        waitUntil("remote did not open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        vm.openFilesFor("t-office")
        waitUntil("files did not list") { !vm.state.value.files.browsing && vm.state.value.files.entries.size == 1 }
        assertEquals(initialDeadline, vm.activeRemoteDeadline)
        assertEquals(initialDeadline, vm.activeFilesDeadline)

        // Refresh with a LATER expiry must NEVER extend active sessions.
        val later = now.plusSeconds(180)
        vm.applyVerifiedInventory(inventoryState(inventoryExpires = later, certNotAfter = later, sequence = 2L), now = now)
        assertFalse("A cached grant is not a clock sample", vm.state.value.clockSkewHint)
        assertEquals(initialDeadline, vm.activeRemoteDeadline)
        assertEquals(initialDeadline, vm.activeFilesDeadline)

        // Refresh with a SHORTER expiry must shorten both active sessions.
        val shorter = now.plusSeconds(10)
        vm.applyVerifiedInventory(inventoryState(inventoryExpires = shorter, certNotAfter = later, sequence = 3L), now = now)
        assertEquals(shorter, vm.activeRemoteDeadline)
        assertEquals(shorter, vm.activeFilesDeadline)

        // Another refresh with a longer expiry still cannot extend past the shortened deadline.
        vm.applyVerifiedInventory(inventoryState(inventoryExpires = later, certNotAfter = later, sequence = 4L), now = now)
        assertEquals(shorter, vm.activeRemoteDeadline)
        assertEquals(shorter, vm.activeFilesDeadline)

        // A millisecond wakeup can land just before the actual deadline. Both timers must keep waiting.
        val imminent = now.plusMillis(120).plusNanos(500_000)
        vm.applyVerifiedInventory(inventoryState(inventoryExpires = imminent, certNotAfter = later, sequence = 5L), now = now)
        assertEquals(imminent, vm.activeRemoteDeadline)
        assertEquals(imminent, vm.activeFilesDeadline)
        timer.scheduler.advanceTimeBy(120)
        timer.scheduler.runCurrent()
        assertEquals(RemoteStage.WAITING_DESKTOP, vm.state.value.remote.stage)
        assertEquals(1, vm.state.value.files.entries.size)
        assertTrue(eng.handles.none { it.closed })

        timer.scheduler.advanceTimeBy(1)
        timer.scheduler.runCurrent()
        assertEquals(RemoteStage.ENDED, vm.state.value.remote.stage)
        assertTrue(vm.state.value.files.entries.isEmpty())
        assertEquals(2, eng.handles.size)
        assertTrue(eng.handles.all { it.closed })
        assertEquals(RemoteError.LEASE_EXPIRED, vm.state.value.remote.error)
        assertEquals(RemoteError.LEASE_EXPIRED.noticeKey, vm.state.value.files.noticeKey)
    }

    @Test
    fun transientRefreshKeepsLiveSessionsButExplicitDenialClearsBothAndFencesLateFrames() {
        for (denial in listOf(Problem(401, "unauthenticated"), Problem(403, "forbidden"), Problem(503, "restore_quarantined"))) {
            val eng = engine()
            val vm = OwnMeshViewModel(Application(), eng, fixtureTransport = true, frameSinkFactory = { FakeSink(dummyBitmap()) })
            val deadline = Instant.now().plusSeconds(60)
            vm.seedInventoryForTest(inventoryState(deadline, deadline))
            vm.openRemoteFor("t-office")
            waitUntil("remote open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
            val desktop = eng.handles.single()
            val late = desktop.listener!!
            desktop.emit("""{"event":"first_frame"}""")
            vm.takeRemoteControl()
            vm.openFilesFor("t-office")
            waitUntil("files open") { vm.state.value.files.entries.isNotEmpty() }

            vm.handleInventoryFailure(ApiException(transport = TransportError.TIMEOUT))
            vm.handleInventoryFailure(ApiException(problem = Problem(503, "unavailable")))
            assertTrue(vm.state.value.remote.isControlling)
            assertEquals(1, vm.state.value.files.entries.size)
            assertEquals(deadline, vm.activeRemoteDeadline)
            assertEquals(deadline, vm.activeFilesDeadline)
            assertTrue(eng.handles.none { it.closed })

            vm.handleInventoryFailure(ApiException(problem = denial))
            late(desktop.sessionId, """{"event":"first_frame"}""")
            assertTrue(eng.handles.all { it.closed })
            assertNull(vm.remoteFrame.value)
            assertEquals(RemoteStage.IDLE, vm.state.value.remote.stage)
            assertTrue(vm.state.value.files.entries.isEmpty())
            assertTrue(vm.state.value.remoteTargets.isEmpty())
            assertNull(vm.state.value.inventoryVerifiedAt)
            assertEquals(1L, vm.state.value.inventory.highestSequence)
            assertEquals(denial.code == "restore_quarantined", vm.state.value.restoreQuarantined)
        }
    }

    @Test
    fun foregroundEnforcesElapsedDeadlineAfterClockStep() {
        val nowRef = AtomicReference(Instant.parse("2026-12-25T12:00:00Z"))
        val eng = engine()
        val vm = OwnMeshViewModel(Application(), eng, fixtureTransport = true, frameSinkFactory = { FakeSink(dummyBitmap()) }, clock = { nowRef.get() })
        val start = nowRef.get()
        val deadline = start.plusSeconds(60)
        vm.seedInventoryForTest(inventoryState(inventoryExpires = deadline, certNotAfter = start.plusSeconds(120)), verifiedAt = start)

        vm.openRemoteFor("t-office")
        waitUntil("remote did not open") { vm.state.value.remote.stage == RemoteStage.WAITING_DESKTOP }
        vm.openFilesFor("t-office")
        waitUntil("files did not list") { !vm.state.value.files.browsing && vm.state.value.files.entries.size == 1 }

        // Simulate device sleep past the deadline; foregrounding must cut off immediately.
        vm.onAppBackground()
        nowRef.set(deadline.plusSeconds(1))
        vm.onAppForeground()

        assertEquals(RemoteStage.ENDED, vm.state.value.remote.stage)
        assertEquals(RemoteError.LEASE_EXPIRED, vm.state.value.remote.error)
        assertTrue(vm.state.value.files.entries.isEmpty())
        assertEquals(RemoteError.LEASE_EXPIRED.noticeKey, vm.state.value.files.noticeKey)
        assertTrue(eng.handles.all { it.closed })
    }

    @Test
    fun staleFilesTimerDoesNotCloseReplacedFilesSession() {
        val eng = engine()
        val vm = OwnMeshViewModel(Application(), eng, fixtureTransport = true)
        val now = Instant.now()
        val oldDeadline = now.plusMillis(160)
        val newDeadline = now.plusSeconds(60)

        val t1 = TrustedTarget(
            targetId = "t-old",
            name = "Old PC",
            addresses = listOf("100.64.0.10"),
            transport = "linux-ssh",
            sshHostFingerprint = "SHA256:fixture",
            certificateRevision = 1L,
            certificateId = "a".repeat(32),
            certificateNotBefore = now.minusSeconds(3600),
            certificateNotAfter = oldDeadline,
            certificateKid = "k1",
            grant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.WRITE, clipboard = true),
        )
        val t2 = TrustedTarget(
            targetId = "t-new",
            name = "New PC",
            addresses = listOf("100.64.0.11"),
            transport = "linux-ssh",
            sshHostFingerprint = "SHA256:fixture",
            certificateRevision = 1L,
            certificateId = "b".repeat(32),
            certificateNotBefore = now.minusSeconds(3600),
            certificateNotAfter = newDeadline,
            certificateKid = "k1",
            grant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.WRITE, clipboard = true),
        )
        vm.seedInventoryForTest(
            InventoryTrustState(
                subjectDeviceId = "dev-phone",
                highestSequence = 1L,
                highestRevision = 1L,
                expires = newDeadline,
                targets = mapOf(t1.targetId to t1, t2.targetId to t2),
            ),
            verifiedAt = now,
        )

        // Open first files session with an imminent deadline.
        vm.openFilesFor("t-old")
        waitUntil("old files session did not complete initial browse") {
            !vm.state.value.files.browsing && vm.state.value.files.entries.size == 1 && eng.handles.size == 1
        }
        val oldToken = vm.activeFilesToken
        assertEquals(oldDeadline, vm.activeFilesDeadline)

        // Switch to a second files session with a longer deadline before the first timer fires.
        vm.openFilesFor("t-new")
        waitUntil("new files session did not complete initial browse") {
            vm.state.value.files.targetId == "t-new" && !vm.state.value.files.browsing &&
                vm.state.value.files.entries.size == 1 && eng.handles.size == 2
        }
        val newToken = vm.activeFilesToken
        assertTrue("token must advance when files session is replaced", newToken > oldToken)
        assertTrue("old handle must be closed on switch", eng.handles[0].closed)
        assertFalse("new handle must remain open", eng.handles[1].closed)
        assertEquals(newDeadline, vm.activeFilesDeadline)

        // Simulate the narrow Main.immediate race where the old timer's callback lands after replacement.
        vm.expireFilesSession(oldToken)
        // Also ensure a premature callback for the current session cannot close before its deadline elapses.
        vm.expireFilesSession(newToken)
        // Wait past the old deadline to ensure the original coroutine timer cannot close the new session either.
        Thread.sleep(260)

        assertFalse("stale timer must not close the replacement handle", eng.handles[1].closed)
        assertEquals("t-new", vm.state.value.files.targetId)
        assertEquals(1, vm.state.value.files.entries.size)
        assertNull(vm.state.value.files.browseErrorKey)
        assertNull(vm.state.value.files.noticeKey)
        assertEquals(newDeadline, vm.activeFilesDeadline)
    }
}
