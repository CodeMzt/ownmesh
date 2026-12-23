// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.graphics.Bitmap
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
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
import test.ownmesh.app.domain.TransferDirection
import test.ownmesh.app.domain.TransferError
import test.ownmesh.app.domain.TransferItem
import test.ownmesh.app.domain.TransferState
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteEngine
import test.ownmesh.app.nativebridge.RemoteFrameSinkLike
import test.ownmesh.app.nativebridge.RemoteOpenResult
import test.ownmesh.app.nativebridge.RemoteProtocol
import test.ownmesh.app.nativebridge.RemoteSessionHandle
import java.util.Collections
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

    private fun filesBinding(id: String = "fixture-target-01", name: String = "Fixture Target") = TargetBinding(
        targetId = id,
        name = name,
        addresses = listOf("100.64.0.10"),
        transport = "linux-ssh",
        sshHostFingerprint = "SHA256:fixture",
        certificateRevision = 1L,
        certificateId = "c".repeat(32),
        grant = AccessGrant(RemoteAccess.VIEW, FilesAccess.WRITE, clipboard = false),
    )

    private fun dummyPfd(): ParcelFileDescriptor = ParcelFileDescriptor(null)

    private class RecordingSessionHandle(
        override val sessionId: Long,
        private val onCall: (String) -> RemoteCallResult,
        private val onCallWithFd: (ParcelFileDescriptor, String) -> RemoteCallResult,
    ) : RemoteSessionHandle {
        @Volatile var closed = false
        val callOps: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val fdOps: MutableList<String> = Collections.synchronizedList(mutableListOf())
        override fun call(requestJson: String): RemoteCallResult {
            val op = Json.parseToJsonElement(requestJson).jsonObject["op"]!!.jsonPrimitive.content
            callOps.add(op)
            return onCall(requestJson)
        }
        override fun callWithFd(pfd: ParcelFileDescriptor, requestJson: String): RemoteCallResult {
            val op = Json.parseToJsonElement(requestJson).jsonObject["op"]!!.jsonPrimitive.content
            fdOps.add(op)
            return onCallWithFd(pfd, requestJson)
        }
        override fun setEventListener(listener: ((Long, String) -> Unit)?): RemoteCallResult =
            RemoteCallResult.Ok(buildJsonObject { }, "{\"ok\":true,\"v\":1}")
        override fun close() { closed = true }
    }

    private class RecordingEngine(
        private val callHandler: (String) -> RemoteCallResult,
        private val fdHandler: (ParcelFileDescriptor, String) -> RemoteCallResult = { _, req -> callHandler(req) },
    ) : RemoteEngine {
        override val id: String = "recording"
        override fun isAvailable(): Boolean = true
        override fun version(): String = "recording/1"
        val openRequests: MutableList<String> = Collections.synchronizedList(mutableListOf())
        val sessions: MutableList<RecordingSessionHandle> = Collections.synchronizedList(mutableListOf())
        override fun open(requestJson: String): RemoteOpenResult {
            openRequests.add(requestJson)
            val handle = RecordingSessionHandle(sessions.size + 1L, callHandler, fdHandler)
            sessions.add(handle)
            return RemoteOpenResult.Opened(handle)
        }
    }

    private fun okEnvelope(result: JsonObject) = RemoteCallResult.Ok(result, "{\"ok\":true,\"code\":\"\",\"result\":$result,\"v\":1}")

    @Test
    fun realTargetFilesBrowseAndTransferFailAsNotConfiguredWithoutOpeningSession() {
        val openCalls = AtomicInteger()
        val engine = fakeEngine(openCalls)
        val vm = OwnMeshViewModel(application = Application(), remoteEngine = engine, fixtureTransport = false)
        val target = filesBinding()
        vm.seedFilesTargetForTest(target)
        vm.browseFiles("")
        assertEquals(0, openCalls.get())
        assertFalse(vm.state.value.files.browsing)
        assertEquals(RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY, vm.state.value.files.browseErrorKey)

        vm.enqueueUpload("report.pdf")
        assertEquals(0, openCalls.get())
        val item = vm.state.value.files.queue.single()
        assertEquals(TransferState.FAILED, item.state)
        assertEquals(TransferError.NOT_CONFIGURED, item.error)
        assertEquals(0L, item.bytesTransferred)
        assertEquals(RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY, vm.state.value.files.noticeKey)
    }

    @Test
    fun filesBrowseUsesCanonicalTransportAndReopensOnTargetChange() {
        val engine = RecordingEngine(
            callHandler = { req ->
                val obj = Json.parseToJsonElement(req).jsonObject
                if (obj["op"]!!.jsonPrimitive.content == RemoteProtocol.OP_FILES_LIST) {
                    val path = obj["params"]!!.jsonObject["path"]!!.jsonPrimitive.content
                    okEnvelope(
                        buildJsonObject {
                            put("path", path)
                            put(
                                "entries",
                                buildJsonArray {
                                    addJsonObject {
                                        put("name", "notes.txt")
                                        put("kind", "file")
                                        put("size", 42L)
                                    }
                                },
                            )
                        },
                    )
                } else {
                    RemoteCallResult.Error("op_not_registered", RemoteProtocol.errorKey("op_not_registered"))
                }
            },
        )
        val vm = OwnMeshViewModel(application = Application(), remoteEngine = engine, fixtureTransport = true)
        val t1 = filesBinding("t-1", "Target One")
        val t2 = filesBinding("t-2", "Target Two")
        vm.seedFilesTargetForTest(t1)
        vm.browseFiles("docs")
        waitUntil("files.list did not complete for target 1") {
            !vm.state.value.files.browsing && vm.state.value.files.entries.size == 1
        }
        assertEquals("notes.txt", vm.state.value.files.entries.single().name)
        val firstOpen = Json.parseToJsonElement(engine.openRequests[0]).jsonObject["params"]!!.jsonObject
        assertEquals("tcp", firstOpen["transport"]!!.jsonPrimitive.content)
        assertFalse(engine.openRequests[0].contains("linux-ssh"))
        assertEquals(listOf(RemoteProtocol.OP_FILES_LIST), engine.sessions[0].callOps)

        // Switching target closes the first handle and opens a fresh handle for target 2.
        vm.seedFilesTargetForTest(t2)
        vm.browseFiles("")
        waitUntil("files.list did not reopen handle for target 2") {
            engine.sessions.size == 2 && !vm.state.value.files.browsing
        }
        assertTrue("first handle must close on target change", engine.sessions[0].closed)
        assertFalse(engine.sessions[1].closed)
    }

    @Test
    fun uploadAndDownloadUseCanonicalTransferOpsWithBorrowedFd() {
        val engine = RecordingEngine(
            callHandler = { req ->
                val obj = Json.parseToJsonElement(req).jsonObject
                when (obj["op"]!!.jsonPrimitive.content) {
                    RemoteProtocol.OP_TRANSFER_UPLOAD_BEGIN -> {
                        val p = obj["params"]!!.jsonObject
                        assertEquals("hello.txt", p["dest_name"]!!.jsonPrimitive.content)
                        assertEquals("", p["dest_rel_dir"]!!.jsonPrimitive.content)
                        assertEquals("65536", p["chunk_size"]!!.jsonPrimitive.content)
                        assertTrue(p.containsKey("size"))
                        assertTrue(p.containsKey("source_mtime_ns"))
                        okEnvelope(
                            buildJsonObject {
                                put("transfer_id", "up-1")
                                put("chunk_size", 65536L)
                            },
                        )
                    }
                    RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT -> okEnvelope(
                        buildJsonObject {
                            put("transfer_id", "up-1")
                            put("committed_bytes", 128L)
                            put("sha256", "abc123")
                        },
                    )
                    RemoteProtocol.OP_TRANSFER_DOWNLOAD_BEGIN -> {
                        val p = obj["params"]!!.jsonObject
                        assertEquals("world.txt", p["path"]!!.jsonPrimitive.content)
                        assertEquals("65536", p["chunk_size"]!!.jsonPrimitive.content)
                        okEnvelope(
                            buildJsonObject {
                                put("transfer_id", "dl-1")
                                put("size", 64L)
                                put("chunk_size", 65536L)
                                put("sha256", "def456")
                            },
                        )
                    }
                    RemoteProtocol.OP_TRANSFER_DOWNLOAD_CLOSE -> okEnvelope(buildJsonObject { put("transfer_id", "dl-1"); put("state", "closed") })
                    else -> RemoteCallResult.Error("op_not_registered", RemoteProtocol.errorKey("op_not_registered"))
                }
            },
            fdHandler = { _, req ->
                val obj = Json.parseToJsonElement(req).jsonObject
                when (obj["op"]!!.jsonPrimitive.content) {
                    RemoteProtocol.OP_TRANSFER_UPLOAD_WRITE -> {
                        val p = obj["params"]!!.jsonObject
                        assertEquals("up-1", p["transfer_id"]!!.jsonPrimitive.content)
                        assertEquals("0", p["offset"]!!.jsonPrimitive.content)
                        assertFalse(p.containsKey("chunk_size"))
                        okEnvelope(
                            buildJsonObject {
                                put("transfer_id", "up-1")
                                put("bytes_committed", 128L)
                                put("bytes_written", 128L)
                                put("sha256", "abc123")
                            },
                        )
                    }
                    RemoteProtocol.OP_TRANSFER_DOWNLOAD_READ -> {
                        val p = obj["params"]!!.jsonObject
                        assertEquals("dl-1", p["transfer_id"]!!.jsonPrimitive.content)
                        assertEquals("0", p["offset"]!!.jsonPrimitive.content)
                        assertFalse(p.containsKey("chunk_size"))
                        okEnvelope(
                            buildJsonObject {
                                put("transfer_id", "dl-1")
                                put("offset", 0L)
                                put("next_offset", 64L)
                                put("length", 64L)
                                put("bytes_written", 64L)
                                put("eof", true)
                                put("sha256", "def456")
                            },
                        )
                    }
                    else -> RemoteCallResult.Error("op_not_registered", RemoteProtocol.errorKey("op_not_registered"))
                }
            },
        )
        val vm = OwnMeshViewModel(
            application = Application(),
            remoteEngine = engine,
            fixtureTransport = true,
            transferFdProvider = { dummyPfd() },
        )
        vm.seedFilesTargetForTest(filesBinding())
        vm.enqueueUpload("hello.txt")
        waitUntil("upload did not complete") {
            vm.state.value.files.queue.singleOrNull()?.state == TransferState.COMPLETED
        }
        assertEquals(128L, vm.state.value.files.queue.single().bytesTransferred)

        vm.enqueueDownload("world.txt")
        waitUntil("download did not complete") {
            vm.state.value.files.queue.size == 2 && vm.state.value.files.queue[1].state == TransferState.COMPLETED
        }
        assertEquals(64L, vm.state.value.files.queue[1].bytesTransferred)

        val session = engine.sessions.single()
        assertEquals(
            listOf(
                RemoteProtocol.OP_TRANSFER_UPLOAD_BEGIN,
                RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT,
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_BEGIN,
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_CLOSE,
            ),
            session.callOps,
        )
        assertEquals(
            listOf(
                RemoteProtocol.OP_TRANSFER_UPLOAD_WRITE,
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_READ,
            ),
            session.fdOps,
        )
    }

    @Test
    fun transferPauseResumeCancelReselectAndErrorMappingUseCanonicalOps() {
        val codes = listOf(
            "destination_exists" to TransferError.CONFLICT_DESTINATION_EXISTS,
            "unauthorized_binding" to TransferError.BINDING_MISMATCH,
            "transfer_not_found" to TransferError.HOST_TRANSFER_EXPIRED,
            "prefix_mismatch" to TransferError.PREFIX_MISMATCH,
            "source_changed" to TransferError.SOURCE_CHANGED,
            "digest_mismatch" to TransferError.INTEGRITY,
            "not_configured" to TransferError.NOT_CONFIGURED,
            "native_unavailable" to TransferError.NATIVE_UNAVAILABLE,
        )
        for ((code, expectedError) in codes) {
            val engine = RecordingEngine(
                callHandler = { RemoteCallResult.Error(code, RemoteProtocol.errorKey(code)) },
            )
            val vm = OwnMeshViewModel(application = Application(), remoteEngine = engine, fixtureTransport = true)
            vm.seedFilesTargetForTest(filesBinding())
            vm.enqueueUpload("file.bin")
            waitUntil("transfer did not fail for $code") {
                vm.state.value.files.queue.singleOrNull()?.state == TransferState.FAILED
            }
            assertEquals("mismatch for $code", expectedError, vm.state.value.files.queue.single().error)
        }

        // Exercise pause -> status, cancel -> abort, resume -> resume, reselect -> status -> resume.
        val engine = RecordingEngine(
            callHandler = { req ->
                val op = Json.parseToJsonElement(req).jsonObject["op"]!!.jsonPrimitive.content
                when (op) {
                    RemoteProtocol.OP_TRANSFER_UPLOAD_STATUS -> okEnvelope(
                        buildJsonObject {
                            put("transfer_id", "up-42")
                            put("valid", true)
                            put("binding_hash", "bh-1")
                            put("source_size", 100L)
                            put("source_mtime_ns", 999L)
                            put("prefix_sha256", "pre-1")
                            put("bytes_committed", 50L)
                            put("total_bytes", 100L)
                        },
                    )
                    RemoteProtocol.OP_TRANSFER_UPLOAD_RESUME -> okEnvelope(
                        buildJsonObject {
                            put("transfer_id", "up-42")
                            put("bytes_committed", 50L)
                            put("total_bytes", 100L)
                        },
                    )
                    RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT -> okEnvelope(buildJsonObject { put("committed", true) })
                    RemoteProtocol.OP_TRANSFER_UPLOAD_ABORT -> okEnvelope(buildJsonObject { put("aborted", true) })
                    else -> RemoteCallResult.Error("op_not_registered", RemoteProtocol.errorKey("op_not_registered"))
                }
            },
            fdHandler = { _, _ ->
                okEnvelope(buildJsonObject { put("bytes_committed", 100L); put("total_bytes", 100L); put("eof", true) })
            },
        )
        val vm = OwnMeshViewModel(
            application = Application(),
            remoteEngine = engine,
            fixtureTransport = true,
            transferFdProvider = { dummyPfd() },
        )
        val target = filesBinding()
        vm.seedFilesTargetForTest(target)
        val running = TransferItem(
            id = "t-run",
            direction = TransferDirection.UPLOAD,
            displayName = "resume.bin",
            state = TransferState.RUNNING,
            bytesTotal = 100L,
            bytesTransferred = 50L,
        )
        vm.seedTransferItemForTest(running)
        vm.seedTransferMetaForTest(
            id = "t-run",
            targetId = target.targetId,
            hostTransferId = "up-42",
            bytesTotal = 100L,
            bytesCommitted = 50L,
            prefixSha256 = "pre-1",
            sourceSize = 100L,
            sourceMtimeNs = 999L,
            bindingHash = "bh-1",
        )
        vm.pauseTransfer("t-run")
        waitUntil("pause did not query upload status") {
            engine.sessions.any { it.callOps.contains(RemoteProtocol.OP_TRANSFER_UPLOAD_STATUS) }
        }
        assertEquals(TransferState.PAUSED, vm.state.value.files.queue.single().state)

        vm.markTransferNeedsReselectForTest("t-run")
        assertEquals(TransferState.NEEDS_RESELECT, vm.state.value.files.queue.single().state)
        vm.reselectTransfer("t-run")
        waitUntil("reselect did not resume and complete upload") {
            vm.state.value.files.queue.single().state == TransferState.COMPLETED
        }
        val session = engine.sessions.single()
        assertTrue(session.callOps.contains(RemoteProtocol.OP_TRANSFER_UPLOAD_RESUME))
        assertTrue(session.fdOps.contains(RemoteProtocol.OP_TRANSFER_UPLOAD_WRITE))
        assertTrue(session.callOps.contains(RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT))

        val toCancel = TransferItem(
            id = "t-cancel",
            direction = TransferDirection.UPLOAD,
            displayName = "abort.bin",
            state = TransferState.RUNNING,
            bytesTotal = 100L,
            bytesTransferred = 25L,
        )
        vm.seedTransferItemForTest(toCancel)
        vm.seedTransferMetaForTest(id = "t-cancel", targetId = target.targetId, hostTransferId = "up-99", bytesTotal = 100L, bytesCommitted = 25L)
        vm.cancelTransfer("t-cancel")
        waitUntil("cancel did not call upload abort") {
            session.callOps.contains(RemoteProtocol.OP_TRANSFER_UPLOAD_ABORT)
        }
        assertEquals(TransferState.CANCELLED, vm.state.value.files.queue.first { it.id == "t-cancel" }.state)
        assertEquals("files.notice.hostAbortRequested", vm.state.value.files.noticeKey)
    }
}
