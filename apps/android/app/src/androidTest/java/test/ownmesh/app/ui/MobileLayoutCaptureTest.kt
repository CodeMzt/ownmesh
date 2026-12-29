// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.doubleClick
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import test.ownmesh.app.applyOwnMeshInsets
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import test.ownmesh.app.R
import test.ownmesh.app.data.store.LanguageMode
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.UserPreferences
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.Device
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.DeviceStatus
import test.ownmesh.app.domain.DesktopPoint
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RemoteError
import test.ownmesh.app.domain.RemoteSessionState
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.domain.TransferDirection
import test.ownmesh.app.domain.TransferItem
import test.ownmesh.app.domain.TransferState
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.nativebridge.FakeRemoteEngine
import test.ownmesh.app.ui.screens.FilesScreen
import test.ownmesh.app.ui.screens.OverviewScreen
import test.ownmesh.app.ui.screens.RemoteScreen
import test.ownmesh.app.ui.screens.inertRemoteActions
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.vpn.VpnSnapshot
import test.ownmesh.app.vpn.VpnUiState
import java.io.File
import java.time.Instant

/**
 * Layout capture of the mobile surfaces with synthetic, credential-free state. Opt-in only:
 * `-e ownmeshCapture true -e ownmeshCaptureLabel <name>`. PNGs go to the app's external
 * files dir under captures/<label>/ for `adb pull`.
 */
class MobileLayoutCaptureTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private lateinit var label: String

    @Before
    fun gate() {
        val args = InstrumentationRegistry.getArguments()
        assumeTrue(args.getString("ownmeshCapture") == "true")
        label = args.getString("ownmeshCaptureLabel") ?: "default"
        compose.runOnUiThread { compose.activity.applyOwnMeshInsets() }
    }

    private val record = OnboardingRecord(
        purpose = "enroll", deviceId = "dev-phone", deviceName = "Phone", deviceKind = "client",
        instanceId = "example", origin = "https://admin.example.invalid", portalOrigin = "https://portal.example.invalid",
        internalOrigin = "https://admin.example.invalid", subscriptionUrl = "https://portal.example.invalid/sub",
        token = "synthetic", authorityKeys = emptyList(), fingerprint = "0".repeat(64),
        issuedAt = "2026-12-25T00:00:00Z", expires = "2026-12-26T00:00:00Z",
    )

    private fun target(id: String, name: String, remote: RemoteAccess, files: FilesAccess, transport: String = "linux-ssh") = TargetBinding(
        targetId = id, name = name, addresses = listOf("100.64.0.10"), transport = transport,
        sshHostFingerprint = "SHA256:synthetic", certificateRevision = 1, certificateId = "c".repeat(32),
        grant = AccessGrant(remote, files, clipboard = remote == RemoteAccess.CONTROL),
    )

    private val targets = listOf(
        target("t-office", "工位台式机 (Linux)", RemoteAccess.CONTROL, FilesAccess.WRITE),
        target("t-laptop", "工作笔记本 (Windows)", RemoteAccess.DENY, FilesAccess.READ, "windows-ssh"),
        target("t-nas", "NAS", RemoteAccess.DENY, FilesAccess.READ),
    )

    private fun baseState(vpnState: String = VpnSnapshot.CONNECTED) = AppUiState(
        booting = false,
        authenticated = true,
        record = record,
        prefs = UserPreferences(trustedDeviceEnabled = true, recentTargetIds = listOf("t-office", "t-laptop")),
        vpn = VpnUiState(VpnSnapshot(state = vpnState, phase = "final", overlayOnly = true, updatedAtMs = System.currentTimeMillis()), binding = true),
        remoteTargets = targets,
        inventoryVerifiedAt = Instant.now(),
        devices = listOf(
            Device("t-office", "office", "工位台式机", DeviceKind.TARGET, DeviceStatus.ACTIVE, online = true),
            Device("t-laptop", "laptop", "工作笔记本", DeviceKind.TARGET, DeviceStatus.ACTIVE, online = true),
            Device("t-nas", "nas", "NAS", DeviceKind.TARGET, DeviceStatus.ACTIVE, online = false),
        ),
    )

    private fun frame(): FrameSnapshot {
        val bmp = Bitmap.createBitmap(1920, 1080, Bitmap.Config.ARGB_8888)
        val c = Canvas(bmp)
        c.drawColor(Color.rgb(32, 64, 110))
        val p = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Color.WHITE }
        c.drawRect(180f, 88f, 1740f, 944f, p)
        p.color = Color.rgb(234, 238, 245)
        c.drawRect(180f, 88f, 1740f, 152f, p)
        c.drawRect(180f, 152f, 498f, 944f, p)
        p.color = Color.rgb(27, 40, 57)
        p.textSize = 23f
        c.drawText("文档   /   项目记录   /   周五.md", 216f, 130f, p)
        c.drawText("−       □       ×", 1570f, 130f, p)
        listOf("最近打开", "周五.md", "会议纪要.md", "照片", "共享文件").forEachIndexed { i, name ->
            c.drawText(name, 220f, 236f + i * 56f, p)
        }
        p.textSize = 42f
        c.drawText("周五的工作记录", 612f, 278f, p)
        p.textSize = 26f
        c.drawText("上午整理了采访录音，把照片放在共享文件夹中。", 612f, 360f, p)
        c.drawText("下周一核对校样，确认封面和目录。", 612f, 416f, p)
        c.drawText("下一步", 612f, 548f, p)
        c.drawRect(956f, 520f, 959f, 556f, p)
        p.color = Color.rgb(20, 20, 24)
        c.drawRect(0f, 1024f, 1920f, 1080f, p)
        p.color = Color.WHITE
        p.textSize = 21f
        c.drawText("应用程序       文件       文本编辑器", 22f, 1060f, p)
        c.drawText("15:20", 1812f, 1060f, p)
        return FrameSnapshot(1L, bmp.width, bmp.height, bmp)
    }

    private fun capture(name: String, content: @Composable () -> Unit) {
        val language = if (InstrumentationRegistry.getArguments().getString("ownmeshLanguage") == "zh-CN")
            LanguageMode.ZH_CN else LanguageMode.SYSTEM
        compose.setContent { OwnMeshTheme { LocalizedApp(language) { Box(Modifier.fillMaxSize()) { content() } } } }
        captureCurrent(name)
    }

    private fun captureCurrent(name: String) {
        compose.waitForIdle()
        val bmp = compose.onRoot().captureToImage().asAndroidBitmap()
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = File(ctx.getExternalFilesDir(null), "captures/$label").apply { mkdirs() }
        File(dir, "$name.png").outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test fun firstLaunch() {
        val vm = OwnMeshViewModel(InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as Application, FakeRemoteEngine())
        var start = ""
        capture("welcome") {
            start = stringResource(R.string.onboarding_start)
            OwnMeshApp(vm)
        }
        compose.onNodeWithText(start).performScrollTo().performClick()
        captureCurrent("setup")
    }

    @Test fun connectedShell() {
        val vm = OwnMeshViewModel(InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as Application, FakeRemoteEngine())
        val state = baseState()
        var devices = ""
        val manage = state.devices.first().displayName
        var rotate = ""
        var access = ""
        var trusted = ""
        var settings = ""
        var restore = ""
        var signOut = ""
        var focus = false
        capture("overview") {
            focus = OwnMeshTheme.colors.isDark
            devices = stringResource(R.string.nav_devices)
            settings = stringResource(R.string.nav_settings)
            restore = stringResource(R.string.settings_autoReconnect)
            signOut = stringResource(R.string.settings_signOut)
            rotate = stringResource(R.string.devices_action_rotate_token)
            access = stringResource(R.string.settings_signInAccess)
            trusted = stringResource(R.string.security_trustedDevices)
            MainShell(state, vm)
        }
        if (focus) {
            compose.onNodeWithTag("computer_t-laptop").performScrollTo().performClick()
            compose.onNodeWithTag("open_files_t-laptop").assertIsDisplayed()
            captureCurrent("focus_files")
            compose.onNodeWithTag("computer_t-nas").performScrollTo().performClick()
            compose.onNodeWithTag("recheck_t-nas").assertIsDisplayed()
            captureCurrent("focus_offline")
        }
        compose.mainClock.autoAdvance = false
        try {
            compose.onNodeWithText(devices).performClick()
            compose.mainClock.advanceTimeBy(80)
            captureCurrent("devices_enter")
            compose.mainClock.advanceTimeBy(64)
            captureCurrent("devices_settle")
        } finally {
            compose.mainClock.autoAdvance = true
        }
        captureCurrent("devices")
        compose.onNodeWithText(rotate).assertDoesNotExist()
        compose.onNodeWithText(manage).performScrollTo().performClick()
        compose.onNodeWithText(rotate).performScrollTo().assertIsDisplayed()
        captureCurrent("device_details")
        compose.onNodeWithText(manage).performScrollTo().performClick()
        compose.onNodeWithText(rotate).assertDoesNotExist()
        compose.onNodeWithText(settings).performClick()
        captureCurrent("settings")
        compose.onNodeWithText(restore).performScrollTo().assertIsDisplayed().assertHasClickAction()
        compose.onNodeWithText(signOut).performScrollTo().assertIsDisplayed().assertHasClickAction()
        compose.onNodeWithText(trusted).assertDoesNotExist()
        compose.onNodeWithText(access).performScrollTo().performClick()
        compose.onNodeWithText(trusted).performScrollTo().assertIsDisplayed()
    }

    @Test fun focusSelectionAndThemeChange() {
        val dark = mutableStateOf(true)
        val state = baseState()
        var opened: String? = null
        compose.setContent {
            OwnMeshTheme(darkTheme = dark.value) {
                LocalizedApp(LanguageMode.ZH_CN) {
                    Box(Modifier.fillMaxSize().background(OwnMeshTheme.colors.canvas)
                        .displayCutoutPadding().statusBarsPadding().navigationBarsPadding()) {
                        OverviewScreen(state, { opened = "desktop:$it" }, { opened = "files:$it" }, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
                    }
                }
            }
        }
        val laptop = compose.onNodeWithTag("computer_t-laptop")
        laptop.performTouchInput {
            down(center)
            advanceEventTime(180)
            moveBy(Offset(0f, -height.toFloat()))
            up()
        }
        compose.onNodeWithTag("open_remote_t-office").assertIsDisplayed()
        laptop.performClick()
        compose.onNodeWithTag("open_remote_t-office").assertDoesNotExist()
        compose.onNodeWithTag("open_files_t-laptop").assertIsDisplayed()
        compose.runOnIdle { dark.value = false }
        compose.onNodeWithTag("open_remote_t-office").assertIsDisplayed()
        compose.runOnIdle { dark.value = true }
        compose.onNodeWithTag("open_remote_t-office").assertDoesNotExist()
        compose.runOnIdle { check(opened == null) }
        compose.onNodeWithTag("open_files_t-laptop").performClick()
        compose.runOnIdle { check(opened == "files:t-laptop") }
        compose.onNodeWithTag("computer_t-nas").performClick()
        compose.onNodeWithTag("recheck_t-nas").assertIsDisplayed()
        compose.onNodeWithTag("open_files_t-nas").assertDoesNotExist()
    }

    @Composable
    private fun home(state: AppUiState) {
        Box(Modifier.fillMaxSize().background(OwnMeshTheme.colors.canvas)
            .displayCutoutPadding().statusBarsPadding().navigationBarsPadding()) {
            OverviewScreen(state, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {})
        }
    }

    @Test fun homeConnected() = capture("home_connected") { home(baseState()) }
    @Test fun homeMeshOff() = capture("home_mesh_off") { home(baseState(VpnSnapshot.STOPPED)) }
    @Test fun homeConnecting() = capture("home_connecting") { home(baseState(VpnSnapshot.CONNECTING)) }
    @Test fun homeEmpty() = capture("home_empty") { home(baseState().copy(remoteTargets = emptyList())) }
    @Test fun homeNoProfile() = capture("home_no_profile") { home(AppUiState(booting = false)) }

    private fun remoteState(stage: RemoteStage, ownership: InputOwnership = InputOwnership.VIEW_ONLY, error: RemoteError? = null, password: Boolean = false) =
        baseState().copy(
            remote = RemoteSessionState(
                stage = stage, targetId = "t-office", targetName = "工位台式机 (Linux)", ownership = ownership,
                grant = targets[0].grant, nativeAvailable = true, firstFrameReceived = stage == RemoteStage.CONNECTED,
                error = error, errorCode = error?.wire, passwordPromptVisible = password,
            ),
        )

    @Test fun remoteViewOnly() {
        val f = frame()
        var frameLabel = ""
        var fitLabel = ""
        capture("remote_view") {
            frameLabel = stringResource(R.string.remote_frame)
            fitLabel = stringResource(R.string.remote_fit)
            RemoteScreen(remoteState(RemoteStage.CONNECTED), { f }, { null }, inertRemoteActions())
        }
        val desktop = compose.onNodeWithTag("remote_frame_image")
        val grip = compose.onNodeWithTag("remote_fit")
        fun checkTool(label: String) {
            val toggle = compose.onNodeWithTag("remote_tools")
            if (compose.onAllNodesWithTag("remote_tools").fetchSemanticsNodes().isNotEmpty()) {
                val bounds = toggle.assertHasClickAction().fetchSemanticsNode().boundsInRoot
                val hit = with(compose.density) { 48.dp.toPx() }
                check(bounds.width >= hit && bounds.height >= hit)
                toggle.performClick()
                compose.onNodeWithTag("remote_end").assertIsDisplayed().assertHasClickAction()
            }
            compose.onNode(hasText(label) or hasContentDescription(label)).assertIsDisplayed()
        }
        fun inspectNote() = desktop.performTouchInput {
            doubleClick(Offset(width * 0.415f, minOf(height * 0.27f, width * 0.15f)))
        }
        inspectNote()
        captureCurrent("remote_inspect")
        checkTool(fitLabel)
        inspectNote()
        checkTool(frameLabel)
        grip.performTouchInput {
            down(center)
            moveBy(Offset(-width.toFloat(), 0f))
            moveTo(center)
            up()
        }
        compose.onNode(hasText(frameLabel) or hasContentDescription(frameLabel)).assertIsDisplayed()
        grip.performTouchInput {
            down(center)
            moveBy(Offset(-width.toFloat(), -height * .45f))
            up()
        }
        captureCurrent("remote_framed")
        checkTool(fitLabel)
        captureCurrent("remote_tools")
        grip.performClick()
        checkTool(frameLabel)
    }
    @Test fun remoteLandscapeSystemBars() {
        val activity = compose.activity
        assumeTrue(activity.resources.configuration.orientation == Configuration.ORIENTATION_LANDSCAPE)
        val view = activity.window.decorView
        val nav = WindowInsetsCompat.Type.navigationBars()
        val bars = nav or WindowInsetsCompat.Type.statusBars()
        fun behavior() = compose.runOnUiThread { WindowCompat.getInsetsController(activity.window, view).systemBarsBehavior }
        val initial = behavior()
        fun expectVisible(mask: Int, visible: Boolean) {
            compose.waitUntil(3_000) {
                compose.runOnUiThread { ViewCompat.getRootWindowInsets(view)?.isVisible(mask) == visible }
            }
        }
        val f = frame()
        val ownership = mutableStateOf<InputOwnership?>(InputOwnership.VIEW_ONLY)
        capture("remote_landscape") {
            ownership.value?.let { RemoteScreen(remoteState(RemoteStage.CONNECTED, it), { f }, { null }, inertRemoteActions()) }
        }
        expectVisible(nav, false)
        compose.runOnIdle { ownership.value = InputOwnership.CONTROLLING }
        expectVisible(nav, true)
        compose.runOnIdle { ownership.value = InputOwnership.VIEW_ONLY }
        expectVisible(nav, false)
        compose.activityRule.scenario.moveToState(Lifecycle.State.STARTED)
        // ActivityScenario brings another window to the front. The paused
        // decor view no longer receives the foreground window's live insets.
        check(behavior() == initial)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        expectVisible(nav, false)
        compose.runOnIdle { ownership.value = null }
        expectVisible(bars, true)
        check(behavior() == initial)
    }

    @Test fun remoteControlling() { val f = frame(); capture("remote_control") { RemoteScreen(remoteState(RemoteStage.CONNECTED, InputOwnership.CONTROLLING), { f }, { DesktopPoint(f.width / 2, f.height / 2) }, inertRemoteActions()) } }
    @Test fun remoteFitFillAndKeyboard() {
        val f = frame()
        val state = remoteState(RemoteStage.CONNECTED, InputOwnership.CONTROLLING)
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val dir = File(instrumentation.targetContext.getExternalFilesDir(null), "captures/$label")
        capture("remote_fit") { RemoteScreen(state, { f }, { DesktopPoint(f.width / 2, f.height / 2) }, inertRemoteActions()) }
        val grip = compose.onNodeWithTag("remote_scroll_handle").assertIsDisplayed().fetchSemanticsNode()
        check(grip.boundsInRoot.height >= with(compose.density) { 48.dp.toPx() })
        val toggle = compose.onNodeWithTag("remote_fit")
        if (runCatching { toggle.assertIsDisplayed() }.isSuccess) {
            toggle.performClick()
            compose.waitForIdle()
            val cropped = compose.onRoot().captureToImage().asAndroidBitmap()
            File(dir, "remote_fill.png").outputStream().use { cropped.compress(Bitmap.CompressFormat.PNG, 100, it) }
            toggle.performClick()
        }
        compose.onNodeWithTag("remote_keyboard").performClick()
        compose.waitForIdle()
        instrumentation.uiAutomation.waitForIdle(500, 5_000)
        compose.onNodeWithTag("remote_shortcuts").assertIsDisplayed()
        compose.onNodeWithTag("remote_release").assertIsDisplayed()
        compose.onNodeWithTag("remote_end").assertIsDisplayed()
        val keyboard = instrumentation.uiAutomation.takeScreenshot()
        File(dir, "remote_keyboard.png").outputStream().use { keyboard.compress(Bitmap.CompressFormat.PNG, 100, it) }
        compose.onNodeWithText("\u21b5").performScrollTo().assertIsDisplayed().assertHasClickAction()
        compose.onNodeWithTag("remote_keyboard").performClick()
        compose.waitForIdle()
    }
    @Test fun remoteConnecting() = capture("remote_connecting") { RemoteScreen(remoteState(RemoteStage.WAITING_DESKTOP), { null }, { null }, inertRemoteActions()) }
    @Test fun remotePassword() {
        capture("remote_password") { RemoteScreen(remoteState(RemoteStage.CONNECTING, password = true), { null }, { null }, inertRemoteActions()) }
        val remember = compose.onNodeWithTag("remote_remember")
        remember.assertIsDisplayed().assertIsOff().performClick().assertIsOn()
        val input = compose.onNode(hasSetTextAction())
        input.performClick()
        val inst = InstrumentationRegistry.getInstrumentation()
        inst.uiAutomation.waitForIdle(500, 5_000)
        input.assertIsDisplayed()
        compose.onNodeWithTag("remote_unlock").assertIsDisplayed()
        val keyboard = inst.uiAutomation.takeScreenshot()
        val dir = File(inst.targetContext.getExternalFilesDir(null), "captures/$label")
        File(dir, "remote_password_keyboard.png").outputStream().use { keyboard.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
    @Test fun remoteFailed() = capture("remote_failed") { RemoteScreen(remoteState(RemoteStage.FAILED, error = RemoteError.TRANSPORT), { null }, { null }, inertRemoteActions()) }

    private fun filesState(readOnly: Boolean) = baseState().copy(
        files = FilesUiState(
            targetId = if (readOnly) "t-laptop" else "t-office",
            remotePath = "Documents/报告",
            entries = listOf(
                RemoteEntry("归档", true, null, Instant.now().minusSeconds(86_400)),
                RemoteEntry("季度总结-最终版-修订2.docx", false, 245_760, Instant.now().minusSeconds(3_600)),
                RemoteEntry("photo.jpg", false, 3_145_728, Instant.now().minusSeconds(600)),
                RemoteEntry("notes.txt", false, 14, Instant.now().minusSeconds(60)),
            ),
            readOnly = readOnly,
            engineAvailable = true,
            queue = if (readOnly) emptyList() else listOf(
                TransferItem(id = "t1", direction = TransferDirection.DOWNLOAD, displayName = "photo.jpg", bytesTotal = 3_145_728, bytesTransferred = 1_572_864, state = TransferState.RUNNING),
                TransferItem(id = "t0", direction = TransferDirection.DOWNLOAD, displayName = "notes.txt", bytesTotal = 14, bytesTransferred = 14, state = TransferState.COMPLETED),
            ),
            savedDownloads = mapOf("t0" to "content://example/notes.txt"),
        ),
    )

    @Composable
    private fun files(state: AppUiState) = FilesScreen(state, {}, {}, {}, { _, _ -> }, {}, {}, {}, {}, {}, {}, { _, _, _ -> }, {}, {}, {}, {})

    @Test fun filesWritable() = capture("files_rw") { files(filesState(readOnly = false)) }
    @Test fun filesReadOnly() = capture("files_ro") { files(filesState(readOnly = true)) }
    @Test fun filesConflict() = capture("files_conflict") {
        val conflict = TransferItem(
            id = "t-conflict",
            direction = TransferDirection.UPLOAD,
            displayName = "季度总结-最终版-修订2.docx",
            bytesTotal = 245_760,
            bytesTransferred = 0,
            state = TransferState.FAILED,
            error = test.ownmesh.app.domain.TransferError.CONFLICT_DESTINATION_EXISTS,
            conflict = true,
        )
        files(filesState(readOnly = false).let { it.copy(files = it.files.copy(queue = listOf(conflict))) })
    }
}
