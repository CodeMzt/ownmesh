// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.graphics.Bitmap
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.LocalViewConfiguration
import androidx.compose.ui.test.click
import androidx.compose.ui.test.doubleClick
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performTouchInput
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import test.ownmesh.app.R
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.DesktopPoint
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RemoteInput
import test.ownmesh.app.domain.RemoteSessionState
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.ui.screens.RemoteActions
import test.ownmesh.app.ui.screens.RemoteScreen
import test.ownmesh.app.ui.theme.OwnMeshTheme

class RemoteTouchTest {
    @get:Rule val compose = createComposeRule()

    private val clicks = mutableListOf<Int>()
    private val anchors = mutableListOf<DesktopPoint>()
    private var moves = 0
    private var scrolled = 0
    private var dismissed = 0
    private var longPressMs = 0L

    private fun show(
        notice: String? = null,
        initialPointer: DesktopPoint? = null,
        ownership: InputOwnership = InputOwnership.CONTROLLING,
    ) {
        val pointer = mutableStateOf(initialPointer)
        val actions = RemoteActions(
            onRetry = {}, onSubmitPassword = { _, _ -> }, onTakeControl = {}, onReleaseControl = {},
            onQuality = {}, onDisplay = {}, onPointerRelative = { _, _ -> moves++ },
            onPointerClick = { _, button -> clicks += button }, onButtons = {},
            onScroll = { _, count -> scrolled += count }, onPointerAbsolute = { point, buttons ->
                assertEquals(0, buttons)
                anchors += point
                pointer.value = point
            }, onKey = {},
            onKeyEvent = { _, _ -> }, onText = {}, onClipboardSend = {}, onReleaseHeld = {},
            onDismissNotice = { dismissed++ }, onExit = {},
        )
        val state = AppUiState(remoteNoticeKey = notice, remote = RemoteSessionState(
            stage = RemoteStage.CONNECTED, ownership = ownership,
            grant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = false),
            nativeAvailable = true, firstFrameReceived = true,
        ))
        val frame = FrameSnapshot(1L, 64, 48, Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888))
        compose.setContent {
            longPressMs = LocalViewConfiguration.current.longPressTimeoutMillis
            OwnMeshTheme { RemoteScreen(state, { frame }, { pointer.value }, actions) }
        }
    }

    @Test
    fun inspectingAndRestoringAFrameStaysLocalEvenWhenControlIsAvailable() {
        show(ownership = InputOwnership.VIEW_ONLY)
        compose.onNodeWithTag("remote_frame_image").performTouchInput { doubleClick(center) }
        if (compose.onAllNodesWithTag("remote_tools").fetchSemanticsNodes().isNotEmpty()) {
            compose.onNodeWithTag("remote_tools").performTouchInput { click() }
        }
        compose.onNodeWithTag("remote_fit").performTouchInput { click() }
        compose.runOnIdle {
            assertTrue(anchors.isEmpty() && clicks.isEmpty())
            assertEquals(0, moves + scrolled)
        }
    }

    @Test
    fun dismissAndScrollDoNotClickOrMoveTheRemotePointer() {
        show("remote.error.dataStale")
        val close = InstrumentationRegistry.getInstrumentation().targetContext.getString(R.string.common_close)
        compose.onNodeWithText(close).performTouchInput { click() }
        compose.onNodeWithTag("remote_scroll_handle").performTouchInput {
            down(Offset(center.x, height * 0.15f))
            moveTo(Offset(center.x, height * 0.85f), 80)
            up()
        }
        compose.runOnIdle {
            assertEquals(1, dismissed)
            assertTrue(scrolled > 0)
            assertTrue(clicks.isEmpty())
            assertEquals(0, moves)
        }
    }

    @Test
    fun holdingWithSmallFingerMovementsRightClicksOnceThenTapLeftClicks() {
        show()
        compose.runOnIdle { assertEquals(listOf(DesktopPoint(32, 24)), anchors) }
        compose.onNodeWithTag("remote_frame_image").performTouchInput {
            down(center)
            repeat(6) { moveTo(center + Offset(if (it % 2 == 0) 1f else -1f, 0f), longPressMs / 4) }
            up()
            down(center)
            up()
        }
        compose.runOnIdle { assertEquals(listOf(RemoteInput.BUTTON_RIGHT, RemoteInput.BUTTON_LEFT), clicks) }
    }

    @Test
    fun pinchOnlyBrowsesAndFirstTapBringsHiddenPointerBackWithoutClicking() {
        show(initialPointer = DesktopPoint(58, 24))
        val surface = compose.onNodeWithTag("remote_surface")
        surface.performTouchInput {
            val pivot = Offset(width * 0.22f, height * 0.4f)
            down(0, pivot - Offset(width * 0.08f, 0f))
            down(1, pivot + Offset(width * 0.08f, 0f))
            updatePointerTo(0, pivot - Offset(width * 0.18f, 0f))
            updatePointerTo(1, pivot + Offset(width * 0.18f, 0f))
            move(80)
            up(0)
            up(1)
        }
        compose.runOnIdle {
            assertTrue(anchors.isEmpty() && clicks.isEmpty())
            assertEquals(0, moves + scrolled)
        }
        surface.performTouchInput { click() }
        compose.runOnIdle {
            assertTrue(anchors.single().x < 32)
            assertTrue(clicks.isEmpty())
        }
        surface.performTouchInput { click() }
        compose.runOnIdle { assertEquals(listOf(RemoteInput.BUTTON_LEFT), clicks) }
    }
}
