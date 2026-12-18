// SPDX-License-Identifier: GPL-3.0-or-later
package dev.ownmesh.remote

import android.graphics.Color
import android.util.Log
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import test.ownmesh.app.BuildConfig
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.nativebridge.JniRemoteEngine
import test.ownmesh.app.ui.OwnMeshViewModel
import test.ownmesh.app.ui.screens.RemoteViewport
import test.ownmesh.app.ui.theme.OwnMeshTheme
import java.nio.ByteBuffer
import java.util.zip.CRC32

/**
 * Emulator acceptance through the real OwnMeshViewModel remote flow and the
 * production Compose RemoteViewport: fixture tcp open -> password prompt ->
 * rfb.open -> first_frame -> ViewModel remoteFrame -> Image rendering.
 */
class RfbViewModelUiTest {
    @get:Rule
    val composeRule = createComposeRule()

    private val tag = "RfbViewModelUiTest"

    @Before
    fun requireFixtureBuild() {
        assumeTrue(BuildConfig.BUNDLED_REMOTE && BuildConfig.RFB_FIXTURE)
        assertTrue(NativeEngine.ensureLoaded())
        assertEquals("ownmesh-remote-go/1", OwnMeshSession.version())
    }

    private data class FixtureExpect(
        val targetId: String,
        val password: String,
        val width: Int,
        val height: Int,
        val centerX: Int,
        val centerY: Int,
        val crc32: String,
    )

    private fun loadFixtureExpect(): FixtureExpect {
        val ctx = InstrumentationRegistry.getInstrumentation().context
        val raw = ctx.assets.open("expected.json").bufferedReader().use { it.readText() }
        val obj = JSONObject(raw)
        val fixture = obj.getJSONObject("fixture")
        val center = obj.getJSONObject("center")
        return FixtureExpect(
            targetId = fixture.getString("target_id"),
            password = fixture.getString("desktop_password"),
            width = obj.getInt("width"),
            height = obj.getInt("height"),
            centerX = center.getInt("x"),
            centerY = center.getInt("y"),
            crc32 = obj.getString("frame_crc32"),
        )
    }

    private fun waitUntil(message: String, timeoutMs: Long = 15_000, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            Thread.sleep(20)
        }
        throw AssertionError(message)
    }

    @Test
    fun firstFrameRendersThroughViewModelAndCompose() {
        val expected = loadFixtureExpect()
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as android.app.Application
        val vm = OwnMeshViewModel(
            application = app,
            remoteEngine = JniRemoteEngine(),
            fixtureTransport = true,
        )
        try {
            val binding = TargetBinding(
                targetId = expected.targetId,
                name = "Fixture Target",
                addresses = listOf("127.0.0.1"),
                transport = "linux-ssh",
                sshHostFingerprint = "SHA256:fixture",
                certificateRevision = 1L,
                certificateId = "c".repeat(32),
                grant = AccessGrant(RemoteAccess.VIEW, FilesAccess.DENY, clipboard = false),
            )
            vm.seedRemoteTargetForTest(binding)
            vm.selectRemoteTarget(binding.targetId)
            vm.connectRemote(binding.targetId)
            waitUntil("password prompt did not appear") {
                vm.state.value.remote.passwordPromptVisible
            }
            vm.submitRemotePassword(expected.password)
            waitUntil("view model did not reach CONNECTED with a frame") {
                vm.state.value.remote.stage == RemoteStage.CONNECTED && vm.remoteFrame.value != null
            }
            val snapshot = vm.remoteFrame.value!!
            assertEquals(expected.width, snapshot.width)
            assertEquals(expected.height, snapshot.height)

            // Whole-frame CRC from the ViewModel's bitmap proves the full pattern arrived.
            val w = snapshot.width
            val h = snapshot.height
            val direct = ByteBuffer.allocateDirect(w * h * 4)
            snapshot.bitmap.copyPixelsToBuffer(direct)
            direct.position(0)
            val rgba = ByteArray(w * h * 4)
            direct.get(rgba)
            val crc = CRC32().apply { update(rgba) }.value
            val crcHex = "%08x".format(crc)
            assertEquals(expected.crc32, crcHex)
            val centerPx = snapshot.bitmap.getPixel(expected.centerX, expected.centerY)
            assertEquals(16, Color.red(centerPx))
            assertEquals(32, Color.green(centerPx))
            assertEquals(48, Color.blue(centerPx))
            assertEquals(255, Color.alpha(centerPx))

            // Compose path: production RemoteViewport consumes vm.state + vm.remoteFrame.
            composeRule.setContent {
                OwnMeshTheme {
                    val state by vm.state.collectAsState()
                    val frame by vm.remoteFrame.collectAsState()
                    RemoteViewport(
                        state = state,
                        frame = frame,
                        inputAllowed = false,
                        onPointerRelative = { _, _ -> },
                    )
                }
            }
            composeRule.waitForIdle()
            composeRule.waitUntil(5_000) {
                runCatching { composeRule.onNodeWithTag("remote_frame_image").assertIsDisplayed() }.isSuccess
            }
            val image = composeRule.onNodeWithTag("remote_frame_image").captureToImage().asAndroidBitmap()
            val renderedCenter = image.getPixel(image.width / 2, image.height / 2)
            assertEquals(16, Color.red(renderedCenter))
            assertEquals(32, Color.green(renderedCenter))
            assertEquals(48, Color.blue(renderedCenter))
            assertEquals(255, Color.alpha(renderedCenter))
            val centerHex = "%02x%02x%02x%02x".format(
                Color.red(renderedCenter), Color.green(renderedCenter),
                Color.blue(renderedCenter), Color.alpha(renderedCenter),
            )
            val line = "RFB_VM_UI_OK w=$w h=$h center=$centerHex checksum=$crcHex"
            Log.i(tag, line)
            InstrumentationRegistry.getInstrumentation().sendStatus(0, android.os.Bundle().apply {
                putString("stream", "$line\n")
            })
        } finally {
            runCatching { vm.endRemote() }
        }
    }
}
