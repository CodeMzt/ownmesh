// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Remote desktop gating, RFB guard constants and cadence rules (docs/design/09 §6). */
class RemoteDesktopTest {
    private val controlClip = AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = true)
    private val viewOnly = AccessGrant(RemoteAccess.VIEW, FilesAccess.DENY)
    private val connected = RemoteSessionState(
        stage = RemoteStage.CONNECTED,
        targetId = "dev_target",
        grant = controlClip,
        ownership = InputOwnership.VIEW_ONLY,
        nativeAvailable = true,
        connectedAtMs = 1_000,
        firstFrameAtMs = 1_000,
    )

    @Test
    fun canonicalPixelFormatMatchesGuardBytes() {
        val bytes = RfbGuard.CANONICAL_PIXEL_FORMAT
        assertEquals(20, bytes.size)
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), bytes.copyOfRange(0, 4))
        assertEquals(32, bytes[4].toInt())
        assertEquals(24, bytes[5].toInt())
        assertEquals(0, bytes[6].toInt())
        assertEquals(1, bytes[7].toInt())
        // red/green/blue max are 16-bit big-endian values 0x00FF.
        assertArrayEquals(byteArrayOf(0, 255.toByte(), 0, 255.toByte(), 0, 255.toByte()), bytes.copyOfRange(8, 14))
        assertEquals(16, bytes[14].toInt())
        assertEquals(8, bytes[15].toInt())
        assertEquals(0, bytes[16].toInt())
        assertArrayEquals(byteArrayOf(0, 0, 0), bytes.copyOfRange(17, 20))
    }

    @Test
    fun offeredEncodingsFollowAllowlistAndClipboardGrant() {
        val base = RfbGuard.offeredEncodings(clipboardGranted = false)
        assertEquals(listOf(0, 1, 5, 7, -223, -308, -312), base)
        assertFalse(base.contains(RfbGuard.TEXT_EXTENSION))
        val granted = RfbGuard.offeredEncodings(clipboardGranted = true)
        assertEquals(base + RfbGuard.TEXT_EXTENSION, granted)
        assertFalse(base.contains(RfbGuard.CONTINUOUS_UPDATES))
        assertFalse(RfbGuard.isAllowedEncoding(RfbGuard.CONTINUOUS_UPDATES, true))
        assertFalse(RfbGuard.isAllowedEncoding(-239, true))
        assertFalse(RfbGuard.isAllowedEncoding(RfbGuard.TEXT_EXTENSION, clipboardGranted = false))
        assertTrue(RfbGuard.isAllowedEncoding(RfbGuard.TEXT_EXTENSION, clipboardGranted = true))
        assertEquals(150, RfbGuard.ENABLE_CONTINUOUS_UPDATES_MSG)
    }

    @Test
    fun qualityPresetsRequestSixtyThirtyFifteenAndNeverPromiseAchievedFps() {
        assertEquals(60, QualityPreset.SMOOTH.requestedUpdatesPerSecond)
        assertEquals(30, QualityPreset.BALANCED.requestedUpdatesPerSecond)
        assertEquals(15, QualityPreset.LOW.requestedUpdatesPerSecond)
        val state = connected.copy(quality = QualityPreset.SMOOTH, framesRendered = 0)
        assertNull(state.achievedFps)
        // A single frame is not enough to measure a rate; achieved FPS stays unreported.
        assertNull(RemoteDesktopPolicy.achievedFps(listOf(1000L), 2000L))
        assertEquals(42, RemoteDesktopPolicy.achievedFps((0..42).map { 1000L + it * 23 }, 2000L))
        assertNull(RemoteDesktopPolicy.achievedFps(emptyList(), 2000L))
    }

    @Test
    fun sessionOpensViewOnlyAndControlMustBeTakenExplicitly() {
        assertEquals(InputOwnership.VIEW_ONLY, connected.ownership)
        assertFalse(RemoteDesktopPolicy.gateInput(connected, nativeReady = true))
        val controlling = RemoteDesktopPolicy.takeControl(connected)
        assertEquals(InputOwnership.CONTROLLING, controlling.ownership)
        assertTrue(RemoteDesktopPolicy.gateInput(controlling, nativeReady = true))
        // No native engine: input is never delivered and nothing pretends to be connected.
        assertFalse(RemoteDesktopPolicy.gateInput(controlling, nativeReady = false))
        // View-only grant cannot take control even when tapped.
        val view = connected.copy(grant = viewOnly)
        assertFalse(RemoteDesktopPolicy.canTakeControl(view))
        assertEquals(InputOwnership.VIEW_ONLY, RemoteDesktopPolicy.takeControl(view).ownership)
        assertFalse(RemoteDesktopPolicy.gateInput(view.copy(ownership = InputOwnership.CONTROLLING), nativeReady = true))
        // Not connected -> no control.
        assertFalse(RemoteDesktopPolicy.canTakeControl(connected.copy(stage = RemoteStage.CONNECTING)))
        assertFalse(RemoteDesktopPolicy.gateInput(controlling.copy(stage = RemoteStage.RECONNECTING), nativeReady = true))
    }

    @Test
    fun backgroundReleasesControlAndRequiresExplicitResume() {
        val controlling = RemoteDesktopPolicy.takeControl(connected)
        val background = RemoteDesktopPolicy.onBackground(controlling)
        assertFalse(background.foreground)
        assertEquals(InputOwnership.VIEW_ONLY, background.ownership)
        assertTrue(background.controlReconfirmRequired)
        assertFalse(RemoteDesktopPolicy.gateInput(background, nativeReady = true))
        val foreground = RemoteDesktopPolicy.onForeground(background)
        assertEquals(InputOwnership.VIEW_ONLY, foreground.ownership)
        assertTrue(foreground.controlReconfirmRequired)
        assertFalse(RemoteDesktopPolicy.gateInput(foreground, nativeReady = true))
        val resumed = RemoteDesktopPolicy.takeControl(foreground)
        assertTrue(RemoteDesktopPolicy.gateInput(resumed, nativeReady = true))
        assertFalse(resumed.controlReconfirmRequired)
    }

    @Test
    fun clipboardOnRemoteDesktopIsGatedByControlOwnershipAndGrant() {
        val controlling = RemoteDesktopPolicy.takeControl(connected)
        assertEquals(ClipboardGate.ALLOWED, RemoteDesktopPolicy.gateClipboardSend(controlling, "text"))
        assertEquals(ClipboardGate.NOT_CONTROLLING, RemoteDesktopPolicy.gateClipboardSend(connected, "text"))
        val withoutClipboard = controlling.copy(grant = AccessGrant(RemoteAccess.CONTROL, FilesAccess.DENY, clipboard = false))
        assertEquals(ClipboardGate.NOT_GRANTED, RemoteDesktopPolicy.gateClipboardSend(withoutClipboard, "text"))
        val viewGrant = controlling.copy(grant = viewOnly)
        assertEquals(ClipboardGate.NOT_GRANTED, RemoteDesktopPolicy.gateClipboardSend(viewGrant, "text"))
        assertEquals(ClipboardGate.TOO_LARGE, RemoteDesktopPolicy.gateClipboardSend(controlling, "a".repeat(65537)))
        assertEquals(ClipboardGate.CONTAINS_NUL, RemoteDesktopPolicy.gateClipboardSend(controlling, "a\u0000"))
    }

    @Test
    fun grantRefreshDisconnectsWhenGrantLostOrDowngradesControl() {
        val controlling = RemoteDesktopPolicy.takeControl(connected)
        val stillControl = RemoteDesktopPolicy.onGrantRefresh(controlling, controlClip)
        assertEquals(RemoteStage.CONNECTED, stillControl.stage)
        assertEquals(InputOwnership.CONTROLLING, stillControl.ownership)

        val downgraded = RemoteDesktopPolicy.onGrantRefresh(controlling, AccessGrant(RemoteAccess.VIEW, FilesAccess.DENY))
        assertEquals(RemoteStage.CONNECTED, downgraded.stage)
        assertEquals(InputOwnership.VIEW_ONLY, downgraded.ownership)
        assertFalse(downgraded.clipboardGranted)

        val revoked = RemoteDesktopPolicy.onGrantRefresh(controlling, AccessGrant.DENY_ALL)
        assertEquals(RemoteStage.ENDED, revoked.stage)
        assertEquals(RemoteError.GRANT_CHANGED, revoked.error)
        assertEquals(InputOwnership.VIEW_ONLY, revoked.ownership)
    }

    @Test
    fun errorCodesMapToStableUiReasons() {
        assertEquals(RemoteError.PASSWORD_REQUIRED, RemoteDesktopPolicy.mapError("password_required"))
        assertEquals(RemoteError.VNC_AUTH_FAILED, RemoteDesktopPolicy.mapError("vnc_auth_failed"))
        assertEquals(RemoteError.POLICY_DENIED, RemoteDesktopPolicy.mapError("guard_denied"))
        assertEquals(RemoteError.LEASE_EXPIRED, RemoteDesktopPolicy.mapError("lease_expired"))
        assertEquals(RemoteError.UNSUPPORTED_PIXEL_FORMAT, RemoteDesktopPolicy.mapError("unsupported_pixel_format"))
        assertEquals(RemoteError.UNSUPPORTED_ENCODING, RemoteDesktopPolicy.mapError("unsupported_encoding"))
        assertEquals(RemoteError.NATIVE_UNAVAILABLE, RemoteDesktopPolicy.mapError("native_unavailable"))
        assertEquals(RemoteError.TRANSPORT, RemoteDesktopPolicy.mapError("connection_lost"))
        assertEquals(RemoteError.UNKNOWN, RemoteDesktopPolicy.mapError("something_else"))
        assertEquals(RemoteError.UNKNOWN, RemoteDesktopPolicy.mapError(null))
    }

    @Test
    fun reconnectPausesInputUntilUserReconfirms() {
        val controlling = RemoteDesktopPolicy.takeControl(connected)
        val reconnecting = RemoteDesktopPolicy.afterReconnect(controlling)
        assertEquals(RemoteStage.RECONNECTING, reconnecting.stage)
        assertEquals(InputOwnership.VIEW_ONLY, reconnecting.ownership)
        assertTrue(reconnecting.controlReconfirmRequired)
        val connectedAgain = reconnecting.copy(stage = RemoteStage.CONNECTED)
        assertFalse(RemoteDesktopPolicy.gateInput(connectedAgain, nativeReady = true))
        assertTrue(RemoteDesktopPolicy.gateInput(RemoteDesktopPolicy.takeControl(connectedAgain), nativeReady = true))
    }
}
