// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import test.ownmesh.app.data.store.MAX_RECENT_TARGETS
import test.ownmesh.app.data.store.recentOrder

class RemoteInputTest {
    @Test
    fun chineseTextUsesUnicodeKeysymsAndLatinStaysDirect() {
        assertEquals(listOf(0x61, 0x01000000 + 0x4F60, 0x01000000 + 0x597D, RemoteInput.KEY_RETURN), RemoteInput.keysymsForText("a你好\n"))
        assertEquals(listOf(0xE9), RemoteInput.keysymsForText("é"))
        // Emoji outside the BMP stays one code point; control characters are dropped.
        assertEquals(listOf(0x01000000 + 0x1F600), RemoteInput.keysymsForText("😀\u0007"))
    }

    @Test
    fun imeCorrectionBecomesBackspacesPlusReplacement() {
        // Pinyin commit "你号" corrected to "你好": one backspace, then the new character.
        assertEquals(RemoteInput.TextEdit(1, "好"), RemoteInput.diffCommitted("  你号", "  你好"))
        // Deleting the sentinel on an "empty" field is a real backspace for the host.
        assertEquals(RemoteInput.TextEdit(1, ""), RemoteInput.diffCommitted("  ", " "))
        assertTrue(RemoteInput.diffCommitted("  abc", "  abc").isEmpty)
        // A surrogate pair is removed as one character.
        assertEquals(RemoteInput.TextEdit(1, ""), RemoteInput.diffCommitted("  😀", "  "))
    }

    @Test
    fun modifierLatchIsOneShotAndOrdered() {
        val latch = ModifierLatch.NONE.toggle(RemoteInput.KEY_CTRL_L).toggle(RemoteInput.KEY_ALT_L)
        assertEquals(listOf(RemoteInput.KEY_CTRL_L, RemoteInput.KEY_ALT_L), latch.keysyms)
        assertEquals(ModifierLatch.NONE, latch.toggle(RemoteInput.KEY_CTRL_L).toggle(RemoteInput.KEY_ALT_L))
        assertEquals(latch, latch.toggle(RemoteInput.KEY_TAB))
    }

    @Test
    fun scrollAccumulatorEmitsWholeStepsAndKeepsRemainder() {
        val acc = RemoteInput.ScrollAccumulator(40f)
        assertEquals(0, acc.add(30f))
        assertEquals(1, acc.add(20f))
        assertEquals(-1, acc.add(-50f))
        assertEquals(RemoteInput.WHEEL_DOWN, RemoteInput.wheelButton(vertical = true, positive = true))
        assertEquals(RemoteInput.WHEEL_UP, RemoteInput.wheelButton(vertical = true, positive = false))
    }

    @Test
    fun viewportFitMatchesLetterboxAndZoomKeepsFocalPoint() {
        // 1000x500 view, 1920x1080 desktop: letterboxed top/bottom.
        val fit = ViewportTransform.FIT
        assertEquals(DesktopPoint(960, 540), fit.toDesktop(500f, 250f, 1000f, 500f, 1920, 1080))
        assertNull(fit.toDesktop(10f, 250f, 1000f, 500f, 1920, 1080))
        val zoomed = fit.zoomBy(2f, 500f, 250f).clamped(1000f, 500f, 1920, 1080)
        assertEquals(DesktopPoint(960, 540), zoomed.toDesktop(500f, 250f, 1000f, 500f, 1920, 1080))
        // Panning can never move content past its edge.
        val far = zoomed.panBy(10_000f, 10_000f).clamped(1000f, 500f, 1920, 1080)
        assertEquals(DesktopPoint(0, 0), far.toDesktop(0f, 0f, 1000f, 500f, 1920, 1080))
        assertTrue(fit.zoomBy(0.2f, 0f, 0f).isFit)
    }

    @Test
    fun continuousPinchRecoversItsAnchorAfterTemporaryClippingAndFollowsBothFingers() {
        val layout = ViewportLayout(2400f, 1080f, 1920, 1080)
        val initial = layout.project(ViewportCamera())
        val x = 1872f // 85% of the desktop, following a 240px side bar.
        val pinch = ViewportPinch(initial, 200f, x, 540f)
        var camera = ViewportCamera()
        for (step in (0..20) + (19 downTo 0) + (1..20)) {
            val scale = 1f + step / 20f
            camera = layout.capture(layout.constrain(pinch.project(200f * scale, x, 540f)), camera)
            val frame = layout.project(camera)
            val actual = frame.toScreen(1632, 540, 2400f, 1080f, 1920, 1080).first
            val direct = layout.constrain(initial.zoomBy(scale, x, 540f))
            assertEquals(direct.toScreen(1632, 540, 2400f, 1080f, 1920, 1080).first, actual, 0.01f)
            if (step == 5) assertEquals(2040f, actual, 0.01f) // No horizontal panning at exactly full width.
            if (step == 20) assertEquals(x, actual, 0.01f)
        }
        val dragged = layout.constrain(pinch.project(400f, x + 80f, 510f))
        assertEquals(DesktopPoint(1632, 540), dragged.toDesktop(x + 80f, 510f, 2400f, 1080f, 1920, 1080))
    }

    @Test
    fun viewOnlyInspectionAnchorsTheTappedTextAndIgnoresLetterboxes() {
        for (screen in listOf(1080 to 2000, 2400 to 1080, 1400 to 950)) {
            val w = screen.first.toFloat()
            val h = screen.second.toFloat()
            val layout = ViewportLayout(w, h, 1920, 1080, alignTop = h > w)
            val fit = layout.project(ViewportCamera())
            val (x, y) = fit.toScreen(1200, 378, w, h, 1920, 1080)
            val zoom = layout.constrain(fit.inspectAt(x, y, w, h, 1920, 1080)!!)
            assertTrue(zoom.scale > 1f)
            val (sx, sy) = zoom.toScreen(1200, 378, w, h, 1920, 1080)
            assertEquals(x, sx, 0.01f)
            assertTrue(sy in 0f..h)
            if (w > h) assertEquals(y, sy, 0.01f)
            assertEquals(fit, layout.constrain(zoom.inspectAt(sx, sy, w, h, 1920, 1080)!!))
            val marginX = if (w > 2000) 10f else w / 2f
            assertNull(fit.inspectAt(marginX, h - 1f, w, h, 1920, 1080))
        }
    }

    @Test
    fun touchAnchorsOnlyMissingOrOffscreenPointersInsideTheVisibleDesktop() {
        val layout = ViewportLayout(1000f, 500f, 1000, 500)
        val fit = layout.project(ViewportCamera())
        val right = DesktopPoint(900, 250)
        assertEquals(DesktopPoint(500, 250), layout.anchorIfHidden(fit, null))
        assertNull(layout.anchorIfHidden(fit, right))
        val zoom = layout.constrain(fit.zoomBy(2f, 200f, 250f))
        assertEquals(DesktopPoint(350, 250), layout.anchorIfHidden(zoom, right))
        assertNull(layout.anchorIfHidden(zoom, DesktopPoint(350, 250)))
        val portrait = ViewportLayout(320f, 800f, 640, 480, alignTop = true)
        assertEquals(DesktopPoint(320, 240), portrait.anchorIfHidden(portrait.project(ViewportCamera()), null))
    }

    @Test
    fun portraitCursorAndMouseStayAlignedAsKeyboardOpensAndFrameZooms() {
        val point = DesktopPoint(640, 400)
        val fit = ViewportTransform.FIT.clamped(1080f, 1800f, 1280, 800, alignTop = true)
        val (x, y) = fit.toScreen(point.x, point.y, 1080f, 1800f, 1280, 800)
        assertEquals(337.5f, y, 0.01f)
        assertNull(fit.toDesktop(x, 900f, 1080f, 1800f, 1280, 800))
        val keyboard = fit.clamped(1080f, 800f, 1280, 800, alignTop = true)
        assertEquals(point, keyboard.toDesktop(x, y, 1080f, 800f, 1280, 800))
        val zoom = keyboard.zoomBy(2f, x, y).clamped(1080f, 800f, 1280, 800, alignTop = true)
        assertEquals(point, zoom.toDesktop(x, y, 1080f, 800f, 1280, 800))
    }

    @Test
    fun landscapeFitFillAndKeyboardKeepScaleAndRotationAnchor() {
        val wide = ViewportLayout(1200f, 600f, 1280, 800)
        val fit = wide.project(ViewportCamera())
        val fill = wide.project(ViewportCamera(fill = true))
        assertEquals(1f, fit.scale, 0.001f)
        assertEquals(1.25f, fill.scale, 0.001f)
        assertEquals(0f, fill.toScreen(0, 400, 1200f, 600f, 1280, 800).first, 0.01f)
        assertTrue(!ViewportLayout(960f, 600f, 1280, 800).hasBars)
        val typing = ViewportLayout(980f, 240f, 1280, 800, 1200f, 600f)
        val keyboard = typing.project(ViewportCamera())
        assertEquals(960f, keyboard.scale * 240f / 800 * 1280, 0.01f)
        val manual = wide.capture(fit.zoomBy(2f, 600f, 300f).panBy(-120f, 0f), ViewportCamera())
        val portrait = ViewportLayout(600f, 1200f, 1280, 800, alignTop = true)
        val rotated = portrait.project(manual)
        assertEquals(DesktopPoint(720, 400), rotated.toDesktop(300f, 375f, 600f, 1200f, 1280, 800))
        assertEquals(3.2f, portrait.project(ViewportCamera(fill = true)).scale, 0.001f)
    }

    @Test
    fun followPansToKeepPointerVisibleWhenZoomed() {
        val zoomed = ViewportTransform.FIT.zoomBy(3f, 0f, 0f).clamped(1000f, 500f, 1920, 1080)
        val followed = zoomed.follow(DesktopPoint(1900, 1070), 1000f, 500f, 500f, 1920, 1080, margin = 40f).clamped(1000f, 500f, 1920, 1080)
        val (x, y) = followed.toScreen(1900, 1070, 1000f, 500f, 1920, 1080)
        assertTrue("x=$x", x in 0f..1000f)
        assertTrue("y=$y", y in 0f..500f)
        // At fit size the view never moves.
        assertEquals(ViewportTransform.FIT, ViewportTransform.FIT.follow(DesktopPoint(1900, 1070), 1000f, 500f, 500f, 1920, 1080, 40f))
    }

    @Test
    fun recentComputersMoveToFrontAndAreCapped() {
        assertEquals(listOf("b", "a", "c"), recentOrder(listOf("a", "b", "c"), "b"))
        val many = (1..20).map { "t$it" }
        val next = recentOrder(many, "new")
        assertEquals(MAX_RECENT_TARGETS, next.size)
        assertEquals("new", next.first())
    }
}
