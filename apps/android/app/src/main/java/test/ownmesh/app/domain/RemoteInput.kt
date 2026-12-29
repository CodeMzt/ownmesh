// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.domain

/**
 * Pure input helpers for the mobile remote surface (07 §3.6 移动端操作约定).
 * No Android imports: gesture, IME and viewport math stay unit-testable.
 */
object RemoteInput {
    const val BUTTON_LEFT = 1
    const val BUTTON_MIDDLE = 2
    const val BUTTON_RIGHT = 4
    const val WHEEL_UP = 8
    const val WHEEL_DOWN = 16
    const val WHEEL_LEFT = 32
    const val WHEEL_RIGHT = 64

    const val KEY_BACKSPACE = 0xFF08
    const val KEY_TAB = 0xFF09
    const val KEY_RETURN = 0xFF0D
    const val KEY_ESCAPE = 0xFF1B
    const val KEY_LEFT = 0xFF51
    const val KEY_UP = 0xFF52
    const val KEY_RIGHT = 0xFF53
    const val KEY_DOWN = 0xFF54
    const val KEY_SHIFT_L = 0xFFE1
    const val KEY_CTRL_L = 0xFFE3
    const val KEY_ALT_L = 0xFFE9
    const val KEY_SUPER_L = 0xFFEB

    /** At most this many characters are injected per IME commit; longer pastes go through the clipboard. */
    const val MAX_TEXT_PER_COMMIT = 256

    /**
     * X11 keysym for one Unicode code point. Latin-1 printables map directly; everything else
     * (CJK, emoji) uses the 0x01000000 Unicode keysym range understood by common RFB servers.
     */
    fun keysymForCodePoint(cp: Int): Int? = when {
        cp == '\n'.code || cp == '\r'.code -> KEY_RETURN
        cp == '\t'.code -> KEY_TAB
        cp in 0x20..0x7E || cp in 0xA0..0xFF -> cp
        cp < 0x20 || cp in 0x7F..0x9F -> null
        cp in 0xD800..0xDFFF -> null
        cp in 0x100..0x10FFFF -> 0x01000000 + cp
        else -> null
    }

    fun keysymsForText(text: String): List<Int> {
        val out = ArrayList<Int>(text.length)
        var i = 0
        while (i < text.length) {
            val cp = text.codePointAt(i)
            keysymForCodePoint(cp)?.let(out::add)
            i += Character.charCount(cp)
        }
        return out
    }

    /**
     * Difference between what the IME had committed before and now. Only committed text is
     * compared (composition/candidates are never sent). Correction = backspaces + insertion.
     */
    data class TextEdit(val backspaces: Int, val inserted: String) {
        val isEmpty: Boolean get() = backspaces == 0 && inserted.isEmpty()
    }

    fun diffCommitted(before: String, after: String): TextEdit {
        var prefix = 0
        val max = minOf(before.length, after.length)
        while (prefix < max && before[prefix] == after[prefix]) prefix++
        // Never split a surrogate pair.
        if (prefix > 0 && Character.isHighSurrogate(before[prefix - 1]) && prefix < before.length) prefix--
        val removed = before.substring(prefix)
        return TextEdit(removed.codePointCount(0, removed.length), after.substring(prefix))
    }

    /** Wheel button for a scroll step; positive dy = content moves up = wheel down. */
    fun wheelButton(vertical: Boolean, positive: Boolean): Int =
        if (vertical) (if (positive) WHEEL_DOWN else WHEEL_UP) else (if (positive) WHEEL_RIGHT else WHEEL_LEFT)

    /** Accumulates finger travel into whole wheel steps (one step per [stepPx]). */
    class ScrollAccumulator(private val stepPx: Float) {
        private var acc = 0f
        fun add(delta: Float): Int {
            acc += delta
            val steps = (acc / stepPx).toInt()
            acc -= steps * stepPx
            return steps
        }
        fun reset() { acc = 0f }
    }
}

/** One-shot modifier latch for the shortcut bar: Ctrl/Alt/Shift/Super apply to the next key only. */
data class ModifierLatch(val ctrl: Boolean = false, val alt: Boolean = false, val shift: Boolean = false, val superKey: Boolean = false) {
    val keysyms: List<Int>
        get() = buildList {
            if (ctrl) add(RemoteInput.KEY_CTRL_L)
            if (alt) add(RemoteInput.KEY_ALT_L)
            if (shift) add(RemoteInput.KEY_SHIFT_L)
            if (superKey) add(RemoteInput.KEY_SUPER_L)
        }
    val any: Boolean get() = ctrl || alt || shift || superKey

    fun toggle(keysym: Int): ModifierLatch = when (keysym) {
        RemoteInput.KEY_CTRL_L -> copy(ctrl = !ctrl)
        RemoteInput.KEY_ALT_L -> copy(alt = !alt)
        RemoteInput.KEY_SHIFT_L -> copy(shift = !shift)
        RemoteInput.KEY_SUPER_L -> copy(superKey = !superKey)
        else -> this
    }

    companion object {
        val NONE = ModifierLatch()
        fun isModifier(keysym: Int): Boolean =
            keysym == RemoteInput.KEY_CTRL_L || keysym == RemoteInput.KEY_ALT_L ||
                keysym == RemoteInput.KEY_SHIFT_L || keysym == RemoteInput.KEY_SUPER_L
    }
}

/** Store the visible desktop centre in frame coordinates, independent of window size. */
data class ViewportCamera(
    val fill: Boolean = false,
    val zoom: Float = 1f,
    val centreX: Float = 0.5f,
    val centreY: Float = 0.5f,
) {
    val isFit: Boolean get() = !fill && zoom <= 1.001f
}

/** Clipping one frame against the letterbox must not shift the next frame's pinch origin. */
internal class ViewportPinch(
    private val start: ViewportTransform, val span: Float, val x: Float, val y: Float,
) {
    fun project(currentSpan: Float, cx: Float, cy: Float): ViewportTransform {
        val factor = if (span > 0f && currentSpan > 0f) currentSpan / span else 1f
        return start.zoomBy(factor, x, y).panBy(cx - x, cy - y)
    }
}

/** Full window dimensions set the scale. The IME only reduces the visible area. */
class ViewportLayout(
    val width: Float, val height: Float, val frameWidth: Int, val frameHeight: Int,
    fullWidth: Float = width, fullHeight: Float = height, private val alignTop: Boolean = false,
) {
    private val actualFit = minOf(width / frameWidth, height / frameHeight)
    private val normalFit = minOf(fullWidth / frameWidth, fullHeight / frameHeight)
    private val normalFill = maxOf(fullWidth / frameWidth, fullHeight / frameHeight)
    val hasBars: Boolean get() = normalFill > normalFit * 1.08f

    fun constrain(t: ViewportTransform) = t.clamped(width, height, frameWidth, frameHeight, alignTop)

    /** A relative click needs a visible target. Letterbox and the portrait trackpad are not desktop pixels. */
    fun anchorIfHidden(transform: ViewportTransform, pointer: DesktopPoint?): DesktopPoint? {
        if (pointer != null && pointer.x in 0 until frameWidth && pointer.y in 0 until frameHeight) {
            val (x, y) = transform.toScreen(pointer.x, pointer.y, width, height, frameWidth, frameHeight)
            if (x >= 0f && x < width && y >= 0f && y < height) return null
        }
        val centre = capture(transform, ViewportCamera())
        return DesktopPoint(
            (centre.centreX * frameWidth).toInt().coerceIn(0, frameWidth - 1),
            (centre.centreY * frameHeight).toInt().coerceIn(0, frameHeight - 1),
        )
    }

    fun project(camera: ViewportCamera): ViewportTransform {
        val pixels = if (camera.fill) normalFill else normalFit * camera.zoom
        val scale = pixels / actualFit
        return constrain(ViewportTransform(
            scale,
            width * (1f - scale) / 2 + (0.5f - camera.centreX) * pixels * frameWidth,
            height * (1f - scale) / 2 + (0.5f - camera.centreY) * pixels * frameHeight,
        ))
    }

    fun capture(t: ViewportTransform, previous: ViewportCamera): ViewportCamera {
        val pixels = t.scale * actualFit
        val fill = previous.fill && kotlin.math.abs(pixels / normalFill - 1f) < 0.001f
        return ViewportCamera(
            fill = fill,
            zoom = (pixels / normalFit).coerceIn(1f, ViewportTransform.MAX_SCALE),
            centreX = 0.5f + (width * (1f - t.scale) / 2 - t.offsetX) / (pixels * frameWidth),
            centreY = if (height >= pixels * frameHeight) 0.5f
                else 0.5f + (height * (1f - t.scale) / 2 - t.offsetY) / (pixels * frameHeight),
        )
    }
}

/**
 * Local zoom/pan of the remote frame inside a fixed viewport. The frame is first fitted
 * (ContentScale.Fit), then scaled by [scale] around the viewport origin and shifted by
 * [offsetX]/[offsetY] (screen px). Zoom never changes the remote resolution.
 */
data class ViewportTransform(val scale: Float = 1f, val offsetX: Float = 0f, val offsetY: Float = 0f) {
    val isFit: Boolean get() = scale <= 1.001f

    companion object {
        const val MIN_SCALE = 1f
        const val MAX_SCALE = 5f
        val FIT = ViewportTransform()

        private fun fitted(viewW: Float, viewH: Float, frameW: Int, frameH: Int): Triple<Float, Float, Float> {
            val fit = minOf(viewW / frameW, viewH / frameH)
            val w = frameW * fit
            val h = frameH * fit
            return Triple(fit, (viewW - w) / 2f, (viewH - h) / 2f)
        }
    }

    /** Smaller content stays centered, or top-aligned to leave room for the thumb in portrait. */
    fun clamped(viewW: Float, viewH: Float, frameW: Int, frameH: Int, alignTop: Boolean = false): ViewportTransform {
        if (viewW <= 0 || viewH <= 0 || frameW <= 0 || frameH <= 0) return FIT
        val s = scale.coerceAtLeast(MIN_SCALE)
        val (fit, left, top) = fitted(viewW, viewH, frameW, frameH)
        val contentW = frameW * fit * s
        val contentH = frameH * fit * s
        fun clampAxis(offset: Float, origin: Float, content: Float, view: Float): Float {
            val start = origin * s + offset
            return if (content <= view) {
                (view - content) / 2f - origin * s
            } else {
                val minStart = view - content
                start.coerceIn(minStart, 0f) - origin * s
            }
        }
        val y = if (alignTop && contentH <= viewH) -top * s else clampAxis(offsetY, top, contentH, viewH)
        return ViewportTransform(s, clampAxis(offsetX, left, contentW, viewW), y)
    }

    /** Double-tap is local to visible desktop pixels. The caller applies the normal edge constraints. */
    fun inspectAt(x: Float, y: Float, viewW: Float, viewH: Float, frameW: Int, frameH: Int): ViewportTransform? {
        if (toDesktop(x, y, viewW, viewH, frameW, frameH) == null) return null
        return if (isFit) zoomBy(if (viewW > viewH) 1.8f else 2.5f, x, y) else FIT
    }

    /** Pinch around a focal point (screen px), keeping the focal content point fixed. */
    fun zoomBy(factor: Float, focusX: Float, focusY: Float): ViewportTransform {
        val next = (scale * factor).coerceIn(MIN_SCALE, maxOf(MAX_SCALE, scale))
        val applied = next / scale
        return ViewportTransform(next, focusX - (focusX - offsetX) * applied, focusY - (focusY - offsetY) * applied)
    }

    fun panBy(dx: Float, dy: Float): ViewportTransform = copy(offsetX = offsetX + dx, offsetY = offsetY + dy)

    /** Desktop pixel -> screen px inside the viewport. */
    fun toScreen(px: Int, py: Int, viewW: Float, viewH: Float, frameW: Int, frameH: Int): Pair<Float, Float> {
        val (fit, left, top) = fitted(viewW, viewH, frameW, frameH)
        return Pair((left + px * fit) * scale + offsetX, (top + py * fit) * scale + offsetY)
    }

    /** Screen px -> desktop pixel, or null outside the frame (letterbox never reaches the host). */
    fun toDesktop(x: Float, y: Float, viewW: Float, viewH: Float, frameW: Int, frameH: Int): DesktopPoint? {
        if (!x.isFinite() || !y.isFinite() || viewW <= 0 || viewH <= 0 || frameW <= 0 || frameH <= 0) return null
        val (fit, left, top) = fitted(viewW, viewH, frameW, frameH)
        val fx = ((x - offsetX) / scale - left) / fit
        val fy = ((y - offsetY) / scale - top) / fit
        if (fx < 0 || fx >= frameW || fy < 0 || fy >= frameH) return null
        return DesktopPoint(fx.toInt(), fy.toInt())
    }

    /**
     * Pan so the desktop point stays inside the visible rect with [margin] px (edge auto-pan).
     * [visibleH] can be smaller than the viewport when the soft keyboard covers the bottom.
     */
    fun follow(point: DesktopPoint, viewW: Float, viewH: Float, visibleH: Float, frameW: Int, frameH: Int, margin: Float): ViewportTransform {
        if (isFit && visibleH >= viewH) return this
        val (sx, sy) = toScreen(point.x, point.y, viewW, viewH, frameW, frameH)
        var dx = 0f
        var dy = 0f
        val bottom = visibleH.coerceAtMost(viewH)
        if (sx < margin) dx = margin - sx else if (sx > viewW - margin) dx = viewW - margin - sx
        if (sy < margin) dy = margin - sy else if (sy > bottom - margin) dy = bottom - margin - sy
        if (dx == 0f && dy == 0f) return this
        return panBy(dx, dy)
    }
}
