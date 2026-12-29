// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import android.animation.ValueAnimator
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.animateOffsetAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.translate
import androidx.compose.ui.graphics.graphicsLayer
import kotlin.math.PI
import kotlin.math.sin
import test.ownmesh.app.ui.theme.ThreadInk

/** Both ends are measured controls. A finite transition changes the tension, never an idle loop. */
@Composable
internal fun BoxScope.FocusThreads(
    start: Offset,
    end: Offset,
    listBottom: Float,
    wide: Boolean,
    ink: ThreadInk,
    held: Boolean,
    scrolling: Boolean,
) = key(wide) {
    val motion = ValueAnimator.areAnimatorsEnabled()
    val ms = if (!motion || scrolling) 0 else if (held) 130 else 260
    val source by animateOffsetAsState(start, tween(ms), label = "Computer")
    val target by animateOffsetAsState(end, tween(ms), label = "Destination")
    val press by animateFloatAsState(if (motion && held) 1f else 0f, tween(ms), label = "Tension")
    val quiet by animateFloatAsState(if (ink == ThreadInk.Unavailable) 1f else 0f, tween(ms), label = "Availability")
    val files by animateFloatAsState(if (ink == ThreadInk.Files) 1f else 0f, tween(ms), label = "Access")
    val shadow by animateColorAsState(ink.shadow, tween(ms), label = "Thread shadow")
    val light by animateColorAsState(ink.light, tween(ms), label = "Thread tip")
    val color by animateColorAsState(ink.body, tween(ms), label = "Thread body")
    val depth by animateColorAsState(ink.deep, tween(ms), label = "Thread depth")
    val path = remember { Path() }
    Canvas(Modifier.matchParentSize().clipToBounds().graphicsLayer()) {
        val left = if (wide) source.x else 0f
        val top = if (wide) 0f else listBottom
        val w = if (wide) target.x - left else size.width
        val h = if (wide) size.height else target.y - top
        if (w < 54 * density || h < 48 * density) return@Canvas
        val x0 = source.x - left - (if (wide) 5 else 8) * density
        val y0 = source.y - top
        val x1 = target.x - left - (if (wide) 9 else 0) * density
        val y1 = target.y - top - (if (wide) 0 else 8) * density
        val line = Stroke(maxOf(.76f * density, minOf(w, h) / 250))
        val gradient = Brush.horizontalGradient(
            0f to shadow, .18f to color, .4f + .075f * press to light,
            .56f + .075f * press to color, .78f to depth, 1f to light,
            startX = 0f, endX = w,
        )
        val twist = .11f * (1f - 2 * files - .55f * quiet) - .038f * press
        translate(left, top) {
            for (i in 0 until 42) {
                val v = i / 41f
                val s = (2 * v - 1) * (1f - .21f * press - .22f * quiet)
                val middle = sin(v * PI).toFloat()
                val lift = -.038f * press
                path.rewind()
                path.moveTo(x0, y0)
                // The two middle controls mirror one another to keep the light continuous across joins.
                if (wide) {
                    val jointX = w * (.35f - .13f * s)
                    val jointY = h * (.45f + .28f * s + lift)
                    val leadX = w * (.53f - .14f * s)
                    val leadY = h * (.67f + .85f * s + twist)
                    path.cubicTo(.08f * w, y0, jointX - .42f * (leadX - jointX),
                        jointY - .42f * (leadY - jointY), jointX, jointY)
                    val px = w * (.52f + .14f * s)
                    val py = h * (.22f - .8f * s - twist)
                    val mx = w * (.7f + .08f * s)
                    val my = h * (.38f - .18f * s - lift)
                    path.cubicTo(leadX, leadY, px, py, mx, my)
                    path.cubicTo(2 * mx - px, 2 * my - py, w * .86f, y1, x1, y1)
                } else {
                    val px = w * (.97f + .025f * s)
                    val py = h * (.28f + .44f * s)
                    val mx = w * (.63f + .19f * s)
                    val my = h * (.36f + .17f * s + lift)
                    path.cubicTo(x0, h * .1f, px, py, mx, my)
                    val qx = w * (.13f - .12f * s)
                    val qy = h * (-.06f + .1f * s - twist)
                    val nx = w * (.095f + .04f * s)
                    val ny = h * (.36f - .18f * s)
                    path.cubicTo(2 * mx - px, 2 * my - py, qx, qy, nx, ny)
                    path.cubicTo(2 * nx - qx, 2 * ny - qy, x1, h * (.68f + .13f * s), x1, y1)
                }
                val alpha = (.42f + .54f * middle) * (if (i % 4 == 0) 1f else 1f - quiet)
                if (alpha > 0f) drawPath(path, gradient, alpha = alpha, style = line)
            }
            drawLine(color, Offset(x0 - 1.5f * density, y0 + 4 * density), Offset(x0 + 1.5f * density, y0 - 4 * density), 2.5f * density)
            drawCircle(light, 2.5f * density, Offset(x1, y1))
        }
    }
}
