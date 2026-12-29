// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.components

import androidx.compose.foundation.layout.Spacer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType

// Compose's duration scale also applies to these one-shot, interruptible transitions.
@Composable
internal fun tintTo(color: Color): Color =
    animateColorAsState(color, tween(160), label = "tint").value

@Composable
internal fun Modifier.pressFeedback(source: MutableInteractionSource): Modifier {
    val pressed by source.collectIsPressedAsState()
    val depth by animateFloatAsState(
        if (pressed) 1f else 0f, tween(if (pressed) 80 else 160), label = "press",
    )
    return graphicsLayer {
        scaleX = 1f - depth * .025f
        scaleY = scaleX
        translationY = depth * 1.dp.toPx()
    }
}

@Composable
internal fun Modifier.actionClick(enabled: Boolean = true, onClick: () -> Unit): Modifier {
    val source = remember { MutableInteractionSource() }
    return pressFeedback(source).clickable(
        interactionSource = source, indication = androidx.compose.foundation.LocalIndication.current,
        enabled = enabled, role = Role.Button, onClick = onClick,
    )
}

/** Only animate entry. A dismissed prompt or a lost grant must disappear immediately. */
@Composable
internal fun Modifier.panelEntry(): Modifier {
    val progress = remember { Animatable(0f) }
    LaunchedEffect(Unit) { progress.animateTo(1f, tween(200)) }
    return graphicsLayer {
        val remaining = 1f - progress.value
        translationY = 8.dp.toPx() * remaining
        alpha = 1f - .8f * remaining
        scaleX = 1f - .015f * remaining
        scaleY = scaleX
    }
}

/** A single highlight follows the selection, including interrupted changes and RTL. */
@Composable
internal fun Modifier.selectionTrack(index: Int, count: Int, tabs: Boolean = false): Modifier {
    if (index !in 0 until count) return this
    val c = OwnMeshTheme.colors
    val slot by animateFloatAsState(index.toFloat(), tween(220), label = "selection")
    return drawBehind {
        val width = size.width / count
        val start = width * if (layoutDirection == LayoutDirection.Ltr) slot else count - 1 - slot
        if (tabs) {
            val length = minOf(36.dp.toPx(), width * .5f)
            val offset = Offset(start + (width - length) / 2, 0f)
            drawRoundRect(c.accent, offset, Size(length, 3.dp.toPx()), CornerRadius(2.dp.toPx()))
        } else {
            val radius = CornerRadius(if (c.isDark) 10.dp.toPx() else 4.dp.toPx())
            val edge = 1.dp.toPx()
            val offset = Offset(start + edge, edge)
            val bounds = Size((width - 2 * edge).coerceAtLeast(0f), (size.height - 2 * edge).coerceAtLeast(0f))
            drawRoundRect(c.accentSoft, offset, bounds, radius)
            drawRoundRect(c.accent.copy(alpha = .42f), offset, bounds, radius, style = Stroke(edge))
        }
    }
}

@Composable
internal fun Disclosure(
    title: String,
    icon: ImageVector? = null,
    initiallyOpen: Boolean = false,
    summary: (@Composable () -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = OwnMeshTheme.colors
    var open by rememberSaveable { mutableStateOf(initiallyOpen) }
    val angle by animateFloatAsState(if (open) 180f else 0f, tween(180), label = "expand")
    // Resize the slot, never retain outgoing controls (e.g. revoke/reset).
    Column(Modifier.fillMaxWidth().animateContentSize(tween(200))) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable(
                role = Role.Button,
                onClickLabel = stringResource(if (open) R.string.common_hide else R.string.common_show),
            ) { open = !open },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            val tint = tintTo(if (open) c.accent else c.inkPrimary)
            if (icon != null) {
                Icon(icon, null, Modifier.size(20.dp), tint = tint)
                Spacer(Modifier.size(10.dp))
            }
            Text(title, style = OwnMeshType.headline, color = tint, maxLines = 2,
                overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
            if (summary != null) {
                summary()
                Spacer(Modifier.size(10.dp))
            }
            Icon(OwnIcons.Expand, null, Modifier.size(18.dp).graphicsLayer { rotationZ = angle }, tint = c.inkSecondary)
        }
        if (open) Column(content = content)
    }
}
