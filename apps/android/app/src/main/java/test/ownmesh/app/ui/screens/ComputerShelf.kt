// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import android.animation.ValueAnimator
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.PressInteraction
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.boundsInRoot
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import test.ownmesh.app.R
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import test.ownmesh.app.ui.theme.ThreadInk

internal class HomeAction(
    val label: Int,
    val icon: ImageVector,
    val tag: String,
    val enabled: Boolean,
    val run: () -> Unit,
)

internal class HomeComputer(
    val id: String,
    val name: String,
    val platform: String?,
    val status: Int,
    val available: Boolean,
    val actions: List<HomeAction>,
)

/** Lines keeps actions attached to each computer. Focus shares a single action area. */
@Composable
internal fun ComputerShelf(computers: List<HomeComputer>, wide: Boolean, onAdd: () -> Unit, modifier: Modifier) {
    val c = OwnMeshTheme.colors
    val focus = c.isDark
    val scroll = rememberLazyListState()
    var selectedId by rememberSaveable { mutableStateOf<String?>(null) }
    var preview by remember(focus) { mutableStateOf<String?>(null) }
    val selection = computers.firstOrNull { it.id == selectedId } ?: computers.first()
    val current = computers.firstOrNull { it.id == preview } ?: selection
    var panel by remember { mutableStateOf(Rect.Zero) }
    var list by remember { mutableStateOf(Rect.Zero) }
    var button by remember { mutableStateOf(Rect.Zero) }

    BoxWithConstraints(
        modifier.fillMaxSize().padding(bottom = if (wide) 4.dp else 14.dp)
            .onGloballyPositioned { panel = it.boundsInRoot() },
    ) {
        val compact = maxHeight < 280.dp
        val tall = !wide && maxHeight > 450.dp
        val split = wide && focus
        val largeText = LocalDensity.current.fontScale > 1.22f
        val listWidth = if (split) (maxWidth * .35f).coerceAtLeast(180.dp) else maxWidth
        val listHeight = if (focus && !wide) (maxHeight * .56f).coerceAtLeast(96.dp) else maxHeight
        val rowHeight = if (compact) 60.dp else 76.dp
        // LazyColumn publishes a new measurement each pass. Invalidate only for a moving anchor.
        val rowCenter by remember(scroll, current.id) {
            derivedStateOf {
                scroll.layoutInfo.visibleItemsInfo.firstOrNull { it.key == current.id }
                    ?.let { it.offset + it.size / 2f }
            }
        }
        val visible = if (focus) rowCenter else null
        if (visible != null && !panel.isEmpty && !button.isEmpty && !list.isEmpty) {
            val y = visible.coerceIn(0f, list.height)
            val start = Offset(list.right, list.top + y) - panel.topLeft
            val end = if (wide) button.centerLeft else button.topCenter
            val ink = when {
                !current.available || current.actions.first().label == R.string.home_keyRegister -> ThreadInk.Unavailable
                current.status == R.string.home_filesOnly -> ThreadInk.Files
                else -> ThreadInk.Desktop
            }
            FocusThreads(start, end - panel.topLeft, list.bottom - panel.top, wide, ink, preview != null, scroll.isScrollInProgress)
        }

        Column(Modifier.width(listWidth).heightIn(max = listHeight)) {
            if (tall) Spacer(Modifier.height(20.dp))
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(stringResource(R.string.home_title), color = if (focus) c.inkSecondary else c.inkPrimary,
                    style = OwnMeshType.subhead.copy(letterSpacing = if (focus) 1.2.sp else .4.sp))
                Spacer(Modifier.weight(1f).padding(start = 14.dp).height(1.dp).then(if (focus) Modifier.background(c.borderSubtle) else Modifier))
                IconButton(onClick = onAdd) {
                    Icon(OwnIcons.Plus, stringResource(R.string.home_addAnother), Modifier.size(18.dp), tint = c.inkSecondary)
                }
            }
            LazyColumn(
                state = scroll,
                modifier = Modifier.fillMaxWidth().weight(1f, fill = false).onGloballyPositioned { list = it.boundsInRoot() },
            ) {
                itemsIndexed(computers, key = { _, item -> item.id }) { index, item ->
                    if (focus) {
                        val source = remember { MutableInteractionSource() }
                        // A press previews a destination. Dragging the list cancels it and never launches a session.
                        LaunchedEffect(source) {
                            source.interactions.collect { event ->
                                when (event) {
                                    is PressInteraction.Press -> preview = item.id
                                    is PressInteraction.Cancel, is PressInteraction.Release -> if (preview == item.id) preview = null
                                }
                            }
                        }
                        DisposableEffect(source) { onDispose { if (preview == item.id) preview = null } }
                        val active = item == current
                        ComputerTitle(
                            item, active, wide,
                            Modifier.fillMaxWidth().heightIn(min = rowHeight)
                                .testTag("computer_${item.id}")
                                .selectable(selected = selection.id == item.id,
                                    interactionSource = source, indication = null, role = Role.RadioButton,
                                    onClick = { selectedId = item.id })
                                .padding(end = 12.dp, top = 5.dp, bottom = 5.dp),
                        )
                    } else {
                        val single = item.actions.size == 1
                        val inline = !largeText && (wide || single && listWidth >= 325.dp)
                        val prominent = index == 0
                        Column(
                            Modifier.fillMaxWidth().testTag("computer_${item.id}").drawBehind {
                                drawLine(c.borderSubtle, Offset.Zero, Offset(size.width, 0f), 1f)
                                if (index == computers.lastIndex)
                                    drawLine(c.borderSubtle, Offset(0f, size.height - 1), Offset(size.width, size.height - 1), 1f)
                            }.padding(bottom = if (wide) 0.dp else 12.dp),
                        ) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                ComputerTitle(item, prominent, wide,
                                    Modifier.weight(1f).heightIn(min = if (wide) rowHeight else if (prominent) 102.dp else 84.dp))
                                if (inline) ComputerActions(item, false, false, Modifier.fillMaxWidth(if (single) .33f else .53f))
                            }
                            if (!inline) ComputerActions(item, false, false, Modifier.fillMaxWidth().padding(start = 26.dp, bottom = 8.dp))
                        }
                    }
                }
            }
        }
        if (focus) {
            val actionsWidth = if (wide) (maxWidth * .27f).coerceAtLeast(158.dp) else maxWidth
            Column(Modifier.width(actionsWidth).align(if (wide) Alignment.CenterEnd else Alignment.BottomCenter)) {
                if (visible == null) {
                    Text(current.name, style = OwnMeshType.subhead, color = c.inkSecondary,
                        maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(bottom = 6.dp))
                }
                // A revoked or replaced target must cancel a press on the outgoing controls.
                androidx.compose.runtime.key(current.id) {
                    ComputerActions(current, wide, preview != null, Modifier.fillMaxWidth()) { button = it }
                }
            }
        }
    }
}

@Composable
private fun ComputerTitle(item: HomeComputer, prominent: Boolean, wide: Boolean, modifier: Modifier) {
    val c = OwnMeshTheme.colors
    val focus = c.isDark
    val ink = if (prominent && focus || item.available && !focus) c.inkPrimary else c.inkSecondary
    val tone = when {
        !item.available -> c.inkSecondary
        item.status == R.string.home_filesOnly -> c.statusOk
        else -> c.accent
    }
    val title = when {
        focus && !prominent -> OwnMeshType.body
        focus -> OwnMeshType.title2
        prominent && !wide -> OwnMeshType.display
        prominent -> OwnMeshType.title2
        else -> OwnMeshType.title2.copy(fontSize = if (wide) 18.sp else 20.sp)
    }
    Column(
        modifier.drawBehind {
            val center = size.height / 2
            if (focus && prominent) {
                for (x in listOf(2f, 8f)) {
                    drawLine(tone, Offset(x.dp.toPx(), center + 10.dp.toPx()),
                        Offset((x + 6).dp.toPx(), center - 10.dp.toPx()), 4.dp.toPx())
                }
            } else if (focus) {
                drawLine(c.borderStrong, Offset(3.dp.toPx(), center), Offset(16.dp.toPx(), center), 1.dp.toPx())
            } else {
                val line = if (prominent) c.accent else c.borderStrong
                val width = 1.25.dp.toPx()
                val x = 7.dp.toPx()
                val base = center + if (prominent && !wide) 9.dp.toPx() else 2.dp.toPx()
                drawLine(line, Offset(0f, width / 2), Offset(x, width / 2), width)
                drawLine(line, Offset(x, 0f), Offset(x, base), width)
                drawLine(line, Offset(x, base), Offset(x * 2.2f, base), width)
            }
        }.padding(start = 26.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Text(item.name, style = title, color = ink, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Spacer(Modifier.height(3.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (!item.platform.isNullOrBlank()) {
                Text(item.platform, style = OwnMeshType.caption, color = c.inkSecondary, maxLines = 1)
                Spacer(Modifier.width(8.dp))
            }
            Canvas(Modifier.size(6.dp)) {
                if (item.available) drawCircle(c.statusOkDot)
                else drawCircle(c.inkTertiary, style = Stroke(1.dp.toPx()))
            }
            Spacer(Modifier.width(5.dp))
            Text(stringResource(item.status), style = OwnMeshType.caption,
                color = if (focus && prominent && item.available) c.statusOk else c.inkSecondary,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun ComputerActions(
    item: HomeComputer,
    stack: Boolean,
    preview: Boolean,
    modifier: Modifier,
    primaryBounds: (Rect) -> Unit = {},
) {
    val c = OwnMeshTheme.colors
    val first = item.actions.first()
    val second = item.actions.getOrNull(1)
    val measured = Modifier.onGloballyPositioned { primaryBounds(it.boundsInRoot()) }
    if (stack) {
        Column(modifier, verticalArrangement = Arrangement.spacedBy(10.dp)) {
            HomeButton(first, !preview, true, measured.fillMaxWidth())
            if (second != null) HomeButton(second, !preview, false, Modifier.fillMaxWidth())
        }
    } else {
        Row(modifier, horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.End)) {
            val single = second == null && !c.isDark
            val firstSize = if (single) Modifier else Modifier.weight(if (c.isDark) 2.3f else 1.35f)
            HomeButton(first, !preview, true, measured.then(firstSize), single)
            if (second != null) HomeButton(second, !preview, false, Modifier.weight(1f))
        }
    }
}

@Composable
private fun HomeButton(action: HomeAction, committed: Boolean, primary: Boolean, modifier: Modifier, plain: Boolean = false) {
    val c = OwnMeshTheme.colors
    val source = remember(action.tag) { MutableInteractionSource() }
    val held by source.collectIsPressedAsState()
    val motion = ValueAnimator.areAnimatorsEnabled()
    var origin by remember(source) { mutableStateOf(Offset.Unspecified) }
    LaunchedEffect(source) {
        source.interactions.collect { if (it is PressInteraction.Press) origin = it.pressPosition }
    }
    val pressure by animateFloatAsState(if (held) 1f else 0f, tween(if (!motion) 0 else if (held) 80 else 160), label = "Action pressure")
    val fill = if (primary) c.inverse else c.subtle
    val ink = when {
        !action.enabled -> c.inkDisabled
        c.isDark -> if (primary) c.inkInverse else c.inkPrimary
        primary -> if (action.label == R.string.home_checkAgain) c.inkSecondary else c.accent
        else -> c.inkPrimary
    }
    val line = if (primary) c.accent else c.borderStrong
    val crease = remember { Path() }
    val shape = if (c.isDark) Modifier.clip(RoundedCornerShape(11.dp)).background(fill) else Modifier
    Row(
        modifier.testTag(action.tag).graphicsLayer {
            translationY = if (motion) pressure * 1.5.dp.toPx() else 0f
            scaleX = if (motion) 1f - .018f * pressure else 1f
            scaleY = scaleX
        }.then(shape)
            .clickable(enabled = action.enabled && committed, role = Role.Button, interactionSource = source, indication = null, onClick = action.run)
            .heightIn(min = if (c.isDark) 52.dp else 48.dp)
            .drawBehind {
                val spot = if (origin == Offset.Unspecified) center else origin
                if (!c.isDark && !plain) {
                    val bg = if (primary) c.accentSoft else c.subtle
                    drawRect(Brush.verticalGradient(listOf(c.canvas, bg)))
                    val y = size.height - 1.dp.toPx()
                    val bend = if (motion) 4.dp.toPx() * pressure else 0f
                    crease.rewind()
                    crease.moveTo(0f, y)
                    crease.cubicTo(spot.x, y, spot.x, y - bend, size.width, y)
                    drawPath(crease, line, style = Stroke(if (primary) 1.7.dp.toPx() else 1.dp.toPx()))
                    drawLine(line, Offset(size.width - 1.dp.toPx(), y),
                        Offset(size.width - 1.dp.toPx(), y - 6.dp.toPx() - bend), 1.5.dp.toPx())
                }
                if (pressure > 0f) {
                    drawRect(Brush.radialGradient(listOf(c.accent.copy(alpha = .19f * pressure),
                        c.accent.copy(alpha = 0f)), center = spot, radius = 82.dp.toPx()))
                }
            }
            .padding(horizontal = if (c.isDark) 11.dp else 6.dp, vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(action.icon, null, Modifier.size(18.dp), tint = ink)
        Spacer(Modifier.width(6.dp))
        Text(stringResource(action.label), style = OwnMeshType.subhead, color = ink,
            modifier = Modifier.weight(1f, fill = !plain), maxLines = 2, overflow = TextOverflow.Ellipsis)
        if (!plain && (primary || !c.isDark)) {
            Icon(OwnIcons.Forward, null, Modifier.size(16.dp), tint = ink)
        }
    }
}
