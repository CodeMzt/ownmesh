// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import test.ownmesh.app.ui.components.actionClick
import test.ownmesh.app.ui.components.panelEntry
import test.ownmesh.app.ui.components.tintTo
import android.animation.ValueAnimator
import android.content.res.Configuration
import android.view.KeyEvent as AndroidKeyEvent
import android.view.inputmethod.EditorInfo
import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imeAnimationTarget
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.isImeVisible
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.structuralEqualityPolicy
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.util.lerp
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.input.pointer.PointerType
import androidx.compose.ui.input.pointer.isPrimaryPressed
import androidx.compose.ui.input.pointer.isSecondaryPressed
import androidx.compose.ui.input.pointer.isTertiaryPressed
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.filterNotNull
import test.ownmesh.app.R
import test.ownmesh.app.domain.DesktopPoint
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.PermissionPolicy
import test.ownmesh.app.domain.QualityPreset
import test.ownmesh.app.domain.RemoteDesktopPolicy
import test.ownmesh.app.domain.RemoteError
import test.ownmesh.app.domain.RemoteInput
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.ViewportCamera
import test.ownmesh.app.domain.ViewportLayout
import test.ownmesh.app.domain.ViewportPinch
import test.ownmesh.app.domain.ViewportTransform
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnTextField
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import kotlin.math.abs
import kotlin.math.hypot
import kotlin.math.min

/** Callbacks of the immersive remote surface; grouped so the call site stays readable. */
class RemoteActions(
    val onRetry: () -> Unit,
    val onSubmitPassword: (String, Boolean) -> Unit,
    val onForgetPassword: () -> Unit = {},
    val onTakeControl: () -> Unit,
    val onReleaseControl: () -> Unit,
    val onQuality: (QualityPreset) -> Unit,
    val onDisplay: (Int) -> Unit,
    val onPointerRelative: (Int, Int) -> Unit,
    val onPointerClick: (DesktopPoint?, Int) -> Unit,
    val onButtons: (Int) -> Unit,
    val onScroll: (Int, Int) -> Unit,
    val onPointerAbsolute: (DesktopPoint, Int) -> Unit,
    val onKey: (Int) -> Unit,
    val onKeyEvent: (Int, Boolean) -> Unit,
    val onText: (RemoteInput.TextEdit) -> Unit,
    val onClipboardSend: (String) -> Unit,
    val onReleaseHeld: () -> Unit,
    val onDismissNotice: () -> Unit,
    val onDismissGestureHint: () -> Unit = {},
    /** Ends the session and leaves the surface. */
    val onExit: () -> Unit,
)

private val ScrollHandleHeight = 128.dp

// The first snapshot is the current position, not a move (including after taking control).
internal fun pointerMoves(pointer: () -> DesktopPoint?) = snapshotFlow(pointer).drop(1).filterNotNull()

/** Shared by the touch surface and both scroll handles. Never gates mouse events or releases. */
private class TouchTarget {
    var ready = false
    var anchor: () -> DesktopPoint? = { null }

    fun prepare(actions: RemoteActions): Boolean {
        if (!ready) return false
        val point = anchor() ?: return true
        actions.onPointerAbsolute(point, 0)
        return false
    }
}

/** Keeps a sentinel before the caret so a backspace on an "empty" field still reaches the host. */
private const val IME_SENTINEL = "  "
private val ESC_TAB = listOf("Esc" to RemoteInput.KEY_ESCAPE, "Tab" to RemoteInput.KEY_TAB)
private val MODIFIER_KEYS = listOf(
    "Ctrl" to RemoteInput.KEY_CTRL_L,
    "Alt" to RemoteInput.KEY_ALT_L,
    "Shift" to RemoteInput.KEY_SHIFT_L,
    "Win" to RemoteInput.KEY_SUPER_L,
)
private val ARROW_KEYS = listOf(
    "←" to RemoteInput.KEY_LEFT,
    "↑" to RemoteInput.KEY_UP,
    "↓" to RemoteInput.KEY_DOWN,
    "→" to RemoteInput.KEY_RIGHT,
)
private val EDIT_KEYS = listOf("⌫" to RemoteInput.KEY_BACKSPACE, "↵" to RemoteInput.KEY_RETURN)
private val SHORTCUTS = ESC_TAB + MODIFIER_KEYS + ARROW_KEYS + EDIT_KEYS
private val KEYPAD = MODIFIER_KEYS + ARROW_KEYS + ESC_TAB + EDIT_KEYS

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RemoteScreen(state: AppUiState, frame: () -> FrameSnapshot?, pointer: () -> DesktopPoint?, actions: RemoteActions) {
    // Only geometry and presence affect layout. Pixel updates belong to the image alone.
    val frameSize = remember(frame) {
        derivedStateOf(structuralEqualityPolicy()) { frame()?.let { IntSize(it.width, it.height) } }
    }.value
    val remote = state.remote
    val connected = remote.stage == RemoteStage.CONNECTED
    val controlling = remote.ownership == InputOwnership.CONTROLLING
    val inputAllowed = RemoteDesktopPolicy.gateInput(remote, remote.nativeAvailable && connected)
    var camera by remember(remote.targetId) { mutableStateOf(ViewportCamera()) }
    var preview by remember(remote.targetId) { mutableStateOf<ViewportCamera?>(null) }
    val touchTarget = remember(remote.targetId) { TouchTarget() }
    // A disconnect dismisses old controls and any unsent clipboard draft.
    var morePanel by remember(remote.targetId, remote.stage) { mutableStateOf(false) }
    var keyboardWanted by remember { mutableStateOf(false) }
    val imeVisible = WindowInsets.isImeVisible
    val keyboard = LocalSoftwareKeyboardController.current
    val imeFocus = remember { FocusRequester() }
    val surfaceFocus = remember { FocusRequester() }

    val landscape = LocalConfiguration.current.orientation == Configuration.ORIENTATION_LANDSCAPE
    val window = LocalActivity.current?.takeUnless { it.isInMultiWindowMode }?.window
    val immersive = connected && landscape && window != null
    val fullView = immersive && !controlling && frameSize != null && !imeVisible
    if (immersive) {
        LifecycleResumeEffect(window) {
            val view = window.decorView
            val bars = WindowCompat.getInsetsController(window, view)
            val status = WindowInsetsCompat.Type.statusBars()
            val wasVisible = ViewCompat.getRootWindowInsets(view)?.isVisible(status) != false
            if (wasVisible) bars.hide(status)
            onPauseOrDispose { if (wasVisible) bars.show(status) }
        }
        // Only view-only sessions can borrow the navigation edge. A swipe shows
        // the system bars over the picture without moving the zoom anchor.
        if (fullView) LifecycleResumeEffect(window) {
            val view = window.decorView
            val bars = WindowCompat.getInsetsController(window, view)
            val nav = WindowInsetsCompat.Type.navigationBars()
            val wasVisible = ViewCompat.getRootWindowInsets(view)?.isVisible(nav) != false
            val previous = bars.systemBarsBehavior
            bars.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            bars.hide(nav)
            onPauseOrDispose {
                bars.systemBarsBehavior = previous
                if (wasVisible) bars.show(nav)
            }
        }
    }

    // Losing control closes the keyboard; a dropped keyboard is not reopened by itself.
    LaunchedEffect(inputAllowed) {
        if (!inputAllowed) {
            keyboardWanted = false
            keyboard?.hide()
        }
    }
    LaunchedEffect(imeVisible) { if (!imeVisible) keyboardWanted = false }
    LaunchedEffect(keyboardWanted, inputAllowed) {
        if (keyboardWanted && inputAllowed) {
            runCatching { imeFocus.requestFocus() }
            keyboard?.show()
        } else if (inputAllowed) {
            runCatching { surfaceFocus.requestFocus() }
        }
    }

    // Back: close panel/keyboard first, then release control, then leave (07 §3.6).
    BackHandler {
        when {
            morePanel -> morePanel = false
            keyboardWanted || imeVisible -> { keyboardWanted = false; keyboard?.hide() }
            controlling -> actions.onReleaseControl()
            else -> actions.onExit()
        }
    }

    BoxWithConstraints(Modifier.fillMaxSize().background(OwnMeshTheme.colors.canvas).testTag("remote_surface")
        .onPreviewKeyEvent { event ->
            val key = event.nativeKeyEvent
            if (!controlling || key.keyCode != AndroidKeyEvent.KEYCODE_CTRL_RIGHT) return@onPreviewKeyEvent false
            if (event.type == KeyEventType.KeyDown && key.repeatCount == 0) actions.onReleaseControl()
            true
        }
        .then(if (immersive) Modifier else Modifier.statusBarsPadding())
        .then(if (fullView) Modifier else Modifier.navigationBarsPadding()).displayCutoutPadding()) {
        val wide = connected && maxWidth > maxHeight
        val viewing = wide && !controlling && frameSize != null
        val passwordTyping = remote.passwordPromptVisible && imeVisible && maxWidth > maxHeight
        val keyboardOpen = inputAllowed && (keyboardWanted || imeVisible)
        // Use spare width for the controls. On narrower displays keep more of the desktop legible.
        val rail = when {
            !wide || viewing -> 0.dp
            frameSize == null || frameSize.height <= 0 -> 120.dp
            else -> (maxWidth - maxHeight * (frameSize.width.toFloat() / frameSize.height)).coerceIn(92.dp, 120.dp)
        }
        val density = LocalDensity.current
        val toolsWidth = if (wide && keyboardOpen) {
            // Read the keyboard's destination once, so the keypad keeps its shape as the IME moves.
            val keyboardHeight = with(density) { WindowInsets.imeAnimationTarget.getBottom(this).toDp() }
            val compact = maxHeight - keyboardHeight >= 184.dp && density.fontScale <= 1.15f
            minOf(if (compact) 228.dp else 300.dp, maxWidth * .48f)
        } else rail
        val fullWidth = with(density) { (maxWidth - rail).toPx() }
        val fullHeight = with(density) { (if (wide) maxHeight else maxHeight - 112.dp).toPx().coerceAtLeast(1f) }
        val canFill = frameSize != null && ViewportLayout(fullWidth, fullHeight, frameSize.width, frameSize.height).hasBars
        val framing = connected && !controlling && frameSize != null
        val step = maxOf(if (wide) 1.8f else 2.5f, camera.zoom * 1.34f).coerceAtMost(4f)
        val zoomLabel = when {
            !camera.isFit -> R.string.remote_fit
            framing -> R.string.remote_frame
            canFill -> R.string.remote_fill
            else -> null
        }
        val toggleZoom = {
            camera = if (framing && camera.isFit) ViewportCamera(zoom = step) else ViewportCamera(fill = camera.isFit)
        }
        val zoomModifier = Modifier.testTag("remote_fit").then(if (framing)
            Modifier.pointerInput(remote.targetId, camera, wide, fullWidth, fullHeight, frameSize?.width, frameSize?.height) {
                // The grip belongs solely to the local camera. Once dragged, returning to the
                // starting point cancels it and also suppresses the underlying button's tap.
                val range = minOf(170.dp.toPx(), fullWidth * .48f)
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    var dragged = false
                    try {
                        while (true) {
                            val event = awaitPointerEvent()
                            val point = event.changes.singleOrNull() ?: break
                            if (point.id != down.id || point.isConsumed) break
                            if (!point.pressed) {
                                if (dragged) {
                                    point.consume()
                                    preview?.let { camera = it }
                                }
                                break
                            }
                            val delta = point.position - down.position
                            val nearStart = delta.getDistance() <= viewConfiguration.touchSlop
                            if (!dragged && nearStart) continue
                            dragged = true
                            point.consume()
                            val pull = (-delta.x / range).coerceIn(0f, 1f)
                            preview = if (nearStart || delta.x > viewConfiguration.touchSlop) null else ViewportCamera(
                                zoom = step,
                                centreX = 1f - pull,
                                centreY = (.5f + delta.y / range).coerceIn(0f, 1f),
                            )
                        }
                    } finally {
                        preview = null
                    }
                }
            } else Modifier)
        val focusColor = OwnMeshTheme.colors.accent
        val toggleKeyboard: () -> Unit = {
            keyboardWanted = !keyboardOpen
            if (!keyboardWanted) keyboard?.hide()
        }
        Column(Modifier.fillMaxSize().padding(end = toolsWidth).imePadding()) {
            if (!wide && !passwordTyping) TopStrip(state, onMore = { morePanel = !morePanel }, onExit = actions.onExit)
            BoxWithConstraints(Modifier.weight(1f).fillMaxWidth().clipToBounds()) {
                val viewW = with(density) { maxWidth.toPx() }
                val viewH = with(density) { maxHeight.toPx() }
                val fw = frameSize?.width ?: 0
                val fh = frameSize?.height ?: 0
                val normalHeight = if (wide || keyboardOpen) fullHeight else viewH.coerceAtLeast(1f)
                val layout = remember(viewW, viewH, fw, fh, fullWidth, normalHeight, wide) {
                    ViewportLayout(
                        viewW.coerceAtLeast(1f), viewH.coerceAtLeast(1f), fw.coerceAtLeast(1), fh.coerceAtLeast(1),
                        fullWidth, normalHeight, alignTop = !wide,
                    )
                }
                val visible = layout.project(camera)
                val canPoint = inputAllowed && fw > 0 && fh > 0 && viewW > 0 && viewH > 0
                // Only a click, drag or scroll needs to check for a hidden cursor.
                SideEffect {
                    touchTarget.ready = canPoint
                    touchTarget.anchor = { layout.anchorIfHidden(visible, pointer()) }
                }
                // The first accepted pointer event initializes the host cursor before any tap.
                // Browsing a zoomed desktop never moves the remote pointer on its own.
                LaunchedEffect(canPoint, remote.targetId) {
                    if (canPoint && pointer() == null) layout.anchorIfHidden(visible, null)?.let { actions.onPointerAbsolute(it, 0) }
                }
                val trackpad = if (!wide && fw > 0 && fh > 0) {
                    val bottom = visible.toScreen(0, fh, viewW, viewH, fw, fh).second
                    with(density) { (viewH - bottom).coerceAtLeast(0f).toDp() }
                } else 0.dp
                val handleGap = (trackpad - ScrollHandleHeight) / 2
                val roomForHint = handleGap >= 80.dp
                val noticeTop = if (roomForHint) maxHeight - trackpad else 0.dp
                // Keep observing through rotation and IME animation. Only real pointer
                // motion can change the zoomed camera, using the latest viewport.
                val latestPointer by rememberUpdatedState(pointer)
                val latestLayout by rememberUpdatedState(layout)
                val projection by rememberUpdatedState(visible)
                LaunchedEffect(canPoint, touchTarget, density) {
                    if (!canPoint) return@LaunchedEffect
                    val margin = with(density) { 48.dp.toPx() }
                    pointerMoves { latestPointer() }.collect { point ->
                        if (projection.isFit) return@collect
                        val current = latestLayout
                        val next = projection.follow(
                            point, current.width, current.height, current.height,
                            current.frameWidth, current.frameHeight, min(current.height / 4, margin),
                        )
                        if (next === projection) return@collect
                        val followed = current.constrain(next)
                        if (followed != projection) camera = current.capture(followed, camera)
                    }
                }
                Viewport(
                    frame = frame,
                    frameSize = frameSize,
                    connected = connected,
                    controlling = inputAllowed,
                    transform = visible,
                    onTransform = { next -> layout.constrain(next).also { camera = layout.capture(it, camera) } },
                    pointer = pointer,
                    touchTarget = touchTarget,
                    viewW = viewW,
                    viewH = viewH,
                    actions = actions,
                    modifier = Modifier
                        .fillMaxSize()
                        .drawWithContent {
                            drawContent()
                            val aim = preview ?: return@drawWithContent
                            if (fw <= 0 || fh <= 0) return@drawWithContent
                            // Project the proposed viewport back onto the fitted, unmodified desktop.
                            val next = layout.project(aim)
                            val ratio = visible.scale / next.scale
                            val corner = Offset(visible.offsetX - next.offsetX * ratio, visible.offsetY - next.offsetY * ratio)
                            val first = visible.toScreen(0, 0, viewW, viewH, fw, fh)
                            val last = visible.toScreen(fw, fh, viewW, viewH, fw, fh)
                            val rect = Rect(corner, size * ratio).intersect(Rect(first.first, first.second, last.first, last.second))
                            drawRect(Color.White, rect.topLeft, rect.size, style = Stroke(3.dp.toPx()))
                            drawRect(focusColor, rect.topLeft, rect.size, style = Stroke(1.6.dp.toPx()))
                        }
                        .focusRequester(surfaceFocus)
                        .onPreviewKeyEvent { event ->
                            // External keyboard while the soft keyboard is closed: forward key down/up.
                            if (!inputAllowed) return@onPreviewKeyEvent false
                            val native = event.nativeKeyEvent
                            if (native.keyCode == AndroidKeyEvent.KEYCODE_BACK) return@onPreviewKeyEvent false
                            val keysym = keysymFor(native) ?: return@onPreviewKeyEvent false
                            when (event.type) {
                                KeyEventType.KeyDown -> if (native.repeatCount == 0) actions.onKeyEvent(keysym, true) else { actions.onKeyEvent(keysym, false); actions.onKeyEvent(keysym, true) }
                                KeyEventType.KeyUp -> actions.onKeyEvent(keysym, false)
                                else -> return@onPreviewKeyEvent false
                            }
                            true
                        }
                        .focusable(),
                )
                SessionOverlay(state, actions, passwordTyping)
                if (inputAllowed && frameSize != null && !wide) {
                    OneHandScrollHandle(
                        prepare = { touchTarget.prepare(actions) },
                        onScroll = actions.onScroll,
                        modifier = Modifier
                            .align(if (handleGap >= 0.dp) Alignment.BottomEnd else Alignment.CenterEnd)
                            .padding(end = 6.dp, bottom = handleGap.coerceAtLeast(0.dp))
                            .testTag("remote_scroll_handle"),
                    )
                }
                if (state.remoteNoticeKey != null && remote.stage == RemoteStage.CONNECTED) {
                    Row(
                        Modifier
                            .align(Alignment.TopCenter)
                            .padding(top = noticeTop)
                            .padding(10.dp)
                            .widthIn(max = 520.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(OwnMeshTheme.colors.glassFloat)
                            .padding(start = 12.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(keyText(state.remoteNoticeKey), style = OwnMeshType.callout, color = OwnMeshTheme.colors.inkPrimary, modifier = Modifier.weight(1f, fill = false))
                        RemoteTextButton(stringResource(R.string.common_close), onClick = actions.onDismissNotice)
                    }
                } else if (inputAllowed && roomForHint && !state.prefs.remoteGestureHintDismissed) {
                    Row(
                        Modifier
                            .align(Alignment.TopCenter)
                            .padding(top = noticeTop)
                            .padding(10.dp)
                            .widthIn(max = 520.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(OwnMeshTheme.colors.glassFloat)
                            .padding(start = 12.dp, end = 4.dp, top = 2.dp, bottom = 2.dp)
                            .testTag("remote_gesture_hint"),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            stringResource(R.string.remote_gestureHintShort),
                            style = OwnMeshType.caption,
                            color = OwnMeshTheme.colors.inkPrimary,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        RemoteTextButton(stringResource(R.string.common_close), onClick = actions.onDismissGestureHint)
                    }
                }
            }
            if (!wide && keyboardOpen) {
                ShortcutBar(modifiers = remote.modifiers, onKey = actions.onKey)
            }
            if (!wide) BottomControls(
                state = state,
                zoomLabel = zoomLabel,
                zoomModifier = zoomModifier,
                keyboardOpen = keyboardOpen,
                onKeyboard = toggleKeyboard,
                onFit = toggleZoom,
                actions = actions,
            )
        }
        if (viewing) {
            // The camera always keeps its full, stable coordinate space. Only
            // occupy a letterbox margin when the fitted desktop leaves room.
            val spare = maxWidth - maxHeight * (frameSize.width.toFloat() / frameSize.height.coerceAtLeast(1))
            ViewingTools(
                state, zoomModifier, toggleZoom, { morePanel = true }, actions,
                fit = camera.isFit, docked = camera.isFit && spare >= 128.dp && maxHeight >= 216.dp,
                modifier = Modifier.align(Alignment.CenterEnd).padding(end = 6.dp),
            )
        } else if (wide) {
            LandscapeControls(
                state, keyboardOpen, zoomLabel, zoomModifier, toggleZoom, toggleKeyboard, { morePanel = true }, actions, touchTarget,
                Modifier.align(Alignment.CenterEnd).width(toolsWidth).fillMaxHeight().imePadding(),
            )
        }
        if (inputAllowed) ImeBridge(imeFocus, actions.onText)
        if (morePanel) {
            MorePanel(state, onClose = { morePanel = false }, actions = actions)
        }
    }
}

/** View-only tools never share a touch target with the host's pointer. */
@Composable
private fun ViewingTools(
    state: AppUiState,
    zoomModifier: Modifier,
    toggleZoom: () -> Unit,
    onMore: () -> Unit,
    actions: RemoteActions,
    fit: Boolean,
    docked: Boolean,
    modifier: Modifier,
) {
    val remote = state.remote
    val colors = OwnMeshTheme.colors
    val shape = RoundedCornerShape(28.dp)
    val panel = Modifier.clip(shape).background(colors.glassFloat).border(1.dp, colors.borderSubtle, shape)
    val description = listOfNotNull(remote.targetName, stringResource(R.string.remote_ownership_view)).joinToString(" · ")
    @Composable fun tool(
        label: Int, icon: ImageVector, modifier: Modifier, tint: Color = colors.inkPrimary,
        image: Modifier = Modifier,
        onClick: () -> Unit,
    ) {
        Box(modifier.size(48.dp).clip(shape).actionClick(onClick = onClick), contentAlignment = Alignment.Center) {
            Icon(icon, stringResource(label), modifier = image, tint = tint)
        }
    }
    @Composable fun commands() {
        tool(if (fit) R.string.remote_frame else R.string.remote_fit,
            if (fit) OwnIcons.Inspect else OwnIcons.Fit, zoomModifier, onClick = toggleZoom)
        if (remote.grant.canControlRemote) {
            tool(if (remote.controlReconfirmRequired) R.string.remote_continueControl else R.string.remote_takeControl,
                OwnIcons.Remote, Modifier.testTag("remote_take"), colors.accent, onClick = actions.onTakeControl)
        }
        tool(R.string.remote_more, OwnIcons.Settings, Modifier.testTag("remote_more").semantics { stateDescription = description }, onClick = onMore)
        tool(R.string.remote_endSession, OwnIcons.Close, Modifier.testTag("remote_end"), colors.statusDanger, onClick = actions.onExit)
    }
    if (docked) {
        Column(modifier.panelEntry().then(panel).padding(4.dp)) { commands() }
    } else {
        var expanded by remember(remote.targetId, fit) { mutableStateOf(false) }
        Row(modifier, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            if (expanded) {
                Row(Modifier.weight(1f, fill = false).panelEntry().then(panel).horizontalScroll(rememberScrollState()).padding(4.dp)) {
                    commands()
                }
            }
            val turn by animateFloatAsState(if (expanded) 0f else 180f, tween(160), label = "tools")
            tool(if (expanded) R.string.remote_hideTools else R.string.remote_showTools, OwnIcons.ChevronRight,
                Modifier.testTag("remote_tools").semantics { stateDescription = description }.then(panel),
                image = Modifier.graphicsLayer { rotationZ = turn }) { expanded = !expanded }
        }
    }
}

@Composable
private fun TopStrip(state: AppUiState, onMore: () -> Unit, onExit: () -> Unit) {
    val remote = state.remote
    Row(
        Modifier.fillMaxWidth().background(OwnMeshTheme.colors.card).heightIn(min = 52.dp).padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(start = 6.dp)) {
            Text(remote.targetName ?: "", style = OwnMeshType.headline, color = OwnMeshTheme.colors.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                when {
                    remote.stage != RemoteStage.CONNECTED -> stageText(remote.stage)
                    remote.ownership == InputOwnership.CONTROLLING -> stringResource(R.string.remote_ownership_control)
                    else -> stringResource(R.string.remote_ownership_view)
                },
                style = OwnMeshType.caption,
                color = if (remote.ownership == InputOwnership.CONTROLLING) OwnMeshTheme.colors.accent else OwnMeshTheme.colors.inkSecondary,
                maxLines = 1,
            )
        }
        if (remote.stage == RemoteStage.CONNECTED || remote.passwordPromptVisible) {
            RemoteTextButton(stringResource(R.string.remote_more), onClick = onMore, modifier = Modifier.testTag("remote_more"))
        }
        RemoteTextButton(stringResource(R.string.remote_endSession), onClick = onExit, color = OwnMeshTheme.colors.statusDanger, modifier = Modifier.testTag("remote_end"))
    }
}

@Composable
private fun stageText(stage: RemoteStage): String = stringResource(
    when (stage) {
        RemoteStage.CONNECTING -> R.string.remote_stage_connecting
        RemoteStage.WAITING_DESKTOP -> R.string.remote_stage_waiting
        RemoteStage.RECONNECTING -> R.string.remote_stage_reconnecting
        RemoteStage.FAILED -> R.string.remote_stage_failed
        RemoteStage.ENDED -> R.string.remote_stage_ended
        RemoteStage.CONNECTED -> R.string.remote_stage_connected
        RemoteStage.IDLE -> R.string.remote_stage_idle
    },
)

private class Inspection(val from: ViewportTransform) {
    val fraction = Animatable(0f)
}

@Composable
private fun Viewport(
    frame: () -> FrameSnapshot?,
    frameSize: IntSize?,
    connected: Boolean,
    controlling: Boolean,
    transform: ViewportTransform,
    onTransform: (ViewportTransform) -> ViewportTransform,
    pointer: () -> DesktopPoint?,
    touchTarget: TouchTarget,
    viewW: Float,
    viewH: Float,
    actions: RemoteActions,
    modifier: Modifier,
) {
    val fw = frameSize?.width ?: 0
    val fh = frameSize?.height ?: 0
    val live = connected && frameSize != null
    var inspection by remember(touchTarget, live, controlling, viewW, viewH, fw, fh) { mutableStateOf<Inspection?>(null) }
    LaunchedEffect(inspection) {
        val zoom = inspection ?: return@LaunchedEffect
        zoom.fraction.animateTo(1f, tween(180))
        if (inspection === zoom) inspection = null
    }
    val current by rememberUpdatedState(transform)
    val canInput by rememberUpdatedState(controlling)
    val geometry by rememberUpdatedState(floatArrayOf(viewW, viewH, fw.toFloat(), fh.toFloat()))
    val act by rememberUpdatedState(actions)
    val setTransform by rememberUpdatedState(onTransform)
    var residualX by remember { mutableFloatStateOf(0f) }
    var residualY by remember { mutableFloatStateOf(0f) }

    Box(
        modifier
            .pointerInput(live, controlling, touchTarget, viewW, viewH, fw, fh) {
                if (!live) return@pointerInput
                detectRemoteTouch(touchTarget, current = { current }, canInput = { canInput }, geometry = { geometry },
                    act = { act }, setTransform = { inspection = null; setTransform(it) },
                    inspect = { point, paired ->
                        val next = current.inspectAt(point.x, point.y, viewW, viewH, fw, fh)
                        if (paired && next != null) {
                            inspection = if (ValueAnimator.areAnimatorsEnabled()) Inspection(current) else null
                            setTransform(next)
                        }
                        next != null
                    },
                    move = { dx, dy ->
                        residualX += dx
                        residualY += dy
                        val ix = residualX.toInt()
                        val iy = residualY.toInt()
                        if (ix != 0 || iy != 0) {
                            residualX -= ix
                            residualY -= iy
                            act.onPointerRelative(ix, iy)
                        }
                    })
            }
            .pointerInput(Unit) { detectRemoteMouse(current = { current }, canInput = { canInput }, geometry = { geometry }, act = { act }) },
    ) {
        if (live) {
            DesktopImage(frame, transform, inspection)
            if (controlling && fw > 0 && fh > 0) {
                val accent = OwnMeshTheme.colors.accent
                // Record the small reticle once. Ordinary motion only translates its layer.
                Canvas(Modifier.align(androidx.compose.ui.AbsoluteAlignment.TopLeft).size(32.dp).graphicsLayer {
                    val p = pointer()
                    alpha = if (p == null) 0f else 1f
                    if (p != null) {
                        val (sx, sy) = transform.toScreen(p.x, p.y, viewW, viewH, fw, fh)
                        translationX = sx - size.width / 2f
                        translationY = sy - size.height / 2f
                    }
                }) {
                    val point = center
                    drawCircle(accent.copy(alpha = .65f), radius = 14.dp.toPx(), center = point, style = Stroke(width = 2.dp.toPx()))
                    drawCircle(Color.White, radius = 3.5.dp.toPx(), center = point)
                    drawCircle(accent, radius = 2.5.dp.toPx(), center = point)
                }
            }
        }
    }
}

@Composable
private fun DesktopImage(frame: () -> FrameSnapshot?, transform: ViewportTransform, inspection: Inspection?) {
    Image(
        bitmap = frame()?.bitmap?.asImageBitmap() ?: return,
        contentDescription = stringResource(R.string.remote_viewportLiveTitle),
        contentScale = ContentScale.Fit,
        modifier = Modifier
            .fillMaxSize()
            .graphicsLayer {
                transformOrigin = TransformOrigin(0f, 0f)
                // Only the graphics layer observes the animation, never the decoder or the controls.
                val from = inspection?.from ?: transform
                val t = inspection?.fraction?.value ?: 1f
                scaleX = lerp(from.scale, transform.scale, t)
                scaleY = scaleX
                translationX = lerp(from.offsetX, transform.offsetX, t)
                translationY = lerp(from.offsetY, transform.offsetY, t)
            }
            .testTag("remote_frame_image"),
    )
}

private enum class TouchMode { PENDING, MOVE, DRAG, PAN, TWO, PINCH, SCROLL, DONE }

/**
 * Relative trackpad (control) or local pan/zoom (view only). One gesture maps to one action:
 * move, tap = left, long press / two-finger tap = right, tap then hold-and-move = drag,
 * two-finger slide = wheel, pinch = local zoom. A cancelled drag always releases the button.
 */
private suspend fun androidx.compose.ui.input.pointer.PointerInputScope.detectRemoteTouch(
    target: TouchTarget,
    current: () -> ViewportTransform,
    canInput: () -> Boolean,
    geometry: () -> FloatArray,
    act: () -> RemoteActions,
    setTransform: (ViewportTransform) -> ViewportTransform,
    inspect: (Offset, Boolean) -> Boolean,
    move: (Float, Float) -> Unit,
) {
    var lastTapUp = 0L
    var lastTapPos = Offset.Zero
    val doubleTapMs = viewConfiguration.doubleTapTimeoutMillis
    val longPressMs = viewConfiguration.longPressTimeoutMillis
    awaitEachGesture {
        val down = awaitFirstDown(requireUnconsumed = false)
        if (down.type == PointerType.Mouse) return@awaitEachGesture
        val slop = viewConfiguration.touchSlop
        val control = canInput()
        val paired = lastTapUp > 0 && down.uptimeMillis - lastTapUp < doubleTapMs &&
            (down.position - lastTapPos).getDistance() < slop * 4
        lastTapUp = 0L
        val dragCandidate = control && paired
        var mode = TouchMode.PENDING
        val longPressAt = down.uptimeMillis + longPressMs
        var lastEventTime = down.uptimeMillis
        lateinit var pinch: ViewportPinch
        var pan: ViewportTransform? = null
        var lastCentroid = Offset.Zero
        val scrollY = RemoteInput.ScrollAccumulator(40.dp.toPx())
        val scrollX = RemoteInput.ScrollAccumulator(40.dp.toPx())
        var buttonHeld = false
        try {
            while (true) {
                val awaitingLongPress = mode == TouchMode.PENDING && control && !dragCandidate
                val event = if (awaitingLongPress) {
                    // Small finger movements must not restart the long-press timer.
                    withTimeoutOrNull(longPressAt - lastEventTime) { awaitPointerEvent() }
                } else {
                    awaitPointerEvent()
                }
                if (event != null) lastEventTime = event.changes.maxOf { it.uptimeMillis }
                if (awaitingLongPress && (event == null || lastEventTime >= longPressAt)) {
                    if (target.prepare(act())) act().onPointerClick(null, RemoteInput.BUTTON_RIGHT)
                    mode = TouchMode.DONE
                }
                if (event == null) continue
                val pressed = event.changes.filter { it.pressed }
                if (pressed.isEmpty()) {
                    val upTime = lastEventTime
                    when (mode) {
                        TouchMode.PENDING -> {
                            val tapped = if (control) {
                                target.prepare(act()).also { if (it) act().onPointerClick(null, RemoteInput.BUTTON_LEFT) }
                            } else {
                                upTime - down.uptimeMillis < doubleTapMs && inspect(down.position, paired)
                            }
                            if (tapped && !paired) {
                                lastTapUp = upTime
                                lastTapPos = down.position
                            }
                        }
                        TouchMode.TWO -> if (control && upTime - down.uptimeMillis < 400 && target.prepare(act())) act().onPointerClick(null, RemoteInput.BUTTON_RIGHT)
                        TouchMode.DRAG -> { act().onButtons(0); buttonHeld = false }
                        else -> Unit
                    }
                    event.changes.forEach { it.consume() }
                    break
                }
                if (mode == TouchMode.PENDING && pressed.size >= 2) {
                    mode = TouchMode.TWO
                    val positions = pressed.map { it.position }
                    lastCentroid = centroid(positions)
                    pinch = ViewportPinch(current(), span(positions, lastCentroid), lastCentroid.x, lastCentroid.y)
                }
                when (mode) {
                    TouchMode.PENDING -> {
                        val p = pressed.first()
                        if ((p.position - down.position).getDistance() > slop) {
                            mode = when {
                                dragCandidate && !target.prepare(act()) -> TouchMode.DONE
                                dragCandidate -> { act().onButtons(RemoteInput.BUTTON_LEFT); buttonHeld = true; TouchMode.DRAG }
                                control -> TouchMode.MOVE
                                else -> TouchMode.PAN
                            }
                        }
                    }
                    TouchMode.MOVE, TouchMode.DRAG -> {
                        val p = pressed.first()
                        val d = p.position - p.previousPosition
                        val dt = (p.uptimeMillis - p.previousUptimeMillis).coerceAtLeast(1)
                        val g = geometry()
                        val t = current()
                        val fit = if (g[2] > 0 && g[3] > 0) min(g[0] / g[2], g[1] / g[3]) else 1f
                        val speed = d.getDistance() / dt
                        val gain = 1f + (speed / 1.2f).coerceAtMost(1.5f)
                        val k = gain / (fit * t.scale).coerceAtLeast(0.05f)
                        move(d.x * k, d.y * k)
                    }
                    TouchMode.PAN -> {
                        val p = pressed.first()
                        val d = p.position - p.previousPosition
                        // Several touch samples can arrive before Compose commits the transform.
                        pan = setTransform((pan ?: current()).panBy(d.x, d.y))
                    }
                    TouchMode.TWO, TouchMode.PINCH, TouchMode.SCROLL -> {
                        if (pressed.size >= 2) {
                            val positions = pressed.map { it.position }
                            val c = centroid(positions)
                            val s = span(positions, c)
                            if (mode == TouchMode.TWO) {
                                if (abs(s - pinch.span) > slop * 2) mode = TouchMode.PINCH
                                else if (hypot(c.x - pinch.x, c.y - pinch.y) > slop) mode = when {
                                    !control -> TouchMode.PINCH
                                    target.prepare(act()) -> TouchMode.SCROLL
                                    else -> TouchMode.DONE
                                }
                            }
                            if (mode == TouchMode.PINCH) {
                                setTransform(pinch.project(s, c.x, c.y))
                            } else if (mode == TouchMode.SCROLL) {
                                val dy = scrollY.add(-(c.y - lastCentroid.y))
                                val dx = scrollX.add(-(c.x - lastCentroid.x))
                                if (dy != 0) act().onScroll(RemoteInput.wheelButton(vertical = true, positive = dy > 0), abs(dy))
                                if (dx != 0) act().onScroll(RemoteInput.wheelButton(vertical = false, positive = dx > 0), abs(dx))
                            }
                            lastCentroid = c
                        }
                    }
                    TouchMode.DONE -> Unit
                }
                event.changes.forEach { it.consume() }
            }
        } finally {
            // Lifted, cancelled or interrupted: never leave a mouse button down on the host.
            if (buttonHeld) act().onButtons(0)
        }
    }
}

/** External mouse: absolute position, physical buttons and wheel are forwarded as-is. */
private suspend fun androidx.compose.ui.input.pointer.PointerInputScope.detectRemoteMouse(
    current: () -> ViewportTransform,
    canInput: () -> Boolean,
    geometry: () -> FloatArray,
    act: () -> RemoteActions,
) {
    awaitPointerEventScope {
        var lastButtons = 0
        while (true) {
            val event = awaitPointerEvent()
            val change = event.changes.firstOrNull() ?: continue
            if (change.type != PointerType.Mouse) continue
            if (!canInput()) {
                lastButtons = 0
                continue
            }
            val g = geometry()
            if (g[2] <= 0 || g[3] <= 0) continue
            if (event.type == PointerEventType.Scroll) {
                val dy = change.scrollDelta.y
                val dx = change.scrollDelta.x
                if (dy != 0f) act().onScroll(RemoteInput.wheelButton(vertical = true, positive = dy > 0), abs(dy).toInt().coerceAtLeast(1))
                if (dx != 0f) act().onScroll(RemoteInput.wheelButton(vertical = false, positive = dx > 0), abs(dx).toInt().coerceAtLeast(1))
                change.consume()
                continue
            }
            val point = current().toDesktop(change.position.x, change.position.y, g[0], g[1], g[2].toInt(), g[3].toInt())
            var buttons = 0
            if (event.buttons.isPrimaryPressed) buttons = buttons or RemoteInput.BUTTON_LEFT
            if (event.buttons.isTertiaryPressed) buttons = buttons or RemoteInput.BUTTON_MIDDLE
            if (event.buttons.isSecondaryPressed) buttons = buttons or RemoteInput.BUTTON_RIGHT
            if (point != null) {
                act().onPointerAbsolute(point, buttons)
                lastButtons = buttons
            } else if (lastButtons != 0 && buttons == 0) {
                act().onButtons(0)
                lastButtons = 0
            }
            if (event.type == PointerEventType.Exit && lastButtons != 0) {
                act().onButtons(0)
                lastButtons = 0
            }
            change.consume()
        }
    }
}

private fun centroid(points: List<Offset>): Offset {
    var x = 0f
    var y = 0f
    points.forEach { x += it.x; y += it.y }
    return Offset(x / points.size, y / points.size)
}

private fun span(points: List<Offset>, c: Offset): Float =
    points.map { hypot(it.x - c.x, it.y - c.y) }.average().toFloat()

/**
 * One-hand vertical scroll handle on the right edge of the controlling viewport (07 §3.6).
 * Dragging up/down sends wheel steps without requiring two fingers or leaving the viewport.
 */
@Composable
private fun OneHandScrollHandle(prepare: () -> Boolean, onScroll: (Int, Int) -> Unit, modifier: Modifier = Modifier) {
    val ready by rememberUpdatedState(prepare)
    val scrollCb by rememberUpdatedState(onScroll)
    var pressed by remember { mutableStateOf(false) }
    var pull by remember { mutableFloatStateOf(0f) }
    val depth by animateFloatAsState(if (pressed) 1f else 0f, tween(if (pressed) 70 else 150), label = "scrollGrip")
    val c = OwnMeshTheme.colors
    Box(
        modifier
            .width(34.dp)
            .height(ScrollHandleHeight)
            .clip(RoundedCornerShape(17.dp))
            .background(tintTo(if (pressed) c.accentSoft else c.glassFloat))
            .border(1.dp, tintTo(if (pressed) c.accent else c.borderStrong), RoundedCornerShape(17.dp))
            .pointerInput(Unit) {
                val acc = RemoteInput.ScrollAccumulator(24.dp.toPx())
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false)
                    acc.reset()
                    pull = 0f
                    pressed = true
                    try {
                        while (true) {
                            val event = awaitPointerEvent()
                            val p = event.changes.firstOrNull { it.id == down.id && it.pressed } ?: break
                            val limit = size.height * .24f
                            pull = ((p.position.y - down.position.y) * .5f).coerceIn(-limit, limit)
                            val steps = acc.add(p.position.y - p.previousPosition.y)
                            if (steps != 0) {
                                if (!ready()) return@awaitEachGesture
                                scrollCb(RemoteInput.wheelButton(vertical = true, positive = steps > 0), abs(steps))
                            }
                            p.consume()
                        }
                    } finally {
                        pressed = false
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Icon(OwnIcons.Scroll, stringResource(R.string.remote_scrollHandle),
            modifier = Modifier.graphicsLayer { translationY = pull * depth },
            tint = tintTo(if (pressed) c.accent else c.inkPrimary),
        )
    }
}

@Composable
private fun SessionOverlay(state: AppUiState, actions: RemoteActions, passwordTyping: Boolean) {
    val remote = state.remote
    when {
        remote.passwordPromptVisible -> PasswordCard(state, actions, passwordTyping)
        remote.stage == RemoteStage.CONNECTING || remote.stage == RemoteStage.WAITING_DESKTOP || remote.stage == RemoteStage.RECONNECTING ->
            CenterCard {
                CircularProgressIndicator(Modifier.size(26.dp), color = OwnMeshTheme.colors.inkPrimary, strokeWidth = 2.dp)
                Spacer(Modifier.height(12.dp))
                Text(
                    when (remote.stage) {
                        RemoteStage.WAITING_DESKTOP -> stringResource(R.string.remote_waitingDesktop, remote.targetName ?: "")
                        RemoteStage.RECONNECTING -> stringResource(R.string.remote_stageReconnectingBody)
                        else -> stringResource(R.string.remote_stageConnectingBody, remote.targetName ?: "")
                    },
                    style = OwnMeshType.callout,
                    color = OwnMeshTheme.colors.inkPrimary,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(14.dp))
                RemoteButton(stringResource(R.string.common_cancel), onClick = actions.onExit, modifier = Modifier.testTag("remote_cancel"))
            }
        remote.stage == RemoteStage.FAILED || (remote.stage == RemoteStage.ENDED && remote.error != null) || remote.stage == RemoteStage.IDLE -> {
            val error = remote.error ?: remote.errorCode?.let { RemoteDesktopPolicy.mapError(it) }
            val retryable = RemoteDesktopPolicy.canRetry(remote, state.remoteTargets)
            CenterCard {
                Text(
                    stringResource(if (remote.stage == RemoteStage.IDLE && error == null) R.string.remote_notConnected else R.string.remote_disconnectedTitle),
                    style = OwnMeshType.title3,
                    color = OwnMeshTheme.colors.inkPrimary,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    when {
                        state.remoteNoticeKey != null -> keyText(state.remoteNoticeKey)
                        error != null -> keyText(error.noticeKey)
                        !remote.nativeAvailable -> stringResource(R.string.errors_remoteNativeUnavailable)
                        else -> stringResource(R.string.remote_notConnectedBody)
                    },
                    style = OwnMeshType.callout,
                    color = OwnMeshTheme.colors.inkSecondary,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(16.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    RemoteButton(stringResource(R.string.common_back), onClick = actions.onExit)
                    if (retryable) RemoteButton(stringResource(R.string.common_retry), onClick = actions.onRetry, primary = true, modifier = Modifier.testTag("remote_retry"))
                }
            }
        }
    }
}

@Composable
private fun PasswordCard(state: AppUiState, actions: RemoteActions, compact: Boolean) {
    if (state.remote.passwordSaved) {
        CenterCard(light = true) {
            Text(state.remote.targetName.orEmpty(), style = OwnMeshType.title3, color = OwnMeshTheme.colors.inkPrimary)
            Spacer(Modifier.height(8.dp))
            Text(stringResource(R.string.remote_retrySaved), style = OwnMeshType.callout, color = OwnMeshTheme.colors.inkSecondary)
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                RemoteButton(stringResource(R.string.common_cancel), actions.onExit, Modifier.weight(1f))
                RemoteButton(stringResource(R.string.common_retry), { actions.onSubmitPassword("", false) }, Modifier.weight(1f), primary = true)
            }
            RemoteTextButton(stringResource(R.string.remote_forgetPassword), actions.onForgetPassword, color = OwnMeshTheme.colors.inkSecondary)
        }
        return
    }
    var password by remember(state.remote.targetId) { mutableStateOf("") }
    var save by remember(state.remote.targetId) { mutableStateOf(false) }
    val submit = { val p = password; password = ""; actions.onSubmitPassword(p, save) }
    CenterCard(light = true, compact = compact) {
        if (!compact) {
            Text(stringResource(R.string.remote_passwordTitle), style = OwnMeshType.title3, color = OwnMeshTheme.colors.inkPrimary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.remote_passwordPrompt, state.remote.targetName ?: ""), style = OwnMeshType.callout, color = OwnMeshTheme.colors.inkSecondary)
            Spacer(Modifier.height(10.dp))
        }
        val explanation = when {
            state.remote.error == RemoteError.VNC_AUTH_FAILED -> R.string.remote_error_vncAuthFailed
            state.remote.errorCode == "first_frame_timeout" -> R.string.remote_waitInterrupted
            state.remote.error == RemoteError.TRANSPORT -> R.string.remote_connectAgain
            else -> null
        }
        if (explanation != null) {
            Spacer(Modifier.height(8.dp))
            Text(stringResource(explanation), style = OwnMeshType.callout, color = OwnMeshTheme.colors.statusWarn)
        }
        val label = stringResource(R.string.remote_passwordLabel)
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.Bottom, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Box(Modifier.weight(1f)) {
                OwnTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = if (compact) "${state.remote.targetName.orEmpty()} · $label" else label,
                    isPassword = true,
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Done,
                )
            }
            if (compact) {
                RemoteButton(stringResource(R.string.common_cancel), actions.onExit)
                RemoteButton(stringResource(R.string.remote_unlock), submit, Modifier.testTag("remote_unlock"), primary = password.isNotEmpty(), enabled = password.isNotEmpty())
            }
        }
        Row(
            Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("remote_remember")
                .toggleable(value = save, role = Role.Checkbox, onValueChange = { save = it }),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Checkbox(checked = save, onCheckedChange = null)
            Spacer(Modifier.width(10.dp))
            Text(stringResource(R.string.remote_rememberPassword), style = OwnMeshType.callout, color = OwnMeshTheme.colors.inkSecondary)
        }
        if (!compact) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                test.ownmesh.app.ui.components.SecondaryButton(stringResource(R.string.common_cancel), onClick = { password = ""; actions.onExit() }, modifier = Modifier.weight(1f))
                test.ownmesh.app.ui.components.PrimaryButton(
                    stringResource(R.string.remote_unlock),
                    onClick = submit,
                    enabled = password.isNotEmpty(),
                    modifier = Modifier.weight(1f).testTag("remote_unlock"),
                )
            }
        }
    }
}

@Composable
private fun CenterCard(light: Boolean = false, compact: Boolean = false, content: @Composable () -> Unit) {
    Box(Modifier.fillMaxSize().padding(if (compact) 4.dp else 16.dp), contentAlignment = Alignment.Center) {
        Column(
            Modifier
                .widthIn(max = if (compact) 560.dp else 420.dp)
                .fillMaxWidth()
                .panelEntry()
            .clip(RoundedCornerShape(18.dp))
                .background(if (light) OwnMeshTheme.colors.card else OwnMeshTheme.colors.elevated)
                .verticalScroll(rememberScrollState())
                .padding(if (compact) 10.dp else 20.dp),
            horizontalAlignment = if (light) Alignment.Start else Alignment.CenterHorizontally,
        ) { content() }
    }
}

@Composable
private fun LandscapeControls(
    state: AppUiState,
    keyboardOpen: Boolean,
    zoomLabel: Int?,
    zoomModifier: Modifier,
    toggleZoom: () -> Unit,
    toggleKeyboard: () -> Unit,
    onMore: () -> Unit,
    actions: RemoteActions,
    touchTarget: TouchTarget,
    modifier: Modifier,
) {
    val remote = state.remote
    val controlling = remote.isControlling
    val control = when {
        controlling -> R.string.remote_releaseControl
        remote.controlReconfirmRequired -> R.string.remote_continueControl
        else -> R.string.remote_takeControl
    }
    val toggle = if (controlling) actions.onReleaseControl else actions.onTakeControl
    val controlTag = if (controlling) "remote_release" else "remote_take"
    if (keyboardOpen) {
        BoxWithConstraints(modifier.background(OwnMeshTheme.colors.card)) {
            // Keep every key visible when possible. Only the shortcuts scroll on very short displays.
            val columns = when {
                LocalDensity.current.fontScale > 1.15f -> 0
                maxHeight >= 140.dp && maxWidth >= 296.dp -> 6
                maxHeight >= 184.dp && maxWidth >= 220.dp -> 4
                else -> 0
            }
            Column(
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(4.dp),
                verticalArrangement = Arrangement.spacedBy(if (columns == 4) 2.dp else 4.dp),
            ) {
                Row(Modifier.fillMaxWidth().panelEntry(), verticalAlignment = Alignment.CenterVertically) {
                    @Composable fun action(label: Int, tag: String, icon: androidx.compose.ui.graphics.vector.ImageVector?, run: () -> Unit) {
                        Box(Modifier.weight(1f).height(44.dp).actionClick(onClick = run).testTag(tag), contentAlignment = Alignment.Center) {
                            if (icon == null) Text(stringResource(label), color = OwnMeshTheme.colors.inkPrimary, style = OwnMeshType.caption)
                            else Icon(icon, stringResource(label), tint = if (icon == OwnIcons.Close) OwnMeshTheme.colors.statusDanger else OwnMeshTheme.colors.inkPrimary)
                        }
                    }
                    action(R.string.remote_keyboardHide, "remote_keyboard", OwnIcons.Keyboard, toggleKeyboard)
                    action(control, controlTag, OwnIcons.Pause, toggle)
                    if (zoomLabel != null) action(zoomLabel, "remote_fit", null, toggleZoom)
                    action(R.string.remote_more, "remote_more", OwnIcons.Settings, onMore)
                    action(R.string.remote_endSession, "remote_end", OwnIcons.Close, actions.onExit)
                }
                ShortcutBar(remote.modifiers, actions.onKey, columns)
            }
        }
    } else {
        BoxWithConstraints(modifier.background(OwnMeshTheme.colors.card).padding(4.dp)) {
            // Give unused rail height to the thumb, reserving a separate scrolling region for
            // the controls even when the window is short or the user has enlarged their text.
            val actionsHeight = if (controlling) (maxHeight - 56.dp).coerceAtLeast(0.dp) else maxHeight
            Column(Modifier.fillMaxSize(), verticalArrangement = Arrangement.SpaceBetween) {
                Column(
                    Modifier.heightIn(max = actionsHeight).fillMaxWidth().verticalScroll(rememberScrollState()),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(remote.targetName.orEmpty(), style = OwnMeshType.subhead, color = OwnMeshTheme.colors.inkPrimary, maxLines = if (controlling) 1 else 2, textAlign = TextAlign.Center, overflow = TextOverflow.Ellipsis)
                        Text(
                            stringResource(if (controlling) R.string.remote_ownership_control else R.string.remote_ownership_view),
                            color = if (controlling) OwnMeshTheme.colors.accent else OwnMeshTheme.colors.inkSecondary, style = OwnMeshType.caption,
                        )
                    }
                    @Composable fun action(label: Int, tag: String, tint: Color = OwnMeshTheme.colors.inkPrimary, run: () -> Unit) {
                        val colors = OwnMeshTheme.colors
                        val primary = label == R.string.remote_takeControl || label == R.string.remote_continueControl
                        Box(Modifier.fillMaxWidth().heightIn(min = 44.dp).clip(RoundedCornerShape(if (colors.isDark) 12.dp else 4.dp))
                            .background(tintTo(if (primary) colors.accent else colors.subtle)).actionClick(onClick = run)
                            .padding(4.dp).testTag(tag), contentAlignment = Alignment.Center) {
                            Text(stringResource(label), color = if (primary) colors.inkOnAccent else tint, style = OwnMeshType.callout, textAlign = TextAlign.Center)
                        }
                    }
                    if (remote.grant.canControlRemote) action(control, controlTag, run = toggle)
                    if (controlling) action(R.string.remote_keyboard, "remote_keyboard", run = toggleKeyboard)
                    if (zoomLabel != null) RemoteButton(stringResource(zoomLabel), toggleZoom, zoomModifier.fillMaxWidth())
                    action(R.string.remote_more, "remote_more", run = onMore)
                    action(R.string.remote_endSession, "remote_end", OwnMeshTheme.colors.statusDanger, actions.onExit)
                }
                if (controlling) {
                    Spacer(Modifier.height(4.dp))
                    OneHandScrollHandle(
                        prepare = { touchTarget.prepare(actions) },
                        onScroll = actions.onScroll,
                        modifier = Modifier.fillMaxWidth().testTag("remote_scroll_handle"),
                    )
                }
            }
        }
    }
}

@Composable
private fun BottomControls(
    state: AppUiState,
    zoomLabel: Int?,
    zoomModifier: Modifier,
    keyboardOpen: Boolean,
    onKeyboard: () -> Unit,
    onFit: () -> Unit,
    actions: RemoteActions,
) {
    val remote = state.remote
    val connected = remote.stage == RemoteStage.CONNECTED
    if (!connected) return
    val controlling = remote.ownership == InputOwnership.CONTROLLING
    Row(
        Modifier.fillMaxWidth().background(OwnMeshTheme.colors.card).padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (connected && remote.grant.canControlRemote) {
            if (controlling) {
                RemoteButton(stringResource(R.string.remote_releaseControl), onClick = actions.onReleaseControl, modifier = Modifier.weight(1f).testTag("remote_release"))
                RemoteButton(
                    stringResource(if (keyboardOpen) R.string.remote_keyboardHide else R.string.remote_keyboard),
                    onClick = onKeyboard,
                    modifier = Modifier.weight(1f).testTag("remote_keyboard"),
                )
            } else {
                RemoteButton(
                    stringResource(if (remote.controlReconfirmRequired) R.string.remote_continueControl else R.string.remote_takeControl),
                    onClick = actions.onTakeControl,
                    primary = true,
                    modifier = Modifier.weight(1f).testTag("remote_take"),
                )
            }
        } else if (connected) {
            Text(stringResource(R.string.remote_viewOnlyGrant), style = OwnMeshType.caption, color = OwnMeshTheme.colors.inkSecondary, modifier = Modifier.weight(1f))
        } else {
            Spacer(Modifier.weight(1f))
        }
        if (zoomLabel != null) RemoteButton(stringResource(zoomLabel), onClick = onFit, modifier = zoomModifier.widthIn(min = 66.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ShortcutBar(modifiers: test.ownmesh.app.domain.ModifierLatch, onKey: (Int) -> Unit, columns: Int = 0) {
    val wrap = columns > 0
    val c = OwnMeshTheme.colors
    val shape = RoundedCornerShape(if (c.isDark) 10.dp else 4.dp)
    androidx.compose.foundation.layout.FlowRow(
        Modifier.fillMaxWidth().panelEntry().background(OwnMeshTheme.colors.elevated)
            .then(if (wrap) Modifier else Modifier.horizontalScroll(rememberScrollState()).padding(6.dp))
            .testTag("remote_shortcuts"),
        maxItemsInEachRow = if (wrap) columns else Int.MAX_VALUE,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        verticalArrangement = Arrangement.spacedBy(if (columns == 4) 2.dp else 4.dp),
    ) {
        (if (columns == 4) KEYPAD else SHORTCUTS).forEach { (label, keysym) ->
            val active = when (keysym) {
                RemoteInput.KEY_CTRL_L -> modifiers.ctrl
                RemoteInput.KEY_ALT_L -> modifiers.alt
                RemoteInput.KEY_SHIFT_L -> modifiers.shift
                RemoteInput.KEY_SUPER_L -> modifiers.superKey
                else -> false
            }
            Box(
                Modifier
                    .heightIn(min = if (columns == 4) 42.dp else 40.dp)
                    .then(if (wrap) Modifier.weight(1f) else Modifier.widthIn(min = 44.dp))
                    .clip(shape)
                    .background(tintTo(if (active) c.accent else c.subtle))
                    .border(1.dp, if (active) c.accent else c.borderSubtle, shape)
                    .actionClick { onKey(keysym) }
                    .padding(horizontal = if (wrap) 4.dp else 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(label, style = OwnMeshType.subhead.copy(fontWeight = FontWeight.SemiBold), color = tintTo(if (active) OwnMeshTheme.colors.inkOnAccent else OwnMeshTheme.colors.inkPrimary))
            }
        }
    }
}

/**
 * Hidden text field that owns the IME. Only committed text is forwarded; composing text
 * (pinyin, candidates) stays local until the IME commits it. Corrections become backspaces.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
private fun ImeBridge(focus: FocusRequester, onText: (RemoteInput.TextEdit) -> Unit) {
    var value by remember { mutableStateOf(TextFieldValue(IME_SENTINEL, TextRange(IME_SENTINEL.length))) }
    var committed by remember { mutableStateOf(IME_SENTINEL) }
    InterceptPlatformTextInput(interceptor = { request, next ->
        next.startInputMethod { info ->
            request.createInputConnection(info).also {
                info.imeOptions = info.imeOptions or EditorInfo.IME_FLAG_NO_EXTRACT_UI or EditorInfo.IME_FLAG_NO_FULLSCREEN
            }
        }
    }) {
        BasicTextField(
            value = value,
            onValueChange = { next ->
                if (next.composition != null) {
                    value = next
                    return@BasicTextField
                }
                val edit = RemoteInput.diffCommitted(committed, next.text)
                if (!edit.isEmpty) onText(edit)
                // Re-arm the sentinel once text is flushed so the buffer never grows or runs dry.
                val reset = !next.text.startsWith(IME_SENTINEL) || next.text.length > 48 || next.text.endsWith("\n")
                if (reset) {
                    value = TextFieldValue(IME_SENTINEL, TextRange(IME_SENTINEL.length))
                    committed = IME_SENTINEL
                } else {
                    value = next
                    committed = next.text
                }
            },
            keyboardOptions = KeyboardOptions(
                capitalization = KeyboardCapitalization.None,
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Text,
                imeAction = ImeAction.None,
            ),
            singleLine = false,
            modifier = Modifier.size(1.dp).alpha(0f).focusRequester(focus).testTag("remote_ime"),
        )
    }
}

@Composable
private fun MorePanel(state: AppUiState, onClose: () -> Unit, actions: RemoteActions) {
    val remote = state.remote
    var clip by remember { mutableStateOf("") }
    Box(Modifier.fillMaxSize().background(OwnMeshTheme.colors.scrim).clickable(onClick = onClose), contentAlignment = Alignment.BottomCenter) {
        Column(
            Modifier
                .widthIn(max = 560.dp)
                .fillMaxWidth()
                .panelEntry()
            .clip(RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp))
                .background(OwnMeshTheme.colors.card)
                .clickable(enabled = false) {}
                .navigationBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(18.dp)
                .testTag("remote_more_panel"),
        ) {
            if (remote.ownership == InputOwnership.VIEW_ONLY) {
                Text(listOfNotNull(remote.targetName, stringResource(R.string.remote_ownership_view)).joinToString(" · "),
                    style = OwnMeshType.headline, color = OwnMeshTheme.colors.inkPrimary)
                Spacer(Modifier.height(12.dp))
            }
            Text(stringResource(R.string.remote_qualityTitle), style = OwnMeshType.subhead, color = OwnMeshTheme.colors.inkSecondary)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                QualityPreset.entries.forEach { preset ->
                    RemoteButton(
                        stringResource(
                            when (preset) {
                                QualityPreset.SMOOTH -> R.string.remote_qualitySmooth
                                QualityPreset.BALANCED -> R.string.remote_qualityBalanced
                                QualityPreset.LOW -> R.string.remote_qualityLow
                            },
                        ),
                        onClick = { actions.onQuality(preset) },
                        primary = remote.quality == preset,
                        modifier = Modifier.weight(1f),
                    )
                }
            }
            remote.achievedFps?.let {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.remote_requestedVsAchieved, remote.quality.requestedUpdatesPerSecond, it), style = OwnMeshType.caption, color = OwnMeshTheme.colors.inkSecondary)
            }
            if (remote.displayCount > 1) {
                Spacer(Modifier.height(16.dp))
                Text(stringResource(R.string.remote_displayTitle), style = OwnMeshType.subhead, color = OwnMeshTheme.colors.inkSecondary)
                Spacer(Modifier.height(8.dp))
                Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    repeat(remote.displayCount) { i ->
                        RemoteButton("${i + 1}", onClick = { actions.onDisplay(i) }, primary = remote.selectedDisplay == i)
                    }
                }
            }
            if (remote.grant.effectiveClipboard && remote.ownership == InputOwnership.CONTROLLING) {
                Spacer(Modifier.height(16.dp))
                Text(stringResource(R.string.remote_clipboardTitle), style = OwnMeshType.subhead, color = OwnMeshTheme.colors.inkSecondary)
                Spacer(Modifier.height(8.dp))
                OwnTextField(
                    value = clip,
                    onValueChange = { clip = it },
                    label = stringResource(R.string.remote_clipboardLabel),
                    singleLine = false,
                    minLines = 2,
                    helper = stringResource(R.string.remote_clipboardBytes, clip.toByteArray(Charsets.UTF_8).size, PermissionPolicy.MAX_CLIPBOARD_BYTES),
                )
                Spacer(Modifier.height(8.dp))
                RemoteButton(stringResource(R.string.remote_clipboardSend), onClick = { actions.onClipboardSend(clip); clip = "" }, enabled = clip.isNotEmpty(), modifier = Modifier.fillMaxWidth())
            }
            Spacer(Modifier.height(16.dp))
            if (remote.passwordSaved) {
                RemoteButton(stringResource(R.string.remote_forgetPassword), actions.onForgetPassword, Modifier.fillMaxWidth().testTag("remote_forget_password"))
                Spacer(Modifier.height(12.dp))
            }
            Text(stringResource(R.string.remote_gestureHelpTitle), style = OwnMeshType.subhead, color = OwnMeshTheme.colors.inkSecondary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.remote_gestureHelp), style = OwnMeshType.callout, color = OwnMeshTheme.colors.inkPrimary)
            Spacer(Modifier.height(16.dp))
            RemoteButton(stringResource(R.string.common_close), onClick = onClose, modifier = Modifier.fillMaxWidth())
        }
    }
}

@Composable
private fun RemoteButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, primary: Boolean = false, enabled: Boolean = true) {
    val c = OwnMeshTheme.colors
    val shape = RoundedCornerShape(if (c.isDark) 12.dp else 4.dp)
    Box(
        modifier
            .heightIn(min = 44.dp)
            .clip(shape)
            .background(tintTo(if (primary) c.accent else c.subtle))
            .border(1.dp, if (primary) c.accent else c.borderSubtle, shape)
            .alpha(if (enabled) 1f else 0.5f)
            .actionClick(enabled, onClick)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, style = OwnMeshType.callout, color = if (primary) c.inkOnAccent else c.inkPrimary, maxLines = 2, textAlign = TextAlign.Center, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun RemoteTextButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, color: Color = OwnMeshTheme.colors.inkPrimary) {
    Text(
        text,
        style = OwnMeshType.subhead.copy(fontWeight = FontWeight.SemiBold),
        color = color,
        modifier = modifier
            .heightIn(min = 44.dp)
            .clip(RoundedCornerShape(10.dp))
            .actionClick(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 12.dp),
    )
}

/** Android key -> X11 keysym for an external keyboard. Printable keys use the unshifted base character. */
internal fun keysymFor(event: AndroidKeyEvent): Int? {
    val special = when (event.keyCode) {
        AndroidKeyEvent.KEYCODE_ENTER, AndroidKeyEvent.KEYCODE_NUMPAD_ENTER -> RemoteInput.KEY_RETURN
        AndroidKeyEvent.KEYCODE_DEL -> RemoteInput.KEY_BACKSPACE
        AndroidKeyEvent.KEYCODE_FORWARD_DEL -> 0xFFFF
        AndroidKeyEvent.KEYCODE_TAB -> RemoteInput.KEY_TAB
        AndroidKeyEvent.KEYCODE_ESCAPE -> RemoteInput.KEY_ESCAPE
        AndroidKeyEvent.KEYCODE_DPAD_LEFT -> RemoteInput.KEY_LEFT
        AndroidKeyEvent.KEYCODE_DPAD_UP -> RemoteInput.KEY_UP
        AndroidKeyEvent.KEYCODE_DPAD_RIGHT -> RemoteInput.KEY_RIGHT
        AndroidKeyEvent.KEYCODE_DPAD_DOWN -> RemoteInput.KEY_DOWN
        AndroidKeyEvent.KEYCODE_MOVE_HOME -> 0xFF50
        AndroidKeyEvent.KEYCODE_MOVE_END -> 0xFF57
        AndroidKeyEvent.KEYCODE_PAGE_UP -> 0xFF55
        AndroidKeyEvent.KEYCODE_PAGE_DOWN -> 0xFF56
        AndroidKeyEvent.KEYCODE_INSERT -> 0xFF63
        AndroidKeyEvent.KEYCODE_SHIFT_LEFT -> RemoteInput.KEY_SHIFT_L
        AndroidKeyEvent.KEYCODE_SHIFT_RIGHT -> 0xFFE2
        AndroidKeyEvent.KEYCODE_CTRL_LEFT -> RemoteInput.KEY_CTRL_L
        AndroidKeyEvent.KEYCODE_CTRL_RIGHT -> 0xFFE4
        AndroidKeyEvent.KEYCODE_ALT_LEFT -> RemoteInput.KEY_ALT_L
        AndroidKeyEvent.KEYCODE_ALT_RIGHT -> 0xFFEA
        AndroidKeyEvent.KEYCODE_META_LEFT -> RemoteInput.KEY_SUPER_L
        AndroidKeyEvent.KEYCODE_META_RIGHT -> 0xFFEC
        AndroidKeyEvent.KEYCODE_CAPS_LOCK -> 0xFFE5
        in AndroidKeyEvent.KEYCODE_F1..AndroidKeyEvent.KEYCODE_F12 -> 0xFFBE + (event.keyCode - AndroidKeyEvent.KEYCODE_F1)
        else -> null
    }
    if (special != null) return special
    val base = event.getUnicodeChar(0)
    if (base <= 0 || (base and android.view.KeyCharacterMap.COMBINING_ACCENT) != 0) return null
    return RemoteInput.keysymForCodePoint(base)
}

/** No-op actions for previews and instrumentation tests. */
fun inertRemoteActions(): RemoteActions = RemoteActions(
    onRetry = {}, onSubmitPassword = { _, _ -> }, onTakeControl = {}, onReleaseControl = {}, onQuality = {}, onDisplay = {},
    onPointerRelative = { _, _ -> }, onPointerClick = { _, _ -> }, onButtons = {}, onScroll = { _, _ -> },
    onPointerAbsolute = { _, _ -> }, onKey = {}, onKeyEvent = { _, _ -> }, onText = {}, onClipboardSend = {},
    onReleaseHeld = {}, onDismissNotice = {}, onExit = {},
)
