// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.domain.InputMode
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.QualityPreset
import test.ownmesh.app.domain.RemoteCapabilities
import test.ownmesh.app.domain.RemoteDesktopPolicy
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.ChipButton
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.OwnTextField
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.Segment
import test.ownmesh.app.ui.components.Segmented
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RemoteScreen(
    state: AppUiState,
    frame: FrameSnapshot?,
    onSelectTarget: (String) -> Unit,
    onConnect: (String) -> Unit,
    onSubmitPassword: (String) -> Unit,
    onCancelPassword: () -> Unit,
    onTakeControl: () -> Unit,
    onReleaseControl: () -> Unit,
    onInputMode: (InputMode) -> Unit,
    onQuality: (QualityPreset) -> Unit,
    onPointerRelative: (Int, Int) -> Unit,
    onKey: (Int, Boolean) -> Unit,
    onClipboardSend: (String) -> Unit,
    onEndSession: () -> Unit,
    onDismissNotice: () -> Unit,
    onRefresh: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val remote = state.remote
    val targets = state.remoteTargets.filter { it.grant.canViewRemote }
    val selected = targets.firstOrNull { it.targetId == remote.targetId }

    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.remote_title), style = OwnMeshType.title1, color = c.inkPrimary)
                Text(stringResource(R.string.remote_subtitle), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            TextLink(stringResource(R.string.common_refresh), onClick = onRefresh, enabled = state.authenticated)
        }
        Spacer(Modifier.height(12.dp))

        if (state.inventoryErrorKey != null) {
            Notice(keyText(state.inventoryErrorKey), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 10.dp))
        }
        if (state.restoreQuarantined) {
            Notice(stringResource(R.string.quarantine_body), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 10.dp))
        }

        when {
            targets.isEmpty() -> {
                OwnMeshCard(padding = 6.dp) {
                    Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                        Box(Modifier.size(56.dp).clip(RoundedCornerShape(16.dp)).background(c.subtle), contentAlignment = Alignment.Center) {
                            Icon(OwnIcons.Remote, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(26.dp))
                        }
                        Spacer(Modifier.height(12.dp))
                        Text(stringResource(R.string.remote_noTargetsTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                        Spacer(Modifier.height(6.dp))
                        Text(stringResource(R.string.remote_noTargetsBody), style = OwnMeshType.callout, color = c.inkSecondary, textAlign = TextAlign.Center)
                    }
                }
            }
            else -> {
                OwnMeshCard(padding = 16.dp) {
                    Text(stringResource(R.string.remote_targetsTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                    Spacer(Modifier.height(4.dp))
                    Text(stringResource(R.string.remote_targetsHint), style = OwnMeshType.caption, color = c.inkSecondary)
                    Spacer(Modifier.height(10.dp))
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (target in targets) {
                            val online = state.devices.firstOrNull { it.id == target.targetId }?.online
                            ChipButton(
                                text = target.name + (if (online == false) " · ${stringResource(R.string.common_offline)}" else ""),
                                selected = target.targetId == remote.targetId,
                                onClick = { onSelectTarget(target.targetId) },
                            )
                        }
                    }
                    if (selected != null) {
                        Spacer(Modifier.height(12.dp))
                        TargetSummary(selected)
                    }
                }
                Spacer(Modifier.height(12.dp))

                if (selected != null) {
                    SessionCard(
                        state = state,
                        frame = frame,
                        binding = selected,
                        onConnect = { onConnect(selected.targetId) },
                        onSubmitPassword = onSubmitPassword,
                        onCancelPassword = onCancelPassword,
                        onTakeControl = onTakeControl,
                        onReleaseControl = onReleaseControl,
                        onInputMode = onInputMode,
                        onQuality = onQuality,
                        onPointerRelative = onPointerRelative,
                        onKey = onKey,
                        onClipboardSend = onClipboardSend,
                        onEndSession = onEndSession,
                        onDismissNotice = onDismissNotice,
                    )
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun TargetSummary(binding: TargetBinding) {
    val c = OwnMeshTheme.colors
    Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(c.subtle).padding(horizontal = 12.dp, vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(binding.name, style = OwnMeshType.headline, color = c.inkPrimary, modifier = Modifier.weight(1f))
            StatusPill(
                stringResource(
                    when {
                        binding.grant.canControlRemote -> R.string.remote_grant_control
                        binding.grant.canViewRemote -> R.string.remote_grant_view
                        else -> R.string.remote_grant_none
                    },
                ),
                if (binding.grant.canControlRemote) PillTone.INFO else PillTone.NEUTRAL,
            )
        }
        Spacer(Modifier.height(4.dp))
        Text(binding.addresses.joinToString(" · "), style = OwnMeshType.mono, color = c.inkSecondary)
        Text(
            stringResource(R.string.remote_certLine, binding.transport, binding.certificateRevision.toString(), binding.certificateId.take(12) + "…"),
            style = OwnMeshType.caption,
            color = c.inkTertiary,
        )
        Text(
            stringResource(R.string.remote_clipLine, if (binding.grant.effectiveClipboard) stringResource(R.string.common_on) else stringResource(R.string.common_off)),
            style = OwnMeshType.caption,
            color = c.inkTertiary,
        )
    }
}

@Composable
private fun SessionCard(
    state: AppUiState,
    frame: FrameSnapshot?,
    binding: TargetBinding,
    onConnect: () -> Unit,
    onSubmitPassword: (String) -> Unit,
    onCancelPassword: () -> Unit,
    onTakeControl: () -> Unit,
    onReleaseControl: () -> Unit,
    onInputMode: (InputMode) -> Unit,
    onQuality: (QualityPreset) -> Unit,
    onPointerRelative: (Int, Int) -> Unit,
    onKey: (Int, Boolean) -> Unit,
    onClipboardSend: (String) -> Unit,
    onEndSession: () -> Unit,
    onDismissNotice: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val remote = state.remote
    val connected = remote.stage == RemoteStage.CONNECTED
    val nativeReady = remote.nativeAvailable && connected
    var password by remember { mutableStateOf("") }
    var clipboardDraft by remember { mutableStateOf("") }
    LaunchedEffect(remote.passwordPromptVisible) { if (!remote.passwordPromptVisible) password = "" }
    val inputAllowed = RemoteDesktopPolicy.gateInput(remote, nativeReady)

    OwnMeshCard(padding = 18.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.remote_sessionTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
            StatusPill(stageLabel(remote.stage), stageTone(remote.stage))
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatusPill(
                if (remote.ownership == InputOwnership.CONTROLLING) stringResource(R.string.remote_ownership_control) else stringResource(R.string.remote_ownership_view),
                if (remote.ownership == InputOwnership.CONTROLLING) PillTone.OK else PillTone.NEUTRAL,
            )
            StatusPill(
                if (remote.nativeAvailable) stringResource(R.string.remote_nativeAvailable) else stringResource(R.string.remote_nativeMissing),
                if (remote.nativeAvailable) PillTone.INFO else PillTone.WARN,
            )
        }
        if (!RemoteCapabilities.REAL_SSH_WIRED) {
            Spacer(Modifier.height(10.dp))
            Notice(stringResource(R.string.remote_realSshNotWired), NoticeTone.WARN)
        }

        if (remote.stage == RemoteStage.IDLE || remote.stage == RemoteStage.ENDED || remote.stage == RemoteStage.FAILED) {
            Spacer(Modifier.height(10.dp))
            if (remote.stage == RemoteStage.FAILED && remote.errorCode != null) {
                Notice(remoteErrorText(remote.errorCode, remote.error), NoticeTone.DANGER)
                Spacer(Modifier.height(8.dp))
            }
            if (!remote.nativeAvailable) {
                Notice(stringResource(R.string.remote_nativeMissingBody), NoticeTone.WARN)
                Spacer(Modifier.height(8.dp))
            }
            PrimaryButton(
                text = stringResource(R.string.remote_connect),
                onClick = onConnect,
                enabled = state.inventoryVerifiedAt != null && !state.restoreQuarantined,
                modifier = Modifier.fillMaxWidth(),
            )
            if (state.inventoryVerifiedAt == null) {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.remote_needVerifiedInventory), style = OwnMeshType.caption, color = c.inkTertiary)
            }
        }

        if (remote.passwordPromptVisible) {
            Spacer(Modifier.height(12.dp))
            Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(c.subtle).padding(12.dp)) {
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(OwnIcons.Lock, contentDescription = null, tint = c.accent, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(stringResource(R.string.remote_passwordTitle), style = OwnMeshType.headline, color = c.inkPrimary)
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(stringResource(R.string.remote_passwordBody), style = OwnMeshType.callout, color = c.inkSecondary)
                    if (remote.error == test.ownmesh.app.domain.RemoteError.VNC_AUTH_FAILED) {
                        Spacer(Modifier.height(8.dp))
                        Notice(stringResource(R.string.remote_error_vncAuthFailed), NoticeTone.DANGER)
                    }
                    Spacer(Modifier.height(10.dp))
                    OwnTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = stringResource(R.string.remote_passwordLabel),
                        isPassword = true,
                        keyboardType = androidx.compose.ui.text.input.KeyboardType.Password,
                        imeAction = ImeAction.Done,
                        helper = stringResource(R.string.remote_passwordNote),
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SecondaryButton(stringResource(R.string.common_cancel), onClick = { password = ""; onCancelPassword() }, modifier = Modifier.weight(1f))
                        PrimaryButton(
                            text = stringResource(R.string.remote_unlock),
                            onClick = {
                                val submitted = password
                                password = ""
                                onSubmitPassword(submitted)
                            },
                            enabled = password.isNotEmpty(),
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }

        if (remote.stage == RemoteStage.CONNECTING || remote.stage == RemoteStage.WAITING_DESKTOP || remote.stage == RemoteStage.RECONNECTING) {
            Spacer(Modifier.height(12.dp))
            Notice(
                text = when (remote.stage) {
                    RemoteStage.CONNECTING -> stringResource(R.string.remote_stageConnectingBody, binding.name)
                    RemoteStage.WAITING_DESKTOP -> stringResource(R.string.remote_waitingDesktop, binding.name)
                    else -> stringResource(R.string.remote_stageReconnectingBody)
                },
                tone = NoticeTone.INFO,
                actionLabel = stringResource(R.string.common_cancel),
                onAction = onEndSession,
            )
        }

        Spacer(Modifier.height(12.dp))
        RemoteViewport(state = state, frame = frame, inputAllowed = inputAllowed, onPointerRelative = onPointerRelative)
        Spacer(Modifier.height(12.dp))

        remote.title?.takeIf { it.isNotBlank() }?.let { title ->
            Text(title, style = OwnMeshType.mono, color = c.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Spacer(Modifier.height(6.dp))
        }

        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            if (remote.ownership == InputOwnership.CONTROLLING) {
                SecondaryButton(stringResource(R.string.remote_releaseControl), onClick = onReleaseControl, enabled = connected, modifier = Modifier.weight(1f))
            } else {
                PrimaryButton(
                    text = stringResource(R.string.remote_takeControl),
                    onClick = onTakeControl,
                    enabled = connected && remote.grant.canControlRemote && remote.errorCode == null,
                    modifier = Modifier.weight(1f),
                )
            }
            if (remote.stage != RemoteStage.IDLE && remote.stage != RemoteStage.ENDED) {
                SecondaryButton(stringResource(R.string.remote_endSession), onClick = onEndSession, destructive = true, modifier = Modifier.weight(1f))
            }
        }
        Spacer(Modifier.height(6.dp))
        Text(
            when {
                !remote.grant.canControlRemote -> stringResource(R.string.remote_viewOnlyNote)
                remote.ownership == InputOwnership.CONTROLLING && remote.controlReconfirmRequired -> stringResource(R.string.remote_reconfirmNote)
                remote.ownership == InputOwnership.CONTROLLING -> stringResource(R.string.remote_controllingNote)
                else -> stringResource(R.string.remote_explicitControlNote)
            },
            style = OwnMeshType.caption,
            color = c.inkTertiary,
        )

        val notice = state.remoteNoticeKey
        if (notice != null) {
            Spacer(Modifier.height(10.dp))
            Notice(
                text = keyText(notice),
                tone = if (notice.startsWith("remote.error") || notice.startsWith("errors.")) NoticeTone.WARN else NoticeTone.INFO,
                actionLabel = stringResource(R.string.common_close),
                onAction = onDismissNotice,
            )
        }

        // ---- Cadence presets (requested cadence vs achieved FPS reported separately) ----
        Spacer(Modifier.height(16.dp))
        Text(stringResource(R.string.remote_qualityTitle), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        Segmented(
            options = listOf(
                Segment(QualityPreset.SMOOTH.name, stringResource(R.string.remote_qualitySmooth)),
                Segment(QualityPreset.BALANCED.name, stringResource(R.string.remote_qualityBalanced)),
                Segment(QualityPreset.LOW.name, stringResource(R.string.remote_qualityLow)),
            ),
            selectedKey = remote.quality.name,
            onSelect = { key -> onQuality(QualityPreset.valueOf(key)) },
        )
        Spacer(Modifier.height(6.dp))
        val achieved = remote.achievedFps
        Text(
            stringResource(
                R.string.remote_qualityCaption,
                qualityName(remote.quality),
                remote.quality.requestedUpdatesPerSecond.toString(),
                achieved?.toString() ?: stringResource(R.string.remote_fpsUnavailable),
            ),
            style = OwnMeshType.caption,
            color = c.inkSecondary,
        )
        Spacer(Modifier.height(4.dp))
        Text(stringResource(R.string.remote_qualityNote), style = OwnMeshType.caption, color = c.inkTertiary)

        // ---- Gesture mode ----
        Spacer(Modifier.height(14.dp))
        Text(stringResource(R.string.remote_inputModeTitle), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        Segmented(
            options = listOf(
                Segment(InputMode.TRACKPAD.name, stringResource(R.string.remote_modeTrackpad)),
                Segment(InputMode.TOUCH.name, stringResource(R.string.remote_modeTouch)),
            ),
            selectedKey = remote.inputMode.name,
            onSelect = { key -> onInputMode(InputMode.valueOf(key)) },
        )
        Spacer(Modifier.height(6.dp))
        Text(
            if (remote.inputMode == InputMode.TRACKPAD) stringResource(R.string.remote_gestureTrackpad) else stringResource(R.string.remote_gestureTouch),
            style = OwnMeshType.caption,
            color = c.inkTertiary,
        )

        // ---- Clipboard (explicit, permission-gated, no automatic sync) ----
        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(OwnIcons.Clipboard, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.remote_clipboardTitle), style = OwnMeshType.headline, color = c.inkPrimary, modifier = Modifier.weight(1f))
            StatusPill(
                if (remote.grant.effectiveClipboard) stringResource(R.string.remote_clipboardGranted) else stringResource(R.string.remote_clipboardNotGranted),
                if (remote.grant.effectiveClipboard) PillTone.OK else PillTone.NEUTRAL,
            )
        }
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.remote_clipboardHint), style = OwnMeshType.caption, color = c.inkSecondary)
        Spacer(Modifier.height(8.dp))
        OwnTextField(
            value = clipboardDraft,
            onValueChange = { clipboardDraft = it },
            label = stringResource(R.string.remote_clipboardLabel),
            placeholder = stringResource(R.string.remote_clipboardPlaceholder),
            singleLine = false,
            minLines = 2,
            helper = stringResource(R.string.remote_clipboardBytes, clipboardDraft.toByteArray(Charsets.UTF_8).size, test.ownmesh.app.domain.PermissionPolicy.MAX_CLIPBOARD_BYTES),
            enabled = remote.grant.effectiveClipboard && inputAllowed,
        )
        Spacer(Modifier.height(8.dp))
        SecondaryButton(
            text = stringResource(R.string.remote_clipboardSend),
            onClick = {
                val snapshot = clipboardDraft
                onClipboardSend(snapshot)
                clipboardDraft = ""
            },
            enabled = remote.grant.effectiveClipboard && inputAllowed && clipboardDraft.isNotEmpty(),
            modifier = Modifier.fillMaxWidth(),
        )
        if (!remote.grant.effectiveClipboard) {
            Spacer(Modifier.height(4.dp))
            Text(stringResource(R.string.remote_error_clipboardNotGranted), style = OwnMeshType.caption, color = c.inkTertiary)
        } else if (remote.ownership != InputOwnership.CONTROLLING) {
            Spacer(Modifier.height(4.dp))
            Text(stringResource(R.string.remote_error_takeControlFirst), style = OwnMeshType.caption, color = c.inkTertiary)
        }

        // ---- Special keys ----
        Spacer(Modifier.height(16.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(OwnIcons.Keyboard, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.remote_keysTitle), style = OwnMeshType.headline, color = c.inkPrimary, modifier = Modifier.weight(1f))
        }
        Spacer(Modifier.height(6.dp))
        Text(
            if (inputAllowed) stringResource(R.string.remote_keysHint) else stringResource(R.string.remote_keysHintDisabled),
            style = OwnMeshType.caption,
            color = c.inkTertiary,
        )
        Spacer(Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            for ((labelRes, keysym) in SPECIAL_KEYS) {
                ActionChip(
                    text = stringResource(labelRes),
                    onClick = {
                        onKey(keysym, true)
                        onKey(keysym, false)
                    },
                    enabled = inputAllowed,
                )
            }
        }
        if (remote.displayCount > 1) {
            Spacer(Modifier.height(12.dp))
            Text(stringResource(R.string.remote_displayTitle), style = OwnMeshType.subhead, color = c.inkSecondary)
            Text(stringResource(R.string.remote_displayCurrent, remote.selectedDisplay + 1, remote.displayCount), style = OwnMeshType.caption, color = c.inkTertiary)
        }
        Spacer(Modifier.height(8.dp))
    }
}

private val SPECIAL_KEYS: List<Pair<Int, Int>> = listOf(
    R.string.remote_key_escape to 0xFF1B,
    R.string.remote_key_tab to 0xFF09,
    R.string.remote_key_enter to 0xFF0D,
    R.string.remote_key_backspace to 0xFF08,
    R.string.remote_key_ctrl to 0xFFE3,
    R.string.remote_key_alt to 0xFFE9,
    R.string.remote_key_super to 0xFFEB,
    R.string.remote_key_f11 to 0xFFC8,
)

@Composable
fun RemoteViewport(state: AppUiState, frame: FrameSnapshot?, inputAllowed: Boolean, onPointerRelative: (Int, Int) -> Unit) {
    val c = OwnMeshTheme.colors
    val remote = state.remote
    val viewportDark = Color(0xFF0F0F10)
    val viewportInk = Color(0xFFF4F3EF)
    val viewportMuted = Color(0xFFA3A29D)
    val shape = RoundedCornerShape(14.dp)
    val gestureModifier = if (inputAllowed) {
        Modifier.pointerInput(remote.inputMode, remote.targetId) {
            var accX = 0f
            var accY = 0f
            detectDragGestures(
                onDragStart = { accX = 0f; accY = 0f },
                onDrag = { change, drag ->
                    change.consume()
                    accX += drag.x
                    accY += drag.y
                    if (kotlin.math.abs(accX) >= 1f || kotlin.math.abs(accY) >= 1f) {
                        val dx = accX.toInt()
                        val dy = accY.toInt()
                        accX -= dx
                        accY -= dy
                        onPointerRelative(dx, dy)
                    }
                },
            )
        }
    } else Modifier
    Box(
        Modifier
            .fillMaxWidth()
            .aspectRatio(16f / 10f)
            .clip(shape)
            .background(viewportDark)
            .border(1.dp, c.borderSubtle, shape)
            .then(gestureModifier),
        contentAlignment = Alignment.Center,
    ) {
        if (remote.stage == RemoteStage.CONNECTED && frame != null) {
            Image(
                bitmap = frame.bitmap.asImageBitmap(),
                contentDescription = stringResource(R.string.remote_viewportLiveTitle),
                contentScale = ContentScale.Fit,
                modifier = Modifier.fillMaxSize().testTag("remote_frame_image"),
            )
        } else Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            when {
                remote.stage == RemoteStage.CONNECTED && remote.nativeAvailable && remote.firstFrameReceived -> {
                    Icon(OwnIcons.Remote, contentDescription = null, tint = viewportInk, modifier = Modifier.size(34.dp))
                    Spacer(Modifier.height(8.dp))
                    Text(stringResource(R.string.remote_viewportLiveTitle), style = OwnMeshType.headline, color = viewportInk, textAlign = TextAlign.Center)
                    Text(stringResource(R.string.remote_viewportLiveBody), style = OwnMeshType.caption, color = viewportMuted, textAlign = TextAlign.Center)
                }
                remote.stage == RemoteStage.CONNECTING || remote.stage == RemoteStage.WAITING_DESKTOP || remote.stage == RemoteStage.RECONNECTING -> {
                    CircularProgressIndicator(Modifier.size(26.dp), color = viewportInk, strokeWidth = 2.dp)
                    Spacer(Modifier.height(10.dp))
                    Text(
                        if (remote.stage == RemoteStage.WAITING_DESKTOP) stringResource(R.string.remote_viewportWaiting) else stringResource(R.string.remote_viewportConnecting),
                        style = OwnMeshType.callout,
                        color = viewportInk,
                        textAlign = TextAlign.Center,
                    )
                }
                else -> {
                    Icon(OwnIcons.Remote, contentDescription = null, tint = viewportMuted, modifier = Modifier.size(34.dp))
                    Spacer(Modifier.height(8.dp))
                    Text(stringResource(R.string.remote_viewportIdleTitle), style = OwnMeshType.headline, color = viewportInk, textAlign = TextAlign.Center)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        if (remote.stage == RemoteStage.FAILED) stringResource(R.string.remote_viewportFailedBody) else stringResource(R.string.remote_viewportIdleBody),
                        style = OwnMeshType.caption,
                        color = viewportMuted,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
        if (remote.stage == RemoteStage.CONNECTED) {
            Box(
                Modifier
                    .align(Alignment.TopStart)
                    .padding(10.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .background(Color(0xB3141413))
                    .padding(horizontal = 10.dp, vertical = 4.dp),
            ) {
                Text(
                    if (remote.ownership == InputOwnership.CONTROLLING) stringResource(R.string.remote_ownership_control) else stringResource(R.string.remote_ownership_view),
                    style = OwnMeshType.micro,
                    color = viewportInk,
                )
            }
        }
    }
}

@Composable
private fun stageLabel(stage: RemoteStage): String = stringResource(
    when (stage) {
        RemoteStage.IDLE -> R.string.remote_stage_idle
        RemoteStage.CONNECTING -> R.string.remote_stage_connecting
        RemoteStage.WAITING_DESKTOP -> R.string.remote_stage_waiting
        RemoteStage.CONNECTED -> R.string.remote_stage_connected
        RemoteStage.RECONNECTING -> R.string.remote_stage_reconnecting
        RemoteStage.ENDED -> R.string.remote_stage_ended
        RemoteStage.FAILED -> R.string.remote_stage_failed
    },
)

private fun stageTone(stage: RemoteStage): PillTone = when (stage) {
    RemoteStage.CONNECTED -> PillTone.OK
    RemoteStage.CONNECTING, RemoteStage.WAITING_DESKTOP, RemoteStage.RECONNECTING -> PillTone.INFO
    RemoteStage.FAILED -> PillTone.DANGER
    else -> PillTone.NEUTRAL
}

@Composable
private fun qualityName(preset: QualityPreset): String = stringResource(
    when (preset) {
        QualityPreset.SMOOTH -> R.string.remote_qualitySmooth
        QualityPreset.BALANCED -> R.string.remote_qualityBalanced
        QualityPreset.LOW -> R.string.remote_qualityLow
    },
)

@Composable
private fun remoteErrorText(code: String, error: test.ownmesh.app.domain.RemoteError?): String {
    val key = when (error ?: RemoteDesktopPolicy.mapError(code)) {
        test.ownmesh.app.domain.RemoteError.PASSWORD_REQUIRED -> "remote.error.passwordRequired"
        test.ownmesh.app.domain.RemoteError.VNC_AUTH_FAILED -> "remote.error.vncAuthFailed"
        test.ownmesh.app.domain.RemoteError.POLICY_DENIED -> "remote.error.policyDenied"
        test.ownmesh.app.domain.RemoteError.LEASE_EXPIRED -> "remote.error.leaseExpired"
        test.ownmesh.app.domain.RemoteError.UNSUPPORTED_PIXEL_FORMAT -> "remote.error.unsupportedPixelFormat"
        test.ownmesh.app.domain.RemoteError.UNSUPPORTED_ENCODING -> "remote.error.unsupportedEncoding"
        test.ownmesh.app.domain.RemoteError.GRANT_CHANGED -> "remote.error.grantChanged"
        test.ownmesh.app.domain.RemoteError.TARGET_UNAVAILABLE -> "remote.error.targetOffline"
        test.ownmesh.app.domain.RemoteError.NATIVE_UNAVAILABLE -> "errors.remoteNativeUnavailable"
        test.ownmesh.app.domain.RemoteError.NOT_CONFIGURED -> "remote.error.notConfigured"
        test.ownmesh.app.domain.RemoteError.TRANSPORT -> "remote.error.transport"
        test.ownmesh.app.domain.RemoteError.INVALID_INPUT -> "remote.error.invalidInput"
        else -> "errors.generic"
    }
    return keyText(key)
}

@Suppress("unused")
private fun unusedTap(): Unit = Unit
