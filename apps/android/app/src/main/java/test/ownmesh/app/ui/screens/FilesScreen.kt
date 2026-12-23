// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.domain.ByteFormat
import test.ownmesh.app.domain.ConflictChoice
import test.ownmesh.app.domain.TransferDirection
import test.ownmesh.app.domain.TransferItem
import test.ownmesh.app.domain.TransferQueue
import test.ownmesh.app.domain.TransferState
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.FilesUiState
import test.ownmesh.app.ui.RemoteEntry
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
import test.ownmesh.app.ui.relativeTimeText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import java.time.Instant
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FilesScreen(
    state: AppUiState,
    onSelectTarget: (String) -> Unit,
    onBrowse: (String) -> Unit,
    onUpload: (String) -> Unit,
    onDownload: (String) -> Unit,
    onPause: (String) -> Unit,
    onResume: (String) -> Unit,
    onCancel: (String) -> Unit,
    onRetry: (String) -> Unit,
    onRemove: (String) -> Unit,
    onResolveConflict: (String, ConflictChoice, String?) -> Unit,
    onReselect: (String) -> Unit,
    onRateLimit: (Long) -> Unit,
    onDismissNotice: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val context = LocalContext.current
    val files = state.files
    val targets = state.remoteTargets.filter { it.grant.canReadFiles }
    val uploadLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) onUpload(displayName(context, uri))
    }
    val now = Instant.now()

    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.files_title), style = OwnMeshType.title1, color = c.inkPrimary)
                Text(stringResource(R.string.files_subtitle), style = OwnMeshType.callout, color = c.inkSecondary)
            }
        }
        Spacer(Modifier.height(12.dp))
        if (state.inventoryErrorKey != null) {
            Notice(keyText(state.inventoryErrorKey), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 10.dp))
        }
        if (files.noticeKey != null) {
            Notice(
                text = keyText(files.noticeKey),
                tone = NoticeTone.WARN,
                actionLabel = stringResource(R.string.common_close),
                onAction = onDismissNotice,
                modifier = Modifier.padding(bottom = 10.dp),
            )
        }
        if (files.pausedWhileAway) {
            Notice(stringResource(R.string.files_pausedWhileAway), NoticeTone.INFO, modifier = Modifier.padding(bottom = 10.dp))
        }

        if (targets.isEmpty()) {
            OwnMeshCard(padding = 6.dp) {
                Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Box(Modifier.size(56.dp).clip(RoundedCornerShape(16.dp)).background(c.subtle), contentAlignment = Alignment.Center) {
                        Icon(OwnIcons.Files, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(26.dp))
                    }
                    Spacer(Modifier.height(12.dp))
                    Text(stringResource(R.string.files_noTargetsTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                    Spacer(Modifier.height(6.dp))
                    Text(stringResource(R.string.files_noTargetsBody), style = OwnMeshType.callout, color = c.inkSecondary, textAlign = TextAlign.Center)
                }
            }
        } else {
            OwnMeshCard(padding = 16.dp) {
                Text(stringResource(R.string.files_targetsTitle), style = OwnMeshType.title3, color = c.inkPrimary)
                Spacer(Modifier.height(4.dp))
                Text(stringResource(R.string.files_targetsHint), style = OwnMeshType.caption, color = c.inkSecondary)
                Spacer(Modifier.height(10.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (target in targets) {
                        ChipButton(
                            text = target.name + " · " + if (target.grant.canWriteFiles) stringResource(R.string.permissions_readWrite) else stringResource(R.string.permissions_readOnly),
                            selected = target.targetId == files.targetId,
                            onClick = { onSelectTarget(target.targetId) },
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))

            if (files.targetId != null && targets.any { it.targetId == files.targetId }) {
                BrowserCard(
                    files = files,
                    now = now,
                    onBrowse = onBrowse,
                    onUpload = { uploadLauncher.launch(arrayOf("*/*")) },
                    onDownload = onDownload,
                )
                Spacer(Modifier.height(12.dp))
            }
            TransferQueueCard(
                state = state,
                files = files,
                onPause = onPause,
                onResume = onResume,
                onCancel = onCancel,
                onRetry = onRetry,
                onRemove = onRemove,
                onResolveConflict = onResolveConflict,
                onReselect = onReselect,
                onRateLimit = onRateLimit,
            )
        }
        Spacer(Modifier.height(24.dp))
    }
}

private fun displayName(context: Context, uri: Uri): String {
    return runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) cursor.getString(0) else null
        }
    }.getOrNull()?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment?.substringAfterLast('/') ?: "file"
}

@Composable
private fun BrowserCard(
    files: FilesUiState,
    now: Instant,
    onBrowse: (String) -> Unit,
    onUpload: () -> Unit,
    onDownload: (String) -> Unit,
) {
    val c = OwnMeshTheme.colors
    val canWrite = !files.readOnly
    OwnMeshCard(padding = 16.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.files_browseTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
            StatusPill(
                if (canWrite) stringResource(R.string.permissions_readWrite) else stringResource(R.string.permissions_readOnly),
                if (canWrite) PillTone.INFO else PillTone.NEUTRAL,
            )
        }
        Spacer(Modifier.height(8.dp))
        Row(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .background(c.subtle)
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(OwnIcons.Files, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(8.dp))
            Text(
                "/" + files.remotePath.trim('/'),
                style = OwnMeshType.mono,
                color = c.inkPrimary,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (files.remotePath.isNotBlank()) {
                TextLink(stringResource(R.string.files_up), onClick = { onBrowse(parentPath(files.remotePath)) })
            }
            TextLink(stringResource(R.string.common_refresh), onClick = { onBrowse(files.remotePath) }, enabled = !files.browsing)
        }
        Spacer(Modifier.height(8.dp))
        Text(if (canWrite) stringResource(R.string.files_readWriteNote) else stringResource(R.string.files_readOnlyNote), style = OwnMeshType.caption, color = c.inkTertiary)
        Spacer(Modifier.height(10.dp))
        if (files.browseErrorKey != null) {
            Notice(
                text = keyText(files.browseErrorKey),
                tone = NoticeTone.WARN,
                actionLabel = stringResource(R.string.common_retry),
                onAction = { onBrowse(files.remotePath) },
            )
            Spacer(Modifier.height(10.dp))
        } else if (files.entries.isEmpty()) {
            Text(
                if (files.browsing) stringResource(R.string.overview_loading) else stringResource(R.string.files_emptyDir),
                style = OwnMeshType.callout,
                color = c.inkSecondary,
                modifier = Modifier.padding(vertical = 8.dp),
            )
        } else {
            for (entry in files.entries) {
                EntryRow(entry = entry, now = now, onOpen = { onBrowse(joinPath(files.remotePath, entry.name)) }, onDownload = { onDownload(entry.name) })
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SecondaryButton(
                text = stringResource(R.string.files_upload),
                onClick = onUpload,
                enabled = canWrite,
                leadingIcon = OwnIcons.Plus,
                modifier = Modifier.weight(1f),
            )
        }
        if (!canWrite) {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.files_uploadReadOnlyNote), style = OwnMeshType.caption, color = c.inkTertiary)
        }
        Spacer(Modifier.height(8.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(OwnIcons.Info, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(6.dp))
            Text(stringResource(R.string.files_pathNote), style = OwnMeshType.caption, color = c.inkTertiary)
        }
    }
}

private fun parentPath(path: String): String {
    val trimmed = path.trim('/')
    return if (trimmed.contains('/')) trimmed.substringBeforeLast('/') else ""
}

private fun joinPath(base: String, name: String): String {
    val b = base.trim('/')
    return if (b.isEmpty()) name else "$b/$name"
}

@Composable
private fun EntryRow(entry: RemoteEntry, now: Instant, onOpen: () -> Unit, onDownload: () -> Unit) {
    val c = OwnMeshTheme.colors
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .then(if (entry.isDirectory) Modifier.clickable(onClick = onOpen) else Modifier)
            .padding(horizontal = 6.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(32.dp).clip(RoundedCornerShape(9.dp)).background(c.subtle), contentAlignment = Alignment.Center) {
            Icon(if (entry.isDirectory) OwnIcons.Files else OwnIcons.Copy, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(16.dp))
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(entry.name, style = OwnMeshType.callout.copy(fontWeight = FontWeight.Medium), color = c.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val meta = buildList {
                if (entry.isDirectory) add(stringResource(R.string.files_kindFolder)) else entry.size?.let { add(ByteFormat.format(it, Locale.getDefault())) }
                entry.modifiedAt?.let { add(relativeTimeText(it, now)) }
            }.joinToString(" · ")
            if (meta.isNotBlank()) Text(meta, style = OwnMeshType.caption, color = c.inkTertiary)
        }
        if (entry.isDirectory) {
            Icon(OwnIcons.ChevronRight, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(18.dp))
        } else {
            TextLink(stringResource(R.string.files_downloadAction), onClick = onDownload)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TransferQueueCard(
    state: AppUiState,
    files: FilesUiState,
    onPause: (String) -> Unit,
    onResume: (String) -> Unit,
    onCancel: (String) -> Unit,
    onRetry: (String) -> Unit,
    onRemove: (String) -> Unit,
    onResolveConflict: (String, ConflictChoice, String?) -> Unit,
    onReselect: (String) -> Unit,
    onRateLimit: (Long) -> Unit,
) {
    val c = OwnMeshTheme.colors
    OwnMeshCard(padding = 16.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.files_queueTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
            if (files.queue.isNotEmpty()) {
                Text(stringResource(R.string.files_queueCount, files.queue.size, TransferQueue.MAX_QUEUE), style = OwnMeshType.caption, color = c.inkTertiary)
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(stringResource(R.string.files_rateTitle), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (preset in TransferQueue.RATE_PRESETS) {
                ChipButton(
                    text = rateLabel(preset),
                    selected = files.rateLimitBps == preset,
                    onClick = { onRateLimit(preset) },
                )
            }
        }
        Spacer(Modifier.height(10.dp))
        if (files.queue.isEmpty()) {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(c.subtle).padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(stringResource(R.string.files_queueEmpty), style = OwnMeshType.callout, color = c.inkSecondary, textAlign = TextAlign.Center)
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.files_queueEmptyHint), style = OwnMeshType.caption, color = c.inkTertiary, textAlign = TextAlign.Center)
            }
        } else {
            for (item in files.queue) {
                TransferRow(
                    item = item,
                    onPause = { onPause(item.id) },
                    onResume = { onResume(item.id) },
                    onCancel = { onCancel(item.id) },
                    onRetry = { onRetry(item.id) },
                    onRemove = { onRemove(item.id) },
                    onResolveConflict = { choice, name -> onResolveConflict(item.id, choice, name) },
                    onReselect = { onReselect(item.id) },
                )
                Spacer(Modifier.height(8.dp))
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(stringResource(R.string.files_queueNote), style = OwnMeshType.caption, color = c.inkTertiary)
    }
}

@Composable
private fun rateLabel(preset: Long): String = when (preset) {
    0L -> stringResource(R.string.files_rateUnlimited)
    262_144L -> "256 KB/s"
    1_048_576L -> "1 MB/s"
    4_194_304L -> "4 MB/s"
    else -> "10 MB/s"
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TransferRow(
    item: TransferItem,
    onPause: () -> Unit,
    onResume: () -> Unit,
    onCancel: () -> Unit,
    onRetry: () -> Unit,
    onRemove: () -> Unit,
    onResolveConflict: (ConflictChoice, String?) -> Unit,
    onReselect: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    var renameDraft by remember(item.id) { mutableStateOf("") }
    val locale = Locale.getDefault()
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(c.subtle)
            .padding(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            StatusPill(
                if (item.direction == TransferDirection.UPLOAD) stringResource(R.string.files_directionUpload) else stringResource(R.string.files_directionDownload),
                PillTone.NEUTRAL,
            )
            Spacer(Modifier.width(8.dp))
            Text(item.displayName, style = OwnMeshType.headline, color = c.inkPrimary, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
            StatusPill(stateLabel(item.state), stateTone(item.state))
        }
        Spacer(Modifier.height(8.dp))
        if (item.bytesTotal > 0) {
            LinearProgressIndicator(
                progress = { item.progressPercent / 100f },
                modifier = Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(999.dp)),
                color = when (item.state) {
                    TransferState.COMPLETED -> c.statusOk
                    TransferState.FAILED -> c.statusDanger
                    else -> c.accent
                },
                trackColor = c.borderSubtle,
            )
            Spacer(Modifier.height(6.dp))
        }
        Text(
            if (item.bytesTotal > 0) {
                stringResource(R.string.files_progress, item.progressPercent, ByteFormat.format(item.bytesTransferred, locale), ByteFormat.format(item.bytesTotal, locale))
            } else {
                stringResource(R.string.files_sizeUnknown)
            },
            style = OwnMeshType.numeric,
            color = c.inkSecondary,
        )
        item.resumedFromPercent?.let {
            Spacer(Modifier.height(4.dp))
            Text(stringResource(R.string.files_resumedFrom, it), style = OwnMeshType.caption, color = c.statusOk)
        }
        item.error?.let { error ->
            Spacer(Modifier.height(6.dp))
            Text(transferErrorText(error, item.conflict), style = OwnMeshType.caption, color = c.statusDanger)
        }
        if (item.state == TransferState.NEEDS_RESELECT) {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.files_reselectHint), style = OwnMeshType.caption, color = c.statusWarn)
        }
        if (item.conflict) {
            Spacer(Modifier.height(8.dp))
            Column(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(c.card).padding(10.dp)) {
                Text(stringResource(R.string.files_conflictTitle), style = OwnMeshType.subhead.copy(fontWeight = FontWeight.SemiBold), color = c.inkPrimary)
                Spacer(Modifier.height(4.dp))
                Text(stringResource(R.string.files_conflictBody), style = OwnMeshType.caption, color = c.inkSecondary)
                Spacer(Modifier.height(8.dp))
                OwnTextField(
                    value = renameDraft,
                    onValueChange = { renameDraft = it.take(240) },
                    label = stringResource(R.string.files_conflictRenameLabel),
                    placeholder = stringResource(R.string.files_conflictRenamePlaceholder),
                    singleLine = true,
                )
                Spacer(Modifier.height(8.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    TransferActionButton(
                        text = stringResource(R.string.files_conflictRename),
                        onClick = { onResolveConflict(ConflictChoice.RENAME, renameDraft) },
                        enabled = renameDraft.isNotBlank(),
                        primary = true,
                    )
                    TransferActionButton(text = stringResource(R.string.files_conflictSkip), onClick = { onResolveConflict(ConflictChoice.SKIP, null) })
                    TransferActionButton(text = stringResource(R.string.files_conflictCancel), onClick = { onResolveConflict(ConflictChoice.CANCEL, null) }, destructive = true)
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            when (item.state) {
                TransferState.RUNNING -> {
                    if (item.direction == TransferDirection.UPLOAD || item.direction == TransferDirection.DOWNLOAD) {
                        TransferActionButton(stringResource(R.string.files_pause), onClick = onPause)
                    }
                    TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                }
                TransferState.PAUSED, TransferState.RESUMABLE, TransferState.QUEUED -> {
                    if (item.state != TransferState.QUEUED || item.error != null) {
                        TransferActionButton(stringResource(R.string.files_resume), onClick = onResume, primary = true)
                    }
                    if (item.state != TransferState.QUEUED) TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                }
                TransferState.VERIFYING, TransferState.COMMITTING -> TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                TransferState.CANCELLING -> Unit
                TransferState.FAILED -> {
                    if (!item.conflict) {
                        TransferActionButton(stringResource(R.string.files_retry), onClick = onRetry, primary = true)
                        TransferActionButton(stringResource(R.string.files_remove), onClick = onRemove)
                    }
                }
                TransferState.NEEDS_RESELECT -> {
                    TransferActionButton(stringResource(R.string.files_reselect), onClick = onReselect, primary = true)
                    TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                }
                TransferState.COMPLETED, TransferState.CANCELLED -> TransferActionButton(stringResource(R.string.files_remove), onClick = onRemove)
            }
        }
    }
}

@Composable
private fun stateLabel(state: TransferState): String = stringResource(
    when (state) {
        TransferState.QUEUED -> R.string.files_stateQueued
        TransferState.RUNNING -> R.string.files_stateRunning
        TransferState.PAUSED -> R.string.files_statePaused
        TransferState.VERIFYING -> R.string.files_stateVerifying
        TransferState.COMMITTING -> R.string.files_stateCommitting
        TransferState.COMPLETED -> R.string.files_stateCompleted
        TransferState.FAILED -> R.string.files_stateFailed
        TransferState.CANCELLING -> R.string.files_stateCancelling
        TransferState.CANCELLED -> R.string.files_stateCancelled
        TransferState.RESUMABLE -> R.string.files_stateResumable
        TransferState.NEEDS_RESELECT -> R.string.files_stateNeedsReselect
    },
)

private fun stateTone(state: TransferState): PillTone = when (state) {
    TransferState.COMPLETED -> PillTone.OK
    TransferState.FAILED -> PillTone.DANGER
    TransferState.NEEDS_RESELECT, TransferState.PAUSED, TransferState.RESUMABLE -> PillTone.WARN
    TransferState.RUNNING, TransferState.QUEUED, TransferState.VERIFYING, TransferState.COMMITTING -> PillTone.INFO
    else -> PillTone.NEUTRAL
}

@Composable
private fun transferErrorText(error: test.ownmesh.app.domain.TransferError, conflict: Boolean): String {
    if (conflict || error == test.ownmesh.app.domain.TransferError.CONFLICT_DESTINATION_EXISTS) return stringResource(R.string.files_conflictBody)
    val key = when (error) {
        test.ownmesh.app.domain.TransferError.HOST_TRANSFER_EXPIRED -> "files.error.transferNotFound"
        test.ownmesh.app.domain.TransferError.BINDING_MISMATCH -> "files.error.unauthorizedBinding"
        test.ownmesh.app.domain.TransferError.PREFIX_MISMATCH -> "files.error.prefixMismatch"
        test.ownmesh.app.domain.TransferError.SOURCE_CHANGED -> "files.error.sourceChanged"
        test.ownmesh.app.domain.TransferError.LOCAL_GRANT_LOST -> "files.notice.reselectUnavailable"
        test.ownmesh.app.domain.TransferError.NOT_CONFIGURED -> "remote.error.notConfigured"
        test.ownmesh.app.domain.TransferError.NATIVE_UNAVAILABLE -> "errors.remoteNativeUnavailable"
        test.ownmesh.app.domain.TransferError.RESUME_REJECTED -> "files.error.generic"
        test.ownmesh.app.domain.TransferError.CANCELLED -> "files.notice.hostAbortRequested"
        test.ownmesh.app.domain.TransferError.PERMISSION_DENIED -> "files.error.noGrant"
        test.ownmesh.app.domain.TransferError.INTEGRITY -> "files.error.digestMismatch"
        test.ownmesh.app.domain.TransferError.NETWORK -> "errors.networkUnreachable"
        else -> "files.error.generic"
    }
    return keyText(key)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TransferActionButton(text: String, onClick: () -> Unit, enabled: Boolean = true, primary: Boolean = false, destructive: Boolean = false) {
    val c = OwnMeshTheme.colors
    val shown = text
    if (primary) {
        PrimaryButton(shown, onClick = onClick, enabled = enabled)
    } else {
        SecondaryButton(shown, onClick = onClick, enabled = enabled, destructive = destructive)
    }
}

@Suppress("unused")
private fun unusedSegments(): List<Segment> = emptyList()
