// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import test.ownmesh.app.ui.components.actionClick
import test.ownmesh.app.ui.components.panelEntry
import androidx.compose.runtime.key
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.animateFloatAsState
import android.net.Uri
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
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.platform.testTag
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.progressSemantics
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.BuildConfig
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
    onBack: () -> Unit,
    onBrowse: (String) -> Unit,
    onUpload: (Uri) -> Unit,
    onDownload: (String, Uri) -> Unit,
    onOpenSaved: (String) -> Unit,
    onPause: (String) -> Unit,
    onResume: (String) -> Unit,
    onCancel: (String) -> Unit,
    onRetry: (String) -> Unit,
    onRemove: (String) -> Unit,
    onResolveConflict: (String, ConflictChoice, String?) -> Unit,
    onReselect: (String) -> Unit,
    onRateLimit: (Long) -> Unit,
    onDismissNotice: () -> Unit,
    onCancelBrowse: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val files = state.files
    val binding = state.remoteTargets.firstOrNull { it.targetId == files.targetId && it.grant.canReadFiles }
    // Forget a pending picker request if the signed target or current folder changes.
    var uploading by remember(binding, files.remotePath) { mutableStateOf(false) }
    var downloading by remember(binding, files.remotePath) { mutableStateOf<String?>(null) }
    var queueOpen by remember { mutableStateOf(false) }
    val firstConflictId = files.queue.firstOrNull { it.conflict }?.id
    androidx.compose.runtime.LaunchedEffect(firstConflictId) {
        if (firstConflictId != null) queueOpen = true
    }
    val uploadLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null && uploading) onUpload(uri)
        uploading = false
    }
    val downloadLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val name = downloading
        if (uri != null && name != null) onDownload(name, uri)
        downloading = null
    }
    val now = Instant.now()
    val canWrite = binding?.grant?.canWriteFiles == true && !files.readOnly
    val cancelListing = if (files.remotePath.isBlank() && files.entries.isEmpty()) onBack else onCancelBrowse
    androidx.activity.compose.BackHandler {
        when {
            queueOpen -> queueOpen = false
            files.browsing -> cancelListing()
            else -> files.parentOnBack()?.let(onBrowse) ?: onBack()
        }
    }

    Column(Modifier.fillMaxSize().background(c.canvas).displayCutoutPadding().statusBarsPadding().navigationBarsPadding().testTag("files_surface")) {
        // Header: host, up, current folder (07 §3.7 手机取送文件).
        Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(horizontal = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            androidx.compose.material3.IconButton(onClick = onBack) {
                Icon(OwnIcons.Back, contentDescription = stringResource(R.string.common_back), tint = c.inkPrimary)
            }
            Column(Modifier.weight(1f)) {
                Text(binding?.name ?: files.targetId.orEmpty(), style = OwnMeshType.headline, color = c.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    if (files.remotePath.isBlank()) stringResource(R.string.files_homeFolder) else "/" + files.remotePath.trim('/'),
                    style = OwnMeshType.caption,
                    color = c.inkSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.StartEllipsis,
                )
            }
            if (files.browsing) {
                TextLink(stringResource(R.string.files_cancel), onClick = cancelListing, modifier = Modifier.testTag("files_cancel_browse"))
            } else {
                if (files.remotePath.isNotBlank()) {
                    TextLink(stringResource(R.string.files_up), onClick = { onBrowse(parentPath(files.remotePath)) }, modifier = Modifier.testTag("files_up"))
                }
                TextLink(stringResource(R.string.common_refresh), onClick = { onBrowse(files.remotePath) }, enabled = binding != null)
            }
            Spacer(Modifier.width(8.dp))
        }
        Column(Modifier.padding(horizontal = 16.dp)) {
            if (binding == null) {
                Notice(stringResource(R.string.files_targetGone), NoticeTone.WARN, actionLabel = stringResource(R.string.common_back), onAction = onBack, modifier = Modifier.padding(bottom = 8.dp))
            }
            if (files.noticeKey != null) {
                Notice(keyText(files.noticeKey), NoticeTone.WARN, actionLabel = stringResource(R.string.common_close), onAction = onDismissNotice, modifier = Modifier.padding(bottom = 8.dp))
            }
            if (files.pausedWhileAway && files.queue.any { it.state == TransferState.PAUSED }) {
                Notice(
                    stringResource(R.string.files_pausedWhileAway),
                    NoticeTone.INFO,
                    actionLabel = stringResource(R.string.files_resume),
                    onAction = { files.queue.filter { it.state == TransferState.PAUSED }.forEach { onResume(it.id) } },
                    modifier = Modifier.padding(bottom = 8.dp),
                )
            }
            if (files.browseErrorKey != null) {
                Notice(keyText(files.browseErrorKey), NoticeTone.WARN, actionLabel = stringResource(R.string.common_retry), onAction = { onBrowse(files.retryDirectory ?: files.remotePath) }, modifier = Modifier.padding(bottom = 8.dp))
            }
        }
        androidx.compose.foundation.lazy.LazyColumn(
            Modifier.weight(1f).fillMaxWidth().testTag("files_list"),
            contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 4.dp),
        ) {
            if (files.entries.isEmpty()) {
                item {
                    Text(
                        if (files.browsing) stringResource(R.string.overview_loading) else if (files.browseErrorKey == null) stringResource(R.string.files_emptyDir) else "",
                        style = OwnMeshType.callout,
                        color = c.inkSecondary,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
            items(files.entries.size, key = { files.entries[it].name }) { index ->
                val entry = files.entries[index]
                EntryRow(
                    entry = entry,
                    now = now,
                    enabled = !files.browsing,
                    onOpen = { onBrowse(joinPath(files.remotePath, entry.name)) },
                    onDownload = {
                        downloading = entry.name
                        downloadLauncher.launch(entry.name)
                    },
                )
            }
        }
        if (canWrite) {
            Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)) {
                PrimaryButton(
                    text = stringResource(R.string.files_uploadHere),
                    onClick = {
                        uploading = true
                        uploadLauncher.launch(arrayOf("*/*"))
                    },
                    enabled = files.engineAvailable && !BuildConfig.RFB_FIXTURE && !files.browsing && files.browseErrorKey == null,
                    modifier = Modifier.fillMaxWidth().testTag("files_upload"),
                )
            }
        }
        if (files.queue.isNotEmpty()) {
            TransferSummary(
                files = files,
                onToggle = { queueOpen = !queueOpen },
                onCancel = onCancel,
                onRetry = onRetry,
                onResume = onResume,
                onOpenSaved = onOpenSaved,
            )
        }
    }
    if (queueOpen && files.queue.isNotEmpty()) {
        Box(Modifier.fillMaxSize().background(androidx.compose.ui.graphics.Color(0x66000000)).clickable { queueOpen = false }, contentAlignment = Alignment.BottomCenter) {
            Column(
                Modifier
                    .widthIn(max = 640.dp)
                    .fillMaxWidth()
                    .heightIn(max = 560.dp)
                    .panelEntry()
                    .clip(RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp))
                    .background(c.card)
                    .clickable(enabled = false) {}
                    .navigationBarsPadding()
                    .verticalScroll(rememberScrollState())
                    .padding(16.dp)
                    .testTag("files_queue"),
            ) {
                TransferQueueCard(
                    files = files,
                    onPause = onPause,
                    onResume = onResume,
                    onCancel = onCancel,
                    onRetry = onRetry,
                    onRemove = onRemove,
                    onResolveConflict = onResolveConflict,
                    onReselect = onReselect,
                    onRateLimit = onRateLimit,
                    onOpenSaved = onOpenSaved,
                )
                Spacer(Modifier.height(8.dp))
                SecondaryButton(stringResource(R.string.common_close), onClick = { queueOpen = false }, modifier = Modifier.fillMaxWidth())
            }
        }
    }
}

/** One line of progress with cancel; tapping opens the queue (07 §3.7). */
@Composable
private fun TransferSummary(
    files: FilesUiState,
    onToggle: () -> Unit,
    onCancel: (String) -> Unit,
    onRetry: (String) -> Unit,
    onResume: (String) -> Unit,
    onOpenSaved: (String) -> Unit,
) {
    val c = OwnMeshTheme.colors
    val active = files.queue.firstOrNull { !it.isTerminal }
    val latest = active ?: files.queue.last()
    Column(
        Modifier
            .fillMaxWidth()
            .background(c.card)
            .actionClick(onClick = onToggle)
            .padding(horizontal = 16.dp, vertical = 10.dp)
            .testTag("files_summary"),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(latest.displayName, style = OwnMeshType.callout.copy(fontWeight = FontWeight.Medium), color = c.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                val pending = files.queue.count { !it.isTerminal }
                Text(
                    buildString {
                        append(if (latest.conflict) stringResource(R.string.files_conflictTitle) else stateLabel(latest.state))
                        if (latest.bytesTotal > 0 && !latest.isTerminal) append(" · ${latest.progressPercent}%")
                        if (pending > 1) append(" · ").append(stringResource(R.string.files_morePending, pending - 1))
                    },
                    style = OwnMeshType.caption,
                    color = if (latest.state == TransferState.FAILED || latest.conflict) c.statusDanger else c.inkSecondary,
                    maxLines = 1,
                )
            }
            val saved = files.savedDownloads[latest.id]
            when {
                latest.conflict ->
                    TextLink(stringResource(R.string.files_conflictRename), onClick = onToggle)
                latest.state == TransferState.NEEDS_RESELECT ->
                    TextLink(stringResource(R.string.files_reselect), onClick = onToggle)
                latest.state == TransferState.PAUSED || latest.state == TransferState.RESUMABLE -> {
                    TextLink(stringResource(R.string.files_resume), onClick = { onResume(latest.id) })
                    Spacer(Modifier.width(4.dp))
                    TextLink(stringResource(R.string.files_cancel), onClick = { onCancel(latest.id) }, color = c.statusDanger)
                }
                latest.state == TransferState.FAILED && latest.error?.retryable == true ->
                    TextLink(stringResource(R.string.files_retry), onClick = { onRetry(latest.id) })
                active != null && active.canCancel ->
                    TextLink(stringResource(R.string.files_cancel), onClick = { onCancel(active.id) }, color = c.statusDanger)
                saved != null -> TextLink(stringResource(R.string.common_open), onClick = { onOpenSaved(saved) })
                else -> Unit
            }
        }
        if (active != null && active.bytesTotal > 0) {
            Spacer(Modifier.height(6.dp))
            key(active.id) { TransferLine(active.progressPercent / 100f, c.accent) }
        }
    }
}

/** The end of the stroke always follows bytes transferred, including pause and resume. */
@Composable
private fun TransferLine(progress: Float, color: Color) {
    val c = OwnMeshTheme.colors
    val target = progress.coerceIn(0f, 1f)
    val displayed by animateFloatAsState(target, tween(120), label = "transfer")
    Canvas(Modifier.fillMaxWidth().height(8.dp).progressSemantics(target)) {
        val fraction = minOf(displayed, target)
        val inset = 2.dp.toPx()
        val y = size.height - inset
        val x = inset + (size.width - inset * 2) * fraction
        val cap = if (c.isDark) StrokeCap.Round else StrokeCap.Butt
        drawLine(c.borderSubtle, Offset(inset, y), Offset(size.width - inset, y), inset, cap)
        if (fraction > 0f) {
            drawLine(color, Offset(inset, y), Offset(x, y), inset, cap)
            if (c.isDark) drawCircle(color, inset, Offset(x, y))
            else drawLine(color, Offset(x, y + inset / 2), Offset(x, 0f), inset)
        }
    }
}

private fun parentPath(path: String): String {
    val trimmed = path.trim('/')
    return if (trimmed.contains('/')) trimmed.substringBeforeLast('/') else ""
}

// Back must still leave a disconnected directory. Retry and Up remain explicit actions.
internal fun FilesUiState.parentOnBack(): String? {
    if (remotePath.isBlank()) return null
    val parent = parentPath(remotePath)
    if (browseErrorKey != null && (retryDirectory == null || retryDirectory == parent)) return null
    return parent
}

private fun joinPath(base: String, name: String): String {
    val b = base.trim('/')
    return if (b.isEmpty()) name else "$b/$name"
}

@Composable
private fun EntryRow(entry: RemoteEntry, now: Instant, enabled: Boolean, onOpen: () -> Unit, onDownload: () -> Unit) {
    val c = OwnMeshTheme.colors
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 60.dp)
            .drawBehind { drawLine(c.borderSubtle, Offset(0f, size.height - 1f), Offset(size.width, size.height - 1f), 1f) }
            .actionClick(enabled = enabled, onClick = if (entry.isDirectory) onOpen else onDownload)
            .padding(horizontal = 6.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(28.dp), contentAlignment = Alignment.Center) {
            Icon(if (entry.isDirectory) OwnIcons.Files else OwnIcons.Copy, contentDescription = null,
                tint = if (entry.isDirectory) c.accent else c.inkSecondary, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(entry.name, style = OwnMeshType.callout.copy(fontWeight = FontWeight.Medium), color = c.inkPrimary, maxLines = 1, overflow = TextOverflow.MiddleEllipsis)
            val meta = buildList {
                if (entry.isDirectory) add(stringResource(R.string.files_kindFolder)) else entry.size?.let { add(ByteFormat.format(it, Locale.getDefault())) }
                entry.modifiedAt?.let { add(relativeTimeText(it, now)) }
            }.joinToString(" · ")
            if (meta.isNotBlank()) Text(meta, style = OwnMeshType.caption, color = c.inkTertiary, maxLines = 1)
        }
        if (entry.isDirectory) {
            Icon(OwnIcons.ChevronRight, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(18.dp))
        } else {
            TextLink(stringResource(R.string.files_downloadAction), onClick = onDownload, enabled = enabled)
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TransferQueueCard(
    files: FilesUiState,
    onPause: (String) -> Unit,
    onResume: (String) -> Unit,
    onCancel: (String) -> Unit,
    onRetry: (String) -> Unit,
    onRemove: (String) -> Unit,
    onResolveConflict: (String, ConflictChoice, String?) -> Unit,
    onReselect: (String) -> Unit,
    onRateLimit: (Long) -> Unit,
    onOpenSaved: (String) -> Unit,
) {
    val c = OwnMeshTheme.colors
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(R.string.files_queueTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
        Text(stringResource(R.string.files_queueCount, files.queue.size, TransferQueue.MAX_QUEUE), style = OwnMeshType.caption, color = c.inkTertiary)
    }
    Spacer(Modifier.height(10.dp))
    for (item in files.queue) {
        key(item.id) {
            TransferRow(
                item = item,
                savedUri = files.savedDownloads[item.id],
                onOpenSaved = onOpenSaved,
                onPause = { onPause(item.id) },
                onResume = { onResume(item.id) },
                onCancel = { onCancel(item.id) },
                onRetry = { onRetry(item.id) },
                onRemove = { onRemove(item.id) },
                onResolveConflict = { choice, name -> onResolveConflict(item.id, choice, name) },
                onReselect = { onReselect(item.id) },
            )
        }
        Spacer(Modifier.height(8.dp))
    }
    Spacer(Modifier.height(4.dp))
    Text(stringResource(R.string.files_rateTitle), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        for (preset in TransferQueue.RATE_PRESETS) {
            ChipButton(text = rateLabel(preset), selected = files.rateLimitBps == preset, onClick = { onRateLimit(preset) })
        }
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
    savedUri: String?,
    onOpenSaved: (String) -> Unit,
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
            TransferLine(
                item.progressPercent / 100f,
                when (item.state) {
                    TransferState.COMPLETED -> c.statusOk
                    TransferState.FAILED -> c.statusDanger
                    else -> c.accent
                },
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
        if (savedUri != null && item.state == TransferState.COMPLETED) {
            Spacer(Modifier.height(4.dp))
            Text(stringResource(R.string.files_savedAs, item.displayName), style = OwnMeshType.caption, color = c.statusOk)
        }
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
            Column(Modifier.fillMaxWidth().panelEntry().clip(RoundedCornerShape(10.dp)).background(c.card).padding(10.dp)) {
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
                    TransferActionButton(stringResource(R.string.files_pause), onClick = onPause)
                    TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                }
                TransferState.PAUSED, TransferState.RESUMABLE -> {
                    TransferActionButton(stringResource(R.string.files_resume), onClick = onResume, primary = true)
                    TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                }
                TransferState.QUEUED, TransferState.VERIFYING ->
                    TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                TransferState.COMMITTING, TransferState.CANCELLING -> Unit
                TransferState.FAILED -> {
                    if (!item.conflict) {
                        if (item.error?.retryable == true) TransferActionButton(stringResource(R.string.files_retry), onClick = onRetry, primary = true)
                        TransferActionButton(stringResource(R.string.files_remove), onClick = onRemove)
                    }
                }
                TransferState.NEEDS_RESELECT -> {
                    TransferActionButton(stringResource(R.string.files_reselect), onClick = onReselect, primary = true)
                    TransferActionButton(stringResource(R.string.files_cancel), onClick = onCancel, destructive = true)
                }
                TransferState.COMPLETED, TransferState.CANCELLED -> {
                    if (savedUri != null) TransferActionButton(stringResource(R.string.common_open), onClick = { onOpenSaved(savedUri) }, primary = true)
                    TransferActionButton(stringResource(R.string.files_remove), onClick = onRemove)
                }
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
        test.ownmesh.app.domain.TransferError.UPLOAD_UNCONFIRMED -> "files.error.uploadUnconfirmed"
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
