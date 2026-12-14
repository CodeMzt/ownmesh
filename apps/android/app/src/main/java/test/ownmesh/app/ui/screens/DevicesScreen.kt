// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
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
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import test.ownmesh.app.R
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.Device
import test.ownmesh.app.domain.DeviceAction
import test.ownmesh.app.domain.DeviceActionPolicy
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.DeviceStatus
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.OwnTextField
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.Segmented
import test.ownmesh.app.ui.components.Segment
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.relativeTimeText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import java.time.Instant

private val UI_ACTIONS = listOf(
    DeviceAction.ENROLL, DeviceAction.ENABLE, DeviceAction.DISABLE, DeviceAction.RESET_ENROLLMENT,
    DeviceAction.ROTATE_TOKEN, DeviceAction.ROTATE_CREDENTIAL, DeviceAction.REVOKE,
    DeviceAction.RECHECK, DeviceAction.RENAME,
)

private val NAME_REGEX = Regex("^[a-z0-9][a-z0-9-]{1,31}$")

@Composable
fun DevicesScreen(
    state: AppUiState,
    onRefresh: () -> Unit,
    onAction: (Device, DeviceAction) -> Unit,
    onRename: (String, String) -> Unit,
    onCreate: (name: String, kind: DeviceKind, title: String) -> Unit,
) {
    val c = OwnMeshTheme.colors
    var showCreate by remember { mutableStateOf(false) }
    var renameTarget by remember { mutableStateOf<Device?>(null) }
    val now = Instant.now()

    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.devices_title), style = OwnMeshType.title1, color = c.inkPrimary)
                Text(stringResource(R.string.devices_subtitle), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            TextLink(stringResource(R.string.common_refresh), onClick = onRefresh, enabled = !state.devicesLoading)
        }
        Spacer(Modifier.height(12.dp))

        if (state.devicesStale && state.devices.isNotEmpty()) {
            Notice(
                text = stringResource(R.string.devices_staleLastUpdate, relativeTimeText(state.devicesFetchedAt, now)),
                tone = NoticeTone.WARN,
                modifier = Modifier.padding(bottom = 10.dp),
            )
        }
        if (state.devicesErrorKey != null) {
            Notice(
                text = keyText(state.devicesErrorKey),
                tone = NoticeTone.WARN,
                actionLabel = stringResource(R.string.common_retry),
                onAction = onRefresh,
                modifier = Modifier.padding(bottom = 10.dp),
            )
        }
        if (state.restoreQuarantined) {
            Notice(stringResource(R.string.quarantine_body), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 10.dp))
        }

        if (state.devices.isEmpty() && !state.devicesLoading) {
            OwnMeshCard(padding = 6.dp) {
                EmptyStateForDevices(onAdd = { showCreate = true })
            }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
                Text(stringResource(R.string.devices_count, state.devices.size), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.weight(1f))
                if (state.devicesLoading) {
                    CircularProgressIndicator(Modifier.size(16.dp), color = c.accent, strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                }
                ActionChip(stringResource(R.string.devices_add), onClick = { showCreate = true }, leading = OwnIcons.Plus, primary = true, enabled = !state.restoreQuarantined)
            }
            val groups = listOf(
                DeviceStatus.ACTIVE to stringResource(R.string.devices_group_active),
                DeviceStatus.PENDING to stringResource(R.string.devices_group_pending),
                DeviceStatus.DISABLED to stringResource(R.string.devices_group_disabled),
                DeviceStatus.REVOKED to stringResource(R.string.devices_group_revoked),
            )
            for ((status, label) in groups) {
                val members = state.devices.filter { it.status == status }
                if (members.isEmpty()) continue
                Text(
                    "$label · ${members.size}",
                    style = OwnMeshType.subhead,
                    color = c.inkTertiary,
                    modifier = Modifier.padding(top = 8.dp, bottom = 8.dp, start = 4.dp),
                )
                for (device in members) {
                    DeviceCard(
                        device = device,
                        state = state,
                        now = now,
                        onAction = { action -> onAction(device, action) },
                        onRename = { renameTarget = device },
                    )
                    Spacer(Modifier.height(10.dp))
                }
            }
            if (state.devices.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Text(stringResource(R.string.devices_footerHint), style = OwnMeshType.caption, color = c.inkTertiary)
            }
        }
        Spacer(Modifier.height(24.dp))
    }

    if (showCreate) {
        CreateDeviceDialog(
            state = state,
            onDismiss = { if (state.deviceActionBusy != "create") showCreate = false },
            onCreate = { name, kind, title -> onCreate(name, kind, title) },
            onDone = {
                showCreate = false
            },
        )
    }
    renameTarget?.let { device ->
        RenameDeviceDialog(
            device = device,
            onDismiss = { renameTarget = null },
            onRename = { title ->
                onRename(device.id, title)
                renameTarget = null
            },
        )
    }
}

@Composable
private fun EmptyStateForDevices(onAdd: () -> Unit) {
    val c = OwnMeshTheme.colors
    Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 22.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.size(56.dp).clip(RoundedCornerShape(16.dp)).background(c.subtle), contentAlignment = Alignment.Center) {
            Icon(OwnIcons.Devices, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(26.dp))
        }
        Spacer(Modifier.height(12.dp))
        Text(stringResource(R.string.devices_emptyTitle), style = OwnMeshType.title3, color = c.inkPrimary)
        Spacer(Modifier.height(4.dp))
        Text(stringResource(R.string.devices_emptyBody), style = OwnMeshType.callout, color = c.inkSecondary)
        Spacer(Modifier.height(14.dp))
        PrimaryButton(stringResource(R.string.devices_add), onClick = onAdd)
    }
}

private fun deviceIcon(kind: DeviceKind): ImageVector = when (kind) {
    DeviceKind.CLIENT -> OwnIcons.Devices
    DeviceKind.TARGET -> OwnIcons.Remote
    DeviceKind.INFRASTRUCTURE -> OwnIcons.Overview
    DeviceKind.PROXY_ONLY -> OwnIcons.Access
}

@Composable
private fun kindText(kind: DeviceKind): String = when (kind) {
    DeviceKind.CLIENT -> stringResource(R.string.onboarding_kind_client)
    DeviceKind.TARGET -> stringResource(R.string.onboarding_kind_target)
    DeviceKind.INFRASTRUCTURE -> stringResource(R.string.onboarding_kind_infrastructure)
    DeviceKind.PROXY_ONLY -> stringResource(R.string.onboarding_kind_proxy_only)
}

@Composable
private fun grantSummary(grant: AccessGrant?): String {
    if (grant == null) return stringResource(R.string.devices_accessUnknown)
    val remote = when (grant.remote) {
        RemoteAccess.DENY -> stringResource(R.string.permissions_deny)
        RemoteAccess.VIEW -> stringResource(R.string.permissions_viewOnly)
        RemoteAccess.CONTROL -> stringResource(R.string.permissions_canControl)
    }
    val files = when (grant.files) {
        FilesAccess.DENY -> stringResource(R.string.permissions_deny)
        FilesAccess.READ -> stringResource(R.string.permissions_readOnly)
        FilesAccess.WRITE -> stringResource(R.string.permissions_readWrite)
    }
    val clip = if (grant.effectiveClipboard) stringResource(R.string.common_on) else stringResource(R.string.common_off)
    return stringResource(R.string.devices_accessSummary, remote, files, clip)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeviceCard(
    device: Device,
    state: AppUiState,
    now: Instant,
    onAction: (DeviceAction) -> Unit,
    onRename: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val busy = state.deviceActionBusy
    val isSelf = state.record?.deviceId == device.id
    OwnMeshCard(padding = 16.dp) {
        Row(verticalAlignment = Alignment.Top) {
            Box(
                Modifier.size(40.dp).clip(RoundedCornerShape(12.dp)).background(if (device.online) c.accentSoft else c.subtle),
                contentAlignment = Alignment.Center,
            ) {
                Icon(deviceIcon(device.kind), contentDescription = null, tint = if (device.online) c.accent else c.inkSecondary, modifier = Modifier.size(21.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(device.displayName, style = OwnMeshType.headline, color = c.inkPrimary, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                    if (isSelf) {
                        Spacer(Modifier.width(6.dp))
                        StatusPill(stringResource(R.string.devices_self), PillTone.INFO)
                    }
                }
                if (device.title != device.name) {
                    Text(device.name, style = OwnMeshType.mono, color = c.inkTertiary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Spacer(Modifier.height(6.dp))
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusPill(
                        when (device.status) {
                            DeviceStatus.ACTIVE -> stringResource(R.string.devices_statusActive)
                            DeviceStatus.PENDING -> stringResource(R.string.devices_statusPending)
                            DeviceStatus.DISABLED -> stringResource(R.string.devices_statusDisabled)
                            DeviceStatus.REVOKED -> stringResource(R.string.devices_statusRevoked)
                        },
                        when (device.status) {
                            DeviceStatus.ACTIVE -> PillTone.OK
                            DeviceStatus.PENDING -> PillTone.INFO
                            DeviceStatus.DISABLED -> PillTone.WARN
                            DeviceStatus.REVOKED -> PillTone.DANGER
                        },
                    )
                    if (device.status == DeviceStatus.ACTIVE) {
                        StatusPill(if (device.online) stringResource(R.string.devices_online) else stringResource(R.string.common_offline), if (device.online) PillTone.OK else PillTone.NEUTRAL)
                    }
                    StatusPill(kindText(device.kind), if (device.kind == DeviceKind.PROXY_ONLY) PillTone.INFO else PillTone.NEUTRAL)
                }
            }
        }

        Spacer(Modifier.height(10.dp))
        if (device.addresses.isEmpty()) {
            Text(
                if (device.kind.isOverlay && device.status == DeviceStatus.PENDING) stringResource(R.string.devices_awaitingAddress) else stringResource(R.string.devices_noAddress),
                style = OwnMeshType.caption,
                color = c.inkTertiary,
            )
        } else {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                device.addresses.forEach { addr ->
                    Text(addr, style = OwnMeshType.mono, color = c.inkPrimary, modifier = Modifier.clip(RoundedCornerShape(8.dp)).background(c.subtle).padding(horizontal = 8.dp, vertical = 4.dp))
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        val meta = buildList {
            add("${stringResource(R.string.devices_labelPlatform)}: ${device.platform ?: "—"}")
            device.displayModel?.let { add("${stringResource(R.string.devices_labelModel)}: $it") }
            add("${stringResource(R.string.devices_labelLastSeen)}: ${relativeTimeText(device.lastSeen, now)}")
        }
        Text(meta.joinToString(" · "), style = OwnMeshType.caption, color = c.inkSecondary)
        device.target?.let { target ->
            if (target.certificateRevision != null || target.certificateId != null || target.transport != null) {
                Spacer(Modifier.height(8.dp))
                Column(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(c.subtle).padding(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Text(stringResource(R.string.devices_certTitle), style = OwnMeshType.micro, color = c.inkTertiary)
                    target.certificateRevision?.let { Text(stringResource(R.string.devices_certRev, it.toString()), style = OwnMeshType.caption, color = c.inkPrimary) }
                    target.certificateId?.let { Text(stringResource(R.string.devices_certId, it), style = OwnMeshType.mono, color = c.inkSecondary) }
                    target.transport?.let { Text(stringResource(R.string.devices_certTransport, it), style = OwnMeshType.caption, color = c.inkSecondary) }
                    target.sshHostFingerprint?.let { Text(stringResource(R.string.devices_certHostKey, it), style = OwnMeshType.mono, color = c.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(grantSummary(device.access), style = OwnMeshType.caption, color = c.inkSecondary)

        if (device.status != DeviceStatus.REVOKED) {
            Spacer(Modifier.height(12.dp))
            val actions = DeviceActionPolicy.availableActions(device.status, device.kind).filter { it in UI_ACTIONS }
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (action in actions) {
                    val key = "$device.id:${action.wire}"
                    val isBusy = busy == key
                    val destructive = action == DeviceAction.REVOKE || action == DeviceAction.DISABLE || action == DeviceAction.RESET_ENROLLMENT
                    val primary = action == DeviceAction.ENROLL || action == DeviceAction.ENABLE
                    ActionChip(
                        text = stringResource(actionRes(action)),
                        onClick = { if (action == DeviceAction.RENAME) onRename() else onAction(action) },
                        destructive = destructive,
                        primary = primary,
                        enabled = busy == null && !state.restoreQuarantined,
                        loading = isBusy,
                        fresh = action.fresh,
                    )
                }
            }
        } else {
            Spacer(Modifier.height(10.dp))
            Text(stringResource(R.string.devices_revokedTerminal), style = OwnMeshType.caption, color = c.inkTertiary)
        }
        if (state.restoreQuarantined) {
            Spacer(Modifier.height(8.dp))
            Text(stringResource(R.string.quarantine_actionDisabled), style = OwnMeshType.caption, color = c.statusWarn)
        }
    }
}

private fun actionRes(action: DeviceAction): Int = when (action) {
    DeviceAction.ENROLL -> R.string.devices_action_enroll
    DeviceAction.RECHECK -> R.string.devices_action_recheck
    DeviceAction.SET_EGRESS -> R.string.devices_action_set_egress
    DeviceAction.RENAME -> R.string.devices_action_rename
    DeviceAction.DISABLE -> R.string.devices_action_disable
    DeviceAction.ENABLE -> R.string.devices_action_enable
    DeviceAction.RESET_ENROLLMENT -> R.string.devices_action_reset_enrollment
    DeviceAction.ROTATE_TOKEN -> R.string.devices_action_rotate_token
    DeviceAction.ROTATE_CREDENTIAL -> R.string.devices_action_rotate_credential
    DeviceAction.REVOKE -> R.string.devices_action_revoke
    DeviceAction.ISSUE_CERTIFICATE -> R.string.devices_action_issue_certificate
    DeviceAction.ENROLL_TARGET -> R.string.devices_action_enroll_target
    DeviceAction.ROTATE_HOST_KEY -> R.string.devices_action_rotate_host_key
}

@Composable
fun ActionChip(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    destructive: Boolean = false,
    primary: Boolean = false,
    loading: Boolean = false,
    fresh: Boolean = false,
    leading: ImageVector? = null,
) {
    val c = OwnMeshTheme.colors
    val shape = RoundedCornerShape(999.dp)
    val bg = when {
        primary -> c.inverse
        else -> c.card
    }
    val fg = when {
        primary -> c.inkInverse
        destructive -> c.statusDanger
        else -> c.inkPrimary
    }
    Row(
        modifier
            .heightIn(min = 44.dp)
            .clip(shape)
            .background(bg)
            .border(1.dp, if (primary) c.inverse else c.borderStrong, shape)
            .clickable(enabled = enabled && !loading, role = Role.Button, onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 8.dp)
            .alpha(if (enabled || loading) 1f else 0.45f),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (loading) {
            CircularProgressIndicator(Modifier.size(13.dp), color = fg, strokeWidth = 2.dp)
            Spacer(Modifier.width(6.dp))
        } else if (leading != null) {
            Icon(leading, contentDescription = null, tint = fg, modifier = Modifier.size(15.dp))
            Spacer(Modifier.width(6.dp))
        } else if (fresh) {
            Icon(OwnIcons.Lock, contentDescription = stringResource(R.string.devices_freshHint), tint = fg.copy(alpha = 0.7f), modifier = Modifier.size(12.dp))
            Spacer(Modifier.width(5.dp))
        }
        Text(text, style = OwnMeshType.subhead.copy(fontWeight = if (primary) FontWeight.SemiBold else FontWeight.Medium), color = fg, maxLines = 1)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CreateDeviceDialog(
    state: AppUiState,
    onDismiss: () -> Unit,
    onCreate: (name: String, kind: DeviceKind, title: String) -> Unit,
    onDone: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    var name by remember { mutableStateOf("") }
    var title by remember { mutableStateOf("") }
    var kind by remember { mutableStateOf(DeviceKind.CLIENT) }
    var touched by remember { mutableStateOf(false) }
    val busy = state.deviceActionBusy == "create"
    val nameValid = NAME_REGEX.matches(name)
    LaunchedEffect(state.createDeviceDoneNonce) {
        if (state.createDeviceDoneNonce > 0) onDone()
    }
    Dialog(onDismissRequest = { if (!busy) onDismiss() }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(
            Modifier
                .padding(horizontal = 18.dp)
                .widthIn(max = 480.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.card)
                .border(1.dp, c.borderSubtle, RoundedCornerShape(18.dp))
                .padding(20.dp),
        ) {
            Text(stringResource(R.string.devices_addTitle), style = OwnMeshType.title2, color = c.inkPrimary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.devices_addBody), style = OwnMeshType.callout, color = c.inkSecondary)
            Spacer(Modifier.height(14.dp))
            OwnTextField(
                value = name,
                onValueChange = { v -> name = v.lowercase().filter { it.isLetterOrDigit() || it == '-' }.take(32); touched = true },
                label = stringResource(R.string.devices_nameLabel),
                placeholder = "laptop-work",
                helper = stringResource(R.string.devices_nameHelper),
                error = if (touched && name.isNotEmpty() && !nameValid) stringResource(R.string.devices_nameInvalid) else null,
                enabled = !busy,
                keyboardType = KeyboardType.Ascii,
                imeAction = ImeAction.Next,
            )
            Spacer(Modifier.height(12.dp))
            OwnTextField(
                value = title,
                onValueChange = { title = it.take(48) },
                label = stringResource(R.string.devices_titleLabel),
                placeholder = stringResource(R.string.devices_titlePlaceholder),
                helper = stringResource(R.string.devices_titleHelper),
                enabled = !busy,
                imeAction = ImeAction.Done,
            )
            Spacer(Modifier.height(12.dp))
            Text(stringResource(R.string.devices_kindLabel), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (k in listOf(DeviceKind.CLIENT, DeviceKind.TARGET, DeviceKind.PROXY_ONLY, DeviceKind.INFRASTRUCTURE)) {
                    ActionChip(
                        text = kindText(k),
                        onClick = { kind = k },
                        primary = kind == k,
                        enabled = !busy,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            Text(
                when (kind) {
                    DeviceKind.CLIENT -> stringResource(R.string.devices_kindClientHint)
                    DeviceKind.TARGET -> stringResource(R.string.devices_kindTargetHint)
                    DeviceKind.PROXY_ONLY -> stringResource(R.string.devices_kindProxyHint)
                    DeviceKind.INFRASTRUCTURE -> stringResource(R.string.devices_kindInfraHint)
                },
                style = OwnMeshType.caption,
                color = c.inkTertiary,
            )
            Spacer(Modifier.height(14.dp))
            Notice(stringResource(R.string.devices_confirmCreateNote), NoticeTone.INFO, icon = OwnIcons.Lock)
            Spacer(Modifier.height(16.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton(stringResource(R.string.common_cancel), onClick = onDismiss, enabled = !busy, modifier = Modifier.weight(1f))
                PrimaryButton(
                    text = stringResource(R.string.devices_action_create),
                    onClick = { if (nameValid) onCreate(name, kind, title) },
                    enabled = nameValid && !busy && !state.restoreQuarantined,
                    loading = busy,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun RenameDeviceDialog(device: Device, onDismiss: () -> Unit, onRename: (String) -> Unit) {
    val c = OwnMeshTheme.colors
    var value by remember { mutableStateOf(device.title) }
    val valid = value.trim().isNotEmpty() && value.trim().length <= 48
    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Column(
            Modifier
                .padding(horizontal = 18.dp)
                .widthIn(max = 480.dp)
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(c.card)
                .border(1.dp, c.borderSubtle, RoundedCornerShape(18.dp))
                .padding(20.dp),
        ) {
            Text(stringResource(R.string.devices_renameTitle), style = OwnMeshType.title2, color = c.inkPrimary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.devices_renameBody, device.name), style = OwnMeshType.callout, color = c.inkSecondary)
            Spacer(Modifier.height(14.dp))
            OwnTextField(
                value = value,
                onValueChange = { value = it.take(60) },
                label = stringResource(R.string.devices_titleLabel),
                error = if (!valid) stringResource(R.string.devices_titleInvalid) else null,
                enabled = true,
                imeAction = ImeAction.Done,
            )
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.devices_renameHint), style = OwnMeshType.caption, color = c.inkTertiary)
            Spacer(Modifier.height(16.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton(stringResource(R.string.common_cancel), onClick = onDismiss, modifier = Modifier.weight(1f))
                PrimaryButton(stringResource(R.string.devices_action_rename), onClick = { if (valid) onRename(value.trim()) }, enabled = valid, modifier = Modifier.weight(1f))
            }
        }
    }
}

@Suppress("unused")
private fun unusedSegment(): Segment = Segment("k", "v")
