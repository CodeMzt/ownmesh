// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.domain.AccessMatrix
import test.ownmesh.app.domain.AccessParty
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.GrantDraft
import test.ownmesh.app.domain.RemoteAccess
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.ChipButton
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.Segment
import test.ownmesh.app.ui.components.Segmented
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PermissionsScreen(
    state: AppUiState,
    onRefresh: () -> Unit,
    onSelectSource: (String) -> Unit,
    onSelectTarget: (String) -> Unit,
    onEditRemote: (RemoteAccess) -> Unit,
    onEditFiles: (FilesAccess) -> Unit,
    onEditClipboard: (Boolean) -> Unit,
    onSave: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val matrix = state.access
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.permissions_title), style = OwnMeshType.title1, color = c.inkPrimary)
                Text(stringResource(R.string.permissions_subtitle), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            TextLink(stringResource(R.string.common_refresh), onClick = onRefresh, enabled = !state.accessLoading)
        }
        Spacer(Modifier.height(12.dp))
        Notice(stringResource(R.string.permissions_info), NoticeTone.INFO, icon = OwnIcons.Access)
        Spacer(Modifier.height(12.dp))
        if (state.restoreQuarantined) {
            Notice(stringResource(R.string.quarantine_body), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 10.dp))
        }
        if (state.accessErrorKey != null) {
            Notice(
                text = keyText(state.accessErrorKey),
                tone = NoticeTone.WARN,
                actionLabel = stringResource(R.string.common_retry),
                onAction = onRefresh,
                modifier = Modifier.padding(bottom = 10.dp),
            )
        }
        if (matrix == null) {
            OwnMeshCard(padding = 18.dp) {
                Text(if (state.accessLoading) stringResource(R.string.overview_loading) else stringResource(R.string.permissions_unavailable), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            return@Column
        }
        val sources = matrix.sources.filter { it.sourceEligible }
        val targets = matrix.targets.filter { it.targetEligible }
        val source = sources.firstOrNull { it.id == state.selectedSourceId }
        val target = targets.firstOrNull { it.id == state.selectedTargetId && it.id != source?.id }

        PartySelector(
            title = stringResource(R.string.permissions_sourceTitle),
            subtitle = stringResource(R.string.permissions_sourceHint),
            parties = sources,
            selectedId = state.selectedSourceId,
            onSelect = onSelectSource,
            emptyText = stringResource(R.string.permissions_noSources),
            disabledId = null,
        )
        Spacer(Modifier.height(12.dp))
        PartySelector(
            title = stringResource(R.string.permissions_targetTitle),
            subtitle = stringResource(R.string.permissions_targetHint),
            parties = targets,
            selectedId = state.selectedTargetId,
            onSelect = onSelectTarget,
            emptyText = if (sources.isEmpty()) stringResource(R.string.permissions_noTargets) else stringResource(R.string.permissions_pickSourceFirst),
            disabledId = state.selectedSourceId,
        )
        Spacer(Modifier.height(14.dp))

        if (source == null || target == null) {
            OwnMeshCard(padding = 18.dp) {
                Text(stringResource(R.string.permissions_pickBoth), style = OwnMeshType.callout, color = c.inkSecondary)
            }
        } else {
            val draft = state.grantDrafts["${source.id}->${target.id}"] ?: GrantDraft(source.id, target.id)
            GrantEditor(
                state = state,
                source = source,
                target = target,
                draft = draft,
                onEditRemote = onEditRemote,
                onEditFiles = onEditFiles,
                onEditClipboard = onEditClipboard,
                onSave = onSave,
            )
        }

        if (matrix.rules.isNotEmpty()) {
            Spacer(Modifier.height(18.dp))
            Text(stringResource(R.string.permissions_rulesTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.padding(start = 4.dp, bottom = 8.dp))
            for (rule in matrix.rules) {
                val ruleDraftKey = "${rule.sourceId ?: rule.source}->${rule.targetId ?: rule.target}"
                val liveDraft = state.grantDrafts[ruleDraftKey]
                val savedGrant = if (liveDraft != null && !liveDraft.dirty) liveDraft.grant else rule.grant.normalized()
                val dirty = liveDraft?.dirty == true
                OwnMeshCard(padding = 14.dp, onClick = {
                    onSelectSource(rule.sourceId ?: matrix.sources.firstOrNull { it.name == rule.source || it.id == rule.source }?.id ?: rule.source)
                    onSelectTarget(rule.targetId ?: matrix.targets.firstOrNull { it.name == rule.target || it.id == rule.target }?.id ?: rule.target)
                }) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("${rule.source} → ${rule.target}", style = OwnMeshType.headline, color = c.inkPrimary, modifier = Modifier.weight(1f))
                        if (dirty) StatusPill(stringResource(R.string.permissions_unsaved), PillTone.WARN)
                        Spacer(Modifier.width(8.dp))
                        Icon(OwnIcons.ChevronRight, contentDescription = null, tint = c.inkTertiary, modifier = Modifier.size(18.dp))
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(
                            R.string.permissions_ruleSummary,
                            when (savedGrant.remote) {
                                RemoteAccess.DENY -> stringResource(R.string.permissions_deny)
                                RemoteAccess.VIEW -> stringResource(R.string.permissions_viewOnly)
                                RemoteAccess.CONTROL -> stringResource(R.string.permissions_canControl)
                            },
                            when (savedGrant.files) {
                                FilesAccess.DENY -> stringResource(R.string.permissions_deny)
                                FilesAccess.READ -> stringResource(R.string.permissions_readOnly)
                                FilesAccess.WRITE -> stringResource(R.string.permissions_readWrite)
                            },
                            if (savedGrant.effectiveClipboard) stringResource(R.string.common_on) else stringResource(R.string.common_off),
                        ),
                        style = OwnMeshType.callout,
                        color = c.inkSecondary,
                    )
                }
                Spacer(Modifier.height(8.dp))
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PartySelector(
    title: String,
    subtitle: String,
    parties: List<AccessParty>,
    selectedId: String?,
    onSelect: (String) -> Unit,
    emptyText: String,
    disabledId: String?,
) {
    val c = OwnMeshTheme.colors
    OwnMeshCard(padding = 16.dp) {
        Text(title, style = OwnMeshType.title3, color = c.inkPrimary)
        Spacer(Modifier.height(4.dp))
        Text(subtitle, style = OwnMeshType.caption, color = c.inkSecondary)
        Spacer(Modifier.height(10.dp))
        if (parties.isEmpty()) {
            Text(emptyText, style = OwnMeshType.callout, color = c.inkTertiary)
        } else {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                for (party in parties) {
                    val disabled = party.id == disabledId
                    ChipButton(
                        text = partyLabel(party, selected = party.id == selectedId),
                        selected = party.id == selectedId,
                        onClick = { onSelect(party.id) },
                        enabled = !disabled,
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            val selected = parties.firstOrNull { it.id == selectedId }
            if (selected != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    StatusPill(kindName(selected), if (selected.dualRole) PillTone.INFO else PillTone.NEUTRAL)
                    if (selected.dualRole) {
                        Spacer(Modifier.width(6.dp))
                        Text(stringResource(R.string.permissions_dualRole), style = OwnMeshType.caption, color = c.inkTertiary)
                    }
                }
            }
        }
    }
}

@Composable
private fun partyLabel(party: AccessParty, selected: Boolean): String = if (party.title != party.name) "${party.title} · ${party.name}" else party.name

@Composable
private fun kindName(party: AccessParty): String = when (party.kind) {
    test.ownmesh.app.domain.DeviceKind.CLIENT -> stringResource(R.string.onboarding_kind_client)
    test.ownmesh.app.domain.DeviceKind.TARGET -> stringResource(R.string.onboarding_kind_target)
    test.ownmesh.app.domain.DeviceKind.INFRASTRUCTURE -> stringResource(R.string.onboarding_kind_infrastructure)
    test.ownmesh.app.domain.DeviceKind.PROXY_ONLY -> stringResource(R.string.onboarding_kind_proxy_only)
}

@Composable
private fun GrantEditor(
    state: AppUiState,
    source: AccessParty,
    target: AccessParty,
    draft: GrantDraft,
    onEditRemote: (RemoteAccess) -> Unit,
    onEditFiles: (FilesAccess) -> Unit,
    onEditClipboard: (Boolean) -> Unit,
    onSave: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val grant = draft.grant.normalized()
    val busy = state.accessSaveBusy
    val effectiveClipboard = grant.effectiveClipboard
    OwnMeshCard(padding = 18.dp) {
        Text(stringResource(R.string.permissions_editorTitle), style = OwnMeshType.title3, color = c.inkPrimary)
        Spacer(Modifier.height(4.dp))
        Text("${source.title.ifBlank { source.name }} → ${target.title.ifBlank { target.name }}", style = OwnMeshType.headline, color = c.accent)
        Spacer(Modifier.height(14.dp))

        Text(stringResource(R.string.permissions_remoteLabel), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        Segmented(
            options = listOf(
                Segment(RemoteAccess.DENY.name, stringResource(R.string.permissions_deny)),
                Segment(RemoteAccess.VIEW.name, stringResource(R.string.permissions_viewOnly)),
                Segment(RemoteAccess.CONTROL.name, stringResource(R.string.permissions_canControl)),
            ),
            selectedKey = grant.remote.name,
            onSelect = { key -> onEditRemote(RemoteAccess.valueOf(key)) },
            enabled = !busy,
        )
        Spacer(Modifier.height(4.dp))
        Text(stringResource(R.string.permissions_remoteHint), style = OwnMeshType.caption, color = c.inkTertiary)

        Spacer(Modifier.height(12.dp))
        Text(stringResource(R.string.permissions_filesLabel), style = OwnMeshType.subhead, color = c.inkSecondary, modifier = Modifier.padding(bottom = 6.dp))
        Segmented(
            options = listOf(
                Segment(FilesAccess.DENY.name, stringResource(R.string.permissions_deny)),
                Segment(FilesAccess.READ.name, stringResource(R.string.permissions_readOnly)),
                Segment(FilesAccess.WRITE.name, stringResource(R.string.permissions_readWrite)),
            ),
            selectedKey = grant.files.name,
            onSelect = { key -> onEditFiles(FilesAccess.valueOf(key)) },
            enabled = !busy,
        )
        Spacer(Modifier.height(4.dp))
        Text(stringResource(R.string.permissions_filesHint), style = OwnMeshType.caption, color = c.inkTertiary)

        Spacer(Modifier.height(14.dp))
        val clipboardAllowed = grant.remote == RemoteAccess.CONTROL
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.permissions_clipboardSharing), style = OwnMeshType.headline, color = if (clipboardAllowed) c.inkPrimary else c.inkDisabled)
                Text(stringResource(R.string.permissions_clipboardHint), style = OwnMeshType.caption, color = c.inkSecondary)
            }
            Spacer(Modifier.width(10.dp))
            ChipButton(
                text = if (effectiveClipboard) stringResource(R.string.common_on) else stringResource(R.string.common_off),
                selected = effectiveClipboard,
                onClick = { onEditClipboard(!effectiveClipboard) },
                enabled = clipboardAllowed && !busy,
            )
        }
        if (!clipboardAllowed) {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.permissions_clipboardOffNote), style = OwnMeshType.caption, color = c.inkTertiary)
        }

        Spacer(Modifier.height(14.dp))
        Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(c.subtle).padding(horizontal = 12.dp, vertical = 10.dp)) {
            Text(
                stringResource(
                    R.string.permissions_effective,
                    when (grant.remote) {
                        RemoteAccess.DENY -> stringResource(R.string.permissions_deny)
                        RemoteAccess.VIEW -> stringResource(R.string.permissions_viewOnly)
                        RemoteAccess.CONTROL -> stringResource(R.string.permissions_canControl)
                    },
                    when (grant.files) {
                        FilesAccess.DENY -> stringResource(R.string.permissions_deny)
                        FilesAccess.READ -> stringResource(R.string.permissions_readOnly)
                        FilesAccess.WRITE -> stringResource(R.string.permissions_readWrite)
                    },
                    stringResource(if (effectiveClipboard) R.string.permissions_clipboardYes else R.string.permissions_clipboardNo),
                ),
                style = OwnMeshType.callout,
                color = c.inkPrimary,
            )
        }
        if (draft.savedOnce && !draft.dirty && draft.errorKey == null) {
            Spacer(Modifier.height(10.dp))
            Notice(stringResource(R.string.permissions_saved), NoticeTone.OK)
        }
        if (state.accessMessageKey != null) {
            Spacer(Modifier.height(10.dp))
            Notice(
                keyText(state.accessMessageKey),
                if (state.accessMessageKey == "permissions.saved") NoticeTone.OK else NoticeTone.DANGER,
            )
        }
        if (draft.errorKey != null) {
            Spacer(Modifier.height(10.dp))
            Notice(keyText(draft.errorKey), NoticeTone.DANGER)
        }
        Spacer(Modifier.height(12.dp))
        Notice(stringResource(R.string.permissions_saveHint), NoticeTone.INFO, icon = OwnIcons.Lock)
        Spacer(Modifier.height(12.dp))
        PrimaryButton(
            text = stringResource(R.string.permissions_save),
            onClick = onSave,
            enabled = draft.dirty && !busy && !state.restoreQuarantined,
            loading = busy || draft.saving,
            modifier = Modifier.fillMaxWidth(),
        )
        if (draft.dirty) {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.permissions_unsavedHint), style = OwnMeshType.caption, color = c.statusWarn)
        }
    }
}
