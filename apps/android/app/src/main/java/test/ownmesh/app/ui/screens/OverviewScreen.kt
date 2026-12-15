// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.domain.ByteFormat
import test.ownmesh.app.domain.EgressPhase
import test.ownmesh.app.domain.Freshness
import test.ownmesh.app.domain.OnboardingStage
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.Routes
import test.ownmesh.app.ui.components.CardTitleRow
import test.ownmesh.app.ui.components.EmptyState
import test.ownmesh.app.ui.components.KeyValueRow
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.SectionLabel
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.components.TextLink
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.relativeTimeText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import test.ownmesh.app.vpn.VpnReasons
import test.ownmesh.app.vpn.VpnSnapshot
import java.time.Instant
import java.util.Locale

@Composable
fun OverviewScreen(
    state: AppUiState,
    onNavigate: (String) -> Unit,
    onOpenSettings: () -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onRefreshProfile: () -> Unit,
    onRefreshAll: () -> Unit,
    onRetryOnboarding: () -> Unit,
    onCancelOnboarding: () -> Unit,
    onImportNewBundle: () -> Unit,
    onDismissOnboarding: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val now = Instant.now()
    Column(Modifier.fillMaxWidth()) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.nav_overview), style = OwnMeshType.title1, color = c.inkPrimary)
                Text(stringResource(R.string.overview_subtitle), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            TextLink(stringResource(R.string.common_refresh), onClick = onRefreshAll, enabled = !state.refreshing && state.authenticated)
        }
        Spacer(Modifier.height(12.dp))

        if (state.restoreQuarantined) {
            Notice(stringResource(R.string.quarantine_body), NoticeTone.DANGER, modifier = Modifier.padding(bottom = 12.dp))
        }
        if (state.clockSkewHint) {
            Notice(stringResource(R.string.overview_clockSkewHint), NoticeTone.WARN, modifier = Modifier.padding(bottom = 12.dp))
        }

        val ob = state.onboarding
        val activationVisible = ob.stage != OnboardingStage.IDLE && ob.stage != OnboardingStage.RUNNING
        if (activationVisible || state.onboarding.isBusy) {
            ActivationCard(
                state = state,
                onRetry = onRetryOnboarding,
                onCancel = onCancelOnboarding,
                onImportNewBundle = onImportNewBundle,
                onContinue = onDismissOnboarding,
            )
            Spacer(Modifier.height(14.dp))
        }
        if (ob.stage == OnboardingStage.RUNNING) {
            ActivationCard(
                state = state,
                onRetry = onRetryOnboarding,
                onCancel = onCancelOnboarding,
                onImportNewBundle = onImportNewBundle,
                onContinue = onDismissOnboarding,
            )
            Spacer(Modifier.height(14.dp))
        }

        VpnCard(
            state = state,
            onConnect = onConnect,
            onDisconnect = onDisconnect,
            onRefreshProfile = onRefreshProfile,
            onRetryOnboarding = onRetryOnboarding,
            onImportNewBundle = onImportNewBundle,
            onOpenOnboarding = { onImportNewBundle() },
        )
        Spacer(Modifier.height(14.dp))

        EgressAndSecurityCard(state, onOpenSettings = onOpenSettings, onRefresh = onRefreshAll)
        Spacer(Modifier.height(14.dp))

        DevicesSummaryCard(state, now = now, onManage = { onNavigate(Routes.DEVICES) }, onPermissions = { onNavigate(Routes.PERMISSIONS) })
        Spacer(Modifier.height(14.dp))

        QuickActionsCard(
            onRemote = { onNavigate(Routes.REMOTE) },
            onFiles = { onNavigate(Routes.FILES) },
            onPermissions = { onNavigate(Routes.PERMISSIONS) },
            onDevices = { onNavigate(Routes.DEVICES) },
        )
        Spacer(Modifier.height(14.dp))

        TrafficSummaryCard(state, now = now, onRefresh = onRefreshAll)
        Spacer(Modifier.height(14.dp))

        ServiceStatusCard(state)
        Spacer(Modifier.height(14.dp))

        ActivityCard(state, now = now)
        Spacer(Modifier.height(28.dp))
    }
}

@Composable
private fun VpnCard(
    state: AppUiState,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onRefreshProfile: () -> Unit,
    onRetryOnboarding: () -> Unit,
    onImportNewBundle: () -> Unit,
    onOpenOnboarding: () -> Unit,
) {
    val c = OwnMeshTheme.colors
    val vpn = state.vpn
    val snapshot = vpn.snapshot
    val ob = state.onboarding
    val phase = snapshot.phase ?: ob.activeProfilePhase?.wire ?: state.record?.confirmed?.phase ?: state.record?.candidate?.phase
    val egressAvailable = when {
        ob.stage == OnboardingStage.RUNNING -> ob.egressAvailable
        snapshot.isRunning -> snapshot.egressAvailable
        else -> state.record?.confirmed?.egressAvailable ?: false
    }
    val overlayOnly = (ob.stage == OnboardingStage.RUNNING && ob.overlayOnly) || (snapshot.isRunning && snapshot.overlayOnly)
    val hasProfile = state.hasConfirmedProfile
    val failureKey = if (snapshot.state == VpnSnapshot.FAILED) VpnReasons.errorKey(snapshot) ?: "errors.vpnEngineUnavailable" else null

    OwnMeshCard(padding = 18.dp) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(stringResource(R.string.overview_networkTitle), style = OwnMeshType.title3, color = c.inkPrimary, modifier = Modifier.weight(1f))
            VpnStatePill(vpnState = vpn.state)
        }
        Spacer(Modifier.height(10.dp))
        Text(vpnStateTitle(vpn.state), style = OwnMeshType.title2, color = c.inkPrimary)
        Spacer(Modifier.height(4.dp))
        if (vpn.isUnknown) {
            Text(stringResource(R.string.overview_vpnUnknownNote), style = OwnMeshType.caption, color = c.inkSecondary)
        }
        if (phase != null && vpn.isConnected) {
            Text(
                when (phase) {
                    "join" -> stringResource(R.string.overview_vpnPhaseJoin)
                    else -> stringResource(R.string.overview_vpnPhaseFinal)
                } + " · " + when {
                    egressAvailable -> stringResource(R.string.overview_egressAvailable)
                    else -> stringResource(R.string.overview_overlayOnly)
                },
                style = OwnMeshType.callout,
                color = c.inkSecondary,
            )
        }
        val addresses = state.record?.adoptedAddresses.orEmpty()
        if (vpn.isConnected && phase == "final" && addresses.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                addresses.forEach { addr ->
                    Text(
                        addr,
                        style = OwnMeshType.mono,
                        color = c.inkPrimary,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(c.subtle)
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                    )
                }
            }
        }
        if (vpn.isConnected && overlayOnly) {
            Spacer(Modifier.height(10.dp))
            Notice(stringResource(R.string.onboarding_overlayOnlyNote), NoticeTone.INFO)
        }
        if (snapshot.state == VpnSnapshot.FAILED && failureKey != null) {
            Spacer(Modifier.height(10.dp))
            Notice(keyText(failureKey), NoticeTone.WARN)
            if (snapshot.reason == VpnSnapshot.REASON_LIBBOX_NOT_LINKED) {
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.overview_engineMissingDetail), style = OwnMeshType.caption, color = c.inkSecondary)
            }
        }
        if (state.record?.profilesPurged == true || state.record?.needsNewBundle == true) {
            Spacer(Modifier.height(10.dp))
            Notice(
                text = stringResource(R.string.overview_revokedBody),
                tone = NoticeTone.DANGER,
                actionLabel = stringResource(R.string.overview_importBundle),
                onAction = onImportNewBundle,
            )
        }
        if (!hasProfile && state.record == null) {
            Spacer(Modifier.height(10.dp))
            Notice(
                text = stringResource(R.string.overview_noProfileBody),
                tone = NoticeTone.INFO,
                actionLabel = stringResource(R.string.overview_importBundle),
                onAction = onOpenOnboarding,
            )
        }
        Spacer(Modifier.height(14.dp))
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (vpn.isConnected) {
                SecondaryButton(
                    text = stringResource(R.string.common_disconnect),
                    onClick = onDisconnect,
                    destructive = true,
                    modifier = Modifier.weight(1f),
                )
            } else {
                PrimaryButton(
                    text = if (vpn.state == VpnSnapshot.CONNECTING || vpn.state == VpnSnapshot.PREPARING) stringResource(R.string.overview_connecting) else stringResource(R.string.overview_connect),
                    onClick = onConnect,
                    enabled = hasProfile && state.record?.profilesPurged != true && state.vpnConsentPrompt == null && ob.stage == OnboardingStage.IDLE,
                    modifier = Modifier.weight(1f),
                )
            }
            if (ob.stage == OnboardingStage.RUNNING) {
                SecondaryButton(
                    text = stringResource(R.string.overview_refreshProfile),
                    onClick = onRefreshProfile,
                    enabled = !state.refreshing,
                    modifier = Modifier.weight(1f),
                )
            }
        }
        if (!hasProfile && state.record != null) {
            Spacer(Modifier.height(8.dp))
            Text(stringResource(R.string.overview_noProfileHint), style = OwnMeshType.caption, color = c.inkTertiary)
        }
    }
}

@Composable
private fun VpnStatePill(vpnState: String) {
    when (vpnState) {
        VpnSnapshot.CONNECTED -> StatusPill(stringResource(R.string.vpn_state_connected), PillTone.OK)
        VpnSnapshot.CONNECTING, VpnSnapshot.PREPARING -> StatusPill(stringResource(R.string.vpn_state_connecting), PillTone.INFO)
        VpnSnapshot.RECONNECTING -> StatusPill(stringResource(R.string.vpn_state_reconnecting), PillTone.WARN)
        VpnSnapshot.FAILED -> StatusPill(stringResource(R.string.vpn_state_failed), PillTone.DANGER)
        VpnSnapshot.STOPPED -> StatusPill(stringResource(R.string.vpn_state_stopped), PillTone.NEUTRAL)
        VpnSnapshot.UNKNOWN -> StatusPill(stringResource(R.string.vpn_state_unknown), PillTone.WARN)
        else -> StatusPill(stringResource(R.string.vpn_state_idle), PillTone.NEUTRAL)
    }
}

@Composable
private fun vpnStateTitle(vpnState: String): String = stringResource(
    when (vpnState) {
        VpnSnapshot.CONNECTED -> R.string.vpn_state_connected
        VpnSnapshot.CONNECTING, VpnSnapshot.PREPARING -> R.string.vpn_state_connecting
        VpnSnapshot.RECONNECTING -> R.string.vpn_state_reconnecting
        VpnSnapshot.FAILED -> R.string.vpn_state_failed
        VpnSnapshot.STOPPED -> R.string.vpn_state_stopped
        VpnSnapshot.UNKNOWN -> R.string.vpn_state_unknown
        else -> R.string.vpn_state_idle
    },
)

@Composable
private fun EgressAndSecurityCard(state: AppUiState, onOpenSettings: () -> Unit, onRefresh: () -> Unit) {
    val c = OwnMeshTheme.colors
    val overview = state.overview
    val egress = overview?.egress?.phase ?: EgressPhase.UNKNOWN
    OwnMeshCard(padding = 18.dp) {
        CardTitleRow(stringResource(R.string.overview_egressTitle)) {
            StatusPill(
                when (egress) {
                    EgressPhase.PENDING -> stringResource(R.string.overview_egressPending)
                    EgressPhase.ACTIVE -> stringResource(R.string.overview_egressActive)
                    EgressPhase.DEGRADED -> stringResource(R.string.overview_egressDegraded)
                    EgressPhase.UNKNOWN -> stringResource(R.string.overview_egressUnknown)
                },
                when (egress) {
                    EgressPhase.ACTIVE -> PillTone.OK
                    EgressPhase.PENDING -> PillTone.INFO
                    EgressPhase.DEGRADED -> PillTone.WARN
                    EgressPhase.UNKNOWN -> PillTone.NEUTRAL
                },
            )
        }
        Spacer(Modifier.height(8.dp))
        Text(
            when (egress) {
                EgressPhase.PENDING -> stringResource(R.string.overview_egressPendingBody)
                EgressPhase.ACTIVE, EgressPhase.DEGRADED -> stringResource(R.string.overview_egressAvailableBody)
                EgressPhase.UNKNOWN -> stringResource(R.string.overview_egressUnknownBody)
            },
            style = OwnMeshType.callout,
            color = c.inkSecondary,
        )
        Spacer(Modifier.height(10.dp))
        KeyValueRow(stringResource(R.string.overview_egressAvailableLabel), if (egress.available) stringResource(R.string.common_yes) else stringResource(R.string.common_no))
        overview?.egress?.metricsUrl?.takeIf { it.isNotBlank() }?.let { KeyValueRow(stringResource(R.string.overview_metricsUrl), it, mono = true) }
        Spacer(Modifier.height(10.dp))
        Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.overview_securityTitle), style = OwnMeshType.headline, color = c.inkPrimary)
                Text(stringResource(R.string.overview_securityBody), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            Icon(OwnIcons.Lock, contentDescription = null, tint = c.inkSecondary, modifier = Modifier.size(22.dp))
        }
        Spacer(Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            SecondaryButton(stringResource(R.string.overview_openSecurity), onClick = onOpenSettings, modifier = Modifier.weight(1f))
            SecondaryButton(stringResource(R.string.common_refresh), onClick = onRefresh, enabled = !state.refreshing, modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun DevicesSummaryCard(state: AppUiState, now: Instant, onManage: () -> Unit, onPermissions: () -> Unit) {
    val c = OwnMeshTheme.colors
    val devices = state.devices
    val online = devices.count { it.online && it.status == test.ownmesh.app.domain.DeviceStatus.ACTIVE }
    val stale = state.devicesStale || (state.devicesFetchedAt?.let { Freshness.isStale(it, now, Freshness.INVENTORY_STALE_AFTER_MS) } ?: true)
    OwnMeshCard(padding = 18.dp) {
        CardTitleRow(stringResource(R.string.overview_devicesTitle)) {
            if (stale && devices.isNotEmpty()) StatusPill(stringResource(R.string.devices_statusStale), PillTone.WARN) else StatusPill(stringResource(R.string.common_live), PillTone.OK.takeIf { devices.isNotEmpty() } ?: PillTone.NEUTRAL)
        }
        if (devices.isEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(stringResource(R.string.overview_devicesEmpty), style = OwnMeshType.callout, color = c.inkSecondary)
        } else {
            Spacer(Modifier.height(10.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SummaryMetric(stringResource(R.string.overview_devicesOnline), "$online / ${devices.size}", Modifier.weight(1f))
                SummaryMetric(stringResource(R.string.overview_devicesPending), "${devices.count { it.status == test.ownmesh.app.domain.DeviceStatus.PENDING }}", Modifier.weight(1f))
                SummaryMetric(stringResource(R.string.overview_devicesDisabled), "${devices.count { it.status == test.ownmesh.app.domain.DeviceStatus.DISABLED }}", Modifier.weight(1f))
            }
            Spacer(Modifier.height(8.dp))
            val lastUpdate = state.devicesFetchedAt
            if (lastUpdate != null) {
                Text(
                    if (stale) stringResource(R.string.devices_staleLastUpdate, relativeTimeText(lastUpdate, now)) else stringResource(R.string.overview_updated, relativeTimeText(lastUpdate, now)),
                    style = OwnMeshType.caption,
                    color = if (stale) c.statusWarn else c.inkTertiary,
                )
            }
            if (state.devicesErrorKey != null) {
                Spacer(Modifier.height(8.dp))
                Notice(keyText(state.devicesErrorKey), NoticeTone.WARN)
            }
        }
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton(stringResource(R.string.overview_manageDevices), onClick = onManage, modifier = Modifier.weight(1f))
            SecondaryButton(stringResource(R.string.overview_openPermissions), onClick = onPermissions, modifier = Modifier.weight(1f))
        }
    }
}

@Composable
private fun SummaryMetric(label: String, value: String, modifier: Modifier = Modifier) {
    val c = OwnMeshTheme.colors
    Column(modifier.clip(RoundedCornerShape(12.dp)).background(c.subtle).padding(horizontal = 12.dp, vertical = 10.dp)) {
        Text(value, style = OwnMeshType.title2, color = c.inkPrimary, maxLines = 1)
        Text(label, style = OwnMeshType.caption, color = c.inkSecondary, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun QuickActionsCard(onRemote: () -> Unit, onFiles: () -> Unit, onPermissions: () -> Unit, onDevices: () -> Unit) {
    val c = OwnMeshTheme.colors
    OwnMeshCard(padding = 18.dp) {
        Text(stringResource(R.string.overview_quickActions), style = OwnMeshType.title3, color = c.inkPrimary)
        Spacer(Modifier.height(10.dp))
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            QuickAction(OwnIcons.Remote, stringResource(R.string.nav_remote), onRemote)
            QuickAction(OwnIcons.Files, stringResource(R.string.nav_files), onFiles)
            QuickAction(OwnIcons.Access, stringResource(R.string.nav_access), onPermissions)
            QuickAction(OwnIcons.Devices, stringResource(R.string.nav_devices), onDevices)
        }
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.overview_quickHint), style = OwnMeshType.caption, color = c.inkTertiary)
    }
}

@Composable
private fun QuickAction(icon: androidx.compose.ui.graphics.vector.ImageVector, label: String, onClick: () -> Unit) {
    val c = OwnMeshTheme.colors
    Column(
        Modifier
            .clip(RoundedCornerShape(14.dp))
            .background(c.subtle)
            .border(1.dp, c.borderSubtle, RoundedCornerShape(14.dp))
            .then(Modifier.clip(RoundedCornerShape(14.dp)))
            .padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(c.card)
                .then(Modifier),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, contentDescription = null, tint = c.accent, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.height(8.dp))
        Text(label, style = OwnMeshType.subhead, color = c.inkPrimary)
        Spacer(Modifier.height(4.dp))
        TextLink(stringResource(R.string.common_open), onClick = onClick)
    }
}

@Composable
private fun TrafficSummaryCard(state: AppUiState, now: Instant, onRefresh: () -> Unit) {
    val c = OwnMeshTheme.colors
    val overview = state.overview
    val traffic = overview?.traffic
    val stale = overview?.isTrafficStale(now) ?: true
    val locale = Locale.getDefault()
    OwnMeshCard(padding = 18.dp) {
        CardTitleRow(stringResource(R.string.overview_trafficTitle)) {
            if (!stale) StatusPill(stringResource(R.string.common_live), PillTone.OK)
        }
        Spacer(Modifier.height(10.dp))
        val upload = traffic?.takeIf { it.available && !stale }?.uploadBytes
        val download = traffic?.takeIf { it.available && !stale }?.downloadBytes
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).clip(RoundedCornerShape(2.dp)).background(c.dataUpload))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.traffic_upload), style = OwnMeshType.subhead, color = c.inkSecondary)
                }
                Text(ByteFormat.format(upload, locale), style = OwnMeshType.title2, color = c.inkPrimary)
            }
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).clip(RoundedCornerShape(2.dp)).background(c.dataDownload))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.traffic_download), style = OwnMeshType.subhead, color = c.inkSecondary)
                }
                Text(ByteFormat.format(download, locale), style = OwnMeshType.title2, color = c.inkPrimary)
            }
        }
        Spacer(Modifier.height(8.dp))
        if (traffic == null || !traffic.available) {
            Text(stringResource(R.string.overview_trafficUnavailable), style = OwnMeshType.callout, color = c.inkSecondary)
        } else if (stale) {
            val at = traffic.at ?: overview?.fetchedAt
            Notice(stringResource(R.string.overview_trafficStale, relativeTimeText(at, now)), NoticeTone.WARN)
        } else {
            Text(stringResource(R.string.overview_trafficFresh, traffic.range ?: "—", traffic.source ?: "—"), style = OwnMeshType.caption, color = c.inkTertiary)
        }
        Spacer(Modifier.height(10.dp))
        Text(stringResource(R.string.overview_trafficHint), style = OwnMeshType.caption, color = c.inkTertiary)
    }
}

@Composable
private fun ServiceStatusCard(state: AppUiState) {
    val c = OwnMeshTheme.colors
    val overview = state.overview
    OwnMeshCard(padding = 18.dp) {
        CardTitleRow(stringResource(R.string.overview_servicesTitle)) {
            if (state.overviewLoading) CircularProgressIndicator(Modifier.size(16.dp), color = c.accent, strokeWidth = 2.dp)
        }
        Spacer(Modifier.height(8.dp))
        if (overview == null) {
            Text(
                if (state.overviewErrorKey != null) keyText(state.overviewErrorKey) else stringResource(R.string.overview_loading),
                style = OwnMeshType.callout,
                color = if (state.overviewErrorKey != null) c.statusWarn else c.inkSecondary,
            )
        } else {
            overview.services.forEach { service ->
                Row(Modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(service.id, style = OwnMeshType.callout.copy(fontWeight = FontWeight.Medium), color = c.inkPrimary, modifier = Modifier.weight(1f))
                    StatusPill(
                        service.status,
                        when (service.status) {
                            "active", "ok", "healthy", "up" -> PillTone.OK
                            "pending", "starting", "degraded" -> PillTone.WARN
                            "down", "failed", "unavailable", "error" -> PillTone.DANGER
                            else -> PillTone.NEUTRAL
                        },
                    )
                }
            }
            if (overview.services.isEmpty()) {
                Text(stringResource(R.string.overview_servicesEmpty), style = OwnMeshType.callout, color = c.inkSecondary)
            }
            Spacer(Modifier.height(8.dp))
            val instance = state.instanceInfo?.instanceId ?: state.record?.instanceId
            if (instance != null) KeyValueRow(stringResource(R.string.overview_instance), instance, mono = true)
            KeyValueRow(stringResource(R.string.overview_collected), overview.collectedAt?.let { timeText(it) } ?: stringResource(R.string.onboarding_none))
            if (overview.inventoryStale) {
                Spacer(Modifier.height(6.dp))
                Notice(stringResource(R.string.overview_inventoryStale), NoticeTone.WARN)
            }
        }
    }
}

@Composable
private fun ActivityCard(state: AppUiState, now: Instant) {
    val c = OwnMeshTheme.colors
    val rows = state.overview?.activity?.take(5) ?: emptyList()
    OwnMeshCard(padding = 18.dp) {
        Text(stringResource(R.string.overview_activityTitle), style = OwnMeshType.title3, color = c.inkPrimary)
        Spacer(Modifier.height(8.dp))
        if (rows.isEmpty()) {
            Text(stringResource(R.string.overview_activityEmpty), style = OwnMeshType.callout, color = c.inkSecondary)
        } else {
            rows.forEach { item ->
                Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(item.action.replace('-', ' ').replace('_', ' '), style = OwnMeshType.callout.copy(fontWeight = FontWeight.Medium), color = c.inkPrimary)
                        val who = listOfNotNull(item.actor, item.device).joinToString(" · ")
                        if (who.isNotBlank()) Text(who, style = OwnMeshType.caption, color = c.inkSecondary)
                    }
                    Text(relativeTimeText(item.at, now), style = OwnMeshType.caption, color = c.inkTertiary)
                }
            }
        }
    }
}

private fun timeText(instant: Instant): String =
    java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(java.time.ZoneOffset.UTC).format(instant)

@Suppress("unused")
private fun unusedEmptyState() = Unit
