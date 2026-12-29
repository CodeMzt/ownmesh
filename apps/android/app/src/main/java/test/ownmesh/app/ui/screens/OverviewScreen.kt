// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui.screens

import test.ownmesh.app.ui.components.actionClick
import test.ownmesh.app.ui.components.tintTo
import androidx.compose.animation.animateContentSize
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.IconButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import test.ownmesh.app.ui.components.BrandLockup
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import test.ownmesh.app.R
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.ui.AppUiState
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.keyText
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import test.ownmesh.app.vpn.VpnReasons
import test.ownmesh.app.vpn.VpnSnapshot

/** Network line on the home screen: one state, one next step (07 §3.1, §3.8). */
enum class HomeNetwork { CONNECTED, CONNECTING, RECONNECTING, FAILED, UNKNOWN, OFF, REVOKED, NO_PROFILE }

fun homeNetwork(state: AppUiState): HomeNetwork {
    val record = state.record
    if (record?.profilesPurged == true || record?.needsNewBundle == true || record?.revokedOrDisabled == true) return HomeNetwork.REVOKED
    if (!state.hasConfirmedProfile) return HomeNetwork.NO_PROFILE
    if (state.vpnConsentPrompt != null) return HomeNetwork.CONNECTING
    return when (state.vpn.state) {
        VpnSnapshot.CONNECTED -> when {
            record?.candidate != null && state.vpn.snapshot.profileRevision != record.revision -> HomeNetwork.OFF
            state.vpn.snapshot.phase == "join" -> HomeNetwork.CONNECTING
            else -> HomeNetwork.CONNECTED
        }
        VpnSnapshot.CONNECTING, VpnSnapshot.PREPARING -> HomeNetwork.CONNECTING
        VpnSnapshot.RECONNECTING -> HomeNetwork.RECONNECTING
        VpnSnapshot.FAILED -> HomeNetwork.FAILED
        VpnSnapshot.UNKNOWN -> HomeNetwork.UNKNOWN
        else -> HomeNetwork.OFF
    }
}

/** Computers this device may open, most recently used first, then by name. */
fun homeComputers(state: AppUiState): List<TargetBinding> {
    val recent = state.prefs.recentTargetIds
    return state.remoteTargets
        .filter { it.grant.canViewRemote || it.grant.canReadFiles }
        .sortedWith(
            compareBy<TargetBinding> { recent.indexOf(it.targetId).let { i -> if (i < 0) Int.MAX_VALUE else i } }
                .thenBy { it.name.lowercase() },
        )
}

@Composable
fun OverviewScreen(
    state: AppUiState,
    onOpenRemote: (String) -> Unit,
    onOpenFiles: (String) -> Unit,
    onAddComputer: () -> Unit,
    onGrantAccess: () -> Unit,
    onConnect: () -> Unit,
    onCancelConnect: () -> Unit,
    onRefreshAll: () -> Unit,
    onRegisterKey: () -> Unit,
    onRetryOnboarding: () -> Unit,
    onCancelOnboarding: () -> Unit,
    onImportNewBundle: () -> Unit,
    onDismissOnboarding: () -> Unit,
    onSetExit: (Boolean) -> Unit,
    onRetryInventory: () -> Unit = onRefreshAll,
) {
    val c = OwnMeshTheme.colors
    val network = homeNetwork(state)
    val computers = homeComputers(state)
    val connected = network == HomeNetwork.CONNECTED
    val profile = network != HomeNetwork.NO_PROFILE && network != HomeNetwork.REVOKED
    var showNetwork by rememberSaveable { mutableStateOf(false) }
    BoxWithConstraints(Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        val wide = maxWidth > maxHeight && maxWidth >= 540.dp
        val compact = maxHeight < 480.dp
        val hasChoices = profile && computers.isNotEmpty()
        val noticeLimit = if (hasChoices) maxHeight * .36f else maxHeight - 64.dp
        Column(Modifier.widthIn(max = 1120.dp).fillMaxSize().padding(horizontal = if (wide) 32.dp else 20.dp)) {
            Row(Modifier.fillMaxWidth().heightIn(min = if (compact) 48.dp else 68.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    BrandLockup(markSize = 25.dp, textStyle = OwnMeshType.title3)
                }
                val expanded = connected && showNetwork
                val arrow by animateFloatAsState(if (expanded) 180f else 0f, tween(180), label = "network")
                if (connected) {
                    Row(
                        Modifier.actionClick { showNetwork = !showNetwork }.heightIn(min = 48.dp).padding(horizontal = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        Icon(OwnIcons.Mesh, null, Modifier.size(18.dp), tint = c.statusOk)
                        Text(stringResource(if (state.vpn.exitActive) R.string.home_exitOn else R.string.home_meshOnly),
                            style = OwnMeshType.subhead, color = c.inkPrimary)
                        Icon(OwnIcons.Expand, null, Modifier.size(14.dp).graphicsLayer { rotationZ = arrow }, tint = c.inkSecondary)
                    }
                }
                if (state.authenticated) {
                    IconButton(onClick = onRefreshAll, enabled = !state.refreshing) {
                        if (state.refreshing) CircularProgressIndicator(Modifier.size(17.dp), strokeWidth = 2.dp)
                        else Icon(OwnIcons.Refresh, stringResource(R.string.common_refresh), Modifier.size(19.dp), tint = c.inkPrimary)
                    }
                }
            }
            Column(
                Modifier.fillMaxWidth().heightIn(max = noticeLimit.coerceAtLeast(48.dp)).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (state.restoreQuarantined) Notice(stringResource(R.string.quarantine_body), NoticeTone.DANGER)
                if (state.clockSkewHint) Notice(stringResource(R.string.overview_clockSkewHint), NoticeTone.WARN)
                if (state.showActivation && !state.onboarding.isRunning) {
                    ActivationCard(
                        state = state, onRetry = onRetryOnboarding, onCancel = onCancelOnboarding,
                        onImportNewBundle = onImportNewBundle, onContinue = onDismissOnboarding,
                    )
                }
                Box(Modifier.fillMaxWidth().animateContentSize(tween(190))) {
                    if ((!state.showActivation || profile) && (!connected || showNetwork || state.vpn.snapshot.reason == "exit_unavailable")) {
                        NetworkLine(state, network, onConnect, onCancelConnect, onImportNewBundle, onSetExit)
                    }
                }
                if (profile && state.inventoryErrorKey != null) {
                    Notice(keyText(state.inventoryErrorKey), NoticeTone.WARN, actionLabel = stringResource(R.string.common_retry), onAction = onRetryInventory)
                }
            }
            if (!profile) return@Column
            if (hasChoices) {
                val paired = state.pairedAccess ?: state.prefs.trustedDeviceEnabled
                val devices = state.devices.associateBy { it.id }
                val labels = computers.map { devices[it.targetId]?.displayName ?: it.name }
                val counts = labels.groupingBy { it }.eachCount()
                val choices = computers.mapIndexed { index, binding ->
                    val id = binding.targetId
                    val device = devices[id]
                    val label = labels[index]
                    val name = if (counts[label] == 1 || label == binding.name) label else "$label · ${binding.name}"
                    val online = !state.reportsOffline(device)
                    val active = state.remote.targetId == id && state.remote.stage in listOf(
                        RemoteStage.CONNECTED, RemoteStage.WAITING_DESKTOP, RemoteStage.CONNECTING, RemoteStage.RECONNECTING,
                    )
                    val status = when {
                        !connected -> R.string.home_statusMeshOff
                        active -> R.string.home_statusInSession
                        !online -> R.string.common_offline
                        binding.grant.canControlRemote -> R.string.home_control
                        binding.grant.canViewRemote -> R.string.home_view
                        else -> R.string.home_filesOnly
                    }
                    val actions = when {
                        !connected -> listOf(HomeAction(R.string.home_connectMesh, OwnIcons.Mesh, "connect_$id",
                            network in listOf(HomeNetwork.OFF, HomeNetwork.FAILED, HomeNetwork.UNKNOWN) && !state.onboarding.isBusy, onConnect))
                        state.restoreQuarantined || !online -> listOf(HomeAction(R.string.home_checkAgain, OwnIcons.Refresh,
                            "recheck_$id", !state.refreshing, onRetryInventory))
                        !paired && !test.ownmesh.app.BuildConfig.RFB_FIXTURE -> listOf(
                            HomeAction(R.string.home_keyRegister, OwnIcons.Key, "pair_$id", true, onRegisterKey))
                        else -> buildList {
                            if (binding.grant.canViewRemote) add(HomeAction(
                                if (active) R.string.home_backToRemote else R.string.home_remote,
                                OwnIcons.Remote, "open_remote_$id", true,
                            ) { onOpenRemote(id) })
                            if (binding.grant.canReadFiles) add(HomeAction(R.string.home_files, OwnIcons.Files, "open_files_$id", true) { onOpenFiles(id) })
                        }
                    }
                    val platform = when (binding.transport) {
                        "linux-ssh" -> "Linux"
                        "windows-ssh" -> "Windows"
                        else -> device?.platform
                    }
                    HomeComputer(id, name, platform, status, connected && online && !state.restoreQuarantined, actions)
                }
                ComputerShelf(choices, wide, onAddComputer, Modifier.weight(1f))
            } else if (state.authenticated && state.inventoryVerifiedAt == null && state.inventoryErrorKey == null) {
                Row(Modifier.fillMaxWidth().padding(vertical = 24.dp), horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(18.dp), color = c.accent, strokeWidth = 2.dp)
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.home_loadingComputers), style = OwnMeshType.callout, color = c.inkSecondary)
                }
            } else {
                Box(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(vertical = 16.dp)) {
                    EmptyComputers(onAddComputer = onAddComputer, onGrantAccess = onGrantAccess)
                }
            }
        }
    }
}

@Composable
internal fun NetworkLine(
    state: AppUiState,
    network: HomeNetwork,
    onConnect: () -> Unit,
    onCancel: () -> Unit,
    onImportNewBundle: () -> Unit,
    onSetExit: (Boolean) -> Unit,
) {
    val c = OwnMeshTheme.colors
    when (network) {
        HomeNetwork.NO_PROFILE -> OwnMeshCard(padding = 18.dp) {
            Text(stringResource(R.string.home_noProfileTitle), style = OwnMeshType.title3, color = c.inkPrimary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.home_noProfileBody), style = OwnMeshType.callout, color = c.inkSecondary)
            Spacer(Modifier.height(14.dp))
            PrimaryButton(stringResource(R.string.overview_importBundle), onClick = onImportNewBundle, modifier = Modifier.fillMaxWidth())
        }
        HomeNetwork.REVOKED -> Notice(
            text = stringResource(R.string.overview_revokedBody),
            tone = NoticeTone.DANGER,
            actionLabel = stringResource(R.string.overview_importBundle),
            onAction = onImportNewBundle,
        )
        else -> {
            val failure = if (network == HomeNetwork.FAILED) VpnReasons.errorKey(state.vpn.snapshot) ?: "errors.vpnEngineUnavailable" else null
            val (dot, title) = when (network) {
                HomeNetwork.CONNECTED -> c.statusOk to stringResource(
                    when {
                        state.vpn.exitActive -> R.string.home_netConnectedExit
                        state.vpn.snapshot.reason == "exit_unavailable" -> R.string.home_exitUnavailable
                        state.vpn.snapshot.overlayOnly -> R.string.home_netConnectedOverlay
                        else -> R.string.home_netConnected
                    },
                )
                HomeNetwork.CONNECTING -> c.statusInfo to stringResource(R.string.home_netConnecting)
                HomeNetwork.RECONNECTING -> c.statusWarn to stringResource(R.string.home_netReconnecting)
                HomeNetwork.FAILED -> c.statusDanger to if (state.vpn.snapshot.reason == VpnSnapshot.REASON_PROFILE_INVALID) {
                    stringResource(R.string.home_netProfileRejected)
                } else keyText(failure)
                HomeNetwork.UNKNOWN -> c.statusWarn to stringResource(R.string.home_netUnknown)
                else -> c.inkTertiary to stringResource(R.string.home_netOff)
            }
            Row(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(c.card)
                    .padding(horizontal = 14.dp, vertical = 10.dp)
                    .testTag("home_network"),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.size(10.dp).clip(CircleShape).background(tintTo(dot)))
                Spacer(Modifier.width(10.dp))
                Text(title, style = OwnMeshType.callout, color = c.inkPrimary, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.width(8.dp))
                when (network) {
                    HomeNetwork.CONNECTED -> if (state.vpn.snapshot.egressAvailable && state.record?.confirmed != null) {
                        val active = state.vpn.exitActive
                        SecondaryButton(
                            stringResource(if (active) R.string.home_disableExit else R.string.home_enableExit),
                            onClick = { onSetExit(!active) },
                            enabled = !state.onboarding.isBusy && state.record.candidate == null,
                        )
                    }
                    HomeNetwork.CONNECTING, HomeNetwork.RECONNECTING ->
                        SecondaryButton(stringResource(R.string.common_cancel), onClick = onCancel)
                    HomeNetwork.FAILED, HomeNetwork.UNKNOWN ->
                        PrimaryButton(stringResource(R.string.home_reconnect), onClick = onConnect)
                    else -> PrimaryButton(stringResource(R.string.home_connectMesh), onClick = onConnect, enabled = !state.onboarding.isBusy)
                }
            }
        }
    }
}

@Composable
private fun EmptyComputers(onAddComputer: () -> Unit, onGrantAccess: () -> Unit) {
    val c = OwnMeshTheme.colors
    OwnMeshCard(padding = 18.dp) {
        Column(Modifier.fillMaxWidth().widthIn(max = 560.dp)) {
            Text(stringResource(R.string.home_emptyTitle), style = OwnMeshType.title3, color = c.inkPrimary)
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.home_emptyBody), style = OwnMeshType.callout, color = c.inkSecondary)
            Spacer(Modifier.height(14.dp))
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                PrimaryButton(stringResource(R.string.home_addComputer), onClick = onAddComputer, modifier = Modifier.weight(1f))
                SecondaryButton(stringResource(R.string.home_grantAccess), onClick = onGrantAccess, modifier = Modifier.weight(1f))
            }
        }
    }
}
