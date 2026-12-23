// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import test.ownmesh.app.R
import test.ownmesh.app.data.store.LanguageMode
import test.ownmesh.app.domain.BundlePurpose
import test.ownmesh.app.domain.OnboardingStage
import test.ownmesh.app.ui.components.BrandLockup
import test.ownmesh.app.ui.components.BrandMark
import test.ownmesh.app.ui.components.ConfirmDialog
import test.ownmesh.app.ui.components.GlassBar
import test.ownmesh.app.ui.components.Notice
import test.ownmesh.app.ui.components.NoticeTone
import test.ownmesh.app.ui.components.OwnIcons
import test.ownmesh.app.ui.components.OwnMeshCard
import test.ownmesh.app.ui.components.PillTone
import test.ownmesh.app.ui.components.PrimaryButton
import test.ownmesh.app.ui.components.SecondaryButton
import test.ownmesh.app.ui.components.StepUpDialog
import test.ownmesh.app.ui.components.StatusPill
import test.ownmesh.app.ui.screens.FilesScreen
import test.ownmesh.app.ui.screens.LoginScreen
import test.ownmesh.app.ui.screens.OnboardingScreen
import test.ownmesh.app.ui.screens.OverviewScreen
import test.ownmesh.app.ui.screens.PermissionsScreen
import test.ownmesh.app.ui.screens.RemoteScreen
import test.ownmesh.app.ui.screens.SettingsScreen
import test.ownmesh.app.ui.screens.DevicesScreen
import test.ownmesh.app.ui.theme.OwnMeshTheme
import test.ownmesh.app.ui.theme.OwnMeshType
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

/** Apply the in-app language choice (system / English / 简体中文) without recreating the activity. */
@Composable
fun LocalizedApp(language: LanguageMode, content: @Composable () -> Unit) {
    val tag = language.tag
    if (tag == null) {
        content()
        return
    }
    val context = LocalContext.current
    val baseConfig = LocalConfiguration.current
    val locale = remember(tag) { Locale.forLanguageTag(tag) }
    val localizedContext = remember(context, baseConfig, tag) {
        val config = android.content.res.Configuration(baseConfig).apply { setLocale(locale) }
        context.createConfigurationContext(config)
    }
    val localizedConfig = remember(localizedContext) { localizedContext.resources.configuration }
    CompositionLocalProvider(
        LocalContext provides localizedContext,
        LocalConfiguration provides localizedConfig,
        LocalResources provides localizedContext.resources,
    ) {
        content()
    }
}

@Composable
fun OwnMeshApp(vm: OwnMeshViewModel) {
    val state by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        vm.onVpnConsentResult(result.resultCode == android.app.Activity.RESULT_OK)
    }
    val notificationLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }

    // Contextual VPN consent (VpnService.prepare) + notification permission on first connect.
    LaunchedEffect(state.vpnConsentPrompt?.nonce) {
        val prompt = state.vpnConsentPrompt ?: return@LaunchedEffect
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val prepare: Intent? = try {
            VpnService.prepare(context)
        } catch (e: Exception) {
            null
        }
        if (prepare != null) vpnLauncher.launch(prepare) else vm.onVpnConsentResult(true)
    }

    Box(Modifier.fillMaxSize().background(OwnMeshTheme.colors.canvas)) {
        when {
            state.booting -> SplashScreen()
            state.onboardingForm != null || state.pendingBundle != null -> OnboardingRoot(state, vm)
            !state.authenticated -> {
                val onboardingStage = state.onboarding.stage
                val onboardingInProgress = onboardingStage != OnboardingStage.IDLE && onboardingStage != OnboardingStage.STOPPED &&
                    onboardingStage != OnboardingStage.RUNNING
                if (!state.hasConfirmedProfile || onboardingInProgress || state.onboarding.isBusy) {
                    OnboardingRoot(state, vm)
                } else {
                    LoginScreen(
                        state = state,
                        onLogin = vm::login,
                        onDeviceKeyLogin = vm::signInWithDeviceKey,
                        onApiBaseDraft = vm::onApiBaseDraftChanged,
                        onSaveApiBase = vm::saveApiBaseOverride,
                        onOpenOnboarding = vm::openOnboarding,
                        onDismissNotice = vm::dismissSessionNotice,
                    )
                }
            }
            else -> MainShell(state, vm)
        }

        // ---- Global dialogs / notices ----
        StepUpDialog(
            state = state.stepUp,
            actionLabel = actionLabel(state.stepUp.actionLabelKey),
            trustedDeviceOnly = state.authenticated && state.session != null && !state.sessionFreshness.fresh,
            onCancel = vm::cancelStepUp,
            onSubmit = vm::submitStepUp,
        )
        state.confirm?.let { confirm ->
            ConfirmDialog(
                title = keyText(confirm.titleKey),
                body = keyText(confirm.bodyKey),
                confirmLabel = keyText(confirm.confirmKey),
                destructive = confirm.destructive,
                busy = state.deviceActionBusy != null,
                typed = if (confirm.requiredText != null) confirm.typed else null,
                typedLabel = confirm.typedLabelKey?.let { keyText(it) },
                typedMatches = confirm.typedMatches,
                onTyped = vm::onConfirmTyped,
                onCancel = vm::dismissConfirm,
                onConfirm = vm::executeConfirm,
            )
        }
        ActionNoticeHost(state, vm)
    }
}

@Composable
private fun OnboardingRoot(state: AppUiState, vm: OwnMeshViewModel) {
    val hasProfile = state.hasConfirmedProfile || state.authenticated
    OnboardingScreen(
        state = state,
        onOpenSetup = vm::openOnboarding,
        onLocatorChanged = vm::onLocatorChanged,
        onFetchBundle = vm::confirmFetchBundle,
        onManualChanged = vm::onManualBundleChanged,
        onVerifyManual = vm::verifyManualBundle,
        onConfirmSave = vm::confirmBundleAndOnboard,
        onCancel = {
            when {
                state.pendingBundle != null || state.onboardingForm != null -> vm.closeOnboarding()
                else -> vm.cancelOnboarding()
            }
        },
        onDismiss = if (hasProfile && !state.onboardingBusy) {
            {
                if (state.pendingBundle != null || state.onboardingForm != null) vm.closeOnboarding() else vm.dismissOnboarding()
            }
        } else null,
        onRetry = vm::retryOnboarding,
        onImportNewBundle = vm::openOnboarding,
        onContinue = vm::dismissOnboarding,
    )
}

@Composable
private fun SplashScreen() {
    val c = OwnMeshTheme.colors
    Column(
        Modifier.fillMaxSize().padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        BrandMark(size = 72.dp)
        Spacer(Modifier.height(16.dp))
        Text("OwnMesh", style = OwnMeshType.title1, color = c.inkPrimary)
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.onboarding_tagline), style = OwnMeshType.callout, color = c.inkSecondary)
        Spacer(Modifier.height(20.dp))
        CircularProgressIndicator(Modifier.size(20.dp), color = c.accent, strokeWidth = 2.dp)
    }
}

private data class NavItem(val route: String, val icon: ImageVector, val labelRes: Int)

private val TOP_NAV = listOf(
    NavItem(Routes.OVERVIEW, OwnIcons.Overview, R.string.nav_overview),
    NavItem(Routes.DEVICES, OwnIcons.Devices, R.string.nav_devices),
    NavItem(Routes.PERMISSIONS, OwnIcons.Access, R.string.nav_access),
    NavItem(Routes.REMOTE, OwnIcons.Remote, R.string.nav_remote),
    NavItem(Routes.FILES, OwnIcons.Files, R.string.nav_files),
)

@Composable
private fun MainShell(state: AppUiState, vm: OwnMeshViewModel) {
    val remoteFrame by vm.remoteFrame.collectAsStateWithLifecycle()
    val c = OwnMeshTheme.colors
    val navController = rememberNavController()
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route ?: Routes.OVERVIEW

    fun navigateTop(route: String) {
        navController.navigate(route) {
            popUpTo(Routes.OVERVIEW) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(Modifier.fillMaxSize().background(c.canvas)) {
        val expanded = maxWidth >= 600.dp
        Row(Modifier.fillMaxSize()) {
            if (expanded) {
                Column(
                    Modifier
                        .width(88.dp)
                        .fillMaxSize()
                        .background(c.card)
                        .border(1.dp, c.borderSubtle, RoundedCornerShape(0.dp))
                        .statusBarsPadding()
                        .navigationBarsPadding()
                        .verticalScroll(rememberScrollState())
                        .padding(vertical = 12.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    BrandMark(size = 30.dp)
                    Spacer(Modifier.height(6.dp))
                    for (item in TOP_NAV) {
                        RailItem(item = item, selected = currentRoute == item.route, onClick = { navigateTop(item.route) })
                    }
                    RailItem(
                        item = NavItem(Routes.SETTINGS, OwnIcons.Settings, R.string.nav_settings),
                        selected = currentRoute == Routes.SETTINGS,
                        onClick = { if (currentRoute != Routes.SETTINGS) navController.navigate(Routes.SETTINGS) { launchSingleTop = true } },
                    )
                }
            }
            Column(Modifier.weight(1f).fillMaxSize().statusBarsPadding()) {
                Row(
                    Modifier.fillMaxWidth().height(52.dp).padding(horizontal = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (!expanded) {
                        BrandLockup(markSize = 26.dp, textStyle = OwnMeshType.title3)
                    } else {
                        Text("OwnMesh", style = OwnMeshType.title3, color = c.inkPrimary)
                    }
                    Spacer(Modifier.weight(1f))
                    val vpnState = state.vpn.state
                    if (vpnState == "connected") {
                        StatusPill(stringResource(R.string.vpn_state_connected), PillTone.OK)
                        Spacer(Modifier.width(6.dp))
                    }
                    state.record?.instanceId?.let { instanceId ->
                        Text(instanceId, style = OwnMeshType.caption, color = c.inkTertiary, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    if (expanded || currentRoute != Routes.SETTINGS) {
                        IconButton(onClick = {
                            if (currentRoute != Routes.SETTINGS) navController.navigate(Routes.SETTINGS) { launchSingleTop = true }
                        }) {
                            Icon(OwnIcons.Settings, contentDescription = stringResource(R.string.nav_settings), tint = c.inkPrimary, modifier = Modifier.size(21.dp))
                        }
                    }
                }
                Box(Modifier.weight(1f).fillMaxWidth()) {
                    NavHost(
                        navController = navController,
                        startDestination = Routes.OVERVIEW,
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        composable(Routes.OVERVIEW) {
                            ScreenScroll(bottomPad = if (expanded) 16 else 96) {
                                OverviewScreen(
                                    state = state,
                                    onNavigate = { navigateTop(it) },
                                    onOpenSettings = { navController.navigate(Routes.SETTINGS) { launchSingleTop = true } },
                                    onConnect = vm::requestManualConnect,
                                    onDisconnect = vm::disconnectVpn,
                                    onRefreshProfile = vm::refreshProfile,
                                    onRefreshAll = vm::refreshAll,
                                    onRetryOnboarding = vm::retryOnboarding,
                                    onCancelOnboarding = vm::cancelOnboarding,
                                    onImportNewBundle = vm::openOnboarding,
                                    onDismissOnboarding = vm::dismissOnboarding,
                                )
                            }
                        }
                        composable(Routes.DEVICES) {
                            ScreenScroll(bottomPad = if (expanded) 16 else 96) {
                                DevicesScreen(
                                    state = state,
                                    onRefresh = vm::refreshDevices,
                                    onAction = vm::requestDeviceAction,
                                    onRename = vm::renameDevice,
                                    onCreate = vm::createDevice,
                                )
                            }
                        }
                        composable(Routes.PERMISSIONS) {
                            ScreenScroll(bottomPad = if (expanded) 16 else 96) {
                                PermissionsScreen(
                                    state = state,
                                    onRefresh = { vm.refreshAccess() },
                                    onSelectSource = vm::selectSource,
                                    onSelectTarget = vm::selectTarget,
                                    onEditRemote = vm::editRemotePermission,
                                    onEditFiles = vm::editFilesPermission,
                                    onEditClipboard = vm::editClipboard,
                                    onSave = vm::saveGrant,
                                )
                            }
                        }
                        composable(Routes.REMOTE) {
                            ScreenScroll(bottomPad = if (expanded) 16 else 96) {
                                RemoteScreen(
                                    state = state,
                                    frame = remoteFrame,
                                    onSelectTarget = vm::selectRemoteTarget,
                                    onConnect = vm::connectRemote,
                                    onSubmitPassword = vm::submitRemotePassword,
                                    onCancelPassword = vm::cancelRemotePassword,
                                    onTakeControl = vm::takeRemoteControl,
                                    onReleaseControl = vm::releaseRemoteControl,
                                    onInputMode = vm::setRemoteInputMode,
                                    onQuality = vm::setRemoteQuality,
                                    onPointerRelative = vm::sendRemotePointerRelative,
                                    onKey = vm::sendRemoteKey,
                                    onClipboardSend = vm::sendRemoteClipboard,
                                    onEndSession = { vm.endRemote(null) },
                                    onDismissNotice = { vm.dismissRemoteNotice() },
                                    onRefresh = { vm.refreshRemoteTargets() },
                                )
                            }
                        }
                        composable(Routes.FILES) {
                            ScreenScroll(bottomPad = if (expanded) 16 else 96) {
                                FilesScreen(
                                    state = state,
                                    onSelectTarget = vm::selectFilesTarget,
                                    onBrowse = vm::browseFiles,
                                    onUpload = vm::enqueueUpload,
                                    onDownload = vm::enqueueDownload,
                                    onPause = vm::pauseTransfer,
                                    onResume = vm::resumeTransfer,
                                    onCancel = vm::cancelTransfer,
                                    onRetry = vm::retryTransfer,
                                    onRemove = vm::removeTransfer,
                                    onResolveConflict = vm::resolveTransferConflict,
                                    onReselect = vm::reselectTransfer,
                                    onRateLimit = vm::setRateLimit,
                                    onDismissNotice = vm::dismissFilesNotice,
                                )
                            }
                        }
                        composable(Routes.SETTINGS) {
                            ScreenScroll(bottomPad = if (expanded) 16 else 96) {
                                SettingsScreen(
                                    state = state,
                                    onBack = if (expanded) null else ({ navController.popBackStack() }),
                                    onRefreshSecurity = { vm.refreshSecurity() },
                                    onRevokeSession = vm::requestRevokeSession,
                                    onRevokeTrustedDevice = vm::requestRevokeTrustedDevice,
                                    onRegisterKey = vm::registerDeviceKey,
                                    onTheme = vm::setTheme,
                                    onLanguage = vm::setLanguage,
                                    onAutoReconnect = vm::setAutoReconnect,
                                    onApiBaseDraft = vm::onApiBaseDraftChanged,
                                    onSaveApiBase = vm::saveApiBaseOverride,
                                    onLogout = vm::requestLogout,
                                    onForgetLocal = vm::requestForgetLocal,
                                )
                            }
                        }
                    }
                }
            }
        }

        if (!expanded) {
            GlassBar(
                modifier = Modifier.align(Alignment.BottomCenter).navigationBarsPadding().padding(horizontal = 10.dp, vertical = 8.dp).fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
            ) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                    for (item in TOP_NAV) {
                        BottomItem(
                            item = item,
                            selected = currentRoute == item.route,
                            onClick = { navigateTop(item.route) },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ScreenScroll(bottomPad: Int, content: @Composable () -> Unit) {
    Box(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = bottomPad.dp),
    ) {
        Box(Modifier.widthIn(max = 1100.dp).fillMaxWidth().align(Alignment.TopCenter)) {
            content()
        }
    }
}

@Composable
private fun BottomItem(item: NavItem, selected: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val c = OwnMeshTheme.colors
    Column(
        modifier
            .heightIn(min = 52.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(if (selected) c.accentSoft else c.card.copy(alpha = 0f))
            .clickable(role = Role.Tab, onClick = onClick)
            .padding(vertical = 6.dp, horizontal = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(item.icon, contentDescription = null, tint = if (selected) c.accent else c.inkSecondary, modifier = Modifier.size(21.dp))
        Spacer(Modifier.height(3.dp))
        Text(
            stringResource(item.labelRes),
            style = OwnMeshType.micro.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
            color = if (selected) c.accent else c.inkSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun RailItem(item: NavItem, selected: Boolean, onClick: () -> Unit) {
    val c = OwnMeshTheme.colors
    Column(
        Modifier
            .width(72.dp)
            .heightIn(min = 58.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(if (selected) c.accentSoft else c.card.copy(alpha = 0f))
            .clickable(role = Role.Tab, onClick = onClick)
            .padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(item.icon, contentDescription = null, tint = if (selected) c.accent else c.inkSecondary, modifier = Modifier.size(21.dp))
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(item.labelRes),
            style = OwnMeshType.micro,
            color = if (selected) c.accent else c.inkSecondary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** Global action notices: one-time bundle locators, credential metadata, recovery banners. */
@Composable
private fun ActionNoticeHost(state: AppUiState, vm: OwnMeshViewModel) {
    val c = OwnMeshTheme.colors
    val context = LocalContext.current
    when (val notice = state.actionNotice) {
        null -> Unit
        is ActionNotice.BundleLocator -> {
            val isReauth = notice.purpose == BundlePurpose.REAUTH
            Dialog(onDismissRequest = vm::dismissActionNotice, properties = DialogProperties(usePlatformDefaultWidth = false)) {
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
                    Text(
                        stringResource(if (isReauth) R.string.devices_bundleReauthTitle else R.string.devices_bundleEnrollTitle),
                        style = OwnMeshType.title2,
                        color = c.inkPrimary,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(stringResource(R.string.devices_bundleFor, notice.deviceName), style = OwnMeshType.callout, color = c.inkSecondary)
                    Spacer(Modifier.height(12.dp))
                    if (notice.locator != null) {
                        Notice(stringResource(R.string.devices_bundleOnce), NoticeTone.WARN)
                        Spacer(Modifier.height(10.dp))
                        SelectionContainer {
                            Text(notice.locator, style = OwnMeshType.mono, color = c.inkPrimary, modifier = Modifier.clip(RoundedCornerShape(10.dp)).background(c.subtle).padding(10.dp))
                        }
                        Spacer(Modifier.height(8.dp))
                        SecondaryButton(
                            text = stringResource(R.string.devices_bundleCopy),
                            onClick = {
                                val clipboard = context.getSystemService(android.content.ClipboardManager::class.java)
                                clipboard?.setPrimaryClip(android.content.ClipData.newPlainText("OwnMesh bundle locator", notice.locator))
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        Notice(stringResource(R.string.errors_bundleInvalid), NoticeTone.WARN)
                    }
                    notice.fingerprint?.let {
                        Spacer(Modifier.height(8.dp))
                        Text(stringResource(R.string.onboarding_fingerprintTitle), style = OwnMeshType.subhead, color = c.inkSecondary)
                        Text(test.ownmesh.app.domain.Locator.fingerprintSummary(it), style = OwnMeshType.mono, color = c.inkPrimary)
                    }
                    notice.expires?.let {
                        Spacer(Modifier.height(6.dp))
                        Text(stringResource(R.string.devices_bundleExpires, EXPIRES_FORMAT.format(it)), style = OwnMeshType.caption, color = c.inkTertiary)
                    }
                    Spacer(Modifier.height(14.dp))
                    if (!isReauth) {
                        Text(stringResource(R.string.devices_bundleEnrollHint), style = OwnMeshType.caption, color = c.inkSecondary)
                        Spacer(Modifier.height(10.dp))
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SecondaryButton(stringResource(R.string.common_close), onClick = vm::dismissActionNotice, modifier = Modifier.weight(1f))
                        if (notice.locator != null && isReauth) {
                            PrimaryButton(
                                text = stringResource(R.string.devices_bundleUseHere),
                                onClick = { vm.useLocatorOnThisDevice(notice.locator) },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }
        }
        is ActionNotice.CredentialRotated -> {
            Dialog(onDismissRequest = vm::dismissActionNotice, properties = DialogProperties(usePlatformDefaultWidth = false)) {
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
                    Text(stringResource(R.string.devices_credentialTitle), style = OwnMeshType.title2, color = c.inkPrimary)
                    Spacer(Modifier.height(8.dp))
                    Text(stringResource(R.string.devices_credentialBody), style = OwnMeshType.callout, color = c.inkSecondary)
                    Spacer(Modifier.height(10.dp))
                    notice.credentialEpoch?.let {
                        Text(stringResource(R.string.devices_credentialEpoch, it.toString()), style = OwnMeshType.mono, color = c.inkPrimary)
                    }
                    notice.subscriptionRev?.let {
                        Text(stringResource(R.string.devices_credentialRev, it.toString()), style = OwnMeshType.mono, color = c.inkPrimary)
                    }
                    Spacer(Modifier.height(14.dp))
                    PrimaryButton(stringResource(R.string.common_close), onClick = vm::dismissActionNotice, modifier = Modifier.fillMaxWidth())
                }
            }
        }
        is ActionNotice.EnableRecovery -> {
            Box(Modifier.fillMaxSize().statusBarsPadding().padding(12.dp), contentAlignment = Alignment.TopCenter) {
                OwnMeshCard(modifier = Modifier.widthIn(max = 560.dp), padding = 10.dp) {
                    Notice(
                        text = stringResource(R.string.devices_enableRecoveryBody, notice.deviceName),
                        tone = NoticeTone.WARN,
                        actionLabel = stringResource(R.string.devices_action_reset_enrollment),
                        onAction = vm::startResetEnrollmentFromNotice,
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        SecondaryButton(stringResource(R.string.common_close), onClick = vm::dismissActionNotice)
                    }
                }
            }
        }
        is ActionNotice.Message -> {
            Box(Modifier.fillMaxSize().statusBarsPadding().padding(12.dp), contentAlignment = Alignment.TopCenter) {
                val tone = if (notice.key.startsWith("errors.") || notice.key.contains(".error")) NoticeTone.WARN else NoticeTone.INFO
                OwnMeshCard(modifier = Modifier.widthIn(max = 560.dp), padding = 8.dp) {
                    Notice(
                        text = keyText(notice.key),
                        tone = tone,
                        actionLabel = stringResource(R.string.common_close),
                        onAction = vm::dismissActionNotice,
                    )
                }
            }
        }
    }
}

private val EXPIRES_FORMAT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC)

@Suppress("unused")
private fun unusedScope() = Unit
