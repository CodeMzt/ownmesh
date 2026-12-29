// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import test.ownmesh.app.ui.components.tintTo
import test.ownmesh.app.ui.components.panelEntry
import test.ownmesh.app.ui.components.selectionTrack
import androidx.compose.animation.ExitTransition
import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.displayCutoutPadding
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
import androidx.compose.foundation.selection.selectable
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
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
import test.ownmesh.app.ui.components.BrandMark
import test.ownmesh.app.ui.components.ConfirmDialog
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
import test.ownmesh.app.ui.screens.RemoteActions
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
    // Keep the Activity context for permission launchers, document pickers and file viewers.
    CompositionLocalProvider(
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
    fun requestVpnConsent() {
        if (vm.state.value.vpnConsentPrompt == null) return
        try {
            val consent = VpnService.prepare(context)
            if (consent != null) vpnLauncher.launch(consent) else vm.onVpnConsentResult(true)
        } catch (_: Exception) {
            vm.onVpnConsentResult(false)
        }
    }
    // Notifications are optional. A VPN retry must not ask again after that dialog was dismissed.
    val notificationOffered = rememberSaveable { mutableStateOf(false) }
    val notificationLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        requestVpnConsent()
    }

    LaunchedEffect(state.vpnConsentPrompt?.nonce) {
        if (state.vpnConsentPrompt == null) return@LaunchedEffect
        if (Build.VERSION.SDK_INT >= 33 && !notificationOffered.value &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationOffered.value = true
            try {
                notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            } catch (_: Exception) {
                requestVpnConsent()
            }
        } else requestVpnConsent()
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
                        onConnect = vm::requestManualConnect,
                        onCancelConnect = vm::disconnectVpn,
                        onSetExit = vm::setExit,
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
    BackHandler(enabled = state.canCloseSetup, onBack = vm::closeOnboarding)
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
        onDismiss = if (state.canCloseSetup || (hasProfile && !state.onboardingBusy && !state.onboarding.isBusy)) {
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
    NavItem(Routes.SETTINGS, OwnIcons.Settings, R.string.nav_settings),
)

@Composable
internal fun MainShell(state: AppUiState, vm: OwnMeshViewModel) {
    val c = OwnMeshTheme.colors
    val context = LocalContext.current
    val navController = rememberNavController()
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route ?: Routes.OVERVIEW
    // Remote and files own the whole screen: no header, rail, bottom bar or page scroll.
    val immersive = currentRoute == Routes.REMOTE_FOR || currentRoute == Routes.FILES_FOR

    fun navigateTop(route: String) {
        navController.navigate(route) {
            popUpTo(Routes.OVERVIEW) { saveState = true }
            launchSingleTop = true
            restoreState = true
        }
    }
    fun openRemote(targetId: String) = navController.navigate(Routes.remoteFor(targetId)) { launchSingleTop = true }
    fun openFiles(targetId: String) {
        if (vm.openFilesFor(targetId)) navController.navigate(Routes.filesFor(targetId)) { launchSingleTop = true }
    }

    BoxWithConstraints(Modifier.fillMaxSize().background(c.canvas)) {
        val compact = maxHeight < 480.dp && maxWidth > maxHeight
        val expanded = maxWidth >= 600.dp && !compact
        Row(Modifier.fillMaxSize()) {
            if (expanded && !immersive) {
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
                }
            }
            Column(Modifier.weight(1f).fillMaxSize().then(if (immersive) Modifier else Modifier.displayCutoutPadding().statusBarsPadding().navigationBarsPadding())) {
                Box(Modifier.weight(1f).fillMaxWidth()) {
                    NavHost(
                        navController = navController,
                        startDestination = Routes.OVERVIEW,
                        enterTransition = {
                            val from = TOP_NAV.indexOfFirst { it.route == initialState.destination.route }
                            val to = TOP_NAV.indexOfFirst { it.route == targetState.destination.route }
                            val direction = if (to < 0 || to > from && from >= 0) 1 else -1
                            val handoff = if (from >= 0 && to >= 0) 60 else 0
                            fadeIn(tween(145, delayMillis = handoff)) + slideInHorizontally(tween(205)) {
                                direction * (it / 12).coerceAtMost(96)
                            }
                        },
                        exitTransition = {
                            // Never keep an outgoing desktop frame or file listing for animation.
                            when (initialState.destination.route) {
                                Routes.REMOTE_FOR, Routes.FILES_FOR -> ExitTransition.None
                                else -> fadeOut(tween(60))
                            }
                        },
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        composable(Routes.OVERVIEW) {
                            OverviewScreen(
                                state = state,
                                onOpenRemote = ::openRemote,
                                onOpenFiles = ::openFiles,
                                onAddComputer = { navigateTop(Routes.DEVICES) },
                                onGrantAccess = { navigateTop(Routes.PERMISSIONS) },
                                onConnect = vm::requestManualConnect,
                                onCancelConnect = vm::disconnectVpn,
                                onSetExit = vm::setExit,
                                onRefreshAll = vm::refreshAll,
                                onRetryInventory = vm::refreshDevices,
                                onRegisterKey = vm::registerDeviceKey,
                                onRetryOnboarding = vm::retryOnboarding,
                                onCancelOnboarding = vm::cancelOnboarding,
                                onImportNewBundle = vm::openOnboarding,
                                onDismissOnboarding = vm::dismissOnboarding,
                            )
                        }
                        composable(Routes.DEVICES) {
                            ScreenScroll() {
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
                            LaunchedEffect(Unit) { vm.refreshAccess() }
                            ScreenScroll() {
                                PermissionsScreen(
                                    state = state,
                                    onRefresh = { vm.refreshAccess() },
                                    onSelectSource = vm::selectSource,
                                    onSelectTarget = vm::selectTarget,
                                    onEditRemote = vm::editRemotePermission,
                                    onEditFiles = vm::editFilesPermission,
                                    onEditClipboard = vm::editClipboard,
                                    onQuickPersonalAccess = vm::applyQuickPersonalAccess,
                                    onSave = vm::saveGrant,
                                )
                            }
                        }
                        composable(Routes.REMOTE_FOR) { entry ->
                            val remoteFrame by vm.remoteFrame.collectAsStateWithLifecycle()
                            val targetId = entry.arguments?.getString(Routes.ARG_TARGET)
                            LaunchedEffect(targetId) { targetId?.let(vm::openRemoteFor) }
                            val pointer by vm.remotePointer.collectAsStateWithLifecycle()
                            val actions = remember(vm, navController) {
                                RemoteActions(
                                    onRetry = { vm.state.value.remote.targetId?.let(vm::connectRemote) },
                                    onSubmitPassword = vm::submitRemotePassword,
                                    onForgetPassword = vm::forgetDesktopPassword,
                                    onTakeControl = vm::takeRemoteControl,
                                    onReleaseControl = vm::releaseRemoteControl,
                                    onQuality = vm::setRemoteQuality,
                                    onDisplay = vm::selectRemoteDisplay,
                                    onPointerRelative = vm::sendRemotePointerRelative,
                                    onPointerClick = vm::sendRemotePointerClick,
                                    onButtons = vm::sendRemoteButtons,
                                    onScroll = vm::sendRemoteScroll,
                                    onPointerAbsolute = vm::sendRemotePointerAbsolute,
                                    onKey = vm::sendRemoteKey,
                                    onKeyEvent = vm::sendRemoteKeyEvent,
                                    onText = vm::sendRemoteText,
                                    onClipboardSend = vm::sendRemoteClipboard,
                                    onReleaseHeld = vm::releaseHeldInput,
                                    onDismissNotice = vm::dismissRemoteNotice,
                                    onDismissGestureHint = vm::dismissRemoteGestureHint,
                                    onExit = {
                                        vm.endRemote(null)
                                        navController.popBackStack()
                                    },
                                )
                            }
                            RemoteScreen(state = state, frame = { remoteFrame }, pointer = { pointer }, actions = actions)
                        }
                        composable(Routes.FILES_FOR) { entry ->
                            val targetId = entry.arguments?.getString(Routes.ARG_TARGET)
                            // Never show a different computer's folder on a restored
                            // route or silently open another session after revocation.
                            if (state.files.targetId != null && state.files.targetId != targetId) {
                                LaunchedEffect(targetId) {
                                    if (navController.currentBackStackEntry === entry) navController.popBackStack()
                                }
                                return@composable
                            }
                            FilesScreen(
                                state = state,
                                onBack = {
                                    vm.cancelFileBrowse()
                                    navController.popBackStack()
                                },
                                onCancelBrowse = vm::cancelFileBrowse,
                                onBrowse = vm::browseFiles,
                                onUpload = vm::openUploadDocument,
                                onDownload = vm::saveDownloadDocument,
                                onOpenSaved = { uri ->
                                    val parsed = android.net.Uri.parse(uri)
                                    val resolvedMime = run {
                                        val providerMime = runCatching { context.contentResolver.getType(parsed) }.getOrNull()
                                        if (!providerMime.isNullOrBlank() && providerMime != "application/octet-stream") {
                                            providerMime
                                        } else {
                                            val displayName = runCatching {
                                                context.contentResolver.query(parsed, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use {
                                                    if (it.moveToFirst()) it.getString(0) else null
                                                }
                                            }.getOrNull()
                                            val ext = displayName?.substringAfterLast('.', "")?.lowercase(Locale.ROOT).orEmpty()
                                            android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: providerMime ?: "*/*"
                                        }
                                    }
                                    val view = Intent(Intent.ACTION_VIEW)
                                        .setDataAndType(parsed, resolvedMime)
                                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    runCatching { context.startActivity(view) }.onFailure { vm.showFilesNotice("files.notice.noViewer") }
                                },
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
                        composable(Routes.SETTINGS) {
                            ScreenScroll() {
                                SettingsScreen(
                                    compact = compact,
                                    state = state,
                                    onBack = null,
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
                if (!expanded && !immersive) {
                    Box(Modifier.fillMaxWidth().height(1.dp).background(c.borderSubtle))
                    Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp)
                        .selectionTrack(TOP_NAV.indexOfFirst { it.route == currentRoute }, TOP_NAV.size, tabs = true)) {
                        for (item in TOP_NAV) {
                            BottomItem(item, currentRoute == item.route, compact, { navigateTop(item.route) }, Modifier.weight(1f))
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ScreenScroll(content: @Composable () -> Unit) {
    Box(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 16.dp),
    ) {
        Box(Modifier.widthIn(max = 1100.dp).fillMaxWidth().align(Alignment.TopCenter)) {
            content()
        }
    }
}

@Composable
private fun BottomItem(item: NavItem, selected: Boolean, compact: Boolean, onClick: () -> Unit, modifier: Modifier) {
    val c = OwnMeshTheme.colors
    val tint = tintTo(if (selected) c.accent else c.inkTertiary)
    val target = modifier
        .heightIn(min = if (compact) 48.dp else 64.dp)
        .selectable(selected = selected, role = Role.Tab, onClick = onClick)
    @Composable fun label() {
        Text(
            stringResource(item.labelRes), color = tint, maxLines = 1, overflow = TextOverflow.Ellipsis,
            style = OwnMeshType.caption.copy(fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium),
        )
    }
    if (compact) {
        Row(target, horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
            Icon(item.icon, contentDescription = null, tint = tint, modifier = Modifier.size(19.dp))
            Spacer(Modifier.width(6.dp))
            label()
        }
    } else {
        Column(target, horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.Center) {
            Icon(item.icon, contentDescription = null, tint = tint, modifier = Modifier.size(21.dp))
            Spacer(Modifier.height(4.dp))
            label()
        }
    }
}

@Composable
private fun RailItem(item: NavItem, selected: Boolean, onClick: () -> Unit) {
    val c = OwnMeshTheme.colors
    val tint = tintTo(if (selected) c.accent else c.inkSecondary)
    Column(
        Modifier
            .width(72.dp)
            .heightIn(min = 58.dp)
            .clip(RoundedCornerShape(16.dp))
            .background(tintTo(if (selected) c.accentSoft else c.card.copy(alpha = 0f)))
            .selectable(selected, role = Role.Tab, onClick = onClick)
            .padding(vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(item.icon, contentDescription = null, tint = tint, modifier = Modifier.size(21.dp))
        Spacer(Modifier.height(4.dp))
        Text(
            stringResource(item.labelRes),
            style = OwnMeshType.micro,
            color = tint,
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
                        .panelEntry()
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
                        .panelEntry()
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
