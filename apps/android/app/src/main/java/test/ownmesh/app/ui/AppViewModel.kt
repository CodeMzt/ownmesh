// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import test.ownmesh.app.AppContainerBindings
import test.ownmesh.app.OwnMeshApplication
import test.ownmesh.app.RemoteOnlyContainer
import test.ownmesh.app.data.api.ApiJson
import test.ownmesh.app.data.api.BootstrapFetchOutcome
import test.ownmesh.app.data.api.SessionDto
import test.ownmesh.app.data.api.StepUpDto
import test.ownmesh.app.data.api.SubscriptionFetchOutcome
import test.ownmesh.app.data.store.LanguageMode
import test.ownmesh.app.data.store.ThemeMode
import test.ownmesh.app.data.api.arr
import test.ownmesh.app.data.api.bool
import test.ownmesh.app.data.api.long
import test.ownmesh.app.data.api.obj
import test.ownmesh.app.data.api.parseInstantLoose
import test.ownmesh.app.data.api.str
import test.ownmesh.app.data.secure.AndroidKeystoreSigner
import test.ownmesh.app.data.secure.DesktopPasswordStore
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.data.store.FetchPurpose
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.purged
import test.ownmesh.app.data.store.replaceIfCurrent
import test.ownmesh.app.data.store.sameEnrollment
import test.ownmesh.app.data.store.RecordMapper
import test.ownmesh.app.data.store.SafTransferFile
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.domain.AccessGrant
import test.ownmesh.app.domain.ModifierLatch
import test.ownmesh.app.domain.RemoteInput
import test.ownmesh.app.domain.AccessMatrix
import test.ownmesh.app.domain.AccessParty
import test.ownmesh.app.domain.ApiException
import test.ownmesh.app.domain.AuthEndpoint
import test.ownmesh.app.domain.AuthOutcome
import test.ownmesh.app.domain.Base64Url
import test.ownmesh.app.domain.BundleBinding
import test.ownmesh.app.domain.BundleLifecycle
import test.ownmesh.app.domain.BundlePurpose
import test.ownmesh.app.domain.BundleVerification
import test.ownmesh.app.domain.BundleVerifier
import test.ownmesh.app.domain.ClipboardGate
import test.ownmesh.app.domain.ConflictChoice
import test.ownmesh.app.domain.ConnectCheck
import test.ownmesh.app.domain.DesktopPoint
import test.ownmesh.app.domain.Device
import test.ownmesh.app.domain.DeviceAction
import test.ownmesh.app.domain.DeviceActionOutcome
import test.ownmesh.app.domain.DeviceActionPolicy
import test.ownmesh.app.domain.DeviceKind
import test.ownmesh.app.domain.EnableRecovery
import test.ownmesh.app.domain.ErrorCatalog
import test.ownmesh.app.domain.FilesAccess
import test.ownmesh.app.domain.Freshness
import test.ownmesh.app.domain.GrantDraft
import test.ownmesh.app.domain.DeviceIntent
import test.ownmesh.app.domain.DeviceIntentCancelledException
import test.ownmesh.app.domain.DeviceIntentLedger
import test.ownmesh.app.domain.DeviceWriteIntentId
import test.ownmesh.app.domain.DeviceWriteRetry
import test.ownmesh.app.domain.DeviceWriteScope
import test.ownmesh.app.domain.InputMode
import test.ownmesh.app.domain.InputOwnership
import test.ownmesh.app.domain.InventoryTrust
import test.ownmesh.app.domain.InventoryTrustState
import test.ownmesh.app.domain.InventoryVerification
import test.ownmesh.app.nativebridge.AndroidEd25519
import test.ownmesh.app.domain.KeyStatus
import test.ownmesh.app.domain.Locator
import test.ownmesh.app.domain.OnboardingError
import test.ownmesh.app.domain.OnboardingEvent
import test.ownmesh.app.domain.OnboardingForm
import test.ownmesh.app.domain.OnboardingStage
import test.ownmesh.app.domain.OnboardingState
import test.ownmesh.app.domain.PermissionPolicy
import test.ownmesh.app.domain.PostActionHint
import test.ownmesh.app.domain.MobileProfileWire
import test.ownmesh.app.domain.ProfileContext
import test.ownmesh.app.domain.ProfilePhase
import test.ownmesh.app.domain.ProfileValidation
import test.ownmesh.app.domain.ProfileValidator
import test.ownmesh.app.domain.QualityPreset
import test.ownmesh.app.domain.QueueMutation
import test.ownmesh.app.domain.RemoteDesktopPolicy
import test.ownmesh.app.domain.RemoteCapabilities
import test.ownmesh.app.domain.RemoteError
import test.ownmesh.app.domain.RemoteRefreshAction
import test.ownmesh.app.domain.RemoteSessionFence
import test.ownmesh.app.domain.RemoteSessionRefresh
import test.ownmesh.app.domain.RemoteSessionState
import test.ownmesh.app.domain.RemoteStage
import test.ownmesh.app.domain.SessionFreshness
import test.ownmesh.app.domain.StepUpDialogState
import test.ownmesh.app.domain.StepUpDispatcher
import test.ownmesh.app.domain.StepUpReducer
import test.ownmesh.app.domain.StepUpTransition
import test.ownmesh.app.domain.TargetBinding
import test.ownmesh.app.domain.TransferDirection
import test.ownmesh.app.domain.TransferError
import test.ownmesh.app.domain.TransferItem
import test.ownmesh.app.domain.TransferQueue
import test.ownmesh.app.domain.TransferState
import test.ownmesh.app.domain.TrustedAuthorityKey
import test.ownmesh.app.domain.TrustedDevicesInfo
import test.ownmesh.app.domain.TransportError
import test.ownmesh.app.nativebridge.RemoteCallResult
import test.ownmesh.app.nativebridge.RemoteEventReducer
import test.ownmesh.app.nativebridge.RemoteFrameSink
import test.ownmesh.app.nativebridge.RemoteFrameSinkLike
import test.ownmesh.app.nativebridge.RemoteOpenResult
import test.ownmesh.app.nativebridge.RemoteProtocol
import test.ownmesh.app.nativebridge.RemoteEngine
import test.ownmesh.app.nativebridge.RemoteSessionHandle
import test.ownmesh.app.nativebridge.FrameSnapshot
import test.ownmesh.app.vpn.VpnSnapshot
import java.io.File
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.abs

/**
 * Single stateful coordinator for the OwnMesh client. Pure rules live in `domain/`; this class
 * only wires them to the API client, encrypted profile store, VpnController and remote engine
 * boundary. Session cookie/CSRF and step-up passwords are never persisted; the step-up
 * password lives only inside the dialog composable.
 */
class OwnMeshViewModel internal constructor(
    application: Application,
    private val container: AppContainerBindings,
    private val startBackground: Boolean,
    private val frameSinkFactory: (RemoteSessionHandle) -> RemoteFrameSinkLike,
    private val fixtureTransport: Boolean,
    private val transferFdProvider: ((TransferItem) -> ParcelFileDescriptor?)? = null,
    private val clock: () -> Instant = { Instant.now() },
    private val desktopPasswords: DesktopPasswordStore? = if (startBackground) {
        DesktopPasswordStore(File(application.noBackupFilesDir, "desktop-passwords"), container.sshKeySigner::existingPublicKeySec1)
    } else null,
    private val expiryDispatcher: CoroutineDispatcher = Dispatchers.Default,
) : AndroidViewModel(application) {
    constructor(application: Application) : this(
        application,
        (application as OwnMeshApplication).container,
        true,
        { RemoteFrameSink(it) },
        false,
        null,
        { Instant.now() },
    )

    internal constructor(
        application: Application,
        remoteEngine: RemoteEngine,
        fixtureTransport: Boolean = false,
        frameSinkFactory: (RemoteSessionHandle) -> RemoteFrameSinkLike = { RemoteFrameSink(it) },
        transferFdProvider: ((TransferItem) -> ParcelFileDescriptor?)? = null,
        clock: () -> Instant = { Instant.now() },
        desktopPasswords: DesktopPasswordStore? = null,
    ) : this(application, RemoteOnlyContainer(remoteEngine), false, frameSinkFactory, fixtureTransport, transferFdProvider, clock, desktopPasswords)

    private val _state = MutableStateFlow(AppUiState(booting = startBackground))
    val state: StateFlow<AppUiState> = _state.asStateFlow()

    private var pendingStepUpAction: (suspend () -> Unit)? = null
    private var pendingStepUpLabelKey: String? = null
    private val deviceWriteLedger = DeviceIntentLedger()
    private var deviceWriteScope: DeviceWriteScope? = null
    private var pollJob: Job? = null
    private var vpnRecovery: Job? = null
    private var manualStop = false
    private val recoveryAttempts = ArrayDeque<Instant>()
    private var remoteHandle: RemoteSessionHandle? = null
    // One recovery per user-initiated session. No password lives in this binding.
    private var recoverableDesktop: TargetBinding? = null
    private var remoteFrameSink: RemoteFrameSinkLike? = null
    private var remoteFrameJob: Job? = null
    private var firstFrameWait: Job? = null
    private val _remoteFrame = MutableStateFlow<FrameSnapshot?>(null)
    val remoteFrame: StateFlow<FrameSnapshot?> = _remoteFrame.asStateFlow()
    /** Last pointer position reported by the engine; kept out of [state] to avoid app-wide recomposition. */
    private val _remotePointer = MutableStateFlow<DesktopPoint?>(null)
    val remotePointer: StateFlow<DesktopPoint?> = _remotePointer.asStateFlow()
    /** Mutated only on inputDispatcher, in the same order as the requests sent to the host. */
    private class InputCapture {
        var heldButtons = 0
        val heldKeys = mutableSetOf<Int>()
    }
    @Volatile private var inputCapture = InputCapture()
    private val remoteFence = RemoteSessionFence()
    private val inputDispatcher = Dispatchers.IO.limitedParallelism(1)
    private val passwordIo = Dispatchers.IO.limitedParallelism(1)
    private val targetAccessError: RemoteError?
        get() = when {
            !container.remoteEngine.isAvailable() -> RemoteError.NATIVE_UNAVAILABLE
            !fixtureTransport && !container.remoteEngine.sshBound -> RemoteError.NOT_CONFIGURED
            else -> null
        }
    private val filesLock = Any()
    private val expiryLock = Any()
    private val browseFence = RemoteSessionFence()
    @Volatile private var inForeground = true
    // Engine.Call serializes each handle. A blocked directory read must be
    // interruptible without closing a transfer. Both share one target and lease.
    private var directoryHandle: RemoteSessionHandle? = null
    private var transferHandle: RemoteSessionHandle? = null
    private var filesTargetId: String? = null
    private var filesSessionToken: Long = 0L
    private var remoteSessionDeadline: Instant? = null
    private var remoteExpiryJob: Job? = null
    private var filesSessionDeadline: Instant? = null
    private var filesExpiryJob: Job? = null
    internal val activeRemoteDeadline: Instant? get() = synchronized(expiryLock) { remoteSessionDeadline }
    internal val activeFilesDeadline: Instant? get() = synchronized(expiryLock) { filesSessionDeadline }
    private val transferMeta = ConcurrentHashMap<String, ActiveTransferMeta>()
    private val transferWorkers = ConcurrentHashMap.newKeySet<String>()
    private var inventoryLoadToken: Long = 0L
    private var vpnEventGuardMs: Long = 0L
    private var vpnApplyGuardMs: Long = 0L
    private var lastDataRefreshMs: Long = 0L

    init {
        if (startBackground) {
            viewModelScope.launch {
                container.preferences.flow.collect { prefs ->
                    container.apiBaseOverride = prefs.apiBaseOverride
                    _state.update { s -> s.copy(prefs = prefs, apiBaseOverrideDraft = prefs.apiBaseOverride ?: s.apiBaseOverrideDraft) }
                }
            }
            viewModelScope.launch {
                container.vpnController.snapshot.collect { snapshot ->
                    _state.update { it.copy(vpn = container.vpnController.uiState()) }
                    onVpnSnapshotChanged(snapshot)
                }
            }
            viewModelScope.launch {
                var attached = false
                container.vpnController.binding.collect { bound ->
                    val snapshot = container.vpnController.snapshot.value
                    _state.update { it.copy(vpn = container.vpnController.uiState()) }
                    if (bound) onVpnSnapshotChanged(snapshot)
                    else if (attached) onVpnBindingLost(snapshot)
                    attached = bound
                }
            }
            // 1 Hz ticker: ages snapshots to "unknown" after 10 s, updates timestamps, and enforces hard session deadlines.
            viewModelScope.launch {
                while (isActive) {
                    delay(1000)
                    enforceSessionDeadlinesNow()
                    _state.update { s ->
                        val next = container.vpnController.uiState()
                        s.copy(vpn = next)
                    }
                }
            }
            startup()
            // The service pushes transitions. While visible, also verify a quiet tunnel before
            // its sample expires. Binder I/O must never block the session deadline ticker.
            viewModelScope.launch {
                while (isActive) {
                    if (inForeground && _state.value.hasConfirmedProfile) container.vpnController.refreshSnapshot()
                    delay(Freshness.VPN_SNAPSHOT_STALE_AFTER_MS / 2)
                }
            }
            viewModelScope.launch {
                while (isActive) {
                    delay(Freshness.INVENTORY_REFRESH_MS)
                    val s = _state.value
                    if (inForeground && s.authenticated && !s.devicesLoading && container.remoteEngine.sshBound) {
                        loadDevicesAndInventory()
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ startup

    private fun startup() {
        viewModelScope.launch {
            val record = try {
                container.profileRepository.load()?.let { stored ->
                    when {
                        container.profileMailboxRevoked(stored) -> container.profileRepository.replaceIfCurrent(stored.purged())
                        stored.revision == 0L -> container.profileRepository.replaceIfCurrent(stored)
                        else -> stored
                    }
                }
            } catch (e: StorageUnavailableException) {
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.storageUnavailable")) }
                null
            }
            container.record = record
            if (record?.profilesPurged == true || record?.revokedOrDisabled == true) clearDesktopPasswords()
            record?.controlCa?.let { container.tlsPins.pin(record.origin, it) }
            _state.update { s ->
                s.copy(
                    booting = false,
                    record = record,
                    inventory = record?.let { initialTrustState(it) } ?: InventoryTrustState(),
                    vpn = container.vpnController.uiState(),
                )
            }
            if (record != null && !record.profilesPurged && !record.revokedOrDisabled) {
                val generation = inventoryLoadToken
                try {
                    val dto = container.api.restoreSession()
                    if (dto?.authenticated == true && generation == inventoryLoadToken && !_state.value.login.busy) {
                        onLoggedIn(dto)
                    }
                } catch (_: ApiException) {
                    // A failed restore leaves the normal sign-in screen available.
                }
            }
        }
    }

    private fun initialTrustState(record: OnboardingRecord): InventoryTrustState {
        val keys = HashMap<String, TrustedAuthorityKey>()
        for (key in record.authorityKeys) {
            val status = key.status?.let { s -> KeyStatus.entries.firstOrNull { it.wire == s } } ?: continue
            val nb = parseInstantLoose(key.notBefore) ?: continue
            val na = parseInstantLoose(key.notAfter) ?: continue
            keys[key.kid] = TrustedAuthorityKey(key.kid, key.purpose, key.publicKey, nb, na, status, addedRevision = 0)
        }
        return InventoryTrustState(subjectDeviceId = record.deviceId, keys = keys)
    }

    // ------------------------------------------------------------------ VPN snapshot -> onboarding reducer

    internal fun onVpnSnapshotChanged(snapshot: VpnSnapshot) {
        val record = container.record ?: return
        val live = container.vpnController.binding.value
        if (live && snapshot.reason == "subscription_revoked" && !record.profilesPurged) {
            if (runCatching { container.profileMailboxRevoked(record) }.getOrDefault(false)) {
                purgeProfilesAfterUnavailable()
                reduceOnboarding(OnboardingEvent.DeviceUnavailable)
            }
            return
        }
        if (!snapshot.appliesTo(record.revision, live, System.currentTimeMillis())) return
        if (_state.value.vpnConsentPrompt != null) return
        // The UI may have been killed after the service started but before the candidate was
        // promoted. Observe that same activation, never infer consent from a saved snapshot.
        if (_state.value.onboarding.stage == OnboardingStage.IDLE && snapshot.state == VpnSnapshot.CONNECTED &&
            (snapshot.reason == "candidate_active" || snapshot.reason == "restored_previous")
        ) {
            record.resumeActivation()?.let { activation -> _state.update { it.copy(onboarding = activation) } }
        }
        val st = _state.value
        val stage = st.onboarding.stage
        if ((snapshot.reason == VpnSnapshot.REASON_REVOKED_BY_SYSTEM || snapshot.reason == VpnSnapshot.REASON_CONSENT_REQUIRED) &&
            (stage == OnboardingStage.STARTING_JOIN || stage == OnboardingStage.POLLING_FINAL || stage == OnboardingStage.APPLYING_FINAL)
        ) {
            if (snapshot.updatedAtMs < (if (stage == OnboardingStage.APPLYING_FINAL) vpnApplyGuardMs else vpnEventGuardMs)) return
            pollJob?.cancel()
            reduceOnboarding(OnboardingEvent.Failed(OnboardingError.CONSENT_DENIED, retryable = true))
            return
        }
        when (st.onboarding.stage) {
            OnboardingStage.STARTING_JOIN -> {
                if (snapshot.updatedAtMs < vpnEventGuardMs) return
                when (snapshot.state) {
                    VpnSnapshot.CONNECTED -> {
                        if (snapshot.reason != "candidate_active" || snapshot.phase != "join") return
                        reduceOnboarding(OnboardingEvent.JoinStarted(true))
                        launchPollingFinal()
                    }
                    VpnSnapshot.FAILED -> reduceOnboarding(
                        OnboardingEvent.JoinStarted(
                            ok = false,
                            engineUnavailable = snapshot.reason == VpnSnapshot.REASON_LIBBOX_NOT_LINKED,
                        ),
                    )
                    else -> Unit
                }
            }
            OnboardingStage.APPLYING_FINAL -> {
                if (snapshot.updatedAtMs < vpnApplyGuardMs) return
                when (snapshot.state) {
                    VpnSnapshot.CONNECTED -> {
                        if (snapshot.phase != "final") return
                        val egress = snapshot.egressAvailable
                        when (snapshot.reason) {
                            "restored_previous" -> {
                                if (record.confirmed == null || !saveRecord(record.copy(candidate = null, previous = null))) {
                                    reduceOnboarding(OnboardingEvent.ApplyResult(false))
                                    return
                                }
                                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.profileInvalid")) }
                            }
                            "candidate_active" -> {
                                if (!confirmAdoptedOnRunning()) {
                                    reduceOnboarding(OnboardingEvent.ApplyResult(false))
                                    viewModelScope.launch { container.vpnController.disconnect() }
                                    return
                                }
                            }
                            else -> return
                        }
                        reduceOnboarding(OnboardingEvent.ApplyResult(true, egress))
                        _state.update { it.copy(vpn = container.vpnController.uiState()) }
                    }
                    VpnSnapshot.FAILED -> {
                        if (record.confirmed != null) saveRecord(record.copy(candidate = null, previous = null))
                        if (snapshot.reason == VpnSnapshot.REASON_LIBBOX_NOT_LINKED) {
                            reduceOnboarding(OnboardingEvent.Failed(OnboardingError.VPN_ENGINE_UNAVAILABLE, retryable = false))
                        } else {
                            reduceOnboarding(OnboardingEvent.ApplyResult(false))
                        }
                    }
                    else -> Unit
                }
            }
            else -> Unit
        }
    }

    /** Promote the validated capability unchanged. The runtime mode belongs only to :vpn. */
    private fun confirmAdoptedOnRunning(): Boolean {
        val record = container.record ?: return false
        val candidate = record.candidate?.takeIf { it.phase == "final" } ?: return false
        val updated = record.copy(
            confirmed = candidate,
            candidate = null,
            previous = null,
            bundleConsumed = true,
            needsNewBundle = false,
            profilesPurged = false,
            confirmedAtMs = System.currentTimeMillis(),
            lastRefreshAtMs = System.currentTimeMillis(),
            revokedOrDisabled = false,
        )
        return saveRecord(updated)
    }

    // ------------------------------------------------------------------ preferences

    fun setTheme(mode: ThemeMode) { viewModelScope.launch { container.preferences.setTheme(mode) } }
    fun setLanguage(mode: LanguageMode) { viewModelScope.launch { container.preferences.setLanguage(mode) } }
    fun setAutoReconnect(enabled: Boolean) {
        if (!enabled) vpnRecovery?.cancel()
        _state.update { it.copy(prefs = it.prefs.copy(autoReconnect = enabled)) }
        if (startBackground) viewModelScope.launch { container.preferences.setAutoReconnect(enabled) }
    }
    fun onApiBaseDraftChanged(value: String) { _state.update { it.copy(apiBaseOverrideDraft = value) } }

    fun saveApiBaseOverride() {
        val raw = _state.value.apiBaseOverrideDraft.trim()
        if (raw.isEmpty()) {
            viewModelScope.launch {
                container.preferences.setApiBaseOverride(null)
                container.apiBaseOverride = null
                _state.update { it.copy(actionNotice = ActionNotice.Message("settings.apiBase.saved")) }
            }
            return
        }
        val normalized = container.normalizeApiBase(raw)
        if (normalized == null) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("settings.apiBase.invalid")) }
            return
        }
        viewModelScope.launch {
            container.preferences.setApiBaseOverride(normalized)
            container.apiBaseOverride = normalized
            _state.update { it.copy(apiBaseOverrideDraft = normalized, actionNotice = ActionNotice.Message("settings.apiBase.saved")) }
        }
    }

    // ------------------------------------------------------------------ deep links

    fun handleDeepLink(uri: String?) {
        if (uri.isNullOrBlank()) return
        _state.update { s ->
            if (s.onboarding.isBusy || (s.onboardingBusy && !s.canCloseSetup)) return@update s
            s.copy(
                onboardingForm = OnboardingForm.input(uri.trim()),
                pendingBundle = null,
                onboardingBusy = false,
                onboardingErrorKey = null,
                onboardingErrorDetail = null,
                manualBundleText = "",
            )
        }
    }

    fun consumeDeepLink() { _state.update { it.copy(deepLinkLocator = null) } }

    // ------------------------------------------------------------------ onboarding: locator / manual bundle / review

    fun openOnboarding() {
        _state.update { it.copy(onboardingForm = OnboardingForm(), pendingBundle = null, onboardingErrorKey = null, manualBundleText = "", onboardingErrorDetail = null) }
    }

    fun closeOnboarding() {
        if (!_state.value.canCloseSetup) return
        _state.update { it.copy(onboardingForm = null, pendingBundle = null, onboardingBusy = false, onboardingErrorKey = null, manualBundleText = "", onboardingErrorDetail = null) }
    }

    /** Leave the onboarding flow without touching the stored record (keeps drafts out of memory). */
    fun dismissOnboarding() {
        if (_state.value.onboardingBusy) return
        _state.update {
            it.copy(
                onboarding = OnboardingState(),
                onboardingForm = null,
                pendingBundle = null,
                onboardingErrorKey = null,
                onboardingErrorDetail = null,
                manualBundleText = "",
            )
        }
    }

    /** Use a one-time bundle locator from a device action on this device right away. */
    fun useLocatorOnThisDevice(locator: String) {
        _state.update {
            it.copy(
                actionNotice = null,
                onboardingForm = OnboardingForm.input(locator.trim()),
                pendingBundle = null,
                onboardingErrorKey = null,
                manualBundleText = "",
            )
        }
    }

    fun onLocatorChanged(raw: String) {
        _state.update { s ->
            s.copy(
                onboardingForm = if (raw.isBlank()) OnboardingForm() else OnboardingForm.input(raw),
                pendingBundle = null,
                onboardingErrorKey = null,
                onboardingErrorDetail = null,
            )
        }
    }

    fun confirmFetchBundle() {
        val st = _state.value
        val form = st.onboardingForm ?: return
        val locator = form.locator ?: return
        if (form.stage != OnboardingForm.Stage.REVIEW_LOCATOR || st.onboardingBusy) return
        val fetching = form.copy(fetchConfirmed = true, stage = OnboardingForm.Stage.FETCHING)
        _state.update {
            it.copy(
                onboardingBusy = true,
                onboardingErrorKey = null,
                onboardingErrorDetail = null,
                pendingBundle = null,
                onboardingForm = fetching,
            )
        }
        viewModelScope.launch {
            val outcome = container.portalFetcher.fetchBootstrap(locator.portalOrigin, locator.bootstrapId)
            // Back or another deep link can supersede this non-consuming lookup, even for the same URL.
            if (_state.value.onboardingForm !== fetching) return@launch
            when (outcome) {
                is BootstrapFetchOutcome.Ok -> {
                    val now = clock()
                    when (val verified = BundleVerifier.verify(outcome.bundleJson, BundleBinding.from(locator), now, AndroidEd25519)) {
                        is BundleVerification.Verified -> _state.update { s ->
                            s.copy(
                                onboardingBusy = false,
                                pendingBundle = verified.bundle,
                                onboardingForm = s.onboardingForm?.copy(stage = OnboardingForm.Stage.REVIEW_BUNDLE),
                            )
                        }
                        is BundleVerification.Rejected -> _state.update { s ->
                            s.copy(
                                onboardingBusy = false,
                                onboardingErrorKey = verificationFailureKey(verified.code, "errors.bundleInvalid"),
                                onboardingErrorDetail = verified.code,
                                onboardingForm = s.onboardingForm?.copy(stage = OnboardingForm.Stage.REVIEW_LOCATOR, fetchConfirmed = false),
                            )
                        }
                    }
                }
                BootstrapFetchOutcome.Unavailable -> _state.update { s ->
                    s.copy(
                        onboardingBusy = false,
                        onboardingErrorKey = "errors.bundleUnavailable",
                        onboardingForm = s.onboardingForm?.copy(stage = OnboardingForm.Stage.REVIEW_LOCATOR, fetchConfirmed = false),
                    )
                }
                is BootstrapFetchOutcome.Failed -> _state.update { s ->
                    s.copy(
                        onboardingBusy = false,
                        onboardingErrorKey = outcome.errorKey,
                        onboardingForm = s.onboardingForm?.copy(stage = OnboardingForm.Stage.REVIEW_LOCATOR, fetchConfirmed = false),
                    )
                }
            }
        }
    }

    fun onManualBundleChanged(text: String) {
        _state.update { it.copy(manualBundleText = text, pendingBundle = null, onboardingErrorKey = null, onboardingErrorDetail = null) }
    }

    fun verifyManualBundle() {
        val text = _state.value.manualBundleText
        if (text.isBlank()) return
        if (text.toByteArray(Charsets.UTF_8).size > BundleVerifier.MAX_BUNDLE_BYTES) {
            _state.update { it.copy(pendingBundle = null, onboardingErrorKey = "errors.bundleInvalid", onboardingErrorDetail = "bundle_too_large") }
            return
        }
        when (val verified = BundleVerifier.verify(text, null, clock(), AndroidEd25519)) {
            is BundleVerification.Verified -> _state.update {
                it.copy(
                    pendingBundle = verified.bundle,
                    onboardingErrorKey = null,
                    onboardingErrorDetail = null,
                    onboardingForm = OnboardingForm(stage = OnboardingForm.Stage.REVIEW_BUNDLE),
                )
            }
            is BundleVerification.Rejected -> _state.update {
                it.copy(
                    pendingBundle = null,
                    onboardingErrorKey = verificationFailureKey(verified.code, "errors.bundleInvalid"),
                    onboardingErrorDetail = verified.code,
                )
            }
        }
    }

    /** Full §4.3 confirmation: store the verified record atomically, then start the lifecycle. */
    fun confirmBundleAndOnboard() {
        val st = _state.value
        val bundle = st.pendingBundle ?: return
        if (st.onboardingBusy) return
        if (!clock().isBefore(bundle.expires)) {
            _state.update { it.copy(onboardingErrorKey = "errors.bundleUnavailable") }
            return
        }
        _state.update { it.copy(onboardingBusy = true, onboardingErrorKey = null) }
        viewModelScope.launch {
            val nowMs = System.currentTimeMillis()
            val previous = container.record
            var record = RecordMapper.fromBundle(bundle, nowMs)
            if (previous != null && record.sameEnrollment(previous)) {
                // Re-onboarding/reauth keeps previously adopted addresses and confirmed profile as
                // the rollback target; the old trust is only replaced after the new state is stored.
                record = record.copy(
                    adoptedAddresses = previous.adoptedAddresses,
                    confirmed = previous.confirmed,
                    previous = previous.confirmed,
                )
            }
            val saved = try {
                if (container.profileMailboxRevoked(record)) {
                    _state.update { it.copy(onboardingBusy = false, onboardingErrorKey = "errors.bundleUnavailable") }
                    return@launch
                }
                if (previous != null && container.profileMailboxRevoked(previous)) {
                    record = record.copy(confirmed = null, previous = null)
                }
                container.profileRepository.save(record)
                true
            } catch (e: StorageUnavailableException) {
                _state.update { it.copy(onboardingBusy = false, onboardingErrorKey = "errors.storageUnavailable") }
                false
            }
            if (!saved) return@launch
            if (previous != null && !record.sameEnrollment(previous)) {
                // A different enrollment must not inherit the old login or any live channels.
                clearDesktopPasswords()
                invalidateDeviceWrites()
                inventoryLoadToken++
                pollJob?.cancel()
                closeRemoteInternal()
                clearFilesAndTransfers()
                container.api.clearSession()
                _state.update { clearedProtectedState(it) }
                container.vpnController.disconnect()
            }
            if (bundle.controlCa != null) container.tlsPins.pin(record.origin, bundle.controlCa)
            else container.tlsPins.unpin(record.origin)
            container.record = record
            _state.update { s ->
                s.copy(
                    record = record,
                    pendingBundle = null,
                    onboardingForm = null,
                    manualBundleText = "",
                    onboardingBusy = false,
                    onboardingErrorKey = null,
                    actionNotice = null,
                    onboarding = BundleLifecycle.reduce(OnboardingState(), OnboardingEvent.BundleAccepted(bundle.purpose, bundle.device.kind)),
                    vpnConsentPrompt = null,
                )
            }
            advanceOnboarding()
        }
    }

    private fun saveRecord(updated: OnboardingRecord): Boolean {
        return try {
            if (container.record?.revision != updated.revision || updated.revision <= 0) return false
            if (!updated.profilesPurged && container.profileMailboxRevoked(updated)) return false
            val replacement = container.profileRepository.replaceIfCurrent(updated) ?: return false
            container.record = replacement
            _state.update { it.copy(record = replacement) }
            true
        } catch (e: StorageUnavailableException) {
            _state.update { it.copy(onboardingErrorKey = "errors.storageUnavailable") }
            false
        }
    }

    private fun reduceOnboarding(event: OnboardingEvent) {
        _state.update { it.copy(onboarding = BundleLifecycle.reduce(it.onboarding, event)) }
    }

    private fun advanceOnboarding() {
        when (_state.value.onboarding.stage) {
            OnboardingStage.FETCHING_JOIN -> launchFetchJoin()
            OnboardingStage.FETCHING_FINAL -> launchFetchFinal()
            OnboardingStage.POLLING_FINAL -> launchPollingFinal()
            else -> Unit
        }
    }

    private fun launchFetchJoin() {
        val record = container.record ?: return
        viewModelScope.launch {
            _state.update { it.copy(onboardingBusy = true) }
            val outcome = container.portalFetcher.fetchSubscription(record.subscriptionUrl, bootstrapHeader = record.bootstrapId, etag = null)
            if (container.record?.revision != record.revision || _state.value.onboarding.stage != OnboardingStage.FETCHING_JOIN) return@launch
            _state.update { it.copy(onboardingBusy = false) }
            when (outcome) {
                is SubscriptionFetchOutcome.Ok -> {
                    val ctx = ProfileContext(
                        binding = record.mobileBinding,
                        deviceKind = record.deviceKindEnum,
                        expectedPhase = ProfilePhase.JOIN,
                        headscaleUrl = record.headscaleUrl,
                        origin = record.origin,
                        portalOrigin = record.portalOrigin,
                        internalOrigin = record.internalOrigin,
                        adoptedAddresses = emptyList(),
                        expectedStateDirectory = null,
                    )
                    when (val validation = ProfileValidator.validate(outcome.profileJson, ctx)) {
                        is ProfileValidation.Valid -> {
                            val slot = RecordMapper.slot(ProfilePhase.JOIN, validation.profile, outcome.profileJson, outcome.etag, record.subscriptionRev, System.currentTimeMillis())
                            val updated = record.copy(candidate = slot, bundleConsumed = true, needsNewBundle = false, profilesPurged = false)
                            if (!saveRecord(updated)) {
                                reduceOnboarding(OnboardingEvent.Failed(OnboardingError.STORAGE_LOCKED, retryable = true))
                                return@launch
                            }
                            reduceOnboarding(OnboardingEvent.JoinProfileFetched(true))
                            requestVpnStartForOnboarding()
                        }
                        is ProfileValidation.Invalid -> {
                            _state.update { it.copy(onboardingErrorDetail = validation.code) }
                            reduceOnboarding(OnboardingEvent.JoinProfileFetched(false))
                        }
                    }
                }
                SubscriptionFetchOutcome.Unavailable -> {
                    purgeProfilesAfterUnavailable()
                    reduceOnboarding(OnboardingEvent.DeviceUnavailable)
                }
                SubscriptionFetchOutcome.BootstrapConsumed -> reduceOnboarding(OnboardingEvent.BootstrapConsumed)
                is SubscriptionFetchOutcome.BootstrapRejected -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.BUNDLE_CONSUMED, retryable = false))
                is SubscriptionFetchOutcome.RateLimited -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                SubscriptionFetchOutcome.NotModified -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.UNKNOWN, retryable = true))
                is SubscriptionFetchOutcome.Failed -> {
                    _state.update { it.copy(onboardingErrorDetail = outcome.errorKey) }
                    reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                }
            }
        }
    }

    private fun launchFetchFinal() {
        val record = container.record ?: return
        viewModelScope.launch {
            _state.update { it.copy(onboardingBusy = true) }
            val outcome = fetchSubscriptionSmart(record, FetchPurpose.FINAL)
            if (container.record?.revision != record.revision || _state.value.onboarding.stage != OnboardingStage.FETCHING_FINAL) return@launch
            _state.update { it.copy(onboardingBusy = false) }
            when (outcome) {
                is SubscriptionFetchOutcome.Ok -> {
                    val ctx = ProfileContext(
                        binding = record.mobileBinding,
                        deviceKind = record.deviceKindEnum,
                        expectedPhase = ProfilePhase.FINAL,
                        headscaleUrl = record.headscaleUrl,
                        origin = record.origin,
                        portalOrigin = record.portalOrigin,
                        internalOrigin = record.internalOrigin,
                        adoptedAddresses = record.adoptedAddresses,
                        expectedStateDirectory = (record.confirmed ?: record.previous)?.stateDirectory,
                    )
                    when (val validation = ProfileValidator.validate(outcome.profileJson, ctx)) {
                        is ProfileValidation.Valid -> {
                            val nowMs = System.currentTimeMillis()
                            val slot = RecordMapper.slot(ProfilePhase.FINAL, validation.profile, outcome.profileJson, outcome.etag, record.subscriptionRev, nowMs)
                            val adopted = if (record.adoptedAddresses.isEmpty()) validation.profile.tunAddresses.map { it.substringBefore('/') } else record.adoptedAddresses
                            val updated = record.copy(
                                candidate = slot,
                                adoptedAddresses = adopted,
                                bundleConsumed = true,
                                needsNewBundle = false,
                                profilesPurged = false,
                                revokedOrDisabled = false,
                            )
                            if (!saveRecord(updated)) {
                                reduceOnboarding(OnboardingEvent.Failed(OnboardingError.STORAGE_LOCKED, retryable = true))
                                return@launch
                            }
                            reduceOnboarding(OnboardingEvent.Polled(ProfilePhase.FINAL, validation.profile.egressAvailable))
                            reduceOnboarding(OnboardingEvent.FinalValidated(true, validation.profile.egressAvailable))
                            requestVpnStartForOnboarding()
                        }
                        is ProfileValidation.Invalid -> {
                            _state.update { it.copy(onboardingErrorDetail = validation.code) }
                            reduceOnboarding(OnboardingEvent.Polled(ProfilePhase.FINAL))
                            reduceOnboarding(OnboardingEvent.FinalValidated(false))
                        }
                    }
                }
                SubscriptionFetchOutcome.NotModified -> {
                    // Keep the confirmed profile; an onboarding attempt without a confirmed
                    // profile has nothing to keep and reports an honest transient failure.
                    if (record.confirmed != null) {
                        reduceOnboarding(OnboardingEvent.Failed(OnboardingError.UNKNOWN, retryable = true))
                    } else {
                        reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                    }
                }
                SubscriptionFetchOutcome.Unavailable -> {
                    purgeProfilesAfterUnavailable()
                    reduceOnboarding(OnboardingEvent.DeviceUnavailable)
                }
                SubscriptionFetchOutcome.BootstrapConsumed -> reduceOnboarding(OnboardingEvent.BootstrapConsumed)
                is SubscriptionFetchOutcome.BootstrapRejected -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.BUNDLE_CONSUMED, retryable = false))
                is SubscriptionFetchOutcome.RateLimited -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                is SubscriptionFetchOutcome.Failed -> {
                    _state.update { it.copy(onboardingErrorDetail = outcome.errorKey) }
                    reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                }
            }
        }
    }

    private fun requestVpnStartForOnboarding() {
        // Both a join and a direct final (reauth) may need system consent.
        requestConsent(VpnConsentPurpose.ONBOARDING)
    }

    private fun requestVpnApplyForFinal(userInitiated: Boolean = true) {
        val record = container.record ?: return
        vpnApplyGuardMs = System.currentTimeMillis()
        viewModelScope.launch {
            val ok = container.vpnController.connect(userInitiated)
            if (!ok && container.record?.revision == record.revision) {
                if (record.confirmed != null) saveRecord(record.copy(candidate = null, previous = null))
                reduceOnboarding(OnboardingEvent.Failed(OnboardingError.VPN_ENGINE_UNAVAILABLE, retryable = false))
            }
        }
    }

    private fun launchPollingFinal() {
        pollJob?.cancel()
        pollJob = viewModelScope.launch {
            var lastPollAt = 0L
            while (isActive) {
                delay(1000)
                if (_state.value.onboarding.stage != OnboardingStage.POLLING_FINAL) break
                reduceOnboarding(OnboardingEvent.Tick(1))
                val cur = _state.value.onboarding
                if (cur.stage != OnboardingStage.POLLING_FINAL) break
                val nowMs = System.currentTimeMillis()
                if (nowMs - lastPollAt < cur.nextPollDelaySeconds * 1000L) continue
                lastPollAt = nowMs
                val record = container.record ?: break
                val outcome = fetchSubscriptionSmart(record, FetchPurpose.POLL)
                if (container.record?.revision != record.revision) break
                when (outcome) {
                    is SubscriptionFetchOutcome.Ok -> {
                        val latest = container.record ?: record
                        val joinSlot = latest.candidate?.takeIf { it.phase == ProfilePhase.JOIN.wire } ?: latest.confirmed
                        val ctx = ProfileContext(
                            binding = latest.mobileBinding,
                            deviceKind = latest.deviceKindEnum,
                            expectedPhase = ProfilePhase.FINAL,
                            headscaleUrl = latest.headscaleUrl,
                            origin = latest.origin,
                            portalOrigin = latest.portalOrigin,
                            internalOrigin = latest.internalOrigin,
                            adoptedAddresses = latest.adoptedAddresses,
                            expectedStateDirectory = joinSlot?.stateDirectory,
                        )
                        if (MobileProfileWire.waiting(outcome.profileJson, ctx)) {
                            reduceOnboarding(OnboardingEvent.Polled(ProfilePhase.JOIN))
                            continue
                        }
                        when (val validation = ProfileValidator.validate(outcome.profileJson, ctx)) {
                            is ProfileValidation.Valid -> {
                                val now = System.currentTimeMillis()
                                val slot = RecordMapper.slot(ProfilePhase.FINAL, validation.profile, outcome.profileJson, outcome.etag, latest.subscriptionRev, now)
                                val adopted = if (latest.adoptedAddresses.isEmpty()) validation.profile.tunAddresses.map { it.substringBefore('/') } else latest.adoptedAddresses
                                if (!saveRecord(latest.copy(candidate = slot, adoptedAddresses = adopted, bundleConsumed = true))) break
                                reduceOnboarding(OnboardingEvent.Polled(ProfilePhase.FINAL, validation.profile.egressAvailable))
                                reduceOnboarding(OnboardingEvent.FinalValidated(true, validation.profile.egressAvailable))
                                requestVpnApplyForFinal()
                                break
                            }
                            is ProfileValidation.Invalid -> {
                                _state.update { it.copy(onboardingErrorDetail = validation.code) }
                                reduceOnboarding(OnboardingEvent.Polled(ProfilePhase.FINAL))
                                reduceOnboarding(OnboardingEvent.FinalValidated(false))
                                break
                            }
                        }
                    }
                    SubscriptionFetchOutcome.NotModified -> reduceOnboarding(OnboardingEvent.Polled(null))
                    SubscriptionFetchOutcome.Unavailable -> {
                        purgeProfilesAfterUnavailable()
                        reduceOnboarding(OnboardingEvent.DeviceUnavailable)
                        container.vpnController.disconnect()
                        break
                    }
                    SubscriptionFetchOutcome.BootstrapConsumed -> {
                        reduceOnboarding(OnboardingEvent.BootstrapConsumed)
                        break
                    }
                    is SubscriptionFetchOutcome.BootstrapRejected -> {
                        reduceOnboarding(OnboardingEvent.BootstrapConsumed)
                        break
                    }
                    is SubscriptionFetchOutcome.RateLimited -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                    is SubscriptionFetchOutcome.Failed -> reduceOnboarding(OnboardingEvent.Failed(OnboardingError.NETWORK, retryable = true))
                }
            }
        }
    }

    /** Uniform 404 on /sub: stop polling, purge profiles/token, close active sessions, require a new bundle. */
    private fun purgeProfilesAfterUnavailable() {
        inventoryLoadToken++
        clearDesktopPasswords()
        pollJob?.cancel()
        closeRemoteInternal()
        clearFilesAndTransfers()
        val record = container.record ?: return
        if (!saveRecord(record.purged())) {
            // The service tombstone blocks future starts. Also remove secrets from the live UI.
            container.record = null
            _state.update { it.copy(record = null, actionNotice = ActionNotice.Message("errors.storageUnavailable")) }
        }
        _state.update { s ->
            s.copy(
                onboardingBusy = false,
                refreshing = false,
                vpnConsentPrompt = null,
                devicesLoading = false,
                inventory = InventoryTrustState(),
                inventoryVerifiedAt = null,
                remoteTargets = emptyList(),
                remote = RemoteSessionState(stage = RemoteStage.IDLE, nativeAvailable = container.remoteEngine.isAvailable()),
                remoteNoticeKey = null,
                files = FilesUiState(),
            )
        }
    }

    private suspend fun fetchSubscriptionSmart(record: OnboardingRecord, purpose: FetchPurpose): SubscriptionFetchOutcome {
        val controller = container.vpnController
        val snap = controller.snapshot.value
        val active = snap.isRunning || snap.state == VpnSnapshot.PREPARING || snap.state == VpnSnapshot.CONNECTING
        return if (purpose != FetchPurpose.FINAL || active || record.bundleConsumed) {
            controller.fetchSubscriptionProtected(record, purpose)
        } else {
            // Before first VPN consent the signed, unconsumed bootstrap is bound to a physical Network.
            container.portalFetcher.fetchSubscription(record.subscriptionUrl, bootstrapHeader = record.bootstrapId, etag = null)
        }
    }

    fun retryOnboarding() {
        val state = _state.value
        if (state.onboardingBusy || !state.onboarding.retryable || state.onboarding.needsNewBundle) return
        val record = container.record ?: return
        if (record.candidate != null && record.bundleConsumed) {
            // Do not exchange a consumed bootstrap twice, including after a denied VPN prompt.
            requestManualConnect()
            return
        }
        if (record.bundleConsumed && record.confirmed != null) {
            // A failed replacement may have discarded the join slot. Only the durable final
            // endpoint can serve this confirmed enrollment; POLL requires a live join slot.
            _state.update { it.copy(onboarding = OnboardingState(
                stage = OnboardingStage.FETCHING_FINAL, kind = record.deviceKindEnum, purpose = record.purposeEnum,
            )) }
            launchFetchFinal()
            return
        }
        reduceOnboarding(OnboardingEvent.Retry)
        advanceOnboarding()
    }

    fun cancelOnboarding() {
        pollJob?.cancel()
        val stage = _state.value.onboarding.stage
        container.record?.let { current ->
            saveRecord(if (current.confirmed != null) current.copy(candidate = null, previous = null) else current)
        }
        reduceOnboarding(OnboardingEvent.Cancel)
        if (stage == OnboardingStage.STARTING_JOIN || stage == OnboardingStage.POLLING_FINAL || stage == OnboardingStage.APPLYING_FINAL) {
            viewModelScope.launch { container.vpnController.disconnect() }
        }
        _state.update { it.copy(onboardingBusy = false, vpnConsentPrompt = null) }
    }

    /** An unchanged subscription preserves the live mode. A new profile starts mesh-only. */
    internal suspend fun refreshProfile(connectedSince: Long) {
        val record = container.record ?: return
        val confirmed = record.confirmed ?: return
        if (record.candidate != null || !record.bundleConsumed || record.revokedOrDisabled ||
            record.profilesPurged || record.needsNewBundle || confirmed.phase != "final"
        ) return
        fun sameConnection(): Boolean {
            val vpn = container.vpnController.uiState()
            val st = _state.value
            return vpn.isFinalRunning && vpn.snapshot.connectedSinceMs == connectedSince &&
                !st.onboarding.isBusy && st.vpnConsentPrompt == null && st.pendingBundle == null
        }
        if (!sameConnection()) return
        val outcome = fetchSubscriptionSmart(record, FetchPurpose.REFRESH)
        if (container.record?.revision != record.revision) return
        // A terminal revocation still applies. A late success must never restart a stopped VPN.
        if (outcome != SubscriptionFetchOutcome.Unavailable && !sameConnection()) return
        when (outcome) {
            SubscriptionFetchOutcome.NotModified -> Unit
            is SubscriptionFetchOutcome.Ok -> {
                val ctx = ProfileContext(
                    binding = record.mobileBinding,
                    deviceKind = record.deviceKindEnum,
                    expectedPhase = ProfilePhase.FINAL,
                    headscaleUrl = record.headscaleUrl,
                    origin = record.origin,
                    portalOrigin = record.portalOrigin,
                    internalOrigin = record.internalOrigin,
                    adoptedAddresses = record.adoptedAddresses,
                    expectedStateDirectory = confirmed.stateDirectory,
                )
                when (val validation = ProfileValidator.validate(outcome.profileJson, ctx)) {
                    is ProfileValidation.Valid -> {
                        val slot = RecordMapper.slot(ProfilePhase.FINAL, validation.profile, outcome.profileJson, outcome.etag, record.subscriptionRev, System.currentTimeMillis())
                        if (confirmed.rawJson == slot.rawJson ||
                            ApiJson.json.parseToJsonElement(confirmed.rawJson) == ApiJson.json.parseToJsonElement(slot.rawJson)
                        ) {
                            // Keep the already validated wire image as the live tunnel identity.
                            saveRecord(record.copy(confirmed = slot.copy(rawJson = confirmed.rawJson), lastRefreshAtMs = System.currentTimeMillis()))
                            return
                        }
                        val updated = record.copy(candidate = slot)
                        val activation = updated.resumeActivation() ?: return
                        if (!saveRecord(updated)) return
                        _state.update { it.copy(onboarding = activation) }
                        requestVpnApplyForFinal(userInitiated = false)
                    }
                    is ProfileValidation.Invalid -> {
                        _state.update { it.copy(onboardingErrorDetail = validation.code, actionNotice = ActionNotice.Message("errors.profileInvalid")) }
                    }
                }
            }
            SubscriptionFetchOutcome.Unavailable -> {
                purgeProfilesAfterUnavailable()
                reduceOnboarding(OnboardingEvent.DeviceUnavailable)
                container.vpnController.disconnect()
            }
            is SubscriptionFetchOutcome.Failed -> _state.update { it.copy(actionNotice = ActionNotice.Message(outcome.errorKey)) }
            is SubscriptionFetchOutcome.RateLimited -> _state.update { it.copy(actionNotice = ActionNotice.Message("errors.rateLimited")) }
            SubscriptionFetchOutcome.BootstrapConsumed, is SubscriptionFetchOutcome.BootstrapRejected ->
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.bundleInvalid")) }
        }
    }

    // ------------------------------------------------------------------ VPN consent & manual control

    private fun OnboardingRecord.resumeActivation(): OnboardingState? {
        val slot = candidate ?: return null
        if (!bundleConsumed || profilesPurged || revokedOrDisabled || needsNewBundle) return null
        val stage = when (slot.phase) {
            "join" -> OnboardingStage.STARTING_JOIN
            "final" -> OnboardingStage.APPLYING_FINAL
            else -> return null
        }
        return OnboardingState(
            stage = stage, purpose = purposeEnum, kind = deviceKindEnum,
            joinConsumed = isOverlay && purposeEnum == BundlePurpose.ENROLL,
            finalSeen = slot.phase == "final", egressAvailable = slot.egressAvailable,
        )
    }

    private fun requestConsent(purpose: VpnConsentPurpose) {
        val record = container.record ?: return
        _state.update { s ->
            val nonce = s.vpnConsentNonce + 1
            s.copy(vpnConsentNonce = nonce, vpnConsentPrompt = VpnConsentPrompt(nonce, purpose, record.revision))
        }
    }

    fun onVpnConsentResult(granted: Boolean) {
        val st = _state.value
        val prompt = st.vpnConsentPrompt ?: return
        _state.update { it.copy(vpnConsentPrompt = null) }
        val record = container.record ?: return
        if (record.revision != prompt.revision || record.profilesPurged || record.revokedOrDisabled || record.needsNewBundle) return
        if (!granted) {
            if (prompt.purpose == VpnConsentPurpose.ONBOARDING) {
                reduceOnboarding(OnboardingEvent.Failed(OnboardingError.CONSENT_DENIED, retryable = true))
            } else {
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.vpnConsentRequired")) }
            }
            return
        }
        if (prompt.purpose == VpnConsentPurpose.ONBOARDING) {
            when (st.onboarding.stage) {
                OnboardingStage.STARTING_JOIN -> vpnEventGuardMs = System.currentTimeMillis()
                OnboardingStage.APPLYING_FINAL -> vpnApplyGuardMs = System.currentTimeMillis()
                else -> return
            }
        }
        viewModelScope.launch {
            val ok = container.vpnController.connect(userInitiated = true)
            if (!ok && container.record?.revision == prompt.revision) {
                if (prompt.purpose == VpnConsentPurpose.ONBOARDING) reduceOnboarding(OnboardingEvent.Failed(OnboardingError.VPN_ENGINE_UNAVAILABLE, retryable = false))
                else _state.update { it.copy(actionNotice = ActionNotice.Message("errors.vpnEngineUnavailable")) }
            }
        }
    }

    /** A live foreground tunnel lost its service. A cold disk snapshot never triggers this. */
    internal fun onVpnBindingLost(previous: VpnSnapshot) {
        val record = container.record ?: return
        if (previous.state != VpnSnapshot.CONNECTED || previous.phase != "final" ||
            !previous.appliesTo(record.revision, bound = true, nowMs = System.currentTimeMillis()) ||
            record.candidate != null || record.confirmed?.phase != "final" ||
            record.profilesPurged || record.revokedOrDisabled || record.needsNewBundle
        ) return
        fun allowed(): Boolean {
            val state = _state.value
            return state.prefs.autoReconnect && inForeground && !manualStop && !state.restoreQuarantined &&
                state.vpnConsentPrompt == null && !state.onboarding.isBusy && state.pendingBundle == null &&
                container.record == record
        }
        if (!allowed() || vpnRecovery?.isActive == true) return
        vpnRecovery = viewModelScope.launch {
            delay(kotlin.random.Random.nextLong(350, 750))
            if (!allowed()) return@launch
            val vpn = container.vpnController
            vpn.refreshSnapshot()
            // Rebinding can recover a healthy service. Never take over a running VPN,
            // a user stop, system revocation, or a pending profile change.
            if (!allowed() || !vpn.binding.value || vpn.snapshot.value.state != VpnSnapshot.IDLE) return@launch
            val now = clock()
            while (recoveryAttempts.firstOrNull()?.isBefore(now.minusSeconds(300)) == true) recoveryAttempts.removeFirst()
            if (recoveryAttempts.size >= 3) return@launch
            recoveryAttempts.addLast(now)
            // The service checks OS consent without prompting and starts mesh-only.
            vpn.connect(userInitiated = false)
        }
    }

    fun requestManualConnect() {
        manualStop = false
        vpnRecovery?.cancel()
        val st = _state.value
        val record = container.record
        if (record == null || record.profilesPurged || record.revokedOrDisabled || record.needsNewBundle ||
            (record.confirmed == null && record.candidate == null)
        ) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("errors.noProfile")) }
            return
        }
        if (st.vpnConsentPrompt != null) return
        if (record.candidate == null) {
            requestConsent(VpnConsentPurpose.MANUAL)
            return
        }
        val activation = record.resumeActivation() ?: return
        _state.update { it.copy(onboarding = activation, onboardingErrorDetail = null) }
        val live = container.vpnController.uiState()
        if (live.isConnected && live.snapshot.profileRevision == record.revision &&
            live.snapshot.phase == record.candidate.phase && live.snapshot.reason == "candidate_active"
        ) {
            onVpnSnapshotChanged(live.snapshot)
        } else {
            requestVpnStartForOnboarding()
        }
    }

    /** Only the explicit switch on a live, confirmed FINAL can start an exit. No stored opt-in. */
    fun setExit(enabled: Boolean) {
        val st = _state.value
        val record = container.record ?: return
        val vpn = container.vpnController.uiState()
        if (!vpn.isFinalRunning || !vpn.snapshot.egressAvailable || vpn.exitActive == enabled ||
            st.vpnConsentPrompt != null || record.candidate != null || record.confirmed?.phase != "final" ||
            record.profilesPurged || record.revokedOrDisabled || record.needsNewBundle
        ) return
        viewModelScope.launch {
            if (!container.vpnController.setExit(enabled, record.revision) && container.record?.revision == record.revision) {
                _state.update { it.copy(
                    vpn = container.vpnController.uiState(),
                    actionNotice = ActionNotice.Message("errors.exitSwitchFailed"),
                ) }
            }
        }
    }

    fun disconnectVpn() {
        manualStop = true
        vpnRecovery?.cancel()
        if (_state.value.remote.stage == RemoteStage.RECONNECTING) endRemote()
        if (_state.value.onboarding.isBusy) {
            cancelOnboarding()
            return
        }
        pollJob?.cancel()
        _state.update { it.copy(vpnConsentPrompt = null) }
        viewModelScope.launch {
            container.vpnController.disconnect()
            if (_state.value.onboarding.stage == OnboardingStage.RUNNING) reduceOnboarding(OnboardingEvent.Disconnect)
        }
    }

    // ------------------------------------------------------------------ session / login / step-up

    private fun onLoggedIn(dto: SessionDto) {
        pendingStepUpAction = null
        pendingStepUpLabelKey = null
        inventoryLoadToken += 1
        // A new authenticated session never resumes or replays an earlier session's device write.
        deviceWriteScope = deviceWriteLedger.beginSession()
        _state.update { s ->
            s.copy(
                session = dto,
                sessionFreshness = SessionFreshness(dto.authenticated, dto.fresh, dto.freshUntil),
                authenticated = true,
                login = LoginUi(),
                sessionNoticeKey = null,
                stepUp = StepUpDialogState.hidden(),
                deviceActionBusy = null,
                inventory = s.record?.let { initialTrustState(it) } ?: InventoryTrustState(),
                inventoryErrorKey = null,
                inventoryVerifiedAt = null,
            )
        }
        viewModelScope.launch { loadAllAfterLogin() }
    }

    fun login(password: String, code: String) {
        if (_state.value.login.busy) return
        _state.update { it.copy(login = it.login.copy(busy = true, errorKey = null, retryAfterSeconds = null)) }
        viewModelScope.launch {
            try {
                val dto = container.api.login(password, code.ifBlank { null })
                onLoggedIn(dto)
            } catch (e: ApiException) {
                val (outcome, retryAfter) = classify(e, AuthEndpoint.LOGIN)
                _state.update {
                    it.copy(
                        login = it.login.copy(
                            busy = false,
                            errorKey = inlineKey(outcome, e),
                            retryAfterSeconds = retryAfter,
                            failureNonce = it.login.failureNonce + 1,
                        ),
                    )
                }
            } catch (e: Exception) {
                _state.update { it.copy(login = it.login.copy(busy = false, errorKey = "errors.generic", failureNonce = it.login.failureNonce + 1)) }
            }
        }
    }

    fun dismissSessionNotice() { _state.update { it.copy(sessionNoticeKey = null) } }

    private fun classify(e: ApiException, endpoint: AuthEndpoint): Pair<AuthOutcome, Int?> {
        val p = e.problem
        return if (p != null) StepUpDispatcher.classify(endpoint, p.status, p.code) to p.retryAfterSeconds
        else AuthOutcome.INLINE_TRANSIENT to null
    }

    private fun inlineKey(outcome: AuthOutcome, e: ApiException): String = when (outcome) {
        AuthOutcome.INLINE_RATE_LIMITED -> "errors.rateLimited"
        AuthOutcome.INLINE_VERIFIER_UPGRADE -> "errors.verifierUpgradeFailed"
        AuthOutcome.LOGIN_INLINE_INVALID_CREDENTIALS -> "errors.wrongPassword"
        AuthOutcome.STEP_UP_INLINE_FAILED -> "errors.stepUpFailed"
        AuthOutcome.PROMPT_STEP_UP -> "errors.freshLoginRequired"
        AuthOutcome.INLINE_TRANSIENT -> if (e.transport != null) ErrorCatalog.keyFor(e.transport.code) else "errors.serviceUnavailable"
        else -> ErrorCatalog.keyFor(e.code)
    }

    /**
     * Central API error dispatch:
     *  - 403 fresh_login_required -> open step-up dialog, keep drafts, schedule one retry;
     *  - 401 session_invalid -> global expiry to sign-in;
     *  - everything else stays inline with a machine-code key.
     */
    private fun dispatchApiError(
        e: ApiException,
        endpoint: AuthEndpoint,
        labelKey: String?,
        retry: (suspend () -> Unit)?,
        onInline: (String, Int?) -> Unit,
    ) {
        val (outcome, retryAfter) = classify(e, endpoint)
        when (outcome) {
            AuthOutcome.PROMPT_STEP_UP -> {
                if (retry == null) {
                    onInline("errors.freshLoginRequired", retryAfter)
                    return
                }
                pendingStepUpAction = retry
                pendingStepUpLabelKey = labelKey
                _state.update { it.copy(stepUp = StepUpDialogState(visible = true, actionLabelKey = labelKey, draftPreserved = true)) }
            }
            AuthOutcome.SESSION_EXPIRED -> expireSession()
            else -> onInline(inlineKey(outcome, e), retryAfter)
        }
    }

    fun submitStepUp(password: String, code: String) {
        val current = _state.value.stepUp
        if (!current.visible || current.busy) return
        val scope = deviceWriteScope ?: return
        val action = pendingStepUpAction ?: return
        fun stillPending() = deviceWriteScopeCurrent(scope) && action === pendingStepUpAction
        _state.update { it.copy(stepUp = StepUpReducer.onSubmit(it.stepUp)) }
        viewModelScope.launch {
            try {
                val result = container.api.stepUp(password, code.ifBlank { null })
                if (!stillPending()) return@launch
                val transition = StepUpReducer.onResult(_state.value.stepUp, AuthOutcome.RETRY_ORIGINAL)
                applyStepUpTransition(transition, result)
            } catch (e: ApiException) {
                if (!stillPending()) return@launch
                val p = e.problem
                val outcome = if (p != null) StepUpDispatcher.classify(AuthEndpoint.STEP_UP, p.status, p.code) else AuthOutcome.INLINE_TRANSIENT
                val resolved = if (outcome == AuthOutcome.RETRY_ORIGINAL) AuthOutcome.INLINE_OTHER else outcome
                val transition = StepUpReducer.onResult(_state.value.stepUp, resolved, p?.retryAfterSeconds)
                applyStepUpTransition(transition, null)
            }
        }
    }

    private fun applyStepUpTransition(transition: StepUpTransition, result: StepUpDto?) {
        _state.update { it.copy(stepUp = transition.dialog) }
        if (transition.expireSession) {
            expireSession()
            return
        }
        if (transition.retryOriginalAction) {
            if (result != null) {
                _state.update { s ->
                    s.copy(
                        sessionFreshness = s.sessionFreshness.copy(fresh = result.fresh, freshUntil = result.freshUntil),
                        session = s.session?.copy(fresh = result.fresh, freshUntil = result.freshUntil),
                    )
                }
            }
            val action = pendingStepUpAction
            pendingStepUpAction = null
            pendingStepUpLabelKey = null
            if (action != null) viewModelScope.launch { action() }
        }
    }

    fun cancelStepUp() {
        val current = _state.value.stepUp
        if (current.busy) return
        val dialog = StepUpReducer.onCancel(current)
        if (!dialog.visible) {
            pendingStepUpAction = null
            pendingStepUpLabelKey = null
        }
        _state.update { it.copy(stepUp = dialog) }
    }

    fun dismissActionNotice() { _state.update { it.copy(actionNotice = null) } }

    private fun expireSession() {
        invalidateDeviceWrites()
        pollJob?.cancel()
        closeRemoteInternal()
        clearFilesAndTransfers()
        container.api.clearSession()
        _state.update { s -> clearedProtectedState(s).copy(sessionNoticeKey = "errors.sessionInvalid", login = s.login.copy(busy = false)) }
    }

    private fun invalidateDeviceWrites() {
        pendingStepUpAction = null
        pendingStepUpLabelKey = null
        deviceWriteScope = null
        deviceWriteLedger.endSession()
    }

    private fun deviceWriteScopeCurrent(scope: DeviceWriteScope?): Boolean =
        scope != null && deviceWriteLedger.isCurrent(scope)

    private fun clearDeviceActionBusy(scope: DeviceWriteScope?, tag: String, clearConfirm: Boolean) {
        if (!deviceWriteScopeCurrent(scope)) return
        _state.update { s ->
            if (s.deviceActionBusy != tag) {
                s
            } else {
                s.copy(deviceActionBusy = null, confirm = if (clearConfirm) null else s.confirm)
            }
        }
    }

    private fun clearedProtectedState(s: AppUiState): AppUiState = s.copy(
        session = null,
        sessionFreshness = SessionFreshness(),
        authenticated = false,
        devices = emptyList(),
        devicesStale = false,
        devicesFetchedAt = null,
        devicesLoading = false,
        devicesErrorKey = null,
        inventory = InventoryTrustState(),
        inventoryErrorKey = null,
        inventoryVerifiedAt = null,
        access = null,
        accessLoading = false,
        accessErrorKey = null,
        grantDrafts = emptyMap(),
        selectedSourceId = null,
        selectedTargetId = null,
        accessSaveBusy = false,
        accessMessageKey = null,
        sessions = null,
        trustedDevices = null,
        pairedLogin = null,
        pairedAccess = null,
        securityLoading = false,
        securityErrorKey = null,
        instanceInfo = null,
        instanceInfoErrorKey = null,
        traffic = null,
        trafficLoading = false,
        restoreQuarantined = false,
        stepUp = StepUpDialogState.hidden(),
        confirm = null,
        actionNotice = null,
        deviceActionBusy = null,
        remote = RemoteSessionState(),
        remoteTargets = emptyList(),
        remoteNoticeKey = null,
        files = FilesUiState(),
        clockSkewHint = false,
    )

    // ------------------------------------------------------------------ data loading

    suspend fun loadAllAfterLogin() {
        lastDataRefreshMs = clock().toEpochMilli()
        val scope = deviceWriteScope ?: return
        loadRestoreStatus()
        if (!deviceWriteScopeCurrent(scope) || _state.value.restoreQuarantined) return
        loadDevicesAndInventory()
        if (deviceWriteScopeCurrent(scope) && !_state.value.restoreQuarantined) loadSecurity()
    }

    fun refreshAll() {
        if (!_state.value.authenticated || _state.value.refreshing) return
        val revision = container.record?.revision
        val since = container.vpnController.uiState().takeIf { it.isFinalRunning }?.snapshot?.connectedSinceMs
        _state.update { it.copy(refreshing = true) }
        viewModelScope.launch {
            try {
                loadAllAfterLogin()
                if (since != null && _state.value.authenticated && container.record?.revision == revision) {
                    refreshProfile(since)
                }
            } finally {
                _state.update { it.copy(refreshing = false) }
            }
        }
    }

    fun refreshDevices() {
        if (!_state.value.authenticated) return
        if (_state.value.restoreQuarantined) return refreshAll()
        viewModelScope.launch { loadDevicesAndInventory() }
    }

    fun refreshAccess() {
        if (!_state.value.authenticated || _state.value.accessLoading) return
        viewModelScope.launch { loadAccess() }
    }

    fun refreshRemoteTargets() {
        if (!_state.value.authenticated) return
        viewModelScope.launch { loadDevicesAndInventory() }
    }

    fun refreshSecurity() {
        if (!_state.value.authenticated) return
        viewModelScope.launch { loadSecurity() }
    }

    fun dismissRemoteNotice() { _state.update { it.copy(remoteNoticeKey = null) } }

    private suspend fun loadRestoreStatus() {
        val scope = deviceWriteScope
        try {
            val status = container.api.getRestoreStatus()
            if (!deviceWriteScopeCurrent(scope)) return
            if (status.quarantined) rejectInventory("errors.restoreQuarantined", quarantined = true)
            else _state.update { it.copy(restoreQuarantined = false) }
        } catch (e: ApiException) {
            if (!deviceWriteScopeCurrent(scope)) return
            if (e.code == "restore_quarantined") return rejectInventory("errors.restoreQuarantined", quarantined = true)
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { _, _ -> }
        }
    }

    suspend fun loadDevicesAndInventory() = loadInventory(withDevices = true)

    private suspend fun loadDevices(loadToken: Long) {
        try {
            val list = container.api.getDevices()
            if (loadToken != inventoryLoadToken || !_state.value.authenticated) return
            val now = clock()
            _state.update { s ->
                s.copy(
                    devices = list.devices,
                    // Signed inventory may be cached. Its issue time is not the server's current time.
                    clockSkewHint = Freshness.hasLargeClockSkew(list.serverTime, now),
                    devicesStale = list.stale || Freshness.isStale(list.fetchedAt, now, Freshness.INVENTORY_STALE_AFTER_MS),
                    devicesFetchedAt = list.fetchedAt,
                    devicesErrorKey = null,
                )
            }
        } catch (e: ApiException) {
            if (loadToken != inventoryLoadToken || !_state.value.authenticated) return
            if (e.status == 401 || e.status == 403 || e.code == "restore_quarantined") {
                return handleInventoryFailure(e)
            }
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ ->
                _state.update { it.copy(devicesErrorKey = key, devicesStale = true) }
            }
        }
    }

    private suspend fun loadInventory(withDevices: Boolean = false) {
        if (!_state.value.authenticated) return
        // The display list must not hold up a signed grant change. Both reads
        // share a generation, so a denial or logout also invalidates its peer.
        val loadToken = ++inventoryLoadToken
        _state.update { it.copy(devicesLoading = true) }
        try {
            coroutineScope {
                if (withDevices) launch { loadDevices(loadToken) }
                loadSignedInventory(loadToken)
            }
        } finally {
            if (loadToken == inventoryLoadToken) _state.update { it.copy(devicesLoading = false) }
        }
    }

    private suspend fun loadSignedInventory(loadToken: Long) {
        try {
            if (loadToken != inventoryLoadToken || !_state.value.authenticated || _state.value.restoreQuarantined) return
            val record = container.record ?: return
            if (record.profilesPurged || record.revokedOrDisabled) return
            val raw = container.api.getInventoryRaw()
            if (loadToken != inventoryLoadToken || !_state.value.authenticated) return
            val now = clock()
            val prior = _state.value.inventory.takeIf { it.subjectDeviceId == record.deviceId } ?: initialTrustState(record)
            when (val result = InventoryTrust.evaluate(raw.body, prior, record.deviceId, now, AndroidEd25519)) {
                is InventoryVerification.Verified -> applyVerifiedInventory(result.newState, now)
                is InventoryVerification.Rejected -> rejectInventory(verificationFailureKey(result.code, "errors.trustAnchorMismatch"))
            }
        } catch (e: ApiException) {
            if (loadToken == inventoryLoadToken && _state.value.authenticated) {
                handleInventoryFailure(e)
            }
        }
    }

    internal fun handleInventoryFailure(e: ApiException) {
        dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ ->
            val transient = when (e.status) {
                408, 429, in 500..599 -> true
                null -> e.transport == TransportError.NETWORK || e.transport == TransportError.TIMEOUT
                else -> false
            }
            if (e.code == "restore_quarantined") rejectInventory("errors.restoreQuarantined", quarantined = true)
            else if (!transient || _state.value.inventory.expires?.isAfter(clock()) == false) rejectInventory(key)
            else {
                enforceSessionDeadlinesNow()
                _state.update { it.copy(inventoryErrorKey = key) }
            }
        }
    }

    private fun rejectInventory(key: String, quarantined: Boolean = false) {
        inventoryLoadToken++
        _state.update { s ->
            s.copy(
                restoreQuarantined = s.restoreQuarantined || quarantined,
                devicesLoading = false,
                inventory = s.inventory.copy(targets = emptyMap()),
                inventoryErrorKey = key,
                inventoryVerifiedAt = null,
                remoteTargets = emptyList(),
                remoteNoticeKey = key,
                remote = RemoteSessionState(stage = RemoteStage.IDLE, nativeAvailable = container.remoteEngine.isAvailable()),
                files = FilesUiState(),
            )
        }
        closeRemoteInternal()
        clearFilesAndTransfers()
    }

    /**
     * Applies a verified inventory snapshot to live UI/session state and updates active session
     * hard expiry deadlines using shorten-only semantics (never extending an active session).
     */
    internal fun applyVerifiedInventory(newState: InventoryTrustState, now: Instant = clock()) {
        val targets = newState.targets.values.map(RemoteSessionRefresh::bindingOf)
        // Only authoritative snapshots can revoke a saved password. Network failures never do.
        if (desktopPasswords != null && (_state.value.remoteTargets != targets ||
            _state.value.inventoryVerifiedAt == null || _state.value.inventory.revokedTargetIds != newState.revokedTargetIds)
        ) {
            updatePasswords { retain(targets.filter { it.grant.canViewRemote && it.targetId !in newState.revokedTargetIds }) }
        }
        var closeRemote = false
        var resetFiles = false
        var activeRemoteTargetId: String? = null
        var activeRemoteLive = false
        var activeFilesTargetId: String? = null
        _state.update { s ->
            val decision = RemoteSessionRefresh.decide(
                s.inventory, newState, s.remote.targetId, s.remote.stage,
            )
            val remote = RemoteSessionRefresh.apply(s.remote, decision)
            closeRemote = decision.action == RemoteRefreshAction.END
            activeRemoteTargetId = remote.targetId
            activeRemoteLive = !closeRemote && remote.targetId != null &&
                remote.stage in setOf(RemoteStage.CONNECTING, RemoteStage.WAITING_DESKTOP, RemoteStage.CONNECTED, RemoteStage.RECONNECTING)
            val selected = s.files.targetId
            val nextFiles = targets.firstOrNull { it.targetId == selected }
            resetFiles = selected != null && PermissionPolicy.relevantChange(
                s.remoteTargets.firstOrNull { it.targetId == selected }, nextFiles,
            )
            activeFilesTargetId = if (resetFiles) null else selected
            s.copy(
                inventory = newState,
                inventoryErrorKey = null,
                inventoryVerifiedAt = now,
                remoteTargets = targets,
                remote = remote,
                remoteNoticeKey = if (decision.action == RemoteRefreshAction.END) "remote.error.grantChanged" else s.remoteNoticeKey,
                files = if (resetFiles) FilesUiState(noticeKey = "remote.error.grantChanged")
                    else s.files.copy(readOnly = nextFiles?.grant?.canWriteFiles != true),
            )
        }
        if (closeRemote) {
            closeRemoteInternal()
        } else if (activeRemoteLive && activeRemoteTargetId != null) {
            val candidate = computeSessionDeadline(newState, activeRemoteTargetId!!)
            tightenRemoteDeadline(candidate, now)
        }
        if (resetFiles) {
            clearFilesAndTransfers()
        } else if (activeFilesTargetId != null && hasLiveFilesSession()) {
            val candidate = computeSessionDeadline(newState, activeFilesTargetId!!)
            tightenFilesDeadline(candidate, now)
        }
    }

    suspend fun loadAccess() {
        val scope = deviceWriteScope ?: return
        _state.update { it.copy(accessLoading = true) }
        try {
            val matrix = container.api.getAccess()
            if (!deviceWriteScopeCurrent(scope)) return
            _state.update { s ->
                s.copy(
                    access = matrix,
                    accessLoading = false,
                    accessErrorKey = null,
                    grantDrafts = mergeDrafts(matrix, s.grantDrafts),
                )
            }
        } catch (e: ApiException) {
            if (!deviceWriteScopeCurrent(scope)) return
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(accessLoading = false, accessErrorKey = key) } }
        }
    }

    suspend fun loadSecurity() {
        if (!_state.value.authenticated) return
        val scope = deviceWriteScope
        _state.update { it.copy(securityLoading = true, securityErrorKey = null) }
        try {
            val sessions = container.api.getSessions()
            if (!deviceWriteScopeCurrent(scope)) return
            val local = container.secretStore.pairingKeys()
            val trusted = container.api.getTrustedDevices()
            if (!deviceWriteScopeCurrent(scope)) return
            // An older GET must never retire a key from a newer pairing.
            if (local != container.secretStore.pairingKeys()) {
                _state.update { it.copy(securityLoading = false) }
                return
            }
            if (_state.value.deviceActionBusy == null) reconcilePairing(local, trusted)
            _state.update { it.copy(sessions = sessions, trustedDevices = trusted, securityLoading = false) }
        } catch (e: ApiException) {
            if (!deviceWriteScopeCurrent(scope)) return
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(securityLoading = false, securityErrorKey = key) } }
        } catch (_: StorageUnavailableException) {
            _state.update { it.copy(securityLoading = false, securityErrorKey = "errors.storageUnavailable") }
        }
        val record = container.record
        if (record != null) {
            try {
                val info = container.api.getInstanceInfo(record.portalOrigin)
                _state.update { it.copy(instanceInfo = info, instanceInfoErrorKey = null) }
            } catch (e: ApiException) {
                _state.update { it.copy(instanceInfoErrorKey = ErrorCatalog.keyFor(e.code)) }
            }
        }
    }

    // ------------------------------------------------------------------ devices

    fun createDevice(name: String, kind: DeviceKind, displayTitle: String) {
        val trimmed = name.trim()
        if (trimmed.isEmpty() || _state.value.deviceActionBusy != null) return
        val title = displayTitle.trim().ifEmpty { null }
        val fields = buildMap {
            put("name", trimmed)
            put("kind", kind.wire)
            put("platform", "android")
            if (title != null) put("display.title", title)
        }
        val intent = deviceWriteLedger.intent(
            deviceWriteScope,
            DeviceWriteIntentId(operation = "create", fields = fields),
        ) { key -> container.api.createDevice(trimmed, kind.wire, "android", title, key) } ?: return
        createDeviceAttempt(intent)
    }

    private fun createDeviceAttempt(intent: DeviceIntent<JsonObject>) {
        if (!intent.isActive() || _state.value.deviceActionBusy != null) return
        val scope = deviceWriteScope
        val busyTag = "create"
        _state.update { it.copy(deviceActionBusy = busyTag) }
        viewModelScope.launch {
            var accepted = false
            try {
                intent.submit()
                if (!intent.complete()) {
                    clearDeviceActionBusy(scope, busyTag, clearConfirm = false)
                    return@launch
                }
                accepted = true
                _state.update { s ->
                    s.copy(
                        deviceActionBusy = null,
                        actionNotice = ActionNotice.Message("devices.notice.created"),
                        createDeviceDoneNonce = s.createDeviceDoneNonce + 1,
                    )
                }
                if (!deviceWriteScopeCurrent(scope)) return@launch
                loadDevicesAndInventory()
            } catch (e: ApiException) {
                if (!intent.fail(e)) {
                    clearDeviceActionBusy(scope, busyTag, clearConfirm = false)
                    return@launch
                }
                _state.update { it.copy(deviceActionBusy = null) }
                dispatchApiError(
                    e = e,
                    endpoint = AuthEndpoint.ADMIN_API,
                    labelKey = "devices.action.create",
                    retry = intent.afterStepUp(::createDeviceAttempt),
                ) { key, _ -> _state.update { it.copy(actionNotice = ActionNotice.Message(key)) } }
                if (DeviceWriteRetry.refreshAfterFailure(e) && deviceWriteScopeCurrent(scope)) {
                    loadDevicesAndInventory()
                }
            } catch (_: DeviceIntentCancelledException) {
                clearDeviceActionBusy(scope, busyTag, clearConfirm = false)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!accepted) intent.fail(null)
                clearDeviceActionBusy(scope, busyTag, clearConfirm = false)
                if (!accepted && deviceWriteScopeCurrent(scope)) {
                    _state.update { it.copy(actionNotice = ActionNotice.Message("errors.generic")) }
                }
            }
        }
    }

    fun requestDeviceAction(device: Device, action: DeviceAction) {
        when (action) {
            DeviceAction.REVOKE -> _state.update {
                it.copy(
                    confirm = ConfirmDialogState(
                        action = ConfirmAction.RevokeDevice(device.id, device.name),
                        titleKey = "devices.confirm.revoke.title",
                        bodyKey = "devices.confirm.revoke.body",
                        confirmKey = "devices.action.revoke",
                        destructive = true,
                        typedLabelKey = "devices.confirm.revoke.typed",
                        requiredText = device.name,
                    ),
                )
            }
            DeviceAction.DISABLE -> _state.update {
                it.copy(
                    confirm = ConfirmDialogState(
                        action = ConfirmAction.DisableDevice(device.id),
                        titleKey = "devices.confirm.disable.title",
                        bodyKey = "devices.confirm.disable.body",
                        confirmKey = "devices.action.disable",
                        destructive = true,
                    ),
                )
            }
            DeviceAction.RESET_ENROLLMENT -> _state.update {
                it.copy(
                    confirm = ConfirmDialogState(
                        action = ConfirmAction.ResetEnrollment(device.id, device.displayName),
                        titleKey = "devices.confirm.reset.title",
                        bodyKey = "devices.confirm.reset.body",
                        confirmKey = "devices.action.reset_enrollment",
                        destructive = true,
                    ),
                )
            }
            DeviceAction.ROTATE_TOKEN -> _state.update {
                it.copy(
                    confirm = ConfirmDialogState(
                        action = ConfirmAction.RotateToken(device.id),
                        titleKey = "devices.confirm.rotate_token.title",
                        bodyKey = "devices.confirm.rotate_token.body",
                        confirmKey = "devices.action.rotate_token",
                        destructive = false,
                    ),
                )
            }
            else -> performDeviceAction(device.id, action, emptyMap())
        }
    }

    fun renameDevice(deviceId: String, newTitle: String) {
        val title = newTitle.trim()
        if (title.isEmpty() || title.length > 48) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("devices.notice.renameInvalid")) }
            return
        }
        performDeviceAction(deviceId, DeviceAction.RENAME, mapOf("display_title" to title))
    }

    private fun performDeviceAction(deviceId: String, action: DeviceAction, extra: Map<String, String>) {
        if (_state.value.deviceActionBusy != null) return
        val fields = extra.toMap()
        val intent = deviceWriteLedger.intent(
            deviceWriteScope,
            DeviceWriteIntentId(operation = "action", target = deviceId, action = action, fields = fields),
        ) { key -> container.api.deviceAction(deviceId, action, fields, key) } ?: return
        performDeviceAttempt(deviceId, action, intent)
    }

    private fun performDeviceAttempt(deviceId: String, action: DeviceAction, intent: DeviceIntent<DeviceActionOutcome>) {
        if (!intent.isActive() || _state.value.deviceActionBusy != null) return
        val scope = deviceWriteScope
        val busyTag = "${deviceId}:${action.wire}"
        _state.update { it.copy(deviceActionBusy = busyTag, confirm = null) }
        viewModelScope.launch {
            var accepted = false
            try {
                val outcome = intent.submit()
                if (!intent.complete()) {
                    clearDeviceActionBusy(scope, busyTag, clearConfirm = true)
                    return@launch
                }
                accepted = true
                handleDeviceActionSuccess(deviceId, action, outcome, scope)
            } catch (e: ApiException) {
                if (!intent.fail(e)) {
                    clearDeviceActionBusy(scope, busyTag, clearConfirm = true)
                    return@launch
                }
                val problem = e.problem
                if (action == DeviceAction.ENABLE && problem?.code == "device_state_invalid") {
                    val kind = _state.value.devices.firstOrNull { it.id == deviceId }?.kind ?: DeviceKind.CLIENT
                    val recovery = EnableRecovery.fromProblem(problem.code, problem.recovery, kind)
                    _state.update { it.copy(deviceActionBusy = null) }
                    if (recovery.resetEnrollmentRequired) {
                        val name = _state.value.devices.firstOrNull { it.id == deviceId }?.displayName ?: deviceId
                        _state.update { it.copy(actionNotice = ActionNotice.EnableRecovery(deviceId, name)) }
                        if (deviceWriteScopeCurrent(scope)) loadDevicesAndInventory()
                    } else {
                        _state.update { it.copy(actionNotice = ActionNotice.Message(ErrorCatalog.keyFor(problem.code))) }
                    }
                    return@launch
                }
                _state.update { it.copy(deviceActionBusy = null, confirm = null) }
                dispatchApiError(
                    e = e,
                    endpoint = AuthEndpoint.ADMIN_API,
                    labelKey = "devices.action.${action.wire.replace('-', '_')}",
                    retry = intent.afterStepUp { performDeviceAttempt(deviceId, action, it) },
                ) { key, _ -> _state.update { it.copy(actionNotice = ActionNotice.Message(key)) } }
                if (DeviceWriteRetry.refreshAfterFailure(e) && deviceWriteScopeCurrent(scope)) {
                    loadDevicesAndInventory()
                }
            } catch (_: DeviceIntentCancelledException) {
                clearDeviceActionBusy(scope, busyTag, clearConfirm = true)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (!accepted) intent.fail(null)
                clearDeviceActionBusy(scope, busyTag, clearConfirm = true)
                if (!accepted && deviceWriteScopeCurrent(scope)) {
                    _state.update { it.copy(actionNotice = ActionNotice.Message("errors.generic")) }
                }
            }
        }
    }

    private suspend fun handleDeviceActionSuccess(
        deviceId: String,
        action: DeviceAction,
        outcome: DeviceActionOutcome,
        scope: DeviceWriteScope?,
    ) {
        if (!deviceWriteScopeCurrent(scope)) return
        if (action == DeviceAction.REVOKE) {
            if (deviceId == _state.value.record?.deviceId) clearDesktopPasswords() else clearDesktopPasswords(deviceId)
        }
        val device = outcome.device ?: _state.value.devices.firstOrNull { it.id == deviceId }
        val name = device?.displayName ?: deviceId
        _state.update { it.copy(deviceActionBusy = null) }
        when (val hint = DeviceActionPolicy.postActionHint(action, outcome)) {
            PostActionHint.SecretOmitted -> _state.update {
                it.copy(actionNotice = ActionNotice.Message("devices.notice.bundleSecretOmitted"))
            }
            is test.ownmesh.app.domain.PostActionHint.ShowEnrollBundle -> _state.update {
                it.copy(actionNotice = ActionNotice.BundleLocator(deviceId, name, BundlePurpose.ENROLL, hint.locator, outcome.bundle?.fingerprint, outcome.bundle?.expires))
            }
            is test.ownmesh.app.domain.PostActionHint.ShowReauthBundle -> _state.update {
                it.copy(
                    actionNotice = if (hint.locator != null) {
                        ActionNotice.BundleLocator(deviceId, name, BundlePurpose.REAUTH, hint.locator, outcome.bundle?.fingerprint, outcome.bundle?.expires)
                    } else {
                        ActionNotice.Message("devices.notice.bundleSecretOmitted")
                    },
                )
            }
            is test.ownmesh.app.domain.PostActionHint.CredentialMetadataOnly -> _state.update {
                it.copy(actionNotice = ActionNotice.CredentialRotated(hint.credentialEpoch, hint.subscriptionRev))
            }
            test.ownmesh.app.domain.PostActionHint.ImportReauthBundle -> _state.update {
                it.copy(actionNotice = ActionNotice.Message("devices.notice.importReauth"))
            }
            test.ownmesh.app.domain.PostActionHint.EnrollFromPending -> {
                _state.update { it.copy(actionNotice = ActionNotice.Message("devices.notice.resetDone")) }
                // reset-enrollment returns metadata only; the client then calls enroll from pending
                // (Fresh again; step-up is usually still fresh and server-verified).
                loadDevicesAndInventory()
                if (!deviceWriteScopeCurrent(scope)) return
                performDeviceAction(deviceId, DeviceAction.ENROLL, emptyMap())
                return
            }
            is test.ownmesh.app.domain.PostActionHint.Plain -> when (action) {
                DeviceAction.RENAME -> _state.update { it.copy(actionNotice = ActionNotice.Message("devices.notice.renamed")) }
                DeviceAction.RECHECK -> _state.update { it.copy(actionNotice = ActionNotice.Message("devices.notice.rechecked")) }
                DeviceAction.ROTATE_CREDENTIAL -> _state.update { it.copy(actionNotice = ActionNotice.CredentialRotated(outcome.credential?.credentialEpoch, outcome.credential?.subscriptionRev)) }
                else -> Unit
            }
        }
        if (!deviceWriteScopeCurrent(scope)) return
        loadDevicesAndInventory()
    }

    fun startResetEnrollmentFromNotice() {
        val notice = _state.value.actionNotice as? ActionNotice.EnableRecovery ?: return
        _state.update {
            it.copy(
                actionNotice = null,
                confirm = ConfirmDialogState(
                    action = ConfirmAction.ResetEnrollment(notice.deviceId, notice.deviceName),
                    titleKey = "devices.confirm.reset.title",
                    bodyKey = "devices.confirm.reset.body",
                    confirmKey = "devices.action.reset_enrollment",
                    destructive = true,
                ),
            )
        }
    }

    // ------------------------------------------------------------------ confirm dialog

    fun onConfirmTyped(text: String) { _state.update { s -> s.copy(confirm = s.confirm?.copy(typed = text)) } }

    fun dismissConfirm() {
        if (_state.value.deviceActionBusy != null) return
        _state.update { it.copy(confirm = null) }
    }

    fun executeConfirm() {
        val confirm = _state.value.confirm ?: return
        if (!confirm.typedMatches) return
        when (val action = confirm.action) {
            is ConfirmAction.RevokeDevice -> performDeviceAction(action.deviceId, DeviceAction.REVOKE, mapOf("confirmation" to confirm.typed.trim()))
            is ConfirmAction.DisableDevice -> performDeviceAction(action.deviceId, DeviceAction.DISABLE, emptyMap())
            is ConfirmAction.ResetEnrollment -> performDeviceAction(action.deviceId, DeviceAction.RESET_ENROLLMENT, emptyMap())
            is ConfirmAction.RotateToken -> performDeviceAction(action.deviceId, DeviceAction.ROTATE_TOKEN, emptyMap())
            is ConfirmAction.RevokeSession -> revokeSession(action.sessionId)
            is ConfirmAction.RevokeTrustedDevice -> revokeTrustedDevice(action.keyId)
            ConfirmAction.Logout -> performLogout()
            ConfirmAction.ForgetLocal -> performForgetLocal()
        }
    }

    // ------------------------------------------------------------------ permissions / access drafts

    private fun draftKey(sourceId: String, targetId: String): String = "$sourceId->$targetId"

    private fun mergeDrafts(matrix: AccessMatrix, existing: Map<String, GrantDraft>): Map<String, GrantDraft> {
        val base = HashMap<String, GrantDraft>()
        for (rule in matrix.rules) {
            val sid = rule.sourceId ?: matrix.sources.firstOrNull { it.name == rule.source || it.id == rule.source }?.id ?: rule.source
            val tid = rule.targetId ?: matrix.targets.firstOrNull { it.name == rule.target || it.id == rule.target }?.id ?: rule.target
            val key = draftKey(sid, tid)
            val grant = rule.grant.normalized()
            // Keep the acknowledgement only while the server confirms this exact grant.
            val saved = existing[key]?.let { it.savedOnce && it.grant == grant } == true
            base[key] = GrantDraft(sid, tid, grant, savedOnce = saved)
        }
        // Preserve unsaved drafts (e.g. after a failed save or step-up prompt) across refresh.
        for ((k, d) in existing) if (d.dirty) base[k] = d
        return base
    }

    fun selectSource(partyId: String) {
        _state.update { s ->
            s.copy(
                selectedSourceId = partyId,
                selectedTargetId = s.selectedTargetId?.takeIf { it != partyId },
                accessMessageKey = null,
            )
        }
    }

    fun selectTarget(partyId: String) {
        _state.update { s -> if (s.selectedSourceId == partyId) s else s.copy(selectedTargetId = partyId, accessMessageKey = null) }
    }

    fun currentDraft(state: AppUiState = _state.value): GrantDraft? {
        val src = state.selectedSourceId ?: return null
        val tgt = state.selectedTargetId ?: return null
        return state.grantDrafts[draftKey(src, tgt)] ?: GrantDraft(src, tgt, AccessGrant.DENY_ALL)
    }

    private fun editDraft(transform: (AccessGrant) -> AccessGrant) {
        _state.update { s ->
            val src = s.selectedSourceId ?: return@update s
            val tgt = s.selectedTargetId ?: return@update s
            if (src == tgt) return@update s
            val key = draftKey(src, tgt)
            val current = s.grantDrafts[key] ?: GrantDraft(src, tgt, AccessGrant.DENY_ALL)
            val next = current.copy(grant = transform(current.grant).normalized(), dirty = true, errorKey = null)
            s.copy(grantDrafts = s.grantDrafts + (key to next), accessMessageKey = null)
        }
    }

    fun editRemotePermission(remote: test.ownmesh.app.domain.RemoteAccess) = editDraft { PermissionPolicy.editRemote(it, remote) }
    fun editFilesPermission(files: FilesAccess) = editDraft { PermissionPolicy.editFiles(it, files) }
    fun editClipboard(enabled: Boolean) = editDraft { PermissionPolicy.editClipboard(it, enabled) }

    /** Personal-device quick fill (07 §3.4): edits the local draft only; still requires explicit Save + Fresh. */
    fun applyQuickPersonalAccess() = editDraft {
        AccessGrant(test.ownmesh.app.domain.RemoteAccess.CONTROL, FilesAccess.WRITE, clipboard = true)
    }

    fun saveGrant() {
        val s = _state.value
        if (s.accessSaveBusy) return
        val srcId = s.selectedSourceId ?: return
        val tgtId = s.selectedTargetId ?: return
        if (srcId == tgtId) return
        val matrix = s.access ?: return
        val src = matrix.sources.firstOrNull { it.id == srcId } ?: return
        val tgt = matrix.targets.firstOrNull { it.id == tgtId } ?: return
        if (s.restoreQuarantined) {
            _state.update { it.copy(accessMessageKey = "errors.restoreQuarantined") }
            return
        }
        val key = draftKey(srcId, tgtId)
        val draft = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, AccessGrant.DENY_ALL)
        if (!draft.dirty) return
        _state.update {
            it.copy(
                accessSaveBusy = true,
                accessMessageKey = null,
                grantDrafts = it.grantDrafts + (key to draft.copy(saving = true, errorKey = null)),
            )
        }
        persistGrant(srcId, tgtId, key, src.name, tgt.name, PermissionPolicy.forSave(draft.grant))
    }

    private fun persistGrant(srcId: String, tgtId: String, key: String, sourceRef: String, targetRef: String, grant: AccessGrant) {
        viewModelScope.launch {
            try {
                container.api.putAccessRule(sourceRef, targetRef, grant)
                _state.update { s ->
                    val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
                    s.copy(
                        accessSaveBusy = false,
                        grantDrafts = s.grantDrafts + (key to current.copy(grant = grant.normalized(), dirty = false, saving = false, savedOnce = true, errorKey = null)),
                    )
                }
                loadAccess()
                loadInventory()
            } catch (e: ApiException) {
                _state.update { s ->
                    val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
                    s.copy(accessSaveBusy = false, grantDrafts = s.grantDrafts + (key to current.copy(saving = false)))
                }
                dispatchApiError(
                    e = e,
                    endpoint = AuthEndpoint.ADMIN_API,
                    labelKey = "permissions.save",
                    retry = { persistGrantOnceAfterStepUp(srcId, tgtId, key, sourceRef, targetRef, grant) },
                ) { errKey, _ ->
                    _state.update { s ->
                        val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
                        s.copy(grantDrafts = s.grantDrafts + (key to current.copy(saving = false, errorKey = errKey)))
                    }
                }
            }
        }
    }

    /** Retry after step-up: the saved draft stays dirty until the server confirms. */
    private fun persistGrantOnceAfterStepUp(srcId: String, tgtId: String, key: String, sourceRef: String, targetRef: String, grant: AccessGrant) {
        _state.update { s ->
            val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
            s.copy(accessSaveBusy = true, grantDrafts = s.grantDrafts + (key to current.copy(saving = true)))
        }
        viewModelScope.launch {
            try {
                container.api.putAccessRule(sourceRef, targetRef, grant)
                _state.update { s ->
                    val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
                    s.copy(
                        accessSaveBusy = false,
                        grantDrafts = s.grantDrafts + (key to current.copy(grant = grant.normalized(), dirty = false, saving = false, savedOnce = true, errorKey = null)),
                    )
                }
                loadAccess()
                loadInventory()
            } catch (e: ApiException) {
                _state.update { s ->
                    val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
                    s.copy(accessSaveBusy = false, grantDrafts = s.grantDrafts + (key to current.copy(saving = false)))
                }
                dispatchApiError(e, AuthEndpoint.ADMIN_API, "permissions.save", retry = null) { errKey, _ ->
                    _state.update { s ->
                        val current = s.grantDrafts[key] ?: GrantDraft(srcId, tgtId, grant)
                        s.copy(grantDrafts = s.grantDrafts + (key to current.copy(errorKey = errKey, dirty = true)))
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ security: sessions & trusted devices

    fun requestRevokeSession(sessionId: String?) {
        _state.update {
            it.copy(
                confirm = ConfirmDialogState(
                    action = ConfirmAction.RevokeSession(sessionId),
                    titleKey = "security.confirm.revoke_session.title",
                    bodyKey = "security.confirm.revoke_session.body",
                    confirmKey = "security.revokeSession",
                    destructive = true,
                ),
            )
        }
    }

    private fun revokeSession(sessionId: String?) {
        viewModelScope.launch {
            try {
                if (sessionId == null) container.api.logout() else container.api.revokeSession(sessionId)
                _state.update { it.copy(confirm = null, securityErrorKey = null) }
                if (sessionId == null || sessionId == _state.value.session?.sessionId) {
                    expireSession()
                    clearDesktopPasswords()
                } else loadSecurity()
            } catch (e: ApiException) {
                _state.update { it.copy(confirm = null) }
                dispatchApiError(e, AuthEndpoint.ADMIN_API, "security.revokeSession", retry = { revokeSession(sessionId) }) { key, _ ->
                    _state.update { it.copy(securityErrorKey = key) }
                }
            }
        }
    }

    fun requestRevokeTrustedDevice(keyId: String) {
        if (_state.value.deviceActionBusy != null) return
        val kind = _state.value.trustedDevices?.keys?.singleOrNull { it.id == keyId }?.kind
        val prompt = when (kind) {
            "admin_login" -> "security.confirm.revoke_login"
            "ssh_access" -> "security.confirm.revoke_access"
            else -> "security.confirm.revoke_device"
        }
        _state.update {
            it.copy(
                confirm = ConfirmDialogState(
                    action = ConfirmAction.RevokeTrustedDevice(keyId),
                    titleKey = "$prompt.title",
                    bodyKey = "$prompt.body",
                    confirmKey = "security.revokeTrustedDevice",
                    destructive = true,
                ),
            )
        }
    }

    private fun revokeTrustedDevice(keyId: String, retryScope: DeviceWriteScope? = null) {
        val scope = retryScope ?: deviceWriteScope ?: return
        if (!deviceWriteScopeCurrent(scope) || _state.value.deviceActionBusy != null || _state.value.restoreQuarantined) return
        val removed = _state.value.trustedDevices?.keys?.singleOrNull { it.id == keyId } ?: return
        _state.update { it.copy(deviceActionBusy = "revoke-key") }
        viewModelScope.launch {
            try {
                container.api.revokeTrustedDevice(keyId)
                if (!deviceWriteScopeCurrent(scope)) return@launch
                val device = container.record?.deviceId
                if (device != null && device == _state.value.session?.deviceId) {
                    val local = container.secretStore.pairingKeys()
                    val kept = local.afterDeletion(device, removed)
                    if (kept != local) retainLocalKeys(local, kept)
                }
                _state.update { it.copy(confirm = null, securityErrorKey = null) }
            } catch (e: ApiException) {
                if (!deviceWriteScopeCurrent(scope)) return@launch
                _state.update { it.copy(confirm = null) }
                val retry: (suspend () -> Unit)? = if (retryScope == null) {
                    { revokeTrustedDevice(keyId, scope) }
                } else null
                dispatchApiError(e, AuthEndpoint.ADMIN_API, "security.revokeTrustedDevice", retry) { key, _ ->
                    _state.update { it.copy(securityErrorKey = key) }
                }
                return@launch
            } catch (_: StorageUnavailableException) {
                _state.update { it.copy(confirm = null, securityErrorKey = "errors.storageUnavailable") }
                return@launch
            } finally {
                clearDeviceActionBusy(scope, "revoke-key", clearConfirm = true)
            }
            loadSecurity()
        }
    }

    private fun reconcilePairing(local: PairingKeys, trusted: TrustedDevicesInfo): PairingKeys? {
        val device = container.record?.takeUnless { it.revokedOrDisabled || it.profilesPurged }?.deviceId ?: return null
        if (_state.value.session?.deviceId != device || _state.value.restoreQuarantined) return null
        val kept = local.retained(device, trusted)
        if (kept == null) {
            _state.update { it.copy(pairedLogin = null, pairedAccess = null, securityErrorKey = "errors.pairingUnknown") }
            return null
        }
        retainLocalKeys(local, kept)
        return kept
    }

    private fun retainLocalKeys(local: PairingKeys, kept: PairingKeys) {
        _state.update { it.copy(pairedLogin = kept.login != null, pairedAccess = kept.ssh != null) }
        // Remove the stored ID only after successful deletion, so a storage failure is recoverable.
        if (local.login != kept.login) {
            container.pairingSigner.deleteKey()
            container.secretStore.remove(KEY_ADMIN_KEY_ID)
        }
        if (local.ssh != kept.ssh) {
            endRemote("remote.error.grantChanged")
            clearFilesAndTransfers()
            _state.update { it.copy(files = FilesUiState(noticeKey = "remote.error.grantChanged")) }
            clearDesktopPasswords()
            container.sshKeySigner.deleteKey()
            container.secretStore.remove(KEY_SSH_KEY_ID)
        }
    }

    // ------------------------------------------------------------------ trusted device key (pairing)

    fun signInWithDeviceKey() {
        val record = container.record
        if (record == null) {
            _state.update { it.copy(login = it.login.copy(errorKey = "errors.deviceKeyUnavailable", failureNonce = it.login.failureNonce + 1)) }
            return
        }
        if (_state.value.login.busy) return
        _state.update { it.copy(login = it.login.copy(busy = true, errorKey = null, retryAfterSeconds = null)) }
        viewModelScope.launch {
            try {
                val challenge = requestPairingChallenge("login", login = true)
                val expected = AndroidKeystoreSigner.loginMessage(record.origin.trimEnd('/'), record.deviceId, challenge.first)
                if (challenge.second != expected) throw ApiException(transport = TransportError.INVALID_RESPONSE)
                val publicKey = Base64Url.encodeNoPad(container.pairingSigner.publicKeyUncompressed(create = false))
                val signature = Base64Url.encodeNoPad(container.pairingSigner.signP1363(challenge.second.toByteArray(Charsets.UTF_8)))
                val body = buildJsonObject {
                    put("purpose", "login")
                    put("nonce", challenge.first)
                    put("public", publicKey)
                    put("signature", signature)
                }
                completeDeviceLogin(body)
            } catch (e: ApiException) {
                val (outcome, retryAfter) = classify(e, AuthEndpoint.PAIRING_LOGIN)
                _state.update {
                    it.copy(
                        login = it.login.copy(
                            busy = false,
                            errorKey = when {
                                e.code == "invalid_credentials" -> "errors.deviceKeyUnavailable"
                                e.transport == null && e.problem == null -> "errors.networkUnreachable"
                                else -> inlineKey(outcome, e)
                            },
                            retryAfterSeconds = retryAfter,
                            failureNonce = it.login.failureNonce + 1,
                        ),
                    )
                }
            } catch (e: StorageUnavailableException) {
                _state.update { it.copy(login = it.login.copy(busy = false, errorKey = "errors.storageUnavailable", failureNonce = it.login.failureNonce + 1)) }
            } catch (e: Exception) {
                _state.update { it.copy(login = it.login.copy(busy = false, errorKey = "errors.deviceKeyUnavailable", failureNonce = it.login.failureNonce + 1)) }
            }
        }
    }

    internal suspend fun completeDeviceLogin(proof: JsonObject) {
        container.api.request("POST", "/pairing", body = proof, login = true, endpoint = AuthEndpoint.PAIRING_LOGIN)
        val dto = container.api.getSession()
        if (dto.authenticated) onLoggedIn(dto) else _state.update {
            it.copy(login = LoginUi(errorKey = "errors.sessionInvalid", failureNonce = it.login.failureNonce + 1))
        }
    }

    private suspend fun requestPairingChallenge(purpose: String, login: Boolean, sshPublic: String? = null): Pair<String, String> {
        val body = buildPairingChallengeBody(purpose, sshPublic)
        val raw = container.api.request("POST", "/pairing/challenge", body = body, login = login, endpoint = if (login) AuthEndpoint.PAIRING_LOGIN else AuthEndpoint.ADMIN_API)
        val obj = runCatching { ApiJson.json.parseToJsonElement(raw.body) as? JsonObject }.getOrNull()
            ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val nonce = obj.str("nonce") ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val message = obj.str("message") ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        return nonce to message
    }

    /** Only this explicit action may create a key. A Fresh retry may not expand its purpose. */
    fun registerDeviceKey() {
        val scope = deviceWriteScope ?: return
        viewModelScope.launch { registerDeviceKeyAttempt(scope) }
    }

    private suspend fun registerDeviceKeyAttempt(scope: DeviceWriteScope, expectedKeys: PairingKeys? = null) {
        val record = container.record ?: return
        fun current() = deviceWriteScopeCurrent(scope) && container.record?.let { record.sameEnrollment(it) } == true &&
            _state.value.session?.deviceId == record.deviceId && !_state.value.restoreQuarantined
        fun notice(key: String) = _state.update { it.copy(actionNotice = ActionNotice.Message(key)) }
        if (_state.value.deviceActionBusy != null || !deviceWriteScopeCurrent(scope)) return
        if (!current()) return notice("errors.pairingUnknown")
        _state.update { it.copy(deviceActionBusy = "pair") }
        var plan: PairingKeys? = null
        var sentRegistration = false
        try {
            val trusted = container.api.getTrustedDevices()
            if (!current()) return
            _state.update { it.copy(trustedDevices = trusted, securityErrorKey = null) }
            val kept = reconcilePairing(container.secretStore.pairingKeys(), trusted)
                ?: return notice("errors.pairingUnknown")
            if (expectedKeys != null && kept != expectedKeys) return notice("errors.pairingUnknown")
            plan = kept
            val publicKey = Base64Url.encodeNoPad(container.pairingSigner.publicKeyUncompressed(create = kept.login == null))
            val sshPoint = if (kept.ssh == null) container.sshKeySigner.publicKeySec1()
                else container.sshKeySigner.existingPublicKeySec1()
            val sshPublic = Base64Url.encodeNoPad(sshPoint).takeIf { kept.ssh == null }
            if (kept.complete) return notice("security.notice.deviceKeyRegistered")
            if (sshPublic == publicKey) return notice("errors.deviceKeyUnavailable")
            val challenge = requestPairingChallenge("register", login = false, sshPublic = sshPublic)
            if (!current()) return
            val expected = AndroidKeystoreSigner.registerMessage(record.origin.trimEnd('/'), record.deviceId, challenge.first, sshPublic)
            if (challenge.second != expected) throw ApiException(transport = TransportError.INVALID_RESPONSE)
            val signature = Base64Url.encodeNoPad(container.pairingSigner.signP1363(challenge.second.toByteArray(Charsets.UTF_8)))
            val body = buildPairingRegisterBody(challenge.first, publicKey, signature, sshPublic, record.deviceName)
            sentRegistration = true
            val raw = container.api.request("POST", "/pairing", body = body, endpoint = AuthEndpoint.ADMIN_API)
            if (!current()) return
            val reply = runCatching { ApiJson.json.parseToJsonElement(raw.body) as? JsonObject }.getOrNull()
            val registered = reply?.let { kept.registered(it) } ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
            if (kept.login == null) container.secretStore.putString(KEY_ADMIN_KEY_ID, checkNotNull(registered.login))
            if (kept.ssh == null) container.secretStore.putString(KEY_SSH_KEY_ID, checkNotNull(registered.ssh))
            _state.update { it.copy(pairedLogin = true, pairedAccess = true) }
            notice("security.notice.deviceKeyRegistered")
            container.preferences.setTrustedDeviceEnabled(true)
        } catch (e: ApiException) {
            if (!current()) return
            if (e.status == 409) return notice("errors.pairingConflict")
            if (sentRegistration && (e.transport != null || e.status == 408 || (e.status ?: 0) >= 500)) {
                return notice("errors.pairingUncertain")
            }
            val retry: (suspend () -> Unit)? = if (expectedKeys == null && plan != null) {
                { registerDeviceKeyAttempt(scope, plan) }
            } else null
            dispatchApiError(e, AuthEndpoint.ADMIN_API, "security.registerDeviceKey", retry) { key, _ -> notice(key) }
            return
        } catch (e: StorageUnavailableException) {
            notice("errors.storageUnavailable")
            return
        } finally {
            clearDeviceActionBusy(scope, "pair", clearConfirm = false)
        }
        if (current()) loadSecurity()
    }

    // ------------------------------------------------------------------ logout / forget local data

    fun requestLogout() {
        _state.update {
            it.copy(confirm = ConfirmDialogState(ConfirmAction.Logout, "settings.confirm.logout.title", "settings.confirm.logout.body", "settings.signOut", destructive = false))
        }
    }

    fun requestForgetLocal() {
        _state.update {
            it.copy(confirm = ConfirmDialogState(ConfirmAction.ForgetLocal, "settings.confirm.forget.title", "settings.confirm.forget.body", "settings.forgetLocal", destructive = true))
        }
    }

    private fun performLogout() {
        invalidateDeviceWrites()
        viewModelScope.launch {
            runCatching { container.api.logout() }
            clearDesktopPasswords()
            pollJob?.cancel()
            closeRemoteInternal()
            clearFilesAndTransfers()
            container.api.clearSession()
            _state.update { s -> clearedProtectedState(s).copy(confirm = null, sessionNoticeKey = null) }
        }
    }

    private fun performForgetLocal() {
        invalidateDeviceWrites()
        viewModelScope.launch {
            runCatching { container.vpnController.disconnect() }
            clearDesktopPasswords()
            pollJob?.cancel()
            closeRemoteInternal()
            clearFilesAndTransfers()
            val record = container.record
            runCatching { container.api.logout() }
            if (container.record?.revision != record?.revision) return@launch
            container.api.clearSession()
            try {
                container.profileRepository.clear()
            } catch (_: StorageUnavailableException) {
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.storageUnavailable")) }
                return@launch
            }
            container.rawStore.delete("vpn-snapshot.json")
            record?.let { container.tlsPins.unpin(it.origin) }
            runCatching { container.pairingSigner.deleteKey() }
            runCatching { container.sshKeySigner.deleteKey() }
            runCatching { container.secretStore.remove(KEY_ADMIN_KEY_ID) }
            runCatching { container.secretStore.remove(KEY_SSH_KEY_ID) }
            container.record = null
            runCatching { container.preferences.setApiBaseOverride(null) }
            container.apiBaseOverride = null
            _state.update { s ->
                clearedProtectedState(s).copy(
                    confirm = null,
                    record = null,
                    onboarding = OnboardingState(),
                    onboardingForm = null,
                    pendingBundle = null,
                    manualBundleText = "",
                    onboardingErrorKey = null,
                    onboardingErrorDetail = null,
                    sessionNoticeKey = null,
                    apiBaseOverrideDraft = "",
                    actionNotice = ActionNotice.Message("settings.notice.localDataRemoved"),
                )
            }
        }
    }

    // ------------------------------------------------------------------ remote desktop

    /**
     * "远控" from a computer row: open this computer and keep an existing session to the
     * same target instead of reconnecting (rotation, returning from the files surface).
     */
    fun openRemoteFor(targetId: String) {
        markRecentTarget(targetId)
        val remote = _state.value.remote
        // Navigation also runs after rotation. Only the explicit Retry action may
        // start another connection after a failure or a lease/grant cutoff.
        if (remote.targetId == targetId && remote.stage != RemoteStage.IDLE) return
        selectRemoteTarget(targetId)
        if (_state.value.remote.targetId == targetId) connectRemote(targetId)
    }

    /** "文件" from a computer row: browse this computer; an open folder on the same target is kept. */
    fun openFilesFor(targetId: String): Boolean {
        val files = _state.value.files
        if (files.targetId != targetId || (files.entries.isEmpty() && !files.browsing)) selectFilesTarget(targetId)
        if (_state.value.files.targetId != targetId) return false
        markRecentTarget(targetId)
        return true
    }

    private fun markRecentTarget(targetId: String) {
        if (targetId.isBlank() || _state.value.prefs.recentTargetIds.firstOrNull() == targetId) return
        _state.update { s -> s.copy(prefs = s.prefs.copy(recentTargetIds = test.ownmesh.app.data.store.recentOrder(s.prefs.recentTargetIds, targetId))) }
        if (startBackground) viewModelScope.launch { runCatching { container.preferences.markRecentTarget(targetId) } }
    }

    fun dismissRemoteGestureHint() {
        _state.update { s -> s.copy(prefs = s.prefs.copy(remoteGestureHintDismissed = true)) }
        if (startBackground) viewModelScope.launch { runCatching { container.preferences.setRemoteGestureHintDismissed(true) } }
    }

    // ------------------------------------------------------------------ client-side session expiry (shorten-only)

    private fun computeSessionDeadline(inventory: InventoryTrustState, targetId: String): Instant? {
        val invExp = inventory.expires
        val certExp = inventory.targets[targetId]?.certificateNotAfter
        return when {
            invExp != null && certExp != null -> if (invExp.isBefore(certExp)) invExp else certExp
            invExp != null -> invExp
            else -> certExp
        }
    }

    private fun shortenDeadline(current: Instant?, candidate: Instant?): Instant? = when {
        current == null -> candidate
        candidate == null -> current
        candidate.isBefore(current) -> candidate
        else -> current
    }

    private suspend fun awaitSessionDeadline(deadline: Instant) {
        while (true) {
            val now = clock()
            if (!now.isBefore(deadline)) return
            // A positive sub-millisecond remainder truncates to zero. Keep the timer armed
            // until the same precise clock check used by session teardown sees expiry.
            delay(Duration.between(now, deadline).toMillis().coerceIn(1L, 60_000L))
        }
    }

    private fun armRemoteDeadline(deadline: Instant?, token: Long) {
        var expiredImmediately = false
        synchronized(expiryLock) {
            remoteExpiryJob?.cancel()
            remoteExpiryJob = null
            remoteSessionDeadline = deadline
            if (deadline == null) return
            val now = clock()
            if (!now.isBefore(deadline)) {
                expiredImmediately = true
            } else {
                remoteExpiryJob = viewModelScope.launch(expiryDispatcher) {
                    awaitSessionDeadline(deadline)
                    if (isActive && remoteFence.isCurrent(token)) {
                        withContext(Dispatchers.Main.immediate) {
                            if (remoteFence.isCurrent(token)) expireRemoteSession()
                        }
                    }
                }
            }
        }
        if (expiredImmediately) expireRemoteSession()
    }

    private fun tightenRemoteDeadline(candidate: Instant?, now: Instant) {
        val next: Instant?
        val changed: Boolean
        synchronized(expiryLock) {
            val current = remoteSessionDeadline
            next = shortenDeadline(current, candidate)
            changed = next != current
        }
        if (next != null && !now.isBefore(next)) {
            expireRemoteSession()
        } else if (changed && next != null) {
            armRemoteDeadline(next, remoteFence.current)
        }
    }

    private fun expireRemoteSession() {
        val hasSession = remoteHandle != null || _state.value.remote.stage in setOf(
            RemoteStage.CONNECTING, RemoteStage.WAITING_DESKTOP, RemoteStage.CONNECTED, RemoteStage.RECONNECTING,
        )
        if (!hasSession) return
        closeRemoteInternal()
        _state.update { s ->
            s.copy(
                remote = s.remote.copy(
                    stage = RemoteStage.ENDED,
                    ownership = InputOwnership.VIEW_ONLY,
                    error = RemoteError.LEASE_EXPIRED,
                    errorCode = RemoteError.LEASE_EXPIRED.wire,
                    passwordPromptVisible = false,
                    modifiers = ModifierLatch.NONE,
                ),
                remoteNoticeKey = RemoteError.LEASE_EXPIRED.noticeKey,
            )
        }
        val filesExpired = synchronized(expiryLock) {
            val fd = filesSessionDeadline
            fd != null && !clock().isBefore(fd)
        }
        if (filesExpired) expireFilesSession()
    }

    private fun hasLiveFilesSession(): Boolean {
        val handleOpen = synchronized(filesLock) { filesTargetId != null }
        return handleOpen || _state.value.files.queue.any { !it.isTerminal }
    }

    // Either native handle can be replaced without renewing the shared grant.
    internal val activeFilesToken: Long get() = synchronized(filesLock) { filesSessionToken }

    private fun armFilesDeadline(deadline: Instant?, token: Long) {
        var expiredImmediately = false
        synchronized(filesLock) {
            if (filesSessionToken != token) return
            synchronized(expiryLock) {
                filesExpiryJob?.cancel()
                filesExpiryJob = null
                filesSessionDeadline = deadline
                if (deadline == null) return
                val now = clock()
                if (!now.isBefore(deadline)) {
                    expiredImmediately = true
                } else {
                    filesExpiryJob = viewModelScope.launch(expiryDispatcher) {
                        awaitSessionDeadline(deadline)
                        if (isActive && activeFilesToken == token) {
                            withContext(Dispatchers.Main.immediate) {
                                // Recheck token and deadline atomically in closeFilesInternal.
                                expireFilesSession(token)
                            }
                        }
                    }
                }
            }
        }
        if (expiredImmediately) expireFilesSession(token)
    }

    private fun tightenFilesDeadline(candidate: Instant?, now: Instant) {
        val currentToken: Long
        val next: Instant?
        val changed: Boolean
        synchronized(filesLock) {
            currentToken = filesSessionToken
            synchronized(expiryLock) {
                val current = filesSessionDeadline
                next = shortenDeadline(current, candidate)
                changed = next != current
                if (next != null && !now.isBefore(next)) {
                    filesSessionDeadline = next
                }
            }
        }
        if (next != null && !now.isBefore(next)) {
            expireFilesSession(currentToken)
        } else if (changed && next != null) {
            armFilesDeadline(next, currentToken)
        }
    }

    internal fun expireFilesSession(expectedToken: Long? = null) {
        if (expectedToken == null && !hasLiveFilesSession() && activeFilesDeadline == null) return
        if (!clearFilesAndTransfers(expectedToken)) return
        _state.update { s ->
            s.copy(
                files = FilesUiState(
                    targetId = s.files.targetId,
                    readOnly = true,
                    engineAvailable = container.remoteEngine.isAvailable(),
                    browseErrorKey = RemoteError.LEASE_EXPIRED.noticeKey,
                    noticeKey = RemoteError.LEASE_EXPIRED.noticeKey,
                ),
            )
        }
        val remoteExpired = synchronized(expiryLock) {
            val rd = remoteSessionDeadline
            rd != null && !clock().isBefore(rd)
        }
        if (remoteExpired) expireRemoteSession()
    }

    private fun isRemoteDeadlineElapsed(now: Instant = clock()): Boolean =
        synchronized(expiryLock) { remoteSessionDeadline?.let { !now.isBefore(it) } == true }

    private fun isFilesDeadlineElapsed(now: Instant = clock()): Boolean =
        synchronized(expiryLock) { filesSessionDeadline?.let { !now.isBefore(it) } == true }

    private fun enforceSessionDeadlinesNow(now: Instant = clock()) {
        if (isRemoteDeadlineElapsed(now)) expireRemoteSession()
        if (isFilesDeadlineElapsed(now)) expireFilesSession()
    }

    fun selectRemoteTarget(targetId: String) {
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == targetId }
        if (binding == null) {
            _state.update { it.copy(remoteNoticeKey = "errors.permissionDenied") }
            return
        }
        closeRemoteInternal()
        _state.update { s ->
            s.copy(
                remote = RemoteSessionState(
                    stage = RemoteStage.IDLE,
                    targetId = binding.targetId,
                    targetName = binding.name,
                    grant = binding.grant,
                    quality = s.remote.quality,
                    inputMode = s.remote.inputMode,
                    nativeAvailable = container.remoteEngine.isAvailable(),
                    clipboardGranted = binding.grant.effectiveClipboard,
                ),
                remoteNoticeKey = null,
            )
        }
    }

    private fun AppUiState.bindingIsFresh(binding: TargetBinding): Boolean {
        val now = clock()
        val verifiedAt = inventoryVerifiedAt ?: return false
        if (restoreQuarantined || Freshness.isStale(verifiedAt, now, Freshness.INVENTORY_STALE_AFTER_MS) ||
            Freshness.isFutureDated(verifiedAt, now)
        ) return false
        val current = remoteTargets.firstOrNull { it.targetId == binding.targetId } ?: return false
        if (PermissionPolicy.relevantChange(current, binding)) return false
        if (binding.targetId in inventory.revokedTargetIds) return false
        // Test-only containers may seed a binding directly without an enrollment record; still enforce any seeded deadline.
        if (!startBackground) {
            val deadline = computeSessionDeadline(inventory, binding.targetId)
            return deadline == null || deadline.isAfter(now)
        }
        val target = inventory.targets[binding.targetId] ?: return false
        return authenticated && inventory.subjectDeviceId == record?.deviceId &&
            inventory.expires?.isAfter(now) == true && target.certificateNotAfter.isAfter(now) &&
            !now.isBefore(target.certificateNotBefore)
    }

    private fun updatePasswords(action: DesktopPasswordStore.() -> Unit) {
        val passwords = desktopPasswords ?: return
        viewModelScope.launch(passwordIo) {
            try {
                passwords.action()
            } catch (_: Exception) {
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.storageUnavailable")) }
            }
        }
    }

    private fun clearDesktopPasswords(targetId: String? = null) {
        updatePasswords {
            forget(targetId)
            _state.update { s ->
                if (targetId == null || s.remote.targetId == targetId) s.copy(remote = s.remote.copy(passwordSaved = false))
                else s
            }
        }
    }

    fun forgetDesktopPassword() {
        val target = _state.value.remote.targetId ?: return
        recoverableDesktop = null
        _state.update { it.copy(remote = it.remote.copy(passwordSaved = false)) }
        clearDesktopPasswords(target)
    }

    private fun desktopSlot(binding: TargetBinding): DesktopPasswordStore.Slot? {
        val state = _state.value
        val record = state.record
        val deviceId = state.inventory.subjectDeviceId ?: return null
        return desktopPasswords?.slot(binding, record?.origin.orEmpty(), record?.instanceId.orEmpty(), deviceId)
    }

    fun connectRemote(targetId: String) {
        val st = _state.value
        val binding = st.remoteTargets.firstOrNull { it.targetId == targetId }
        if (binding == null) {
            _state.update { it.copy(remoteNoticeKey = "errors.permissionDenied") }
            return
        }
        val online = !st.reportsOffline(st.devices.firstOrNull { it.id == targetId })
        val stale = !st.bindingIsFresh(binding)
        val check = PermissionPolicy.checkRemoteConnect(binding.grant, online, targetVerified = true, dataStale = stale)
        if (check != ConnectCheck.ALLOWED) {
            _state.update { s ->
                s.copy(
                    remote = RemoteSessionState(
                        stage = RemoteStage.FAILED,
                        targetId = binding.targetId,
                        targetName = binding.name,
                        grant = binding.grant,
                        quality = s.remote.quality,
                        inputMode = s.remote.inputMode,
                        nativeAvailable = container.remoteEngine.isAvailable(),
                        error = connectError(check),
                        errorCode = check.name.lowercase(),
                    ),
                    remoteNoticeKey = connectKey(check),
                )
            }
            return
        }
        closeRemoteInternal()
        val base = RemoteSessionState(
            stage = RemoteStage.CONNECTING,
            targetId = binding.targetId,
            targetName = binding.name,
            grant = binding.grant,
            ownership = InputOwnership.VIEW_ONLY,
            quality = st.remote.quality,
            inputMode = st.remote.inputMode,
            nativeAvailable = container.remoteEngine.isAvailable(),
            clipboardGranted = binding.grant.effectiveClipboard,
            foreground = true,
        )
        _state.update { it.copy(remote = base, remoteNoticeKey = null) }
        targetAccessError?.let { failRemote(it.wire); return }
        if (fixtureTransport) {
            openRemoteNative(binding, base, password = null)
            return
        }
        val token = remoteFence.current
        viewModelScope.launch {
            val saved = desktopPasswords != null && withContext(passwordIo) {
                runCatching { desktopSlot(binding)?.exists() == true }.getOrDefault(false)
            }
            if (!remoteFence.isCurrent(token)) return@launch
            if (!inForeground || !_state.value.bindingIsFresh(binding)) {
                endRemote("remote.error.dataStale")
            } else if (saved) {
                val ready = base.copy(passwordSaved = true)
                _state.update { it.copy(remote = ready) }
                openRemoteNative(binding, ready, password = null)
            } else {
                _state.update { it.copy(remote = base.copy(passwordPromptVisible = true)) }
            }
        }
    }

    private fun connectError(check: ConnectCheck): RemoteError = when (check) {
        ConnectCheck.NO_REMOTE_GRANT -> RemoteError.POLICY_DENIED
        ConnectCheck.TARGET_OFFLINE, ConnectCheck.TARGET_UNVERIFIED -> RemoteError.TARGET_UNAVAILABLE
        else -> RemoteError.UNKNOWN
    }

    private fun connectKey(check: ConnectCheck): String = when (check) {
        ConnectCheck.NO_REMOTE_GRANT -> "remote.error.noGrant"
        ConnectCheck.NO_FILES_GRANT -> "files.error.noGrant"
        ConnectCheck.TARGET_OFFLINE -> "remote.error.targetOffline"
        ConnectCheck.TARGET_UNVERIFIED -> "remote.error.targetUnverified"
        ConnectCheck.DATA_STALE -> "remote.error.dataStale"
        ConnectCheck.REVOKED -> "remote.error.policyDenied"
        ConnectCheck.ALLOWED -> "common.ok"
    }

    private fun remoteParams(binding: TargetBinding, quality: QualityPreset, password: String?): JsonObject = buildJsonObject {
        putSubsystemConn(binding, opening = true)
        put("remote_grant", binding.grant.remote.wire)
        put("clipboard", binding.grant.effectiveClipboard)
        put("requested_fps", quality.requestedUpdatesPerSecond)
        put("mode", "view_only")
        // Never put the desktop password in UI state, diagnostics or the prepare operation.
        if (password != null) put("desktop_password", password)
    }

    private fun mayAuthenticate(binding: TargetBinding, token: Long) =
        remoteFence.isCurrent(token) && inForeground && !isRemoteDeadlineElapsed() &&
            binding.grant.canViewRemote && _state.value.bindingIsFresh(binding)

    private suspend fun openDesktop(
        session: RemoteSessionHandle,
        binding: TargetBinding,
        quality: QualityPreset,
        token: Long,
        password: String?,
    ): RemoteCallResult {
        fun error(code: String) = RemoteCallResult.Error(code, RemoteProtocol.errorKey(code))
        fun open(secret: String?) = safeCall(
            session, RemoteProtocol.request(RemoteProtocol.OP_RFB_OPEN, remoteParams(binding, quality, secret)),
        )
        if (fixtureTransport) return open(password)
        if (!mayAuthenticate(binding, token)) return error("grant_changed")
        // SSH and the desktop handshake get separate time budgets on one handle.
        // Never retry rfb.open: the host may already have received the password.
        val ready = safeCall(session, RemoteProtocol.request(RemoteProtocol.OP_RFB_PREPARE, remoteParams(binding, quality, null)))
        if (ready !is RemoteCallResult.Ok) return ready
        if (ready.result.bool("prepared") != true) return error("invalid_response")
        if (!mayAuthenticate(binding, token)) return error("grant_changed")
        if (password != null) return open(password)
        val bytes = withContext(passwordIo) {
            if (!mayAuthenticate(binding, token) || !_state.value.remote.passwordSaved) null
            else runCatching { desktopSlot(binding)?.read() }.getOrNull()
        } ?: return error("password_required")
        return try {
            if (!mayAuthenticate(binding, token)) return error("grant_changed")
            if (!_state.value.remote.passwordSaved) return error("password_required")
            open(bytes.decodeToString())
        } finally {
            bytes.fill(0)
        }
    }

    private fun openRemoteNative(
        binding: TargetBinding,
        base: RemoteSessionState,
        password: String?,
        previousDeadline: Instant? = null,
        remember: Boolean = false,
    ) {
        targetAccessError?.let { failRemote(it.wire); return }
        val deadline = shortenDeadline(previousDeadline, computeSessionDeadline(_state.value.inventory, binding.targetId))
        if (deadline != null && !clock().isBefore(deadline)) {
            failRemote(RemoteError.LEASE_EXPIRED.wire)
            return
        }
        val token = remoteFence.begin()
        armRemoteDeadline(deadline, token)
        viewModelScope.launch(Dispatchers.IO) {
            val opened = try {
                container.remoteEngine.open(RemoteProtocol.openRequest("rfb", binding.targetId))
            } catch (t: Throwable) {
                RemoteOpenResult.Failed("internal_error", RemoteProtocol.errorKey("internal_error"))
            }
            when (opened) {
                is RemoteOpenResult.Failed -> withContext(Dispatchers.Main.immediate) {
                    if (remoteFence.isCurrent(token)) failRemote(opened.code)
                }
                is RemoteOpenResult.Opened -> {
                    val session = opened.session
                    var installed = false
                    try {
                        withContext(Dispatchers.Main.immediate) {
                            if (!remoteFence.isCurrent(token)) return@withContext
                            val registration = runCatching {
                                session.setEventListener { _, eventJson ->
                                    viewModelScope.launch(Dispatchers.Main) {
                                        if (remoteFence.isCurrent(token)) onRemoteEvent(eventJson)
                                    }
                                }
                            }.getOrNull()
                            if (registration !is RemoteCallResult.Ok) {
                                failRemote((registration as? RemoteCallResult.Error)?.code ?: "internal_error")
                                return@withContext
                            }
                            remoteHandle = session
                            installRemoteFrameSink(session, token)
                            installed = true
                        }
                    } finally {
                        // Cancellation can arrive between nativeOpen and the Main dispatch.
                        if (!installed) runCatching { session.close() }
                    }
                    if (!installed) return@launch
                    val result = openDesktop(session, binding, base.quality, token, password)
                    val save = result is RemoteCallResult.Ok && remember && password != null
                    val saved = if (save) withContext(passwordIo) {
                        if (!mayAuthenticate(binding, token)) false else runCatching {
                            val slot = desktopSlot(binding) ?: return@runCatching false
                            slot.save(password)
                            true
                        }.getOrDefault(false)
                    } else _state.value.remote.passwordSaved
                    withContext(Dispatchers.Main.immediate) {
                        if (!remoteFence.isCurrent(token)) return@withContext
                        when (result) {
                            is RemoteCallResult.Ok -> {
                                if (saved && base.stage != RemoteStage.RECONNECTING) recoverableDesktop = binding
                                _state.update { s ->
                                    val stage = if (s.remote.firstFrameReceived) RemoteStage.CONNECTED else RemoteStage.WAITING_DESKTOP
                                    s.copy(
                                        remote = s.remote.copy(stage = stage, passwordPromptVisible = false, passwordSaved = saved, error = null, errorCode = null, nativeAvailable = true),
                                        remoteNoticeKey = if (save && !saved) "errors.storageUnavailable" else null,
                                    )
                                }
                                awaitFirstFrame(token)
                            }
                            is RemoteCallResult.Error -> failRemote(result.code)
                        }
                    }
                }
            }
        }
    }

    // Go detects stalled reads while the initial update is in flight (up to 30s).
    // Allow extra time for JNI delivery and the bitmap copy. Quiet desktops are valid.
    private fun awaitFirstFrame(token: Long) {
        if (_remoteFrame.value != null) return
        firstFrameWait = viewModelScope.launch {
            delay(35_000)
            if (remoteFence.isCurrent(token) && _remoteFrame.value == null) failRemote("first_frame_timeout")
        }
    }

    private fun failRemote(code: String) {
        if (isRemoteDeadlineElapsed()) {
            expireRemoteSession()
            return
        }
        val mapped = RemoteDesktopPolicy.mapError(code)
        val st = _state.value
        val binding = st.remoteTargets.firstOrNull { it.targetId == st.remote.targetId }
        val rejected = mapped == RemoteError.VNC_AUTH_FAILED || mapped == RemoteError.POLICY_DENIED || code == "grant_revoked"
        if (rejected) st.remote.targetId?.let { clearDesktopPasswords(it) }
        // Only a previously displayed desktop with explicit storage consent
        // may recover. Handshake failures, missing first frames and rejected
        // credentials never start a second authentication attempt.
        val challenge = mapped == RemoteError.PASSWORD_REQUIRED || mapped == RemoteError.VNC_AUTH_FAILED
        val canResume = (challenge || mapped == RemoteError.TRANSPORT && !fixtureTransport) && inForeground &&
            binding != null && binding.grant.canViewRemote && st.bindingIsFresh(binding)
        val recover = recoverableDesktop?.takeIf {
            canResume && !manualStop && st.remote.stage == RemoteStage.CONNECTED && st.remote.passwordSaved &&
                code in setOf("transport_lost", "io_error", "connection_lost", "ssh_client_closed", "network", "timeout") &&
                it.targetId == st.remote.targetId && st.bindingIsFresh(it)
        }
        val deadline = activeRemoteDeadline
        closeRemoteInternal()
        _state.update { s ->
            s.copy(
                remote = RemoteSessionState(
                    stage = when {
                        recover != null -> RemoteStage.RECONNECTING
                        canResume -> RemoteStage.CONNECTING
                        else -> RemoteStage.FAILED
                    },
                    targetId = s.remote.targetId, targetName = s.remote.targetName, grant = s.remote.grant,
                    quality = s.remote.quality, inputMode = s.remote.inputMode,
                    error = mapped, errorCode = code, passwordPromptVisible = canResume && recover == null,
                    passwordSaved = !challenge && !rejected && st.remote.passwordSaved,
                    nativeAvailable = s.remote.nativeAvailable, foreground = inForeground,
                    controlReconfirmRequired = canResume && s.remote.grant.canControlRemote,
                    clipboardGranted = canResume && s.remote.grant.effectiveClipboard,
                ),
                remoteNoticeKey = if (canResume) null else mapped.noticeKey,
            )
        }
        val token = remoteFence.current
        if (canResume) armRemoteDeadline(deadline, token)
        if (recover != null) viewModelScope.launch {
            delay(1_000)
            if (!remoteFence.isCurrent(token)) return@launch
            val current = _state.value
            if (manualStop || !current.remote.passwordSaved || !mayAuthenticate(recover, token) ||
                current.devices.any { it.id == recover.targetId && !it.online }
            ) {
                failRemote(code)
                return@launch
            }
            openRemoteNative(recover, current.remote, password = null, previousDeadline = activeRemoteDeadline)
        }
    }

    fun submitRemotePassword(password: String, remember: Boolean = false) {
        val remote = _state.value.remote
        if (!remote.passwordPromptVisible || password.isEmpty() != remote.passwordSaved) return
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == _state.value.remote.targetId } ?: return
        if (!inForeground || !_state.value.bindingIsFresh(binding) || !binding.grant.canViewRemote) {
            endRemote("remote.error.dataStale")
            return
        }
        val base = _state.value.remote.copy(passwordPromptVisible = false, error = null, errorCode = null, stage = RemoteStage.CONNECTING)
        val deadline = activeRemoteDeadline
        closeRemoteInternal()
        _state.update { it.copy(remote = base, remoteNoticeKey = null) }
        // `password` is a local parameter handed straight to the native call and discarded after.
        openRemoteNative(binding, base, password = password.ifEmpty { null }, previousDeadline = deadline, remember = remember)
    }

    fun cancelRemotePassword() {
        closeRemoteInternal()
        _state.update { it.copy(remote = it.remote.copy(passwordPromptVisible = false, error = null, errorCode = null, stage = RemoteStage.IDLE, ownership = InputOwnership.VIEW_ONLY), remoteNoticeKey = null) }
    }

    private fun onRemoteEvent(eventJson: String) {
        val obj = try {
            ApiJson.json.parseToJsonElement(eventJson) as? JsonObject
        } catch (e: Exception) {
            null
        } ?: return
        val st = _state.value.remote
        if (st.stage == RemoteStage.IDLE || st.stage == RemoteStage.ENDED) return
        val eventName = obj.str("event") ?: obj.str("type")
        when (eventName) {
            "first_frame", "frame_ready", "frame", "tick" -> remoteFrameSink?.onFrameEvent()
            "password_required" -> failRemote("password_required")
            "title" -> _state.update { s -> s.copy(remote = s.remote.copy(title = obj.str("title"))) }
            "desktops" -> _state.update { s -> s.copy(remote = s.remote.copy(displayCount = obj.arr("screens")?.size ?: s.remote.displayCount)) }
            "closed" -> failRemote(obj.str("code")?.takeIf { it.isNotBlank() } ?: "not_connected")
            "error" -> failRemote(obj.str("code") ?: "unknown")
            "clipboard_text" -> _state.update { s ->
                // Remote clipboard text is only surfaced after an explicit fetch while controlling;
                // there is no automatic clipboard sync.
                if (RemoteDesktopPolicy.gateClipboardReceive(s.remote) == ClipboardGate.ALLOWED) s.copy(remoteNoticeKey = "remote.clipboard.available") else s
            }
        }
    }

    fun takeRemoteControl() {
        val st = _state.value.remote
        if (!RemoteDesktopPolicy.canTakeControl(st)) {
            _state.update { s -> s.copy(remoteNoticeKey = if (!st.grant.canControlRemote) "remote.error.viewOnly" else "remote.error.notConnected") }
            return
        }
        _state.update { it.copy(remote = RemoteDesktopPolicy.takeControl(it.remote), remoteNoticeKey = null) }
    }

    fun releaseRemoteControl() {
        releaseHeldInput()
        _state.update { it.copy(remote = RemoteDesktopPolicy.releaseControl(it.remote).copy(modifiers = ModifierLatch.NONE)) }
    }

    /**
     * Sends up events for every held button/key. Not gated on ownership: it must also run while
     * control is being dropped (release, background, gesture cancel). The engine still enforces
     * the control grant.
     */
    fun releaseHeldInput() {
        // Invalidate unsent events even if control is retaken before the queue drains.
        val previous = inputCapture
        inputCapture = InputCapture()
        val handle = remoteHandle ?: return
        val token = remoteFence.current
        viewModelScope.launch(inputDispatcher) {
            if (!remoteFence.isCurrent(token)) return@launch
            if (previous.heldButtons != 0) callRemoteCommand(handle, token, pointerRequest(null, 0))
            previous.heldKeys.forEach { callRemoteCommand(handle, token, keyRequest(it, false)) }
        }
    }

    private fun pointerRequest(point: DesktopPoint?, buttons: Int, dx: Int = 0, dy: Int = 0): String =
        RemoteProtocol.request(RemoteProtocol.OP_RFB_POINTER, buildJsonObject {
            if (point == null) {
                put("relative", true)
                put("dx", dx)
                put("dy", dy)
            } else {
                put("x", point.x)
                put("y", point.y)
            }
            put("buttons", buttons)
        })

    private fun keyRequest(keysym: Int, down: Boolean): String =
        RemoteProtocol.request(RemoteProtocol.OP_RFB_KEY, buildJsonObject {
            put("keysym", keysym)
            put("down", down)
        })

    private fun onPointerResult(result: JsonObject) {
        val x = result.long("x") ?: return
        val y = result.long("y") ?: return
        _remotePointer.value = DesktopPoint(x.toInt(), y.toInt())
    }

    /** Hold or release mouse buttons at the current pointer (drag start/end). */
    fun sendRemoteButtons(buttons: Int) {
        sendRemotePointer(null, buttons)
    }

    /** External mouse: absolute position with the physical button state. */
    fun sendRemotePointerAbsolute(point: DesktopPoint, buttons: Int) {
        sendRemotePointer(point, buttons)
    }

    private fun sendRemotePointer(point: DesktopPoint?, buttons: Int) {
        val mask = buttons and (RemoteInput.BUTTON_LEFT or RemoteInput.BUTTON_MIDDLE or RemoteInput.BUTTON_RIGHT)
        if (!inputAllowedNow()) return
        // Until the engine accepts a position its relative origin can still be (0, 0).
        if (point == null && mask != 0 && _remotePointer.value == null) return
        sendInputWith(::onPointerResult) {
            heldButtons = mask
            listOf(pointerRequest(point, mask))
        }
    }

    /** Wheel steps: each step is a press+release of the wheel button, held buttons preserved. */
    fun sendRemoteScroll(wheelButton: Int, steps: Int) {
        if (_remotePointer.value == null) return
        if (steps <= 0 || wheelButton !in setOf(RemoteInput.WHEEL_UP, RemoteInput.WHEEL_DOWN, RemoteInput.WHEEL_LEFT, RemoteInput.WHEEL_RIGHT)) return
        sendInputWith {
            val held = heldButtons
            buildList {
                repeat(steps.coerceAtMost(20)) {
                    add(pointerRequest(null, held or wheelButton))
                    add(pointerRequest(null, held))
                }
            }
        }
    }

    /** Shortcut bar: modifiers latch for the next key; other keys are sent with the latch applied. */
    fun toggleRemoteModifier(keysym: Int) {
        if (!ModifierLatch.isModifier(keysym)) return
        _state.update { it.copy(remote = it.remote.copy(modifiers = it.remote.modifiers.toggle(keysym))) }
    }

    private fun withLatch(keysyms: List<Int>): List<String> {
        val latch = _state.value.remote.modifiers
        val out = ArrayList<String>()
        keysyms.forEachIndexed { index, keysym ->
            val mods = if (index == 0) latch.keysyms else emptyList()
            mods.forEach { out += keyRequest(it, true) }
            out += keyRequest(keysym, true)
            out += keyRequest(keysym, false)
            mods.asReversed().forEach { out += keyRequest(it, false) }
        }
        if (latch.any && keysyms.isNotEmpty()) _state.update { it.copy(remote = it.remote.copy(modifiers = ModifierLatch.NONE)) }
        return out
    }

    /** IME commit: correction as backspaces, then the committed characters (never composition). */
    fun sendRemoteText(edit: RemoteInput.TextEdit) {
        if (edit.isEmpty) return
        if (!inputAllowedNow()) {
            _state.update { it.copy(remoteNoticeKey = "remote.error.viewOnly") }
            return
        }
        val keysyms = List(edit.backspaces.coerceAtMost(RemoteInput.MAX_TEXT_PER_COMMIT)) { RemoteInput.KEY_BACKSPACE } +
            RemoteInput.keysymsForText(edit.inserted).take(RemoteInput.MAX_TEXT_PER_COMMIT)
        if (keysyms.isEmpty()) return
        sendInput(*withLatch(keysyms).toTypedArray())
    }

    /** Hardware keyboard: forward down/up as they happen; held keys are released on focus loss. */
    fun sendRemoteKeyEvent(keysym: Int, down: Boolean) {
        if (!inputAllowedNow()) return
        sendInputWith {
            if (down) heldKeys.add(keysym) else if (!heldKeys.remove(keysym)) return@sendInputWith emptyList()
            listOf(keyRequest(keysym, down))
        }
    }

    private fun inputAllowedNow(): Boolean {
        if (isRemoteDeadlineElapsed()) {
            expireRemoteSession()
            return false
        }
        val st = _state.value
        return remoteHandle != null && RemoteDesktopPolicy.gateInput(st.remote, nativeReady = st.remote.nativeAvailable)
    }

    fun setRemoteInputMode(mode: InputMode) { _state.update { it.copy(remote = it.remote.copy(inputMode = mode)) } }

    // An input write can be the first evidence of a dead stream. End that session
    // immediately, even if the reader is still waiting on an unchanged desktop.
    private suspend fun callRemoteCommand(handle: RemoteSessionHandle, token: Long, request: String): JsonObject? {
        if (!remoteFence.isCurrent(token)) return null
        val result = safeCall(handle, request)
        if (!remoteFence.isCurrent(token)) return null
        return when (result) {
            is RemoteCallResult.Ok -> result.result
            is RemoteCallResult.Error -> {
                withContext(Dispatchers.Main.immediate) {
                    if (!remoteFence.isCurrent(token)) return@withContext
                    if (RemoteError.fromCode(result.code) == RemoteError.TRANSPORT) failRemote(result.code)
                    else _state.update { it.copy(remoteNoticeKey = result.errorKey) }
                }
                null
            }
        }
    }

    fun setRemoteQuality(preset: QualityPreset) {
        _state.update { it.copy(remote = it.remote.copy(quality = preset)) }
        val handle = remoteHandle ?: return
        val token = remoteFence.current
        viewModelScope.launch(Dispatchers.IO) {
            callRemoteCommand(handle, token, RemoteProtocol.request(RemoteProtocol.OP_RFB_QUALITY, buildJsonObject { put("requested_fps", preset.requestedUpdatesPerSecond) }))
        }
    }

    /** Queue input in order and keep down/up pairs together, even if focus changes mid-click. */
    private fun sendInput(vararg requests: String) = sendInputWith { requests.asList() }

    private fun sendInputWith(onOk: ((JsonObject) -> Unit)? = null, requests: InputCapture.() -> List<String>) {
        val st = _state.value
        val handle = remoteHandle
        if (handle == null || !RemoteDesktopPolicy.gateInput(st.remote, nativeReady = st.remote.nativeAvailable)) {
            _state.update { it.copy(remoteNoticeKey = "remote.error.viewOnly") }
            return
        }
        val token = remoteFence.current
        val capture = inputCapture
        viewModelScope.launch(inputDispatcher) {
            val remote = _state.value.remote
            if (inputCapture === capture && remoteFence.isCurrent(token) && RemoteDesktopPolicy.gateInput(remote, remote.nativeAvailable)) {
                capture.requests().forEach {
                    val result = callRemoteCommand(handle, token, it)
                    if (result != null) onOk?.invoke(result)
                }
            }
        }
    }

    fun sendRemotePointerRelative(dx: Int, dy: Int) {
        sendInputWith(::onPointerResult) { listOf(pointerRequest(null, heldButtons, dx, dy)) }
    }

    fun sendRemotePointerClick(point: DesktopPoint?, button: Int) {
        if (button != 1 && button != 2 && button != 4) return
        if (point == null && _remotePointer.value == null) return
        sendInput(pointerRequest(point, button), pointerRequest(point, 0))
    }

    fun sendRemoteKey(keysym: Int) {
        if (ModifierLatch.isModifier(keysym)) {
            toggleRemoteModifier(keysym)
            return
        }
        if (!inputAllowedNow()) {
            _state.update { it.copy(remoteNoticeKey = "remote.error.viewOnly") }
            return
        }
        sendInput(*withLatch(listOf(keysym)).toTypedArray())
    }

    fun sendRemoteClipboard(text: String) {
        val st = _state.value
        when (val gate = RemoteDesktopPolicy.gateClipboardSend(st.remote, text)) {
            ClipboardGate.ALLOWED -> {
                val handle = remoteHandle
                if (handle == null) {
                    _state.update { it.copy(remoteNoticeKey = "errors.remoteNativeUnavailable") }
                    return
                }
                val token = remoteFence.current
                val capture = inputCapture
                viewModelScope.launch(inputDispatcher) {
                    if (capture !== inputCapture || !remoteFence.isCurrent(token) || RemoteDesktopPolicy.gateClipboardSend(_state.value.remote, text) != ClipboardGate.ALLOWED) return@launch
                    val result = callRemoteCommand(handle, token, RemoteProtocol.request(RemoteProtocol.OP_RFB_CLIPBOARD_SEND, buildJsonObject { put("text", text) }))
                    if (result != null) _state.update { it.copy(remoteNoticeKey = "remote.clipboard.sent") }
                }
            }
            ClipboardGate.NOT_GRANTED -> _state.update { it.copy(remoteNoticeKey = "remote.error.clipboardNotGranted") }
            ClipboardGate.NOT_CONTROLLING -> _state.update { it.copy(remoteNoticeKey = "remote.error.takeControlFirst") }
            ClipboardGate.TOO_LARGE -> _state.update { it.copy(remoteNoticeKey = "remote.error.clipboardTooLarge") }
            ClipboardGate.CONTAINS_NUL -> _state.update { it.copy(remoteNoticeKey = "remote.error.clipboardInvalid") }
            ClipboardGate.EMPTY -> _state.update { it.copy(remoteNoticeKey = "remote.error.clipboardEmpty") }
        }
    }

    fun selectRemoteDisplay(index: Int) {
        _state.update { it.copy(remote = it.remote.copy(selectedDisplay = index.coerceAtLeast(0))) }
        val handle = remoteHandle ?: return
        val token = remoteFence.current
        viewModelScope.launch(Dispatchers.IO) {
            callRemoteCommand(handle, token, RemoteProtocol.request(RemoteProtocol.OP_RFB_DISPLAY, buildJsonObject { put("index", index) }))
        }
    }

    fun endRemote(noticeKey: String? = null) {
        closeRemoteInternal()
        _state.update { s ->
            s.copy(
                remote = RemoteSessionState(
                    stage = RemoteStage.IDLE,
                    quality = s.remote.quality,
                    inputMode = s.remote.inputMode,
                    nativeAvailable = container.remoteEngine.isAvailable(),
                ),
                remoteNoticeKey = noticeKey,
            )
        }
    }

    private fun closeRemoteInternal() {
        recoverableDesktop = null
        synchronized(expiryLock) {
            remoteExpiryJob?.cancel()
            remoteExpiryJob = null
            remoteSessionDeadline = null
        }
        inputCapture = InputCapture()
        _remotePointer.value = null
        remoteFence.invalidate()
        firstFrameWait?.cancel()
        firstFrameWait = null
        remoteFrameJob?.cancel()
        remoteFrameJob = null
        remoteFrameSink?.close()
        remoteFrameSink = null
        _remoteFrame.value = null
        val handle = remoteHandle
        remoteHandle = null
        if (handle != null) {
            // nativeClose cancels the dial and clears the JNI listener. Clearing it
            // separately first would block on the Go call mutex behind that dial.
            runCatching { handle.close() }
        }
    }

    /**
     * Installs the per-session frame sink and collects its snapshots under the
     * current [token]. Closing the session cancels the collector and clears the
     * published frame, so stale callbacks cannot repopulate the UI.
     */
    private fun installRemoteFrameSink(session: RemoteSessionHandle, token: Long) {
        remoteFrameJob?.cancel()
        remoteFrameJob = null
        remoteFrameSink?.close()
        val sink = frameSinkFactory(session)
        remoteFrameSink = sink
        _remoteFrame.value = null
        remoteFrameJob = viewModelScope.launch {
            var pendingFrames = 0L
            sink.snapshot.collect { snapshot ->
                if (!remoteFence.isCurrent(token) || snapshot == null) return@collect
                // Only a successfully copied frame makes the desktop controllable.
                // A later update can recover a missed or stale first_frame callback.
                _remoteFrame.value = snapshot
                // Only the canvas needs every frame. Publish the initial transition
                // immediately, then batch the status counters once per second.
                pendingFrames++
                val now = clock().toEpochMilli()
                val remote = _state.value.remote
                if (remote.firstFrameReceived) {
                    val previous = remote.connectedAtMs
                    if (previous != null && now - previous in 0L until 1_000L) return@collect
                } else {
                    firstFrameWait?.cancel()
                    firstFrameWait = null
                }
                _state.update { s ->
                    val event = if (s.remote.firstFrameReceived) "frame" else "first_frame"
                    s.copy(remote = RemoteEventReducer.onFrameEvent(s.remote, event, now, pendingFrames) ?: s.remote)
                }
                pendingFrames = 0L
            }
        }
    }

    /** Test seam: seeds verified remote target state without network/VPN flows. */
    internal fun seedRemoteTargetForTest(binding: TargetBinding) {
        _state.update { it.copy(remoteTargets = listOf(binding), inventoryVerifiedAt = clock()) }
    }

    /** Test seam: seeds a verified InventoryTrustState (with expires & certificateNotAfter). */
    internal fun seedInventoryForTest(inventory: InventoryTrustState, verifiedAt: Instant = clock()) {
        val targets = inventory.targets.values.map(RemoteSessionRefresh::bindingOf)
        _state.update { s ->
            s.copy(
                inventory = inventory,
                inventoryVerifiedAt = verifiedAt,
                remoteTargets = targets,
            )
        }
    }

    // ------------------------------------------------------------------ files

    private data class ActiveTransferMeta(
        val targetId: String,
        val remotePath: String,
        val hostTransferId: String? = null,
        val bytesTotal: Long = 0,
        val bytesCommitted: Long = 0,
        val prefixSha256: String? = null,
        val sourceSha256: String? = null,
        val sourceSize: Long? = null,
        val sourceMtimeNs: Long? = null,
        val bindingHash: String? = null,
        val fdProvider: (() -> ParcelFileDescriptor?)? = null,
        val document: SafTransferFile? = null,
        val binding: TargetBinding? = null,
    )

    private sealed interface FilesSessionResult {
        data class Ready(val handle: RemoteSessionHandle) : FilesSessionResult
        data class Failed(val code: String, val errorKey: String) : FilesSessionResult
    }

    fun selectFilesTarget(targetId: String) {
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == targetId }
        if (binding == null) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("errors.permissionDenied")) }
            return
        }
        if (targetId == _state.value.files.targetId) {
            browseFiles(_state.value.files.remotePath)
            return
        }
        if (_state.value.files.queue.any { !it.isTerminal }) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("files.notice.finishTransfers")) }
            return
        }
        closeFilesInternal()
        _state.update { s ->
            s.copy(
                files = FilesUiState(
                    targetId = targetId,
                    rateLimitBps = s.files.rateLimitBps,
                    readOnly = !binding.grant.canWriteFiles,
                    engineAvailable = container.remoteEngine.isAvailable(),
                ),
            )
        }
        browseFiles("")
    }

    fun cancelFileBrowse() {
        if (!_state.value.files.browsing) return
        browseFence.invalidate()
        val handle = synchronized(filesLock) { directoryHandle.also { directoryHandle = null } }
        handle?.let { runCatching { it.close() } }
        _state.update { it.copy(files = it.files.copy(browsing = false)) }
    }

    fun browseFiles(path: String) {
        val st = _state.value
        if (st.files.browsing) return
        val binding = st.remoteTargets.firstOrNull { it.targetId == st.files.targetId } ?: return
        val online = !st.reportsOffline(st.devices.firstOrNull { it.id == binding.targetId })
        val stale = !st.bindingIsFresh(binding)
        val check = PermissionPolicy.checkFilesConnect(binding.grant, online, targetVerified = true, dataStale = stale)
        if (check != ConnectCheck.ALLOWED) {
            _state.update { it.copy(files = it.files.copy(entries = emptyList(), browseErrorKey = connectKey(check), retryDirectory = null, browsing = false)) }
            return
        }
        targetAccessError?.let { error ->
            closeFilesInternal()
            _state.update {
                it.copy(
                    files = it.files.copy(
                        entries = emptyList(),
                        browsing = false,
                        engineAvailable = container.remoteEngine.isAvailable(),
                        browseErrorKey = error.noticeKey,
                        retryDirectory = null,
                    ),
                )
            }
            return
        }
        val browse = browseFence.begin()
        _state.update { it.copy(files = it.files.copy(browsing = true, browseErrorKey = null, retryDirectory = null, engineAvailable = true)) }
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding, browse)
            if (!browseFence.isCurrent(browse)) return@launch
            val normalizedPath = path.trim('/')
            val result = when (session) {
                is FilesSessionResult.Failed -> RemoteCallResult.Error(session.code, session.errorKey)
                is FilesSessionResult.Ready -> safeCall(
                    session.handle,
                    RemoteProtocol.request(RemoteProtocol.OP_FILES_LIST, buildJsonObject {
                        putSubsystemConn(binding)
                        if (normalizedPath.isNotEmpty()) put("path", normalizedPath)
                    }),
                )
            }
            if (!browseFence.isCurrent(browse)) return@launch
            val entries = (result as? RemoteCallResult.Ok)?.let { parseFileEntries(it.result) }
            // Parsing a large reply may overlap a back action, revocation or host switch.
            _state.update { s ->
                if (!browseFence.isCurrent(browse) || s.files.targetId != binding.targetId) return@update s
                val files = s.files.copy(browsing = false)
                when {
                    !s.bindingIsFresh(binding) || isFilesDeadlineElapsed() ->
                        s.copy(files = files.copy(entries = emptyList(), browseErrorKey = "remote.error.dataStale"))
                    result is RemoteCallResult.Error -> {
                        val message = when (result.code) {
                            "handshake_timeout" -> "errors.timeout"
                            "permission_denied" -> "errors.permissionDenied"
                            else -> result.errorKey
                        }
                        s.copy(files = files.copy(browseErrorKey = message, retryDirectory = path))
                    }
                    else -> s.copy(files = files.copy(entries = entries.orEmpty(), remotePath = normalizedPath))
                }
            }
        }
    }

    @Synchronized
    private fun filesSession(binding: TargetBinding, browse: Long? = null): FilesSessionResult {
        if (isFilesDeadlineElapsed()) {
            expireFilesSession()
            return FilesSessionResult.Failed(RemoteError.LEASE_EXPIRED.wire, RemoteError.LEASE_EXPIRED.noticeKey)
        }
        val deadline = computeSessionDeadline(_state.value.inventory, binding.targetId)
        if (deadline != null && !clock().isBefore(deadline)) {
            expireFilesSession()
            return FilesSessionResult.Failed(RemoteError.LEASE_EXPIRED.wire, RemoteError.LEASE_EXPIRED.noticeKey)
        }
        if (!_state.value.bindingIsFresh(binding) || !binding.grant.canReadFiles || _state.value.files.targetId != binding.targetId) {
            return FilesSessionResult.Failed("permission_denied", "remote.error.dataStale")
        }
        targetAccessError?.let { return FilesSessionResult.Failed(it.wire, it.noticeKey) }
        var staleToClose = emptyList<RemoteSessionHandle>()
        val token: Long
        synchronized(filesLock) {
            if (browse != null && !browseFence.isCurrent(browse)) return FilesSessionResult.Failed("handle_stale", "remote.error.dataStale")
            if (filesTargetId == binding.targetId) {
                val existing = if (browse != null) directoryHandle else transferHandle
                if (existing != null) return FilesSessionResult.Ready(existing)
            } else if (filesTargetId != null) {
                staleToClose = listOfNotNull(directoryHandle, transferHandle)
                directoryHandle = null
                transferHandle = null
                filesTargetId = null
                filesSessionToken += 1L
            }
            token = filesSessionToken
        }
        staleToClose.forEach { runCatching { it.close() } }
        val opened = try {
            container.remoteEngine.open(
                RemoteProtocol.request(
                    RemoteProtocol.OP_OPEN,
                    buildJsonObject {
                        put("kind", "sftp")
                        putSubsystemConn(binding, opening = true)
                    },
                ),
            )
        } catch (_: Throwable) {
            RemoteOpenResult.Failed("internal_error", RemoteProtocol.errorKey("internal_error"))
        }
        return when (opened) {
            is RemoteOpenResult.Opened -> {
                var rejectedNew = false
                var newToken: Long? = null
                synchronized(filesLock) {
                    val current = _state.value
                    if (token != filesSessionToken || (browse != null && !browseFence.isCurrent(browse)) ||
                        current.files.targetId != binding.targetId || !current.bindingIsFresh(binding)
                    ) {
                        rejectedNew = true
                    } else {
                        if (browse != null) directoryHandle = opened.session else transferHandle = opened.session
                        if (filesTargetId == null) {
                            filesTargetId = binding.targetId
                            newToken = ++filesSessionToken
                        }
                    }
                }
                if (rejectedNew) {
                    runCatching { opened.session.close() }
                    FilesSessionResult.Failed("handle_stale", RemoteProtocol.errorKey("handle_stale"))
                } else {
                    // Cancel/retry may replace the directory handle while a transfer continues.
                    // Never extend the original deadline by opening the other channel.
                    newToken?.let { armFilesDeadline(deadline, it) }
                    FilesSessionResult.Ready(opened.session)
                }
            }
            is RemoteOpenResult.Failed -> FilesSessionResult.Failed(opened.code, opened.errorKey)
        }
    }

    private val fileOrder = compareByDescending<RemoteEntry> { it.isDirectory }.thenBy { it.name.lowercase() }

    private fun parseFileEntries(result: JsonObject): List<RemoteEntry> {
        val arr = result.arr("entries") ?: return emptyList()
        return arr.mapNotNull { e ->
            val o = e as? JsonObject ?: return@mapNotNull null
            val name = o.str("name") ?: return@mapNotNull null
            RemoteEntry(
                name = name,
                isDirectory = o.str("kind") == "directory" || o.bool("is_directory") == true,
                size = o.long("size"),
                modifiedAt = parseInstantLoose(o.str("modified_at") ?: o.str("mtime")),
            )
        }.sortedWith(fileOrder)
    }

    fun openUploadDocument(uri: Uri) = enqueueDocument(TransferDirection.UPLOAD) {
        SafTransferFile.upload(getApplication<Application>().contentResolver, uri)
    }

    fun saveDownloadDocument(name: String, uri: Uri) = enqueueDocument(TransferDirection.DOWNLOAD) {
        SafTransferFile.download(getApplication(), uri, name)
    }

    private fun enqueueDocument(direction: TransferDirection, open: () -> SafTransferFile) {
        val state = _state.value
        val target = state.remoteTargets.firstOrNull { it.targetId == state.files.targetId } ?: return
        viewModelScope.launch {
            var file: SafTransferFile? = null
            try {
                withContext(Dispatchers.IO) { file = open() }
                val current = _state.value
                if (!inForeground || current.files.targetId != target.targetId || current.files.remotePath != state.files.remotePath ||
                    !current.bindingIsFresh(target) || !target.grant.canReadFiles ||
                    (direction == TransferDirection.UPLOAD && !target.grant.canWriteFiles)
                ) {
                    _state.update { it.copy(files = it.files.copy(noticeKey = "remote.error.dataStale")) }
                    return@launch
                }
                val document = requireNotNull(file)
                if (enqueueTransfer(direction, document.name, null, document)) file = null
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                _state.update { it.copy(files = it.files.copy(noticeKey = "files.error.fdUnavailable")) }
            } finally {
                runCatching { file?.close() }
            }
        }
    }

    internal fun enqueueUpload(displayName: String) = enqueueTransfer(TransferDirection.UPLOAD, displayName, null)
    internal fun enqueueDownload(displayName: String) = enqueueTransfer(TransferDirection.DOWNLOAD, displayName, null)

    internal fun enqueueUpload(displayName: String, fdProvider: (() -> ParcelFileDescriptor?)?) =
        enqueueTransfer(TransferDirection.UPLOAD, displayName, fdProvider)

    internal fun enqueueDownload(displayName: String, fdProvider: (() -> ParcelFileDescriptor?)?) =
        enqueueTransfer(TransferDirection.DOWNLOAD, displayName, fdProvider)

    private fun enqueueTransfer(
        direction: TransferDirection,
        displayName: String,
        fdProvider: (() -> ParcelFileDescriptor?)?,
        document: SafTransferFile? = null,
    ): Boolean {
        val st = _state.value
        val targetId = st.files.targetId
        if (targetId == null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.notice.selectTarget")) }
            return false
        }
        if (direction == TransferDirection.UPLOAD && st.files.readOnly) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.error.readOnly")) }
            return false
        }
        // Folders are not copied recursively in 1.x; the picker only yields single files.
        val safeName = displayName.ifBlank { "transfer.bin" }
        val item = TransferItem(
            id = "t_${System.nanoTime()}",
            direction = direction,
            displayName = safeName,
            bytesTotal = document?.sourceSize ?: 0,
            rateLimitBytesPerSecond = st.files.rateLimitBps,
        )
        if (changeQueue { TransferQueue.enqueue(it, item) }.rejected != null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.error.queueFull")) }
            return false
        }
        transferMeta[item.id] = ActiveTransferMeta(
            targetId = targetId,
            remotePath = st.files.remotePath,
            fdProvider = fdProvider,
            document = document,
            sourceSize = document?.sourceSize,
            sourceMtimeNs = document?.sourceMtimeNs,
            bytesTotal = item.bytesTotal,
            binding = st.remoteTargets.firstOrNull { it.targetId == targetId },
        )
        _state.update { it.copy(files = it.files.copy(noticeKey = null)) }
        startTransfer(item.id)
        return true
    }

    private fun startTransfer(id: String) {
        // A rapid pause/resume may requeue an item before its old chunk returns.
        // Its worker advances the queue only after the borrowed descriptor is closed.
        if (!inForeground || id in transferWorkers) return
        val item = transitionTransfer(id, TransferQueue::start) ?: return
        val st = _state.value
        targetAccessError?.let { error ->
            failTransfer(id, TransferError.fromCode(error.wire), error.noticeKey)
            return
        }
        val meta = transferMeta[id]
        val binding = st.remoteTargets.firstOrNull { it.targetId == (meta?.targetId ?: st.files.targetId) }
        if (meta == null || binding == null || !st.bindingIsFresh(binding) ||
            (meta.binding != null && PermissionPolicy.relevantChange(meta.binding, binding)) ||
            !binding.grant.canReadFiles || (item.direction == TransferDirection.UPLOAD && !binding.grant.canWriteFiles)
        ) {
            failTransfer(id, TransferError.PERMISSION_DENIED, "files.error.noGrant")
            return
        }
        if (!transferWorkers.add(id)) return
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding)
            try {
                if (session is FilesSessionResult.Failed) {
                    val mapped = TransferError.fromCode(session.code)
                    failTransfer(id, mapped, transferErrorNoticeKey(mapped, session.errorKey))
                    return@launch
                }
                val handle = (session as FilesSessionResult.Ready).handle
                if (item.direction == TransferDirection.UPLOAD) {
                    runUploadTransfer(handle, binding, id, meta)
                } else {
                    runDownloadTransfer(handle, binding, id, meta)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                val current = transferMeta[id] ?: return@launch
                val handle = (session as? FilesSessionResult.Ready)?.handle ?: return@launch
                current.hostTransferId?.let {
                    if (item.direction == TransferDirection.UPLOAD) abortUploadBestEffort(handle, binding, it)
                    else closeDownloadBestEffort(handle, binding, it)
                }
                failTransfer(id, TransferError.NATIVE_UNAVAILABLE, "files.error.fdUnavailable")
            } finally {
                transferWorkers.remove(id)
                withContext(Dispatchers.Main.immediate) { if (inForeground) advanceQueue() }
            }
        }
    }

    private suspend fun runUploadTransfer(
        handle: RemoteSessionHandle,
        binding: TargetBinding,
        id: String,
        initialMeta: ActiveTransferMeta,
    ) {
        var meta = initialMeta
        val currentItem = _state.value.files.queue.firstOrNull { it.id == id } ?: return
        if (currentItem.state != TransferState.RUNNING) return

        val beginOrResume = if (meta.hostTransferId == null) {
            safeCall(
                handle,
                RemoteProtocol.request(
                    RemoteProtocol.OP_TRANSFER_UPLOAD_BEGIN,
                    buildJsonObject {
                        putSubsystemConn(binding)
                        put("dest_rel_dir", meta.remotePath.trim('/'))
                        put("dest_name", currentItem.displayName)
                        put("size", meta.sourceSize ?: currentItem.bytesTotal)
                        put("source_mtime_ns", meta.sourceMtimeNs ?: 0L)
                        put("chunk_size", TransferQueue.MAX_CHUNK_BYTES)
                    },
                ),
            )
        } else {
            safeCall(
                handle,
                RemoteProtocol.request(
                    RemoteProtocol.OP_TRANSFER_UPLOAD_RESUME,
                    buildJsonObject {
                        putSubsystemConn(binding)
                        put("transfer_id", meta.hostTransferId)
                        put("source_size", meta.sourceSize ?: meta.bytesTotal)
                        put("source_mtime_ns", meta.sourceMtimeNs ?: 0L)
                    },
                ),
            )
        }
        when (beginOrResume) {
            is RemoteCallResult.Error -> {
                handleTransferCallError(id, beginOrResume)
                return
            }
            is RemoteCallResult.Ok -> {
                val res = beginOrResume.result
                val hostId = res.str("transfer_id") ?: meta.hostTransferId
                if (hostId.isNullOrBlank()) {
                    failTransfer(id, TransferError.UNKNOWN, "files.error.generic")
                    return
                }
                val total = res.long("total_bytes") ?: res.long("size") ?: meta.bytesTotal
                val committed = res.long("bytes_committed") ?: res.long("offset") ?: meta.bytesCommitted
                val resuming = meta.hostTransferId != null
                val document = meta.document
                if (document != null && (committed !in 0..meta.bytesTotal ||
                    (resuming && committed > 0 && res.str("prefix_sha256") != document.digest(committed, complete = false)))
                ) {
                    abortUploadBestEffort(handle, binding, hostId)
                    failTransfer(id, TransferError.PREFIX_MISMATCH, "files.error.prefixMismatch")
                    return
                }
                meta = meta.copy(
                    hostTransferId = hostId,
                    bytesTotal = maxOf(meta.bytesTotal, total),
                    bytesCommitted = committed,
                    prefixSha256 = res.str("prefix_sha256") ?: meta.prefixSha256,
                    sourceSha256 = res.str("sha256") ?: meta.sourceSha256,
                    bindingHash = res.str("binding_hash") ?: meta.bindingHash,
                )
                if (transferMeta.replace(id, meta) == null) {
                    abortUploadBestEffort(handle, binding, hostId)
                    return
                }
                updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
                if (resuming) {
                    val pct = if (meta.bytesTotal > 0) ((meta.bytesCommitted * 100) / meta.bytesTotal).toInt().coerceIn(0, 100) else 0
                    _state.update { s -> s.copy(files = s.files.copy(queue = TransferQueue.markResumed(s.files.queue, id, pct).queue)) }
                }
            }
        }

        val hostTransferId = meta.hostTransferId ?: return
        var expectedSha256 = meta.sourceSha256
        val document = meta.document
        while (true) {
            if (isFilesDeadlineElapsed()) {
                abortUploadBestEffort(handle, binding, hostTransferId)
                expireFilesSession()
                return
            }
            val active = _state.value.files.queue.firstOrNull { it.id == id } ?: return
            if (active.state == TransferState.CANCELLED) {
                abortUploadBestEffort(handle, binding, hostTransferId)
                return
            }
            if (active.state != TransferState.RUNNING) return
            if (document != null && meta.bytesCommitted == meta.bytesTotal) break
            val startedNs = System.nanoTime()
            val pfd = obtainTransferFd(active, meta)
            if (pfd == null) {
                abortUploadBestEffort(handle, binding, hostTransferId)
                failTransfer(id, TransferError.NATIVE_UNAVAILABLE, "files.error.fdUnavailable")
                return
            }
            val prevOffset = meta.bytesCommitted
            val writeReq = RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_UPLOAD_WRITE,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("transfer_id", hostTransferId)
                    put("offset", prevOffset)
                    if (document != null) put("length", minOf(TransferQueue.MAX_CHUNK_BYTES.toLong(), meta.bytesTotal - prevOffset))
                },
            )
            val writeRes = safeCall(handle, writeReq, pfd)
            when (writeRes) {
                is RemoteCallResult.Error -> {
                    handleTransferCallError(id, writeRes)
                    return
                }
                is RemoteCallResult.Ok -> {
                    val res = writeRes.result
                    val total = res.long("total_bytes") ?: res.long("size") ?: meta.bytesTotal
                    val nextOffset = res.long("bytes_committed") ?: res.long("offset") ?: prevOffset
                    if (document != null && nextOffset != minOf(meta.bytesTotal, prevOffset + TransferQueue.MAX_CHUNK_BYTES)) {
                        abortUploadBestEffort(handle, binding, hostTransferId)
                        failTransfer(id, TransferError.INTEGRITY, "files.error.digestMismatch")
                        return
                    }
                    val streamedToEof = res.long("bytes_written") != null
                    val eof = res.bool("eof") == true || res.bool("done") == true || streamedToEof
                    val nextPrefix = res.str("prefix_sha256") ?: meta.prefixSha256
                    val digest = res.str("sha256") ?: expectedSha256
                    expectedSha256 = digest
                    meta = meta.copy(
                        bytesTotal = maxOf(meta.bytesTotal, total, nextOffset),
                        bytesCommitted = maxOf(prevOffset, nextOffset),
                        prefixSha256 = nextPrefix,
                        sourceSha256 = digest,
                    )
                    if (transferMeta.replace(id, meta) == null) return
                    updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
                    paceTransfer(active, nextOffset - prevOffset, startedNs)
                    val after = _state.value.files.queue.firstOrNull { it.id == id } ?: return
                    if (after.state == TransferState.CANCELLED) {
                        abortUploadBestEffort(handle, binding, hostTransferId)
                        return
                    }
                    if (after.state != TransferState.RUNNING) return
                    if (eof || (meta.bytesTotal > 0 && meta.bytesCommitted >= meta.bytesTotal)) break
                    if (nextOffset <= prevOffset) {
                        failTransfer(id, TransferError.NETWORK, "errors.networkUnreachable")
                        return
                    }
                }
            }
        }

        if (transitionTransfer(id, TransferQueue::onVerifying) == null) return

        if (document != null) expectedSha256 = document.digest(meta.bytesTotal)
        if (transitionTransfer(id, TransferQueue::onCommitting) == null) {
            abortUploadBestEffort(handle, binding, hostTransferId)
            return
        }

        val commitRes = safeCall(
            handle,
            RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_UPLOAD_COMMIT,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("transfer_id", hostTransferId)
                },
            ),
        )
        when (commitRes) {
            is RemoteCallResult.Error -> {
                // A lost receipt is not proof of failure. Don't retry the write
                // or claim it was cancelled after the host could have published.
                when (TransferError.fromCode(commitRes.code)) {
                    TransferError.NETWORK, TransferError.UNKNOWN, TransferError.NATIVE_UNAVAILABLE, TransferError.CANCELLED ->
                        uploadUnconfirmed(id)
                    else -> handleTransferCallError(id, commitRes)
                }
            }
            is RemoteCallResult.Ok -> {
                val hostSha = commitRes.result.str("sha256")
                if ((document != null && (hostSha == null || commitRes.result.long("committed_bytes") != meta.bytesTotal)) ||
                    (expectedSha256 != null && hostSha != null && !hostSha.equals(expectedSha256, ignoreCase = true))
                ) {
                    uploadUnconfirmed(id)
                    return
                }
                _state.update { s ->
                    val files = s.files
                    val completed = TransferQueue.onCompleted(files.queue, id)
                    val upload = completed.item?.takeIf { completed.rejected == null } ?: return@update s
                    // Publish the confirmed name immediately, only in its original folder.
                    val entries = if (files.targetId == meta.targetId && files.remotePath == meta.remotePath) {
                        val saved = RemoteEntry(upload.displayName, false, upload.bytesTotal, null)
                        (files.entries.filterNot { it.name == saved.name } + saved).sortedWith(fileOrder)
                    } else files.entries
                    s.copy(files = files.copy(queue = completed.queue, entries = entries))
                }
                releaseTransfer(id)
            }
        }
    }

    private suspend fun runDownloadTransfer(
        handle: RemoteSessionHandle,
        binding: TargetBinding,
        id: String,
        initialMeta: ActiveTransferMeta,
    ) {
        var meta = initialMeta
        val currentItem = _state.value.files.queue.firstOrNull { it.id == id } ?: return
        if (currentItem.state != TransferState.RUNNING) return

        val relPath = joinRemoteRelativePath(meta.remotePath, currentItem.displayName)
        val beginRes = safeCall(
            handle,
            RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_BEGIN,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("path", relPath)
                    put("chunk_size", TransferQueue.MAX_CHUNK_BYTES)
                    put("compute_sha256", true)
                    meta.sourceSize?.let { put("expected_size", it) }
                    meta.sourceMtimeNs?.let { put("expected_mtime_ns", it) }
                    meta.sourceSha256?.let { put("expected_sha256", it) }
                },
            ),
        )
        when (beginRes) {
            is RemoteCallResult.Error -> {
                handleTransferCallError(id, beginRes)
                return
            }
            is RemoteCallResult.Ok -> {
                val res = beginRes.result
                val hostId = res.str("transfer_id") ?: meta.hostTransferId
                if (hostId.isNullOrBlank()) {
                    failTransfer(id, TransferError.UNKNOWN, "files.error.generic")
                    return
                }
                val total = res.long("total_bytes") ?: res.long("size") ?: meta.bytesTotal
                if (meta.document != null && (total < meta.bytesCommitted || res.str("sha256").isNullOrBlank())) {
                    closeDownloadBestEffort(handle, binding, hostId)
                    failTransfer(id, TransferError.INTEGRITY, "files.error.digestMismatch")
                    return
                }
                meta = meta.copy(
                    hostTransferId = hostId,
                    bytesTotal = maxOf(meta.bytesTotal, total),
                    sourceSha256 = res.str("sha256") ?: meta.sourceSha256,
                    sourceSize = total,
                    sourceMtimeNs = res.long("mtime_ns"),
                )
                if (transferMeta.replace(id, meta) == null) {
                    closeDownloadBestEffort(handle, binding, hostId)
                    return
                }
                updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
            }
        }

        val hostTransferId = meta.hostTransferId ?: return
        val expectedSha256 = meta.sourceSha256
        val document = meta.document
        var actualSha256: String? = null
        while (true) {
            if (isFilesDeadlineElapsed()) {
                closeDownloadBestEffort(handle, binding, hostTransferId)
                expireFilesSession()
                return
            }
            val active = _state.value.files.queue.firstOrNull { it.id == id } ?: return
            if (active.state != TransferState.RUNNING) {
                closeDownloadBestEffort(handle, binding, hostTransferId)
                return
            }
            val startedNs = System.nanoTime()
            val pfd = obtainTransferFd(active, meta)
            if (pfd == null) {
                closeDownloadBestEffort(handle, binding, hostTransferId)
                failTransfer(id, TransferError.NATIVE_UNAVAILABLE, "files.error.fdUnavailable")
                return
            }
            val prevOffset = meta.bytesCommitted
            val readReq = RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_READ,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("transfer_id", hostTransferId)
                    put("offset", prevOffset)
                    if (document != null) put("length", (meta.bytesTotal - prevOffset).coerceIn(1L, TransferQueue.MAX_CHUNK_BYTES.toLong()))
                },
            )
            val readRes = safeCall(handle, readReq, pfd)
            when (readRes) {
                is RemoteCallResult.Error -> {
                    closeDownloadBestEffort(handle, binding, hostTransferId)
                    handleTransferCallError(id, readRes)
                    return
                }
                is RemoteCallResult.Ok -> {
                    val res = readRes.result
                    val total = res.long("total_bytes") ?: res.long("size") ?: meta.bytesTotal
                    val nextOffset = res.long("next_offset") ?: res.long("bytes_written") ?: res.long("offset") ?: res.long("bytes_read")?.let { prevOffset + it } ?: prevOffset
                    val eof = res.bool("eof") == true || res.bool("done") == true
                    if (document != null && (nextOffset !in prevOffset..meta.bytesTotal || eof != (nextOffset == meta.bytesTotal))) {
                        closeDownloadBestEffort(handle, binding, hostTransferId)
                        failTransfer(id, TransferError.INTEGRITY, "files.error.digestMismatch")
                        return
                    }
                    res.str("sha256")?.let { actualSha256 = it }
                    meta = meta.copy(
                        bytesTotal = maxOf(meta.bytesTotal, total, nextOffset),
                        bytesCommitted = maxOf(prevOffset, nextOffset),
                        sourceSha256 = actualSha256 ?: expectedSha256,
                    )
                    if (transferMeta.replace(id, meta) == null) return
                    updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
                    paceTransfer(active, nextOffset - prevOffset, startedNs)
                    val after = _state.value.files.queue.firstOrNull { it.id == id } ?: return
                    if (after.state != TransferState.RUNNING) {
                        closeDownloadBestEffort(handle, binding, hostTransferId)
                        return
                    }
                    if (eof || (meta.bytesTotal > 0 && meta.bytesCommitted >= meta.bytesTotal)) break
                    if (nextOffset <= prevOffset) {
                        closeDownloadBestEffort(handle, binding, hostTransferId)
                        failTransfer(id, TransferError.NETWORK, "errors.networkUnreachable")
                        return
                    }
                }
            }
        }

        if (transitionTransfer(id, TransferQueue::onVerifying) == null) {
            closeDownloadBestEffort(handle, binding, hostTransferId)
            return
        }

        if ((expectedSha256 != null && actualSha256 != null && !actualSha256.equals(expectedSha256, ignoreCase = true)) ||
            (document != null && document.digest(meta.bytesTotal) != expectedSha256)
        ) {
            closeDownloadBestEffort(handle, binding, hostTransferId)
            failTransfer(id, TransferError.INTEGRITY, "files.error.digestMismatch")
            return
        }

        if (transitionTransfer(id, TransferQueue::onCommitting) == null) {
            closeDownloadBestEffort(handle, binding, hostTransferId)
            return
        }

        val closeRes = safeCall(
            handle,
            RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_CLOSE,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("transfer_id", hostTransferId)
                },
            ),
        )
        when (closeRes) {
            is RemoteCallResult.Error -> handleTransferCallError(id, closeRes)
            is RemoteCallResult.Ok -> {
                document?.publish(meta.bytesTotal) {
                    !isFilesDeadlineElapsed() && _state.value.files.queue.any { it.id == id && it.state == TransferState.COMMITTING }
                }
                val savedUri = document?.takeIf { it.published }?.destinationUri?.toString()
                val savedDisplayName = document?.takeIf { it.published }?.savedDisplayName
                _state.update { s ->
                    val completed = TransferQueue.onCompleted(s.files.queue, id).queue.map { q ->
                        if (q.id == id && !savedDisplayName.isNullOrBlank()) q.copy(displayName = savedDisplayName) else q
                    }
                    s.copy(
                        files = s.files.copy(
                            queue = completed,
                            savedDownloads = if (savedUri != null) s.files.savedDownloads + (id to savedUri) else s.files.savedDownloads,
                        ),
                    )
                }
                releaseTransfer(id)
            }
        }
    }

    private fun obtainTransferFd(item: TransferItem, meta: ActiveTransferMeta): ParcelFileDescriptor? =
        meta.document?.borrowAt(meta.bytesCommitted) ?: meta.fdProvider?.invoke() ?: transferFdProvider?.invoke(item)

    private fun releaseTransfer(id: String): ActiveTransferMeta? = transferMeta.remove(id)?.also {
        runCatching { it.document?.close() }
    }

    // A UI action must preserve progress and state changes from both concurrent workers.
    private inline fun changeQueue(change: (List<TransferItem>) -> QueueMutation.Updated): QueueMutation.Updated {
        while (true) {
            val state = _state.value
            val updated = change(state.files.queue)
            if (updated.rejected != null || _state.compareAndSet(state, state.copy(files = state.files.copy(queue = updated.queue)))) {
                return updated
            }
        }
    }

    private fun transitionTransfer(id: String, change: (List<TransferItem>, String) -> QueueMutation.Updated): TransferItem? =
        changeQueue { change(it, id) }.takeIf { it.rejected == null }?.item

    private fun clearFilesAndTransfers(expectedToken: Long? = null): Boolean {
        if (!closeFilesInternal(expectedToken)) return false
        transferMeta.keys.toList().forEach { releaseTransfer(it) }
        return true
    }

    private suspend fun paceTransfer(item: TransferItem, bytes: Long, startedNs: Long) {
        val limit = item.rateLimitBytesPerSecond
        if (limit > 0 && bytes in 1..TransferQueue.MAX_CHUNK_BYTES.toLong()) {
            val remaining = bytes * 1000 / limit - (System.nanoTime() - startedNs) / 1_000_000L
            if (remaining > 0) delay(remaining)
        }
    }

    // callWithFd owns the duplicate and closes the detached descriptor on every path.
    private fun safeCall(handle: RemoteSessionHandle, requestJson: String, pfd: ParcelFileDescriptor? = null): RemoteCallResult {
        val result = try {
            if (pfd == null) handle.call(requestJson) else handle.callWithFd(pfd, requestJson)
        } catch (_: Throwable) {
            RemoteCallResult.Error("internal_error", RemoteProtocol.errorKey("internal_error"))
        }
        if (result is RemoteCallResult.Error &&
            (result.code == "invalid_handle" || result.code == "handle_stale" || result.code == "engine_destroyed")
        ) {
            // An interrupted call can return after a retry already owns a new handle.
            synchronized(filesLock) {
                when {
                    directoryHandle === handle -> directoryHandle = null
                    transferHandle === handle -> transferHandle = null
                    else -> return result
                }
            }
            runCatching { handle.close() }
        }
        return result
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.putSubsystemConn(binding: TargetBinding, opening: Boolean = false) {
        put("target_id", binding.targetId)
        put("host", if (fixtureTransport) "127.0.0.1" else binding.addresses.firstOrNull().orEmpty())
        put("port", if (fixtureTransport && opening) 5901 else 22380)
        put("ssh_host_fingerprint", if (fixtureTransport) "SHA256:fixture" else binding.sshHostFingerprint)
        // Only open requests accept transport and grant metadata.
        if (opening) {
            put("transport", if (fixtureTransport) "tcp" else "ssh")
            put("certificate_revision", binding.certificateRevision)
            put("certificate_id", binding.certificateId)
            put("files_grant", binding.grant.files.wire)
        }
    }

    private fun joinRemoteRelativePath(dir: String, name: String): String {
        val d = dir.trim('/')
        return if (d.isEmpty()) name.trimStart('/') else "$d/${name.trimStart('/')}"
    }

    private fun abortUploadBestEffort(handle: RemoteSessionHandle, binding: TargetBinding, hostTransferId: String) {
        safeCall(
            handle,
            RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_UPLOAD_ABORT,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("transfer_id", hostTransferId)
                },
            ),
        )
    }

    private fun closeDownloadBestEffort(handle: RemoteSessionHandle, binding: TargetBinding, hostTransferId: String) {
        safeCall(
            handle,
            RemoteProtocol.request(
                RemoteProtocol.OP_TRANSFER_DOWNLOAD_CLOSE,
                buildJsonObject {
                    putSubsystemConn(binding)
                    put("transfer_id", hostTransferId)
                },
            ),
        )
    }

    private fun updateTransferProgress(id: String, bytesTotal: Long, bytesCommitted: Long) {
        _state.update { s ->
            val adjusted = s.files.queue.map { q ->
                if (q.id == id && bytesTotal > q.bytesTotal) q.copy(bytesTotal = bytesTotal) else q
            }
            val progressed = if (adjusted.firstOrNull { it.id == id }?.state == TransferState.RUNNING) {
                TransferQueue.onProgress(adjusted, id, bytesCommitted).queue
            } else {
                adjusted
            }
            s.copy(files = s.files.copy(queue = progressed))
        }
    }

    private fun uploadUnconfirmed(id: String) {
        failTransfer(id, TransferError.UPLOAD_UNCONFIRMED, "files.error.uploadUnconfirmed")
        releaseTransfer(id)
    }

    private fun handleTransferCallError(id: String, error: RemoteCallResult.Error) {
        val mapped = TransferError.fromCode(error.code)
        failTransfer(id, mapped, transferErrorNoticeKey(mapped, error.errorKey))
    }

    private fun failTransfer(id: String, error: TransferError, noticeKey: String) {
        _state.update { s ->
            val failed = TransferQueue.onFailed(s.files.queue, id, error)
            if (failed.rejected != null) s else s.copy(files = s.files.copy(queue = failed.queue, noticeKey = noticeKey))
        }
    }

    private fun transferErrorNoticeKey(error: TransferError, fallback: String): String = when (error) {
        TransferError.CONFLICT_DESTINATION_EXISTS -> "files.error.conflict"
        TransferError.BINDING_MISMATCH -> "files.error.unauthorizedBinding"
        TransferError.HOST_TRANSFER_EXPIRED -> "files.error.transferNotFound"
        TransferError.PREFIX_MISMATCH -> "files.error.prefixMismatch"
        TransferError.SOURCE_CHANGED -> "files.error.sourceChanged"
        TransferError.INTEGRITY -> "files.error.digestMismatch"
        TransferError.NOT_CONFIGURED -> RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY
        TransferError.NATIVE_UNAVAILABLE -> "errors.remoteNativeUnavailable"
        TransferError.PERMISSION_DENIED -> "files.error.noGrant"
        else -> fallback
    }

    private fun advanceQueue() {
        val queue = _state.value.files.queue
        for (direction in TransferDirection.entries) {
            val next = TransferQueue.nextRunnable(queue, direction) ?: continue
            startTransfer(next.id)
        }
    }

    fun pauseTransfer(id: String) {
        val item = transitionTransfer(id, TransferQueue::pause) ?: return
        val meta = transferMeta[id] ?: return
        val hostTransferId = meta.hostTransferId ?: return
        if (meta.document != null) return // The active worker parks at the next chunk boundary.
        if (targetAccessError != null) return
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == meta.targetId } ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding)
            if (session !is FilesSessionResult.Ready) return@launch
            if (item.direction == TransferDirection.UPLOAD) {
                val status = safeCall(
                    session.handle,
                    RemoteProtocol.request(
                        RemoteProtocol.OP_TRANSFER_UPLOAD_STATUS,
                        buildJsonObject {
                            putSubsystemConn(binding)
                            put("transfer_id", hostTransferId)
                        },
                    ),
                )
                if (status is RemoteCallResult.Ok) {
                    val res = status.result
                    val committed = res.long("bytes_committed") ?: res.long("offset") ?: meta.bytesCommitted
                    val total = res.long("total_bytes") ?: res.long("size") ?: meta.bytesTotal
                    transferMeta.computeIfPresent(id) { _, existing ->
                        existing.copy(
                            bytesTotal = maxOf(existing.bytesTotal, total),
                            bytesCommitted = maxOf(existing.bytesCommitted, committed),
                            prefixSha256 = res.str("prefix_sha256") ?: existing.prefixSha256,
                        )
                    }
                    updateTransferProgress(id, maxOf(meta.bytesTotal, total), maxOf(meta.bytesCommitted, committed))
                }
            } else {
                closeDownloadBestEffort(session.handle, binding, hostTransferId)
            }
        }
    }

    fun resumeTransfer(id: String) {
        transitionTransfer(id, TransferQueue::resume) ?: return
        _state.update { s -> s.copy(files = s.files.copy(pausedWhileAway = false)) }
        advanceQueue()
    }

    fun cancelTransfer(id: String) {
        val cancelledItem = transitionTransfer(id, TransferQueue::cancel) ?: return
        val meta = releaseTransfer(id)
        if (TransferQueue.requiresHostAbort(cancelledItem) ||
            (cancelledItem.direction == TransferDirection.UPLOAD && meta?.hostTransferId != null)
        ) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.notice.hostAbortRequested")) }
        }
        val hostTransferId = meta?.hostTransferId ?: return
        if (targetAccessError != null) return
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == meta.targetId } ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding)
            if (session !is FilesSessionResult.Ready) return@launch
            if (cancelledItem.direction == TransferDirection.UPLOAD) {
                abortUploadBestEffort(session.handle, binding, hostTransferId)
            } else {
                closeDownloadBestEffort(session.handle, binding, hostTransferId)
            }
        }
    }

    fun retryTransfer(id: String) {
        val mutation = changeQueue { TransferQueue.retry(it, id) }
        if (mutation.rejected != null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = if (mutation.rejected == "conflict_requires_choice") "files.error.conflict" else "files.error.notRetryable")) }
            return
        }
        restartTransfer(id)
    }

    private fun restartTransfer(id: String) {
        transferMeta.computeIfPresent(id) { _, existing ->
            existing.copy(hostTransferId = null, bytesCommitted = 0, prefixSha256 = null, sourceSha256 = null)
        }
        advanceQueue()
    }

    fun removeTransfer(id: String) {
        val next = changeQueue { QueueMutation.Updated(TransferQueue.remove(it, id)) }
        if (next.queue.none { it.id == id }) {
            releaseTransfer(id)
            _state.update { it.copy(files = it.files.copy(savedDownloads = it.files.savedDownloads - id)) }
        }
    }

    fun resolveTransferConflict(id: String, choice: ConflictChoice, newName: String? = null) {
        val mutation = changeQueue { TransferQueue.resolveConflict(it, id, choice, newName) }
        if (mutation.rejected != null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = if (mutation.rejected == "invalid_name") "files.error.invalidName" else "files.error.generic")) }
            return
        }
        _state.update { it.copy(files = it.files.copy(noticeKey = null)) }
        if (choice == ConflictChoice.RENAME) restartTransfer(id) else releaseTransfer(id)
    }

    /** needs_reselect: after the user re-picks the folder/file, resume only when bindings match. */
    fun reselectTransfer(id: String) = reselectTransfer(id, null)

    internal fun reselectTransfer(id: String, fdProvider: (() -> ParcelFileDescriptor?)?) {
        val st = _state.value
        val item = st.files.queue.firstOrNull { it.id == id } ?: return
        if (item.state != TransferState.NEEDS_RESELECT) return
        targetAccessError?.let { error ->
            _state.update { it.copy(files = it.files.copy(noticeKey = error.noticeKey)) }
            return
        }
        val meta = transferMeta[id]
        val hostTransferId = meta?.hostTransferId
        val binding = st.remoteTargets.firstOrNull { it.targetId == (meta?.targetId ?: st.files.targetId) }
        if (meta == null || hostTransferId == null || binding == null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.notice.reselectUnavailable")) }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding)
            if (session is FilesSessionResult.Failed) {
                val mapped = TransferError.fromCode(session.code)
                _state.update { s ->
                    s.copy(files = s.files.copy(noticeKey = transferErrorNoticeKey(mapped, session.errorKey)))
                }
                return@launch
            }
            val handle = (session as FilesSessionResult.Ready).handle
            val status = safeCall(
                handle,
                RemoteProtocol.request(
                    RemoteProtocol.OP_TRANSFER_UPLOAD_STATUS,
                    buildJsonObject {
                        putSubsystemConn(binding)
                        put("transfer_id", hostTransferId)
                    },
                ),
            )
            when (status) {
                is RemoteCallResult.Error -> {
                    when (val mapped = TransferError.fromCode(status.code)) {
                        TransferError.HOST_TRANSFER_EXPIRED -> {
                            releaseTransfer(id)
                            _state.update { s ->
                                s.copy(
                                    files = s.files.copy(
                                        queue = TransferQueue.applyReselect(s.files.queue, id, test.ownmesh.app.domain.ReselectOutcome.HOST_EXPIRED_RESTART).queue,
                                        noticeKey = "files.error.transferNotFound",
                                    ),
                                )
                            }
                        }
                        TransferError.PREFIX_MISMATCH -> {
                            transferMeta[id] = meta.copy(hostTransferId = null, bytesCommitted = 0, prefixSha256 = null, fdProvider = fdProvider ?: meta.fdProvider)
                            _state.update { s ->
                                s.copy(
                                    files = s.files.copy(
                                        queue = TransferQueue.applyReselect(s.files.queue, id, test.ownmesh.app.domain.ReselectOutcome.PREFIX_MISMATCH_RESTART).queue,
                                        noticeKey = "files.error.prefixMismatch",
                                    ),
                                )
                            }
                        }
                        TransferError.NOT_CONFIGURED, TransferError.NATIVE_UNAVAILABLE -> _state.update { s ->
                            s.copy(files = s.files.copy(noticeKey = transferErrorNoticeKey(mapped, status.errorKey)))
                        }
                        else -> failTransfer(id, mapped, transferErrorNoticeKey(mapped, status.errorKey))
                    }
                }
                is RemoteCallResult.Ok -> {
                    val res = status.result
                    val returnedId = res.str("transfer_id")
                    val consistent = returnedId == null || returnedId == hostTransferId
                    val stateStr = res.str("state")?.lowercase()
                    val terminalHostState = stateStr == "aborted" || stateStr == "expired" || stateStr == "committed"
                    val hostValid = !terminalHostState && (res.bool("valid") ?: res.bool("exists") ?: true)
                    val hostBinding = res.str("binding_hash")
                    val bindingMatches = meta.bindingHash == null || hostBinding == null || hostBinding == meta.bindingHash
                    val hostSize = res.long("source_size") ?: res.long("size")
                    val sizeMatches = meta.sourceSize == null || hostSize == null || hostSize == meta.sourceSize
                    val hostMtime = res.long("source_mtime_ns")
                    val mtimeMatches = meta.sourceMtimeNs == null || hostMtime == null || hostMtime == meta.sourceMtimeNs
                    val hostPrefix = res.str("prefix_sha256")
                    val prefixMatches = meta.prefixSha256 == null || hostPrefix == null || hostPrefix == meta.prefixSha256
                    val outcome = TransferQueue.reselectOutcome(
                        bindingHashMatches = bindingMatches,
                        sourceSizeAndMtimeMatch = sizeMatches && mtimeMatches,
                        prefixDigestMatches = prefixMatches,
                        hostRecordValid = hostValid,
                        hostResponseConsistent = consistent,
                    )
                    if (outcome == test.ownmesh.app.domain.ReselectOutcome.RESUME_FROM_PREFIX) {
                        transferMeta[id] = meta.copy(fdProvider = fdProvider ?: meta.fdProvider)
                    } else if (outcome == test.ownmesh.app.domain.ReselectOutcome.PREFIX_MISMATCH_RESTART ||
                        outcome == test.ownmesh.app.domain.ReselectOutcome.WRONG_SELECTION_RESTART
                    ) {
                        transferMeta[id] = meta.copy(
                            hostTransferId = null,
                            bytesCommitted = 0,
                            prefixSha256 = null,
                            fdProvider = fdProvider ?: meta.fdProvider,
                        )
                    } else {
                        releaseTransfer(id)
                    }
                    _state.update { s ->
                        val nextNotice = when (outcome) {
                            test.ownmesh.app.domain.ReselectOutcome.RESUME_FROM_PREFIX -> null
                            test.ownmesh.app.domain.ReselectOutcome.HOST_EXPIRED_RESTART -> "files.error.transferNotFound"
                            test.ownmesh.app.domain.ReselectOutcome.PREFIX_MISMATCH_RESTART -> "files.error.prefixMismatch"
                            test.ownmesh.app.domain.ReselectOutcome.WRONG_SELECTION_RESTART -> "files.error.unauthorizedBinding"
                            test.ownmesh.app.domain.ReselectOutcome.FAIL_CLOSED -> "files.error.generic"
                        }
                        s.copy(files = s.files.copy(queue = TransferQueue.applyReselect(s.files.queue, id, outcome).queue, noticeKey = nextNotice))
                    }
                    if (outcome == test.ownmesh.app.domain.ReselectOutcome.RESUME_FROM_PREFIX ||
                        outcome == test.ownmesh.app.domain.ReselectOutcome.PREFIX_MISMATCH_RESTART ||
                        outcome == test.ownmesh.app.domain.ReselectOutcome.WRONG_SELECTION_RESTART
                    ) {
                        advanceQueue()
                    }
                }
            }
        }
    }

    internal fun seedTransferMetaForTest(
        id: String,
        targetId: String,
        hostTransferId: String,
        bytesTotal: Long,
        bytesCommitted: Long,
        prefixSha256: String? = null,
        sourceSize: Long? = null,
        sourceMtimeNs: Long? = null,
        bindingHash: String? = null,
        remotePath: String = "",
        fdProvider: (() -> ParcelFileDescriptor?)? = null,
    ) {
        transferMeta[id] = ActiveTransferMeta(
            targetId = targetId,
            remotePath = remotePath,
            hostTransferId = hostTransferId,
            bytesTotal = bytesTotal,
            bytesCommitted = bytesCommitted,
            prefixSha256 = prefixSha256,
            sourceSize = sourceSize,
            sourceMtimeNs = sourceMtimeNs,
            bindingHash = bindingHash,
            fdProvider = fdProvider,
        )
    }

    internal fun seedFilesTargetForTest(binding: TargetBinding) {
        _state.update { s ->
            s.copy(
                remoteTargets = listOf(binding),
                inventoryVerifiedAt = clock(),
                files = s.files.copy(
                    targetId = binding.targetId,
                    readOnly = !binding.grant.canWriteFiles,
                    engineAvailable = container.remoteEngine.isAvailable(),
                ),
            )
        }
    }

    internal fun seedTransferItemForTest(item: TransferItem) {
        _state.update { s -> s.copy(files = s.files.copy(queue = s.files.queue + item)) }
    }

    fun markTransferNeedsReselectForTest(id: String) {
        _state.update { s -> s.copy(files = s.files.copy(queue = TransferQueue.markNeedsReselect(s.files.queue, id).queue)) }
    }

    fun setRateLimit(bytesPerSecond: Long) {
        _state.update { s ->
            s.copy(
                files = s.files.copy(
                    rateLimitBps = bytesPerSecond.coerceAtLeast(0),
                    queue = s.files.queue.map { it.copy(rateLimitBytesPerSecond = bytesPerSecond.coerceAtLeast(0)) },
                ),
            )
        }
    }

    private fun closeFilesInternal(expectedToken: Long? = null): Boolean {
        val handles: List<RemoteSessionHandle>
        synchronized(filesLock) {
            if (expectedToken != null && filesSessionToken != expectedToken) return false
            synchronized(expiryLock) {
                if (expectedToken != null && !isFilesDeadlineElapsed()) return false
                filesExpiryJob?.cancel()
                filesExpiryJob = null
                filesSessionDeadline = null
            }
            filesSessionToken += 1L
            handles = listOfNotNull(directoryHandle, transferHandle)
            directoryHandle = null
            transferHandle = null
            filesTargetId = null
            browseFence.invalidate()
        }
        handles.forEach { runCatching { it.close() } }
        return true
    }

    fun dismissFilesNotice() { _state.update { it.copy(files = it.files.copy(noticeKey = null)) } }
    fun showFilesNotice(key: String) { _state.update { it.copy(files = it.files.copy(noticeKey = key)) } }

    // ------------------------------------------------------------------ lifecycle (background / foreground)

    fun onAppBackground() {
        vpnRecovery?.cancel()
        releaseHeldInput()
        inForeground = false
        if (_state.value.remote.stage == RemoteStage.RECONNECTING) failRemote("transport_lost")
        pollJob?.cancel()
        _state.update { s ->
            val remote = RemoteDesktopPolicy.onBackground(s.remote).copy(modifiers = ModifierLatch.NONE)
            val pausedQueue = TransferQueue.pauseForBackground(s.files.queue)
            val paused = pausedQueue != s.files.queue
            s.copy(
                remote = remote,
                files = s.files.copy(queue = pausedQueue, pausedWhileAway = s.files.pausedWhileAway || paused),
            )
        }
    }

    fun onAppForeground() {
        inForeground = true
        _state.update { it.copy(remote = RemoteDesktopPolicy.onForeground(it.remote)) }
        enforceSessionDeadlinesNow()
        val st = _state.value
        if (st.hasConfirmedProfile && st.vpn.snapshot.isRunning) {
            viewModelScope.launch { container.vpnController.refreshSnapshot() }
        }
        val now = clock().toEpochMilli()
        if (st.authenticated && !st.refreshing && !st.restoreQuarantined && now - lastDataRefreshMs > 5_000L) {
            lastDataRefreshMs = now
            // A passive resume must not invalidate an in-flight denial or quarantine.
            if (!st.devicesLoading) viewModelScope.launch { loadDevicesAndInventory() }
        }
        if (st.onboarding.stage == OnboardingStage.POLLING_FINAL && container.vpnController.snapshot.value.isRunning) {
            launchPollingFinal()
        }
    }

    override fun onCleared() {
        pollJob?.cancel()
        closeRemoteInternal()
        clearFilesAndTransfers()
        container.vpnController.close()
        super.onCleared()
    }
}

internal fun verificationFailureKey(code: String, fallback: String): String = when (code) {
    "bundle_signature_verifier_unavailable", "signature_verifier_unavailable" -> "errors.signatureVerifierUnavailable"
    else -> fallback
}

internal fun buildPairingChallengeBody(purpose: String, sshPublic: String? = null): JsonObject = buildJsonObject {
    put("purpose", purpose)
    if (sshPublic != null) put("sshPublic", sshPublic)
}

internal fun buildPairingRegisterBody(
    nonce: String,
    publicKey: String,
    signature: String,
    sshPublic: String?,
    label: String,
): JsonObject = buildJsonObject {
    put("purpose", "register")
    put("nonce", nonce)
    put("public", publicKey)
    put("signature", signature)
    if (sshPublic != null) put("sshPublic", sshPublic)
    put("label", label)
}
