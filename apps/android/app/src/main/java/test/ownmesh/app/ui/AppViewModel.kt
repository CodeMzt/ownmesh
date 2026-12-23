// SPDX-License-Identifier: GPL-3.0-or-later
package test.ownmesh.app.ui

import android.app.Application
import android.net.Uri
import android.os.ParcelFileDescriptor
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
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
import test.ownmesh.app.data.secure.StorageUnavailableException
import test.ownmesh.app.data.store.FetchPurpose
import test.ownmesh.app.data.store.OnboardingRecord
import test.ownmesh.app.data.store.purged
import test.ownmesh.app.data.store.replaceIfCurrent
import test.ownmesh.app.data.store.sameEnrollment
import test.ownmesh.app.data.store.RecordMapper
import test.ownmesh.app.data.store.StoredProfileSlot
import test.ownmesh.app.domain.AccessGrant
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
) : AndroidViewModel(application) {
    constructor(application: Application) : this(
        application,
        (application as OwnMeshApplication).container,
        true,
        { RemoteFrameSink(it) },
        false,
        null,
    )

    internal constructor(
        application: Application,
        remoteEngine: RemoteEngine,
        fixtureTransport: Boolean = false,
        frameSinkFactory: (RemoteSessionHandle) -> RemoteFrameSinkLike = { RemoteFrameSink(it) },
        transferFdProvider: ((TransferItem) -> ParcelFileDescriptor?)? = null,
    ) : this(application, RemoteOnlyContainer(remoteEngine), false, frameSinkFactory, fixtureTransport, transferFdProvider)

    private val _state = MutableStateFlow(AppUiState())
    val state: StateFlow<AppUiState> = _state.asStateFlow()

    private var pendingStepUpAction: (suspend () -> Unit)? = null
    private var pendingStepUpLabelKey: String? = null
    private val deviceWriteLedger = DeviceIntentLedger()
    private var deviceWriteScope: DeviceWriteScope? = null
    private var pollJob: Job? = null
    private var remoteHandle: RemoteSessionHandle? = null
    private var remoteFrameSink: RemoteFrameSinkLike? = null
    private var remoteFrameJob: Job? = null
    private val _remoteFrame = MutableStateFlow<FrameSnapshot?>(null)
    val remoteFrame: StateFlow<FrameSnapshot?> = _remoteFrame.asStateFlow()
    private val remoteFence = RemoteSessionFence()
    private val filesLock = Any()
    private var filesHandle: RemoteSessionHandle? = null
    private var filesTargetId: String? = null
    private val transferMeta = ConcurrentHashMap<String, ActiveTransferMeta>()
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
                container.vpnController.binding.collect {
                    _state.update { it.copy(vpn = container.vpnController.uiState()) }
                }
            }
            // 1 Hz ticker: ages snapshots to "unknown" after 10 s and updates relative timestamps.
            viewModelScope.launch {
                while (isActive) {
                    delay(1000)
                    _state.update { s ->
                        val next = container.vpnController.uiState()
                        s.copy(vpn = next)
                    }
                }
            }
            startup()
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
            record?.controlCa?.let { container.tlsPins.pin(record.origin, it) }
            _state.update { s ->
                s.copy(
                    booting = false,
                    record = record,
                    inventory = record?.let { initialTrustState(it) } ?: InventoryTrustState(),
                    vpn = container.vpnController.uiState(),
                )
            }
            if (record != null && container.api.hasBaseUrl()) {
                // The cookie lives in memory only, so this normally returns authenticated=false
                // after process death; a still-valid session restores the console without a login.
                runCatching { container.api.getSession() }.onSuccess { dto ->
                    if (dto.authenticated) onLoggedIn(dto)
                }.onFailure { e ->
                    if (e is ApiException && e.problem?.code == "session_invalid") Unit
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

    private fun onVpnSnapshotChanged(snapshot: VpnSnapshot) {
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
        val st = _state.value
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
                                if (!confirmAdoptedOnRunning(st.kindIsOverlay() && !egress || snapshot.overlayOnly)) {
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

    private fun AppUiState.kindIsOverlay(): Boolean = (onboarding.kind ?: record?.deviceKindEnum)?.isOverlay ?: false

    /** On final RUNNING, promote the candidate profile slot to confirmed (atomic switch). */
    private fun confirmAdoptedOnRunning(overlayOnly: Boolean): Boolean {
        val record = container.record ?: return false
        val candidate = record.candidate?.takeIf { it.phase == "final" } ?: return false
        val confirmed = candidate.copy(egressAvailable = !overlayOnly && candidate.egressAvailable, overlayOnly = overlayOnly)
        val updated = record.copy(
            confirmed = confirmed,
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
    fun setAutoReconnect(enabled: Boolean) { viewModelScope.launch { container.preferences.setAutoReconnect(enabled) } }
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
            s.copy(
                onboardingForm = OnboardingForm.input(uri.trim()),
                pendingBundle = null,
                onboardingErrorKey = null,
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
        if (_state.value.onboardingBusy) return
        _state.update { it.copy(onboardingForm = null, pendingBundle = null, onboardingErrorKey = null, manualBundleText = "", onboardingErrorDetail = null) }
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
        _state.update {
            it.copy(
                onboardingBusy = true,
                onboardingErrorKey = null,
                onboardingErrorDetail = null,
                pendingBundle = null,
                onboardingForm = form.copy(fetchConfirmed = true, stage = OnboardingForm.Stage.FETCHING),
            )
        }
        viewModelScope.launch {
            val outcome = container.portalFetcher.fetchBootstrap(locator.portalOrigin, locator.bootstrapId)
            when (outcome) {
                is BootstrapFetchOutcome.Ok -> {
                    val now = Instant.now()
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
                                onboardingErrorKey = "errors.bundleInvalid",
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
        when (val verified = BundleVerifier.verify(text, null, Instant.now(), AndroidEd25519)) {
            is BundleVerification.Verified -> _state.update {
                it.copy(
                    pendingBundle = verified.bundle,
                    onboardingErrorKey = null,
                    onboardingErrorDetail = null,
                    onboardingForm = OnboardingForm(stage = OnboardingForm.Stage.REVIEW_BUNDLE),
                )
            }
            is BundleVerification.Rejected -> _state.update {
                it.copy(pendingBundle = null, onboardingErrorKey = "errors.bundleInvalid", onboardingErrorDetail = verified.code)
            }
        }
    }

    /** Full §4.3 confirmation: store the verified record atomically, then start the lifecycle. */
    fun confirmBundleAndOnboard() {
        val st = _state.value
        val bundle = st.pendingBundle ?: return
        if (st.onboardingBusy) return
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
            if (container.record?.revision != record.revision) return@launch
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
            if (container.record?.revision != record.revision) return@launch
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
                            requestVpnApplyForFinal()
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
        // Join tunnel start requires VPN consent (VpnService.prepare) from the foreground UI.
        vpnEventGuardMs = System.currentTimeMillis()
        _state.update { s ->
            val nonce = s.vpnConsentNonce + 1
            s.copy(vpnConsentNonce = nonce, vpnConsentPrompt = VpnConsentPrompt(nonce, VpnConsentPurpose.ONBOARDING, userInitiated = true))
        }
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

    /** Uniform 404 on /sub: stop polling, purge profiles/token, require a new bundle. */
    private fun purgeProfilesAfterUnavailable() {
        pollJob?.cancel()
        val record = container.record ?: return
        if (!saveRecord(record.purged())) {
            // The service tombstone blocks future starts. Also remove secrets from the live UI.
            container.record = null
            _state.update { it.copy(record = null, actionNotice = ActionNotice.Message("errors.storageUnavailable")) }
        }
        _state.update { it.copy(onboardingBusy = false, refreshing = false) }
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
        if (_state.value.onboardingBusy) return
        reduceOnboarding(OnboardingEvent.Retry)
        when (_state.value.onboarding.stage) {
            OnboardingStage.POLLING_FINAL -> {
                // Join was consumed earlier; polling continues with the durable token only.
                viewModelScope.launch {
                    if (!container.vpnController.snapshot.value.isRunning) {
                        val ok = container.vpnController.connect(userInitiated = false)
                        if (!ok) {
                            reduceOnboarding(OnboardingEvent.JoinStarted(false, engineUnavailable = true))
                            return@launch
                        }
                        vpnEventGuardMs = System.currentTimeMillis()
                    } else {
                        launchPollingFinal()
                    }
                }
            }
            else -> advanceOnboarding()
        }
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
        _state.update { it.copy(onboardingBusy = false) }
    }

    /** Explicit refresh while RUNNING (egress activation, subscription_rev bump, manual). */
    fun refreshProfile() {
        val st = _state.value
        val record = container.record ?: return
        if (st.onboarding.stage != OnboardingStage.RUNNING || st.refreshing) return
        _state.update { it.copy(refreshing = true) }
        viewModelScope.launch {
            val confirmed = record.confirmed
            val outcome = fetchSubscriptionSmart(record, FetchPurpose.REFRESH)
            _state.update { it.copy(refreshing = false) }
            if (container.record?.revision != record.revision) return@launch
            when (outcome) {
                SubscriptionFetchOutcome.NotModified -> reduceOnboarding(OnboardingEvent.RefreshResult(ok = true, egressAvailable = st.onboarding.egressAvailable, notModified = true))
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
                        expectedStateDirectory = confirmed?.stateDirectory,
                    )
                    when (val validation = ProfileValidator.validate(outcome.profileJson, ctx)) {
                        is ProfileValidation.Valid -> {
                            val slot = RecordMapper.slot(ProfilePhase.FINAL, validation.profile, outcome.profileJson, outcome.etag, record.subscriptionRev, System.currentTimeMillis())
                            if (confirmed?.rawJson == slot.rawJson) {
                                saveRecord(record.copy(confirmed = slot, lastRefreshAtMs = System.currentTimeMillis()))
                                return@launch
                            }
                            if (!saveRecord(record.copy(candidate = slot))) return@launch
                            reduceOnboarding(OnboardingEvent.RefreshResult(true, validation.profile.egressAvailable, profileChanged = true))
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
    }

    // ------------------------------------------------------------------ VPN consent & manual control

    fun onVpnConsentResult(granted: Boolean) {
        val st = _state.value
        val prompt = st.vpnConsentPrompt ?: return
        _state.update { it.copy(vpnConsentPrompt = null) }
        if (!granted) {
            if (prompt.purpose == VpnConsentPurpose.ONBOARDING) {
                reduceOnboarding(OnboardingEvent.Failed(OnboardingError.CONSENT_DENIED, retryable = false))
            } else {
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.vpnConsentRequired")) }
            }
            return
        }
        if (prompt.purpose == VpnConsentPurpose.ONBOARDING) vpnEventGuardMs = System.currentTimeMillis()
        viewModelScope.launch {
            val ok = container.vpnController.connect(prompt.userInitiated)
            if (!ok) {
                if (prompt.purpose == VpnConsentPurpose.ONBOARDING) reduceOnboarding(OnboardingEvent.Failed(OnboardingError.VPN_ENGINE_UNAVAILABLE, retryable = false))
                else _state.update { it.copy(actionNotice = ActionNotice.Message("errors.vpnEngineUnavailable")) }
            }
        }
    }

    fun requestManualConnect() {
        val st = _state.value
        val record = container.record
        if (record == null || record.profilesPurged || (record.confirmed == null && record.candidate == null)) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("errors.noProfile")) }
            return
        }
        if (st.vpnConsentPrompt != null) return
        vpnEventGuardMs = System.currentTimeMillis()
        _state.update { s ->
            val nonce = s.vpnConsentNonce + 1
            s.copy(vpnConsentNonce = nonce, vpnConsentPrompt = VpnConsentPrompt(nonce, VpnConsentPurpose.MANUAL, userInitiated = true))
        }
    }

    fun disconnectVpn() {
        pollJob?.cancel()
        viewModelScope.launch {
            container.vpnController.disconnect()
            val stage = _state.value.onboarding.stage
            if (stage == OnboardingStage.POLLING_FINAL || stage == OnboardingStage.RUNNING || stage == OnboardingStage.STARTING_JOIN) {
                reduceOnboarding(OnboardingEvent.Disconnect)
            }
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
        _state.update { it.copy(stepUp = StepUpReducer.onSubmit(it.stepUp)) }
        viewModelScope.launch {
            try {
                val result = container.api.stepUp(password, code.ifBlank { null })
                val transition = StepUpReducer.onResult(_state.value.stepUp, AuthOutcome.RETRY_ORIGINAL)
                applyStepUpTransition(transition, result)
            } catch (e: ApiException) {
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
        closeFilesInternal()
        transferMeta.clear()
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
        overview = null,
        overviewLoading = false,
        overviewErrorKey = null,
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
        lastDataRefreshMs = System.currentTimeMillis()
        runCatching { loadRestoreStatus() }
        loadOverview()
        loadDevicesAndInventory()
        loadAccess()
        loadSecurity()
    }

    fun refreshAll() {
        if (!_state.value.authenticated) return
        viewModelScope.launch { loadAllAfterLogin() }
    }

    fun refreshDevices() {
        if (!_state.value.authenticated) return
        viewModelScope.launch { loadDevicesAndInventory(); loadOverview() }
    }

    fun refreshAccess() {
        if (!_state.value.authenticated) return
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
        try {
            val status = container.api.getRestoreStatus()
            _state.update { it.copy(restoreQuarantined = status.quarantined) }
        } catch (e: ApiException) {
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { _, _ -> }
        }
    }

    suspend fun loadOverview() {
        if (!_state.value.authenticated) return
        _state.update { it.copy(overviewLoading = true) }
        try {
            val overview = container.api.getOverview()
            val now = Instant.now()
            _state.update { s ->
                s.copy(
                    overview = overview,
                    overviewLoading = false,
                    overviewErrorKey = null,
                    clockSkewHint = s.clockSkewHint || Freshness.hasLargeClockSkew(overview.collectedAt, now),
                )
            }
        } catch (e: ApiException) {
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(overviewLoading = false, overviewErrorKey = key) } }
        }
    }

    suspend fun loadDevicesAndInventory() {
        if (!_state.value.authenticated) return
        _state.update { it.copy(devicesLoading = true) }
        try {
            val list = container.api.getDevices()
            val now = Instant.now()
            _state.update { s ->
                s.copy(
                    devices = list.devices,
                    devicesStale = list.stale || Freshness.isStale(list.fetchedAt, now, Freshness.INVENTORY_STALE_AFTER_MS),
                    devicesFetchedAt = list.fetchedAt,
                    devicesLoading = false,
                    devicesErrorKey = null,
                    clockSkewHint = s.clockSkewHint,
                )
            }
        } catch (e: ApiException) {
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(devicesLoading = false, devicesErrorKey = key) } }
        }
        loadInventory()
    }

    private suspend fun loadInventory() {
        if (!_state.value.authenticated) return
        val record = container.record ?: return
        val loadToken = ++inventoryLoadToken
        try {
            val raw = container.api.getInventoryRaw()
            if (loadToken != inventoryLoadToken || !_state.value.authenticated) return
            val now = Instant.now()
            val prior = _state.value.inventory.takeIf { it.subjectDeviceId == record.deviceId } ?: initialTrustState(record)
            when (val result = InventoryTrust.evaluate(raw.body, prior, record.deviceId, now, AndroidEd25519)) {
                is InventoryVerification.Verified -> {
                    val newState = result.newState
                    val targets = newState.targets.values.map(RemoteSessionRefresh::bindingOf)
                    var closeRemote = false
                    _state.update { s ->
                        val decision = RemoteSessionRefresh.decide(
                            s.inventory, newState, s.remote.targetId, s.remote.stage,
                        )
                        val remote = RemoteSessionRefresh.apply(s.remote, decision)
                        closeRemote = decision.action == RemoteRefreshAction.END
                        s.copy(
                            inventory = newState,
                            inventoryErrorKey = null,
                            inventoryVerifiedAt = now,
                            remoteTargets = targets,
                            remote = remote,
                            remoteNoticeKey = if (decision.action == RemoteRefreshAction.END) "remote.error.grantChanged" else s.remoteNoticeKey,
                            files = s.files.copy(readOnly = targets.firstOrNull { it.targetId == s.files.targetId }?.let { !it.grant.canWriteFiles } ?: true),
                            clockSkewHint = s.clockSkewHint || Freshness.hasLargeClockSkew(newState.expires?.minusSeconds(1200), now),
                        )
                    }
                    if (closeRemote) closeRemoteInternal()
                }
                is InventoryVerification.Rejected -> {
                    closeRemoteInternal()
                    _state.update { s ->
                        s.copy(
                            inventory = prior.copy(targets = emptyMap(), targetRevisions = emptyMap()),
                            inventoryErrorKey = "errors.trustAnchorMismatch",
                            inventoryVerifiedAt = null,
                            remoteTargets = emptyList(),
                            remoteNoticeKey = "errors.trustAnchorMismatch",
                            remote = RemoteSessionState(stage = RemoteStage.IDLE, nativeAvailable = container.remoteEngine.isAvailable()),
                        )
                    }
                }
            }
        } catch (e: ApiException) {
            if (loadToken == inventoryLoadToken && _state.value.authenticated) {
                dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(inventoryErrorKey = key) } }
            }
        }
    }

    suspend fun loadAccess() {
        if (!_state.value.authenticated) return
        _state.update { it.copy(accessLoading = true) }
        try {
            val matrix = container.api.getAccess()
            _state.update { s ->
                s.copy(
                    access = matrix,
                    accessLoading = false,
                    accessErrorKey = null,
                    grantDrafts = mergeDrafts(matrix, s.grantDrafts),
                )
            }
        } catch (e: ApiException) {
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(accessLoading = false, accessErrorKey = key) } }
        }
    }

    suspend fun loadSecurity() {
        if (!_state.value.authenticated) return
        _state.update { it.copy(securityLoading = true, securityErrorKey = null) }
        try {
            val sessions = container.api.getSessions()
            val trusted = container.api.getTrustedDevices()
            _state.update { it.copy(sessions = sessions, trustedDevices = trusted, securityLoading = false) }
        } catch (e: ApiException) {
            dispatchApiError(e, AuthEndpoint.ADMIN_API, null, null) { key, _ -> _state.update { it.copy(securityLoading = false, securityErrorKey = key) } }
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
                if (!deviceWriteScopeCurrent(scope)) return@launch
                loadOverview()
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
                    if (deviceWriteScopeCurrent(scope)) loadOverview()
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
                    if (deviceWriteScopeCurrent(scope)) loadOverview()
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
        if (!deviceWriteScopeCurrent(scope)) return
        loadOverview()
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
            base[draftKey(sid, tid)] = GrantDraft(sid, tid, rule.grant.normalized())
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
                        accessMessageKey = "permissions.saved",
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
                        accessMessageKey = "permissions.saved",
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
                if (sessionId == null || sessionId == _state.value.session?.sessionId) expireSession() else loadSecurity()
            } catch (e: ApiException) {
                _state.update { it.copy(confirm = null) }
                dispatchApiError(e, AuthEndpoint.ADMIN_API, "security.revokeSession", retry = { revokeSession(sessionId) }) { key, _ ->
                    _state.update { it.copy(securityErrorKey = key) }
                }
            }
        }
    }

    fun requestRevokeTrustedDevice(keyId: String) {
        _state.update {
            it.copy(
                confirm = ConfirmDialogState(
                    action = ConfirmAction.RevokeTrustedDevice(keyId),
                    titleKey = "security.confirm.revoke_device.title",
                    bodyKey = "security.confirm.revoke_device.body",
                    confirmKey = "security.revokeTrustedDevice",
                    destructive = true,
                ),
            )
        }
    }

    private fun revokeTrustedDevice(keyId: String) {
        viewModelScope.launch {
            try {
                container.api.revokeTrustedDevice(keyId)
                clearRevokedLocalKey(keyId)
                _state.update { it.copy(confirm = null, securityErrorKey = null) }
                loadSecurity()
            } catch (e: ApiException) {
                _state.update { it.copy(confirm = null) }
                dispatchApiError(e, AuthEndpoint.ADMIN_API, "security.revokeTrustedDevice", retry = { revokeTrustedDevice(keyId) }) { key, _ ->
                    _state.update { it.copy(securityErrorKey = key) }
                }
            }
        }
    }

    private fun clearRevokedLocalKey(keyId: String) {
        val adminId = runCatching { container.secretStore.getString(KEY_ADMIN_KEY_ID) }.getOrNull()
        val sshId = runCatching { container.secretStore.getString(KEY_SSH_KEY_ID) }.getOrNull()
        if (keyId == adminId) {
            runCatching { container.pairingSigner.deleteKey() }
            runCatching { container.secretStore.remove(KEY_ADMIN_KEY_ID) }
        }
        if (keyId == sshId) {
            runCatching { container.sshKeySigner.deleteKey() }
            runCatching { container.secretStore.remove(KEY_SSH_KEY_ID) }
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
                val publicKey = Base64Url.encodeNoPad(container.pairingSigner.publicKeyUncompressed())
                val signature = Base64Url.encodeNoPad(container.pairingSigner.signP1363(challenge.second.toByteArray(Charsets.UTF_8)))
                val body = buildJsonObject {
                    put("purpose", "login")
                    put("nonce", challenge.first)
                    put("public", publicKey)
                    put("signature", signature)
                }
                container.api.request("POST", "/pairing", body = body, login = true, endpoint = AuthEndpoint.PAIRING_LOGIN)
                val dto = container.api.getSession()
                if (dto.authenticated) onLoggedIn(dto) else _state.update { it.copy(login = it.login.copy(busy = false, errorKey = "errors.wrongPassword")) }
            } catch (e: ApiException) {
                val (outcome, retryAfter) = classify(e, AuthEndpoint.PAIRING_LOGIN)
                _state.update {
                    it.copy(
                        login = it.login.copy(
                            busy = false,
                            errorKey = if (e.transport == null && e.problem == null) "errors.networkUnreachable" else inlineKey(outcome, e),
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

    private suspend fun requestPairingChallenge(purpose: String, login: Boolean, sshPublic: String? = null): Pair<String, String> {
        val body = buildPairingChallengeBody(purpose, sshPublic)
        val raw = container.api.request("POST", "/pairing/challenge", body = body, login = login, endpoint = if (login) AuthEndpoint.PAIRING_LOGIN else AuthEndpoint.ADMIN_API)
        val obj = ApiJson.json.parseToJsonElement(raw.body) as JsonObject
        val nonce = obj.str("nonce") ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        val message = obj.str("message") ?: throw ApiException(transport = TransportError.INVALID_RESPONSE)
        return nonce to message
    }

    /** Register this device's Keystore pairing key + distinct SSH P-256 key (Fresh; step-up on 403). */
    fun registerDeviceKey() {
        viewModelScope.launch { registerDeviceKeyAttempt() }
    }

    private suspend fun registerDeviceKeyAttempt() {
        val record = container.record ?: return
        try {
            val publicKey = Base64Url.encodeNoPad(container.pairingSigner.publicKeyUncompressed())
            val sshPublic = Base64Url.encodeNoPad(container.sshKeySigner.publicKeySec1())
            if (sshPublic == publicKey) {
                _state.update { it.copy(actionNotice = ActionNotice.Message("errors.deviceKeyUnavailable")) }
                return
            }
            val challenge = requestPairingChallenge("register", login = false, sshPublic = sshPublic)
            val expected = AndroidKeystoreSigner.registerMessage(record.origin.trimEnd('/'), record.deviceId, challenge.first, sshPublic)
            if (challenge.second != expected) throw ApiException(transport = TransportError.INVALID_RESPONSE)
            val signature = Base64Url.encodeNoPad(container.pairingSigner.signP1363(challenge.second.toByteArray(Charsets.UTF_8)))
            val body = buildPairingRegisterBody(challenge.first, publicKey, signature, sshPublic, record.deviceName)
            val raw = container.api.request("POST", "/pairing", body = body, endpoint = AuthEndpoint.ADMIN_API)
            val registered = runCatching { ApiJson.json.parseToJsonElement(raw.body) as? JsonObject }.getOrNull()
            registered?.str("id")?.takeIf { it.isNotBlank() }?.let { runCatching { container.secretStore.putString(KEY_ADMIN_KEY_ID, it) } }
            registered?.str("ssh_key_id")?.takeIf { it.isNotBlank() }?.let { runCatching { container.secretStore.putString(KEY_SSH_KEY_ID, it) } }
            _state.update { it.copy(actionNotice = ActionNotice.Message("security.notice.deviceKeyRegistered")) }
            container.preferences.setTrustedDeviceEnabled(true)
        } catch (e: ApiException) {
            // Never delete existing local keys on failure (including 409 duplicate_key).
            dispatchApiError(e, AuthEndpoint.ADMIN_API, "security.registerDeviceKey", retry = { registerDeviceKeyAttempt() }) { key, _ ->
                _state.update { it.copy(actionNotice = ActionNotice.Message(key)) }
            }
        } catch (e: StorageUnavailableException) {
            _state.update { it.copy(actionNotice = ActionNotice.Message("errors.storageUnavailable")) }
        }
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
            pollJob?.cancel()
            closeRemoteInternal()
            closeFilesInternal()
            transferMeta.clear()
            container.api.clearSession()
            _state.update { s -> clearedProtectedState(s).copy(confirm = null, sessionNoticeKey = null) }
        }
    }

    private fun performForgetLocal() {
        invalidateDeviceWrites()
        viewModelScope.launch {
            runCatching { container.vpnController.disconnect() }
            pollJob?.cancel()
            closeRemoteInternal()
            closeFilesInternal()
            transferMeta.clear()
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

    fun connectRemote(targetId: String) {
        val st = _state.value
        val binding = st.remoteTargets.firstOrNull { it.targetId == targetId }
        if (binding == null) {
            _state.update { it.copy(remoteNoticeKey = "errors.permissionDenied") }
            return
        }
        val device = st.devices.firstOrNull { it.id == targetId }
        val online = device?.online ?: true
        val stale = st.inventoryVerifiedAt?.let { Freshness.isStale(it, Instant.now(), Freshness.INVENTORY_STALE_AFTER_MS) } ?: true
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
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            _state.update {
                it.copy(
                    remote = base.copy(
                        stage = RemoteStage.FAILED,
                        error = RemoteError.NOT_CONFIGURED,
                        errorCode = RemoteCapabilities.NOT_CONFIGURED_CODE,
                        ownership = InputOwnership.VIEW_ONLY,
                    ),
                    remoteNoticeKey = RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY,
                )
            }
            return
        }
        if (!container.remoteEngine.isAvailable()) {
            // Honest failure: libmeshremote.so + remote ops are not present; nothing pretends to be connected.
            _state.update {
                it.copy(
                    remote = base.copy(stage = RemoteStage.FAILED, error = RemoteError.NATIVE_UNAVAILABLE, errorCode = "native_unavailable"),
                    remoteNoticeKey = "errors.remoteNativeUnavailable",
                )
            }
            return
        }
        openRemoteNative(binding, base, password = null)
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
        put("target_id", binding.targetId)
        if (fixtureTransport) {
            put("host", "127.0.0.1")
            put("port", 5901)
            put("transport", "tcp")
            put("ssh_host_fingerprint", "SHA256:fixture")
        } else {
            put("host", binding.addresses.firstOrNull() ?: "")
            put("port", 22380)
            put("transport", "ssh")
            put("ssh_host_fingerprint", binding.sshHostFingerprint)
        }
        put("certificate_revision", binding.certificateRevision)
        put("certificate_id", binding.certificateId)
        put("remote_grant", binding.grant.remote.wire)
        put("files_grant", binding.grant.files.wire)
        put("clipboard", binding.grant.effectiveClipboard)
        put("requested_fps", quality.requestedUpdatesPerSecond)
        put("mode", "view_only")
        // Desktop password is passed only inside this native call; it is never logged, stored or shown.
        if (password != null) put("desktop_password", password)
    }

    private fun openRemoteNative(binding: TargetBinding, base: RemoteSessionState, password: String?) {
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            failRemote(RemoteCapabilities.NOT_CONFIGURED_CODE)
            return
        }
        val token = remoteFence.begin()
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
                    val installed = withContext(Dispatchers.Main.immediate) {
                        if (!remoteFence.isCurrent(token)) {
                            false
                        } else {
                            remoteHandle = session
                            installRemoteFrameSink(session, token)
                            runCatching {
                                session.setEventListener { _, eventJson ->
                                    viewModelScope.launch(Dispatchers.Main) {
                                        if (remoteFence.isCurrent(token)) onRemoteEvent(eventJson)
                                    }
                                }
                            }
                            true
                        }
                    }
                    if (!installed) {
                        runCatching { session.setEventListener(null) }
                        runCatching { session.close() }
                        return@launch
                    }
                    val result = try {
                        session.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_OPEN, remoteParams(binding, base.quality, password)))
                    } catch (t: Throwable) {
                        RemoteCallResult.Error("internal_error", RemoteProtocol.errorKey("internal_error"))
                    }
                    withContext(Dispatchers.Main.immediate) {
                        if (!remoteFence.isCurrent(token)) {
                            runCatching { session.setEventListener(null) }
                            if (remoteHandle === session) remoteHandle = null
                            runCatching { session.close() }
                            return@withContext
                        }
                        when (result) {
                            is RemoteCallResult.Ok -> _state.update { s ->
                                s.copy(remote = s.remote.copy(stage = RemoteStage.WAITING_DESKTOP, passwordPromptVisible = false, error = null, errorCode = null, nativeAvailable = true), remoteNoticeKey = null)
                            }
                            is RemoteCallResult.Error -> {
                                val mapped = RemoteDesktopPolicy.mapError(result.code)
                                when (mapped) {
                                    RemoteError.PASSWORD_REQUIRED, RemoteError.VNC_AUTH_FAILED -> _state.update { s ->
                                        s.copy(
                                            remote = s.remote.copy(
                                                stage = RemoteStage.CONNECTING,
                                                passwordPromptVisible = true,
                                                error = mapped,
                                                errorCode = result.code,
                                                nativeAvailable = true,
                                            ),
                                            remoteNoticeKey = if (mapped == RemoteError.VNC_AUTH_FAILED) "remote.error.vncAuthFailed" else null,
                                        )
                                    }
                                    else -> failRemote(result.code)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun failRemote(code: String) {
        val mapped = RemoteDesktopPolicy.mapError(code)
        closeRemoteInternal()
        _state.update { s ->
            s.copy(
                remote = s.remote.copy(stage = RemoteStage.FAILED, error = mapped, errorCode = code, passwordPromptVisible = false, ownership = InputOwnership.VIEW_ONLY),
                remoteNoticeKey = remoteErrorKey(mapped),
            )
        }
    }

    fun submitRemotePassword(password: String) {
        if (!_state.value.remote.passwordPromptVisible) return
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == _state.value.remote.targetId } ?: return
        val base = _state.value.remote.copy(passwordPromptVisible = false, error = null, errorCode = null, stage = RemoteStage.CONNECTING)
        closeRemoteInternal()
        _state.update { it.copy(remote = base, remoteNoticeKey = null) }
        // `password` is a local parameter handed straight to the native call and discarded after.
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            failRemote(RemoteCapabilities.NOT_CONFIGURED_CODE)
            return
        }
        if (!container.remoteEngine.isAvailable()) {
            _state.update { it.copy(remote = it.remote.copy(stage = RemoteStage.FAILED, error = RemoteError.NATIVE_UNAVAILABLE, errorCode = "native_unavailable"), remoteNoticeKey = "errors.remoteNativeUnavailable") }
            return
        }
        openRemoteNative(binding, base, password = password)
    }

    fun cancelRemotePassword() {
        _state.update { it.copy(remote = it.remote.copy(passwordPromptVisible = false, error = null, errorCode = null, stage = RemoteStage.FAILED, ownership = InputOwnership.VIEW_ONLY)) }
    }

    private fun onRemoteEvent(eventJson: String) {
        val obj = try {
            ApiJson.json.parseToJsonElement(eventJson) as? JsonObject
        } catch (e: Exception) {
            null
        } ?: return
        val st = _state.value.remote
        if (st.stage == RemoteStage.IDLE || st.stage == RemoteStage.ENDED) return
        val now = System.currentTimeMillis()
        val eventName = obj.str("event") ?: obj.str("type")
        when (eventName) {
            "first_frame", "frame_ready" -> {
                remoteFrameSink?.onFrameEvent()
                _state.update { s ->
                    s.copy(remote = RemoteEventReducer.onFrameEvent(s.remote, eventName, now) ?: s.remote)
                }
            }
            "frame", "tick" -> {
                remoteFrameSink?.onFrameEvent()
                _state.update { s ->
                    s.copy(remote = RemoteEventReducer.onFrameEvent(s.remote, eventName, now) ?: s.remote)
                }
            }
            "password_required" -> _state.update { s -> s.copy(remote = s.remote.copy(stage = RemoteStage.CONNECTING, passwordPromptVisible = true, error = RemoteError.PASSWORD_REQUIRED, errorCode = "password_required")) }
            "title" -> _state.update { s -> s.copy(remote = s.remote.copy(title = obj.str("title"))) }
            "desktops" -> _state.update { s -> s.copy(remote = s.remote.copy(displayCount = obj.arr("screens")?.size ?: s.remote.displayCount)) }
            "closed" -> endRemote(null)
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
        _state.update { it.copy(remote = RemoteDesktopPolicy.releaseControl(it.remote)) }
    }

    fun setRemoteInputMode(mode: InputMode) { _state.update { it.copy(remote = it.remote.copy(inputMode = mode)) } }

    fun setRemoteQuality(preset: QualityPreset) {
        _state.update { it.copy(remote = it.remote.copy(quality = preset)) }
        val handle = remoteHandle ?: return
        viewModelScope.launch(Dispatchers.IO) {
            val result = handle.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_QUALITY, buildJsonObject { put("requested_fps", preset.requestedUpdatesPerSecond) }))
            if (result is RemoteCallResult.Error) _state.update { it.copy(remoteNoticeKey = "errors.remoteNativeUnavailable") }
        }
    }

    /** Pointer input is only delivered while controlling, foreground, connected and native-ready. */
    fun sendRemotePointer(x: Int, y: Int, buttons: Int) {
        val st = _state.value
        val handle = remoteHandle
        if (handle == null || !RemoteDesktopPolicy.gateInput(st.remote, nativeReady = st.remote.nativeAvailable)) {
            _state.update { it.copy(remoteNoticeKey = if (st.remote.grant.canControlRemote) "remote.error.viewOnly" else "remote.error.viewOnly") }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            handle.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_POINTER, buildJsonObject { put("x", x); put("y", y); put("buttons", buttons) }))
        }
    }

    /** Trackpad mode: relative pointer motion is delivered only while controlling and native-ready. */
    fun sendRemotePointerRelative(dx: Int, dy: Int) {
        val st = _state.value
        val handle = remoteHandle
        if (handle == null || !RemoteDesktopPolicy.gateInput(st.remote, nativeReady = st.remote.nativeAvailable)) {
            _state.update { it.copy(remoteNoticeKey = "remote.error.viewOnly") }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            handle.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_POINTER, buildJsonObject { put("relative", true); put("dx", dx); put("dy", dy) }))
        }
    }

    fun sendRemoteKey(keysym: Int, down: Boolean) {
        val st = _state.value
        val handle = remoteHandle
        if (handle == null || !RemoteDesktopPolicy.gateInput(st.remote, nativeReady = st.remote.nativeAvailable)) {
            _state.update { it.copy(remoteNoticeKey = "remote.error.viewOnly") }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            handle.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_KEY, buildJsonObject { put("keysym", keysym); put("down", down) }))
        }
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
                viewModelScope.launch(Dispatchers.IO) {
                    val result = handle.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_CLIPBOARD_SEND, buildJsonObject { put("text", text) }))
                    _state.update {
                        it.copy(
                            remoteNoticeKey = when (result) {
                                is RemoteCallResult.Ok -> "remote.clipboard.sent"
                                is RemoteCallResult.Error -> remoteErrorKey(RemoteDesktopPolicy.mapError(result.code))
                            },
                        )
                    }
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
        viewModelScope.launch(Dispatchers.IO) {
            handle.call(RemoteProtocol.request(RemoteProtocol.OP_RFB_DISPLAY, buildJsonObject { put("index", index) }))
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
        remoteFence.invalidate()
        remoteFrameJob?.cancel()
        remoteFrameJob = null
        remoteFrameSink?.close()
        remoteFrameSink = null
        _remoteFrame.value = null
        val handle = remoteHandle
        remoteHandle = null
        if (handle != null) {
            runCatching { handle.setEventListener(null) }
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
            sink.snapshot.collect { snapshot ->
                if (remoteFence.isCurrent(token)) _remoteFrame.value = snapshot
            }
        }
    }

    /** Test seam: seeds verified remote target state without network/VPN flows. */
    internal fun seedRemoteTargetForTest(binding: TargetBinding) {
        _state.update { it.copy(remoteTargets = listOf(binding), inventoryVerifiedAt = Instant.now()) }
    }

    private fun remoteErrorKey(error: RemoteError): String = when (error) {
        RemoteError.PASSWORD_REQUIRED -> "remote.error.passwordRequired"
        RemoteError.VNC_AUTH_FAILED -> "remote.error.vncAuthFailed"
        RemoteError.POLICY_DENIED -> "remote.error.policyDenied"
        RemoteError.LEASE_EXPIRED -> "remote.error.leaseExpired"
        RemoteError.UNSUPPORTED_PIXEL_FORMAT -> "remote.error.unsupportedPixelFormat"
        RemoteError.UNSUPPORTED_ENCODING -> "remote.error.unsupportedEncoding"
        RemoteError.GRANT_CHANGED -> "remote.error.grantChanged"
        RemoteError.TARGET_UNAVAILABLE -> "remote.error.targetOffline"
        RemoteError.NATIVE_UNAVAILABLE -> "errors.remoteNativeUnavailable"
        RemoteError.NOT_CONFIGURED -> "remote.error.notConfigured"
        RemoteError.TRANSPORT -> "remote.error.transport"
        RemoteError.INVALID_INPUT -> "remote.error.invalidInput"
        RemoteError.INTERNAL, RemoteError.UNKNOWN -> "errors.generic"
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
    )

    private sealed interface FilesSessionResult {
        data class Ready(val handle: RemoteSessionHandle) : FilesSessionResult
        data class Failed(val code: String, val errorKey: String) : FilesSessionResult
    }

    fun selectFilesTarget(targetId: String) {
        val binding = _state.value.remoteTargets.firstOrNull { it.targetId == targetId }
        if (binding == null) {
            _state.update { it.copy(files = it.files.copy(browseErrorKey = "errors.permissionDenied")) }
            return
        }
        closeFilesInternal()
        _state.update { s ->
            s.copy(
                files = s.files.copy(
                    targetId = targetId,
                    remotePath = "",
                    entries = emptyList(),
                    browseErrorKey = null,
                    readOnly = !binding.grant.canWriteFiles,
                    engineAvailable = container.remoteEngine.isAvailable(),
                    noticeKey = null,
                ),
            )
        }
        browseFiles("")
    }

    fun browseFiles(path: String) {
        val st = _state.value
        val binding = st.remoteTargets.firstOrNull { it.targetId == st.files.targetId } ?: return
        val online = st.devices.firstOrNull { it.id == binding.targetId }?.online ?: true
        val stale = st.inventoryVerifiedAt?.let { Freshness.isStale(it, Instant.now(), Freshness.INVENTORY_STALE_AFTER_MS) } ?: true
        val check = PermissionPolicy.checkFilesConnect(binding.grant, online, targetVerified = true, dataStale = stale)
        if (check != ConnectCheck.ALLOWED) {
            _state.update { it.copy(files = it.files.copy(entries = emptyList(), browseErrorKey = connectKey(check), browsing = false)) }
            return
        }
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            closeFilesInternal()
            _state.update {
                it.copy(
                    files = it.files.copy(
                        entries = emptyList(),
                        browsing = false,
                        engineAvailable = container.remoteEngine.isAvailable(),
                        browseErrorKey = RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY,
                    ),
                )
            }
            return
        }
        if (!container.remoteEngine.isAvailable()) {
            _state.update {
                it.copy(
                    files = it.files.copy(
                        entries = emptyList(),
                        browsing = false,
                        engineAvailable = false,
                        browseErrorKey = "errors.remoteNativeUnavailable",
                    ),
                )
            }
            return
        }
        _state.update { it.copy(files = it.files.copy(browsing = true, browseErrorKey = null, engineAvailable = true)) }
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding)
            if (session is FilesSessionResult.Failed) {
                _state.update { s -> s.copy(files = s.files.copy(browsing = false, browseErrorKey = session.errorKey)) }
                return@launch
            }
            val handle = (session as FilesSessionResult.Ready).handle
            val normalizedPath = path.trim('/')
            val result = try {
                handle.call(
                    RemoteProtocol.request(
                        RemoteProtocol.OP_FILES_LIST,
                        buildJsonObject {
                            put("target_id", binding.targetId)
                            put("host", if (fixtureTransport) "127.0.0.1" else (binding.addresses.firstOrNull() ?: ""))
                            put("port", 22380)
                            put("ssh_host_fingerprint", if (fixtureTransport) "SHA256:fixture" else binding.sshHostFingerprint)
                            if (normalizedPath.isNotEmpty()) put("path", normalizedPath)
                        },
                    ),
                )
            } catch (_: Throwable) {
                RemoteCallResult.Error("internal_error", RemoteProtocol.errorKey("internal_error"))
            }
            when (result) {
                is RemoteCallResult.Ok -> {
                    val entries = parseFileEntries(result.result)
                    _state.update { s -> s.copy(files = s.files.copy(browsing = false, entries = entries, remotePath = result.result.str("path") ?: path, browseErrorKey = null)) }
                }
                is RemoteCallResult.Error -> {
                    if (result.code == "invalid_handle" || result.code == "handle_stale" || result.code == "engine_destroyed") {
                        closeFilesInternal()
                    }
                    _state.update { s -> s.copy(files = s.files.copy(browsing = false, browseErrorKey = result.errorKey)) }
                }
            }
        }
    }

    private fun filesSession(binding: TargetBinding): FilesSessionResult {
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            closeFilesInternal()
            return FilesSessionResult.Failed(
                RemoteCapabilities.NOT_CONFIGURED_CODE,
                RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY,
            )
        }
        if (!container.remoteEngine.isAvailable()) {
            return FilesSessionResult.Failed("native_unavailable", "errors.remoteNativeUnavailable")
        }
        var staleToClose: RemoteSessionHandle? = null
        synchronized(filesLock) {
            val existing = filesHandle
            if (existing != null) {
                if (filesTargetId == binding.targetId) return FilesSessionResult.Ready(existing)
                staleToClose = existing
                filesHandle = null
                filesTargetId = null
            }
        }
        staleToClose?.let { runCatching { it.close() } }
        val opened = try {
            container.remoteEngine.open(
                RemoteProtocol.request(
                    RemoteProtocol.OP_OPEN,
                    buildJsonObject {
                        put("kind", "sftp")
                        put("target_id", binding.targetId)
                        if (fixtureTransport) {
                            put("host", "127.0.0.1")
                            put("port", 5901)
                            put("transport", "tcp")
                            put("ssh_host_fingerprint", "SHA256:fixture")
                        } else {
                            put("host", binding.addresses.firstOrNull() ?: "")
                            put("port", 22380)
                            put("transport", "ssh")
                            put("ssh_host_fingerprint", binding.sshHostFingerprint)
                        }
                        put("certificate_revision", binding.certificateRevision)
                        put("certificate_id", binding.certificateId)
                        put("files_grant", binding.grant.files.wire)
                    },
                ),
            )
        } catch (_: Throwable) {
            RemoteOpenResult.Failed("internal_error", RemoteProtocol.errorKey("internal_error"))
        }
        return when (opened) {
            is RemoteOpenResult.Opened -> {
                var replaced: RemoteSessionHandle? = null
                var rejectedNew = false
                synchronized(filesLock) {
                    val selected = _state.value.files.targetId
                    if (selected != null && selected != binding.targetId) {
                        rejectedNew = true
                    } else {
                        replaced = filesHandle
                        filesHandle = opened.session
                        filesTargetId = binding.targetId
                    }
                }
                if (rejectedNew) {
                    runCatching { opened.session.close() }
                    FilesSessionResult.Failed("handle_stale", RemoteProtocol.errorKey("handle_stale"))
                } else {
                    replaced?.let { runCatching { it.close() } }
                    FilesSessionResult.Ready(opened.session)
                }
            }
            is RemoteOpenResult.Failed -> FilesSessionResult.Failed(opened.code, opened.errorKey)
        }
    }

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
        }.sortedWith(compareByDescending<RemoteEntry> { it.isDirectory }.thenBy { it.name.lowercase() })
    }

    fun enqueueUpload(displayName: String) = enqueueTransfer(TransferDirection.UPLOAD, displayName, null)
    fun enqueueDownload(displayName: String) = enqueueTransfer(TransferDirection.DOWNLOAD, displayName, null)

    internal fun enqueueUpload(displayName: String, fdProvider: (() -> ParcelFileDescriptor?)?) =
        enqueueTransfer(TransferDirection.UPLOAD, displayName, fdProvider)

    internal fun enqueueDownload(displayName: String, fdProvider: (() -> ParcelFileDescriptor?)?) =
        enqueueTransfer(TransferDirection.DOWNLOAD, displayName, fdProvider)

    private fun enqueueTransfer(
        direction: TransferDirection,
        displayName: String,
        fdProvider: (() -> ParcelFileDescriptor?)?,
    ) {
        val st = _state.value
        val targetId = st.files.targetId
        if (targetId == null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.notice.selectTarget")) }
            return
        }
        if (direction == TransferDirection.UPLOAD && st.files.readOnly) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "files.error.readOnly")) }
            return
        }
        // Folders are not copied recursively in 1.x; the picker only yields single files.
        val safeName = displayName.ifBlank { "transfer.bin" }
        val item = TransferItem(
            id = "t_${System.nanoTime()}",
            direction = direction,
            displayName = safeName,
            bytesTotal = 0,
            rateLimitBytesPerSecond = st.files.rateLimitBps,
        )
        when (val mutation = TransferQueue.enqueue(st.files.queue, item)) {
            is QueueMutation.Updated -> {
                if (mutation.rejected != null) {
                    _state.update { it.copy(files = it.files.copy(noticeKey = "files.error.queueFull")) }
                    return
                }
                transferMeta[item.id] = ActiveTransferMeta(
                    targetId = targetId,
                    remotePath = st.files.remotePath,
                    fdProvider = fdProvider,
                )
                _state.update { it.copy(files = it.files.copy(queue = mutation.queue, noticeKey = null)) }
                startTransfer(item.id)
            }
        }
    }

    private fun startTransfer(id: String) {
        val st = _state.value
        val started = TransferQueue.start(st.files.queue, id)
        if (started.rejected != null) return
        val item = started.item ?: return
        _state.update { it.copy(files = it.files.copy(queue = started.queue)) }
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            failTransfer(id, TransferError.NOT_CONFIGURED, RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY)
            return
        }
        if (!container.remoteEngine.isAvailable()) {
            failTransfer(id, TransferError.NATIVE_UNAVAILABLE, "errors.remoteNativeUnavailable")
            return
        }
        val meta = transferMeta[id]
        val binding = st.remoteTargets.firstOrNull { it.targetId == (meta?.targetId ?: st.files.targetId) }
        if (meta == null || binding == null) {
            failTransfer(id, TransferError.PERMISSION_DENIED, "files.error.noGrant")
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val session = filesSession(binding)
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
        }
    }

    private fun runUploadTransfer(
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
                meta = meta.copy(
                    hostTransferId = hostId,
                    bytesTotal = maxOf(meta.bytesTotal, total),
                    bytesCommitted = maxOf(meta.bytesCommitted, committed),
                    prefixSha256 = res.str("prefix_sha256") ?: meta.prefixSha256,
                    sourceSha256 = res.str("sha256") ?: meta.sourceSha256,
                    bindingHash = res.str("binding_hash") ?: meta.bindingHash,
                )
                transferMeta[id] = meta
                updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
                if (resuming) {
                    val pct = if (meta.bytesTotal > 0) ((meta.bytesCommitted * 100) / meta.bytesTotal).toInt().coerceIn(0, 100) else 0
                    _state.update { s -> s.copy(files = s.files.copy(queue = TransferQueue.markResumed(s.files.queue, id, pct).queue)) }
                }
            }
        }

        val hostTransferId = meta.hostTransferId ?: return
        var expectedSha256 = meta.sourceSha256
        while (true) {
            val active = _state.value.files.queue.firstOrNull { it.id == id } ?: return
            if (active.state == TransferState.CANCELLED) {
                abortUploadBestEffort(handle, binding, hostTransferId)
                return
            }
            if (active.state != TransferState.RUNNING) return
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
                },
            )
            // Ownership contract: handle.callWithFd detaches pfd and closes the detached fd in finally.
            val writeRes = try {
                handle.callWithFd(pfd, writeReq)
            } catch (_: Throwable) {
                RemoteCallResult.Error("internal_error", RemoteProtocol.errorKey("internal_error"))
            }
            when (writeRes) {
                is RemoteCallResult.Error -> {
                    handleTransferCallError(id, writeRes)
                    return
                }
                is RemoteCallResult.Ok -> {
                    val res = writeRes.result
                    val total = res.long("total_bytes") ?: res.long("size") ?: meta.bytesTotal
                    val nextOffset = res.long("bytes_committed") ?: res.long("offset") ?: prevOffset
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
                    transferMeta[id] = meta
                    updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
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

        val verifying = TransferQueue.onVerifying(_state.value.files.queue, id)
        if (verifying.rejected != null) {
            abortUploadBestEffort(handle, binding, hostTransferId)
            return
        }
        _state.update { it.copy(files = it.files.copy(queue = verifying.queue)) }

        val committing = TransferQueue.onCommitting(_state.value.files.queue, id)
        if (committing.rejected != null) {
            abortUploadBestEffort(handle, binding, hostTransferId)
            return
        }
        _state.update { it.copy(files = it.files.copy(queue = committing.queue)) }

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
            is RemoteCallResult.Error -> handleTransferCallError(id, commitRes)
            is RemoteCallResult.Ok -> {
                val hostSha = commitRes.result.str("sha256")
                if (expectedSha256 != null && hostSha != null && !hostSha.equals(expectedSha256, ignoreCase = true)) {
                    failTransfer(id, TransferError.INTEGRITY, "files.error.digestMismatch")
                    return
                }
                _state.update { s ->
                    s.copy(files = s.files.copy(queue = TransferQueue.onCompleted(s.files.queue, id).queue))
                }
                transferMeta.remove(id)
            }
        }
    }

    private fun runDownloadTransfer(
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
                meta = meta.copy(
                    hostTransferId = hostId,
                    bytesTotal = maxOf(meta.bytesTotal, total),
                    sourceSha256 = res.str("sha256") ?: meta.sourceSha256,
                )
                transferMeta[id] = meta
                updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
            }
        }

        val hostTransferId = meta.hostTransferId ?: return
        val expectedSha256 = meta.sourceSha256
        var actualSha256: String? = null
        while (true) {
            val active = _state.value.files.queue.firstOrNull { it.id == id } ?: return
            if (active.state != TransferState.RUNNING) {
                closeDownloadBestEffort(handle, binding, hostTransferId)
                return
            }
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
                },
            )
            // Ownership contract: handle.callWithFd detaches pfd and closes the detached fd in finally.
            val readRes = try {
                handle.callWithFd(pfd, readReq)
            } catch (_: Throwable) {
                RemoteCallResult.Error("internal_error", RemoteProtocol.errorKey("internal_error"))
            }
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
                    res.str("sha256")?.let { actualSha256 = it }
                    meta = meta.copy(
                        bytesTotal = maxOf(meta.bytesTotal, total, nextOffset),
                        bytesCommitted = maxOf(prevOffset, nextOffset),
                        sourceSha256 = actualSha256 ?: expectedSha256,
                    )
                    transferMeta[id] = meta
                    updateTransferProgress(id, meta.bytesTotal, meta.bytesCommitted)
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

        val verifying = TransferQueue.onVerifying(_state.value.files.queue, id)
        if (verifying.rejected != null) {
            closeDownloadBestEffort(handle, binding, hostTransferId)
            return
        }
        _state.update { it.copy(files = it.files.copy(queue = verifying.queue)) }

        if (expectedSha256 != null && actualSha256 != null && !actualSha256.equals(expectedSha256, ignoreCase = true)) {
            closeDownloadBestEffort(handle, binding, hostTransferId)
            failTransfer(id, TransferError.INTEGRITY, "files.error.digestMismatch")
            return
        }

        val committing = TransferQueue.onCommitting(_state.value.files.queue, id)
        if (committing.rejected != null) {
            closeDownloadBestEffort(handle, binding, hostTransferId)
            return
        }
        _state.update { it.copy(files = it.files.copy(queue = committing.queue)) }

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
                _state.update { s ->
                    s.copy(files = s.files.copy(queue = TransferQueue.onCompleted(s.files.queue, id).queue))
                }
                transferMeta.remove(id)
            }
        }
    }

    private fun obtainTransferFd(item: TransferItem, meta: ActiveTransferMeta): ParcelFileDescriptor? =
        meta.fdProvider?.invoke() ?: transferFdProvider?.invoke(item)

    private fun safeCall(handle: RemoteSessionHandle, requestJson: String): RemoteCallResult =
        try {
            handle.call(requestJson)
        } catch (_: Throwable) {
            RemoteCallResult.Error("internal_error", RemoteProtocol.errorKey("internal_error"))
        }

    private fun kotlinx.serialization.json.JsonObjectBuilder.putSubsystemConn(binding: TargetBinding) {
        put("target_id", binding.targetId)
        put("host", if (fixtureTransport) "127.0.0.1" else (binding.addresses.firstOrNull() ?: ""))
        put("port", 22380)
        put("ssh_host_fingerprint", if (fixtureTransport) "SHA256:fixture" else binding.sshHostFingerprint)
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

    private fun handleTransferCallError(id: String, error: RemoteCallResult.Error) {
        if (error.code == "invalid_handle" || error.code == "handle_stale" || error.code == "engine_destroyed") {
            closeFilesInternal()
        }
        val mapped = TransferError.fromCode(error.code)
        failTransfer(id, mapped, transferErrorNoticeKey(mapped, error.errorKey))
    }

    private fun failTransfer(id: String, error: TransferError, noticeKey: String) {
        _state.update { s ->
            s.copy(
                files = s.files.copy(
                    queue = TransferQueue.onFailed(s.files.queue, id, error).queue,
                    noticeKey = noticeKey,
                ),
            )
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
        val paused = TransferQueue.pause(_state.value.files.queue, id)
        if (paused.rejected != null) return
        val item = paused.item ?: return
        _state.update { s -> s.copy(files = s.files.copy(queue = paused.queue)) }
        val meta = transferMeta[id] ?: return
        val hostTransferId = meta.hostTransferId ?: return
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) return
        if (!container.remoteEngine.isAvailable()) return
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
        val mutation = TransferQueue.resume(_state.value.files.queue, id)
        if (mutation.rejected != null) return
        _state.update { s -> s.copy(files = s.files.copy(queue = mutation.queue, pausedWhileAway = false)) }
        advanceQueue()
    }

    fun cancelTransfer(id: String) {
        val item = _state.value.files.queue.firstOrNull { it.id == id } ?: return
        val meta = transferMeta.remove(id)
        val cancelled = TransferQueue.cancel(_state.value.files.queue, id)
        if (cancelled.rejected != null) return
        val cancelledItem = cancelled.item ?: item
        val abort = TransferQueue.requiresHostAbort(cancelledItem) ||
            (cancelledItem.direction == TransferDirection.UPLOAD && meta?.hostTransferId != null)
        _state.update { s ->
            s.copy(files = s.files.copy(queue = cancelled.queue, noticeKey = if (abort) "files.notice.hostAbortRequested" else s.files.noticeKey))
        }
        val hostTransferId = meta?.hostTransferId ?: return
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) return
        if (!container.remoteEngine.isAvailable()) return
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
        val mutation = TransferQueue.retry(_state.value.files.queue, id)
        if (mutation.rejected != null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = if (mutation.rejected == "conflict_requires_choice") "files.error.conflict" else "files.error.notRetryable")) }
            return
        }
        transferMeta.computeIfPresent(id) { _, existing ->
            existing.copy(hostTransferId = null, bytesCommitted = 0, prefixSha256 = null, sourceSha256 = null)
        }
        _state.update { it.copy(files = it.files.copy(queue = mutation.queue)) }
        advanceQueue()
    }

    fun removeTransfer(id: String) {
        val next = TransferQueue.remove(_state.value.files.queue, id)
        if (next.none { it.id == id }) transferMeta.remove(id)
        _state.update { s -> s.copy(files = s.files.copy(queue = next)) }
    }

    fun resolveTransferConflict(id: String, choice: ConflictChoice, newName: String? = null) {
        val mutation = TransferQueue.resolveConflict(_state.value.files.queue, id, choice, newName)
        if (mutation.rejected != null) {
            _state.update { it.copy(files = it.files.copy(noticeKey = if (mutation.rejected == "invalid_name") "files.error.invalidName" else "files.error.generic")) }
            return
        }
        if (choice == ConflictChoice.RENAME) {
            transferMeta.computeIfPresent(id) { _, existing ->
                existing.copy(hostTransferId = null, bytesCommitted = 0, prefixSha256 = null, sourceSha256 = null)
            }
        } else {
            transferMeta.remove(id)
        }
        _state.update { it.copy(files = it.files.copy(queue = mutation.queue, noticeKey = null)) }
        if (choice == ConflictChoice.RENAME) advanceQueue()
    }

    /** needs_reselect: after the user re-picks the folder/file, resume only when bindings match. */
    fun reselectTransfer(id: String) = reselectTransfer(id, null)

    internal fun reselectTransfer(id: String, fdProvider: (() -> ParcelFileDescriptor?)?) {
        val st = _state.value
        val item = st.files.queue.firstOrNull { it.id == id } ?: return
        if (item.state != TransferState.NEEDS_RESELECT) return
        if (!fixtureTransport && RemoteCapabilities.productionConnectBlocked()) {
            _state.update { it.copy(files = it.files.copy(noticeKey = RemoteCapabilities.NOT_CONFIGURED_NOTICE_KEY)) }
            return
        }
        if (!container.remoteEngine.isAvailable()) {
            _state.update { it.copy(files = it.files.copy(noticeKey = "errors.remoteNativeUnavailable")) }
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
                            transferMeta.remove(id)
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
                        transferMeta.remove(id)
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
                inventoryVerifiedAt = Instant.now(),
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

    private fun closeFilesInternal() {
        val handle: RemoteSessionHandle?
        synchronized(filesLock) {
            handle = filesHandle
            filesHandle = null
            filesTargetId = null
        }
        handle?.let { runCatching { it.close() } }
    }

    fun dismissFilesNotice() { _state.update { it.copy(files = it.files.copy(noticeKey = null)) } }

    // ------------------------------------------------------------------ lifecycle (background / foreground)

    fun onAppBackground() {
        pollJob?.cancel()
        _state.update { s ->
            val remote = RemoteDesktopPolicy.onBackground(s.remote)
            val pausedQueue = TransferQueue.pauseForBackground(s.files.queue)
            val paused = pausedQueue != s.files.queue
            s.copy(
                remote = remote,
                files = s.files.copy(queue = pausedQueue, pausedWhileAway = s.files.pausedWhileAway || paused),
            )
        }
    }

    fun onAppForeground() {
        _state.update { it.copy(remote = RemoteDesktopPolicy.onForeground(it.remote)) }
        val st = _state.value
        if (st.authenticated && System.currentTimeMillis() - lastDataRefreshMs > 5_000L) {
            lastDataRefreshMs = System.currentTimeMillis()
            viewModelScope.launch { loadDevicesAndInventory(); loadOverview() }
        }
        if (st.onboarding.stage == OnboardingStage.POLLING_FINAL && container.vpnController.snapshot.value.isRunning) {
            launchPollingFinal()
        }
    }

    override fun onCleared() {
        pollJob?.cancel()
        closeRemoteInternal()
        closeFilesInternal()
        transferMeta.clear()
        container.vpnController.close()
        super.onCleared()
    }
}

internal const val KEY_ADMIN_KEY_ID = "pairing_admin_key_id"
internal const val KEY_SSH_KEY_ID = "pairing_ssh_key_id"

internal fun buildPairingChallengeBody(purpose: String, sshPublic: String? = null): JsonObject = buildJsonObject {
    put("purpose", purpose)
    if (sshPublic != null) put("sshPublic", sshPublic)
}

internal fun buildPairingRegisterBody(
    nonce: String,
    publicKey: String,
    signature: String,
    sshPublic: String,
    label: String,
): JsonObject = buildJsonObject {
    put("purpose", "register")
    put("nonce", nonce)
    put("public", publicKey)
    put("signature", signature)
    put("sshPublic", sshPublic)
    put("label", label)
}
