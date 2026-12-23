// SPDX-License-Identifier: GPL-3.0-or-later
// Application state container (ArkUI V2 @ObservedV2/@Trace). Components read
// slices from this single store and call its methods; services own transport,
// trust, VPN, and native boundaries. Nothing here logs secrets.

import { common } from '@kit.AbilityKit';
import {
  SessionView, emptySession, DeviceRecord, OverviewRecord, AccessMatrixRecord, TrustedKeyRecord, SessionRecord,
  BundlePayload, DeviceActionOutcome, ActionFields, emptyActionFields, CreateDeviceRequest, SessionsPayload,
  TrustedKeysPayload, PairedKeyRecord, actionLabelKey, deviceDisplayName,
} from './Models';
import { ControlApi, HttpControlApi, SessionMemory, ApiResult, newIdempotencyKey } from './ApiClient';
import { PreviewApi } from './PreviewApi';
import { getNativeBridge, PostureFrameSink } from './NativeBridge';
import { parseJsonObject, jsonStr, jsonNum } from './Json';
import { VpnController, VpnSnapshot, UnlinkedVpnController, PreviewVpnController, ExtensionVpnController } from './VpnController';
import { VPN_RUNTIME_LINKED } from './BuildInfo';
import { trustService, TrustVerdict } from './TrustService';
import { finalProfileBinding, TrustState, trustStateFromBundle } from './StoredTrust';
import { fetchBootstrapBundle, fetchPortalProfile, BootstrapFetchResult, ProfileFetchResult } from './BootstrapService';
import { secureStore, uiPreferences } from './SecureStore';
import { StepUpState, ConfirmState, RemoteUiState, FilesUiState } from './OnboardingUi';
import { LanguageMode, ResolvedLanguage, resolveLanguage, translate, translatePlural, TextParams } from './I18n';
import { ThemeMode, themeModeOf, applyThemeMode } from './ThemeService';
import * as Platform from './Platform';
import {
  BootstrapBundleView, BundleValidation, LocatorBinding, validateBundle, formatFingerprintDisplay, isValidDeviceName,
  BundleChecks,
} from '../core/bundleRules';
import { ParsedLocator, parseLocator } from '../core/bootstrapLocator';
import {
  OnboardingState, OnboardingEvent, emptyOnboarding, reduceOnboarding, isOnboardingFinished, OnboardingStage,
} from '../core/onboardingMachine';
import {
  ProblemDetails, parseProblem, dispatchProblem, problemMessageKey, isSessionInvalid, ProblemEndpoint,
} from '../core/problem';
import {
  StepUpScheduler, FreshAttemptResult, FreshRequestCallbacks, StepUpTransportResult, StepUpSubmitCallbacks,
} from '../core/stepUpScheduler';
import {
  Grant, denyGrant, normalizeGrant, withRemote, withFiles, withClipboard, canViewRemote, canControlRemote,
  canReadFiles, canWriteFiles, inputGate, validateClipboardText, InputPermissions, effectiveClipboard,
} from '../core/grants';
import {
  DeviceAction, DeviceFacts, availableActions, actionAuthClass, needsTypedRevoke, revokeConfirmationMatches,
  validateCreateDevice, validateDisplayTitle,
} from '../core/devices';
import {
  DeviceActionGate, DeviceWriteIntents, createDeviceWriteBody, deviceActionWriteBody, replayOmissionNoticeKey,
  shouldRetainWriteIntent,
} from '../core/deviceIntents';
import {
  CadenceController, CadenceTier, RemoteErrorCode, normalizeRemoteError, remoteErrorSpec, RFB_ALLOWED_ENCODINGS,
  setPixelFormatMessage, remoteOpenBlocker,
} from '../core/remote';
import {
  RemoteSessionTracker, applyRemoteEngineEvent, RemoteEventOutcome, RemoteEventState, RemoteEventInput,
} from '../core/remoteSession';
import {
  TransferQueue, TransferItem, TransferMutation, MAX_QUEUE_DEPTH, RATE_LIMIT_OPTIONS_KIB, ConflictDecision,
} from '../core/transfers';
import { PollingCoordinator, LIVE_INTERVAL_MS, LIVE_STALE_AFTER_MS, INVENTORY_INTERVAL_MS, INVENTORY_STALE_AFTER_MS } from '../core/polling';
import { sha256Hex, utf8ByteLength } from '../core/sha256';
import { formatClockTime, formatUtcTimestamp } from '../core/format';
import { MobileProfile, prepareMobileProfile } from '../core/mobileProfile';
import { verifyPairingChallenge, sanitizePairingLabel } from '../core/pairing';
import { ensurePairingKeys, getExistingLoginKey, signWithLoginKey } from './HuksPairing';

export const GATE_LOADING: string = 'loading';
export const GATE_ONBOARDING: string = 'onboarding';
export const GATE_SIGNIN: string = 'signin';
export const GATE_SHELL: string = 'shell';

export const SHEET_NONE: string = 'none';
export const SHEET_DEVICE: string = 'device';
export const SHEET_CREATE: string = 'create';
export const SHEET_BUNDLE: string = 'bundle';
export const SHEET_CONFIRM: string = 'confirm';

const ONBOARDING_PREVIEW_TICK_MS: number = 900;
const FILES_PREVIEW_TICK_MS: number = 500;
const TOAST_MS: number = 2600;

const KEY_ESCAPE: number = 0xff1b;
const KEY_TAB: number = 0xff09;
const KEY_ENTER: number = 0xff0d;
const KEY_BACKSPACE: number = 0xff08;
const KEY_CONTROL_L: number = 0xffe3;
const KEY_ALT_L: number = 0xffe9;
const KEY_DELETE: number = 0xffff;

interface RemoteOpenRequest {
  target_id: string;
  host: string;
  port: number;
  transport: string;
  ssh_host_fingerprint: string;
  remote_grant: string;
  clipboard: boolean;
  requested_fps: number;
  desktop_password?: string;
}

@ObservedV2
export class AppStore {
  // Shell and preferences.
  @Trace initialized: boolean = false;
  @Trace gate: string = GATE_LOADING;
  @Trace route: string = 'overview';
  @Trace widthVp: number = 360;
  @Trace sheet: string = SHEET_NONE;
  @Trace toastKey: string = '';
  @Trace toastIsError: boolean = false;
  @Trace toastSerial: number = 0;
  @Trace previewMode: boolean = false;
  @Trace themeMode: ThemeMode = 'system';
  @Trace languageMode: LanguageMode = 'system';
  @Trace resolvedLanguage: ResolvedLanguage = 'en';
  @Trace nowMs: number = Date.now();

  // Session and trust.
  @Trace session: SessionView = emptySession();
  @Trace signedIn: boolean = false;
  @Trace quarantined: boolean = false;
  @Trace trust: TrustState | null = null;
  @Trace gateVersion: number = 0;
  @Trace signInPassword: string = '';
  @Trace signInCode: string = '';
  @Trace signInError: string = '';
  @Trace signInBusy: boolean = false;

  // Dialogs.
  @Trace stepUp: StepUpState | null = null;
  @Trace confirm: ConfirmState | null = null;

  // Onboarding.
  @Trace onboardingActive: boolean = false;
  @Trace onboarding: OnboardingState = emptyOnboarding();
  @Trace onboardingMode: string = 'entry';
  @Trace onboardingLocatorInput: string = '';
  @Trace onboardingManualInput: string = '';
  @Trace onboardingManualFingerprint: string = '';
  @Trace onboardingError: string = '';
  @Trace onboardingReason: string = '';
  @Trace locatorReview: ParsedLocator | null = null;
  @Trace pendingBundle: BundleValidation | null = null;
  @Trace pendingTrust: TrustVerdict | null = null;
  @Trace onboardingPreviewSim: boolean = false;

  // Devices.
  @Trace devices: DeviceRecord[] = [];
  @Trace devicesLoaded: boolean = false;
  @Trace devicesStale: boolean = false;
  @Trace devicesFetchedAtMs: number = 0;
  @Trace inventoryRevision: number = 0;
  @Trace deviceSearch: string = '';
  @Trace deviceDetailId: string = '';
  @Trace renameDraft: string = '';
  @Trace revokeDraft: string = '';
  @Trace actionBusy: boolean = false;
  @Trace actionError: string = '';
  @Trace actionNotice: string = '';
  @Trace resetRecoveryDeviceId: string = '';
  @Trace activeBundle: BundlePayload | null = null;
  @Trace createName: string = '';
  @Trace createKind: string = 'client';
  @Trace createPlatform: string = 'harmonyos';
  @Trace createError: string = '';

  // Overview.
  @Trace overview: OverviewRecord | null = null;
  @Trace overviewFetchedAtMs: number = 0;

  // Security.
  @Trace access: AccessMatrixRecord = { rules: [], policyRevision: 0, loaded: false };
  @Trace accessTargetId: string = '';
  @Trace accessDraftRemote: string = 'deny';
  @Trace accessDraftFiles: string = 'deny';
  @Trace accessDraftClipboard: boolean = false;
  @Trace accessDirty: boolean = false;
  @Trace accessError: string = '';
  @Trace trustedKeys: TrustedKeyRecord[] = [];
  @Trace trustedKeysLimit: number = 0;
  @Trace pairingBusy: boolean = false;
  @Trace pairingError: string = '';
  @Trace pairingNotice: string = '';
  @Trace sessions: SessionRecord[] = [];
  @Trace sessionsTotpEnabled: boolean = false;

  // VPN snapshot and remote/files UI state.
  @Trace vpnBusy: boolean = false;
  @Trace vpn: VpnSnapshot = {
    state: 'unavailable', kernelLinked: false, profilePhase: '', egressAvailable: false, addresses: [],
    updatedAtMs: 0, generation: 0, message: '',
  };
  @Trace remote: RemoteUiState = new RemoteUiState();
  @Trace files: FilesUiState = new FilesUiState();

  // Non-observed collaborators and callbacks.
  private sessionMemory: SessionMemory = new SessionMemory();
  private httpApi: HttpControlApi = new HttpControlApi(this.sessionMemory);
  private previewApi: PreviewApi = new PreviewApi();
  private api: ControlApi = this.httpApi;
  private unlinkedVpn: UnlinkedVpnController = new UnlinkedVpnController();
  private previewVpn: PreviewVpnController = new PreviewVpnController();
  private extensionVpn: ExtensionVpnController | null = null;
  private vpnController: VpnController = this.unlinkedVpn;
  private queue: TransferQueue = new TransferQueue();
  private cadence: CadenceController = new CadenceController('balanced');
  private polling: PollingCoordinator = new PollingCoordinator();
  private stepUpScheduler: StepUpScheduler = new StepUpScheduler();
  private onboardingTimer: number = -1;
  private filesTimer: number = -1;
  private tickTimer: number = -1;
  private toastTimer: number = -1;
  private appContext: common.UIAbilityContext | null = null;
  private foreground: boolean = true;
  private activeOnboardingBundle: BundleValidation | null = null;
  private pendingLocatorBinding: LocatorBinding | null = null;
  private cachedProfilePhase: string = '';
  private cachedRawProfile: string = '';
  private cachedProfileExpiresMs: number = 0;
  private pollingProfile: boolean = false;
  private writeIntents: DeviceWriteIntents = new DeviceWriteIntents();
  private writeEpoch: number = 0;
  private actionGate: DeviceActionGate = new DeviceActionGate();
  private actionUiEpoch: number = 0;
  private remoteSinkInstalled: boolean = false;
  private remoteSessions: RemoteSessionTracker = new RemoteSessionTracker((sessionId: string): void => {
    this.closeRemoteHandle(sessionId);
  });

  constructor() {
    this.polling.register({
      key: 'overview', intervalMs: LIVE_INTERVAL_MS, staleAfterMs: LIVE_STALE_AFTER_MS, baseBackoffMs: 1000, scope: 'foreground',
    });
    this.polling.register({
      key: 'devices', intervalMs: INVENTORY_INTERVAL_MS, staleAfterMs: INVENTORY_STALE_AFTER_MS, baseBackoffMs: 1000, scope: 'foreground',
    });
  }

  // ---------- i18n ----------

  t(key: string, params?: TextParams): string {
    const lang: ResolvedLanguage = this.resolvedLanguage;
    return translate(lang, key, params);
  }

  tp(baseKey: string, count: number, params?: TextParams): string {
    const lang: ResolvedLanguage = this.resolvedLanguage;
    return translatePlural(lang, baseKey, count, params);
  }

  private setLanguage(mode: LanguageMode): void {
    this.languageMode = mode;
    this.resolvedLanguage = resolveLanguage(mode);
  }

  // ---------- boot ----------

  async init(context: common.UIAbilityContext): Promise<void> {
    if (this.initialized) {
      return;
    }
    this.appContext = context;
    await uiPreferences.attach(context);
    this.setLanguage(this.parseLanguage(uiPreferences.getString('language_mode', 'system')));
    this.themeMode = themeModeOf(uiPreferences.getString('theme_mode', 'system'));
    applyThemeMode(context, this.themeMode);
    const previewPref = uiPreferences.getString('preview_mode', 'off') === 'on';
    this.polling.pauseAll();
    if (previewPref) {
      await this.enterPreviewMode(false);
    } else {
      await this.enterRealMode(false);
    }
    this.startTickTimer();
    this.initialized = true;
  }

  private parseLanguage(value: string): LanguageMode {
    if (value === 'en' || value === 'zh-CN') {
      return value;
    }
    return 'system';
  }

  private startTickTimer(): void {
    if (this.tickTimer >= 0) {
      return;
    }
    this.tickTimer = setInterval(() => {
      this.onTick();
    }, 1000);
  }

  private onTick(): void {
    const now = Date.now();
    this.nowMs = now;
    if (this.stepUp !== null && this.session.fresh && this.session.freshUntilMs > 0 && this.session.freshUntilMs <= now) {
      // Freshness expired: keep drafts, next sensitive action prompts again.
      this.session.fresh = false;
      this.session.freshUntilMs = 0;
    }
    if (!this.foreground || this.gate !== GATE_SHELL) {
      return;
    }
    const due: string[] = this.polling.dueKeys(now, 'foreground');
    for (let i = 0; i < due.length; i++) {
      if (due[i] === 'overview') {
        this.runOverviewPoll();
      } else if (due[i] === 'devices') {
        this.runDevicesPoll();
      }
    }
  }

  onForeground(): void {
    this.foreground = true;
    this.refreshFinalVpn();
    this.polling.resumeAll(Date.now());
  }

  onBackground(): void {
    this.foreground = false;
    this.polling.pauseAll();
    if (this.remote.controlling) {
      this.remote.controlling = false;
    }
    if (this.remote.sessionState !== 'idle') {
      this.endRemoteSession();
    }
    const paused = this.queue.pauseForBackground();
    if (paused > 0) {
      this.syncFiles();
      this.files.noticeKey = 'files.reselectCancelled';
    }
  }

  setWidth(widthVp: number): void {
    this.widthVp = widthVp;
  }

  // ---------- theme / language / preview ----------

  updateTheme(mode: ThemeMode): void {
    this.themeMode = mode;
    if (this.appContext !== null) {
      applyThemeMode(this.appContext, mode);
    }
    uiPreferences.setString('theme_mode', mode);
  }

  updateLanguage(mode: LanguageMode): void {
    this.setLanguage(mode);
    uiPreferences.setString('language_mode', mode);
  }

  async updatePreviewMode(active: boolean): Promise<void> {
    if (active === this.previewMode) {
      return;
    }
    await uiPreferences.setString('preview_mode', active ? 'on' : 'off');
    if (active) {
      await this.enterPreviewMode(false);
    } else {
      await this.enterRealMode(true);
    }
  }

  private async enterPreviewMode(persist: boolean): Promise<void> {
    this.stopOnboardingTimer();
    this.activeOnboardingBundle = null;
    this.clearCachedProfile();
    this.stopFilesTimer();
    this.previewMode = true;
    if (persist) {
      await uiPreferences.setString('preview_mode', 'on');
    }
    this.sessionMemory.clear();
    this.resetDeviceWriteState();
    this.stepUp = null;
    this.stepUpScheduler.invalidate();
    this.confirm = null;
    this.sheet = SHEET_NONE;
    this.onboardingActive = false;
    this.onboarding = emptyOnboarding();
    this.trust = null;
    this.quarantined = false;
    this.api = this.previewApi;
    this.previewApi.refreshFreshWindow();
    this.vpnController = this.previewVpn;
    this.api.getSession().then((result: ApiResult<SessionView>) => {
      if (result.ok && result.value !== null) {
        this.session = result.value;
        this.signedIn = true;
        this.resetProtectedUi();
        this.refreshGate();
        this.refreshAll();
      }
    });
    const vpnResult = await this.previewVpn.startFinal('{"phase":"final"}', true);
    this.vpn = this.previewVpn.snapshot();
    this.remote = new RemoteUiState();
    this.files = new FilesUiState();
    this.queue = new TransferQueue();
    this.ensureTargets();
    this.refreshGate();
  }

  private async enterRealMode(persist: boolean): Promise<void> {
    this.stopOnboardingTimer();
    this.activeOnboardingBundle = null;
    this.clearCachedProfile();
    this.stopFilesTimer();
    this.previewMode = false;
    if (persist) {
      await uiPreferences.setString('preview_mode', 'off');
    }
    this.sessionMemory.clear();
    this.resetDeviceWriteState();
    this.stepUp = null;
    this.stepUpScheduler.invalidate();
    this.confirm = null;
    this.sheet = SHEET_NONE;
    this.onboardingActive = false;
    this.onboarding = emptyOnboarding();
    this.api = this.httpApi;
    if (VPN_RUNTIME_LINKED && this.appContext !== null) {
      if (this.extensionVpn === null) {
        this.extensionVpn = new ExtensionVpnController(this.appContext);
      }
      this.vpnController = this.extensionVpn;
    } else {
      this.extensionVpn = null;
      this.vpnController = this.unlinkedVpn;
    }
    this.vpn = this.vpnController.snapshot();
    this.resetProtectedUi();
    const stored: TrustState | null = await trustService.loadTrustState();
    this.trust = stored;
    this.sessionMemory.origin = stored !== null ? stored.origin : '';
    this.sessionMemory.deviceId = stored !== null ? stored.deviceId : '';
    this.remote = new RemoteUiState();
    this.files = new FilesUiState();
    this.queue = new TransferQueue();
    this.refreshGate();
    this.refreshFinalVpn();
    if (this.trust !== null && (!VPN_RUNTIME_LINKED || this.vpnActive())) {
      this.tryRestoreSession();
    }
  }

  canManageVpn(): boolean {
    return !this.previewMode && this.extensionVpn !== null && this.trust !== null &&
      this.vpnController === this.extensionVpn && !this.onboardingActive;
  }

  vpnActive(): boolean {
    return this.vpn.state === 'connected' || this.vpn.state === 'overlay_only';
  }

  private refreshFinalVpn(): void {
    const controller = this.extensionVpn;
    if (!this.vpnBusy && controller !== null && this.canManageVpn()) {
      controller.refreshFinal();
      this.vpn = controller.snapshot();
    }
  }

  async toggleVpn(useExit: boolean = false): Promise<void> {
    const controller = this.extensionVpn;
    const state = this.trust;
    if (this.vpnBusy || !this.canManageVpn() || controller === null || state === null || this.appContext === null) return;
    this.vpnBusy = true;
    this.signInError = '';
    try {
      if (this.vpnActive()) {
        const stopped = await controller.stop();
        if (!stopped.ok) {
          this.toast('errors.generic', true);
          return;
        }
        this.sessionMemory.clear();
        this.resetProtectedUi();
        this.refreshGate();
        return;
      }
      const binding = finalProfileBinding(state);
      const token = await trustService.loadSubscriptionToken();
      if (!binding || token === null || state.subscriptionUrl !== state.portalOrigin + '/sub/' + token) {
        this.signInError = 'errors.secureStoreFailed';
        return;
      }
      const result = await fetchPortalProfile(state.subscriptionUrl, '', '');
      if (state !== this.trust || !this.canManageVpn()) return;
      if (!result.ok) {
        this.signInError = result.code === 'device_disabled' ? 'onboarding.disabledBody' : 'errors.networkUnreachable';
        return;
      }
      // A resume may use only an already enrolled final profile. Never issue
      // another join key or retain a bootstrap bundle for reconnects.
      const profile = prepareMobileProfile(result.rawJson, binding, 'final', this.appContext.filesDir);
      if (!profile.ok || profile.phase !== 'final') {
        this.signInError = 'errors.bootstrapInvalid';
        return;
      }
      if (useExit && !profile.egressAvailable) {
        this.signInError = 'settings.vpnExitUnavailable';
        return;
      }
      controller.setPendingSource(result.rawJson, binding, sha256Hex(binding));
      const started = await controller.startFinal(profile.kernelJson, useExit);
      if (state !== this.trust || !this.canManageVpn()) {
        if (started.ok) await controller.stop();
        return;
      }
      if (!started.ok) {
        this.signInError = 'errors.networkUnreachable';
        return;
      }
      this.vpn = controller.snapshot();
      if (!(await this.tryRestoreSession(true))) {
        // An accepted TUN fd alone doesn't establish admin reachability.
        await controller.stop();
        this.signInError = 'errors.networkUnreachable';
      }
    } finally {
      this.vpn = controller.snapshot();
      this.vpnBusy = false;
    }
  }

  private resetProtectedUi(): void {
    this.resetDeviceWriteState();
    this.stepUp = null;
    this.stepUpScheduler.invalidate();
    this.actionBusy = false;
    this.signedIn = false;
    this.session = emptySession();
    this.devices = [];
    this.devicesLoaded = false;
    this.devicesStale = false;
    this.devicesFetchedAtMs = 0;
    this.overview = null;
    this.overviewFetchedAtMs = 0;
    this.access = { rules: [], policyRevision: 0, loaded: false };
    this.accessTargetId = '';
    this.accessDirty = false;
    this.accessError = '';
    this.trustedKeys = [];
    this.pairingBusy = false;
    this.pairingError = '';
    this.pairingNotice = '';
    this.sessions = [];
    this.deviceDetailId = '';
    this.activeBundle = null;
    this.resetRecoveryDeviceId = '';
    this.actionError = '';
    this.actionNotice = '';
    this.remote = new RemoteUiState();
    this.files = new FilesUiState();
  }

  private resetDeviceWriteState(): void {
    this.writeIntents.reset();
    this.writeEpoch = this.writeEpoch + 1;
    this.actionUiEpoch = this.actionUiEpoch + 1;
    this.actionGate.reset();
    this.actionBusy = false;
  }

  // Device-write intent keys belong to one authenticated session/device identity.
  private deviceWriteScope(): string {
    const mode = this.previewMode ? 'preview' : 'real';
    return mode + '|' + this.sessionMemory.origin + '|' + this.sessionMemory.deviceId + '|' +
      this.session.deviceId + '|' + this.session.sessionId;
  }

  refreshGate(): void {
    if (this.previewMode) {
      this.gate = GATE_SHELL;
    } else if (this.onboardingActive || this.trust === null) {
      this.gate = GATE_ONBOARDING;
    } else if (this.signedIn) {
      this.gate = GATE_SHELL;
    } else {
      this.gate = GATE_SIGNIN;
    }
    this.gateVersion = this.gateVersion + 1;
    if (this.gate === GATE_SHELL) {
      this.polling.resumeAll(Date.now());
    } else {
      this.polling.pauseAll();
    }
  }

  // ---------- toast / navigation ----------

  toast(key: string, isError: boolean): void {
    this.toastKey = key;
    this.toastIsError = isError;
    this.toastSerial = this.toastSerial + 1;
    const serial = this.toastSerial;
    if (this.toastTimer >= 0) {
      clearTimeout(this.toastTimer);
    }
    this.toastTimer = setTimeout(() => {
      if (this.toastSerial === serial) {
        this.toastKey = '';
      }
    }, TOAST_MS);
  }

  async copyToClipboard(text: string, toastKey: string): Promise<void> {
    const ok = await Platform.copyText(text);
    this.toast(ok ? toastKey : 'errors.generic', !ok);
  }

  navigate(route: string): void {
    this.route = route;
    this.sheet = SHEET_NONE;
    this.deviceDetailId = '';
    if (route === 'remote') {
      this.ensureRemoteTarget();
    } else if (route === 'files') {
      this.ensureFilesTarget();
    } else if (route === 'security') {
      this.ensureAccessTarget();
    }
  }

  // ---------- session ----------

  private async tryRestoreSession(afterVpnStart: boolean = false): Promise<boolean> {
    const result = await this.api.getSession(afterVpnStart);
    if (result.ok && result.value !== null) {
      this.session = result.value;
      if (result.value.authenticated) {
        this.resetDeviceWriteState();
        this.signedIn = true;
        this.refreshGate();
        await this.refreshAll();
      }
      return true;
    }
    if (result.problem !== null && result.problem.code === 'restore_quarantined') {
      this.quarantined = true;
      return true;
    }
    return false;
  }

  private sessionExpired(): void {
    this.sessionMemory.clear();
    this.stepUp = null;
    this.stepUpScheduler.invalidate();
    this.confirm = null;
    this.sheet = SHEET_NONE;
    this.onboardingActive = false;
    this.resetProtectedUi();
    this.polling.pauseAll();
    this.refreshGate();
    this.toast('errors.sessionInvalid', true);
  }

  async retrySessionCheck(): Promise<void> {
    if (this.trust === null && !this.previewMode) {
      return;
    }
    const result = await this.api.getSession();
    if (result.ok && result.value !== null) {
      this.quarantined = false;
      this.session = result.value;
      if (result.value.authenticated) {
        this.resetDeviceWriteState();
        this.signedIn = true;
        this.refreshGate();
        await this.refreshAll();
      }
      return;
    }
    if (result.problem !== null && result.problem.code === 'restore_quarantined') {
      this.quarantined = true;
    }
  }

  async signIn(): Promise<void> {
    if (this.signInBusy) {
      return;
    }
    if (this.signInPassword.length === 0) {
      this.signInError = 'auth.passwordRequired';
      return;
    }
    this.signInBusy = true;
    this.signInError = '';
    const password = this.signInPassword;
    const code = this.signInCode;
    const result = await this.api.loginPassword(password, code);
    this.signInBusy = false;
    this.signInPassword = '';
    this.signInCode = '';
    if (result.ok && result.value !== null) {
      this.resetDeviceWriteState();
      this.session = result.value;
      this.signedIn = true;
      this.signInError = '';
      this.refreshGate();
      await this.refreshAll();
      return;
    }
    const problem = result.problem;
    if (problem === null) {
      this.signInError = 'errors.generic';
      return;
    }
    if (problem.code === 'restore_quarantined') {
      this.quarantined = true;
    }
    if (problem.status === 401) {
      this.signInError = 'errors.invalidCredentials';
    } else {
      this.signInError = problemMessageKey(problem.code);
    }
  }

  requestSignOut(): void {
    this.openConfirm('signout', 'settings.signOut', 'settings.signOutBody', 'nav.signOut', '', true);
  }

  private async performSignOut(): Promise<void> {
    await this.api.logout();
    this.sessionMemory.clear();
    this.polling.pauseAll();
    this.resetProtectedUi();
    this.refreshGate();
  }

  // ---------- step-up dialog ----------

  isFreshNow(): boolean {
    return this.session.fresh && this.session.freshUntilMs > Date.now();
  }

  private requireStepUp(labelKey: string, retry: () => Promise<void>): void {
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    this.stepUpScheduler.stage(labelKey, async (): Promise<void> => {
      if (epoch !== this.writeEpoch || uiEpoch !== this.actionUiEpoch) {
        return;
      }
      await retry();
    });
    this.stepUp = new StepUpState(labelKey);
  }

  cancelStepUp(): void {
    this.stepUp = null;
    this.stepUpScheduler.cancel();
  }

  async submitStepUp(): Promise<void> {
    const st = this.stepUp;
    if (st === null || st.busy) {
      return;
    }
    if (st.password.length === 0) {
      st.errorKey = 'auth.passwordRequired';
      return;
    }
    if ((this.session.totpRequired || this.previewMode) && st.code.length === 0) {
      st.errorKey = 'auth.codeRequired';
      return;
    }
    st.busy = true;
    st.errorKey = '';
    const epoch = this.writeEpoch;
    const password = st.password;
    const code = st.code;
    const stepUpCall = async (p: string, c: string): Promise<StepUpTransportResult> => {
      const result = await this.api.stepUp(p, c);
      return {
        ok: result.ok && result.value !== null,
        freshUntilMs: result.value !== null ? result.value.freshUntilMs : 0,
        problem: result.problem,
      };
    };
    const callbacks: StepUpSubmitCallbacks = {
      onFresh: (freshUntilMs: number): void => {
        const base = this.session;
        this.session = {
          authenticated: base.authenticated,
          csrf: base.csrf,
          deviceName: base.deviceName,
          deviceId: base.deviceId,
          fresh: true,
          freshUntilMs: freshUntilMs > 0 ? freshUntilMs : Date.now() + 300000,
          sessionId: base.sessionId,
          expiresAtMs: base.expiresAtMs,
          totpRequired: base.totpRequired,
          https: base.https,
        };
        if (this.previewMode) {
          this.previewApi.refreshFreshWindow();
        }
        this.stepUp = null;
      },
      onInlineProblem: (_problem: ProblemDetails | null, messageKey: string): void => {
        st.busy = false;
        st.errorKey = messageKey;
      },
      onSessionExpired: (): void => {
        this.stepUp = null;
        this.sessionExpired();
      },
    };
    await this.stepUpScheduler.submitStepUp(password, code, stepUpCall, callbacks,
      (): boolean => epoch === this.writeEpoch);
    st.password = '';
  }

  // ---------- generic confirm sheet ----------

  openConfirm(actionId: string, titleKey: string, bodyKey: string, confirmLabelKey: string, targetId: string, danger: boolean): void {
    this.confirm = new ConfirmState(actionId, titleKey, bodyKey, confirmLabelKey, targetId, danger);
    this.sheet = SHEET_CONFIRM;
  }

  closeSheet(): void {
    this.invalidateDeviceAction();
    this.sheet = SHEET_NONE;
    this.confirm = null;
    this.deviceDetailId = '';
    this.activeBundle = null;
    this.actionError = '';
    this.actionNotice = '';
    this.createError = '';
    this.actionBusy = this.actionGate.isActive();
  }

  private invalidateDeviceAction(): void {
    this.actionUiEpoch = this.actionUiEpoch + 1;
    this.actionGate.invalidate();
    this.actionBusy = this.actionGate.isActive();
  }

  async confirmProceed(): Promise<void> {
    const c = this.confirm;
    if (c === null || c.busy) {
      return;
    }
    c.busy = true;
    c.errorKey = '';
    const actionId = c.actionId;
    const targetId = c.targetId;
    this.sheet = SHEET_NONE;
    this.confirm = null;
    if (actionId === 'signout') {
      await this.performSignOut();
    } else if (actionId === 'forget') {
      await this.forgetNetwork();
    } else if (actionId === 'clear-vpn') {
      await this.performClearVpn();
    } else if (actionId === 'revoke-key') {
      this.revokeTrustedKeyRequest(targetId, true);
    } else if (actionId === 'revoke-session') {
      await this.revokeSessionInternal(targetId);
    }
  }

  // ---------- polling and reads ----------

  private isSignedInForData(): boolean {
    return this.signedIn || this.previewMode;
  }

  async refreshAll(): Promise<void> {
    if (!this.isSignedInForData()) {
      return;
    }
    await this.refreshOverview();
    await this.refreshDevices();
    await this.refreshAccess();
    await this.refreshSecurity();
  }

  private async loadOverview(): Promise<boolean> {
    const result = await this.api.getOverview();
    if (result.ok && result.value !== null) {
      this.overview = result.value;
      this.overviewFetchedAtMs = Date.now();
      return true;
    }
    this.handleReadProblem(result.problem);
    return false;
  }

  private async loadDevices(): Promise<boolean> {
    const result = await this.api.getDevices();
    if (result.ok && result.value !== null) {
      this.devices = result.value.devices.slice();
      this.devicesLoaded = true;
      this.devicesStale = result.value.inventoryStale;
      this.devicesFetchedAtMs = Date.now();
      this.inventoryRevision = result.value.inventoryRevision;
      this.ensureTargets();
      this.ensureAccessTarget();
      return true;
    }
    this.handleReadProblem(result.problem);
    return false;
  }

  async refreshOverview(): Promise<void> {
    if (!this.isSignedInForData()) {
      return;
    }
    await this.loadOverview();
  }

  async refreshDevices(): Promise<void> {
    if (!this.isSignedInForData()) {
      return;
    }
    await this.loadDevices();
  }

  private async runOverviewPoll(): Promise<void> {
    const started = Date.now();
    const result = await this.api.getOverview();
    const retryAfter = result.problem !== null && result.problem.retryAfterS > 0 ? result.problem.retryAfterS : null;
    if (result.ok && result.value !== null) {
      this.overview = result.value;
      this.overviewFetchedAtMs = Date.now();
      this.polling.finish('overview', true, started, null, Math.random());
      return;
    }
    if (result.problem !== null && result.problem.status === 401) {
      this.polling.finish('overview', false, started, null, Math.random());
      this.sessionExpired();
      return;
    }
    this.polling.finish('overview', false, started, retryAfter, Math.random());
  }

  private async runDevicesPoll(): Promise<void> {
    const started = Date.now();
    const result = await this.api.getDevices();
    const retryAfter = result.problem !== null && result.problem.retryAfterS > 0 ? result.problem.retryAfterS : null;
    if (result.ok && result.value !== null) {
      this.devices = result.value.devices.slice();
      this.devicesLoaded = true;
      this.devicesStale = result.value.inventoryStale;
      this.devicesFetchedAtMs = Date.now();
      this.inventoryRevision = result.value.inventoryRevision;
      this.ensureTargets();
      this.polling.finish('devices', true, started, null, Math.random());
      return;
    }
    if (result.problem !== null && result.problem.status === 401) {
      this.polling.finish('devices', false, started, null, Math.random());
      this.sessionExpired();
      return;
    }
    this.polling.finish('devices', false, started, retryAfter, Math.random());
  }

  private handleReadProblem(problem: ProblemDetails | null): void {
    if (problem === null) {
      return;
    }
    if (problem.status === 401) {
      this.sessionExpired();
      return;
    }
    if (problem.code === 'restore_quarantined') {
      this.quarantined = true;
    }
    this.toast(problemMessageKey(problem.code), true);
  }

  private async loadAccess(): Promise<void> {
    const result = await this.api.getAccess();
    if (result.ok && result.value !== null) {
      this.access = result.value;
      this.ensureAccessTarget();
      return;
    }
    this.handleReadProblem(result.problem);
  }

  async refreshAccess(): Promise<void> {
    if (!this.isSignedInForData()) {
      return;
    }
    await this.loadAccess();
  }

  async refreshSecurity(): Promise<void> {
    if (!this.isSignedInForData()) {
      return;
    }
    const keys = await this.api.getTrustedDevices();
    if (keys.ok && keys.value !== null) {
      this.trustedKeys = keys.value.keys.slice();
      this.trustedKeysLimit = keys.value.limit;
    } else {
      this.handleReadProblem(keys.problem);
    }
    const sessions = await this.api.getSessions();
    if (sessions.ok && sessions.value !== null) {
      this.sessions = sessions.value.sessions.slice();
      this.sessionsTotpEnabled = sessions.value.totpEnabled;
    } else {
      this.handleReadProblem(sessions.problem);
    }
  }

  // ---------- onboarding ----------

  startOnboarding(): void {
    this.stopOnboardingTimer();
    this.activeOnboardingBundle = null;
    this.clearCachedProfile();
    this.pendingLocatorBinding = null;
    this.onboardingActive = true;
    this.onboarding = reduceOnboarding(emptyOnboarding(), { type: 'reset', preview: this.previewMode });
    this.onboardingMode = 'entry';
    this.onboardingLocatorInput = '';
    this.onboardingManualInput = '';
    this.onboardingManualFingerprint = '';
    this.onboardingError = '';
    this.onboardingReason = '';
    this.locatorReview = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
    this.onboardingPreviewSim = this.previewMode;
    this.refreshGate();
  }

  closeOnboarding(): void {
    this.stopOnboardingTimer();
    this.abandonTrialVpn();
    this.activeOnboardingBundle = null;
    this.clearCachedProfile();
    this.pendingLocatorBinding = null;
    this.onboardingActive = false;
    this.onboarding = emptyOnboarding();
    this.onboardingMode = 'entry';
    this.onboardingLocatorInput = '';
    this.onboardingManualInput = '';
    this.onboardingManualFingerprint = '';
    this.onboardingError = '';
    this.onboardingReason = '';
    this.locatorReview = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
    this.refreshGate();
  }

  // Deep link ownmesh://join/v1?s=...&b=...&f=...: validated locally and shown for
  // explicit review. No network request happens until the user confirms Fetch bundle.
  onDeepLink(uri: string): void {
    if (this.gate === GATE_LOADING) {
      return;
    }
    this.startOnboarding();
    this.onboardingLocatorInput = uri;
    this.onboardingSubmitLocator();
  }

  onboardingSetMode(mode: string): void {
    this.onboardingMode = mode;
    this.onboardingError = '';
    this.onboardingReason = '';
    if (mode === 'entry' || mode === 'manual') {
      this.pendingLocatorBinding = null;
      this.pendingBundle = null;
      this.pendingTrust = null;
      this.locatorReview = null;
      this.onboardingManualFingerprint = '';
    }
  }

  async onboardingScanQr(): Promise<void> {
    if (this.appContext === null) {
      this.onboardingError = 'onboarding.scanUnavailable';
      return;
    }
    const outcome = await Platform.scanJoinQr(this.appContext);
    if (!outcome.ok) {
      this.onboardingError = outcome.reason === 'cancelled' ? 'onboarding.scanCancelled' : 'onboarding.scanUnavailable';
      return;
    }
    this.onboardingLocatorInput = outcome.value;
    this.onboardingSubmitLocator();
  }

  // Locally validates the locator and stops at review; NO network request happens here.
  onboardingSubmitLocator(): void {
    const text = this.onboardingLocatorInput.trim();
    this.onboardingError = '';
    this.onboardingReason = '';
    if (text.length === 0) {
      this.onboardingError = 'onboarding.emptyInput';
      return;
    }
    const parsed = parseLocator(text);
    if (!parsed.valid || parsed.locator === null) {
      this.onboardingError = parsed.error === 'too_large' ? 'onboarding.locatorTooLarge' : 'onboarding.invalidLocator';
      this.onboardingReason = parsed.error;
      return;
    }
    this.locatorReview = parsed.locator;
    this.pendingLocatorBinding = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
    this.onboardingManualInput = '';
    this.onboardingManualFingerprint = '';
    this.onboardingLocatorInput = '';
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'locator_ok' });
    this.onboardingMode = 'review';
  }

  onboardingSubmitManual(): void {
    const text = this.onboardingManualInput;
    const rawFingerprint = this.onboardingManualFingerprint;
    this.onboardingError = '';
    this.onboardingReason = '';
    this.locatorReview = null;
    this.pendingLocatorBinding = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
    if (text.trim().length === 0) {
      this.onboardingError = 'onboarding.emptyInput';
      return;
    }
    if (utf8ByteLength(text) > 8192) {
      this.onboardingError = 'onboarding.tooLarge';
      this.onboardingReason = 'too_large';
      return;
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.previewMode) {
      const validation = validateBundle(text, { mode: 'manual', locator: null, nowSec: nowSec });
      if (!validation.ok) {
        this.handleBundleReject(validation.reason);
        return;
      }
      const verdict = trustService.verifyBundleForMode(validation, true, null, this.trust !== null);
      this.queueBundleForConfirm(validation, verdict, null);
      return;
    }
    const manualFingerprint = normalizeManualFingerprint(rawFingerprint);
    if (manualFingerprint === null) {
      this.onboardingError = 'onboarding.manualFingerprintInvalid';
      this.onboardingReason = 'independent_fingerprint_required';
      return;
    }
    // Parse only to read portal_origin and bootstrap_id; never substitute validation.fingerprint.
    const parsed = validateBundle(text, { mode: 'manual', locator: null, nowSec: nowSec });
    if (!parsed.ok || parsed.bundle === null) {
      this.handleBundleReject(parsed.reason);
      return;
    }
    const binding: LocatorBinding = {
      s: parsed.bundle.portalOrigin,
      b: parsed.bundle.bootstrapId,
      f: manualFingerprint,
    };
    const validation = validateBundle(text, { mode: 'locator', locator: binding, nowSec: nowSec });
    if (!validation.ok) {
      this.handleBundleReject(validation.reason);
      return;
    }
    const verdict = trustService.verifyBundleForMode(validation, false, binding, this.trust !== null);
    this.queueBundleForConfirm(validation, verdict, binding);
  }

  private handleBundleReject(reason: string): void {
    this.clearCachedProfile();
    this.pendingLocatorBinding = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
    this.onboardingManualFingerprint = '';
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'bundle_reject', reason: reason, errorCode: 'bootstrap_invalid' });
    this.onboardingMode = 'result';
    this.onboardingReason = reason;
    if (reason === 'expired') {
      this.onboardingError = 'bundle.expired';
    } else if (reason === 'fingerprint_mismatch' || reason === 'portal_origin_mismatch' || reason === 'bootstrap_id_mismatch') {
      this.onboardingError = 'errors.fingerprintMismatch';
    } else if (reason === 'too_large') {
      this.onboardingError = 'onboarding.tooLarge';
    } else {
      this.onboardingError = 'errors.bootstrapInvalid';
    }
  }

  async onboardingPickFile(): Promise<void> {
    if (this.appContext === null) {
      this.onboardingError = 'errors.generic';
      return;
    }
    const picked = await Platform.pickTextFile(this.appContext, 8192, ['.json', '.txt', '.ownmesh']);
    if (!picked.ok) {
      if (picked.reason === 'too_large') {
        this.onboardingError = 'onboarding.tooLarge';
      } else if (picked.reason !== 'cancelled') {
        this.onboardingError = 'errors.bootstrapInvalid';
      }
      return;
    }
    this.onboardingManualInput = picked.text;
    this.onboardingSubmitManual();
  }

  private queueBundleForConfirm(validation: BundleValidation, verdict: TrustVerdict, binding: LocatorBinding | null): void {
    const view = validation.bundle;
    if (view === null) {
      this.handleBundleReject(validation.reason);
      return;
    }
    this.pendingBundle = validation;
    this.pendingTrust = verdict;
    this.pendingLocatorBinding = binding === null ? null : { s: binding.s, b: binding.b, f: binding.f };
    this.onboardingPreviewSim = verdict.preview;
    this.onboardingError = '';
    this.onboardingReason = '';
    this.onboarding = reduceOnboarding(this.onboarding, {
      type: 'bundle_confirm', purpose: view.purpose, kind: view.deviceKind,
      signatureOk: validation.ok && verdict.ok, preview: verdict.preview,
    });
    this.onboardingLocatorInput = '';
    this.onboardingManualInput = '';
    this.onboardingManualFingerprint = '';
    this.onboardingMode = 'confirm';
  }

  // Explicit "Fetch bundle" confirmation: only now does GET <s>/api/v1/bootstrap/<b> happen.
  async confirmFetchBundle(): Promise<void> {
    const review = this.locatorReview;
    if (review === null || this.onboardingMode !== 'review') {
      return;
    }
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'fetch_start' });
    this.onboardingMode = 'fetching';
    this.onboardingError = '';
    const result: BootstrapFetchResult = await fetchBootstrapBundle(review.s, review.b);
    if (this.locatorReview !== review) return;
    if (!result.ok) {
      const reason = result.reason === 'unavailable' ? 'unavailable' : result.reason;
      this.onboarding = reduceOnboarding(this.onboarding, { type: 'fetch_fail', reason: reason, errorCode: result.code });
      this.onboardingMode = 'result';
      this.onboardingReason = result.reason;
      this.onboardingError = reason === 'unavailable' ? 'onboarding.unavailableBody' : 'onboarding.fetchFailedBody';
      return;
    }
    const binding: LocatorBinding = { s: review.s, b: review.b, f: review.f };
    const validation = validateBundle(result.rawJson, {
      mode: 'locator',
      locator: binding,
      nowSec: Math.floor(Date.now() / 1000),
    });
    if (!validation.ok) {
      this.handleBundleReject(validation.reason);
      return;
    }
    const verdict = trustService.verifyBundleForMode(validation, this.previewMode,
      binding, this.trust !== null);
    this.queueBundleForConfirm(validation, verdict, binding);
  }

  onboardingRetryFetch(): void {
    // Retry is an explicit action that re-runs the confirmed fetch; no automatic loop.
    this.locatorReview = this.locatorReview;
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'locator_ok' });
    this.onboardingMode = 'review';
    this.onboardingError = '';
    this.onboardingReason = '';
  }

  private abandonTrialVpn(): void {
    if (this.activeOnboardingBundle !== null && !this.previewMode && this.extensionVpn !== null &&
      this.vpnController === this.extensionVpn && this.vpnController.snapshot().profilePhase === 'join') {
      this.extensionVpn.stop();
    }
  }

  onboardingBackToEntry(): void {
    this.stopOnboardingTimer();
    this.abandonTrialVpn();
    this.activeOnboardingBundle = null;
    this.clearCachedProfile();
    this.pendingLocatorBinding = null;
    this.onboardingManualFingerprint = '';
    this.onboarding = reduceOnboarding(emptyOnboarding(), { type: 'reset', preview: this.previewMode });
    this.onboardingMode = 'entry';
    this.onboardingError = '';
    this.onboardingReason = '';
    this.locatorReview = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
  }

  // Preview data only: builds a synthetic bundle and runs it through the same
  // structural validator + preview trust stand-in, then the normal state machine.
  previewSimulateOnboarding(): void {
    if (!this.previewMode) {
      return;
    }
    const bundle = this.previewApi.previewBundleFor('dev_preview_lab', 'enroll');
    if (bundle === null) {
      return;
    }
    const validation = validateBundle(bundle.rawJson, { mode: 'manual', locator: null, nowSec: Math.floor(Date.now() / 1000) });
    if (!validation.ok) {
      this.handleBundleReject(validation.reason);
      return;
    }
    const verdict = trustService.verifyBundleForMode(validation, true);
    this.onboardingPreviewSim = true;
    this.queueBundleForConfirm(validation, verdict, null);
  }

  async confirmApplyBundle(): Promise<void> {
    const validation = this.pendingBundle;
    const verdict = this.pendingTrust;
    if (validation === null || validation.bundle === null || verdict === null || !verdict.ok) {
      return;
    }
    if (!this.previewMode) {
      const checked = trustService.verifyBundleForMode(validation, false, this.pendingLocatorBinding, this.trust !== null);
      if (!checked.ok || verdict.preview || checked.signerKid !== verdict.signerKid) {
        this.handleBundleReject('bootstrap_invalid');
        return;
      }
    }
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'confirm' });
    if (this.onboarding.stage === 'failed') {
      this.onboardingMode = 'result';
      this.onboardingError = verdict.code === 'native_not_linked'
        ? 'onboarding.nativeTrustMissing'
        : 'errors.bootstrapInvalid';
      this.onboardingReason = this.onboarding.errorCode;
      return;
    }
    this.activeOnboardingBundle = validation;
    this.onboardingMode = 'applying';
    if (this.onboarding.previewSimulation) {
      this.startOnboardingPreviewSimulation(validation.bundle);
      return;
    }
    await this.applyOnboardingReal(validation.bundle);
  }

  private startOnboardingPreviewSimulation(view: BootstrapBundleView): void {
    this.stopOnboardingTimer();
    this.onboardingTimer = setInterval(() => {
      this.previewOnboardingTick(view);
    }, ONBOARDING_PREVIEW_TICK_MS);
  }

  private previewOnboardingTick(view: BootstrapBundleView): void {
    const stage: OnboardingStage = this.onboarding.stage;
    const now = Date.now();
    if (stage === 'joining') {
      this.previewVpn.startJoin('{"phase":"join"}');
    } else if (stage === 'polling_final') {
      this.previewVpn.markJoinRunning();
    } else if (stage === 'restarting_vpn') {
      this.previewVpn.startFinal('{"phase":"final"}', this.onboarding.egressAvailable);
    }
    const next = reduceOnboarding(this.onboarding, { type: 'preview_tick', nowMs: now });
    this.onboarding = next;
    this.vpn = this.previewVpn.snapshot();
    if (next.stage === 'polling_final' && next.pollCount === 0) {
      // Real path would poll GET /sub/{token} until phase=final (target <= 60 s).
      this.onboarding = reduceOnboarding(this.onboarding, { type: 'poll', result: 'final', nowMs: now });
    }
    if (isOnboardingFinished(next.stage)) {
      this.stopOnboardingTimer();
      // Preview simulation keeps trust in memory only; the Asset Store is never touched.
      this.trust = trustStateFromBundle(view, now);
      this.signedIn = true;
      this.onboardingMode = 'done';
      this.session = this.previewApi.currentSession();
      this.refreshGate();
      this.refreshAll();
      this.toast('onboarding.previewSimNote', false);
    }
  }

  // Real apply path. It is gated on the linked VPN kernel; with the kernel absent it
  // fails closed BEFORE any trust state is stored.
  private async applyOnboardingReal(view: BootstrapBundleView): Promise<void> {
    if (!this.vpn.kernelLinked) {
      this.onboarding = reduceOnboarding(this.onboarding, {
        type: 'apply_blocked', errorCode: 'vpn_not_linked', reason: 'vpn_kernel_not_linked',
      });
      this.onboardingMode = 'result';
      this.onboardingError = 'onboarding.applyUnavailableBody';
      this.onboardingReason = 'vpn_kernel_not_linked';
      return;
    }
    const validation = this.activeOnboardingBundle;
    if (this.appContext === null || this.previewMode || this.pendingTrust === null || this.pendingTrust.preview ||
      validation === null || !validation.ok || validation.bundle !== view || view.deviceKind === 'proxy_only') {
      this.handleApplyFailure('profile_invalid');
      return;
    }
    // The app does not declare a backup extension. Disable UIAbility state
    // restoration before handling any candidate in the private files directory.
    try {
      this.appContext.setRestoreEnabled(false);
    } catch {
      this.handleApplyFailure('secure_store_failed');
      return;
    }
    const first = await fetchPortalProfile(view.subscriptionUrl, view.bootstrapId, '');
    if (this.activeOnboardingBundle !== validation) return;
    if (!first.ok) {
      this.handleApplyFailure(first.code);
      return;
    }
    const join = this.onboarding.mode === 'enroll_overlay';
    const profile = prepareMobileProfile(first.rawJson, validation.rawJson, join ? 'join' : 'final',
      this.appContext.filesDir, this.vpn.addresses);
    if (!profile.ok || profile.kernelJson.length === 0) {
      this.handleApplyFailure('profile_invalid');
      return;
    }
    if (join) {
      this.onboarding = reduceOnboarding(this.onboarding, { type: 'join_profile_fetched' });
      this.onboardingMode = 'applying';
      await this.startJoinProfile(profile, view, validation, first.rawJson);
      return;
    }
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'final_profile_fetched' });
    await this.switchToFinalProfile(profile, view, first.rawJson);
  }

  private clearCachedProfile(): void {
    this.cachedProfilePhase = '';
    this.cachedRawProfile = '';
    this.cachedProfileExpiresMs = 0;
  }

  private cacheProfile(phase: string, rawProfile: string, expiresIso: string): void {
    const expMs: number = Date.parse(expiresIso);
    this.cachedProfilePhase = phase;
    this.cachedRawProfile = rawProfile;
    this.cachedProfileExpiresMs = Number.isNaN(expMs) ? 0 : expMs;
  }

  private async startJoinProfile(profile: MobileProfile, view: BootstrapBundleView,
    validation: BundleValidation, rawProfile: string): Promise<void> {
    this.cacheProfile('join', rawProfile, view.expires);
    if (this.extensionVpn !== null && this.vpnController === this.extensionVpn) {
      this.extensionVpn.setPendingSource(rawProfile, validation.rawJson, validation.fingerprint);
    }
    const started = await this.vpnController.startJoin(profile.kernelJson);
    if (this.activeOnboardingBundle !== validation) {
      if (started.ok) await this.vpnController.stop();
      return;
    }
    if (!started.ok) {
      this.handleApplyFailure(started.code);
      return;
    }
    const joined = await this.vpnController.markJoinRunning();
    if (this.activeOnboardingBundle !== validation) return;
    if (!joined.ok) {
      this.handleApplyFailure(joined.code);
      return;
    }
    this.clearCachedProfile();
    this.vpn = this.vpnController.snapshot();
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'vpn_up', phase: 'join', nowMs: Date.now() });
    this.startFinalProfilePolling(view);
  }

  canRetryVpn(): boolean {
    if (this.previewMode || !this.vpn.kernelLinked || this.appContext === null) {
      return false;
    }
    const validation = this.activeOnboardingBundle;
    if (validation === null || !validation.ok || validation.bundle === null ||
      this.pendingTrust === null || this.pendingTrust.preview || !this.pendingTrust.ok) {
      return false;
    }
    if (this.cachedRawProfile.length === 0 ||
      (this.cachedProfilePhase !== 'join' && this.cachedProfilePhase !== 'final')) {
      return false;
    }
    if (this.onboarding.stage !== 'failed' || this.onboarding.errorCode !== 'vpn_failed' || !this.onboarding.retryable) {
      return false;
    }
    return this.cachedProfileExpiresMs > Date.now();
  }

  async retryVpn(): Promise<void> {
    if (!this.canRetryVpn()) {
      if (this.cachedProfileExpiresMs > 0 && this.cachedProfileExpiresMs <= Date.now()) {
        this.clearCachedProfile();
      }
      return;
    }
    const validation = this.activeOnboardingBundle as BundleValidation;
    const view = validation.bundle as BootstrapBundleView;
    const phase = this.cachedProfilePhase;
    const rawProfile = this.cachedRawProfile;
    const checked = trustService.verifyBundleForMode(validation, false, this.pendingLocatorBinding, this.trust !== null);
    if (!checked.ok || checked.preview || this.pendingTrust === null || checked.signerKid !== this.pendingTrust.signerKid) {
      this.handleBundleReject('bootstrap_invalid');
      return;
    }
    if (this.appContext === null) {
      this.handleApplyFailure('profile_invalid');
      return;
    }
    const profile = prepareMobileProfile(rawProfile, validation.rawJson, phase,
      this.appContext.filesDir, this.vpn.addresses);
    if (!profile.ok || profile.kernelJson.length === 0) {
      this.clearCachedProfile();
      this.handleApplyFailure('profile_invalid');
      return;
    }
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'retry_vpn', phase: phase });
    if (this.onboarding.stage === 'failed') {
      return;
    }
    this.onboardingMode = 'applying';
    this.onboardingError = '';
    this.onboardingReason = '';
    if (phase === 'join') {
      await this.startJoinProfile(profile, view, validation, rawProfile);
      return;
    }
    await this.switchToFinalProfile(profile, view, rawProfile);
  }

  private handleApplyFailure(code: string): void {
    if (code === 'bootstrap_consumed') {
      this.onboarding = reduceOnboarding(this.onboarding, { type: 'poll', result: 'consumed' });
      this.onboardingError = 'onboarding.consumedBody';
    } else if (code === 'device_disabled') {
      this.onboarding = reduceOnboarding(this.onboarding, { type: 'poll', result: 'disabled' });
      this.onboardingError = 'onboarding.disabledBody';
    } else {
      const stage = this.onboarding.stage;
      if (stage === 'joining' || stage === 'restarting_vpn' || stage === 'switching') {
        this.onboarding = reduceOnboarding(this.onboarding, { type: 'vpn_fail', reason: code });
      } else {
        this.onboarding = reduceOnboarding(this.onboarding, { type: 'apply_blocked', errorCode: code, reason: code });
      }
      if (code === 'secure_store_failed') {
        this.onboardingError = 'errors.secureStoreFailed';
      } else if (code === 'profile_invalid' || code === 'handoff_source_missing' || code === 'handoff_stage_failed') {
        this.onboardingError = 'errors.bootstrapInvalid';
      } else if (code === 'vpn_kernel_not_linked' || code === 'vpn_not_linked') {
        this.onboardingError = 'onboarding.applyUnavailableBody';
      } else if (code === 'network_unreachable' || code === 'timeout') {
        this.onboardingError = 'errors.networkUnreachable';
      } else if (code.indexOf('vpn_') === 0) {
        this.onboardingError = 'errors.generic';
      } else {
        this.onboardingError = 'onboarding.fetchFailedBody';
      }
    }
    this.onboardingMode = 'result';
    this.onboardingReason = code;
  }

  private startFinalProfilePolling(view: BootstrapBundleView): void {
    this.stopOnboardingTimer();
    this.onboardingTimer = setInterval(() => {
      this.pollFinalProfileTick(view);
    }, 2000);
  }

  private async pollFinalProfileTick(view: BootstrapBundleView): Promise<void> {
    const validation = this.activeOnboardingBundle;
    if (this.onboarding.stage !== 'polling_final' || this.pollingProfile || this.appContext === null ||
      validation === null || validation.bundle !== view || this.previewMode || !this.vpn.kernelLinked) {
      return;
    }
    this.pollingProfile = true;
    let result: ProfileFetchResult;
    try {
      result = await fetchPortalProfile(view.subscriptionUrl, '', '');
    } finally {
      this.pollingProfile = false;
    }
    if (this.activeOnboardingBundle !== validation || this.onboarding.stage !== 'polling_final') return;
    const now = Date.now();
    if (result.ok && !result.notModified && result.rawJson.length > 0) {
      const profile = prepareMobileProfile(result.rawJson, validation.rawJson, 'poll',
        this.appContext.filesDir, this.vpnController.snapshot().addresses);
      if (!profile.ok) {
        this.stopOnboardingTimer();
        this.handleApplyFailure(profile.code);
        return;
      }
      if (profile.phase === 'final') {
        this.stopOnboardingTimer();
        this.onboarding = reduceOnboarding(this.onboarding, { type: 'poll', result: 'final', nowMs: now });
        this.onboardingMode = 'applying';
        await this.switchToFinalProfile(profile, view, result.rawJson);
        return;
      }
      this.onboarding = reduceOnboarding(this.onboarding, { type: 'poll', result: 'join', nowMs: now });
    } else if (!result.ok) {
      if (result.code === 'network_unreachable' || result.code === 'timeout') {
        // The OS changes its network during VPN establishment. Allow the
        // existing bounded polling window to absorb transient failures.
        this.onboarding = reduceOnboarding(this.onboarding, { type: 'poll_tick', nowMs: now });
        if (this.onboarding.stage !== 'pending_activation') return;
        this.stopOnboardingTimer();
        this.onboardingMode = 'result';
        this.onboardingError = 'errors.networkUnreachable';
        this.onboardingReason = result.code;
        return;
      }
      this.stopOnboardingTimer();
      this.abandonTrialVpn();
      this.handleApplyFailure(result.code);
      return;
    }
    const ticked = reduceOnboarding(this.onboarding, { type: 'poll_tick', nowMs: now });
    this.onboarding = ticked;
    if (ticked.stage === 'pending_activation') {
      this.stopOnboardingTimer();
      this.onboardingMode = 'result';
      this.onboardingError = 'onboarding.pendingBody';
    }
  }

  private async switchToFinalProfile(profile: MobileProfile, view: BootstrapBundleView, rawProfile: string = ''): Promise<void> {
    const validation = this.activeOnboardingBundle;
    if (!profile.ok || profile.phase !== 'final' || profile.kernelJson.length === 0 ||
      validation === null || validation.bundle !== view || this.previewMode || !this.vpn.kernelLinked) {
      this.handleApplyFailure('profile_invalid');
      return;
    }
    this.cacheProfile('final', rawProfile, view.expires);
    const egressAvailable = false; // First enrollment never replaces the default route.
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'profile_switched', egressAvailable: egressAvailable });
    this.onboardingMode = 'applying';
    // Atomic switch uses the same persistent state directory and node identity; the
    // tunnel restarts on the final profile before sign-in.
    if (this.extensionVpn !== null && this.vpnController === this.extensionVpn) {
      this.extensionVpn.setPendingSource(rawProfile, validation.rawJson, validation.fingerprint);
    }
    const restarted = await this.vpnController.startFinal(profile.kernelJson, egressAvailable);
    if (this.activeOnboardingBundle !== validation) {
      if (restarted.ok) await this.vpnController.stop();
      return;
    }
    if (!restarted.ok) {
      this.handleApplyFailure(restarted.code);
      return;
    }
    const state = trustStateFromBundle(view, Date.now(), validation.rawJson);
    if (!(await trustService.saveTrustState(state, view.token))) {
      const stopRes = await this.vpnController.stop();
      this.handleApplyFailure('secure_store_failed');
      this.onboardingReason = stopRes.ok ? 'secure_store_failed' : 'secure_store_failed:' + stopRes.code;
      return;
    }
    if (this.activeOnboardingBundle !== validation) return;
    this.trust = state;
    this.sessionMemory.origin = state.origin;
    this.sessionMemory.deviceId = state.deviceId;
    this.vpn = this.vpnController.snapshot();
    this.signedIn = false;
    this.stopOnboardingTimer();
    this.activeOnboardingBundle = null;
    this.clearCachedProfile();
    this.pendingLocatorBinding = null;
    this.onboardingActive = false;
    this.onboarding = reduceOnboarding(this.onboarding, { type: 'vpn_restarted' });
    this.onboardingMode = 'entry';
    this.onboardingLocatorInput = '';
    this.onboardingManualInput = '';
    this.onboardingManualFingerprint = '';
    this.onboardingError = '';
    this.onboardingReason = '';
    this.locatorReview = null;
    this.pendingBundle = null;
    this.pendingTrust = null;
    this.refreshGate();
  }

  onboardingRetryPoll(): void {
    const next = reduceOnboarding(this.onboarding, { type: 'retry_poll', nowMs: Date.now() });
    this.onboarding = next;
    if (next.stage === 'polling_final') {
      this.onboardingError = '';
      this.onboardingReason = '';
      this.onboardingMode = 'applying';
      if (next.previewSimulation) {
        this.startOnboardingPreviewSimulation(this.activeOnboardingBundle !== null ? this.activeOnboardingBundle.bundle as BootstrapBundleView : this.emptyPreviewView());
      } else if (this.activeOnboardingBundle !== null && this.activeOnboardingBundle.bundle !== null) {
        this.startFinalProfilePolling(this.activeOnboardingBundle.bundle);
      }
    } else if (next.stage === 'failed' && next.errorCode === 'poll_failed') {
      this.onboardingMode = 'result';
    }
  }

  private emptyPreviewView(): BootstrapBundleView {
    return {
      v: 1, purpose: 'enroll', instanceId: '', origin: '', originHost: '', portalOrigin: '', portalHost: '', internalOrigin: '',
      internalHost: '', headscaleUrl: '', headscaleHost: '', subscriptionUrl: '', token: '', deviceId: '', deviceName: '',
      deviceKind: 'client', authorityKeys: [], hostPolicyKeys: [], passwordTicketKeys: [], bootstrapId: '', issuedAt: '',
      expires: '', signature: '', membershipKeyPresent: false, dnsRuleCount: 0, hasControlCa: false, minClientVersion: '',
    };
  }

  onboardingCancel(): void {
    if (this.onboardingMode === 'done') {
      this.closeOnboarding();
      this.route = 'overview';
      return;
    }
    this.closeOnboarding();
  }

  private stopOnboardingTimer(): void {
    if (this.onboardingTimer >= 0) {
      clearInterval(this.onboardingTimer);
      this.onboardingTimer = -1;
    }
  }

  bypassOnboardingForReview(): void {
    // Kept intentionally empty: there is no "trust anyway" path. Preview data is the
    // only way to explore the UI without native trust and VPN kernels.
  }

  // ---------- devices ----------

  deviceDetail(): DeviceRecord | null {
    for (let i = 0; i < this.devices.length; i++) {
      if (this.devices[i].id === this.deviceDetailId) {
        return this.devices[i];
      }
    }
    return null;
  }

  selfDeviceId(): string {
    if (this.trust !== null) {
      return this.trust.deviceId;
    }
    for (let i = 0; i < this.devices.length; i++) {
      if (this.devices[i].isSelf) {
        return this.devices[i].id;
      }
    }
    return '';
  }

  filteredDevices(): DeviceRecord[] {
    const query = this.deviceSearch.trim().toLowerCase();
    const out: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.status === 'revoked') {
        continue;
      }
      const name = deviceDisplayName(d).toLowerCase();
      if (query.length === 0 || name.indexOf(query) >= 0 || d.name.indexOf(query) >= 0 || d.id.toLowerCase().indexOf(query) >= 0) {
        out.push(d);
      }
    }
    return out;
  }

  deviceFacts(device: DeviceRecord): DeviceFacts {
    return {
      id: device.id, name: device.name, kind: device.kind, status: device.status, managed: device.managed,
      online: device.online, stale: device.stale, lastSeenSec: device.lastSeenSec, ipv4: device.ipv4, ipv6: device.ipv6,
      addressConflict: device.addressConflict, isSelf: device.isSelf || (this.trust !== null && device.id === this.trust.deviceId),
    };
  }

  actionsFor(device: DeviceRecord): DeviceAction[] {
    return availableActions(this.deviceFacts(device), {
      canManage: this.signedIn,
      resetRecoveryOffered: this.resetRecoveryDeviceId === device.id,
      egressActive: this.overview !== null && this.overview.egressPhase === 'active',
    });
  }

  openDeviceSheet(id: string): void {
    this.invalidateDeviceAction();
    this.deviceDetailId = id;
    this.sheet = SHEET_DEVICE;
    this.actionError = '';
    this.actionNotice = '';
    this.actionBusy = this.actionGate.isActive();
    this.revokeDraft = '';
    const device = this.deviceDetail();
    this.renameDraft = device !== null ? deviceDisplayName(device) : '';
  }

  openCreateSheet(): void {
    if (!this.signedIn) {
      this.toast('devices.needSession', true);
      return;
    }
    this.sheet = SHEET_CREATE;
    this.createName = '';
    this.createKind = 'client';
    this.createPlatform = 'harmonyos';
    this.createError = '';
  }

  async createDevice(): Promise<void> {
    if (this.createError === '') {
      // Precheck Fresh locally so the step-up dialog opens with the draft preserved.
      if (!this.isFreshNow()) {
        this.requireStepUp('devices.addTitle', () => this.createDeviceInternal(false));
        return;
      }
    }
    await this.createDeviceInternal(true);
  }

  private async createDeviceInternal(allowStepUp: boolean): Promise<void> {
    const issue = validateCreateDevice({ name: this.createName, kind: this.createKind, platform: this.createPlatform });
    if (issue.length > 0) {
      this.createError = issue === 'invalid_name' ? 'devices.nameHint' : 'errors.validationFailed';
      return;
    }
    if (this.createKind === 'infrastructure') {
      this.createError = 'errors.validationFailed';
      return;
    }
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    const scope = this.deviceWriteScope();
    const target = '';
    const writeId = 'create';
    const body = createDeviceWriteBody(this.createName, this.createKind, this.createPlatform);
    const key = this.writeIntents.keyFor(scope, target, writeId, body, () => newIdempotencyKey());
    const input: CreateDeviceRequest = { name: this.createName, kind: this.createKind, platform: this.createPlatform };
    const attempt = async (_allow: boolean): Promise<FreshAttemptResult<DeviceActionOutcome> | null> => {
      const result = await this.api.createDevice(input, key);
      if (epoch !== this.writeEpoch) {
        return null;
      }
      if (!result.ok) {
        const problem = result.problem;
        if (problem !== null && !shouldRetainWriteIntent(problem.status, problem.code)) {
          this.writeIntents.resolve(scope, target, writeId, body, key);
          if (problem.code === 'idempotency_conflict' || problem.status === 404) {
            await this.refreshDevices();
            if (epoch !== this.writeEpoch) {
              return null;
            }
          }
        }
      }
      return { ok: result.ok, value: result.value, problem: result.problem };
    };
    const callbacks: FreshRequestCallbacks<DeviceActionOutcome> = {
      onSuccess: async (_outcome: DeviceActionOutcome): Promise<void> => {
        this.writeIntents.resolve(scope, target, writeId, body, key);
        this.sheet = SHEET_NONE;
        this.createError = '';
        await this.refreshDevices();
        this.toast('devices.actionDone', false);
      },
      onProblem: async (problem: ProblemDetails | null): Promise<void> => {
        this.createError = problem === null ? 'errors.generic' : problemMessageKey(problem.code);
      },
      onSessionExpired: (): void => {
        this.sessionExpired();
      },
      onStepUpRequired: (labelKey: string): void => {
        this.stepUp = new StepUpState(labelKey);
      },
    };
    await this.stepUpScheduler.runFresh<DeviceActionOutcome>('devices.addTitle', allowStepUp, attempt, callbacks,
      (): boolean => epoch === this.writeEpoch && uiEpoch === this.actionUiEpoch);
  }

  triggerDeviceAction(action: DeviceAction): void {
    const device = this.deviceDetail();
    if (device === null) {
      return;
    }
    if (this.actionGate.isActive()) {
      return;
    }
    this.actionNotice = '';
    if (action === 'rename' && !validateDisplayTitle(this.renameDraft)) {
      this.actionError = 'errors.validationFailed';
      return;
    }
    if (action === 'revoke' && needsTypedRevoke(device.name) && !revokeConfirmationMatches(device.name, this.revokeDraft)) {
      this.actionError = 'devices.revokeTypeToConfirm';
      return;
    }
    const fields = emptyActionFields();
    if (action === 'rename') {
      fields.displayTitle = this.renameDraft.trim();
    } else if (action === 'revoke') {
      fields.confirmation = this.revokeDraft;
    }
    if (actionAuthClass(action) === 'fresh' && !this.isFreshNow()) {
      this.requireStepUp(actionLabelKey(action), () => this.performDeviceAction(action, fields, false));
      return;
    }
    this.performDeviceAction(action, fields, true);
  }

  private async performDeviceAction(action: DeviceAction, fields: ActionFields, allowStepUp: boolean): Promise<void> {
    const device = this.deviceDetail();
    if (device === null) {
      return;
    }
    if (this.actionGate.isActive()) {
      return;
    }
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    const scope = this.deviceWriteScope();
    const target = device.id;
    const writeId = 'action/' + action;
    const body = deviceActionWriteBody(action, fields.displayTitle, fields.confirmation,
      fields.egressPref, fields.transport, fields.sshHostFingerprint);
    const key = this.writeIntents.keyFor(scope, target, writeId, body, () => newIdempotencyKey());
    const attempt = async (_allow: boolean): Promise<FreshAttemptResult<DeviceActionOutcome> | null> => {
      if (this.deviceDetail() === null) {
        return null;
      }
      const gateAttempt = this.actionGate.begin();
      if (gateAttempt === 0) {
        return null;
      }
      this.actionBusy = true;
      this.actionError = '';
      this.actionNotice = '';
      const result = await this.api.deviceAction(target, action, fields, key);
      const currentAttempt = this.actionGate.finish(gateAttempt);
      this.actionBusy = this.actionGate.isActive();
      if (!currentAttempt || epoch !== this.writeEpoch) {
        if (!result.ok || result.value === null) {
          const staleProblem = result.problem;
          if (staleProblem !== null && !shouldRetainWriteIntent(staleProblem.status, staleProblem.code)) {
            this.writeIntents.resolve(scope, target, writeId, body, key);
          }
        }
        return null;
      }
      if (!result.ok || result.value === null) {
        const problem = result.problem;
        if (problem !== null && !shouldRetainWriteIntent(problem.status, problem.code)) {
          this.writeIntents.resolve(scope, target, writeId, body, key);
          if (problem.code === 'idempotency_conflict' || problem.status === 404) {
            await this.refreshDevices();
            if (epoch !== this.writeEpoch) {
              return null;
            }
          }
        }
        return { ok: false, value: null, problem: problem };
      }
      return { ok: true, value: result.value, problem: result.problem };
    };
    const callbacks: FreshRequestCallbacks<DeviceActionOutcome> = {
      onSuccess: async (outcome: DeviceActionOutcome): Promise<void> => {
        this.writeIntents.resolve(scope, target, writeId, body, key);
        if (action === 'reset-enrollment') {
          this.resetRecoveryDeviceId = '';
        }
        if (outcome.device !== null) {
          this.replaceDevice(outcome.device);
        }
        const noticeKey = replayOmissionNoticeKey(action, outcome.replaySecretOmitted, outcome.bundle !== null);
        const omitted = noticeKey.length > 0;
        if (omitted) {
          // A replayed one-time credential is never shown or re-issued automatically.
          this.activeBundle = null;
          this.actionNotice = noticeKey;
        } else if (outcome.bundle !== null) {
          // One-time bundle stays in memory only and is cleared when its sheet closes.
          this.activeBundle = outcome.bundle;
          this.sheet = SHEET_BUNDLE;
        } else if (action === 'revoke') {
          this.closeSheet();
        }
        if (!omitted) {
          if (action === 'reset-enrollment') {
            this.toast('devices.resetToPendingDone', false);
          } else {
            this.toast('devices.actionDone', false);
          }
        }
        this.renameDraft = outcome.device !== null ? deviceDisplayName(outcome.device) : this.renameDraft;
        this.revokeDraft = '';
        await this.refreshDevices();
      },
      onProblem: async (problem: ProblemDetails | null): Promise<void> => {
        if (problem === null) {
          this.actionError = 'errors.generic';
          return;
        }
        const dispatch = dispatchProblem(problem, 'ordinary');
        if (dispatch === 'reset_enrollment') {
          // 409 device_state_invalid recovery=reset-enrollment: offer Reset enrollment.
          this.resetRecoveryDeviceId = target;
          this.actionError = 'devices.enableResetNote';
          return;
        }
        this.actionError = problemMessageKey(problem.code);
      },
      onSessionExpired: (): void => {
        this.sessionExpired();
      },
      onStepUpRequired: (labelKey: string): void => {
        this.stepUp = new StepUpState(labelKey);
      },
    };
    await this.stepUpScheduler.runFresh<DeviceActionOutcome>(actionLabelKey(action), allowStepUp, attempt, callbacks,
      (): boolean => epoch === this.writeEpoch && uiEpoch === this.actionUiEpoch);
  }

  private replaceDevice(updated: DeviceRecord): void {
    const next: DeviceRecord[] = [];
    let replaced = false;
    for (let i = 0; i < this.devices.length; i++) {
      if (this.devices[i].id === updated.id) {
        next.push(updated);
        replaced = true;
      } else {
        next.push(this.devices[i]);
      }
    }
    if (!replaced) {
      next.push(updated);
    }
    this.devices = next;
  }

  copyDeviceAddress(device: DeviceRecord): void {
    const parts: string[] = [];
    if (device.ipv4.length > 0) {
      parts.push(device.ipv4);
    }
    if (device.ipv6.length > 0) {
      parts.push(device.ipv6);
    }
    if (parts.length === 0) {
      this.toast('devices.addressPending', true);
      return;
    }
    this.copyToClipboard(parts.join('\n'), 'devices.addressCopied');
  }

  copyActiveBundleLocator(): void {
    if (this.activeBundle !== null && this.activeBundle.locator.length > 0) {
      this.copyToClipboard(this.activeBundle.locator, 'common.copied');
    }
  }

  copyActiveBundleJson(): void {
    if (this.activeBundle !== null) {
      this.copyToClipboard(this.activeBundle.rawJson, 'common.copied');
    }
  }

  // ---------- security / access rules ----------

  accessSourceDevice(): DeviceRecord | null {
    const selfId = this.selfDeviceId();
    for (let i = 0; i < this.devices.length; i++) {
      if (this.devices[i].id === selfId) {
        return this.devices[i];
      }
    }
    return null;
  }

  accessTargets(): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.status === 'active' && d.managed && d.id !== this.selfDeviceId()) {
        out.push(d);
      }
    }
    return out;
  }

  private ensureAccessTarget(): void {
    const targets = this.accessTargets();
    let valid = false;
    for (let i = 0; i < targets.length; i++) {
      if (targets[i].id === this.accessTargetId) {
        valid = true;
      }
    }
    if (!valid) {
      this.accessTargetId = targets.length > 0 ? targets[0].id : '';
      this.loadAccessDraft();
    }
  }

  private loadAccessDraft(): void {
    this.accessDraftRemote = 'deny';
    this.accessDraftFiles = 'deny';
    this.accessDraftClipboard = false;
    this.accessDirty = false;
    this.accessError = '';
    const source = this.accessSourceDevice();
    if (source === null || this.accessTargetId.length === 0) {
      return;
    }
    for (let i = 0; i < this.access.rules.length; i++) {
      const r = this.access.rules[i];
      if (r.sourceId === source.id && r.targetId === this.accessTargetId) {
        this.accessDraftRemote = r.grant.remote;
        this.accessDraftFiles = r.grant.files;
        this.accessDraftClipboard = r.grant.clipboard;
      }
    }
  }

  selectAccessTarget(targetId: string): void {
    this.accessTargetId = targetId;
    this.loadAccessDraft();
  }

  accessDraftGrant(): Grant {
    return normalizeGrant(this.accessDraftRemote, this.accessDraftFiles, this.accessDraftClipboard);
  }

  accessSetRemote(remote: string): void {
    const next = withRemote(this.accessDraftGrant(), remote === 'view' ? 'view' : (remote === 'control' ? 'control' : 'deny'));
    this.applyAccessDraft(next);
  }

  accessSetFiles(files: string): void {
    const next = withFiles(this.accessDraftGrant(), files === 'read' ? 'read' : (files === 'write' ? 'write' : 'deny'));
    this.applyAccessDraft(next);
  }

  accessToggleClipboard(): void {
    const next = withClipboard(this.accessDraftGrant(), !this.accessDraftClipboard);
    this.applyAccessDraft(next);
  }

  private applyAccessDraft(grant: Grant): void {
    this.accessDraftRemote = grant.remote;
    this.accessDraftFiles = grant.files;
    this.accessDraftClipboard = grant.clipboard;
    this.accessDirty = true;
    this.accessError = '';
  }

  accessResetDraft(): void {
    this.loadAccessDraft();
  }

  async accessSave(): Promise<void> {
    if (!this.signedIn) {
      this.accessError = 'security.saveNeedsLogin';
      return;
    }
    const source = this.accessSourceDevice();
    if (source === null || this.accessTargetId.length === 0) {
      this.accessError = 'errors.notFound';
      return;
    }
    if (!this.accessDirty) {
      return;
    }
    if (!this.isFreshNow()) {
      this.requireStepUp('permissions.save', () => this.accessSaveInternal(false));
      return;
    }
    await this.accessSaveInternal(true);
  }

  private async accessSaveInternal(allowStepUp: boolean): Promise<void> {
    const source = this.accessSourceDevice();
    if (source === null || this.accessTargetId.length === 0) {
      return;
    }
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    const attempt = async (_allow: boolean): Promise<FreshAttemptResult<AccessMatrixRecord> | null> => {
      const currentSource = this.accessSourceDevice();
      if (currentSource === null || this.accessTargetId.length === 0) {
        return null;
      }
      const result = await this.api.saveAccessRule(currentSource.id, this.accessTargetId, this.accessDraftGrant());
      return {
        ok: result.ok && result.value !== null,
        value: result.value,
        problem: result.problem,
      };
    };
    const callbacks: FreshRequestCallbacks<AccessMatrixRecord> = {
      onSuccess: async (value: AccessMatrixRecord): Promise<void> => {
        this.access = value;
        this.accessDirty = false;
        this.accessError = '';
        this.toast('permissions.saved', false);
        await this.refreshDevices();
      },
      onProblem: async (problem: ProblemDetails | null): Promise<void> => {
        this.accessError = problem === null ? 'errors.generic' : problemMessageKey(problem.code);
      },
      onSessionExpired: (): void => {
        this.sessionExpired();
      },
      onStepUpRequired: (labelKey: string): void => {
        this.stepUp = new StepUpState(labelKey);
      },
    };
    await this.stepUpScheduler.runFresh<AccessMatrixRecord>('permissions.save', allowStepUp, attempt, callbacks,
      (): boolean => epoch === this.writeEpoch && uiEpoch === this.actionUiEpoch);
  }

  async signInWithDeviceKey(): Promise<void> {
    if (this.signInBusy || this.pairingBusy || this.previewMode || this.trust === null) {
      return;
    }
    const trust = this.trust;
    this.signInBusy = true;
    this.pairingBusy = true;
    this.signInError = '';
    try {
      const key = await getExistingLoginKey();
      if (!key.ok) {
        this.signInError = 'auth.deviceKeyUnavailable';
        return;
      }
      const ch = await this.api.requestPairingChallenge('login', null);
      if (!ch.ok || ch.value === null) {
        this.signInError = ch.problem !== null ? problemMessageKey(ch.problem.code) : 'errors.generic';
        return;
      }
      const check = verifyPairingChallenge(trust.origin, 'login', trust.deviceId, null,
        ch.value.nonce, ch.value.message, ch.value.expiresAt, Date.now());
      if (!check.ok) {
        this.signInError = 'auth.deviceKeyUnavailable';
        return;
      }
      const signed = await signWithLoginKey(check.expectedMessage);
      if (!signed.ok) {
        this.signInError = 'auth.deviceKeyUnavailable';
        return;
      }
      const result = await this.api.loginWithPairingKey(ch.value.nonce, key.publicPoint, signed.signature);
      if (result.ok && result.value !== null) {
        this.resetDeviceWriteState();
        this.session = result.value;
        this.signedIn = true;
        this.signInError = '';
        this.refreshGate();
        await this.refreshAll();
        return;
      }
      if (result.problem !== null && result.problem.code === 'restore_quarantined') {
        this.quarantined = true;
      }
      this.signInError = result.problem !== null ? problemMessageKey(result.problem.code) : 'errors.generic';
    } finally {
      this.signInBusy = false;
      this.pairingBusy = false;
    }
  }

  registerDeviceKeyRequest(): void {
    if (this.pairingBusy || this.previewMode || this.trust === null || !this.signedIn) {
      return;
    }
    this.pairingError = '';
    this.pairingNotice = '';
    if (!this.isFreshNow()) {
      this.requireStepUp('auth.registerKey', () => this.registerDeviceKeyInternal(false));
      return;
    }
    this.registerDeviceKeyInternal(true);
  }

  private async registerDeviceKeyInternal(allowStepUp: boolean): Promise<void> {
    if (this.pairingBusy || this.previewMode || this.trust === null || !this.signedIn) {
      return;
    }
    const trust = this.trust;
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    this.pairingBusy = true;
    this.pairingError = '';
    this.pairingNotice = '';
    try {
      const keys = await ensurePairingKeys();
      if (!keys.ok) {
        this.pairingError = 'auth.registerKeyUnavailable';
        return;
      }
      const attempt = async (_allow: boolean): Promise<FreshAttemptResult<PairedKeyRecord> | null> => {
        const ch = await this.api.requestPairingChallenge('register', keys.sshPublic);
        if (!ch.ok || ch.value === null) {
          return { ok: false, value: null, problem: ch.problem };
        }
        const check = verifyPairingChallenge(trust.origin, 'register', trust.deviceId, keys.sshPublic,
          ch.value.nonce, ch.value.message, ch.value.expiresAt, Date.now());
        if (!check.ok) {
          this.pairingError = 'auth.registerKeyUnavailable';
          return { ok: false, value: null, problem: null };
        }
        const signed = await signWithLoginKey(check.expectedMessage);
        if (!signed.ok) {
          this.pairingError = 'auth.registerKeyUnavailable';
          return { ok: false, value: null, problem: null };
        }
        const registered = await this.api.registerPairingKey(ch.value.nonce, keys.loginPublic,
          signed.signature, keys.sshPublic, sanitizePairingLabel(trust.deviceName));
        return { ok: registered.ok && registered.value !== null, value: registered.value, problem: registered.problem };
      };
      const callbacks: FreshRequestCallbacks<PairedKeyRecord> = {
        onSuccess: async (_value: PairedKeyRecord): Promise<void> => {
          this.pairingNotice = 'devices.actionDone';
          await this.refreshSecurity();
          this.toast('devices.actionDone', false);
        },
        onProblem: async (problem: ProblemDetails | null): Promise<void> => {
          if (problem !== null) {
            this.pairingError = problemMessageKey(problem.code);
          } else if (this.pairingError.length === 0) {
            this.pairingError = 'errors.generic';
          }
        },
        onSessionExpired: (): void => {
          this.sessionExpired();
        },
        onStepUpRequired: (labelKey: string): void => {
          this.stepUp = new StepUpState(labelKey);
        },
      };
      await this.stepUpScheduler.runFresh<PairedKeyRecord>('auth.registerKey', allowStepUp, attempt, callbacks,
        (): boolean => epoch === this.writeEpoch && uiEpoch === this.actionUiEpoch);
    } finally {
      this.pairingBusy = false;
    }
  }

  revokeTrustedKeyRequest(keyId: string, skipConfirm: boolean): void {
    if (!skipConfirm) {
      this.openConfirm('revoke-key', 'security.revokeKeyTitle', 'security.revokeKeyBody', 'security.revoke', keyId, true);
      return;
    }
    if (!this.isFreshNow()) {
      this.requireStepUp('security.revoke', () => this.revokeTrustedKeyInternal(keyId, false));
      return;
    }
    this.revokeTrustedKeyInternal(keyId, true);
  }

  private async revokeTrustedKeyInternal(keyId: string, allowStepUp: boolean): Promise<void> {
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    const attempt = async (_allow: boolean): Promise<FreshAttemptResult<boolean> | null> => {
      const result = await this.api.revokeTrustedDevice(keyId);
      return {
        ok: result.ok,
        value: result.ok ? true : null,
        problem: result.problem,
      };
    };
    const callbacks: FreshRequestCallbacks<boolean> = {
      onSuccess: async (_value: boolean): Promise<void> => {
        await this.refreshSecurity();
        this.toast('devices.actionDone', false);
      },
      onProblem: async (problem: ProblemDetails | null): Promise<void> => {
        this.toast(problem === null ? 'errors.generic' : problemMessageKey(problem.code), true);
      },
      onSessionExpired: (): void => {
        this.sessionExpired();
      },
      onStepUpRequired: (labelKey: string): void => {
        this.stepUp = new StepUpState(labelKey);
      },
    };
    await this.stepUpScheduler.runFresh<boolean>('security.revoke', allowStepUp, attempt, callbacks,
      (): boolean => epoch === this.writeEpoch && uiEpoch === this.actionUiEpoch);
  }

  revokeSessionRequest(sessionId: string): void {
    this.openConfirm('revoke-session', 'security.revokeSessionTitle', 'security.revokeSessionBody', 'security.revoke', sessionId, true);
  }

  private async revokeSessionInternal(sessionId: string): Promise<void> {
    let current = false;
    for (let i = 0; i < this.sessions.length; i++) {
      if (this.sessions[i].id === sessionId && this.sessions[i].current) {
        current = true;
      }
    }
    const result = await this.api.revokeSession(sessionId);
    if (result.ok) {
      if (current) {
        this.performLocalSignOut();
        return;
      }
      await this.refreshSecurity();
      this.toast('devices.actionDone', false);
      return;
    }
    if (result.problem !== null) {
      if (isSessionInvalid(result.problem)) {
        this.sessionExpired();
        return;
      }
      this.toast(problemMessageKey(result.problem.code), true);
    }
  }

  private performLocalSignOut(): void {
    this.sessionMemory.clear();
    this.polling.pauseAll();
    this.resetProtectedUi();
    this.refreshGate();
  }

  // ---------- settings ----------

  requestClearVpn(): void {
    this.openConfirm('clear-vpn', 'settings.vpnClear', 'settings.vpnClearBody', 'settings.vpnClear', '', false);
  }

  private async performClearVpn(): Promise<void> {
    await this.vpnController.clearState();
    this.vpn = this.vpnController.snapshot();
    if (this.previewMode) {
      this.previewVpn.startFinal('{"phase":"final"}', true);
      this.vpn = this.previewVpn.snapshot();
    }
    this.toast('settings.vpnCleared', false);
  }

  requestForgetNetwork(): void {
    this.openConfirm('forget', 'settings.resetLocal', 'settings.resetLocalBody', 'settings.resetLocal', '', true);
  }

  private async forgetNetwork(): Promise<void> {
    if (this.vpnBusy || (!this.previewMode && this.extensionVpn !== null && !(await this.extensionVpn.clearState()))) {
      this.toast('errors.generic', true);
      return;
    }
    await trustService.clear();
    if (this.previewMode) {
      await this.updatePreviewMode(false);
      return;
    }
    this.trust = null;
    this.sessionMemory.clear();
    this.polling.pauseAll();
    this.onboardingActive = false;
    this.resetProtectedUi();
    this.refreshGate();
    this.toast('settings.resetDone', false);
  }

  // ---------- remote desktop ----------

  private ensureTargets(): void {
    this.ensureRemoteTarget();
    this.ensureFilesTarget();
    this.ensureAccessTarget();
  }

  remoteTargets(): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.status === 'active' && canViewRemote(d.access)) {
        out.push(d);
      }
    }
    return out;
  }

  remoteTarget(): DeviceRecord | null {
    const targets = this.remoteTargets();
    for (let i = 0; i < targets.length; i++) {
      if (targets[i].id === this.remote.targetId) {
        return targets[i];
      }
    }
    return null;
  }

  remoteGrant(): Grant {
    const target = this.remoteTarget();
    return target !== null ? target.access : denyGrant();
  }

  private ensureRemoteTarget(): void {
    const targets = this.remoteTargets();
    let valid = false;
    for (let i = 0; i < targets.length; i++) {
      if (targets[i].id === this.remote.targetId) {
        valid = true;
      }
    }
    if (!valid) {
      this.selectRemoteTarget(targets.length > 0 ? targets[0].id : '');
    }
  }

  private closeRemoteHandle(sessionId: string): void {
    if (sessionId.length === 0) {
      return;
    }
    const bridge = getNativeBridge();
    if (bridge.info().linked) {
      bridge.remote().close(sessionId);
    }
  }

  selectRemoteTarget(targetId: string): void {
    // Always release the native handle and invalidate in-flight opens before
    // switching target, so consecutive switches never retain extra slots.
    this.endRemoteSession();
    this.remote.targetId = targetId;
    this.remote.sessionId = '';
    this.remote.sessionState = 'idle';
    this.remote.errorKey = '';
    this.remote.errorCode = '';
    this.remote.controlling = false;
    this.remote.noticeKey = '';
    this.remote.passwordPrompt = false;
    this.remote.passwordDraft = '';
    this.remote.passwordError = '';
    this.remote.achievedFps = null;
    this.remote.displayIndex = 0;
    this.remote.frameWidth = 0;
    this.remote.frameHeight = 0;
    this.remote.frameSequence = 0;
    this.remote.title = '';
  }

  private buildRemoteOpenRequest(target: DeviceRecord, grant: Grant, password: string): RemoteOpenRequest {
    const host = target.ipv4.length > 0 ? target.ipv4 : target.ipv6;
    // Real-target SSH is outside 8.5b. remoteOpenBlocker() stops this request
    // before any native call so an empty ssh_host_fingerprint is never sent.
    const request: RemoteOpenRequest = {
      target_id: target.id,
      host: host,
      port: 0,
      transport: 'ssh',
      ssh_host_fingerprint: '',
      remote_grant: grant.remote,
      clipboard: effectiveClipboard(grant),
      requested_fps: this.remote.requestedRate,
    };
    if (password.length > 0) {
      request.desktop_password = password;
    }
    return request;
  }

  private ensureRemoteSink(): void {
    if (this.remoteSinkInstalled) {
      return;
    }
    const bridge = getNativeBridge();
    if (!bridge.info().linked) {
      return;
    }
    bridge.remote().registerSink(new StoreRemoteSink(this));
    this.remoteSinkInstalled = true;
  }

  private async activateRemoteSession(epoch: number, payload: string): Promise<void> {
    const data = parseJsonObject(payload);
    const session = jsonStr(data, 'sessionId', '');
    if (session.length === 0) {
      if (this.remoteSessions.isCurrent(epoch)) {
        const code: RemoteErrorCode = normalizeRemoteError('protocol_error');
        this.remote.sessionState = 'error';
        this.remote.errorCode = code;
        this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      }
      return;
    }
    if (!this.remoteSessions.adopt(epoch, session)) {
      // Stale attempt: adopt() already released the returned handle.
      return;
    }
    this.remote.sessionId = this.remoteSessions.current();
    const width = jsonNum(data, 'width', 0);
    const height = jsonNum(data, 'height', 0);
    if (width > 0) {
      this.remote.frameWidth = width;
    }
    if (height > 0) {
      this.remote.frameHeight = height;
    }
    this.remote.title = jsonStr(data, 'title', '');
    this.remote.passwordPrompt = false;
    this.remote.passwordError = '';
    const bridge = getNativeBridge();
    // Native assertions only: the Go handshake emits the actual wire bytes.
    const pixelFormat = await bridge.remote().setPixelFormatCanonical(session);
    const encodings = await bridge.remote().offerEncodings(session, RFB_ALLOWED_ENCODINGS);
    const cadence = await bridge.remote().setRequestedCadence(session, this.remote.requestedRate);
    if (!this.remoteSessions.isCurrent(epoch) || !this.remoteSessions.matches(session)) {
      // Target switched or the session closed while assertions were in flight.
      if (this.remoteSessions.matches(session)) {
        this.remoteSessions.closeActive();
      }
      if (this.remote.sessionId === session) {
        this.remote.sessionId = '';
      }
      return;
    }
    if (!pixelFormat.ok || !encodings.ok || !cadence.ok) {
      const failed = !pixelFormat.ok ? pixelFormat : (!encodings.ok ? encodings : cadence);
      const code: RemoteErrorCode = normalizeRemoteError(failed.code);
      this.remoteSessions.closeIfActive(session);
      this.remote.sessionId = '';
      if (this.remote.sessionState !== 'connected') {
        this.remote.sessionState = 'error';
        this.remote.errorCode = code;
        this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      }
      return;
    }
    if (this.remote.sessionId === session && this.remote.sessionState !== 'connected') {
      this.remote.sessionState = 'authenticating';
      this.remote.noticeKey = 'remote.connecting';
    }
  }

  onRemoteEngineState(sessionId: string, state: string, detail: string): void {
    const obj = parseJsonObject(detail);
    const current: RemoteEventState = {
      sessionId: this.remote.sessionId,
      sessionState: this.remote.sessionState,
      errorCode: this.remote.errorCode,
      frameSequence: this.remote.frameSequence,
    };
    const event: RemoteEventInput = {
      sessionId: sessionId,
      state: state,
      code: jsonStr(obj, 'code', ''),
      sequence: jsonNum(obj, 'sequence', 0),
      width: jsonNum(obj, 'width', 0),
      height: jsonNum(obj, 'height', 0),
    };
    const outcome: RemoteEventOutcome = applyRemoteEngineEvent(current, event);
    if (!outcome.accepted) {
      // Late events for a closed/old handle never touch the current session.
      return;
    }
    if (outcome.closeHandle) {
      this.remoteSessions.closeIfActive(sessionId);
      this.remote.sessionId = '';
    }
    this.remote.sessionState = outcome.state.sessionState;
    this.remote.frameSequence = outcome.state.frameSequence;
    if (outcome.error) {
      const code: RemoteErrorCode = normalizeRemoteError(outcome.state.errorCode);
      this.remote.errorCode = code;
      this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      this.remote.passwordPrompt = false;
      return;
    }
    if (outcome.closed) {
      this.remote.errorCode = outcome.state.errorCode;
      if (outcome.state.sessionState !== 'error') {
        this.remote.errorKey = '';
      }
      this.remote.passwordPrompt = false;
      return;
    }
    if (outcome.firstFrame) {
      this.remote.errorKey = '';
      this.remote.errorCode = '';
      this.remote.passwordPrompt = false;
      this.remote.passwordError = '';
      if (this.remote.noticeKey === 'remote.connecting') {
        this.remote.noticeKey = '';
      }
    }
    if (outcome.firstFrame || (outcome.frame && this.remote.sessionState === 'connected')) {
      this.cadence.recordFrame(Date.now());
      this.remote.achievedFps = this.cadence.achievedFps(Date.now());
    }
    if (event.width > 0) {
      this.remote.frameWidth = event.width;
    }
    if (event.height > 0) {
      this.remote.frameHeight = event.height;
    }
  }

  async connectRemote(): Promise<void> {
    const target = this.remoteTarget();
    if (target === null) {
      this.remote.sessionState = 'error';
      this.remote.errorKey = 'remote.noTargetsBody';
      return;
    }
    const grant = target.access;
    if (!canViewRemote(grant)) {
      this.remote.sessionState = 'error';
      this.remote.errorCode = 'grant_denied';
      this.remote.errorKey = 'remote.grantDenied';
      return;
    }
    if (!target.online) {
      this.remote.sessionState = 'error';
      this.remote.errorKey = 'devices.statusOffline';
      this.remote.errorCode = 'transport_lost';
      return;
    }
    const bridge = getNativeBridge();
    const epoch = this.remoteSessions.beginAttempt();
    this.remote.sessionId = '';
    this.remote.sessionState = 'connecting';
    this.remote.errorKey = '';
    this.remote.errorCode = '';
    this.remote.noticeKey = '';
    this.remote.passwordError = '';
    this.remote.passwordPrompt = false;
    this.remote.frameWidth = 0;
    this.remote.frameHeight = 0;
    this.remote.frameSequence = 0;
    this.remote.title = '';
    const request: RemoteOpenRequest = this.buildRemoteOpenRequest(target, grant, '');
    const blocker = remoteOpenBlocker(request);
    if (blocker.length > 0) {
      // Real-target SSH is outside 8.5b: never call native with an empty
      // host fingerprint; report not_configured before any native open.
      const code: RemoteErrorCode = normalizeRemoteError(blocker);
      this.remote.sessionState = 'error';
      this.remote.errorCode = code;
      this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      return;
    }
    if (!bridge.info().linked) {
      // Engine not linked: never claim pixels/input; report the honest error state.
      this.remote.sessionState = 'error';
      this.remote.errorCode = 'engine_not_linked';
      this.remote.errorKey = 'remote.engineNotLinkedBody';
      return;
    }
    this.ensureRemoteSink();
    const opened = await bridge.remote().open(JSON.stringify(request));
    if (!this.remoteSessions.isCurrent(epoch)) {
      const stalePayload = parseJsonObject(opened.payload);
      const staleSession = jsonStr(stalePayload, 'sessionId', '');
      if (staleSession.length > 0) {
        this.remoteSessions.adopt(epoch, staleSession);
      }
      return;
    }
    if (!opened.ok) {
      const failurePayload = parseJsonObject(opened.payload);
      const pendingSession = jsonStr(failurePayload, 'sessionId', '');
      if (pendingSession.length > 0 && this.remoteSessions.adopt(epoch, pendingSession)) {
        this.remote.sessionId = this.remoteSessions.current();
      }
      const code: RemoteErrorCode = normalizeRemoteError(opened.code);
      this.remote.sessionState = 'error';
      this.remote.errorCode = code;
      this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      if (code === 'password_required') {
        this.remote.passwordPrompt = true;
      }
      return;
    }
    await this.activateRemoteSession(epoch, opened.payload);
  }

  async submitRemotePassword(): Promise<void> {
    if (this.remote.passwordDraft.length === 0) {
      this.remote.passwordError = 'auth.passwordRequired';
      return;
    }
    // The password is handed to the native engine for VncAuth only; it is never logged.
    const password = this.remote.passwordDraft;
    this.remote.passwordDraft = '';
    this.remote.passwordPrompt = false;
    this.remote.passwordError = '';
    const bridge = getNativeBridge();
    const sessionId = this.remote.sessionId;
    if (sessionId.length === 0) {
      const target = this.remoteTarget();
      if (target === null) {
        this.remote.sessionState = 'error';
        this.remote.errorKey = 'remote.noTargetsBody';
        return;
      }
      const epoch = this.remoteSessions.beginAttempt();
      this.remote.sessionId = '';
      const request: RemoteOpenRequest = this.buildRemoteOpenRequest(target, target.access, password);
      this.remote.sessionState = 'connecting';
      const blocker = remoteOpenBlocker(request);
      if (blocker.length > 0) {
        const code: RemoteErrorCode = normalizeRemoteError(blocker);
        this.remote.sessionState = 'error';
        this.remote.errorCode = code;
        this.remote.errorKey = remoteErrorSpec(code).i18nKey;
        return;
      }
      if (!bridge.info().linked) {
        this.remote.noticeKey = 'remote.engineNotLinkedBody';
        return;
      }
      this.ensureRemoteSink();
      const opened = await bridge.remote().open(JSON.stringify(request));
      if (!this.remoteSessions.isCurrent(epoch)) {
        const stalePayload = parseJsonObject(opened.payload);
        const staleSession = jsonStr(stalePayload, 'sessionId', '');
        if (staleSession.length > 0) {
          this.remoteSessions.adopt(epoch, staleSession);
        }
        return;
      }
      if (!opened.ok) {
        const failurePayload = parseJsonObject(opened.payload);
        const pendingSession = jsonStr(failurePayload, 'sessionId', '');
        if (pendingSession.length > 0 && this.remoteSessions.adopt(epoch, pendingSession)) {
          this.remote.sessionId = this.remoteSessions.current();
        }
        const code: RemoteErrorCode = normalizeRemoteError(opened.code);
        this.remote.sessionState = 'error';
        this.remote.errorCode = code;
        this.remote.errorKey = remoteErrorSpec(code).i18nKey;
        if (code === 'password_required') {
          this.remote.passwordPrompt = true;
        }
        return;
      }
      await this.activateRemoteSession(epoch, opened.payload);
      return;
    }
    if (!bridge.info().linked) {
      this.remote.noticeKey = 'remote.engineNotLinkedBody';
      return;
    }
    this.ensureRemoteSink();
    const epoch = this.remoteSessions.epoch();
    const result = await bridge.remote().submitPassword(sessionId, password, false);
    if (!this.remoteSessions.isCurrent(epoch) || !this.remoteSessions.matches(sessionId)) {
      const stalePayload = parseJsonObject(result.payload);
      const staleSession = jsonStr(stalePayload, 'sessionId', '');
      if (staleSession.length > 0 && staleSession !== sessionId) {
        this.remoteSessions.release(staleSession);
      }
      return;
    }
    if (!result.ok) {
      const code: RemoteErrorCode = normalizeRemoteError(result.code);
      this.remoteSessions.closeIfActive(sessionId);
      this.remote.sessionId = '';
      this.remote.sessionState = 'error';
      this.remote.errorCode = code;
      this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      this.remote.passwordPrompt = false;
      return;
    }
    await this.activateRemoteSession(epoch, result.payload);
  }

  endRemoteSession(): void {
    this.remoteSessions.invalidate();
    this.remote.sessionId = '';
    this.remote.sessionState = 'idle';
    this.remote.errorKey = '';
    this.remote.errorCode = '';
    this.remote.controlling = false;
    this.remote.noticeKey = '';
    this.remote.achievedFps = null;
    this.remote.passwordPrompt = false;
    this.remote.passwordDraft = '';
    this.remote.passwordError = '';
    this.remote.frameWidth = 0;
    this.remote.frameHeight = 0;
    this.remote.frameSequence = 0;
    this.remote.title = '';
  }

  takeRemoteControl(): void {
    const grant = this.remoteGrant();
    if (!canControlRemote(grant)) {
      this.remote.noticeKey = 'remote.grantViewOnly';
      return;
    }
    this.remote.controlling = true;
    this.remote.noticeKey = '';
  }

  releaseRemoteControl(): void {
    this.remote.controlling = false;
  }

  async setRemoteCadence(tier: string): Promise<void> {
    let selected: CadenceTier = 'balanced';
    if (tier === 'auto' || tier === 'smooth' || tier === 'low') {
      selected = tier;
    }
    this.cadence.selectTier(selected, Date.now());
    this.remote.cadenceTier = selected;
    this.remote.requestedRate = this.cadence.requestedRate();
    this.remote.achievedFps = null;
    const sessionId = this.remote.sessionId;
    if (sessionId.length > 0 && getNativeBridge().info().linked) {
      await getNativeBridge().remote().setRequestedCadence(sessionId, this.remote.requestedRate);
    }
  }

  remoteInputGate(): InputPermissions {
    return inputGate({
      foreground: this.foreground,
      visible: true,
      unlocked: true,
      ownsControl: this.remote.controlling,
      connected: this.remote.sessionState === 'connected',
      grant: this.remoteGrant(),
    });
  }

  private remoteEngineId(): string {
    if (this.remote.sessionId.length > 0) {
      return this.remote.sessionId;
    }
    const target = this.remoteTarget();
    return target !== null ? target.id : '';
  }

  // Touchpad gestures (single-finger move, tap click, two-finger scroll) call these
  // methods; all input is gated by control grant + foreground + connected + explicit
  // control ownership, and view-only sessions never send buttons/keys/clipboard.
  async remoteTouchMove(dx: number, dy: number): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.pointer) {
      this.remote.noticeKey = gate.reason === 'not_controlling' ? 'remote.touchpadDisabled' : 'remote.inputNotSent';
      return;
    }
    const bridge = getNativeBridge();
    const result = await bridge.remote().pointer(this.remoteEngineId(), 0, Math.round(dx), Math.round(dy));
    if (!result.ok) {
      this.remote.noticeKey = 'remote.inputNotSent';
    }
  }

  async remoteTouchTap(): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.pointer) {
      this.remote.noticeKey = gate.reason === 'not_controlling' ? 'remote.touchpadDisabled' : 'remote.inputNotSent';
      return;
    }
    const bridge = getNativeBridge();
    if (!(await bridge.remote().pointer(this.remoteEngineId(), 1, 0, 0)).ok) {
      this.remote.noticeKey = 'remote.inputNotSent';
    }
  }

  async remoteTouchScroll(dy: number): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.pointer) {
      this.remote.noticeKey = gate.reason === 'not_controlling' ? 'remote.touchpadDisabled' : 'remote.inputNotSent';
      return;
    }
    const wheelButtons = dy >= 0 ? 16 : 8;
    const count = Math.min(4, Math.max(1, Math.round(Math.abs(dy) / 12)));
    const bridge = getNativeBridge();
    for (let i = 0; i < count; i++) {
      if (!(await bridge.remote().pointer(this.remoteEngineId(), wheelButtons, 0, 0)).ok) {
        this.remote.noticeKey = 'remote.inputNotSent';
        break;
      }
    }
  }

  async remoteSpecialKey(name: string): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.key) {
      this.remote.noticeKey = gate.reason === 'not_controlling' ? 'remote.touchpadDisabled' : 'remote.inputNotSent';
      return;
    }
    const bridge = getNativeBridge();
    const id = this.remoteEngineId();
    if (name === 'ctrl-alt-del') {
      await bridge.remote().key(id, KEY_CONTROL_L, true);
      await bridge.remote().key(id, KEY_ALT_L, true);
      const sent = await bridge.remote().key(id, KEY_DELETE, true);
      await bridge.remote().key(id, KEY_DELETE, false);
      await bridge.remote().key(id, KEY_ALT_L, false);
      await bridge.remote().key(id, KEY_CONTROL_L, false);
      if (!sent.ok) {
        this.remote.noticeKey = 'remote.inputNotSent';
      }
      return;
    }
    let keysym = KEY_ESCAPE;
    if (name === 'tab') {
      keysym = KEY_TAB;
    } else if (name === 'enter') {
      keysym = KEY_ENTER;
    } else if (name === 'backspace') {
      keysym = KEY_BACKSPACE;
    }
    const down = await bridge.remote().key(id, keysym, true);
    await bridge.remote().key(id, keysym, false);
    if (!down.ok) {
      this.remote.noticeKey = 'remote.inputNotSent';
    }
  }

  async remoteCopyFromRemote(): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.clipboardReceive) {
      this.remote.noticeKey = 'remote.clipboardUnavailable';
      return;
    }
    const bridge = getNativeBridge();
    const result = await bridge.remote().clipboardReceive(this.remoteEngineId());
    if (!result.ok) {
      this.remote.noticeKey = 'remote.inputNotSent';
      return;
    }
    const check = validateClipboardText(result.payload);
    if (!check.ok) {
      this.remote.noticeKey = 'remote.clipboardTooLarge';
      return;
    }
    // Explicit "Copy from remote": the local clipboard is written only after the engine
    // returns validated text, and the change-count guard is enforced by the engine.
    const copied = await Platform.copyText(result.payload);
    this.remote.noticeKey = copied ? 'remote.clipboardCopied' : 'errors.generic';
  }

  async remotePasteToRemote(): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.clipboardSend) {
      this.remote.noticeKey = 'remote.clipboardUnavailable';
      return;
    }
    const read = await Platform.readText();
    if (!read.ok) {
      if (read.reason === 'clipboard_permission_required') {
        this.remote.noticeKey = 'remote.clipboardPermissionRequired';
      } else if (read.reason === 'empty') {
        this.remote.noticeKey = 'remote.clipboardEmpty';
      } else {
        this.remote.noticeKey = 'errors.generic';
      }
      return;
    }
    const check = validateClipboardText(read.text);
    if (!check.ok) {
      this.remote.noticeKey = 'remote.clipboardTooLarge';
      return;
    }
    const result = await getNativeBridge().remote().clipboardSend(this.remoteEngineId(), read.text);
    this.remote.noticeKey = result.ok ? 'remote.clipboardSent' : 'remote.inputNotSent';
  }

  // ---------- files ----------

  fileTargets(): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.status === 'active' && canReadFiles(d.access)) {
        out.push(d);
      }
    }
    return out;
  }

  filesTarget(): DeviceRecord | null {
    const targets = this.fileTargets();
    for (let i = 0; i < targets.length; i++) {
      if (targets[i].id === this.files.targetId) {
        return targets[i];
      }
    }
    return null;
  }

  private ensureFilesTarget(): void {
    const targets = this.fileTargets();
    let valid = false;
    for (let i = 0; i < targets.length; i++) {
      if (targets[i].id === this.files.targetId) {
        valid = true;
      }
    }
    if (!valid) {
      this.selectFilesTarget(targets.length > 0 ? targets[0].id : '');
    }
  }

  selectFilesTarget(targetId: string): void {
    this.files.targetId = targetId;
    this.files.noticeKey = '';
  }

  setFilesPane(pane: string): void {
    this.files.pane = pane === 'local' ? 'local' : 'remote';
  }

  fileWriteAllowed(): boolean {
    const target = this.filesTarget();
    return target !== null && canWriteFiles(target.access);
  }

  fileReadAllowed(): boolean {
    const target = this.filesTarget();
    return target !== null && canReadFiles(target.access);
  }

  async filesChooseFolder(): Promise<void> {
    if (this.previewMode) {
      // Preview data has no real local files: use an opaque synthetic root token.
      this.files.rootToken = 'root_preview';
      this.files.noticeKey = 'files.folderChosen';
      return;
    }
    if (this.appContext === null) {
      this.files.noticeKey = 'files.folderPickFailed';
      return;
    }
    const picked = await Platform.pickFolder(this.appContext);
    if (!picked.ok) {
      this.files.noticeKey = picked.reason === 'cancelled' ? '' : 'files.folderPickFailed';
      return;
    }
    this.files.rootToken = picked.rootToken;
    this.files.noticeKey = 'files.folderChosen';
  }

  private syncFiles(): void {
    this.files.items = this.queue.snapshot();
    this.files.rateLimit = this.queue.rateLimit();
  }

  private filesPreviewNextName(direction: string): string {
    if (direction === 'upload') {
      // Second preview upload conflicts with an existing remote file name.
      this.files.simulatedUploads = this.files.simulatedUploads + 1;
      return this.files.simulatedUploads % 2 === 1 ? 'design-notes.pdf' : 'quarterly-report.pdf';
    }
    this.files.simulatedDownloads = this.files.simulatedDownloads + 1;
    return this.files.simulatedDownloads % 2 === 1 ? 'quarterly-report.pdf' : 'backup-2025.tar';
  }

  filesUpload(): void {
    const target = this.filesTarget();
    if (target === null) {
      this.files.noticeKey = 'files.noTargetBody';
      return;
    }
    if (!this.fileWriteAllowed()) {
      this.files.noticeKey = 'files.permissionReadOnly';
      return;
    }
    if (!this.previewMode) {
      // Real transfers need the Go files module and ownmesh-transfer; no bytes move here.
      this.files.noticeKey = 'files.engineNotLinkedBody';
      return;
    }
    const name = this.filesPreviewNextName('upload');
    const added = this.queue.add({ displayName: name, direction: 'upload', bytesTotal: 26214400 });
    if (!added.ok || added.item === null) {
      this.files.noticeKey = added.reason === 'queue_full' ? 'files.queueDepth' : 'errors.validationFailed';
      return;
    }
    const itemId = added.item.id;
    this.queue.attachTransferId(itemId, 'tr_preview_' + itemId);
    this.files.noticeKey = 'files.previewSimulated';
    this.syncFiles();
    this.startFilesTimer();
  }

  filesDownload(): void {
    const target = this.filesTarget();
    if (target === null) {
      this.files.noticeKey = 'files.noTargetBody';
      return;
    }
    if (!this.fileReadAllowed()) {
      this.files.noticeKey = 'files.permissionDenied';
      return;
    }
    if (!this.previewMode) {
      this.files.noticeKey = 'files.engineNotLinkedBody';
      return;
    }
    const name = this.filesPreviewNextName('download');
    const added = this.queue.add({ displayName: name, direction: 'download', bytesTotal: 8388608 });
    if (!added.ok || added.item === null) {
      this.files.noticeKey = added.reason === 'queue_full' ? 'files.queueDepth' : 'errors.validationFailed';
      return;
    }
    this.files.noticeKey = 'files.previewSimulated';
    this.syncFiles();
    this.startFilesTimer();
  }

  private startFilesTimer(): void {
    if (this.filesTimer >= 0) {
      return;
    }
    this.filesTimer = setInterval(() => {
      this.simulateFilesTick();
    }, FILES_PREVIEW_TICK_MS);
  }

  private stopFilesTimer(): void {
    if (this.filesTimer >= 0) {
      clearInterval(this.filesTimer);
      this.filesTimer = -1;
    }
  }

  private hasRunnableTransfers(): boolean {
    const items = this.queue.snapshot();
    for (let i = 0; i < items.length; i++) {
      const s = items[i].state;
      if (s === 'transferring' || s === 'verifying' || s === 'queued') {
        return true;
      }
    }
    return false;
  }

  private simulateFilesTick(): void {
    if (!this.previewMode || !this.foreground) {
      return;
    }
    const items = this.queue.snapshot();
    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (item.state === 'transferring') {
        const step = Math.max(1, Math.floor(item.bytesTotal / 4));
        const next = item.bytesDone + step;
        if (item.direction === 'download' && item.displayName === 'backup-2025.tar' && next * 10 >= item.bytesTotal * 4) {
          this.queue.markNeedsReselect(item.id, 'root_permission_missing');
          continue;
        }
        this.queue.progress(item.id, next);
      } else if (item.state === 'verifying') {
        if (item.direction === 'upload' && item.displayName === 'quarterly-report.pdf' && item.conflict === 'none') {
          // Host commit refuses to overwrite: ask Rename / Skip / Cancel.
          this.queue.markConflict(item.id, 'quarterly-report.pdf');
        } else {
          this.queue.complete(item.id);
        }
      }
    }
    this.syncFiles();
    for (let i = 0; i < this.files.items.length; i++) {
      if (this.files.items[i].conflict === 'pending' && this.files.conflictItemId.length === 0) {
        this.files.conflictItemId = this.files.items[i].id;
        this.files.conflictDraftName = this.files.items[i].displayName;
        this.files.conflictError = '';
        break;
      }
    }
    if (!this.hasRunnableTransfers()) {
      this.stopFilesTimer();
    }
  }

  filesPause(id: string): void {
    this.queue.pause(id);
    this.syncFiles();
  }

  filesResume(id: string): void {
    const result: TransferMutation = this.queue.resume(id);
    if (!result.ok) {
      this.files.noticeKey = 'errors.generic';
    }
    this.syncFiles();
    this.startFilesTimer();
  }

  filesCancel(id: string): void {
    const result = this.queue.cancel(id);
    if (result.ok && result.abortTransferId.length > 0) {
      // Real uploads call host ownmesh-transfer abort(transfer_id) through the engine;
      // the host removes its own temp file. Preview has no engine call.
      if (getNativeBridge().info().linked) {
        getNativeBridge().files().abortUpload(result.abortTransferId);
      }
    }
    this.syncFiles();
    this.startFilesTimer();
  }

  filesRetry(id: string): void {
    this.queue.retry(id);
    this.syncFiles();
    this.startFilesTimer();
  }

  filesRemove(id: string): void {
    this.queue.remove(id);
    if (this.files.conflictItemId === id) {
      this.files.conflictItemId = '';
    }
    this.syncFiles();
  }

  filesPauseAll(): void {
    this.queue.pauseAll();
    this.syncFiles();
  }

  filesResumeAll(): void {
    this.queue.resumeAll();
    this.syncFiles();
    this.startFilesTimer();
  }

  filesSetRateLimit(kib: number | null): void {
    if (this.queue.setRateLimit(kib)) {
      this.syncFiles();
    }
  }

  filesConflictDraftChanged(value: string): void {
    this.files.conflictDraftName = value;
    this.files.conflictError = '';
  }

  filesResolveConflict(decision: ConflictDecision): void {
    const id = this.files.conflictItemId;
    if (id.length === 0) {
      return;
    }
    const result = this.queue.resolveConflict(id, decision, this.files.conflictDraftName.trim());
    if (!result.ok) {
      this.files.conflictError = result.reason === 'name_unchanged' ? 'files.conflictBody' : 'errors.invalidRequest';
      return;
    }
    if (result.abortTransferId.length > 0 && getNativeBridge().info().linked) {
      getNativeBridge().files().abortUpload(result.abortTransferId);
    }
    this.files.conflictItemId = '';
    this.files.conflictError = '';
    this.files.noticeKey = decision === 'skip' ? 'files.conflictWaiting' : '';
    this.syncFiles();
    this.startFilesTimer();
  }

  filesReselectRequest(id: string): void {
    this.files.reselectItemId = id;
  }

  cancelFilesReselect(): void {
    this.files.reselectItemId = '';
    this.files.noticeKey = 'files.reselectCancelled';
  }

  async filesReselectConfirm(): Promise<void> {
    const id = this.files.reselectItemId;
    if (id.length === 0) {
      return;
    }
    if (this.previewMode) {
      // Preview root grant is synthetic: reselect succeeds and resumes.
      const outcome = this.queue.reselect(id, true, true);
      if (outcome !== 'still_blocked') {
        this.files.reselectItemId = '';
        this.files.noticeKey = 'files.resumedFrom';
        this.syncFiles();
        this.startFilesTimer();
      }
      return;
    }
    // Real flow: choose the root again, then let the engine verify binding_hash and
    // prefix digest before resuming. Without the files engine, the item stays paused.
    if (this.appContext === null) {
      this.files.noticeKey = 'files.folderPickFailed';
      return;
    }
    const picked = await Platform.pickFolder(this.appContext);
    if (!picked.ok) {
      this.files.noticeKey = picked.reason === 'cancelled' ? 'files.reselectCancelled' : 'files.folderPickFailed';
      return;
    }
    this.files.reselectItemId = '';
    this.files.noticeKey = 'files.engineNotLinkedBody';
  }

  // ---------- clipboard for locator/fingerprint copy ----------

  copyLocatorFingerprint(): void {
    if (this.locatorReview !== null) {
      this.copyToClipboard(this.locatorReview.f, 'common.copied');
    } else if (this.pendingBundle !== null && this.pendingBundle.fingerprint.length > 0) {
      this.copyToClipboard(this.pendingBundle.fingerprint, 'common.copied');
    }
  }

  // ---------- formatting helpers for views ----------

  formatFetched(): string {
    return formatClockTime(this.overviewFetchedAtMs);
  }

  formatDevicesTime(): string {
    return formatClockTime(this.devicesFetchedAtMs);
  }

  formatNow(): string {
    return formatUtcTimestamp(this.nowMs);
  }

  fingerprintGroups(): string[] {
    if (this.pendingBundle !== null && this.pendingBundle.fingerprint.length === 64) {
      return formatFingerprintDisplay(this.pendingBundle.fingerprint);
    }
    if (this.locatorReview !== null) {
      return formatFingerprintDisplay(this.locatorReview.f);
    }
    return [];
  }

  onboardingStep(): number {
    return onboardingProgressStepSafe(this.onboarding.stage);
  }

  deviceCount(): number {
    return this.filteredDevices().length;
  }

  currentBundleNote(): string {
    return this.previewMode && this.activeBundle !== null ? 'devices.previewWrite' : 'devices.bundleOnce';
  }
}

function normalizeManualFingerprint(input: string): string | null {
  const cleaned = input.replace(/[\s:-]+/g, '').toLowerCase();
  return /^[0-9a-f]{64}$/.test(cleaned) ? cleaned : null;
}

function onboardingProgressStepSafe(stage: OnboardingStage): number {
  if (stage === 'idle') {
    return 0;
  }
  if (stage === 'locator_review' || stage === 'fetching') {
    return 1;
  }
  if (stage === 'bundle_confirm') {
    return 2;
  }
  if (stage === 'signing_in') {
    return 4;
  }
  if (stage === 'connected' || stage === 'overlay_only') {
    return 5;
  }
  if (stage === 'failed' || stage === 'stopped') {
    return 2;
  }
  return 3;
}

class StoreRemoteSink implements PostureFrameSink {
  private store: AppStore;

  constructor(store: AppStore) {
    this.store = store;
  }

  onFrame(_width: number, _height: number, _sequence: number): void {
    // 8.5b pull model: the native presenter copies pixels to the XComponent
    // surface; frame arrival is signalled through onState(first_frame/frame).
  }

  onState(sessionId: string, state: string, detail: string): void {
    this.store.onRemoteEngineState(sessionId, state, detail);
  }

  onClipboard(_text: string): void {
    // Clipboard operations are outside 8.5b.
  }
}

export const appStore: AppStore = new AppStore();
