// SPDX-License-Identifier: GPL-3.0-or-later
// Application state container (ArkUI V2 @ObservedV2/@Trace). Components read
// slices from this single store and call its methods; services own transport,
// trust, VPN, and native boundaries. Nothing here logs secrets.

import { common } from '@kit.AbilityKit';
import {
  SessionView, emptySession, DeviceRecord, DevicesPayload, OverviewRecord, AccessMatrixRecord, TrustedKeyRecord, SessionRecord,
  BundlePayload, DeviceActionOutcome, ActionFields, emptyActionFields, CreateDeviceRequest, SessionsPayload,
  TrustedKeysPayload, PairedKeyRecord, actionLabelKey, deviceDisplayName, PairingBinding, pairingBinding,
} from './Models';
import { ControlApi, HttpControlApi, SessionMemory, ApiResult, newIdempotencyKey } from './ApiClient';
import {
  verifyInventoryDetailed, clearVerifiedInventory, InventoryVerifyOutcome, VerifiedInventory, VerifiedTarget,
} from './VerifiedInventory';
import {
  downloadDocument, uploadDocument, retryUploadDocument, closePendingUpload, openSavedDocument,
  DownloadResult, UploadResult, PendingUpload,
} from './RemoteDocument';
import { readRemoteDirectory, RemoteEntry, DirectoryFailure, parentRemotePath } from './RemoteDirectory';
import { PreviewApi } from './PreviewApi';
import { getNativeBridge, PostureFrameSink, BridgeResult } from './NativeBridge';
import { parseJsonObject, jsonStr, jsonNum, jsonBool } from './Json';
import { VpnController, VpnSnapshot, UnlinkedVpnController, PreviewVpnController, ExtensionVpnController } from './VpnController';
import { VpnAttempt } from '../core/vpnAttempt';
import { VPN_HEARTBEAT_INTERVAL_MS } from './VpnStatus';
import { VPN_RUNTIME_LINKED } from './BuildInfo';
import { ConfirmedProfile } from './ConfirmedProfile';
import { trustService, TrustVerdict } from './TrustService';
import { finalProfileBinding, TrustState, trustStateFromBundle } from './StoredTrust';
import { fetchBootstrapBundle, fetchPortalProfile, BootstrapFetchResult, ProfileFetchResult } from './BootstrapService';
import { secureStore, uiPreferences } from './SecureStore';
import { RemotePasswords, desktopAlias } from './RemotePasswords';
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
  OnboardingState, OnboardingEvent, emptyOnboarding, reduceOnboarding, isOnboardingFinished, OnboardingStage, canRetryFirstProfile,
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
import { PollingCoordinator, nextBackoffDelay, isSnapshotStale, LIVE_INTERVAL_MS, LIVE_STALE_AFTER_MS, INVENTORY_INTERVAL_MS, INVENTORY_STALE_AFTER_MS } from '../core/polling';
import {
  InputQueue, InputOp, textKeysyms, KEYSYM_ALT_L, KEYSYM_BACKSPACE, KEYSYM_CONTROL_L, KEYSYM_DELETE, KEYSYM_DOWN,
  KEYSYM_ESCAPE, KEYSYM_LEFT, KEYSYM_RETURN, KEYSYM_RIGHT, KEYSYM_SHIFT_L, KEYSYM_TAB, KEYSYM_UP,
} from '../core/remoteInput';
import { isValidUploadName } from '../core/fileTransfer';
import { sha256Hex, utf8ByteLength } from '../core/sha256';
import { formatClockTime, formatUtcTimestamp } from '../core/format';
import { MobileProfile, prepareMobileProfile } from '../core/mobileProfile';
import { verifyPairingChallenge, sanitizePairingLabel } from '../core/pairing';
import { PairingPublicKeys, ensurePairingKeys, readPairingDigests, readSshPointDigest, renewRevokedKey, getExistingLoginKey, signWithLoginKey } from './HuksPairing';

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

const REMOTE_RECONNECT_DELAY_MS: number = 1500;
// Native reads have their own shorter deadline. Cover a lost callback too.
const REMOTE_FIRST_FRAME_TIMEOUT_MS: number = 35000;
const MAX_RECENT_DEVICES: number = 5;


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

interface PendingReleaseOp {
  sessionId: string;
  op: InputOp;
}

@ObservedV2
export class AppStore {
  // Shell and preferences.
  @Trace initialized: boolean = false;
  @Trace gate: string = GATE_LOADING;
  @Trace route: string = 'overview';
  @Trace widthVp: number = 360;
  @Trace heightVp: number = 720;
  @Trace darkAppearance: boolean = false;
  @Trace reduceMotion: boolean = false;
  @Trace homeComputerId: string = '';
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
  @Trace trustFailureKey: string = '';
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
  @Trace recentDeviceIds: string[] = [];
  @Trace remoteDirectory: RemoteEntry[] = [];
  @Trace directoryFailure: DirectoryFailure | null = null;
  @Trace remotePath: string = '/';
  @Trace remoteListing: boolean = false;
  @Trace remoteFileBusy: boolean = false;
  private transferFd: number = -1;
  private transferEpoch: number = 0;
  private pendingUpload: PendingUpload | null = null;
  private directoryEpoch: number = 0;
  private directorySessionId: string = '';
  private listingPath: string | null = null;
  private parentReadCancelled: boolean = false;
  private inventoryEpoch: number = 0;
  private verified: VerifiedInventory | null = null;
  private expiryTimer: number = -1;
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
  @Trace accessLoading: boolean = false;
  @Trace accessTargetId: string = '';
  @Trace accessDraftRemote: string = 'deny';
  @Trace accessDraftFiles: string = 'deny';
  @Trace accessDraftClipboard: boolean = false;
  @Trace accessDirty: boolean = false;
  @Trace accessError: string = '';
  @Trace trustedKeys: TrustedKeyRecord[] = [];
  @Trace trustedKeysLimit: number = 0;
  @Trace keyBinding: PairingBinding | null = null;
  @Trace keysLoading: boolean = false;
  private trustedRead: number = 0;
  @Trace pairingBusy: boolean = false;
  @Trace pairingError: string = '';
  @Trace pairingNotice: string = '';
  // Only a partially completed, server-confirmed replacement of both aliases.
  private pendingLoginRenewal: string = '';
  @Trace sessions: SessionRecord[] = [];
  @Trace sessionsTotpEnabled: boolean = false;

  // VPN snapshot and remote/files UI state.
  @Trace vpnBusy: boolean = false;
  @Trace vpnAttempt: VpnAttempt | null = null;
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
  private vpnCheckedAtMs: number = 0;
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
  private profileCheckAtMs: number = 0;
  private profileFailures: number = 0;
  private nextProfile: ConfirmedProfile | null = null;
  private nextProfileOwner: TrustState | null = null;
  private writeIntents: DeviceWriteIntents = new DeviceWriteIntents();
  private writeEpoch: number = 0;
  private actionGate: DeviceActionGate = new DeviceActionGate();
  private actionUiEpoch: number = 0;
  private remoteSinkInstalled: boolean = false;
  private inputQueue: InputQueue = new InputQueue();
  private releaseOps: PendingReleaseOp[] = [];
  private inputPumping: boolean = false;
  private lastInputSessionId: string = '';
  private sentSessionId: string = '';
  private sentButtons: number = 0;
  private sentKeys: number[] = [];
  private expectX: number = -1;
  private expectY: number = -1;
  private pointerEpoch: number = 0;
  private remoteWasConnected: boolean = false;
  private remoteFirstFrameDeadline: number = 0;
  private remotePasswords: RemotePasswords = new RemotePasswords();
  private passwordAlias: string = '';
  private pendingPassword: string = '';
  private remoteReconnectAttempted: boolean = false;
  private remoteReconnectTimer: number = -1;
  private backgroundedRemoteTargetId: string = '';
  private remoteBackInterceptor: (() => boolean) | null = null;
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
    this.loadRecentDevices();
    this.remote.gestureHintVisible = uiPreferences.getString('remote_gesture_hint', 'show') !== 'dismissed';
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
    if (this.foreground && this.extensionVpn !== null && (this.vpnActive() || this.vpnCheckedAtMs > 0) &&
      now - this.vpnCheckedAtMs >= VPN_HEARTBEAT_INTERVAL_MS) {
      this.refreshFinalVpn();
      if (this.vpnActive() && !this.vpnBusy && !this.signInBusy && now >= this.profileCheckAtMs) {
        this.checkRunningProfile();
      }
    }
    if (this.stepUp !== null && this.session.fresh && this.session.freshUntilMs > 0 && this.session.freshUntilMs <= now) {
      // Freshness expired: keep drafts, next sensitive action prompts again.
      this.session.fresh = false;
      this.session.freshUntilMs = 0;
    }
    if (!this.foreground || this.gate !== GATE_SHELL) {
      return;
    }
    if (this.route === 'remote' && this.remote.sessionState === 'authenticating') {
      this.checkRemoteFirstFrame(now);
    }
    // The frame stream updates the sample window, not the UI. The existing
    // clock also expires the last measurement when the desktop goes still.
    if (this.route === 'remote' && this.remote.sessionState === 'connected') {
      const fps = this.cadence.achievedFps(now);
      if (fps !== this.remote.achievedFps) this.remote.achievedFps = fps;
    }
    // Only the device sheet's exit-node action consumes the overview.
    const detail = this.sheet === SHEET_DEVICE ? this.deviceDetail() : null;
    this.polling.setPaused('overview', detail === null || detail.status !== 'active' || detail.kind === 'proxy_only');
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
    // Timers can be suspended with the app. Clear stale grants before resuming work.
    if (this.verified && this.verified.expiresAtMs <= Date.now()) this.expireInventory();
    this.polling.resumeAll(Date.now());
    if (this.listingPath !== null && !this.remoteListing && this.route === 'files') {
      this.listRemoteDirectory(this.listingPath);
    }
    const bgTarget = this.backgroundedRemoteTargetId;
    this.backgroundedRemoteTargetId = '';
    if (bgTarget.length > 0 && this.route === 'remote' && this.remote.targetId === bgTarget &&
      this.remote.sessionState === 'idle' && this.isSignedInForData()) {
      this.remote.resumeControlNotice = true;
      this.remote.noticeKey = 'remote.reconnectHint';
    }
  }

  onBackground(): void {
    this.foreground = false;
    this.polling.pauseAll();
    if (this.route === 'files') this.closeDirectorySession(true);
    this.cancelRemoteReconnect();
    const activeTarget = this.remote.sessionState !== 'idle' ? this.remote.targetId : '';
    this.releaseRemoteControl();
    if (this.remote.sessionState !== 'idle') {
      this.endRemoteSession();
      this.backgroundedRemoteTargetId = activeTarget;
    }
    const paused = this.queue.pauseForBackground();
    if (paused > 0) {
      this.syncFiles();
      this.files.noticeKey = 'files.reselectCancelled';
    }
  }

  setRemoteBackInterceptor(handler: (() => boolean) | null): void {
    this.remoteBackInterceptor = handler;
  }

  handleBackPress(): boolean {
    if (this.stepUp !== null) {
      if (!this.stepUp.busy) {
        this.cancelStepUp();
      }
      return true;
    }
    if (this.sheet !== SHEET_NONE) {
      this.closeSheet();
      return true;
    }
    if (this.route === 'remote') {
      if (this.remoteBackInterceptor !== null && this.remoteBackInterceptor()) {
        return true;
      }
      if (this.remote.controlling) {
        this.releaseRemoteControl();
        return true;
      }
      if (this.remote.sessionState !== 'idle') {
        this.endRemoteSession();
      }
      this.navigate('overview');
      return true;
    }
    if (this.route === 'files') {
      if (this.files.uploadConflictName.length > 0) {
        this.cancelUploadConflict();
        return true;
      }
      if (this.files.conflictItemId.length > 0) {
        this.filesResolveConflict('cancel');
        return true;
      }
      if (this.files.reselectItemId.length > 0) {
        this.cancelFilesReselect();
        return true;
      }
      if (this.remoteListing) {
        this.cancelRemoteListing();
        return true;
      }
      if (!this.previewMode && this.remotePath !== '/' && !this.remoteFileBusy) {
        const parent = parentRemotePath(this.remotePath);
        // Back after a failed/cancelled ascent leaves the browser. The Up
        // and Retry buttons remain explicit ways to read the parent again.
        if (!this.parentReadCancelled && this.directoryFailure?.path !== parent) {
          this.listRemoteDirectory(parent);
          return true;
        }
      }
      this.navigate('overview');
      return true;
    }
    if (this.route !== 'overview') {
      this.navigate('overview');
      return true;
    }
    return false;
  }

  private loadRecentDevices(): void {
    const raw = uiPreferences.getString('recent_devices', '');
    if (raw.length === 0) {
      this.recentDeviceIds = [];
      return;
    }
    const parts = raw.split(',');
    const out: string[] = [];
    for (let i = 0; i < parts.length && out.length < MAX_RECENT_DEVICES; i++) {
      const id = parts[i].trim();
      if (id.length > 0 && out.indexOf(id) < 0) {
        out.push(id);
      }
    }
    this.recentDeviceIds = out;
  }

  recordRecentDevice(deviceId: string): void {
    if (deviceId.length === 0) {
      return;
    }
    this.homeComputerId = deviceId;
    if (this.recentDeviceIds[0] === deviceId) return;
    const next: string[] = [deviceId];
    for (let i = 0; i < this.recentDeviceIds.length && next.length < MAX_RECENT_DEVICES; i++) {
      if (this.recentDeviceIds[i] !== deviceId) {
        next.push(this.recentDeviceIds[i]);
      }
    }
    this.recentDeviceIds = next;
    uiPreferences.setString('recent_devices', next.join(','));
  }

  recentComputers(): DeviceRecord[] {
    const selfId = this.selfDeviceId();
    const candidates: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.status !== 'active' || d.id === selfId) {
        continue;
      }
      if (d.managed || d.targetEligible || canViewRemote(d.access) || canReadFiles(d.access)) {
        candidates.push(d);
      }
    }
    const ordered: DeviceRecord[] = [];
    for (let i = 0; i < this.recentDeviceIds.length; i++) {
      const rid = this.recentDeviceIds[i];
      for (let j = 0; j < candidates.length; j++) {
        if (candidates[j].id === rid) {
          ordered.push(candidates[j]);
          break;
        }
      }
    }
    const rest: DeviceRecord[] = [];
    for (let i = 0; i < candidates.length; i++) {
      if (this.recentDeviceIds.indexOf(candidates[i].id) < 0) {
        rest.push(candidates[i]);
      }
    }
    rest.sort((a: DeviceRecord, b: DeviceRecord): number => {
      if (a.online !== b.online) {
        return a.online ? -1 : 1;
      }
      return deviceDisplayName(a).localeCompare(deviceDisplayName(b));
    });
    for (let i = 0; i < rest.length; i++) {
      ordered.push(rest[i]);
    }
    return ordered;
  }

  openRemoteForDevice(deviceId: string): void {
    if (deviceId.length === 0) {
      return;
    }
    this.recordRecentDevice(deviceId);
    const sameActive = this.remote.targetId === deviceId && (this.remote.passwordPrompt || this.remote.reconnecting ||
      (this.remote.sessionState !== 'idle' && this.remote.sessionState !== 'error'));
    if (!sameActive) {
      this.selectRemoteTarget(deviceId);
    }
    this.sheet = SHEET_NONE;
    this.deviceDetailId = '';
    if (this.route === 'files') this.closeDirectorySession();
    this.route = 'remote';
    if (!sameActive && this.remoteTarget() !== null) {
      this.connectRemote();
    }
  }

  openFilesForDevice(deviceId: string): void {
    if (deviceId.length === 0) {
      return;
    }
    const changed = this.files.targetId !== deviceId;
    if (changed && this.remoteFileBusy) {
      this.toast('files.transferInProgress', false);
      return;
    }
    this.recordRecentDevice(deviceId);
    this.sheet = SHEET_NONE;
    this.deviceDetailId = '';
    this.route = 'files';
    if (changed) {
      this.selectFilesTarget(deviceId);
    } else if (!this.previewMode && !this.remoteListing && !this.remoteFileBusy && this.filesTarget() !== null) {
      this.listRemoteDirectory(this.remotePath);
    }
  }

  dismissRemoteGestureHint(): void {
    this.remote.gestureHintVisible = false;
    uiPreferences.setString('remote_gesture_hint', 'dismissed');
  }

  // ---------- theme / language / preview ----------

  focusTheme(): boolean {
    return this.themeMode === 'dark' || (this.themeMode === 'system' && this.darkAppearance);
  }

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
    this.remote.gestureHintVisible = uiPreferences.getString('remote_gesture_hint', 'show') !== 'dismissed';
    this.files = new FilesUiState();
    this.clearPendingUpload();
    this.cancelRemoteReconnect();
    this.backgroundedRemoteTargetId = '';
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
    this.remote.gestureHintVisible = uiPreferences.getString('remote_gesture_hint', 'show') !== 'dismissed';
    this.files = new FilesUiState();
    this.clearPendingUpload();
    this.cancelRemoteReconnect();
    this.backgroundedRemoteTargetId = '';
    this.queue = new TransferQueue();
    this.refreshGate();
    // A live VPN can outlast the UI, but enterRealMode cleared the only session cookie.
    // Leave login available. New VPN starts still probe the management service.
    this.refreshFinalVpn();
  }

  canManageVpn(): boolean {
    return !this.previewMode && this.extensionVpn !== null && this.trust !== null &&
      this.vpnController === this.extensionVpn && !this.onboardingActive;
  }

  vpnActive(): boolean {
    return this.vpn.state === 'connected' || this.vpn.state === 'overlay_only';
  }

  vpnSessionPending(): boolean {
    return this.vpnAttempt !== null && this.signInBusy;
  }

  cancelVpnStart(): void {
    this.vpnAttempt?.cancel();
    this.vpnAttempt = null;
  }

  private refreshFinalVpn(): void {
    const controller = this.extensionVpn;
    if (!this.vpnBusy && controller !== null && this.canManageVpn()) {
      const wasActive = this.vpnActive();
      // Recheck once after a lost lease. Do not poll while disconnected.
      controller.refreshFinal();
      const next = controller.snapshot();
      this.vpnCheckedAtMs = wasActive || next.state === 'restarting' ? Date.now() : 0;
      const replaced = next.generation !== this.vpn.generation;
      if (replaced) this.profileCheckAtMs = 0;
      if (!replaced && next.state === this.vpn.state) return;
      this.vpn = next;
      const notice = !replaced && next.message === 'vpn_network_changed'
        ? 'settings.vpnNetworkChanged' : 'overview.vpnReclaimed';
      if (this.signInError === 'settings.vpnStatusUnknown' || this.signInError === 'overview.vpnReclaimed' ||
        this.signInError === 'settings.vpnNetworkChanged') {
        // Tunnel recovery cannot restore a signed-in session.
        this.signInError = this.vpnActive() ? '' : notice;
      }
      if (wasActive && (replaced || !this.vpnActive())) {
        // Drop remote input, old directory handles and drafts. Keep trust and
        // the session cookie so the normal final-only retry can revalidate them.
        this.resetProtectedUi();
        this.confirm = null;
        this.sheet = SHEET_NONE;
        this.route = 'overview';
        this.refreshGate();
        if (!this.vpnActive()) this.signInError = notice;
      }
      if (next.state === 'restarting') this.signInError = 'settings.vpnStatusUnknown';
    }
  }

  // A subscription check never sits between a user tap and a confirmed tunnel.
  // The existing foreground heartbeat schedules it, including after UI rebind.
  private async checkRunningProfile(): Promise<void> {
    const state = this.trust;
    const controller = this.extensionVpn;
    const context = this.appContext;
    const generation = this.vpn.generation;
    if (!state || !controller || !context || !this.canManageVpn() || !this.vpnActive() ||
      this.vpnBusy || Date.now() < this.profileCheckAtMs) return;
    const current = (): boolean => this.trust === state && this.extensionVpn === controller &&
      this.canManageVpn() && !this.vpnBusy && controller.snapshot().generation === generation &&
      controller.isFinalRunning(generation);
    // Reserve one check. A stale reply or a brief lease miss must not
    // suppress all future checks for this generation.
    this.profileCheckAtMs = Date.now() + 60000;
    const saved = await trustService.loadConfirmedProfile(state);
    if (!current()) return;
    if (!saved) return;
    const binding = finalProfileBinding(state);
    const active = prepareMobileProfile(saved.rawJson, binding, 'final', context.filesDir);
    if (!active.ok) return;
    const due = saved.checkedAtMs + active.refreshIntervalMs;
    if (Date.now() < due) {
      this.profileCheckAtMs = due;
      return;
    }
    const result = await fetchPortalProfile(state.subscriptionUrl, '', saved.etag);
    if (!current()) return;
    if (result.status === 404) {
      this.vpnBusy = true;
      try {
        this.nextProfile = null;
        this.nextProfileOwner = null;
        this.sessionMemory.clear();
        this.resetProtectedUi();
        this.refreshGate();
        const stopped = await controller.clearState();
        const cleared = await trustService.clearConfirmedProfile();
        this.vpn = controller.snapshot();
        this.signInError = !stopped ? 'settings.vpnRollbackFailed' :
          (cleared ? 'onboarding.disabledBody' : 'errors.secureStoreFailed');
        this.toast(this.signInError, true);
      } finally {
        this.vpnBusy = false;
      }
      return;
    }
    const checkedAtMs = Date.now();
    if (!result.ok) {
      this.profileCheckAtMs = checkedAtMs + nextBackoffDelay(++this.profileFailures,
        { baseMs: 30000, capMs: active.refreshIntervalMs, random: Math.random() });
      return;
    }
    this.profileFailures = 0;
    this.profileCheckAtMs = checkedAtMs + active.refreshIntervalMs;
    if (result.notModified || result.rawJson === saved.rawJson) {
      this.nextProfile = null;
      this.nextProfileOwner = null;
      await trustService.saveConfirmedProfile(state, { rawJson: saved.rawJson, etag: result.etag, checkedAtMs });
      return;
    }
    // Only the next explicit connection can promote a replacement. Keep the
    // last running profile on disk until the new kernel actually starts.
    const replacement = prepareMobileProfile(result.rawJson, binding, 'final', context.filesDir);
    if (replacement.ok) {
      this.nextProfile = { rawJson: result.rawJson, etag: result.etag, checkedAtMs };
      this.nextProfileOwner = state;
    }
  }

  async toggleVpn(useExit: boolean = false): Promise<void> {
    const controller = this.extensionVpn;
    const state = this.trust;
    if (this.vpnBusy || this.signInBusy || !this.canManageVpn() || controller === null || state === null || this.appContext === null) return;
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
      // Only an attended mesh-only resume may keep waiting for the relay.
      // An exit changes the default route and must still roll back promptly.
      const attempt = new VpnAttempt((): boolean => !useExit && this.foreground && this.vpnBusy &&
        state === this.trust && controller === this.extensionVpn && this.canManageVpn());
      this.vpnAttempt = attempt;
      const binding = finalProfileBinding(state);
      const dir = this.appContext.filesDir;
      // A confirmed final is tied to this device, trust state and subscription.
      // Never replay a join profile or turn on an exit without an explicit tap.
      const saved = this.quarantined ? null : await attempt.wait(trustService.loadConfirmedProfile(state));
      if (attempt.cancelled || state !== this.trust || !this.canManageVpn()) return;
      let selected: ConfirmedProfile | null = saved && this.nextProfileOwner === state && this.nextProfile ?
        this.nextProfile : saved;
      this.nextProfile = null;
      this.nextProfileOwner = null;
      let profile = selected === null ? null : prepareMobileProfile(selected.rawJson, binding, 'final', dir);
      if (!profile || !profile.ok || (useExit && !profile.egressAvailable)) {
        const token = await attempt.wait(trustService.loadSubscriptionToken());
        if (attempt.cancelled || state !== this.trust || !this.canManageVpn()) return;
        if (!binding || token === null || state.subscriptionUrl !== state.portalOrigin + '/sub/' + token) {
          this.signInError = 'errors.secureStoreFailed';
          return;
        }
        const result = await fetchPortalProfile(state.subscriptionUrl, '', '', attempt);
        if (attempt.cancelled || state !== this.trust || !this.canManageVpn()) return;
        if (!result.ok) {
          if (result.status === 404) {
            const cleared = await trustService.clearConfirmedProfile();
            this.signInError = cleared ? 'onboarding.disabledBody' : 'errors.secureStoreFailed';
          } else if (result.code === 'profile_invalid') this.signInError = 'onboarding.profileInvalidBody';
          else if (result.status === 429) this.signInError = 'errors.rateLimited';
          else if (result.code === 'timeout') this.signInError = 'settings.vpnProfileTimeout';
          else if (result.status === 401 || result.status === 403) this.signInError = 'settings.vpnProfileRejected';
          else this.signInError = 'settings.vpnProfileFetchFailed';
          return;
        }
        profile = prepareMobileProfile(result.rawJson, binding, 'final', dir);
        selected = { rawJson: result.rawJson, etag: result.etag, checkedAtMs: Date.now() };
      }
      if (selected === null || !profile.ok || profile.phase !== 'final') {
        this.signInError = 'onboarding.profileInvalidBody';
        return;
      }
      if (useExit && !profile.egressAvailable) {
        this.signInError = 'settings.vpnExitUnavailable';
        return;
      }
      controller.setPendingSource(selected.rawJson, binding, sha256Hex(binding));
      const started = await controller.startFinal(profile.kernelJson, useExit, attempt);
      if (state !== this.trust || !this.canManageVpn()) {
        if (started.ok) await controller.stop();
        return;
      }
      if (!started.ok) {
        if (attempt.cancelled) {
          if (started.code === 'vpn_rollback_failed') this.signInError = 'settings.vpnRollbackFailed';
          return;
        }
        if (started.code === 'vpn_start_timeout') this.signInError = 'onboarding.vpnTimeoutBody';
        else if (started.code === 'vpn_network_changed') this.signInError = 'settings.vpnNetworkChanged';
        else if (started.code === 'vpn_network_failed') this.signInError = 'settings.vpnNetworkUnavailable';
        else if (started.code === 'vpn_profile_failed') this.signInError = 'onboarding.vpnProfileBody';
        else if (started.code.startsWith('handoff_') || started.code === 'vpn_handoff_failed') {
          this.signInError = 'onboarding.vpnHandoffBody';
        } else this.signInError = 'onboarding.vpnFailedBody';
        return;
      }
      // A fresh app has no session to restore. The verified mesh can show
      // sign-in immediately; only a successful sign-in unlocks the workspace.
      const snapshot = controller.snapshot();
      const generation = snapshot.generation;
      if (!attempt.cancelled && (snapshot.state === 'overlay_only' || snapshot.state === 'connected') &&
        controller.isFinalRunning(generation)) {
        this.profileCheckAtMs = selected.checkedAtMs + profile.refreshIntervalMs;
        if (selected !== saved) await trustService.saveConfirmedProfile(state, selected);
        if (state !== this.trust || controller.snapshot().generation !== generation) return;
        if (!attempt.cancelled && !useExit && snapshot.state === 'overlay_only' &&
          !this.signedIn && !this.quarantined && !this.sessionMemory.hasCookie()) return;
      }
      if (attempt.cancelled || !(await this.tryRestoreSession(attempt))) {
        // An accepted TUN fd alone doesn't establish admin reachability.
        if (controller.snapshot().generation !== generation) return;
        const stopped = await controller.stop();
        if (state !== this.trust || !this.canManageVpn()) return;
        if (!stopped.ok) this.signInError = 'settings.vpnRollbackFailed';
        else if (!attempt.cancelled) {
          const end = controller.snapshot();
          if (end.generation === generation && end.message === 'vpn_network_changed') {
            this.signInError = 'settings.vpnNetworkChanged';
          } else if (!this.signInError) this.signInError = 'settings.vpnSessionFailed';
        }
      }
    } finally {
      this.vpnAttempt = null;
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
    this.signInBusy = false;
    this.signInPassword = '';
    this.signInCode = '';
    this.signInError = '';
    this.trustFailureKey = '';
    this.installInventory(null);
    this.devices = [];
    this.homeComputerId = '';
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
    this.keyBinding = null;
    this.keysLoading = false;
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
    this.remote.gestureHintVisible = uiPreferences.getString('remote_gesture_hint', 'show') !== 'dismissed';
    this.files = new FilesUiState();
    this.clearPendingUpload();
    this.cancelRemoteReconnect();
    this.backgroundedRemoteTargetId = '';
  }

  private resetDeviceWriteState(): void {
    if (this.route === 'files') this.closeDirectorySession();
    this.pendingLoginRenewal = '';
    this.writeIntents.reset();
    this.writeEpoch = this.writeEpoch + 1;
    this.inventoryEpoch++;
    this.devicesReading = null;
    this.accessLoading = false;
    this.polling.reset();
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
      if (this.route === 'files') this.closeDirectorySession();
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
    if (this.route === 'remote' && route !== 'remote' && this.remote.sessionState !== 'idle') {
      this.endRemoteSession();
    }
    if (this.route === 'files' && route !== 'files') this.closeDirectorySession();
    this.route = route;
    this.sheet = SHEET_NONE;
    this.deviceDetailId = '';
    if (route === 'remote') {
      this.ensureRemoteTarget();
    } else if (route === 'files') {
      this.ensureFilesTarget();
      if (!this.previewMode && !this.remoteListing && this.filesTarget() !== null) {
        this.listRemoteDirectory(this.remotePath);
      }
    } else if (route === 'security') {
      this.ensureAccessTarget();
      if (!this.accessDirty) this.refreshAccess();
      this.refreshSecurity();
    }
  }

  // ---------- session ----------

  private async tryRestoreSession(attempt?: VpnAttempt): Promise<boolean> {
    if (this.signInBusy) return false;
    const epoch = this.writeEpoch;
    const owner = this.extensionVpn;
    const generation = attempt && owner !== null ? owner.snapshot().generation : 0;
    const state = this.trust;
    this.signInBusy = true;
    let result: ApiResult<SessionView>;
    try {
      if (attempt) {
        result = await this.api.getSession((): boolean => !attempt.cancelled && this.vpnAttempt === attempt &&
          epoch === this.writeEpoch && this.vpnBusy &&
          state === this.trust && this.canManageVpn() && owner !== null && owner === this.extensionVpn &&
          owner.isFinalRunning(generation), attempt);
      } else {
        result = await this.api.getSession();
      }
    } finally {
      if (attempt && this.vpnAttempt === attempt) this.vpnAttempt = null;
      if (epoch === this.writeEpoch) this.signInBusy = false;
    }
    if (epoch !== this.writeEpoch || attempt?.cancelled) return false;
    if (result.ok && result.value !== null) {
      this.quarantined = false;
      this.session = result.value;
      if (result.value.authenticated) {
        this.resetDeviceWriteState();
        if (attempt && this.extensionVpn !== null) this.vpn = this.extensionVpn.snapshot();
        this.signedIn = true;
        this.refreshGate();
        // The session is established. Directory reads no longer own the VPN
        // switch or prevent the user from disconnecting.
        if (attempt) this.refreshAll();
        else await this.refreshAll();
      }
      return true;
    }
    if (result.problem !== null && result.problem.code === 'restore_quarantined') {
      this.quarantined = true;
      return true;
    }
    if (attempt && result.problem !== null) {
      // A delayed management response does not invalidate an enrolled tunnel.
      // Keep only this same live mesh. No exit route, login or grant is inferred.
      if (result.problem.detail === 'timeout' && attempt.keepWaiting?.() &&
        owner !== null && owner === this.extensionVpn && state === this.trust &&
        this.canManageVpn() && owner.isFinalRunning(generation) && owner.snapshot().state === 'overlay_only') {
        this.signInError = 'settings.vpnServicePending';
        return true;
      }
      if (result.problem.status > 0) this.signInError = problemMessageKey(result.problem.code);
      else if (result.problem.detail === 'timeout') this.signInError = 'settings.vpnSessionTimeout';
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
    if (this.signInBusy || this.vpnBusy || (this.trust === null && !this.previewMode)) return;
    if (this.signInError !== 'settings.vpnServicePending') {
      await this.tryRestoreSession();
      return;
    }
    this.refreshFinalVpn();
    if (!this.canManageVpn() || this.vpn.state !== 'overlay_only' ||
      this.signInError !== 'settings.vpnServicePending') return;
    const generation = this.vpn.generation;
    const attempt = new VpnAttempt((): boolean => this.foreground);
    this.signInError = '';
    this.vpnBusy = true;
    this.vpnAttempt = attempt;
    try {
      const confirmed = await this.tryRestoreSession(attempt);
      if (!confirmed && !this.signInError && this.vpn.generation === generation) {
        this.signInError = 'settings.vpnServicePending';
      }
    } finally {
      this.vpnBusy = false;
      this.refreshFinalVpn();
    }
  }

  async signIn(): Promise<void> {
    if (this.signInBusy || this.vpnBusy || this.signedIn || (!this.previewMode && this.trust === null)) {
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
    const epoch = this.writeEpoch;
    let result: ApiResult<SessionView>;
    try {
      result = await this.api.loginPassword(password, code);
    } finally {
      if (epoch === this.writeEpoch) {
        this.signInBusy = false;
        this.signInPassword = '';
        this.signInCode = '';
      }
    }
    if (epoch !== this.writeEpoch) return;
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
    if (problem.detail === 'timeout') {
      this.signInError = 'auth.loginTimeout';
    } else if (problem.status === 401) {
      this.signInError = 'errors.invalidCredentials';
    } else {
      this.signInError = problemMessageKey(problem.code);
    }
  }

  requestSignOut(): void {
    this.openConfirm('signout', 'settings.signOut', 'settings.signOutBody', 'nav.signOut', '', true);
  }

  private async performSignOut(): Promise<void> {
    const epoch = this.writeEpoch;
    await this.api.logout();
    if (this.writeEpoch !== epoch) return;
    const cleared = this.forgetRemotePassword(true);
    this.sessionMemory.clear();
    this.polling.pauseAll();
    this.resetProtectedUi();
    this.refreshGate();
    await cleared;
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
        freshUntilMs: result.value ?? 0,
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
          freshUntilMs: freshUntilMs,
          sessionId: base.sessionId,
          expiresAtMs: base.expiresAtMs,
          totpRequired: base.totpRequired,
          https: base.https,
        };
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
    } else if (actionId === 'forget-remote-passwords') {
      await this.forgetRemotePassword(true, true);
    } else if (actionId === 'clear-vpn') {
      await this.performClearVpn();
    } else if (actionId === 'revoke-key') {
      this.revokeTrustedKeyRequest(targetId, true);
    } else if (actionId === 'pair-key') {
      if (this.isFreshNow()) await this.registerDeviceKeyInternal(targetId, true);
      else this.requireStepUp('auth.registerKey', () => this.registerDeviceKeyInternal(targetId, false));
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
    const epoch = this.writeEpoch;
    const onSecurity = this.route === 'security';
    // User refreshes join a read already in progress. Post-write callers
    // still use refreshDevices directly to replace pre-write results.
    await (this.devicesReading ?? this.refreshDevices());
    if (epoch !== this.writeEpoch || !onSecurity || this.route !== 'security') return;
    await Promise.all([this.refreshAccess(), this.refreshSecurity()]);
  }

  private verifiedTarget(id: string): VerifiedTarget | null {
    if (this.verified !== null && this.verified.expiresAtMs > Date.now()) {
      for (const target of this.verified.targets) {
        if (target.target_id === id && target.addresses.length > 0 &&
          (target.transport === 'exchange' || target.transport === 'linux-ssh')) {
          return target;
        }
      }
    }
    return null;
  }

  private installInventory(next: VerifiedInventory | null): void {
    if (this.expiryTimer >= 0) {
      clearTimeout(this.expiryTimer);
      this.expiryTimer = -1;
    }
    const changed = next !== null && (this.verified === null || this.verified.revision !== next.revision);
    const previous = this.verifiedTarget(this.remote.targetId);
    const folder = this.verifiedTarget(this.files.targetId);
    this.verified = next;
    const current = this.verifiedTarget(this.remote.targetId);
    const nextFolder = this.verifiedTarget(this.files.targetId);
    if (previous === null || current === null || previous.ssh_host_fingerprint !== current.ssh_host_fingerprint ||
      previous.addresses[0] !== current.addresses[0] || previous.transport !== current.transport ||
      previous.grant.remote !== current.grant.remote || previous.grant.clipboard !== current.grant.clipboard) {
      this.endRemoteSession();
    }
    if (folder === null || nextFolder === null || folder.ssh_host_fingerprint !== nextFolder.ssh_host_fingerprint ||
      folder.addresses[0] !== nextFolder.addresses[0] || folder.transport !== nextFolder.transport ||
      nextFolder.grant.files !== folder.grant.files || nextFolder.grant.files === 'deny') {
      this.clearDirectory();
    }
    if (next !== null) {
      if (changed && this.signedIn && !this.previewMode) this.pruneDesktopPasswords(next);
      this.expiryTimer = setTimeout(() => {
        if (this.verified === next) this.expireInventory();
      }, Math.max(0, next.expiresAtMs - Date.now()));
    }
  }

  private expireInventory(): void {
    // An expired list cannot tell us that the user has no computers.
    this.devicesStale = true;
    this.installInventory(null);
    this.applyVerifiedGrants(this.devices.slice());
  }

  // The management list supplies names and status only. Connections use the
  // identity, address, pin and permissions of the signed, subject-bound list.
  private applyVerifiedGrants(devices: DeviceRecord[]): void {
    for (const device of devices) {
      const target = this.verifiedTarget(device.id);
      device.access = target === null ? denyGrant() :
        normalizeGrant(target.grant.remote, target.grant.files, target.grant.clipboard);
    }
    this.devices = devices;
    this.ensureTargets();
  }

  // Only an explicit denial invalidates an unexpired grant. The caller also
  // fences the other response from this refresh when true is returned.
  private failedDeviceRead(problem: ProblemDetails | null, poll: boolean): boolean {
    this.devicesStale = true;
    if (poll && problem !== null && problem.retryAfterS > 0) {
      this.devicesRetryAfter = Math.max(this.devicesRetryAfter ?? 0, problem.retryAfterS);
    }
    this.handleReadProblem(problem);
    if (!this.signedIn) return true;
    const denied = problem !== null && (problem.status === 403 || problem.status === 410 ||
      problem.code === 'restore_quarantined' || problem.detail === 'tls_verification_failed');
    if (denied || (this.verified !== null && this.verified.expiresAtMs <= Date.now())) this.expireInventory();
    return denied;
  }

  private async loadDevices(poll: boolean = false): Promise<boolean> {
    const epoch = ++this.inventoryEpoch;
    const current = (): boolean => epoch === this.inventoryEpoch && this.isSignedInForData();
    const trust = this.trust;
    const context = this.appContext;
    let denied = false;
    // The name list and signed authorizations are independent. Process a
    // denial from either response immediately, even if the other read stalls.
    let namesReady = false;
    const names = this.api.getDevices().then((result: ApiResult<DevicesPayload>): DevicesPayload | null => {
      if (!current()) return null;
      if (!result.ok || result.value === null) {
        denied = this.failedDeviceRead(result.problem, poll);
        return null;
      }
      namesReady = true;
      return result.value;
    });
    const linked = !this.previewMode && trust !== null && context !== null && getNativeBridge().info().linked;
    let verified = !linked;
    if (linked && trust !== null && context !== null) {
      const signed = await this.api.getInventoryRaw();
      if (!current()) return false;
      if (!signed.ok || signed.value === null) {
        this.failedDeviceRead(signed.problem, poll);
      } else if (!denied) {
        const outcome: InventoryVerifyOutcome = await verifyInventoryDetailed(signed.value.rawJson, trust, context.filesDir);
        if (!current() || denied || outcome.status === 'superseded') return false;
        if (outcome.status === 'ok' && outcome.inventory !== null) {
          this.trustFailureKey = '';
          this.installInventory(outcome.inventory);
          verified = true;
        } else if (outcome.status === 'storage_error') {
          this.toast('errors.secureStoreFailed', true);
        } else {
          this.installInventory(null);
          this.trustFailureKey = 'errors.inventoryTrustFailed';
          this.toast('errors.inventoryTrustFailed', true);
        }
        if (!verified) this.devicesStale = true;
        // Revoke or renew visible grants now, not after the names arrive.
        if (!namesReady && this.devices.length > 0) this.applyVerifiedGrants(this.devices.slice());
      }
    }
    const listing = await names;
    if (!current() || listing === null) return false;
    if (linked) {
      this.applyVerifiedGrants(listing.devices.slice());
    } else {
      this.devices = listing.devices.slice();
      this.ensureTargets();
    }
    this.devicesLoaded = true;
    this.devicesStale = !verified || listing.inventoryStale;
    this.devicesFetchedAtMs = Date.now();
    this.inventoryRevision = listing.inventoryRevision;
    return verified;
  }

  async refreshDevices(): Promise<void> {
    if (!this.isSignedInForData()) return;
    // Explicit reads may follow a write, so they must supersede a pre-write
    // inventory. Reserve the poll slot even on first sign-in to avoid a race
    // with the next tick while the signed inventory is still being verified.
    this.polling.begin('devices', true);
    await this.runDevicesPoll();
  }

  private async runOverviewPoll(): Promise<void> {
    const epoch = this.writeEpoch;
    let ok = false;
    let retryAfter: number | null = null;
    try {
      const result = await this.api.getOverview();
      if (epoch !== this.writeEpoch || !this.isSignedInForData()) return;
      if (result.ok && result.value !== null) {
        this.overview = result.value;
        this.overviewFetchedAtMs = Date.now();
        ok = true;
      } else {
        retryAfter = result.problem !== null && result.problem.retryAfterS > 0 ? result.problem.retryAfterS : null;
        if (result.problem?.status === 401 || result.problem?.code === 'restore_quarantined') {
          this.handleReadProblem(result.problem);
        }
      }
    } finally {
      if (epoch === this.writeEpoch) {
        this.polling.finish('overview', ok, Date.now(), retryAfter, Math.random());
      }
    }
  }

  private devicesRetryAfter: number | null = null;
  private devicesReading: Promise<boolean> | null = null;

  private async runDevicesPoll(): Promise<void> {
    this.devicesRetryAfter = null;
    const read = this.loadDevices(true);
    this.devicesReading = read;
    let ok = false;
    try {
      ok = await read;
    } finally {
      if (this.devicesReading === read) {
        this.devicesReading = null;
        this.polling.finish('devices', ok, Date.now(), this.devicesRetryAfter, Math.random());
      }
    }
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
      // Keep the cookie for an explicit status recheck, never the old tasks.
      this.resetProtectedUi();
      this.refreshGate();
    }
    this.toast(problemMessageKey(problem.code), true);
  }

  private async loadAccess(): Promise<void> {
    const epoch = this.writeEpoch;
    const result = await this.api.getAccess();
    if (epoch !== this.writeEpoch) return;
    if (result.ok && result.value !== null) {
      // A save can finish while a previous rules read is still in flight.
      if (this.access.loaded && this.access.policyRevision > result.value.policyRevision) return;
      const firstLoad = !this.access.loaded;
      this.access = result.value;
      this.ensureAccessTarget(firstLoad);
      if (!this.accessDirty && this.accessTargetId.length > 0) this.loadAccessDraft();
      return;
    }
    this.handleReadProblem(result.problem);
  }

  async refreshAccess(): Promise<void> {
    if (!this.isSignedInForData() || this.accessLoading) return;
    const epoch = this.writeEpoch;
    this.accessLoading = true;
    try {
      // Only the editor needs the rule matrix. First selection needs the device list.
      if (!this.devicesLoaded && this.devicesReading) await this.devicesReading;
      if (epoch === this.writeEpoch) await this.loadAccess();
    } finally {
      if (epoch === this.writeEpoch) this.accessLoading = false;
    }
  }

  private async readTrustedKeys(): Promise<ApiResult<TrustedKeysPayload> | null> {
    const epoch = this.writeEpoch;
    const scope = this.deviceWriteScope();
    const seq = ++this.trustedRead;
    const current = (): boolean => seq === this.trustedRead && epoch === this.writeEpoch && scope === this.deviceWriteScope();
    this.keysLoading = true;
    this.keyBinding = null;
    try {
      const result = await this.api.getTrustedDevices();
      if (!current()) return null;
      if (!result.ok || result.value === null) return result;
      const keys = result.value.keys;
      const local = !this.previewMode && keys.length > 0 && keys[0].publicPointSha256 !== undefined ?
        await readPairingDigests() : null;
      if (!current()) return null;
      this.trustedKeys = keys.slice();
      this.trustedKeysLimit = result.value.limit;
      this.keyBinding = this.trust === null ? null : pairingBinding(keys, this.trust.deviceId, local);
      if (this.keyBinding !== null && (this.keyBinding.missing === 'both' || this.keyBinding.missing === 'ssh_access')) {
        this.forgetRemotePassword(true);
      }
      return result;
    } finally {
      if (seq === this.trustedRead) this.keysLoading = false;
    }
  }

  async refreshSecurity(): Promise<void> {
    if (!this.isSignedInForData() || this.pairingBusy) return;
    const epoch = this.writeEpoch;
    const keys = await this.readTrustedKeys();
    if (keys === null || epoch !== this.writeEpoch) return;
    if (!keys.ok || keys.value === null) this.handleReadProblem(keys.problem);
    if (epoch !== this.writeEpoch) return;
    const sessions = await this.api.getSessions();
    if (epoch !== this.writeEpoch) return;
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
    if (this.gate === GATE_LOADING || this.onboardingMode === 'applying') {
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

  canRetryProfile(): boolean {
    return this.onboardingMode === 'result' && canRetryFirstProfile(this.onboarding) &&
      this.pendingBundle !== null && this.pendingBundle === this.activeOnboardingBundle && !this.previewMode;
  }

  async confirmApplyBundle(): Promise<void> {
    if ((this.onboardingMode !== 'confirm' || this.onboarding.stage !== 'bundle_confirm') && !this.canRetryProfile()) {
      return;
    }
    const validation = this.pendingBundle;
    const verdict = this.pendingTrust;
    if (validation === null || validation.bundle === null || verdict === null || !verdict.ok) {
      return;
    }
    if (!this.previewMode) {
      if (!(Date.parse(validation.bundle.expires) > Date.now())) {
        this.handleBundleReject('expired');
        return;
      }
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
    this.onboardingError = '';
    this.onboardingReason = '';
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
      this.handleApplyFailure(first.code, first.failedBeforeConnect === true);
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
    await this.switchToFinalProfile(profile, view, first.rawJson, first.etag);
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

  private handleApplyFailure(code: string, failedBeforeConnect: boolean = false): void {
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
        this.onboarding = reduceOnboarding(this.onboarding, {
          type: 'apply_blocked', errorCode: code, reason: code, failedBeforeConnect: failedBeforeConnect,
        });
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
        await this.switchToFinalProfile(profile, view, result.rawJson, result.etag);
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

  private async switchToFinalProfile(profile: MobileProfile, view: BootstrapBundleView, rawProfile: string = '', etag: string = ''): Promise<void> {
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
    const checkedAtMs = Date.now();
    await trustService.saveConfirmedProfile(state, { rawJson: rawProfile, etag, checkedAtMs });
    if (this.activeOnboardingBundle !== validation) return;
    this.profileCheckAtMs = checkedAtMs + profile.refreshIntervalMs;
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
      egressActive: this.overview !== null && this.overview.egressPhase === 'active' &&
        !isSnapshotStale(this.overviewFetchedAtMs, this.nowMs, LIVE_STALE_AFTER_MS),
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
      const device = this.devices[i];
      if (device.id === selfId && device.status === 'active' && device.sourceEligible) {
        return device;
      }
    }
    return null;
  }

  accessTargets(): DeviceRecord[] {
    const out: DeviceRecord[] = [];
    for (let i = 0; i < this.devices.length; i++) {
      const d = this.devices[i];
      if (d.status === 'active' && d.targetEligible && d.id !== this.selfDeviceId()) {
        out.push(d);
      }
    }
    return out;
  }

  private ensureAccessTarget(firstLoad: boolean = false): void {
    if (!firstLoad && !this.accessTargetId) return;
    const targets = this.accessTargets();
    const ready = this.access.loaded && this.accessSourceDevice() !== null;
    if (!this.accessTargetId) {
      // Only the first rules response may choose a default. A poll may never redirect a draft.
      if (ready && targets.length > 0) this.accessTargetId = targets[0].id;
      return;
    }
    if (ready && targets.some((d: DeviceRecord) => d.id === this.accessTargetId)) return;
    this.accessTargetId = '';
    this.loadAccessDraft();
    this.accessError = 'security.accessDeviceUnavailable';
    if (this.stepUpScheduler.pendingLabel() === 'permissions.save') this.cancelStepUp();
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
    if (this.accessDirty || !this.access.loaded || this.accessSourceDevice() === null ||
      !this.accessTargets().some((d: DeviceRecord) => d.id === targetId)) return;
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
    if (!this.access.loaded || !this.accessTargetId) return;
    this.accessDraftRemote = grant.remote;
    this.accessDraftFiles = grant.files;
    this.accessDraftClipboard = grant.clipboard;
    this.accessDirty = true;
    this.accessError = '';
  }

  accessResetDraft(): void {
    this.loadAccessDraft();
  }

  accessApplyPersonalPreset(): void {
    this.applyAccessDraft(normalizeGrant('control', 'write', true));
  }

  async accessSave(): Promise<void> {
    if (!this.signedIn) {
      this.accessError = 'security.saveNeedsLogin';
      return;
    }
    this.ensureAccessTarget();
    const source = this.accessSourceDevice();
    const targetId = this.accessTargetId;
    if (!this.access.loaded || source === null || !targetId) {
      this.accessError = 'errors.notFound';
      return;
    }
    if (!this.accessDirty) {
      return;
    }
    const sourceId = source.id;
    const grant = this.accessDraftGrant();
    if (!this.isFreshNow()) {
      this.requireStepUp('permissions.save', () => this.accessSaveInternal(sourceId, targetId, grant, false));
      return;
    }
    await this.accessSaveInternal(sourceId, targetId, grant, true);
  }

  private async accessSaveInternal(sourceId: string, targetId: string, grant: Grant, allowStepUp: boolean): Promise<void> {
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    const current = (): boolean => epoch === this.writeEpoch && this.signedIn && !this.quarantined &&
      this.access.loaded && this.accessDirty && this.accessSourceDevice()?.id === sourceId &&
      this.accessTargetId === targetId && this.accessTargets().some((d: DeviceRecord) => d.id === targetId) &&
      this.accessDraftRemote === grant.remote && this.accessDraftFiles === grant.files && this.accessDraftClipboard === grant.clipboard;
    const attempt = async (_allow: boolean): Promise<FreshAttemptResult<AccessMatrixRecord> | null> => {
      if (!current()) return null;
      const result = await this.api.saveAccessRule(sourceId, targetId, grant);
      if (!current() && result.problem?.status !== 401) return null;
      return {
        ok: result.ok && result.value !== null,
        value: result.value,
        problem: result.problem,
      };
    };
    const callbacks: FreshRequestCallbacks<AccessMatrixRecord> = {
      onSuccess: async (value: AccessMatrixRecord): Promise<void> => {
        this.access = value;
        this.loadAccessDraft();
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
      (): boolean => current() && uiEpoch === this.actionUiEpoch);
  }

  async signInWithDeviceKey(): Promise<void> {
    if (this.signInBusy || this.pairingBusy || this.vpnBusy || this.signedIn || this.previewMode || this.trust === null) {
      return;
    }
    const trust = this.trust;
    const epoch = this.writeEpoch;
    const current = (): boolean => epoch === this.writeEpoch && trust === this.trust;
    this.signInBusy = true;
    this.pairingBusy = true;
    this.signInError = '';
    this.signInPassword = '';
    this.signInCode = '';
    try {
      const key = await getExistingLoginKey();
      if (!current()) return;
      if (!key.ok) {
        this.signInError = 'auth.deviceKeyUnavailable';
        return;
      }
      const ch = await this.api.requestPairingChallenge('login', null);
      if (!current()) return;
      if (!ch.ok || ch.value === null) {
        if (ch.problem?.code === 'restore_quarantined') this.quarantined = true;
        this.signInError = ch.problem?.detail === 'timeout' ? 'auth.challengeTimeout' :
          ch.problem !== null ? problemMessageKey(ch.problem.code) : 'errors.generic';
        return;
      }
      const check = verifyPairingChallenge(trust.origin, 'login', trust.deviceId, null,
        ch.value.nonce, ch.value.message, ch.value.expiresAt, Date.now());
      if (!check.ok) {
        this.signInError = 'auth.deviceKeyUnavailable';
        return;
      }
      const signed = await signWithLoginKey(check.expectedMessage);
      if (!current()) return;
      if (!signed.ok) {
        this.signInError = 'auth.deviceKeyUnavailable';
        return;
      }
      const result = await this.api.loginWithPairingKey(ch.value.nonce, key.publicPoint, signed.signature);
      if (!current()) return;
      if (result.ok && result.value !== null) {
        this.signInBusy = false;
        this.pairingBusy = false;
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
      this.signInError = result.problem?.detail === 'timeout' ? 'auth.loginTimeout' :
        result.problem !== null ? problemMessageKey(result.problem.code) : 'errors.generic';
    } finally {
      if (current()) {
        this.signInBusy = false;
        this.pairingBusy = false;
      }
    }
  }

  registerDeviceKeyRequest(): void {
    if (this.pairingBusy || this.previewMode || this.trust === null || !this.signedIn || this.quarantined) {
      return;
    }
    const missing = this.keyBinding === null ? '' : this.keyBinding.missing;
    if (!missing) return;
    this.pairingError = '';
    this.pairingNotice = '';
    const label = missing === 'admin_login' ? 'security.renewLogin' :
      (missing === 'ssh_access' ? 'security.renewSsh' : 'auth.registerKey');
    this.openConfirm('pair-key', label, missing === 'both' ? 'security.pairBothBody' : 'security.repairKeyBody',
      label, missing, false);
  }

  private async registerDeviceKeyInternal(missing: string, allowStepUp: boolean): Promise<void> {
    if (this.pairingBusy || this.previewMode || this.trust === null || !this.signedIn || this.quarantined) {
      return;
    }
    const trust = this.trust;
    const epoch = this.writeEpoch;
    const uiEpoch = this.actionUiEpoch;
    const scope = this.deviceWriteScope();
    const current = (): boolean => epoch === this.writeEpoch && uiEpoch === this.actionUiEpoch &&
      scope === this.deviceWriteScope() && this.signedIn && !this.quarantined && this.trust === trust &&
      this.session.deviceId === trust.deviceId;
    const fresh = (): boolean => current() && this.isFreshNow();
    this.pairingError = '';
    this.pairingNotice = '';
    const unavailable = (): null => {
      if (current()) this.pairingError = 'auth.registerKeyUnavailable';
      return null;
    };
    const post = async (keys: PairingPublicKeys, loginOnly: boolean): Promise<FreshAttemptResult<PairedKeyRecord> | null> => {
      if (!fresh()) return null;
      const ssh: string | null = loginOnly ? null : keys.sshPublic;
      const ch = await this.api.requestPairingChallenge('register', ssh);
      if (!fresh()) return null;
      if (!ch.ok || ch.value === null) return { ok: false, value: null, problem: ch.problem };
      const check = verifyPairingChallenge(trust.origin, 'register', trust.deviceId, ssh,
        ch.value.nonce, ch.value.message, ch.value.expiresAt, Date.now());
      if (!check.ok) return unavailable();
      const signed = await signWithLoginKey(check.expectedMessage);
      if (!fresh()) return null;
      if (!signed.ok) return unavailable();
      const result = await this.api.registerPairingKey(ch.value.nonce, keys.loginPublic,
        signed.signature, ssh, sanitizePairingLabel(trust.deviceName));
      if (!current()) return null;
      return { ok: result.ok && result.value !== null, value: result.value, problem: result.problem };
    };
    const attempt = async (_allow: boolean): Promise<FreshAttemptResult<PairedKeyRecord> | null> => {
      if (!fresh() || this.pairingBusy) return null;
      this.pairingBusy = true;
      try {
        const latest = await this.readTrustedKeys();
        if (latest === null || !fresh()) return null;
        if (!latest.ok || latest.value === null) return { ok: false, value: null, problem: latest.problem };
        if (this.keyBinding === null || this.keyBinding.missing !== missing) {
          this.pairingError = 'security.keysChanged';
          return null;
        }
        let keys = await ensurePairingKeys(missing, fresh);
        if (!keys.ok) return unavailable();
        if (!fresh()) return null;
        const resumeLogin = missing === 'both' && this.pendingLoginRenewal.length > 0 &&
          this.pendingLoginRenewal === sha256Hex(keys.loginPublic + '.' + keys.sshPublic);
        if (!resumeLogin) {
          const first = await post(keys, false);
          if (first === null || first.ok || first.problem === null || !fresh()) return first;
          const error = first.problem;
          if (error.status !== 409 || error.code !== 'duplicate_key' || !error.isProblemJson) return first;
          if (missing === 'admin_login' && error.recovery === 'register-login-only') return await post(keys, true);
          const expected = missing === 'both' ? 'renew-both-keys' :
            (missing === 'admin_login' ? 'renew-login-key' : 'renew-ssh-key');
          if (error.recovery !== expected) return first;
          if (missing === 'both') {
            keys = await renewRevokedKey('ssh_access', keys, fresh);
            if (!keys.ok) return unavailable();
            if (current()) this.pendingLoginRenewal = sha256Hex(keys.loginPublic + '.' + keys.sshPublic);
          }
        }
        // Only the exact conflict above proves ownership and revocation. Never
        // process another recovery response to the replacement submission.
        if (!fresh()) return null;
        keys = await renewRevokedKey(missing === 'ssh_access' ? 'ssh_access' : 'admin_login', keys, fresh);
        if (!keys.ok) return unavailable();
        if (current()) this.pendingLoginRenewal = '';
        return await post(keys, missing === 'admin_login');
      } finally {
        if (epoch === this.writeEpoch) this.pairingBusy = false;
        if (current() && !this.isFreshNow()) this.pairingError = 'errors.freshLoginRequired';
      }
    };
    const callbacks: FreshRequestCallbacks<PairedKeyRecord> = {
      onSuccess: async (_value: PairedKeyRecord): Promise<void> => {
        if (!current()) return;
        this.pendingLoginRenewal = '';
        this.pairingNotice = 'devices.actionDone';
        await this.refreshSecurity();
        if (current()) this.toast('devices.actionDone', false);
      },
      onProblem: async (problem: ProblemDetails | null): Promise<void> => {
        if (!current()) return;
        if (problem !== null) {
          this.pairingError = problem.code === 'duplicate_key' ? 'security.checkPairingService' : problemMessageKey(problem.code);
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
    await this.stepUpScheduler.runFresh<PairedKeyRecord>('auth.registerKey', allowStepUp, attempt, callbacks, current);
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
    this.forgetRemotePassword(true);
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
    this.nextProfile = null;
    this.nextProfileOwner = null;
    const stopped = await this.vpnController.clearState();
    const cleared = this.previewMode || await trustService.clearConfirmedProfile();
    this.vpn = this.vpnController.snapshot();
    if (!stopped || !cleared) {
      this.toast(stopped ? 'errors.secureStoreFailed' : 'settings.vpnRollbackFailed', true);
      return;
    }
    if (this.previewMode) {
      this.previewVpn.startFinal('{"phase":"final"}', true);
      this.vpn = this.previewVpn.snapshot();
    }
    this.toast('settings.vpnCleared', false);
  }

  requestForgetNetwork(): void {
    if (this.vpnBusy || this.signInBusy) return;
    this.openConfirm('forget', 'settings.resetLocal', 'settings.resetLocalBody', 'settings.resetLocal', '', true);
  }

  private async forgetNetwork(): Promise<void> {
    if (this.vpnBusy || this.signInBusy) return;
    this.vpnBusy = true;
    try {
      if (!this.previewMode && this.extensionVpn !== null && !(await this.extensionVpn.clearState())) {
        this.toast('errors.generic', true);
        return;
      }
      await this.forgetRemotePassword(true);
      this.nextProfile = null;
      this.nextProfileOwner = null;
      await trustService.clear();
      if (!this.previewMode && this.appContext !== null) {
        clearVerifiedInventory(this.appContext.filesDir);
      }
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
    } finally {
      this.vpnBusy = false;
    }
  }

  // ---------- remote desktop ----------

  private ensureTargets(): void {
    // A refresh may remove a computer, but must never pick a replacement for
    // an open task (or record an unvisited computer as recently used).
    if (!this.previewMode) {
      const lostRemote = this.remote.targetId.length > 0 && this.remoteTarget() === null;
      const lostFiles = this.files.targetId.length > 0 && this.filesTarget() === null;
      if (lostRemote) this.selectRemoteTarget('');
      if (lostFiles) this.selectFilesTarget('');
      if ((this.route === 'remote' && lostRemote) || (this.route === 'files' && lostFiles)) {
        if (!this.trustFailureKey && !this.quarantined) {
          this.toast(this.devicesStale ? 'devices.statusStale' :
            this.route === 'remote' ? 'remote.grantDenied' : 'files.permissionDenied', true);
        }
        this.navigate('overview');
      }
    }
    if (this.previewMode || this.route === 'remote') this.ensureRemoteTarget();
    if (this.previewMode || this.route === 'files') this.ensureFilesTarget();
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
    // Input checks the current grant on enqueue and send. Look up that one
    // device directly rather than rebuilding the whole picker on every move.
    const id = this.remote.targetId;
    const devices = this.devices;
    for (let i = 0; i < devices.length; i++) {
      const d = devices[i];
      if (d.id === id) return d.status === 'active' && canViewRemote(d.access) ? d : null;
    }
    return null;
  }

  remoteGrant(): Grant {
    const target = this.remoteTarget();
    return target !== null ? target.access : denyGrant();
  }

  private resetPointerTracking(): void {
    this.expectX = -1;
    this.expectY = -1;
    this.lastInputSessionId = '';
    this.remote.pointerX = -1;
    this.remote.pointerY = -1;
    this.remote.modCtrl = false;
    this.remote.modAlt = false;
    this.remote.modShift = false;
  }

  private cancelRemoteReconnect(): void {
    if (this.remoteReconnectTimer >= 0) {
      clearTimeout(this.remoteReconnectTimer);
      this.remoteReconnectTimer = -1;
    }
    this.remote.reconnecting = false;
  }

  private scheduleRemoteReconnect(targetId: string): void {
    if (!this.foreground || this.route !== 'remote' || !this.remoteWasConnected || this.remoteReconnectAttempted ||
      targetId.length === 0 || !this.isSignedInForData()) {
      return;
    }
    this.cancelRemoteReconnect();
    this.remoteReconnectAttempted = true;
    this.remote.reconnecting = true;
    this.remote.noticeKey = 'remote.reconnecting';
    this.remoteReconnectTimer = setTimeout(() => {
      this.remoteReconnectTimer = -1;
      this.runRemoteAutoReconnect(targetId);
    }, REMOTE_RECONNECT_DELAY_MS);
  }

  private async runRemoteAutoReconnect(targetId: string): Promise<void> {
    if (!this.foreground || this.route !== 'remote' || this.remote.targetId !== targetId || !this.isSignedInForData()) {
      this.remote.reconnecting = false;
      return;
    }
    const epoch = this.remoteSessions.epoch();
    // A post-write refresh can supersede a poll while we wait. Follow the
    // latest signed decision without starting another read or undoing Cancel.
    if (!this.devicesReading) await this.refreshDevices();
    while (this.devicesReading && this.remote.reconnecting && this.remoteSessions.isCurrent(epoch)) {
      await this.devicesReading;
    }
    // Cancel and a new attempt can both leave us on the same computer.
    if (!this.remoteSessions.isCurrent(epoch) || !this.remote.reconnecting) return;
    if (!this.foreground || this.route !== 'remote' || this.remote.targetId !== targetId || !this.isSignedInForData()) {
      this.remote.reconnecting = false;
      return;
    }
    const target = this.remoteTarget();
    if (target === null || !canViewRemote(target.access)) {
      this.remote.reconnecting = false;
      this.remote.sessionState = 'error';
      this.remote.errorCode = 'grant_denied';
      this.remote.errorKey = 'remote.grantDenied';
      return;
    }
    this.remote.resumeControlNotice = true;
    await this.connectRemote(true);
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
      let preferred = '';
      for (let i = 0; i < this.recentDeviceIds.length && preferred.length === 0; i++) {
        for (let j = 0; j < targets.length; j++) {
          if (targets[j].id === this.recentDeviceIds[i]) {
            preferred = targets[j].id;
            break;
          }
        }
      }
      if (preferred.length === 0 && targets.length > 0) {
        preferred = targets[0].id;
      }
      this.selectRemoteTarget(preferred);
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
    this.remote.frameWidth = 0;
    this.remote.frameHeight = 0;
    this.remote.frameSequence = 0;
    this.resetPointerTracking();
    this.remote.title = '';
  }

  private buildRemoteOpenRequest(target: DeviceRecord, grant: Grant): RemoteOpenRequest {
    const signed = this.verifiedTarget(target.id);
    const host = signed === null ? '' : signed.addresses[0];
    const request: RemoteOpenRequest = {
      target_id: target.id,
      host: host,
      port: 22380,
      transport: 'ssh',
      ssh_host_fingerprint: signed === null ? '' : signed.ssh_host_fingerprint,
      remote_grant: grant.remote,
      clipboard: effectiveClipboard(grant),
      requested_fps: this.remote.requestedRate,
    };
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
      if (this.remoteSessions.isCurrent(epoch)) this.passwordOpenFailed('protocol_error');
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
      // Invalidation or a terminal callback already closed the previous handle.
      return;
    }
    if (!pixelFormat.ok || !encodings.ok || !cadence.ok) {
      const failed = !pixelFormat.ok ? pixelFormat : (!encodings.ok ? encodings : cadence);
      const code: RemoteErrorCode = normalizeRemoteError(failed.code);
      this.remoteSessions.closeIfActive(session);
      this.remote.sessionId = '';
      this.releaseRemoteControl();
      this.remote.sessionState = 'error';
      this.remote.errorCode = code;
      this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      return;
    }
    if (this.remote.sessionId === session && this.remote.sessionState !== 'connected') {
      this.remote.sessionState = 'authenticating';
      this.remoteFirstFrameDeadline = Date.now() + REMOTE_FIRST_FRAME_TIMEOUT_MS;
      this.remote.noticeKey = 'remote.connecting';
    }
  }

  private checkRemoteFirstFrame(now: number): void {
    const id = this.remote.sessionId;
    if (!this.remoteFirstFrameDeadline || !this.remoteSessions.matches(id)) return;
    // A static desktop can paint once and send no further events. Check
    // only while waiting, using the presenter's metadata, never the pixels.
    const stats = getNativeBridge().remote().frameStats(id);
    if (stats.ok) {
      const data = parseJsonObject(stats.payload);
      if (jsonBool(data, 'presented', false) && jsonNum(data, 'status', 0) > 0 && jsonNum(data, 'sequence', 0) > 0) {
        this.onRemoteEngineState(id, 'first_frame', stats.payload);
        return;
      }
    }
    if (now >= this.remoteFirstFrameDeadline) {
      this.onRemoteEngineState(id, 'error', '{"code":"first_frame_timeout"}');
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
    if (this.remote.sessionState !== outcome.state.sessionState) this.remote.sessionState = outcome.state.sessionState;
    this.remote.frameSequence = outcome.state.frameSequence;
    if (outcome.error || outcome.closed) {
      this.remoteFirstFrameDeadline = 0;
      this.pendingPassword = '';
      this.remote.passwordDraft = '';
      this.remote.rememberPassword = false;
      this.releaseRemoteControl();
      this.remote.frameWidth = 0;
      this.remote.frameHeight = 0;
      this.remote.frameSequence = 0;
      this.remote.title = '';
      this.resetPointerTracking();
      this.remote.achievedFps = null;
      this.remote.noticeKey = '';
    }
    if (outcome.error) {
      const code: RemoteErrorCode = normalizeRemoteError(outcome.state.errorCode);
      this.remote.errorCode = code;
      this.remote.errorKey = remoteErrorSpec(code).i18nKey;
      this.remote.passwordPrompt = false;
      if (code === 'transport_lost') {
        this.scheduleRemoteReconnect(this.remote.targetId);
      }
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
      this.remoteFirstFrameDeadline = 0;
      if (this.pendingPassword) this.saveDesktopPassword();
      this.cadence.resetFrames();
      this.remoteWasConnected = true;
      this.remote.reconnecting = false;
      this.remote.errorKey = '';
      this.remote.errorCode = '';
      this.remote.passwordPrompt = false;
      this.remote.passwordError = '';
      if (this.remote.resumeControlNotice) {
        this.remote.noticeKey = 'remote.continueControlHint';
      } else if (this.remote.noticeKey === 'remote.connecting' || this.remote.noticeKey === 'remote.reconnecting') {
        this.remote.noticeKey = '';
      }
    }
    if (outcome.firstFrame || (outcome.frame && this.remote.sessionState === 'connected')) {
      this.cadence.recordFrame(Date.now());
    }
    if (event.width > 0 && event.width !== this.remote.frameWidth) {
      this.remote.frameWidth = event.width;
    }
    if (event.height > 0 && event.height !== this.remote.frameHeight) {
      this.remote.frameHeight = event.height;
    }
  }

  async connectRemote(fromAutoReconnect: boolean = false): Promise<void> {
    if (!this.foreground || this.route !== 'remote' || this.remote.passwordPrompt ||
      (this.remote.reconnecting && !fromAutoReconnect) || this.remote.sessionState === 'connecting' ||
      this.remote.sessionState === 'authenticating' || this.remote.sessionState === 'connected') return;
    this.cancelRemoteReconnect();
    if (!fromAutoReconnect) {
      this.remoteWasConnected = false;
      this.remoteReconnectAttempted = false;
      this.remote.resumeControlNotice = false;
    }
    const target = this.remoteTarget();
    if (target === null) {
      this.remote.sessionState = 'error';
      this.remote.errorKey = 'remote.noTargetsBody';
      return;
    }
    this.recordRecentDevice(target.id);
    const grant = target.access;
    if (!canViewRemote(grant)) {
      this.remote.sessionState = 'error';
      this.remote.errorCode = 'grant_denied';
      this.remote.errorKey = 'remote.grantDenied';
      return;
    }
    if (!target.online && this.verifiedTarget(target.id) === null) {
      this.remote.sessionState = 'error';
      this.remote.errorKey = 'devices.statusOffline';
      this.remote.errorCode = 'transport_lost';
      return;
    }
    const epoch = this.remoteSessions.beginAttempt();
    this.passwordAlias = '';
    this.pendingPassword = '';
    this.remote.rememberPassword = false;
    this.remote.canRememberPassword = false;
    this.remote.passwordSaved = false;
    this.remote.passwordDraft = '';
    this.releaseRemoteControl();
    this.remote.achievedFps = null;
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
    this.resetPointerTracking();
    this.remote.title = '';
    const pending = await this.openRemoteSlot(epoch, target);
    if (pending && this.remoteSessions.isCurrent(epoch) && this.remoteSessions.matches(pending)) {
      await this.handlePasswordChallenge(epoch, pending);
    }
  }

  // Even a manual retry after rejection needs a cancellable handle before
  // any SSH/RFB work starts. Never include a password in the open request.
  private async openRemoteSlot(epoch: number, target: DeviceRecord): Promise<string> {
    const bridge = getNativeBridge();
    const request: RemoteOpenRequest = this.buildRemoteOpenRequest(target, target.access);
    const blocker = remoteOpenBlocker(request);
    if (blocker.length > 0) {
      this.passwordOpenFailed(blocker);
      return '';
    }
    if (!bridge.info().linked) {
      this.passwordOpenFailed('engine_not_linked');
      return '';
    }
    this.ensureRemoteSink();
    const opened = await bridge.remote().open(JSON.stringify(request));
    if (!this.remoteSessions.isCurrent(epoch)) {
      const stalePayload = parseJsonObject(opened.payload);
      const staleSession = jsonStr(stalePayload, 'sessionId', '');
      if (staleSession.length > 0) {
        this.remoteSessions.adopt(epoch, staleSession);
      }
      return '';
    }
    if (!opened.ok) {
      const failurePayload = parseJsonObject(opened.payload);
      const pendingSession = jsonStr(failurePayload, 'sessionId', '');
      if (opened.code === 'password_required' && this.remoteSessions.adopt(epoch, pendingSession)) {
        this.remote.sessionId = pendingSession;
        return pendingSession;
      }
      this.remoteSessions.release(pendingSession);
      this.passwordOpenFailed(opened.code === 'password_required' ? 'protocol_error' : opened.code);
      return '';
    }
    await this.activateRemoteSession(epoch, opened.payload);
    return '';
  }

  private remotePasswordAllowed(): boolean {
    const target = this.verifiedTarget(this.remote.targetId);
    return !this.previewMode && this.foreground && this.route === 'remote' && this.signedIn &&
      !this.quarantined && this.trust !== null && this.session.authenticated &&
      this.session.deviceId === this.trust.deviceId && this.session.expiresAtMs > Date.now() &&
      target !== null && (target.grant.remote === 'control' || target.grant.remote === 'view');
  }

  private async currentDesktopAlias(): Promise<string> {
    const digest = await readSshPointDigest();
    const target = this.verifiedTarget(this.remote.targetId);
    if (!digest || !this.remotePasswordAllowed() || this.trust === null || target === null) return '';
    return desktopAlias(this.trust, target, digest);
  }

  // Only a verified change can revoke a binding. Timeouts and expired reads
  // still end access as usual but do not erase passwords.
  private async pruneDesktopPasswords(inventory: VerifiedInventory): Promise<void> {
    const digest = await readSshPointDigest();
    if (!digest || this.trust === null || inventory !== this.verified || !this.signedIn) return;
    const allowed = new Set<string>();
    for (const target of inventory.targets) {
      const alias = desktopAlias(this.trust, target, digest);
      if (alias) allowed.add(alias);
    }
    if (!(await this.remotePasswords.retain(allowed))) this.toast('errors.secureStoreFailed', true);
  }

  requestForgetRemotePasswords(): void {
    this.openConfirm('forget-remote-passwords', 'remote.forgetAll', 'remote.forgetAllBody', 'remote.forget', '', true);
  }

  async forgetRemotePassword(all: boolean = false, notify: boolean = !all): Promise<void> {
    if (this.previewMode) return;
    const alias = this.passwordAlias;
    if (!all && !alias) return;
    this.pendingPassword = '';
    this.remote.rememberPassword = false;
    this.remote.passwordSaved = false;
    const ok = all ? await this.remotePasswords.retain(new Set<string>()) : await this.remotePasswords.remove(alias);
    if (!ok) this.toast('errors.secureStoreFailed', true);
    else if (notify) this.toast('remote.passwordForgotten', false);
  }

  // Pin SSH on the pending handle after the user submits, or just before
  // reading a saved password. The following RFB handshake gets its own budget.
  private async prepareRemotePassword(epoch: number, sessionId: string, alias: string): Promise<boolean> {
    const current = (): boolean => this.remoteSessions.isCurrent(epoch) &&
      this.remoteSessions.matches(sessionId) && this.remote.sessionId === sessionId;
    if (!current()) return false;
    const prepared = await getNativeBridge().remote().preparePassword(sessionId);
    if (!current()) return false;
    if (!prepared.ok) {
      this.passwordOpenFailed(prepared.code);
      return false;
    }
    const binding = await this.currentDesktopAlias();
    if (!current()) return false;
    if (!alias || binding !== alias || this.passwordAlias !== alias || !this.remotePasswordAllowed()) {
      this.endRemoteSession();
      return false;
    }
    return true;
  }

  private async handlePasswordChallenge(epoch: number, sessionId: string): Promise<void> {
    const current = (): boolean => this.remoteSessions.isCurrent(epoch) &&
      this.remoteSessions.matches(sessionId) && this.remote.sessionId === sessionId;
    const alias = await this.currentDesktopAlias();
    if (!current()) return;
    if (!this.remotePasswordAllowed()) {
      this.endRemoteSession();
      return;
    }
    this.passwordAlias = alias;
    this.remote.canRememberPassword = alias.length > 0;
    const known = alias.length > 0 && await this.remotePasswords.known(alias);
    if (!current()) return;
    if (!known) {
      this.showRemotePassword();
      return;
    }
    this.remote.passwordSaved = true;
    if (!(await this.prepareRemotePassword(epoch, sessionId, alias)) || !current()) return;
    if (!this.remote.passwordSaved) {
      this.endRemoteSession();
      return;
    }
    const saved = await secureStore.getSecret(alias);
    const sameBinding = await this.currentDesktopAlias() === alias;
    if (!current()) return;
    if (!sameBinding || !this.remote.passwordSaved) {
      this.endRemoteSession();
      return;
    }
    if (!saved) {
      this.remoteSessions.closeActive();
      this.remote.sessionId = '';
      this.showRemotePassword();
      return;
    }
    await this.sendRemotePassword(saved, false);
  }

  private showRemotePassword(error: string = ''): void {
    this.remote.sessionState = 'error';
    this.remote.errorCode = 'password_required';
    this.remote.passwordPrompt = true;
    this.remote.passwordError = error;
    this.remote.rememberPassword = false;
    this.remote.passwordDraft = '';
  }

  private passwordOpenFailed(raw: string): void {
    this.remoteSessions.closeActive();
    this.remote.sessionId = '';
    this.pendingPassword = '';
    const code = normalizeRemoteError(raw);
    const spec = remoteErrorSpec(code);
    if (spec.clearsPassword) {
      if (this.remote.passwordSaved) this.forgetRemotePassword(false, false);
      this.showRemotePassword(spec.i18nKey);
      return;
    }
    this.remote.sessionState = 'error';
    this.remote.errorCode = code;
    this.remote.errorKey = spec.i18nKey;
    this.remote.passwordPrompt = code === 'password_required';
  }

  private async saveDesktopPassword(): Promise<void> {
    const alias = this.passwordAlias;
    const epoch = this.remoteSessions.epoch();
    if (!alias || !this.pendingPassword || this.remote.sessionState !== 'connected') return;
    const binding = await this.currentDesktopAlias();
    if (!this.remoteSessions.isCurrent(epoch)) return;
    const password = this.pendingPassword;
    this.pendingPassword = '';
    if (binding !== alias || !password || this.remote.sessionState !== 'connected') return;
    this.remote.passwordSaved = true;
    if (!(await this.remotePasswords.save(alias, password)) && this.remoteSessions.isCurrent(epoch)) {
      this.remote.passwordSaved = false;
      this.toast('errors.secureStoreFailed', true);
    }
  }

  async submitRemotePassword(): Promise<void> {
    if (!this.remote.passwordPrompt) return;
    if (!this.remotePasswordAllowed()) {
      this.endRemoteSession();
      return;
    }
    if (this.remote.passwordDraft.length === 0) {
      this.remote.passwordError = 'auth.passwordRequired';
      return;
    }
    const password = this.remote.passwordDraft;
    this.remote.passwordDraft = '';
    this.remote.passwordPrompt = false;
    this.remote.sessionState = 'connecting';
    this.remote.errorCode = '';
    let sessionId = this.remote.sessionId;
    const epoch = sessionId ? this.remoteSessions.epoch() : this.remoteSessions.beginAttempt();
    if (!sessionId) {
      const target = this.remoteTarget();
      if (target === null) {
        this.passwordOpenFailed('grant_denied');
        return;
      }
      sessionId = await this.openRemoteSlot(epoch, target);
      if (!sessionId) return;
    }
    if (!(await this.prepareRemotePassword(epoch, sessionId, this.passwordAlias)) ||
      !this.remoteSessions.isCurrent(epoch) || !this.remoteSessions.matches(sessionId) ||
      this.remote.sessionId !== sessionId) return;
    await this.sendRemotePassword(password, this.remote.rememberPassword && this.remote.canRememberPassword);
  }

  private async sendRemotePassword(password: string, remember: boolean): Promise<void> {
    this.remote.passwordPrompt = false;
    this.remote.rememberPassword = false;
    this.remote.passwordError = '';
    this.remote.sessionState = 'connecting';
    this.remote.errorCode = '';
    this.remote.errorKey = '';
    const bridge = getNativeBridge();
    const sessionId = this.remote.sessionId;
    const epoch = this.remoteSessions.epoch();
    if (!bridge.info().linked || !this.remoteSessions.matches(sessionId) || !this.remotePasswordAllowed()) {
      this.passwordOpenFailed(!bridge.info().linked ? 'engine_not_linked' : 'grant_denied');
      return;
    }
    const result = await bridge.remote().submitPassword(sessionId, password, false);
    if (!this.remoteSessions.isCurrent(epoch) || !this.remoteSessions.matches(sessionId)) {
      const staleSession = jsonStr(parseJsonObject(result.payload), 'sessionId', '');
      if (staleSession && staleSession !== sessionId) this.remoteSessions.release(staleSession);
      return;
    }
    if (!result.ok) {
      const pending = jsonStr(parseJsonObject(result.payload), 'sessionId', '');
      if (pending && pending !== sessionId) this.remoteSessions.release(pending);
      this.passwordOpenFailed(result.code);
      return;
    }
    await this.activateRemoteSession(epoch, result.payload);
    if (remember && this.remoteSessions.isCurrent(epoch) && this.remoteSessions.hasActive()) {
      this.pendingPassword = password;
      // first_frame may already have arrived during native setup.
      this.saveDesktopPassword();
    }
  }

  endRemoteSession(): void {
    this.cancelRemoteReconnect();
    this.remoteFirstFrameDeadline = 0;
    this.remoteWasConnected = false;
    this.remoteReconnectAttempted = false;
    this.remote.resumeControlNotice = false;
    this.remoteSessions.invalidate();
    this.passwordAlias = '';
    this.pendingPassword = '';
    this.remote.rememberPassword = false;
    this.remote.canRememberPassword = false;
    this.remote.passwordSaved = false;
    this.remote.sessionId = '';
    this.remote.sessionState = 'idle';
    this.remote.errorKey = '';
    this.remote.errorCode = '';
    this.releaseRemoteControl();
    this.remote.noticeKey = '';
    this.remote.achievedFps = null;
    this.remote.passwordPrompt = false;
    this.remote.passwordDraft = '';
    this.remote.passwordError = '';
    this.remote.frameWidth = 0;
    this.remote.frameHeight = 0;
    this.remote.frameSequence = 0;
    this.resetPointerTracking();
    this.remote.title = '';
  }

  takeRemoteControl(): void {
    if (this.remote.sessionState !== 'connected' || this.remote.sessionId.length === 0) {
      return;
    }
    const grant = this.remoteGrant();
    if (!canControlRemote(grant)) {
      this.remote.noticeKey = 'remote.grantViewOnly';
      return;
    }
    this.remote.controlling = true;
    this.remote.resumeControlNotice = false;
    this.remote.noticeKey = '';
    if (this.expectX < 0 && this.remote.frameWidth > 0 && this.remote.frameHeight > 0) {
      // A fresh native RFB session starts at (0, 0). Place the pointer
      // with one event so taking control never visits the host's hot corner.
      this.lastInputSessionId = this.remote.sessionId;
      const x = Math.floor(this.remote.frameWidth / 2);
      const y = Math.floor(this.remote.frameHeight / 2);
      this.inputQueue.moveExact(x, y);
      this.trackExpected(x, y);
      this.pumpInput();
    }
  }

  private enqueueSentReleases(): void {
    const targetSession = this.sentSessionId.length > 0 ? this.sentSessionId : this.lastInputSessionId;
    if (targetSession.length === 0) {
      this.sentButtons = 0;
      this.sentKeys = [];
      return;
    }
    if (this.sentButtons !== 0) {
      this.releaseOps.push({
        sessionId: targetSession,
        op: { kind: 'pointer', buttons: 0, dx: 0, dy: 0, keysym: 0, down: false, barrier: true },
      });
      this.sentButtons = 0;
    }
    for (let i = this.sentKeys.length - 1; i >= 0; i--) {
      this.releaseOps.push({
        sessionId: targetSession,
        op: { kind: 'key', buttons: 0, dx: 0, dy: 0, keysym: this.sentKeys[i], down: false, barrier: true },
      });
    }
    this.sentKeys = [];
  }

  // Releases control and every held button or key on the current handle.
  releaseRemoteControl(): void {
    this.inputQueue.releaseAll();
    this.enqueueSentReleases();
    this.remote.controlling = false;
    this.remote.modCtrl = false;
    this.remote.modAlt = false;
    this.remote.modShift = false;
    this.pointerEpoch++;
    if (this.releaseOps.length > 0) {
      this.pumpInput();
    }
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
      visible: this.route === 'remote',
      unlocked: true,
      ownsControl: this.remote.controlling,
      connected: this.remote.sessionState === 'connected' && this.remote.sessionId.length > 0,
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

  // One serialized sender for every pointer and key event. Release ops run first
  // and always target the handle that received the original press; everything else
  // needs the input gate.
  private async pumpInput(): Promise<void> {
    if (this.inputPumping) {
      return;
    }
    this.inputPumping = true;
    try {
      while (true) {
        const releasing = this.releaseOps.length > 0;
        let op: InputOp | null = null;
        let id = '';
        if (releasing) {
          const item = this.releaseOps[0];
          this.releaseOps.splice(0, 1);
          op = item.op;
          id = item.sessionId;
        } else {
          op = this.inputQueue.take();
          id = this.remote.sessionId;
        }
        if (op === null) {
          break;
        }
        if (id.length === 0) {
          continue;
        }
        const gate = this.remoteInputGate();
        if (!releasing && !(op.kind === 'pointer' ? gate.pointer : gate.key)) {
          // Lost the gate mid-stream: drop the rest and release what is held on the host.
          this.inputQueue.releaseAll();
          this.enqueueSentReleases();
          this.remote.noticeKey = gate.reason === 'not_controlling' ? 'remote.touchpadDisabled' : 'remote.inputNotSent';
          continue;
        }
        if (!releasing) {
          this.sentSessionId = id;
          if (op.kind === 'pointer') {
            this.sentButtons = op.buttons;
          } else if (op.down) {
            if (this.sentKeys.indexOf(op.keysym) < 0) {
              this.sentKeys.push(op.keysym);
            }
          } else {
            const idx = this.sentKeys.indexOf(op.keysym);
            if (idx >= 0) {
              this.sentKeys.splice(idx, 1);
            }
          }
        }
        const remote = getNativeBridge().remote();
        let result: BridgeResult;
        try {
          result = op.kind === 'pointer' ? await remote.pointer(id, op.buttons, op.dx, op.dy) :
            await remote.key(id, op.keysym, op.down);
        } catch (e) {
          result = { ok: false, code: 'native_call_failed', payload: '' };
        }
        if (!result.ok) {
          if (!releasing) {
            this.remote.noticeKey = 'remote.inputNotSent';
            this.inputQueue.releaseAll();
            this.enqueueSentReleases();
          }
          continue;
        }
        if (op.kind === 'pointer' && id === this.remote.sessionId) {
          const pos = parseJsonObject(result.payload);
          const x = jsonNum(pos, 'x', -1);
          const y = jsonNum(pos, 'y', -1);
          if (x >= 0 && y >= 0) {
            this.remote.pointerX = x;
            this.remote.pointerY = y;
            if (this.inputQueue.size() === 0) {
              // The host clamps at the edges; resynchronize when nothing is pending.
              this.expectX = x;
              this.expectY = y;
            }
          }
        }
      }
    } finally {
      this.inputPumping = false;
    }
  }

  private releaseSessionId(): string {
    // A release always targets the handle that received the press. After the
    // session closed the host drops input state with the connection.
    return this.remote.sessionId.length > 0 ? this.remote.sessionId : this.lastInputSessionId;
  }

  private queueInput(): boolean {
    const gate = this.remoteInputGate();
    if (!gate.pointer) {
      this.remote.noticeKey = gate.reason === 'not_controlling' ? 'remote.touchpadDisabled' : 'remote.inputNotSent';
      return false;
    }
    this.lastInputSessionId = this.remote.sessionId;
    return true;
  }

  private trackExpected(x: number, y: number): void {
    const w = Math.max(1, this.remote.frameWidth);
    const h = Math.max(1, this.remote.frameHeight);
    this.expectX = Math.min(w - 1, Math.max(0, x));
    this.expectY = Math.min(h - 1, Math.max(0, y));
  }

  // Relative pointer movement in remote pixels (fractions accumulate).
  remotePointerMove(dx: number, dy: number): void {
    if (this.queueInput()) {
      this.inputQueue.move(dx, dy);
      if (this.expectX >= 0) {
        this.trackExpected(this.expectX + dx, this.expectY + dy);
      }
      // The serialized sender drains coalesced motion after the current write.
      if (!this.inputPumping && this.inputQueue.size() > 0) this.pumpInput();
    }
  }

  // Absolute target in remote pixels (external mouse): sent as a relative delta
  // from the expected host position.
  remotePointerTo(x: number, y: number): void {
    if (!this.queueInput()) {
      return;
    }
    if (this.expectX < 0) {
      // Unknown position: clamp to the origin first, then move to the target.
      this.inputQueue.moveExact(-100000, -100000);
      this.inputQueue.moveExact(x, y);
    } else {
      this.inputQueue.move(x - this.expectX, y - this.expectY);
    }
    this.trackExpected(x, y);
    if (!this.inputPumping && this.inputQueue.size() > 0) this.pumpInput();
  }
  remoteButtons(mask: number): void {
    if (this.queueInput()) {
      this.inputQueue.setButtons(mask);
      this.pumpInput();
    }
  }

  remoteClick(button: number): void {
    if (this.queueInput()) {
      this.inputQueue.click(button);
      this.pumpInput();
    }
  }

  remoteWheel(steps: number): void {
    if (steps !== 0 && this.queueInput()) {
      this.inputQueue.wheel(steps);
      this.pumpInput();
    }
  }

  // Ends a drag or any held button immediately (finger lifted or gesture cancelled).
  remoteReleaseButtons(): void {
    if (this.inputQueue.heldButtons() === 0 && this.sentButtons === 0) {
      return;
    }
    if (this.remoteInputGate().pointer && this.inputQueue.heldButtons() !== 0) {
      this.inputQueue.setButtons(0);
    } else if (!this.remoteInputGate().pointer) {
      this.inputQueue.releaseAll();
      this.enqueueSentReleases();
    } else if (this.sentButtons !== 0 && this.inputQueue.size() === 0) {
      this.enqueueSentReleases();
    }
    this.pumpInput();
  }

  private armedModifiers(): number[] {
    const out: number[] = [];
    if (this.remote.modCtrl) {
      out.push(KEYSYM_CONTROL_L);
    }
    if (this.remote.modAlt) {
      out.push(KEYSYM_ALT_L);
    }
    if (this.remote.modShift) {
      out.push(KEYSYM_SHIFT_L);
    }
    return out;
  }

  // One-shot modifiers from the shortcut bar reset after the next key.
  remoteToggleModifier(name: string): void {
    if (name === 'ctrl') {
      this.remote.modCtrl = !this.remote.modCtrl;
    } else if (name === 'alt') {
      this.remote.modAlt = !this.remote.modAlt;
    } else if (name === 'shift') {
      this.remote.modShift = !this.remote.modShift;
    }
  }

  remoteKeyTap(keysym: number): void {
    if (!this.queueInput()) {
      return;
    }
    this.inputQueue.tap(keysym, this.armedModifiers());
    this.remote.modCtrl = false;
    this.remote.modAlt = false;
    this.remote.modShift = false;
    this.pumpInput();
  }

  // Committed input-method text only; composition never reaches this method.
  remoteTypeText(text: string): void {
    const keys = textKeysyms(text);
    if (keys.length === 0 || !this.queueInput()) {
      return;
    }
    const mods = this.armedModifiers();
    for (let i = 0; i < keys.length; i++) {
      this.inputQueue.tap(keys[i], i === 0 ? mods : []);
    }
    this.remote.modCtrl = false;
    this.remote.modAlt = false;
    this.remote.modShift = false;
    this.pumpInput();
  }

  // Physical keyboard: forwards down/up pairs as the system reports them.
  remotePhysicalKey(keysym: number, down: boolean): boolean {
    if (keysym <= 0 || !this.remoteInputGate().key) {
      return false;
    }
    this.lastInputSessionId = this.remote.sessionId;
    this.inputQueue.key(keysym, down);
    this.pumpInput();
    return true;
  }

  async remoteSpecialKey(name: string): Promise<void> {
    if (name === 'ctrl-alt-del') {
      if (this.queueInput()) {
        this.inputQueue.tap(KEYSYM_DELETE, [KEYSYM_CONTROL_L, KEYSYM_ALT_L]);
        await this.pumpInput();
      }
      return;
    }
    let keysym = KEYSYM_ESCAPE;
    if (name === 'tab') {
      keysym = KEYSYM_TAB;
    } else if (name === 'enter') {
      keysym = KEYSYM_RETURN;
    } else if (name === 'backspace') {
      keysym = KEYSYM_BACKSPACE;
    } else if (name === 'left') {
      keysym = KEYSYM_LEFT;
    } else if (name === 'right') {
      keysym = KEYSYM_RIGHT;
    } else if (name === 'up') {
      keysym = KEYSYM_UP;
    } else if (name === 'down') {
      keysym = KEYSYM_DOWN;
    } else if (name === 'delete') {
      keysym = KEYSYM_DELETE;
    }
    this.remoteKeyTap(keysym);
  }

  async remoteCopyFromRemote(): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.clipboardReceive) {
      this.remote.noticeKey = 'remote.clipboardUnavailable';
      return;
    }
    const bridge = getNativeBridge();
    const id = this.remoteEngineId();
    const result = await bridge.remote().clipboardReceive(id);
    if (this.remoteEngineId() !== id || !this.remoteInputGate().clipboardReceive) return;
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
    if (this.remoteEngineId() !== id) return;
    this.remote.noticeKey = copied ? 'remote.clipboardCopied' : 'errors.generic';
  }

  async remotePasteToRemote(): Promise<void> {
    const gate = this.remoteInputGate();
    if (!gate.clipboardSend) {
      this.remote.noticeKey = 'remote.clipboardUnavailable';
      return;
    }
    const id = this.remoteEngineId();
    const read = await Platform.readText();
    if (this.remoteEngineId() !== id || !this.remoteInputGate().clipboardSend) return;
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
    const result = await getNativeBridge().remote().clipboardSend(id, read.text);
    if (this.remoteEngineId() !== id) return;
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
      let preferred = '';
      for (let i = 0; i < this.recentDeviceIds.length && preferred.length === 0; i++) {
        for (let j = 0; j < targets.length; j++) {
          if (targets[j].id === this.recentDeviceIds[i]) {
            preferred = targets[j].id;
            break;
          }
        }
      }
      if (preferred.length === 0 && targets.length > 0) {
        preferred = targets[0].id;
      }
      this.selectFilesTarget(preferred);
    }
  }

  private clearPendingUpload(): void {
    closePendingUpload(this.pendingUpload);
    this.pendingUpload = null;
    this.files.uploadConflictName = '';
    this.files.uploadConflictDraft = '';
    this.files.uploadConflictError = '';
  }

  // Only list operations belong to the page. A system picker may put the
  // app in the background while an independent document transfer owns its FD.
  private closeDirectorySession(paused: boolean = false): void {
    if (this.remoteListing) this.directoryEpoch++;
    this.remoteListing = false;
    if (!paused) {
      this.listingPath = null;
      this.directoryFailure = null;
    }
    if (this.directorySessionId.length > 0) {
      getNativeBridge().files().closeDirectory(this.directorySessionId);
      this.directorySessionId = '';
    }
  }

  private clearDirectory(): void {
    this.closeDirectorySession();
    this.cancelRemoteFile();
    if (this.remoteFileBusy) {
      // Native cancellation is asynchronous. Detach the previous host now so
      // the new host can load its directory without waiting on the old FD.
      // RemoteDocument still owns and closes that descriptor on completion.
      this.transferEpoch++;
      this.transferFd = -1;
      this.remoteFileBusy = false;
    }
    this.clearPendingUpload();
    this.directoryEpoch++;
    this.remoteDirectory = [];
    this.remotePath = '/';
    this.parentReadCancelled = false;
    this.files.activeFileName = '';
    this.files.activeDirection = '';
    this.files.savedUri = '';
    this.files.savedName = '';
    this.files.savedFolder = '';
    this.files.cleanupWarning = false;
  }

  selectFilesTarget(targetId: string): void {
    this.clearDirectory();
    this.files.targetId = targetId;
    this.files.noticeKey = '';
    if (targetId.length > 0) {
      this.recordRecentDevice(targetId);
    }
    if (!this.previewMode && this.route === 'files' && targetId.length > 0) {
      this.listRemoteDirectory('/');
    }
  }

  cancelRemoteListing(): void {
    if (!this.remoteListing) return;
    // A directory read never owns a picker or a document transfer. Keep the
    // last successful folder in place, or leave if the first open is pending.
    if (this.remotePath === '/' && this.remoteDirectory.length === 0) {
      this.navigate('overview');
    } else {
      this.parentReadCancelled = this.remotePath !== '/' && this.listingPath === parentRemotePath(this.remotePath);
      this.closeDirectorySession();
    }
  }

  async listRemoteDirectory(path: string): Promise<void> {
    if (!this.foreground || this.route !== 'files' || !this.signedIn || this.previewMode || this.quarantined) return;
    const target = this.verifiedTarget(this.files.targetId);
    if (target === null || this.remoteListing || this.remoteFileBusy || !this.fileReadAllowed()) {
      return;
    }
    const epoch = ++this.directoryEpoch;
    this.parentReadCancelled = false;
    this.directoryFailure = null;
    this.files.noticeKey = '';
    this.remoteListing = true;
    this.listingPath = path;
    if (this.directorySessionId.length === 0) {
      const bridge = getNativeBridge().files();
      const id = await bridge.openDirectory();
      if (this.directoryEpoch !== epoch) {
        if (id.length > 0) bridge.closeDirectory(id);
        return;
      }
      if (id.length === 0) {
        this.closeDirectorySession();
        this.directoryFailure = { path: path, key: 'files.remotePathUnavailable' };
        return;
      }
      this.directorySessionId = id;
      if (this.verifiedTarget(this.files.targetId) === null || !this.fileReadAllowed()) {
        this.clearDirectory();
        return;
      }
    }
    const entries = await readRemoteDirectory(target, path, this.directorySessionId);
    if (this.directoryEpoch !== epoch) {
      return;
    }
    this.remoteListing = false;
    this.listingPath = null;
    const current = this.verifiedTarget(this.files.targetId);
    if (current === null || current.ssh_host_fingerprint !== target.ssh_host_fingerprint || !this.fileReadAllowed()) {
      this.clearDirectory();
      return;
    }
    if (typeof entries === 'string') {
      this.closeDirectorySession();
      this.directoryFailure = { path: path, key: entries };
      return;
    }
    this.remoteDirectory = entries;
    this.remotePath = path;
  }

  cancelRemoteFile(): void {
    if (!this.remoteFileBusy) {
      return;
    }
    if (this.transferFd >= 0) {
      // A commit already in progress cannot be cancelled. Await its actual result.
      if (!getNativeBridge().files().cancelTransfer(this.transferFd)) this.toast('files.confirmingResult', false);
    } else {
      // A system picker may still be open. Reject its late result before native I/O
      // so RemoteDocument closes the descriptor without starting the transfer.
      this.transferEpoch++;
      this.remoteFileBusy = false;
      this.files.activeFileName = '';
      this.files.activeDirection = '';
    }
  }

  async openLastSavedFile(): Promise<void> {
    const ctx = this.appContext;
    if (ctx === null || this.files.savedUri.length === 0) {
      this.toast('files.openSavedUnavailable', true);
      return;
    }
    const opened = await openSavedDocument(ctx, this.files.savedUri);
    if (!opened) {
      this.toast('files.openSavedUnavailable', true);
    }
  }

  uploadConflictDraftChanged(value: string): void {
    this.files.uploadConflictDraft = value;
    this.files.uploadConflictError = '';
  }

  cancelUploadConflict(): void {
    this.clearPendingUpload();
    this.files.noticeKey = 'files.transferCancelled';
  }

  async confirmUploadRename(): Promise<void> {
    const pending = this.pendingUpload;
    if (pending === null || this.remoteFileBusy || this.remoteListing) {
      return;
    }
    const newName = this.files.uploadConflictDraft.trim();
    if (newName.length === 0 || newName === pending.originalName) {
      this.files.uploadConflictError = 'files.conflictBody';
      return;
    }
    if (!isValidUploadName(newName)) {
      this.files.uploadConflictError = 'files.transferInvalidFile';
      return;
    }
    const target = this.verifiedTarget(this.files.targetId);
    if (target === null || target.target_id !== pending.target.target_id || !this.fileWriteAllowed()) {
      this.clearPendingUpload();
      this.files.noticeKey = 'files.permissionReadOnly';
      return;
    }
    this.pendingUpload = null;
    this.files.uploadConflictName = '';
    this.files.uploadConflictError = '';
    const epoch = ++this.transferEpoch;
    const directoryEpoch = this.directoryEpoch;
    const path = this.remotePath;
    this.remoteFileBusy = true;
    this.files.activeFileName = newName;
    this.files.activeDirection = 'upload';
    this.files.noticeKey = '';
    const onFd = (fd: number): boolean => {
      if (this.transferEpoch !== epoch || (fd >= 0 && (this.directoryEpoch !== directoryEpoch ||
        this.verifiedTarget(target.target_id) === null))) {
        return false;
      }
      this.transferFd = fd;
      return true;
    };
    let result: UploadResult = { outcome: 'failed', messageKey: 'files.transferFailed', conflictName: '', pending: null };
    try {
      result = await retryUploadDocument(pending, newName, onFd);
    } finally {
      if (epoch === this.transferEpoch) {
        this.transferFd = -1;
        this.remoteFileBusy = false;
        this.files.activeFileName = '';
        this.files.activeDirection = '';
      }
    }
    if (epoch !== this.transferEpoch || directoryEpoch !== this.directoryEpoch) {
      closePendingUpload(result.pending);
      return;
    }
    if (result.outcome === 'conflict' && result.pending !== null) {
      this.pendingUpload = result.pending;
      this.files.uploadConflictName = result.pending.originalName;
      this.files.uploadConflictDraft = result.pending.suggestedName;
      this.files.uploadConflictError = 'files.transferExists';
      return;
    }
    if (result.outcome === 'invalid' && result.pending !== null) {
      this.pendingUpload = result.pending;
      this.files.uploadConflictName = result.pending.originalName;
      this.files.uploadConflictError = 'files.transferInvalidFile';
      return;
    }
    closePendingUpload(result.pending);
    if (result.outcome === 'done') {
      await this.listRemoteDirectory(path);
    }
    if (epoch === this.transferEpoch && (directoryEpoch === this.directoryEpoch ||
      (result.outcome === 'done' && this.files.targetId === target.target_id && path === this.remotePath))) {
      this.files.noticeKey = result.messageKey;
    }
  }

  async downloadRemoteFile(file: RemoteEntry): Promise<void> {
    if (!file.isDirectory && this.fileReadAllowed()) {
      await this.transferDocument(file);
    }
  }

  async uploadRemoteFile(): Promise<void> {
    if (this.fileWriteAllowed()) {
      await this.transferDocument(null);
    }
  }

  private async transferDocument(file: RemoteEntry | null): Promise<void> {
    const target = this.verifiedTarget(this.files.targetId);
    const ctx = this.appContext;
    if (ctx === null || target === null || this.remoteListing || this.remoteFileBusy) {
      return;
    }
    this.clearPendingUpload();
    const epoch = ++this.transferEpoch;
    const directoryEpoch = this.directoryEpoch;
    const path = this.remotePath;
    this.remoteFileBusy = true;
    this.files.activeFileName = file !== null ? file.name : '';
    this.files.activeDirection = file !== null ? 'download' : 'upload';
    this.files.noticeKey = '';
    this.files.cleanupWarning = false;
    if (file !== null) {
      this.files.savedUri = '';
      this.files.savedName = '';
      this.files.savedFolder = '';
    }
    const onFd = (fd: number): boolean => {
      if (this.transferEpoch !== epoch || (fd >= 0 && (this.directoryEpoch !== directoryEpoch ||
        this.verifiedTarget(target.target_id) === null))) {
        return false;
      }
      this.transferFd = fd;
      return true;
    };
    let notice = 'files.transferFailed';
    let uploadOutcome: UploadResult | null = null;
    let downloadOutcome: DownloadResult | null = null;
    try {
      if (file === null) {
        uploadOutcome = await uploadDocument(ctx, target, path, onFd);
        notice = uploadOutcome.messageKey;
      } else {
        downloadOutcome = await downloadDocument(ctx, target, path, file, onFd);
        notice = downloadOutcome.cleanupWarning ? 'files.transferCleanupWarning' : downloadOutcome.messageKey;
      }
    } finally {
      if (epoch === this.transferEpoch) {
        this.transferFd = -1;
        this.remoteFileBusy = false;
        this.files.activeFileName = '';
        this.files.activeDirection = '';
      }
    }
    if (epoch !== this.transferEpoch || directoryEpoch !== this.directoryEpoch) {
      if (uploadOutcome !== null) {
        closePendingUpload(uploadOutcome.pending);
      }
      if (downloadOutcome !== null && downloadOutcome.cleanupWarning) {
        this.toast('files.transferCleanupWarning', true);
      }
      return;
    }
    if (uploadOutcome !== null && uploadOutcome.outcome === 'conflict' && uploadOutcome.pending !== null) {
      this.pendingUpload = uploadOutcome.pending;
      this.files.uploadConflictName = uploadOutcome.pending.originalName;
      this.files.uploadConflictDraft = uploadOutcome.pending.suggestedName;
      this.files.uploadConflictError = '';
      return;
    }
    if (uploadOutcome !== null) {
      closePendingUpload(uploadOutcome.pending);
    }
    if (downloadOutcome !== null) {
      this.files.cleanupWarning = downloadOutcome.cleanupWarning;
      if (downloadOutcome.outcome === 'done') {
        this.files.savedUri = downloadOutcome.savedUri;
        this.files.savedName = downloadOutcome.savedName;
        this.files.savedFolder = downloadOutcome.savedFolder;
      }
    }
    if (notice === 'files.uploadDone') {
      await this.listRemoteDirectory(path);
    }
    if (epoch === this.transferEpoch && (directoryEpoch === this.directoryEpoch ||
      (notice === 'files.uploadDone' && this.files.targetId === target.target_id && path === this.remotePath))) {
      this.files.noticeKey = notice;
    }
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
