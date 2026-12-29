// SPDX-License-Identifier: GPL-3.0-or-later
// Native bridge contract for the shared Go engine (packages/remote-go) and the
// sing-box VPN kernel. This file DEFINES the boundary; the default build does
// not link a native library and keeps NotLinkedNativeBridge installed.
//
// Integration contract (docs/design/09 §2.2, §3.3, §3.5; ADR-0006):
//  - libownmeshremote.so is built from packages/remote-go with -buildmode=c-shared
//    and wrapped by a thin C++ NAPI shim exporting the `libownmeshremote.so` module
//    (see entry/src/main/cpp/types/libownmeshremote/Index.d.ts for the NAPI surface).
//  - 8.5b uses the Go pull model (mesh_poll_frame / mesh_copy_frame): a native
//    presenter copies RGBA8888 rows into the XComponent surface. No push-style
//    ArrayBuffer frame callback exists.
//  - Control calls are asynchronous (napi_async_work) and engine events arrive
//    through a thread-safe function; callbacks only signal UI state.
//  - The sing-box kernel stays in the VPN extension process (OwnMeshVpnAbility); the
//    UI process never loads the kernel library. The UI talks to the extension only
//    through the snapshot/lock contract implemented by VpnController.
//
// Until a NAPI-backed module is explicitly installed (isolated fixture builds do
// this through an injected provider), NotLinkedNativeBridge fails closed with
// code `native_not_linked`. No code path may treat a missing bridge as success.

import { parseJsonObject, jsonBool, jsonStr } from './Json';

export interface BridgeResult {
  ok: boolean;
  code: string;
  payload: string;
}

export interface EngineInfo {
  linked: boolean;
  engineVersion: string;
  protocolVersion: string;
  detail: string;
}

export interface PostureFrameSink {
  onFrame(width: number, height: number, sequence: number): void;
  onState(sessionId: string, state: string, detail: string): void;
  onClipboard(text: string): void;
}

export interface TrustBridge {
  // Verifies the Ed25519 signature of a complete signed bootstrap bundle under an
  // included active/retiring authority key and binds portal_origin/bootstrap_id/fingerprint.
  verifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): Promise<BridgeResult>;
  // Verifies a signed inventory envelope against persisted trust state per 09 §2.3.
  verifyInventory(rawJson: string, trustStateJson: string, nowMs: number): Promise<BridgeResult>;
  // P-256 HUKS signer for pairing challenges ("OwnMesh v1\n...").
  signPairingChallenge(message: string): Promise<BridgeResult>;
}

export interface RemoteBridge {
  // requestJson: rfb.open params object:
  //   {target_id, host, port, transport, ssh_host_fingerprint, remote_grant,
  //    clipboard, requested_fps, desktop_password?}
  // The NAPI layer sends unified `open` then `rfb.open`.
  open(requestJson: string): Promise<BridgeResult>;
  close(sessionId: string): void;
  preparePassword(sessionId: string): Promise<BridgeResult>;
  submitPassword(sessionId: string, password: string, remember: boolean): Promise<BridgeResult>;
  setPixelFormatCanonical(sessionId: string): Promise<BridgeResult>;
  offerEncodings(sessionId: string, encodings: number[]): Promise<BridgeResult>;
  // Forwards rfb.quality ({"requested_fps":15|30|60}) to the Go engine.
  setRequestedCadence(sessionId: string, updatesPerSecond: number): Promise<BridgeResult>;
  // Returns Go's result JSON object as payload.
  pointer(sessionId: string, buttons: number, x: number, y: number): Promise<BridgeResult>;
  key(sessionId: string, keysym: number, down: boolean): Promise<BridgeResult>;
  clipboardSend(sessionId: string, text: string): Promise<BridgeResult>;
  // Fetches remote clipboard text (rfb.clipboard.fetch); payload is result.text.
  clipboardReceive(sessionId: string): Promise<BridgeResult>;
  // Sends canonical {"index":displayIndex} for rfb.display; payload is Go's result JSON.
  selectDisplay(sessionId: string, displayIndex: number): Promise<BridgeResult>;
  attachSurface(sessionId: string, surfaceId: string, width: number, height: number): number;
  surfaceStatus(handle: number): number;
  detachSurface(handle: number): number;
  frameStats(sessionId: string): BridgeResult;
  registerSink(sink: PostureFrameSink): void;
}

export interface FilesBridge {
  // Host-owned ownmesh-transfer: begin/resume/write/commit/abort/status.
  // The client never supplies temp paths or transfer ids; the host allocates them.
  beginUpload(requestJson: string): BridgeResult;
  resumeUpload(requestJson: string): BridgeResult;
  commitUpload(transferId: string): BridgeResult;
  abortUpload(transferId: string): BridgeResult;
  transferStatus(transferId: string): BridgeResult;
  // Read-only SFTP directory listing via files.list (async napi_async_work).
  openDirectory(): Promise<string>;
  closeDirectory(sessionId: string): void;
  listRemote(sessionId: string, requestJson: string): Promise<BridgeResult>;
  downloadToFd(requestJson: string, fd: number): Promise<BridgeResult>;
  uploadFromFd(requestJson: string, fd: number): Promise<BridgeResult>;
  cancelTransfer(fd: number): boolean;
}

export interface NativeBridge {
  info(): EngineInfo;
  trust(): TrustBridge;
  remote(): RemoteBridge;
  files(): FilesBridge;
}

// Raw NAPI module contract. The real module is imported only in an isolated
// native build provider (which calls setNativeBridge(new NapiNativeBridge(...)));
// the default build never imports libownmeshremote.so.
export interface OwnMeshNativeModule {
  engineInfo(): string;
  trustVerifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): Promise<string>;
  trustVerifyInventory(rawJson: string, trustStateJson: string, nowMs: number): Promise<string>;
  trustSignPairingChallenge(message: string): Promise<string>;
  remoteOpen(requestJson: string): Promise<string>;
  remoteClose(sessionId: string): Promise<string>;
  remoteSetPixelFormatCanonical(sessionId: string): Promise<string>;
  remoteOfferEncodings(sessionId: string, encodings: number[]): Promise<string>;
  remoteSetRequestedCadence(sessionId: string, updatesPerSecond: number): Promise<string>;
  remotePointer(sessionId: string, buttons: number, x: number, y: number): Promise<string>;
  remoteKey(sessionId: string, keysym: number, down: boolean): Promise<string>;
  remoteClipboardSend(sessionId: string, text: string): Promise<string>;
  remoteClipboardReceive(sessionId: string): Promise<string>;
  remoteSelectDisplay(sessionId: string, displayIndex: number): Promise<string>;
  remotePreparePassword(sessionId: string): Promise<string>;
  remoteSubmitPassword(sessionId: string, password: string, remember: boolean): Promise<string>;
  registerCallbacks(onState: (sessionId: string, state: string, detailJson: string) => void,
    onClipboard: (sessionId: string, text: string) => void): void;
  attachSurface(sessionId: string, surfaceId: string, width: number, height: number): number;
  surfaceStatus(handle: number): number;
  detachSurface(handle: number): number;
  remoteFrameStats(sessionId: string): string;
  filesBeginUpload(requestJson: string): Promise<string>;
  filesResumeUpload(requestJson: string): Promise<string>;
  filesCommitUpload(transferId: string): Promise<string>;
  filesAbortUpload(transferId: string): Promise<string>;
  filesTransferStatus(transferId: string): Promise<string>;
  filesOpenDirectory(): Promise<string>;
  filesListRemote(sessionId: string, requestJson: string): Promise<string>;
  filesDownload(requestJson: string, fd: number): Promise<string>;
  filesUpload(requestJson: string, fd: number): Promise<string>;
  filesCancelTransfer(fd: number): boolean;
}

const NOT_LINKED_PAYLOAD: string = '';
const NOT_LINKED_CODE: string = 'native_not_linked';

export function bridgeFail(code: string): BridgeResult {
  return { ok: false, code: code, payload: NOT_LINKED_PAYLOAD };
}

export function parseBridgeEnvelope(raw: string): BridgeResult {
  const obj = parseJsonObject(raw);
  if (obj === null) {
    return { ok: false, code: 'invalid_response', payload: '' };
  }
  const ok = jsonBool(obj, 'ok', false);
  const code = jsonStr(obj, 'code', ok ? 'ok' : 'internal_error');
  const payload = jsonStr(obj, 'payload', '');
  if (ok && code.length === 0) {
    return { ok: true, code: 'ok', payload: payload };
  }
  return { ok: ok, code: code, payload: payload };
}

class NotLinkedTrustBridge implements TrustBridge {
  async verifyBundle(_rawJson: string, _expectedFingerprintHex: string, _nowMs: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async verifyInventory(_rawJson: string, _trustStateJson: string, _nowMs: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async signPairingChallenge(_message: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }
}

class NotLinkedRemoteBridge implements RemoteBridge {
  private sink: PostureFrameSink | null = null;

  async open(_requestJson: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  close(_sessionId: string): void {
  }

  async preparePassword(_sessionId: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async submitPassword(_sessionId: string, _password: string, _remember: boolean): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async setPixelFormatCanonical(_sessionId: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async offerEncodings(_sessionId: string, _encodings: number[]): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async setRequestedCadence(_sessionId: string, _updatesPerSecond: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async pointer(_sessionId: string, _buttons: number, _x: number, _y: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async key(_sessionId: string, _keysym: number, _down: boolean): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async clipboardSend(_sessionId: string, _text: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async clipboardReceive(_sessionId: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async selectDisplay(_sessionId: string, _displayIndex: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  attachSurface(_sessionId: string, _surfaceId: string, _width: number, _height: number): number {
    return -1;
  }

  surfaceStatus(_handle: number): number {
    return -1;
  }

  detachSurface(_handle: number): number {
    return -1;
  }

  frameStats(_sessionId: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  registerSink(sink: PostureFrameSink): void {
    this.sink = sink;
  }

  hasSink(): boolean {
    return this.sink !== null;
  }
}

class NotLinkedFilesBridge implements FilesBridge {
  beginUpload(_requestJson: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  resumeUpload(_requestJson: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  commitUpload(_transferId: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  abortUpload(_transferId: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  transferStatus(_transferId: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async downloadToFd(_requestJson: string, _fd: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  async uploadFromFd(_requestJson: string, _fd: number): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }

  cancelTransfer(_fd: number): boolean {
    return false;
  }

  async openDirectory(): Promise<string> {
    return '';
  }

  closeDirectory(_sessionId: string): void {
  }

  async listRemote(_sessionId: string, _requestJson: string): Promise<BridgeResult> {
    return bridgeFail(NOT_LINKED_CODE);
  }
}

export class NotLinkedNativeBridge implements NativeBridge {
  private trustBridge: TrustBridge = new NotLinkedTrustBridge();
  private remoteBridge: RemoteBridge = new NotLinkedRemoteBridge();
  private filesBridge: FilesBridge = new NotLinkedFilesBridge();

  info(): EngineInfo {
    return {
      linked: false,
      engineVersion: '',
      protocolVersion: '',
      detail: 'libownmeshremote.so (packages/remote-go NAPI shim) is not linked in this build',
    };
  }

  trust(): TrustBridge {
    return this.trustBridge;
  }

  remote(): RemoteBridge {
    return this.remoteBridge;
  }

  files(): FilesBridge {
    return this.filesBridge;
  }
}

class NapiFilesBridge implements FilesBridge {
  private module: OwnMeshNativeModule;

  constructor(module: OwnMeshNativeModule) {
    this.module = module;
  }

  beginUpload(_requestJson: string): BridgeResult {
    return bridgeFail('unsupported');
  }

  resumeUpload(_requestJson: string): BridgeResult {
    return bridgeFail('unsupported');
  }

  commitUpload(_transferId: string): BridgeResult {
    return bridgeFail('unsupported');
  }

  abortUpload(_transferId: string): BridgeResult {
    return bridgeFail('unsupported');
  }

  transferStatus(_transferId: string): BridgeResult {
    return bridgeFail('unsupported');
  }

  async downloadToFd(requestJson: string, fd: number): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await this.module.filesDownload(requestJson, fd));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }

  async uploadFromFd(requestJson: string, fd: number): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await this.module.filesUpload(requestJson, fd));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }

  cancelTransfer(fd: number): boolean {
    try {
      return this.module.filesCancelTransfer(fd);
    } catch (e) {
      return false;
    }
  }

  async openDirectory(): Promise<string> {
    try {
      const res = parseBridgeEnvelope(await this.module.filesOpenDirectory());
      return res.ok && res.code === 'ok' ? res.payload : '';
    } catch (e) {
      return '';
    }
  }

  closeDirectory(sessionId: string): void {
    this.module.remoteClose(sessionId);
  }

  async listRemote(sessionId: string, requestJson: string): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await this.module.filesListRemote(sessionId, requestJson));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }
}

class NapiTrustBridge implements TrustBridge {
  private module: OwnMeshNativeModule;

  constructor(module: OwnMeshNativeModule) {
    this.module = module;
  }

  async verifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await this.module.trustVerifyBundle(rawJson, expectedFingerprintHex, nowMs));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }

  async verifyInventory(rawJson: string, trustStateJson: string, nowMs: number): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await this.module.trustVerifyInventory(rawJson, trustStateJson, nowMs));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }

  async signPairingChallenge(message: string): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await this.module.trustSignPairingChallenge(message));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }
}

class NapiRemoteBridge implements RemoteBridge {
  private module: OwnMeshNativeModule;
  private sink: PostureFrameSink | null = null;
  private callbacksRegistered: boolean = false;

  constructor(module: OwnMeshNativeModule) {
    this.module = module;
  }

  private async finish(promise: Promise<string>): Promise<BridgeResult> {
    try {
      return parseBridgeEnvelope(await promise);
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }

  async open(requestJson: string): Promise<BridgeResult> {
    this.ensureCallbacks();
    return this.finish(this.module.remoteOpen(requestJson));
  }

  close(sessionId: string): void {
    if (sessionId.length > 0) {
      this.module.remoteClose(sessionId);
    }
  }

  async preparePassword(sessionId: string): Promise<BridgeResult> {
    return this.finish(this.module.remotePreparePassword(sessionId));
  }

  async submitPassword(sessionId: string, password: string, remember: boolean): Promise<BridgeResult> {
    this.ensureCallbacks();
    return this.finish(this.module.remoteSubmitPassword(sessionId, password, remember));
  }

  async setPixelFormatCanonical(sessionId: string): Promise<BridgeResult> {
    return this.finish(this.module.remoteSetPixelFormatCanonical(sessionId));
  }

  async offerEncodings(sessionId: string, encodings: number[]): Promise<BridgeResult> {
    return this.finish(this.module.remoteOfferEncodings(sessionId, encodings));
  }

  async setRequestedCadence(sessionId: string, updatesPerSecond: number): Promise<BridgeResult> {
    return this.finish(this.module.remoteSetRequestedCadence(sessionId, updatesPerSecond));
  }

  async pointer(sessionId: string, buttons: number, x: number, y: number): Promise<BridgeResult> {
    return this.finish(this.module.remotePointer(sessionId, buttons, x, y));
  }

  async key(sessionId: string, keysym: number, down: boolean): Promise<BridgeResult> {
    return this.finish(this.module.remoteKey(sessionId, keysym, down));
  }

  async clipboardSend(sessionId: string, text: string): Promise<BridgeResult> {
    return this.finish(this.module.remoteClipboardSend(sessionId, text));
  }

  async clipboardReceive(sessionId: string): Promise<BridgeResult> {
    return this.finish(this.module.remoteClipboardReceive(sessionId));
  }

  async selectDisplay(sessionId: string, displayIndex: number): Promise<BridgeResult> {
    return this.finish(this.module.remoteSelectDisplay(sessionId, displayIndex));
  }

  attachSurface(sessionId: string, surfaceId: string, width: number, height: number): number {
    try {
      return this.module.attachSurface(sessionId, surfaceId, width, height);
    } catch (e) {
      return -2;
    }
  }

  surfaceStatus(handle: number): number {
    try {
      return this.module.surfaceStatus(handle);
    } catch (e) {
      return -2;
    }
  }

  detachSurface(handle: number): number {
    try {
      return this.module.detachSurface(handle);
    } catch (e) {
      return -1;
    }
  }

  frameStats(sessionId: string): BridgeResult {
    try {
      return parseBridgeEnvelope(this.module.remoteFrameStats(sessionId));
    } catch (e) {
      return bridgeFail('native_call_failed');
    }
  }

  registerSink(sink: PostureFrameSink): void {
    this.sink = sink;
    this.ensureCallbacks();
  }

  private ensureCallbacks(): void {
    if (this.callbacksRegistered) {
      return;
    }
    this.callbacksRegistered = true;
    this.module.registerCallbacks(
      (sessionId: string, state: string, detailJson: string): void => {
        if (this.sink !== null) {
          this.sink.onState(sessionId, state, detailJson);
        }
      },
      (_sessionId: string, text: string): void => {
        if (this.sink !== null) {
          this.sink.onClipboard(text);
        }
      }
    );
  }
}

// NAPI-backed implementation. Constructed only by an isolated native build
// provider after importing the module; the repository default keeps the
// NotLinked bridge and never imports libownmeshremote.so.
export class NapiNativeBridge implements NativeBridge {
  private module: OwnMeshNativeModule;
  private trustBridge: TrustBridge;
  private remoteBridge: RemoteBridge;
  private filesBridge: FilesBridge;

  constructor(module: OwnMeshNativeModule) {
    this.module = module;
    this.trustBridge = new NapiTrustBridge(module);
    this.remoteBridge = new NapiRemoteBridge(module);
    this.filesBridge = new NapiFilesBridge(module);
  }

  info(): EngineInfo {
    let raw: string = '';
    try {
      raw = this.module.engineInfo();
    } catch (e) {
      raw = '';
    }
    const envelope = parseBridgeEnvelope(raw);
    if (!envelope.ok) {
      return {
        linked: false,
        engineVersion: '',
        protocolVersion: '',
        detail: envelope.code,
      };
    }
    const payload = parseJsonObject(envelope.payload);
    const linked = jsonBool(payload, 'linked', false);
    return {
      linked: linked,
      engineVersion: jsonStr(payload, 'engineVersion', ''),
      protocolVersion: jsonStr(payload, 'protocolVersion', ''),
      detail: jsonStr(payload, 'detail', ''),
    };
  }

  trust(): TrustBridge {
    return this.trustBridge;
  }

  remote(): RemoteBridge {
    return this.remoteBridge;
  }

  files(): FilesBridge {
    return this.filesBridge;
  }
}

// Single composition point. The default stays not linked; an isolated native
// build provider installs NapiNativeBridge via setNativeBridge().
let activeBridge: NativeBridge = new NotLinkedNativeBridge();

export function getNativeBridge(): NativeBridge {
  return activeBridge;
}

export function setNativeBridge(bridge: NativeBridge): void {
  activeBridge = bridge;
}
