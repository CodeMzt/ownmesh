// SPDX-License-Identifier: GPL-3.0-or-later
// Native bridge contract for the shared Go engine (packages/remote-go) and the
// sing-box VPN kernel. This file DEFINES the boundary; it does not link a library.
//
// Integration contract (docs/design/09 §2.2, §3.3, §3.5; ADR-0006):
//  - libownmeshremote.so is built from packages/remote-go with -buildmode=c-shared
//    and wrapped by a thin C++ NAPI shim exporting the `libownmeshremote.so` module
//    (see entry/src/main/cpp/types/libownmeshremote/Index.d.ts for the NAPI surface).
//  - C ABI: opaque handle + generation for session lifetimes; Go pointers never cross
//    the boundary; caller-owned buffers carry explicit length and free functions;
//    callbacks are registered once, run on engine threads, never under engine locks,
//    and are rejected after destroy; entry points are thread-safe and recover panics
//    into error codes; message/frame sizes are bounded; shutdown is idempotent.
//  - Low-frequency control uses versioned JSON envelopes; pointer/key hot paths use
//    compact binary layouts. File descriptors are borrowed, duplicated by the engine,
//    and always closed by the caller on success, failure, and cancellation.
//  - The sing-box kernel stays in the VPN extension process (OwnMeshVpnAbility); the
//    UI process never loads the kernel library. The UI talks to the extension only
//    through the snapshot/lock contract implemented by VpnController.
//
// Until the shim is built and packaged into entry/libs/<abi>/libownmeshremote.so, the
// NotLinkedNativeBridge below fails closed with code `native_not_linked`. No code path
// may treat a missing bridge as verification success.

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
  onState(state: string, detail: string): void;
  onClipboard(text: string): void;
}

export interface TrustBridge {
  // Verifies the Ed25519 signature of a complete signed bootstrap bundle under an
  // included active/retiring authority key and binds portal_origin/bootstrap_id/fingerprint.
  verifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): BridgeResult;
  // Verifies a signed inventory envelope against persisted trust state per 09 §2.3.
  verifyInventory(rawJson: string, trustStateJson: string, nowMs: number): BridgeResult;
  // P-256 HUKS signer for pairing challenges ("OwnMesh v1\n...").
  signPairingChallenge(message: string): BridgeResult;
}

export interface RemoteBridge {
  // requestJson: {target_id, transport, addresses, ssh_host_fingerprint, certificate,
  //               grant:{remote, files, clipboard}, state_dir, width, height}
  open(requestJson: string): BridgeResult;
  close(sessionId: string): void;
  setPixelFormatCanonical(sessionId: string): BridgeResult;
  offerEncodings(sessionId: string, encodings: number[]): BridgeResult;
  setRequestedCadence(sessionId: string, updatesPerSecond: number): BridgeResult;
  pointer(sessionId: string, buttons: number, x: number, y: number): BridgeResult;
  key(sessionId: string, keysym: number, down: boolean): BridgeResult;
  clipboardSend(sessionId: string, text: string): BridgeResult;
  clipboardReceive(sessionId: string): BridgeResult;
  selectDisplay(sessionId: string, displayIndex: number): BridgeResult;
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
  listRemote(requestJson: string): BridgeResult;
}

export interface NativeBridge {
  info(): EngineInfo;
  trust(): TrustBridge;
  remote(): RemoteBridge;
  files(): FilesBridge;
}

const NOT_LINKED_PAYLOAD: string = '';
const NOT_LINKED_CODE: string = 'native_not_linked';

export function bridgeFail(code: string): BridgeResult {
  return { ok: false, code: code, payload: NOT_LINKED_PAYLOAD };
}

class NotLinkedTrustBridge implements TrustBridge {
  verifyBundle(_rawJson: string, _expectedFingerprintHex: string, _nowMs: number): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  verifyInventory(_rawJson: string, _trustStateJson: string, _nowMs: number): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  signPairingChallenge(_message: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }
}

class NotLinkedRemoteBridge implements RemoteBridge {
  private sink: PostureFrameSink | null = null;

  open(_requestJson: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  close(_sessionId: string): void {
  }

  setPixelFormatCanonical(_sessionId: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  offerEncodings(_sessionId: string, _encodings: number[]): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  setRequestedCadence(_sessionId: string, _updatesPerSecond: number): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  pointer(_sessionId: string, _buttons: number, _x: number, _y: number): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  key(_sessionId: string, _keysym: number, _down: boolean): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  clipboardSend(_sessionId: string, _text: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  clipboardReceive(_sessionId: string): BridgeResult {
    return bridgeFail(NOT_LINKED_CODE);
  }

  selectDisplay(_sessionId: string, _displayIndex: number): BridgeResult {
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

  listRemote(_requestJson: string): BridgeResult {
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

// Single composition point. A later integration replaces this instance with the
// NAPI-backed implementation (import remote from 'libownmeshremote.so').
let activeBridge: NativeBridge = new NotLinkedNativeBridge();

export function getNativeBridge(): NativeBridge {
  return activeBridge;
}

export function setNativeBridge(bridge: NativeBridge): void {
  activeBridge = bridge;
}
