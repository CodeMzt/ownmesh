// SPDX-License-Identifier: GPL-3.0-or-later
// NAPI surface contract for libownmeshremote.so (packages/remote-go C ABI wrapped by
// a thin C++ NAPI shim). This file documents the integration boundary; the library
// is NOT built or linked in this build. See entry/src/main/cpp/README.md.
//
// Result convention: every string-returning call returns a JSON envelope
//   {"ok":true,"code":"ok","payload":"<string or JSON>"}
// or {"ok":false,"code":"<stable code>","payload":""} and never throws across the
// NAPI boundary; panics are recovered into {"ok":false,"code":"panic"}.
// Sessions are opaque handles with a generation; stale session ids fail with
// `session_not_found`. Callbacks run on engine threads, never under engine locks,
// and are dropped after remoteClose / engine shutdown.

export interface NativeEnvelope {
  ok: boolean;
  code: string;
  payload: string;
}

export function engineInfo(): string;

// Trust (packages/remote-go/internal/trust): Ed25519 signature verification over the
// canonical signed bundle, s/b/f binding, signer eligibility, inventory rollback and
// key-state transitions. Never returns ok:true without a verified signature.
export function trustVerifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): string;
export function trustVerifyInventory(rawJson: string, trustStateJson: string, nowMs: number): string;
export function trustSignPairingChallenge(message: string): string;

// Remote desktop (internal/ssh + internal/rfb): host-agent channel `ownmesh-rfb`
// only, canonical SetPixelFormat, allowlisted SetEncodings, request-paced cadence.
// Frames arrive through onFrame as 32-bpp little-endian RGBX in the canonical format.
export function remoteOpen(requestJson: string): string;
export function remoteClose(sessionId: string): void;
export function remoteSetPixelFormatCanonical(sessionId: string): string;
export function remoteOfferEncodings(sessionId: string, encodings: number[]): string;
export function remoteSetRequestedCadence(sessionId: string, updatesPerSecond: number): string;
export function remotePointer(sessionId: string, buttons: number, x: number, y: number): string;
export function remoteKey(sessionId: string, keysym: number, down: boolean): string;
export function remoteClipboardSend(sessionId: string, text: string): string;
export function remoteClipboardReceive(sessionId: string): string;
export function remoteSelectDisplay(sessionId: string, displayIndex: number): string;
export function remoteSubmitPassword(sessionId: string, password: string, remember: boolean): string;

export function registerCallbacks(
  onFrame: (sessionId: string, width: number, height: number, sequence: number, buffer: ArrayBuffer) => void,
  onState: (sessionId: string, state: string, detailJson: string) => void,
  onClipboard: (sessionId: string, text: string) => void
): void;

// Files (internal/files): host-owned ownmesh-transfer begin/resume/write/commit/abort/status.
// The host allocates the opaque transfer id; callers never supply host temp paths.
// File descriptors are borrowed, duplicated by the engine, and closed by the caller.
export function filesBeginUpload(requestJson: string): string;
export function filesResumeUpload(requestJson: string): string;
export function filesCommitUpload(transferId: string): string;
export function filesAbortUpload(transferId: string): string;
export function filesTransferStatus(transferId: string): string;
export function filesListRemote(requestJson: string): string;
