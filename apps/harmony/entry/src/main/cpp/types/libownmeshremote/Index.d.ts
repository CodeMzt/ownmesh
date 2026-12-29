// SPDX-License-Identifier: GPL-3.0-or-later
// NAPI surface contract for libownmeshremote.so (packages/remote-go C ABI wrapped by
// a thin C++ NAPI shim). This file documents the integration boundary; the library
// is NOT built or linked in the default HAP. See entry/src/main/cpp/README.md.
//
// Result convention: every string-returning call resolves to a JSON envelope
//   {"ok":true,"code":"ok","payload":"<string or JSON>"}
// or {"ok":false,"code":"<stable code>","payload":""} and never throws across the
// NAPI boundary; panics are recovered into {"ok":false,"code":"panic"}.
// Control calls run on napi_async_work and resolve a Promise<string>; engine
// callbacks arrive through napi_threadsafe_function. Surface handles are
// synchronous integers; frame pixels never cross the JS heap.
//
// 8.5b pull model: frames are pulled by the native presenter (mesh_poll_frame /
// mesh_copy_frame) into an XComponent surface. The old push-style frame callback
// is intentionally not declared or implemented in 8.5b (onState is the only
// active callback; onClipboard is reserved and never invoked by 8.5b operations).

export interface NativeEnvelope {
  ok: boolean;
  code: string;
  payload: string;
}

export function engineInfo(): string;
// Optional: only exported in OWNMESH_HUKS / verifier builds; return values match
// libownmeshremote-verifier (returns null on any mismatch/error).
export const engineVersion: (() => string | null) | undefined;
export const trustVerifyBundleSync:
  ((rawJson: string, expectedFingerprintHex: string, nowMs: number) => string | null) | undefined;

// Trust (packages/remote-go/internal/trust): Ed25519 signature verification over the
// canonical signed bundle, s/b/f binding, signer eligibility, inventory rollback and
// key-state transitions. Never returns ok:true without a verified signature.
// trustVerifyInventory calls mesh_verify_inventory when built with OWNMESH_HUKS
// and resolves the Go-serialized {"ok":bool,"code":"...","payload":"<json>"} envelope
// (otherwise resolves {"ok":false,"code":"unsupported","payload":""}).
// trustSignPairingChallenge has no C ABI export yet and resolves unsupported.
export function trustVerifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): Promise<string>;
export function trustVerifyInventory(rawJson: string, trustStateJson: string, nowMs: number): Promise<string>;
export function trustSignPairingChallenge(message: string): Promise<string>;

// Remote desktop (internal/ssh + internal/rfb): host-agent channel `ownmesh-rfb`
// only, canonical SetPixelFormat, allowlisted SetEncodings, request-paced cadence.
// Frames arrive as RGBA8888 [R,G,B,A] with alpha 255 and are presented natively;
// 8.5b uses the pull model described above and never pushes a JS pixel buffer.
// requestJson for remoteOpen is the rfb.open params object:
//   {target_id, host, port, transport, ssh_host_fingerprint, remote_grant,
//    clipboard, requested_fps, desktop_password?}
// remoteOpen sends unified `open` then `rfb.open`. When built with OWNMESH_HUKS,
// transport only permits "ssh" (or omitted/""); any other transport resolves unsupported.
// A missing/empty password keeps
// the engine session pending and resolves code `password_required` with payload
// {"sessionId":"<handle>","width":0,"height":0,"title":""};
// remoteSubmitPassword finishes rfb.open with desktop_password (remember ignored).
// remoteSetPixelFormatCanonical/remoteOfferEncodings are local assertions only;
// the Go handshake emits the actual wire bytes.
// remoteSetRequestedCadence forwards rfb.quality ({"requested_fps":15|30|60})
// to the engine. remotePointer, remoteKey, remoteClipboardSend, and
// remoteSelectDisplay (sends canonical {"index":displayIndex}) return Go's
// result JSON object as payload. remoteClipboardReceive (rfb.clipboard.fetch)
// extracts result.text directly as payload.
export function remoteOpen(requestJson: string): Promise<string>;
export function remoteClose(sessionId: string): Promise<string>;
export function remoteSetPixelFormatCanonical(sessionId: string): Promise<string>;
export function remoteOfferEncodings(sessionId: string, encodings: number[]): Promise<string>;
export function remoteSetRequestedCadence(sessionId: string, updatesPerSecond: number): Promise<string>;
export function remotePointer(sessionId: string, buttons: number, dx: number, dy: number): Promise<string>;
export function remoteKey(sessionId: string, keysym: number, down: boolean): Promise<string>;
export function remoteClipboardSend(sessionId: string, text: string): Promise<string>;
export function remoteClipboardReceive(sessionId: string): Promise<string>;
export function remoteSelectDisplay(sessionId: string, displayIndex: number): Promise<string>;
// Pin and authenticate the SSH transport before reading a locally saved password.
export function remotePreparePassword(sessionId: string): Promise<string>;
export function remoteSubmitPassword(sessionId: string, password: string, remember: boolean): Promise<string>;

// Engine callbacks are invoked on the ArkTS event loop through a thread-safe
// function: onState(sessionId, state, detailJson) where state is the engine event
// name (first_frame/frame/error/closed). onClipboard is reserved.
export function registerCallbacks(
  onState: (sessionId: string, state: string, detailJson: string) => void,
  onClipboard: (sessionId: string, text: string) => void
): void;

// Native presenter over the pull model (XComponent). attachSurface binds a
// surface id to a session and returns a positive presenter handle, or -1/-2.
// surfaceStatus returns 0 before the first presented frame, the presented
// sequence (>0) afterwards, or a negative error code. remoteFrameStats returns
// a JSON envelope with sequence/size/status. Only the emulator fixture
// includes crc32 and center pixel diagnostics.
export function attachSurface(sessionId: string, surfaceId: string, width: number, height: number): number;
export function surfaceStatus(handle: number): number;
export function detachSurface(handle: number): number;
export function remoteFrameStats(sessionId: string): string;

// The old individual transfer controls remain unsupported.
// The page owns one directory handle (filesOpenDirectory payload) until remoteClose.
// With OWNMESH_HUKS each filesListRemote call reads the requested path afresh
// asynchronously and resolves {"ok":true,"code":"ok","payload":"<result JSON>"} or
// {"ok":false,"code":"<stable code>","payload":""} (otherwise resolves unsupported).
// requestJson (strict canonical JSON, unknown keys rejected):
//   {"target_id":string,"host"?:string,"port"?:0|22380,"ssh_host_fingerprint"?:string,"path"?:string}
// payload JSON on ok:true:
//   {"path":string,"entries":[{"name":string,"kind":string,"is_directory":boolean,"size":number,"mtime":number}]}
export function filesBeginUpload(requestJson: string): Promise<string>;
export function filesResumeUpload(requestJson: string): Promise<string>;
export function filesCommitUpload(transferId: string): Promise<string>;
export function filesAbortUpload(transferId: string): Promise<string>;
export function filesTransferStatus(transferId: string): Promise<string>;
export function filesOpenDirectory(): Promise<string>;
export function filesListRemote(sessionId: string, requestJson: string): Promise<string>;

// One-shot transfers (OWNMESH_HUKS only). Use the same connection fields as
// filesListRemote. Upload adds dest_rel_dir ("" for root) and dest_name.
// Download adds path, relative to the remote root.
// Keep fd open and exclusively reserved until the Promise settles, then close
// it in finally. Native code duplicates it synchronously and shares its seek
// position. Upload requires a readable regular file. Download requires an
// empty read/write regular file for SHA-256 readback. Failed downloads attempt
// to truncate partial content. The payload on success is JSON containing
// {transfer_id:string,size:number,sha256:string}.
export function filesUpload(requestJson: string, fd: number): Promise<string>;
export function filesDownload(requestJson: string, fd: number): Promise<string>;
// Requests cancellation between RPCs, before finalization. True means accepted.
// Await the original Promise for the terminal result (code "cancelled" on cancel).
export function filesCancelTransfer(fd: number): boolean;
