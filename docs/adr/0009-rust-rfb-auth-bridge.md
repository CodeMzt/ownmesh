# ADR-0009 · Rust terminates RFB authentication; pinned narrow-patched noVNC reaches a loopback WebSocket bridge and never sees credentials

Status: Accepted (2026-12) · Required for 1.0

## Context

The legacy desktop flow derived the VncAuth credential in WebView JavaScript and returned
it over Tauri IPC. That exposes the desktop password/credential to renderer code, logs, or
IPC inspection, and makes noVNC dependent on authentication state. The threat model (04
§4.7, D-08) requires the WebView to receive neither the passphrase nor the 8-byte VNC
credential. noVNC requires a WebSocket carrying RFB, which must coexist with the Tauri CSP
and the loopback-only network boundary. The desktop in-process SSH transport reaches the
managed host-agent `ownmesh-rfb` subsystem directly; raw VNC on `127.0.0.1:5900` is never
exposed to clients and the host agent enforces the signed policy on the relay.

Stock upstream noVNC (v1.7.0 and v1.6.0) is incompatible with the frozen least-privilege
RFB contract: its `SetPixelFormat` emits RGB shifts 0/8/16 instead of the canonical
16/8/0, and its `SetEncodings` offers encodings and pseudo-encodings the guard forbids,
including Continuous Updates (-313), and it can enable Continuous Updates when a server
advertises it. Forwarding those offers and rejecting them breaks a normal first frame, so
the desktop owns the exact noVNC integration instead of weakening the guard.

## Decision

- **Pinned upstream with a first-party narrow patch (G3-05):** the desktop packages a
  pinned upstream noVNC release (exact version and source integrity in
  `contracts/version.json`; currently upstream v1.7.0) under
  `apps/desktop/third_party/novnc/` with MPL-2.0 license/notices, the patch file(s), a
  deterministic build script, and patched source available in the repository and release
  source bundle. The packaged desktop app MUST use only this patched noVNC build;
  unmodified upstream noVNC is never shipped. The patch is narrow and owned by OwnMesh (no
  fork of unrelated behavior), touches only RFB pixel-format/color handling, encoding
  offers, Continuous Updates suppression, and request pacing, and is re-validated against
  the pinned tag by tests that fetch/checkout the tagged upstream, apply/compare the patch
  deterministically, and rebuild the packaged bundle.
- **Patch scope (minimal, G3-05):**
  1. `SetPixelFormat` emits the exact canonical format allowed by the guard: type 0, exact
     20 bytes with zero padding, 32 bits-per-pixel, depth 24, little-endian (big-endian
     flag 0), true-colour 1, red/green/blue maxima 255, **red shift 16, green 8, blue 0**,
     alpha ignored/zero. Color decoding/conversion is adjusted to match (red and blue
     must not be swapped) and verified against a test pattern and real TightVNC/TigerVNC
     servers.
  2. `SetEncodings` offers only guard-allowed encodings/pseudo-encodings: Raw (0), CopyRect
     (1), Hextile (5), Tight (7) with Tight filter types 0–4 only, DesktopSize (-223),
     ExtendedDesktopSize (-308), Fence (-312), and the text/clipboard extension only when
     clipboard is granted for the session. It MUST NOT offer Continuous Updates (-313),
     Tight JPEG/PNG subencodings, QualityLevel/CompressLevel, ZRLE/TRLE, or any other
     unknown encoding; unsupported server offers are ignored or closed per protocol.
  3. Never send `EnableContinuousUpdates`; never request or enable Continuous Updates even
     if the server advertises it. Updates remain request-based via incremental
     `FramebufferUpdateRequest`; Smooth/Balanced/Low bandwidth pace requests at 60/30/15
     per second, and achieved FPS is reported separately, never guaranteed.
  4. Preserve VncAuth handling in Rust: the trusted core terminates VncAuth before handing
     the authenticated stream to the bridge/noVNC; no passphrase, derived credential, or
     auth message crosses IPC or is given to noVNC, and noVNC connects with `None`
     security over the loopback WebSocket only after `SecurityResult == 0`.
- The Rust trusted core owns the native password prompt, passphrase handling (zeroized
  memory), PBKDF2 derivation, OS vault access, RFB 3.8/VncAuth (type 2) handshake with the
  real server, and policy enforcement. It opens the host-agent `ownmesh-rfb` subsystem over
  the in-process `russh` transport to the host's overlay `:22380` after verifying the
  signed target certificate (`revision`/`certificate_id`) and `ssh_host_fingerprint`; it
  uses no system OpenSSH, no temporary key files, and no generic forwarding.
- **Fixed client pixel format and lossless scope:** the desktop patched noVNC client
  (through the Rust bridge) and mobile native decoders always request the canonical RFB
  format above, sending `SetPixelFormat` (type 0, exact length 20, zero padding) with 32
  bits-per-pixel, depth 24, little-endian (big-endian flag 0), true-colour 1, red/green/blue
  max 255, shifts 16/8/0, alpha ignored/zero, before `SetEncodings` and the first
  `FramebufferUpdateRequest`; any other pixel format is rejected/closed. This is a fixed
  protocol baseline, not a user quality control: 1.x remains lossless-only, offers only
  the allowlisted encodings above, and the Auto/Smooth/Balanced/Low bandwidth presets only
  pace incremental update requests and pointer coalescing (no Continuous Updates, no
  resolution/encoding-quality controls).
- After `SecurityResult == 0`, Rust exposes an ephemeral, loopback-only
  (`127.0.0.1:<ephemeral port>`), per-session **WebSocket** RFB bridge with `None` security
  to the packaged patched noVNC. The bridge:
  - binds only `127.0.0.1` on an ephemeral port and requires a random single-use 256-bit
    token with a 30 s redemption window, accepted by noVNC as a URL query parameter,
    consumed atomically and compared in constant time; the token is never logged and is
    redacted from logs, errors, crash reports, and diagnostics;
  - validates `Host` (`127.0.0.1:<port>`) strictly and `Origin` against the exact compiled
    Tauri app-origin allowlist for the target WebView (never `*`, no CORS relaxation) and
    rejects missing or foreign headers;
  - accepts exactly one client and closes immediately on client disconnect, WebView
    navigation, policy change, grant/revocation, target-certificate replacement,
    authorization-lease expiry, or session end;
  - enforces the existing RFB policy in both directions (framing, encoding allowlist,
    bounds, update budget/cadence). 1.x never negotiates, requests, or enables Continuous
    Updates; presets pace incremental `FramebufferUpdateRequest` messages; the host-agent
    RFB policy guard independently enforces view/control/clipboard for the authenticated
    SSH principal and current signed policy lease. The guard stays strict for every client
    (desktop patched noVNC and mobile native decoders): it permits and validates
    `SetPixelFormat` (0) for view and control with exact length 20, zero padding, and only
    the fixed canonical format above; `SetEncodings` offers must be only the allowlisted
    encodings/pseudo-encodings above; its message allowlist also covers
    `FramebufferUpdateRequest`, `Fence`, and gated `KeyEvent`/`PointerEvent`/
    `ClientCutText`; `EnableContinuousUpdates` and any unsupported or malformed message,
    pixel format, or encoding offer are rejected/closed with audit.
- The production CSP allows only loopback WebSocket for network connections:
  `connect-src 'self' ipc: http://ipc.localhost ws://127.0.0.1:*` (no other network
  origins). The WebView receives only the ephemeral bridge URL and its single-use token,
  never the passphrase, the 8-byte VNC credential, or any value from which the credential
  can be recovered; the bridge token is not valid for any remote service. Tauri commands
  and events MUST NOT return credentials — there are no credentials over IPC. Tests assert
  the IPC schema has no credential read-back, logs contain neither credentials nor bridge
  tokens, and zeroization runs after derivation/handshake.
- This is a hard 1.0/M3 deliverable (see `14-delivery-roadmap.md`); it is not an optional
  future optimization.

## Consequences

- noVNC connects with `None` security over the loopback WebSocket (VncAuth is already
  terminated in Rust and never reaches noVNC); the bridge is validated with
  credential-capture assertions and against the host-agent policy guard. Only the pinned
  patched build is packaged; upstream unmodified noVNC is never shipped.
- The narrow patch is third-party code under MPL-2.0: its license/notices, patch file,
  build script, and patched source are shipped with the desktop package/release source
  bundle and listed in `THIRD_PARTY_NOTICES.md`; updating the pinned upstream requires
  rebasing the patch and rerunning the deterministic patch check and RFB traces.
- Release Tauri WebViews on both Windows (WebView2) and Linux (WebKitGTK) are tested with
  the production CSP: **the actual packaged patched noVNC through the Rust loopback
  WebSocket bridge and the real host-agent guard against real TightVNC and TigerVNC
  servers**, asserting exact `SetPixelFormat` bytes (shifts 16/8/0), exact `SetEncodings`
  list (Raw/CopyRect/Hextile/Tight filters 0–4, DesktopSize -223, ExtendedDesktopSize
  -308, Fence -312, text extension only when clipboard is granted), absence of any
  Continuous Updates offer/`EnableContinuousUpdates`, a colored first frame with correct
  red/green/blue, request pacing under each quality preset (60/30/15), clipboard gating,
  wrong-origin/wrong-Host handshakes, wrong/expired/replayed token, second client,
  navigation away, and bridge closure on policy change/revocation/lease expiry; the token
  and VNC credentials must be absent from IPC read-backs, logs, and diagnostics. Mobile
  native decoders compile the same allowed encodings/format with cross-language tests.
  The RFB golden vectors include the complete handshake → `SetPixelFormat` →
  `SetEncodings` → first-frame trace from the pinned patched noVNC against real servers
  plus hostile-message/non-canonical-pixel-format tests against both the Rust client and
  the host-agent guard. Missing runner evidence is BLOCKED, not a waiver
  (`12-quality-testing-release.md`).
- Desktop password entry stays native (Tauri/Rust), consistent with mobile native prompts.
- `03-network-tunnels-traffic.md` §6.7, `04-security-trust-model.md` §4.7,
  `06-design-system.md` §8.9, `07-ux-and-interaction.md` §3.6, and
  `08-web-and-desktop-architecture.md` §9.3/§9.4/§9.5 describe the protocol, quality
  labels, and implementation boundary.
