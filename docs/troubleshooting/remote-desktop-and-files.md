# Remote desktop and file workspace troubleshooting

English · [简体中文](../zh-CN/troubleshooting/remote-desktop-and-files.md)

Covers remote desktop connection/policy errors, RFB pixel/encoding/clipboard failures, lease
expiry, file workspace browsing/upload/download, resume, and `needs_reselect`. Design
references: [design 07 §3.6–§3.7](../design/07-ux-and-interaction.md),
[design 03 §6–§7](../design/03-network-tunnels-traffic.md),
[design 10 §5.4, §5.6](../design/10-deployment-and-operations.md),
[`contracts/protocol/transfer-framing.md`](../../contracts/protocol/transfer-framing.md); acceptance
IDs UX-07, UX-08, UX-13, G2-11, G2-12.

> **Current status.** The host agent's RFB guard, transfer subsystem, SFTP, and file operations
> are implemented and tested against in-process fake VNC backends on Windows. A Tauri 2 desktop
> shell and tests exist under `apps/desktop/src-tauri`, but real TightVNC/TigerVNC E2E, Tauri
> packaging, mobile native engines, and Rust transfer/file-op payloads are not done. Many
> client-side symptoms below describe the designed behaviour and are reproduced today only at
> the host-agent/protocol test level.

## Connect is disabled or fails before the session opens

**Likely causes**

- No grant: the signed inventory has remote = Disabled for this source → target, the source
  or target is not active, or the target has no active `targets` row (not a managed host).
- Target offline or stale, or the client's inventory is stale (stale data disables launch
  actions with a reason).
- Missing/stale target certificate, a certificate revision not strictly newer than the last
  accepted, or revoked certificate; `certificate_id` is never used for ordering.
- SSH host key mismatch before authentication (`HostKeyMismatch`) — pinning is strict, no TOFU
  or known_hosts fallback.
- Host agent not running, no valid host-policy lease (wrong `internal_origin`, DNS/overlay
  unreachable, clock skew, corrupt pin state), or raw VNC not listening on loopback.
- Requesting a desktop on the Web console: remote desktop is desktop/mobile only; web deep
  links show an explanatory page.

**Safe diagnosis**

1. In the console check Permissions (remote = View only or Can control), device status, and
   Managed host enrollment (`enroll-target`, certificate revision).
2. On the host: confirm the host-agent process is running, the overlay address listens on
   `:22380`, raw VNC is loopback/agent-only, and the agent has a fresh policy lease (see
   [server and maintenance](server-and-maintenance.md)).
3. Client diagnostics show sanitized error codes; captured host-agent audit events
   (`auth_failure`, `channel_denied`, `policy_fetch_failed`, `lease_expired`) help correlate.
4. Never test by opening raw VNC from the network or starting a shell/direct-tcpip channel; those
   are rejected by design.

**Fix**

- Grant permissions (Fresh) and wait for inventory/policy refresh; restart the host agent if it
  has no lease; re-enroll the target when its host key changed or its certificate is invalid.
  References: UX-07, UX-14, `services/host-agent` `internal/agent` and `internal/policy` tests,
  [design 04 §5–§6](../design/04-security-trust-model.md).

## Desktop password (VncAuth) fails

**Likely causes**

- Wrong desktop password; the host VNC password changed; the saved credential was stored for a
  different binding (device, account, host key, client key) or the host key rotated.
- The VNC server offered only "None" security or omitted VncAuth (the guard closes with
  `insecure_security_type`); this is a server misconfiguration, not a client issue.
- Too many attempts (`too_many_auth_attempts`) from repeated failures.

**Safe diagnosis and fix**

- The client shows "That desktop password didn't work" inline and keeps the form; re-enter the
  password from the host. A stored credential is cleared only after you confirm. Check the
  host's loopback VNC server is configured for VncAuth and that the agent's `vnc_backend`
  points to it. Password-rotation helper binaries are not bundled with the agent yet;
  `ownmesh-rotate-v1` returns `rotate_failed` until a helper is configured.
- Never put VNC on the LAN/overlay or switch the server to security type None to "test".
  References: UX-07, `apps/desktop/README.md` (`ownmesh-rfb`), `packages/remote-go` RFB tests.

## RFB errors: `unsupported_pixel_format`, `unsupported_encoding`, `unsupported_message`, `protocol_error`

These are fail-closed protocol-guard decisions. Both the client and the host agent enforce the
same baseline:

- **Pixel format:** the client must send exactly one canonical 20-byte `SetPixelFormat`
  (32 bpp, depth 24, little-endian, true-colour, maxima 255, shifts 16/8/0, zero padding). Any
  other format closes the relay with `unsupported_pixel_format`. This is a protocol baseline,
  not a user quality setting; resolution/depth/encoding-quality controls are post-1.0.
- **Encodings:** allowed are Raw (0), CopyRect (1), Hextile (5), Tight (7), DesktopSize (−223),
  ExtendedDesktopSize (−308), Fence (−312), and the extended-clipboard pseudo-encoding
  `0xC0A1E5CE` only with remote = Can control and clipboard sharing on. Continuous Updates
  (−313), ZRLE/TRLE, Tight JPEG/PNG, LastRect, SetColourMapEntries, EnableContinuousUpdates, and
  unknown messages are rejected (`unsupported_encoding` / `unsupported_message`). Tight filters
  3–4 are rejected as unsupported; the host agent's Tight parser requires each rectangle's
  zlib stream to inflate to the exact expected size (servers using persistent cross-rectangle
  zlib or unusual gradient layouts are closed with `protocol_error`).
- **Malformed input:** bad padding, rectangle count > 4096, out-of-bounds rectangles, > 64 MiB
  per update, dimensions outside 1–8192 or > 9,000,000 pixels, desktop name > 4096, fence > 64
  bytes, or invalid VncAuth/version negotiation (`insecure_security_type`, `protocol_error`,
  `unsupported_message`).

**Safe diagnosis**

- Record the exact code from the client reason card and the host-agent `rfb_violation` /
  `rfb_close` audit events (principal, channel, remote mode, revision, code, reason). Compare the
  client and host-agent versions.
- Verify the host's VNC server: it must be RFB 3.8 with VncAuth, support Raw/Hextile/Tight, and
  not require Continuous Updates or ZRLE/JPEG/PNG. Check the host agent is the current build
  (the guard is authoritative; client changes cannot widen it).

**Fix**

- Use the supported client and a compatible VNC server; update both to current builds. Do not
  patch the client to send a different pixel format or extra encodings, and do not weaken the
  host guard. If a specific server triggers `protocol_error` on Tight, switching the server to
  Hextile/Raw or a compatible encoding set is the supported workaround. References: UX-07,
  G2-12, `services/host-agent` `internal/rfb` tests, `apps/desktop/third_party/novnc` tests.

## View-only cannot control, or clipboard is denied

- **View-only:** the grant is View only. Taking control is explicit and is refused unless the
  grant is Can control; the host guard rejects `KeyEvent`/`PointerEvent` with `policy_violation`
  and closes on downgrade (`policy_downgraded`). Fix: change Permissions to Can control (Fresh)
  and reconnect/refresh.
- **Clipboard:** requires remote = Can control **and** clipboard sharing on. Both the client
  bridge and the host guard enforce it; a `ClientCutText`/`ServerCutText` without those grants
  is `policy_violation`. Text must be valid UTF-8, no NUL, ≤ 64 KiB; over-limit or invalid text
  is rejected inline, never truncated. Clipboard is never read in the background or in
  view-only.
- **`clipboard_unavailable`:** the host has no OS clipboard helper configured; the default host
  helper is unavailable by design/configuration. Fix the operator side by configuring
  `clipboard_helper`; do not expect text transfer without it. Clipboard contents and
  credentials are never logged. References: UX-07, `services/host-agent` `internal/execops` and
  `internal/rfb`, `apps/desktop` `ownmesh-rfb` bridge tests.

## Session drops, "Continue control", or lease expiry

**Likely causes**

- Host-policy lease expiry: default 120 s, maximum 300 s, polled every 15 s (max 30 s); the
  deadline is measured with a suspend-inclusive monotonic clock from fetch start, never extended
  by wall-clock steps, delayed responses, or failed refreshes. On expiry, clock read errors, or
  a backwards monotonic clock, the host closes all channels and relays (`lease_expired`) even
  with an open session.
- Host cannot fetch/verify policy: `internal.<domain>` unreachable (overlay/DNS/Caddy internal
  vhost), host clock skew beyond the 5-minute tolerance, pinned key outside its validity window,
  tombstoned key re-announced (`key_resurrected`), corrupt/missing state, or control-plane
  unreachable.
- Permission revision changed and removed/downgraded your grant (`policy_downgraded`); target
  revoked/disabled.
- Network switch or transport drop: the client tries one foreground reconnect, re-fetches
  inventory, opens a fresh channel + lease, and pauses input until **Continue control**. If the
  grant changed or the lease expired, the session ends with an explanation.
- After a host-agent restart there is no SSH authentication until a fresh nonce-bearing lease
  is verified against the persisted pins (grants/peers/leases are memory-only).

**Safe diagnosis**

1. Client: note whether the session ended with a policy/lease reason vs a transport drop;
   check whether reconnect shows "Continue control". Use Copy diagnostics.
2. Host: inspect agent logs for `lease_expired`, `policy_fetch_failed`,
   `policy_verification_failed`, `clock_step_detected`, `policy_revision_changed`; verify DNS
   resolution of `internal.<domain>`, overlay connectivity, NTP, and `policy-keys.json` with
   `meshctl host-agent verify-pins <path>` (exit 3 on structural problems).
3. Operator: confirm the control plane serves `/internal/v1/host-policy` only on the internal
   vhost to an active target source address, issues nonce-bearing leases with a fresh nonce,
   and does not reuse nonces (`409` on reuse). Note the current M0.5 control plane has no real
   Caddy/Compose runtime verified.

**Fix**

- Restore host overlay/DNS/NTP and control-plane availability; reconnect and confirm control.
  Lease expiry closing sessions is correct behaviour — do not attempt to extend or bypass it.
- If pin state is corrupt or keys are invalid, re-enroll the host; never force fallback to
  stale installation pins or edit pins. References: UX-07, G2-04, G2-12, `services/host-agent`
  `internal/policy` tests, [design 04 §5–§6](../design/04-security-trust-model.md).

## File workspace is read-only / browsing fails

- **Read-only or disabled:** File access is Disabled/Read only, the target is not a managed
  host, or the session/grant is missing. Writes, uploads, rename, copy, trash, and restore
  require Read and write. "Choose a folder" is required for the local pane; the app never
  assumes home-directory access.
- **`path_invalid`:** path outside the managed root, absolute/traversal, hidden names
  (leading dot, `.ssh`), internal temp/trash names (`.ownmesh-part-*`, `.ownmesh-trash*`),
  symlinks/reparse points, Windows reserved names, trailing dots/spaces, control characters,
  backslashes/colons, segments > 240 bytes or paths > 2048 bytes. Fix: use a normal relative
  path inside the managed files root.
- **`directory_copy_unsupported` / `directory_not_empty`:** 1.x does not copy folders
  recursively; deleting non-empty directories is refused. Copy files individually; empty the
  directory or use Trash.
- **Hidden entries missing from listings:** by policy; listings omit hidden/internal/symlink/
  non-regular entries.
- Current-tree caveat: desktop/mobile native file clients are not wired end-to-end; use the
  host-agent tests to validate server behaviour. Operators should verify `files_root` exists
  and the agent account can read it (created if missing at startup), and that the agent's
  policy lease is fresh.

References: UX-08, UX-13, `services/host-agent` `internal/sftp`, `internal/execops`,
`internal/transfer` tests, `packages/remote-go` `internal/files`, `internal/transfer` tests.

## Upload or download fails; host transfer expired

| Error / state | Meaning | Fix |
|---|---|---|
| `destination_exists` | Target already exists; the host never overwrites | Choose Rename, Skip, or Cancel; if the destination appears before commit, commit fails without overwriting and the conflict prompt returns |
| "Transfer session expired — Restart" | Host transfer record/temp expired (`transfer_ttl`, default 24 h, wall clock) or is missing, or the destination/size/mtime no longer matches | Restart from zero; this is not resumable. Cancel removes the item |
| "This transfer can't be resumed" | A mismatched or malicious host response (wrong principal/device/root/temp, bad offset/hash); fails closed with no oracle and no identifiers revealed | Cancel and retry; report a repeating host |
| `transfer_not_found` / `unauthorized_binding` | Transfer id unknown to this principal (another principal's id also returns `transfer_not_found`), or same principal with different device/root | Start a new transfer; never reuse transfer ids from another device/profile |
| `offset_mismatch`, `frame_sequence_error`, `size_exceeded`, `source_changed`, `digest_mismatch` | Upload stream mismatch, source file changed, host SHA-256 readback mismatch, or protocol violation | Restart the transfer; the host leaves the destination untouched and removes its temp |
| `no_space`, `io_error` | Host disk full or I/O error | Free space/check host storage and retry; the item shows Failed with Retry |
| `replay_rejected`, `invalid_state` | Replayed commit/abort on a closed record or operation on an expired/closed record | Start a new transfer |
| Cancel on an item with bytes > 0 | Confirmation required; sends `abort(transfer_id)` so the host removes its temp | Confirm to cancel; abort prevents any later rename |
| Download fails verification | Client staging verification failed; local staging is removed through the encrypted locator | Retry; check free local disk |

**Current-tree caveat:** the desktop Rust crates implement the SSH channel allowlist but not
the transfer/file-op payloads; mobile native engines are unlinked. Host-side behaviour is
covered by `services/host-agent` `internal/transfer` and `internal/execops` tests (Windows) and
the transfer client/manager by `packages/remote-go` `internal/transfer` tests. Real end-to-end
clients are an M0.5/M3–M5 item ([milestones](../development/milestones-and-evidence.md)).

## Item shows `needs_reselect`

**When it happens:** after restart or permission loss the local root cannot be resolved or its
URI/folder permission is missing; the folder/file was moved; the journal locator cannot be
decrypted; or the journal record expired (7-day cleanup). The client asks you to **Reselect**
(choose the folder/file again) or Cancel, and never displays encrypted journal paths or host
temp names.

**What happens after selection**

- Resume proceeds only if the recomputed binding hash, source size/mtime, and committed prefix
  digest match and the host accepts the same-principal `status`/`resume` binding and
  destination. A wrong folder/file selection restarts from zero with a notice — never a silent
  wrong-file append. Cancelling keeps the item paused in `needs_reselect`; removing it discards
  the journal.
- Encrypted paths from journal metadata are never shown before you select the root. Corrupt
  journal entries are quarantined; orphan local staging is cleaned only via journal locators
  (never by scanning arbitrary folders); an unresolvable locator produces a non-blocking
  "some partial files could not be cleaned automatically" notice.

**Safe diagnosis:** check that the originally selected local folder still exists and the app
still holds the platform picker grant/URI permission; re-select the exact same folder and file.
Do not edit journal JSON or copy staged files into the destination manually. References: UX-08,
UX-13, `packages/remote-go` `internal/files` tests, `apps/desktop` `ownmesh-journal` tests,
[design 07 §3.7](../design/07-ux-and-interaction.md).

## Queue, rate limit, and background behaviour

- Only one active upload and one active download run at a time; FIFO depth 32. The rate-limit
  selector (Unlimited / 256 KiB/s / 1 MiB/s / 4 MiB/s / 10 MiB/s) throttles payload streaming
  only; verification readback is not throttled. A failed item does not block queue controls.
- Active remote mutations are disabled while a transfer runs; local browsing stays usable.
- On Android/HarmonyOS, leaving the app pauses after the current chunk ("Transfer paused while
  away" with Resume); desktop continues while the session is open.
- Network loss pauses active items; resume requires a re-established session, re-verified
  grant, and the host accepting the same-principal binding. An expired host transfer switches
  to the Restart prompt.
- "Verifying…" reflects host-side SHA-256 readback and atomic no-replace commit; percent never
  jumps backward. "Resumed from {N}%" appears once after a successful resume. References:
  UX-08, UX-13, [design 03 §7](../design/03-network-tunnels-traffic.md).
