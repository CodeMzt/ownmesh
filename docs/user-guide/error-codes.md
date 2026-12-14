# Common error codes and what to do

English · [简体中文](../zh-CN/user-guide/error-codes.md)

OwnMesh errors carry a stable machine code. API errors use RFC 9457 problem details with
`type` = `urn:ownmesh:problem:<code>`, the same `<code>` in `code`, one fixed HTTP status per
code, and `Cache-Control: no-store`. Clients own the localized wording and only expose
non-sensitive detail. The full machine-readable list is
[`contracts/protocol/errors.json`](../../contracts/protocol/errors.json); onboarding client
codes are listed there under `client_codes`.

Never work around an error by disabling TLS validation, SPKI pinning, host-key pinning, the
bootstrap fingerprint check, or the host-agent policy guard. There is no "trust anyway" path.
When an error persists, collect the redacted diagnostics described in
[Privacy and diagnostics](privacy-and-diagnostics.md).

## Sign-in, sessions, and step-up

| Code | HTTP | Meaning | What to do |
|---|---|---|---|
| `invalid_credentials` | 401 | Wrong admin password or verification code on sign-in | Re-enter carefully; check the device clock if TOTP fails. Repeated failures are rate limited |
| `unauthenticated` | 401 | No valid session for this request | Sign in |
| `session_expired`, `session_invalid` | 401 | Session expired or no longer valid (revoked, password changed, restore reconciliation, server restart rules) | Return to sign-in. Only `session_invalid` ends the session globally; drafts and step-up dialogs are otherwise preserved |
| `invalid_request`, `validation_failed` | 400 / 422 | Malformed request or invalid field values | Correct the input; the client shows field-level detail |
| `rate_limited` | 429 | Login or step-up budget exhausted; or too many stream requests | Wait for the retry time shown; the UI disables submit until then |
| `fresh_login_required` | 403 | The action needs a Fresh session (password + verification code minted recently, default 300 s) | Complete the step-up dialog; the original action retries once with the preserved draft |
| `step_up_failed` | 403 | Wrong admin password or wrong/replayed verification code in step-up | Stay in the dialog and try again. It does not sign you out or discard the draft |
| `verifier_upgrade_failed` | 503 | The server could not atomically upgrade or write the password verifier (`admin.verifier`, legacy scrypt to Argon2id) | Retry; if it persists the operator must fix the auth-secrets volume ownership/mode/free space. Never fall back to a legacy verifier |
| `csrf_failed`, `origin_mismatch` | 403 | Missing/invalid CSRF token or unexpected `Origin` | Reload the admin origin and sign in again if needed; do not send requests from other origins |
| `source_not_enrolled` | 403 | The request source is not an active enrolled device (for example, password sign-in from a browser that is not on the overlay) | Use a device enrolled in the overlay with signed DNS rules |
| `untrusted_proxy` | 403 | The request reached the control plane through an untrusted path | Use the `admin.<domain>` origin through Caddy on the overlay; do not call loopback listeners directly |
| `permission_denied`, `action_not_allowed`, `forbidden` | 403 | Your account or the request is not allowed to do this | Check the action and device state; refresh the page. These are not Freshness errors |
| `session_expired` vs `fresh_login_required` | 401 vs 403 | Expired session vs valid session that is not Fresh | 401 means sign in; 403 Fresh means step up without losing your draft |

TOTP is required whenever the server has an `admin.totp` seed. A verification code is valid
for ±1 time step (30 s steps); a replayed code is rejected. If codes always fail, check NTP
on both the phone/computer and the server (skew above ~30 s breaks TOTP).

## Bootstrap and onboarding

| Code | Where | Meaning | What to do |
|---|---|---|---|
| `bootstrap_invalid` | Client (local or after fetch) and API | Locator or bundle failed validation: malformed/legacy locator, wrong parameter order or encoding, oversized input (> 8 KiB manual, > 512 bytes locator), schema/unknown field, bad origin or `subscription_url`, wrong `bootstrap_id`, expired, bad signature, or full fingerprint mismatch | Ask the operator for a fresh bundle. For a fingerprint mismatch, **do not continue**. Nothing was stored |
| `bootstrap_fetch_failed` | Client | Locator fetch failed: network, TLS, redirect, non-200, `429`, wrong content type, body over 8 KiB, or the uniform lookup 404 | Check connectivity and retry explicitly (re-confirm the fetch). For the uniform 404, ask the operator for a new bundle; there is no automatic retry loop |
| `bootstrap_consumed` | API (409) | The one-time bundle was already consumed by an earlier `/sub` request | "Bundle already used — ask the operator to issue a new bundle." Retrying fetch or import cannot recover it |
| `not_found` on lookup | API (404) | Uniform answer for unknown, expired, consumed, superseded, revoked, disabled, or erased bundles, and malformed/other bootstrap paths | The UI shows only the neutral "Bundle unavailable — it may have expired, been used, or been replaced. Ask the operator for a new bundle." No device-state oracle exists |
| `not_found` on `/sub` / `/usage` | API (404) | Unknown, revoked, or disabled token, or a mistyped URL | If the device is disabled, the operator enables it (then issues a reauth bundle) or uses Reset enrollment when enable returns the recovery error. Revoked is terminal |
| `bootstrap_required` | API (403) | A pending device's first profile request is missing `X-OwnMesh-Bootstrap` | Use the client's normal onboarding; do not call `/sub` manually |
| `device_state_invalid` | API (409) | The requested action does not match the device state (for example, enabling a disabled overlay device whose node/addresses are missing); may carry `recovery: "reset-enrollment"` | Follow the recovery: Reset enrollment (Fresh) → pending → Enroll → new bundle. Never Enroll a disabled device |
| `join_token_invalid` | API (403) | Egress join token wrong, expired, or already used | Issue a fresh one-time join token; see [self-hosting egress](../self-hosting/install-and-bootstrap.md) |
| `restore_quarantined` | API (503) | The restored server is in quarantine; mutations are blocked until the operator finishes reconciliation | Wait for the operator; the console banner explains it. Do not retry mutations in a loop |
| `maintenance_in_progress` | API (503) | A coordinated backup/maintenance freeze is active; reads, health, egress auth, host-policy, and ops stay up | "OwnMesh is briefly paused for maintenance. Try again in a moment." Retry after the freeze ends; drafts are preserved |
| `not_ready`, `unavailable`, `database_busy`, `database_full` | API (503) | Server still starting, dependency unavailable, SQLite writer busy/full | Retry with backoff; if persistent it is a server-side issue |
| `traffic_unavailable` | API (503) | No traffic sample data is available (`/usage`) | Traffic remains unavailable until samples are collected; gaps are not zero-filled |
| `name_taken`, `key_limit_reached`, `duplicate_key`, `challenge_used`, `conflict`, `idempotency_conflict`, `idempotency_in_progress`, `precondition_failed` | API (409 / 412) | Conflicts: duplicate name, trusted-key limit, reused pairing challenge, stale write, idempotency conflict | Refresh the view, keep the draft, and resolve the conflict; do not create a second device with the same identifier |

## Remote desktop, RFB, and the host policy lease

These codes come from the host-agent RFB guard, the client RFB engines, and the Rust bridge.
Violations close the relay and emit `rfb_violation` / `rfb_close` audit events; the desktop sees
a reason card with Retry / Back.

| Code | Meaning | What to do |
|---|---|---|
| `authentication_failed` | VncAuth challenge/response rejected by the host's VNC server | "That desktop password didn't work." Re-enter the desktop password; if it changed on the host, get the new one. A stored credential is cleared only after you confirm |
| `too_many_auth_attempts` | The VNC server reported too many authentication failures | Wait before retrying; repeated failures trip VNC server lockouts |
| `insecure_security_type` | The server offered only security type None (or omitted VncAuth) | The server is misconfigured or unsafe; enable VncAuth on the host's loopback VNC server. No insecure fallback exists |
| `unsupported_pixel_format` | A `SetPixelFormat` other than the exact canonical 20-byte format (32 bpp, depth 24, little-endian, true-colour, maxima 255, shifts 16/8/0, zero padding) | Use a current client and a compatible VNC server. This is a protocol baseline, not a user setting |
| `unsupported_encoding` | A client or server selected an encoding outside Raw, CopyRect, Hextile, Tight, DesktopSize, ExtendedDesktopSize, Fence, or the allowed extended-clipboard pseudo-encoding. Continuous Updates, ZRLE/TRLE, Tight JPEG/PNG, LastRect and unknown encodings are rejected | Do not enable Continuous Updates, lossy codecs, or ZRLE. Use the supported client and a compatible host; host logs record the exact code |
| `unsupported_message` / `protocol_error` | Malformed message, unsupported client message such as `SetColourMapEntries` or `EnableContinuousUpdates`, bad padding, oversized rectangles, or invalid Tight zlib data | Update the client; if a specific VNC server triggers it, report the server name/version with the audit code. The relay fails closed rather than mis-parsing |
| `policy_violation` | The grant forbids the message: keyboard/pointer in view-only, clipboard without control+clipboard, pointer outside the framebuffer, or a server cut-text/control that is not granted | Check the permission rule. Clipboards need Can control + clipboard sharing on; view-only sessions cannot send input |
| `policy_downgraded` | A permission revision removed or reduced the active channel's grant | The session closes by design; re-check Permissions and reconnect if still allowed |
| `lease_expired` | The host-policy lease reached its monotonic deadline (120 s default, 300 s max) without a successful refresh; all channels and relays close | Reconnect after the host is reachable again. The host must fetch a fresh nonce-bearing policy; see [troubleshooting](../troubleshooting/remote-desktop-and-files.md) |
| `clock_step_detected` | The host observed a wall-clock vs monotonic step while checking the lease | Fix NTP on the host; on clocks that are not suspend-inclusive the agent may require a fresh lease before more I/O |
| `key_resurrected` / `key_not_eligible` / `no_pinned_signature` / `signature_verification_failed` / `duplicate_kid` | Host-policy or ticket verification failures: a retired/tombstoned key was re-announced, a pinned key is outside its validity window, no valid pinned signature, a pinned-kid signature failed, or duplicate signer IDs | Host connectivity is not the cause; inspect the host-agent audit log and clock. The agent fails closed. If pin state is corrupt or keys are wrong, re-enroll the host; never edit pins by hand |

### Host-agent channel and capability errors

| Code or condition | Meaning | What to do |
|---|---|---|
| Channel denied (`channel_denied`, `exec_denied`, `forwarding_denied`, `sftp_denied`) | A client asked for `direct-tcpip`, `shell`, arbitrary exec, X11/agent forwarding, remote forwarding, SFTP write operations, hidden/internal names, or a capability the grant lacks | Use only the supported client actions. The host allows only `sftp` (read-only), `ownmesh-transfer`, `ownmesh-rfb`, and fixed exec commands, each gated by its grant |
| `path_invalid` | Path outside the managed root, absolute/traversal, hidden name (`.ssh`), internal temp/trash name, symlink/reparse point, reserved Windows name, or invalid segment | Pick a normal relative path inside the managed files root |
| `destination_exists` | Upload/rename/copy target already exists | Choose Rename, Skip, or Cancel. The host never overwrites |
| `directory_copy_unsupported` / `directory_not_empty` | Folder copy is not supported in 1.x; deleting a non-empty directory is refused | Copy files individually; empty the directory first or use Trash |
| `transfer_not_found`, `unauthorized_binding`, `replay_rejected`, `invalid_state` | Transfer id unknown to this principal, wrong device/root binding, a replayed commit/abort, or an operation on a closed record | Start a new transfer from the file list; do not reuse old transfer identifiers |
| `offset_mismatch`, `frame_sequence_error`, `size_exceeded`, `source_changed`, `digest_mismatch`, `chunk_size_unsupported` | Upload stream mismatch, source changed during transfer, host readback hash mismatch, or wrong chunk size | Restart the transfer. The host leaves the destination untouched on failure and removes its temp |
| `no_space`, `io_error` | Host disk full or I/O error | Free space on the host or check host storage; retry |
| `clipboard_unavailable` | The host has no clipboard helper configured, or the desktop session cannot provide the clipboard | Ask the operator to configure the host clipboard helper; clipboard sharing on the host is not enabled by default |
| `rotate_failed` | Desktop password rotation failed (no rotator helper configured or the helper rejected) | Use the host-managed password rotation procedure; the helper binary is not bundled with the agent yet |

## Transfer expiry and lease expiry: different clocks

- **Host policy lease:** short-lived authorization for remote desktop and files, default 120 s
  (maximum 300 s), refreshed by the host every 15 s (maximum 30 s). It is measured with a
  suspend-inclusive monotonic clock from the start of the fetch, never extended by wall-clock
  time, late responses, or failed refreshes. On expiry the host closes all SSH sessions,
  channels, and relays; new authentications fail until a fresh verified lease exists. After a
  host-agent restart, no SSH is accepted until a fresh nonce-bearing lease is verified with the
  persisted pins.
- **Host transfer record:** an unfinished upload's host-side record/temp expires after
  `transfer_ttl` (default 24 h, wall clock). An expired or missing record makes the client show
  "Transfer session expired — Restart"; it is not a lease problem and cannot be resumed.
- **Signed inventory / subscription profile:** inventory documents refresh on a TTL (15 min per
  subject), subscriptions on `profiles.refresh_interval` (default 1 h, 15 min–24 h). Stale
  inventory disables launch actions with a reason; it never silently falls back to old grants.

See [troubleshooting](../troubleshooting/README.md) for step-by-step diagnosis per symptom.
