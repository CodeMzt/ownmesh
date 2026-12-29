# OwnMesh host agent (`services/host-agent`)

Shared Go host agent for managed Windows/Linux computers. It embeds a `golang.org/x/crypto/ssh` server on the host's
overlay address, verifies signed host-policy leases under persisted
pre-existing key pins, and exposes only allowlisted channels:

- `sftp` — path-confined, read-only SFTP v3 subsystem
- `ownmesh-transfer` — host-owned upload/temp/commit framed RPC
- `ownmesh-rfb` — RFB 3.8 relay with the strict host-side policy guard
- fixed exec commands `ownmesh-fileop-v1`, `ownmesh-clipboard-v1`,
  `ownmesh-rotate-v1`

No shell, arbitrary exec, password/keyboard-interactive auth, agent/X11
forwarding, remote/Unix forwarding, or generic `direct-tcpip` exists.

## Start with the downloaded host package

See the [Windows and Linux installation guide / 安装指南](INSTALL.md).
The host package includes this guide as `README.md`.

## Build, run, test

To produce both unsigned amd64 packages, run
`python services/host-agent/tools/package_host.py --out <directory>` from the
repository root with Go and Python installed. Add `--platform windows` or
`--platform linux` for just one. The output includes `SHA256SUMS`. The packages
exclude configuration, state, credentials and VNC software.

```powershell
cd services\host-agent
$env:GOTOOLCHAIN='local'                      # keep the pinned Go 1.24.5 toolchain
go test ./... -timeout 300s
go build -o host-agent.exe ./cmd/host-agent
$env:GOOS='linux'; go build ./...; Remove-Item Env:GOOS
```

Dependencies are pinned for Go 1.24 compatibility (`go.mod`):
`golang.org/x/crypto v0.39.0`, `golang.org/x/sys v0.34.0`,
`github.com/pkg/sftp v1.13.9` (tests only; the SFTP server is implemented in
this module).

CLI flags:

- `-config <host-agent.json>` — required
- `-check-config` — validate the configuration and exit
- `-clipboard` — use the clipboard helper beside the executable. An explicit
  `clipboard_helper` path in an existing config takes precedence.
- `-print-fingerprint` — load/create the host key, print
  `host_key_fingerprint_sha256=<64 hex of SHA-256(SSH wire public key blob)>`
  and the OpenSSH-style `SHA256:<base64>` fingerprint, then exit.
  Use the additional `ssh_host_fingerprint` line for control-plane enrollment.
  Its standard base64 digest includes the required trailing padding.

On startup the agent generates its Ed25519 host key if missing (OpenSSH PEM,
file `0600`, directory `0700`), loads or initializes `policy-keys.json`,
starts listening and requests its first host-policy lease. Access stays
closed until the lease is verified. `SIGINT`/`SIGTERM` triggers a clean shutdown.

## Configuration (`host-agent.example.json`)

The configuration is a single JSON object decoded strictly (unknown fields,
duplicate keys, floats, and trailing data are rejected). Relative paths are
resolved against the directory containing the config file. Durations use Go
syntax (`15s`, `3m`, `8h`).

| Field | Default | Meaning |
|---|---|---|
| `listen` | required | SSH listen address, e.g. overlay `100.64.0.1:22380` |
| `host_key_path` | required | Ed25519 host key file (generated on first run) |
| `state_dir` | required | Agent state directory (`0700`); holds `transfers/` |
| `policy_keys_file` | Linux `/var/lib/ownmesh/host-agent/policy-keys.json`; Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` | persisted pin state override |
| `internal_origin` | required | control-plane origin; `https` required except loopback `http` or explicit `allow_insecure_internal_origin` (tests only) |
| `internal_address` | system DNS | Optional control node IP from the console. Only the HTTPS policy connection dials this address. The port, TLS name and Host come from `internal_origin`. |
| `target_id`, `target_name` | required | immutable target id/name that the signed policy must match |
| `vnc_backend` | required | `tcp://host:port` or `unix:///abs/path` local VNC backend |
| `files_root` | required | managed account root (absolute after resolution; created if missing) |
| `files_account` | `target_id` | account label stored in transfer records |
| `audit_file` | stderr | JSON-lines audit sink (created `0600`) |
| `initial_pins.host_policy_keys[]` | required for first boot | `{kid,purpose,public_key,not_before,not_after}` installation pins |
| `initial_pins.password_ticket_keys[]` | optional | initial password-ticket pins |
| `poll_interval` | `15s` | policy poll interval, must be `> 0` and `<= 30s` |
| `max_policy_ttl` | `120s` | maximum accepted signed duration, `<= 300s` |
| `wall_skew` | `5m` | wall-clock tolerance for `issued_at` future / payload expiry |
| `max_connections` | `8` | concurrent SSH connections |
| `handshake_timeout` | Omitted | Allow 10 seconds for SSH key exchange and service negotiation, then up to 10 seconds for authentication. An explicit value caps both phases combined. |
| `idle_timeout` | `3m` | SSH read idle deadline after handshake |
| `max_session_duration` | `8h` | maximum SSH connection lifetime |
| `max_transfer_bytes` | `64 GiB` | maximum upload/copy size |
| `transfer_ttl` | `24h` | upload record/temp expiry (wall clock) |
| `max_active_transfers` | `2` | open uploads per principal |
| `max_clipboard_bytes` | `65536` | clipboard text/payload limit |
| `max_sftp_read_bytes` | `1048576` | maximum SFTP READ length (capped at 128 KiB wire) |
| `max_policy_body_bytes` | `1048576` | policy response body cap |
| `policy_http_timeout` | `15s` | HTTP fetch timeout |
| `clipboard_helper` | empty | fixed helper path for `ownmesh-clipboard-v1` (optional) |
| `rotate_helper` | empty | fixed helper path for `ownmesh-rotate-v1` (optional) |
| `allow_insecure_internal_origin` | `false` | permit non-loopback `http://` origin (testing only) |

The example file contains random placeholder public keys; replace them with
the real pinned keys from enrollment. The fixed contract vector keys
(`hp_k0`/`pt_k0`, seeds `0x20…`/`0x30…`) are used **only in tests**.

### Persisted pin state (`policy-keys.json`)

- Contents: `schema_version` (`1`), `host_policy_keys[]` /
  `password_ticket_keys[]` (`kid`, `purpose`, `public_key`, `not_before`,
  `not_after`, `status` = `pinned|retired`, `tombstone`), and
  `last_policy_revision` (display only). No secret keys, grants, peers, or
  lease deadlines are ever persisted.
- Writes use temp file + fsync + atomic replace + directory fsync where
  supported, mode `0600`, parent directory created `0700` on POSIX. On Windows
  the state directory and temp files get a protected DACL restricted to
  SYSTEM, Administrators, and the current process user; the directory owner is
  checked on an open handle, reparse points/final-path substitutions are
  rejected, and replacement uses `MoveFileEx` with REPLACE_EXISTING and
  WRITE_THROUGH. **Trust boundary:** the state root and every existing ancestor
  (for example `%ProgramData%\OwnMesh`) must be writable only by SYSTEM and
  Administrators; the agent validates the final directory but cannot protect an
  untrusted ancestor. Host-managed workspace files (such as recycle-bin
  metadata) use the separate workspace writer, which inherits the workspace
  ACL semantics and allows ancestor reparse points for OneDrive/junction
  redirected profiles.
- Initialization: initial pins are used only on genuine first boot (no state
  file **and** no `policy-keys.initialized` marker in the same directory) and
  are persisted immediately. A missing state file after initialization fails
  closed and never falls back to installation pins; a corrupt state file fails
  closed. `last_policy_revision` starts at `0`.
- Key bindings are immutable per `kid` (purpose/material/validity); keys that
  disappear from the verified announcement arrays are retained as permanent
  tombstones; re-announcing a tombstoned/retired kid fails the whole payload
  (`key_resurrected`).

## Policy fetching, verification, and monotonic lease

`policy.Manager` performs `GET <internal_origin>/internal/v1/host-policy?nonce=<32 lowercase hex>`
with a fresh CSPRNG nonce per fetch. HTTP client, wall clock, monotonic clock,
nonce generator, and audit logger are injectable.

The host package uses a direct client restricted to this origin, with no proxy
or redirects. The console requests `resolve_internal=1` to include the control
node address from the bootstrap DNS rules when available. Legacy exports and
`meshctl host-agent init-config` rely on system resolution of the internal name.
Update the agent before using a new config because older agents reject unknown fields.

Verification (`policy.VerifyHostPolicy`):

1. Strict envelope JSON `{payload:<object>, signatures:[{kid,signature}]}`;
   unknown fields, duplicate JSON keys, floats, trailing data fail closed.
2. Signatures: canonical unpadded base64url of 64 bytes; `kid` matches
   `^[a-z0-9_-]{1,32}$`; duplicate `kid` fails (`duplicate_kid`) even for
   unknown witnesses.
3. Signing input is `ASCII("OwnMesh host policy v1\n") || canonicalJSON(payload)`
   where canonical JSON follows the repository profile (sorted keys, minimal
   escapes, integers only).
4. Each signature is checked only against the **pre-existing persisted** pin
   set (state loaded before this payload is applied). Unknown/unpinned kids are
   ignored witnesses. A known pinned kid with a non-verifying signature fails
   (`signature_verification_failed`). Pinned keys must be `pinned` (not
   tombstoned) and inside their `[not_before, not_after]` window at wall-clock
   verification time (`key_not_eligible`). At least one valid pinned signature
   is required (`no_pinned_signature`). Hosts do not classify active vs.
   previous keys.
5. Payload: `v=1`, exact `target_id`/`target`, constant-time nonce match,
   canonical UTC RFC3339 timestamps, `0 < expires_at-issued_at <= max_policy_ttl <= 300s`,
   `issued_at <= now+skew`, `now <= expires_at+skew`, monotonic
   `policy_revision`, unique peers with valid ids/names/IP addresses, grants
   referencing known peers with matching names, Ed25519 or uncompressed P-256
   device keys, `remote∈{deny,view,control}`, `files∈{deny,read,write}`.
   A grant must permit at least one channel. Clipboard requires control.
6. Announcement arrays: non-empty `host_policy_keys`, canonical Ed25519 key
   objects, no cross-purpose kid reuse. New kids are learned; absent old kids
   become retired tombstones; tombstone resurrection and binding changes fail.
7. The updated state is committed atomically **before** the lease is applied.
   Unchanged renewals perform no file rewrite. Verification failures leave
   state and lease untouched.

Lease (`policy.Manager`):

- `fetch_start` is read from the suspend-inclusive monotonic clock
  (`CLOCK_BOOTTIME` on Linux, `GetTickCount64` on Windows; a documented
  Go-monotonic fallback with `SuspendInclusive()==false` elsewhere) **before**
  sending the request. `deadline = fetch_start + (expires_at - issued_at)`.
- Wall-clock `expires_at`, receipt time, delayed responses, and wall clock
  steps never extend the deadline. A response arriving after the deadline is
  rejected (`ErrLeaseExpired`) and closes all channels.
- On fetch/verification failure the previous lease stays authoritative only
  until its monotonic deadline; the deadline is evaluated immediately.
- `Current()` checks the deadline on every call and closes all channels via
  the revoker at expiry, on clock read errors, or on a backwards monotonic
  clock. `CheckDeadline()` also detects wall-vs-monotonic steps (audited
  `clock_step_detected`, lease lifetime unaffected) and, on clocks that are
  not suspend-inclusive, a wall/monotonic divergence closes all channels and
  requires a fresh verified fetch before further I/O.
- `Run(ctx)` fetches immediately, polls every `poll_interval` (default 15 s,
  max 30 s), and checks the deadline every 250 ms.
- Every verified lease triggers a per-channel grant recheck
  (`Registry.Recheck`). Unchanged bindings remain open. After any
  agent restart no SSH authentication is possible until a fresh nonce-bearing
  lease is verified with persisted pins.
- Grants, peers, and leases live only in memory.

## SSH server and channel policy (`internal/agent`)

- Public-key authentication only. Ed25519 and P-256 (uncompressed point)
  device keys are canonicalized to unpadded base64url and matched exactly
  against the current lease's grant `public_key`; the grant must reference a
  peer whose name matches. Password and keyboard-interactive callbacks are
  nil. Before any verified lease all authentication fails.
- Limits: connection cap, 10 s handshake deadline, 3 min idle read deadline
  after handshake, 8 h session lifetime, all bounded by the lease (the
  registry closes channels on expiry/revocation; new channels are rejected
  without a valid lease).
- Channel types other than `session` are rejected (`direct-tcpip`,
  `forwarded-tcpip`, `x11`, `auth-agent@openssh.com`, …). Global requests
  (`tcpip-forward`, `streamlocal-forward@openssh.com`, …) are answered
  `false` and audited. Empty `keepalive@openssh.com` checks requesting a
  reply receive the same negative reply without a forwarding alert.
- Session channel requests: `subsystem` accepts only `sftp`,
  `ownmesh-transfer`, `ownmesh-rfb`; `exec` accepts only the exact commands
  `ownmesh-fileop-v1`, `ownmesh-clipboard-v1`, `ownmesh-rotate-v1`; `shell`
  is rejected; `x11-req`/`auth-agent-req@openssh.com` are rejected; any other
  request (pty, env, unknown) is rejected. At most one subsystem/exec is
  served per session channel.
- Capability gating (re-checked per request and on every policy revision):
  `sftp` needs `files∈{read,write}`; `ownmesh-transfer`/`ownmesh-fileop-v1`
  need `files=write`; `ownmesh-rfb` needs `remote∈{view,control}`;
  `ownmesh-clipboard-v1` needs `remote=control && clipboard=true`;
  `ownmesh-rotate-v1` needs `remote=control`.
- Every channel is tracked in `Registry` with principal, device public key,
  session, grant snapshot, and revision. Each verified renewal closes channels
  whose grant disappeared or whose `remote`/`files`/`clipboard` values changed
  (`policy_downgraded`); lease expiry closes everything (`lease_expired`).

## SFTP subsystem (`internal/sftp`)

Read-only SFTP v3 server implemented directly over the SSH channel (no
stock `sftp-server`): `INIT/VERSION`, `REALPATH` (returns `.` for the root),
`STAT`/`LSTAT`, `OPENDIR`/`READDIR` (up to 256 KiB per reply), `OPEN` with
`READ` flags only, `READ` (≤ 128 KiB), `FSTAT`, `CLOSE`.

- All client paths must be relative, normalized, slash-separated, valid UTF-8,
  ≤ 2048 bytes, segments ≤ 240 bytes; `.`/`..`, empty segments, backslashes,
  drive/ADS colons, control characters, trailing dots/spaces, Windows reserved
  names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`), hidden names (leading
  dot, which includes `.ssh`), and host-internal `.ownmesh-part-*` /
  `.ownmesh-trash*` names are rejected.
- Access goes through `os.Root` (`pathsafe.Root`) and every component is
  `Lstat`-checked; symlinks/reparse points, junctions, and special files are
  rejected for traversal and for the final component; opened handles are
  verified (`os.SameFile`) to be regular files still under the root.
- Listings omit hidden/internal/invalid/symlink/non-regular entries.
- `OPEN` with any write/create/truncate/append/exclusive flag, `WRITE`,
  `SETSTAT`/`FSETSTAT`, `REMOVE`, `MKDIR`, `RMDIR`, `RENAME`, `SYMLINK`,
  `READLINK` are rejected (`PERMISSION_DENIED`) and audited (`sftp_denied`).
- Every request re-checks the channel's read/write grant and valid lease.

## `ownmesh-transfer` subsystem (`internal/transfer`)

Implements `contracts/protocol/transfer-framing.md` byte-for-byte: 8-byte
big-endian header (`payload_length`, `version=1`, `frame_type` 1/2/3,
`reserved=0`), control JSON ≤ 16384 bytes, data frames ≤ 65536 bytes, fixed
`chunk_size=65536`, canonical JSON responses. Requests carry incrementing `id`
starting at 1; `principal` is never a wire parameter (bound from SSH auth).

Operations: `begin`, `resume`, `write` (+ one following data frame), `commit`,
`abort`, `status`. Stable error codes from the contract are returned.

- `begin`: validates the relative directory/name under the managed root
  (same path policy as SFTP, plus symlink checks), requires an active
  `files=write` grant, refuses an existing destination (`destination_exists`),
  allocates an opaque 128-bit hex `transfer_id` and a random
  `.ownmesh-part-<uuid>` name in the destination directory (exclusive create,
  `0600`), and persists a minimal record to
  `state_dir/transfers/<transfer_id>.json` (`0600`, dir `0700`, atomic write)
  containing binding (`principal`, `device`, `account`, `root_hash`),
  destination, temp name, size, source mtime, timestamps, expiry, state, and
  committed length — no grants or secrets.
- `resume`: same principal/device/root/destination/size/mtime only; returns
  host-observed `bytes_committed` and `prefix_sha256` (SHA-256 of the committed
  temp prefix). A transfer id owned by another principal returns
  `transfer_not_found` (no oracle); a same-principal device/root mismatch
  returns `unauthorized_binding`. After a crash/restart the record is reloaded,
  the temp is verified/truncated back to the last durable committed length, and
  resume continues from there. Missing/truncated temps close the record as
  `expired`; corrupt record files are quarantined (`.quarantine`).
- `write`: `offset` must equal host-observed committed length
  (`offset_mismatch`), data frame length must equal `params.length`
  (`frame_sequence_error`, connection closed), data beyond `size` is
  `size_exceeded`; each successful chunk updates the durable record.
- `commit`: single-use; requires `bytes_committed == size`, fsyncs the temp,
  re-reads the whole temp computing SHA-256, re-checks the destination, closes
  the handle, and publishes with atomic no-replace rename (Linux
  `renameat2(RENAME_NOREPLACE)` with hard-link fallback for files; Windows
  `MoveFileExW` without replace, which fails if the destination exists; other
  platforms hard-link+unlink). Any failure (existing destination, size/hash
  readback mismatch, I/O error) leaves the destination untouched, removes the
  temp, and closes the record (`aborted`); replaying commit/abort on a closed
  record returns `replay_rejected`.
- `abort`: removes the referenced temp, marks the record `aborted`; idempotent
  on an already-aborted record; races with commit are serialized under the
  manager lock and abort prevents any later rename.
- Expiry: open records expire after `transfer_ttl` (wall clock); expiry removes
  only the temp referenced by that record, marks it `expired`, and is applied
  lazily on access, on manager start, and by a per-minute janitor. No
  recursive root scans are ever performed.
- Limits: per-principal active transfer cap (`max_active_transfers`), maximum
  transfer size, chunk size fixed at 65536.

## RFB 3.8 policy guard (`internal/rfb`)

`ownmesh-rfb` dials the configured local VNC backend, passes the RFB 3.8
version exchange, VncAuth challenge/response (16+16 bytes, never stored; the
local copy is zeroed), SecurityResult, ClientInit, and ServerInit through
end-to-end, then parses both directions:

- Server version must be `RFB 003.008\n`; the client must echo exactly that
  (no 3.3/3.7 downgrade). Security type list must include VncAuth (2);
  offering None (1) is rejected (`insecure_security_type`). SecurityResult 0
  proceeds; 1/2 relay a bounded reason string and close
  (`authentication_failed` / `too_many_auth_attempts`).
- ServerInit: width/height 1..8192, pixels ≤ 9,000,000, true-colour pixel
  format validated; desktop names longer than 4096 bytes are forwarded clamped
  to 4096 (the declared length is never allocated; the tail is discarded).
  The guard tracks the server pixel format (bpp) for Raw/Hextile/Tight sizes
  and switches to the canonical 32-bpp format when the client's SetPixelFormat
  is forwarded.
- Client messages: `SetPixelFormat` (0) only the exact canonical 20 bytes
  (`32bpp/depth24/LE/true-colour/max 255/shifts 16-8-0`, zero padding and zero
  padding bytes) for view and control (`unsupported_pixel_format`);
  `SetEncodings` (2) ≤ 64 encodings, zero padding, only `Raw 0`, `CopyRect 1`,
  `Hextile 5`, `Tight 7`, `DesktopSize -223`, `ExtendedDesktopSize -308`,
  `Fence -312`, plus the UltraVNC/TigerVNC extended-clipboard pseudo-encoding
  `0xC0A1E5CE` only when `remote=control && clipboard=true`;
  `Continuous Updates -313` and everything else are rejected
  (`unsupported_encoding`); `FramebufferUpdateRequest` (3) bounds-checked;
  `KeyEvent` (4) and `PointerEvent` (5) only for `control` (`policy_violation`
  for view), with pointer bounds and flag validation; `ClientCutText` (6)
  only for `control && clipboard`, length ≤ 65536, valid UTF-8 without NUL
  (extended messages with negative signed length: ≥ 4-byte flags header,
  payload ≤ 65536); `ClientFence` (248) length ≤ 64; `SetColourMapEntries` (1),
  `EnableContinuousUpdates` (150), and unknown/malformed messages close the
  relay (`unsupported_message` / `protocol_error`).
- Server messages: `FramebufferUpdate` (0) validates padding, rectangle count
  ≤ 4096, rectangle bounds, ≤ 64 MiB per update, and parses rectangles for
  `Raw 0` (payload = w*h*bytes-per-pixel of the current server format),
  `CopyRect 1` (source bounds), `Hextile 5` (raw/background/foreground/
  subrect tiles, bounded), `Tight 7` (filters 0 copy, 1 palette, 2 gradient;
  compact length ≤ 16 MiB; zlib stream must inflate to exactly the expected
  size; other filters close with `unsupported_encoding`),
  `DesktopSize -223`, `ExtendedDesktopSize -308` (1..16 screens, updates
  bounds), and `Fence -312` (≤ 64 bytes payload). Other encodings
  (`ContinuousUpdates`, cursor, desktop-name, LastRect, ZRLE, JPEG/PNG, …)
  close the relay (`unsupported_encoding`). `SetColourMapEntries` (1) is
  rejected; `Bell` (2) is forwarded; `ServerCutText` (3, including negative-
  length extended messages) is forwarded only for `control && clipboard`,
  otherwise the relay closes (`policy_violation`); `ServerFence` (248) is
  validated and forwarded; unknown server messages close.
- Re-checks: access is re-read at every message boundary; a downgrade or
  clipboard revocation closes on the next message or immediately through the
  registry revoke channel; lease expiry/revocation closes both sides at once.
- All violations/closures emit `rfb_violation` and `rfb_close` audit events
  with principal, session, channel, remote mode, revision, code, and reason.

## Fixed exec handlers (`internal/execops`)

Each fixed exec channel reads one bounded JSON request (≤ 256 KiB, strict
decode, unknown fields rejected), then writes one canonical JSON response line
`{"ok":true,"result":{…}}` or `{"ok":false,"error":{"code":…,"message":…}}`
and an `exit-status` (0 ok, 1 error). Capability checks run at exec request
time, at handler entry, and before the final mutation/helper call.

### `ownmesh-fileop-v1` (requires `files=write`)

`{"op":"mkdir","path":"Documents/new"}` — create one directory.

`{"op":"rename","src":"a.txt","dst":"b.txt"}` — atomic no-replace rename/move
within the root (`destination_exists` on conflict).

`{"op":"copy","src":"a.txt","dst":"b.txt"}` — single regular file only
(`directory_copy_unsupported` for directories); copies to a host-allocated
`.ownmesh-part-<uuid>` temp in the destination directory (`0600` exclusive),
hashes with SHA-256, verifies the source size/mtime did not change, fsyncs,
and publishes with atomic no-replace rename; returns `{src,dst,bytes,sha256}`.

`{"op":"delete","path":"a.txt"}` — removes a regular file or an empty
directory (`directory_not_empty` otherwise).

`{"op":"trash","path":"Documents/a.txt"}` — moves a file/directory entry
atomically into `<same dir>/.ownmesh-trash/<unixnano>-<id>/<name>` with a host
metadata record and returns an opaque `trash_id`.

`{"op":"restore","trash_id":"…"}` — validates the opaque id, reads the host
metadata, verifies the original location is free, and moves the entry back
with atomic no-replace rename.

`{"op":"list_trash","dir":"Documents"}` — lists host-owned trash entries
(`trash_id`, `original_name`, `trashed_at`, `kind`); clients never supply or
see `.ownmesh-trash*` paths.

All paths use the SFTP path policy (no hidden/internal names, no traversal,
no symlinks/special files).

### `ownmesh-clipboard-v1` (requires `remote=control && clipboard=true`)

`{"op":"get"}` → `{text}`; `{"op":"set","text":"…"}` → `{bytes}`. Text must be
non-empty valid UTF-8, contain no NUL, and be ≤ `max_clipboard_bytes` (65536).
The OS clipboard is abstracted by `ClipboardHelper`; by default it is
unavailable. With `clipboard_helper` configured, the fixed helper path is
executed with fixed arguments `--clipboard-stdio get` / `--clipboard-stdio set`
(text on stdin) in the managed desktop session — no caller-supplied arguments.

The optional `-clipboard` flag uses `ownmesh-clipboard-linux` or
`ownmesh-clipboard.exe` in the agent's own directory. An explicit
`clipboard_helper` in JSON already enables that helper. Remove it and omit
the flag to disable clipboard access.

- Linux uses the current non-root desktop user's Wayland or X11 session.
  The helper invokes the installed tools under `/usr/bin`.
- Windows uses the interactive user's text clipboard. The helper refuses
  service session 0. To start at logon, register a per-user scheduled task
  with **Run only when user is logged on** and restart on failure.

To test in an isolated Windows desktop, set `OWNMESH_TEST_WINDOWS_CLIPBOARD=1`
and run `go test ./internal/execops -run TestWindowsClipboardHelper`.
This opt-in test replaces the current clipboard text.

### `ownmesh-rotate-v1` (requires `remote=control`)

`{"op":"challenge"}` → `{challenge:<64 hex>, expires_in:300, target_id}` (at
most 3 outstanding challenges per principal; bound to the authenticated
principal).

`{"op":"rotate","ticket":{ticket:{payload,signatures},expires_at},"credential_b64":"…"}`
verifies the unified password-rotation ticket envelope with the same
acceptance rule as host policy, but only against persisted pre-existing
password-ticket pins (unknown witnesses ignored, duplicate kids / unknown
fields / bad pinned signatures / invalid pins fail closed; tickets never add
pins): `v=1`, exact `target_id`, `source_id == authenticated principal`,
64-hex challenge matching an outstanding host challenge, canonical timestamps,
`0 < expires-issued <= 120s`, top-level `expires_at == payload.expires`,
`now <= expires`. The challenge and ticket digest are consumed single-use
before rotation; replay returns `replay_rejected`. `credential_b64` is
unpadded base64url of exactly 8 bytes, passed to the `PasswordRotator`
abstraction (fixed helper path via stdin when `rotate_helper` is set, otherwise
`UnavailableRotator` → `rotate_failed`).

## Audit (`internal/audit`)

Structured JSON-lines events (`ts`, `event`, `target_id`, `principal`,
`session`, `channel`, `code`, `reason`, `detail`, `remote`, `revision`,
`bytes`, `remote_addr`) to the configured file or stderr, plus an in-memory
ring (8192 events) for diagnostics/tests. Event families include:
`server_start`/`server_stop`, `auth_success`/`auth_failure`, `session_limit`,
`channel_open`/`channel_close`/`channel_denied`, `forwarding_denied`,
`exec_denied`/`exec_finished`, `sftp_denied`, `transfer_*`, `fileop_*`,
`clipboard_*`, `rotate_*`, `policy_applied`/`policy_fetch_failed`/
`policy_verification_failed`/`policy_revision_changed`/
`clock_step_detected`/`lease_expired`, and `rfb_open`/`rfb_violation`/
`rfb_close`. Clipboard text, credentials, ticket payloads, and file contents
are never logged.

## Tests

The opt-in desktop cross-process test uses this Go agent's real SSH server,
signed policy manager, SFTP reader and RFB guard with ephemeral loopback
ports, a temporary file root and a synthetic VNC backend. From `apps/desktop`
run `cargo test --locked -p ownmesh-desktop --test remote_flow -- go_host_agent_files_rfb_and_revocation --ignored`
with the Go toolchain available. The test checks key rejection, permission
changes, frame bytes and revocation, including a same-revision renewal.

The second opt-in test uses a dedicated headless TigerVNC server on Linux.
Prepare the [desktop build](../../apps/desktop/README.md#building-and-testing)
and install `tigervnc-standalone-server` and `tigervnc-tools` on the isolated
Ubuntu test runner. Run from `apps/desktop`.

```sh
cargo test --locked -p ownmesh-desktop --test remote_flow -j 1 -- go_host_agent_tigervnc_loopback --ignored
```

The Go test peer starts its own `Xtigervnc` child on an automatically
allocated display. The fixture uses a white 640×480 root window, private
X authority and a mode-0600 RFB Unix socket. It disables X and RFB TCP
listeners, keyboard, pointer and clipboard. No existing display, user
home or VNC service is used. A test-only VncAuth fixture travels over
anonymous pipes to `tigervncpasswd -f`. The Rust driver requests a small
raw rectangle, checks the white pixels and then withdraws access. This
Linux-only variant has not run on the Windows development machine.

`go test ./...` runs ~4 s on Windows and covers:

- `internal/agent`: real `x/crypto/ssh` clients (Ed25519 + P-256) through the
  embedded server to an in-process TCP fake VNC backend that verifies the
  VncAuth DES response and records post-auth messages; full RFB guard matrix
  (view/control, clipboard/extended clipboard, pixel formats, encodings,
  unknown messages, downgrade, clipboard revocation, lease expiry closing an
  open relay, audit records); SSH surface rejections (password, keyboard-
  interactive, unknown key, pre-lease denial, direct/forwarded-tcpip,
  tcpip-forward, shell, arbitrary exec, x11/agent forwarding, unknown
  subsystem, capability gating); SFTP via the real `pkg/sftp` client
  (traversal, hidden/internal names, symlink, read-only mutations rejected);
  `ownmesh-transfer` over SSH (full upload, disconnect+resume with prefix
  hash, abort, replays, cross-principal `transfer_not_found`, internal names,
  raw SFTP cannot see/open a live temp); fixed exec fileop/trash/restore/copy,
  clipboard, and rotate-v1 ticket attack matrix.
- `internal/policy`: all 8 `host-policy.json` vectors and all 5
  `desktop-password.json` vectors from `contracts/protocol/vectors`, pin
  persistence/restart/no-rollback/marker/corruption, tombstone
  non-resurrection, key binding immutability, monotonic lease tests with an
  injected clock (deadline = fetch_start + duration, delayed response, failed
  refresh bounded by old deadline, wall clock ±1 h steps ignored, non-suspend
  resume fallback, backwards monotonic clock), and real `CLOCK_BOOTTIME`/
  `GetTickCount64` sanity.
- `internal/transfer`: manager-level framing/ops tests plus subsystem frame
  sequence violations; `internal/rfb`: unit/integration guard tests against
  the fake VNC backend; `internal/pathsafe`, `internal/canonjson`,
  `internal/identity`, `internal/config`: policy/path/encoding/key/config unit
  tests.

`GOOS=linux go build ./...` succeeds (verified). Windows tests were executed
here; Linux runtime tests were not (see limitations).

## Known limitations and unimplemented items

Be aware of these before treating this as production-complete:

- **Windows ACLs / service integration:** State/pin files (`policy-keys.json`,
  host key, transfer records) now use the restricted protected DACL described
  above plus owner/final-path/reparse validation and write-through replacement;
  state-root ancestors must remain writable only by SYSTEM and Administrators.
  Workspace file operations keep workspace ACL inheritance and allow ancestor
  reparse points. The agent still does not install/run as a Windows service and
  does not implement the named-pipe password-host approval helper, Windows
  event log, or UltraVNC/TigerVNC install scripts. Linux systemd units,
  dedicated service account setup, and packaging/signing are also out of scope
  here.
- **Real suspend/resume:** clocks (`CLOCK_BOOTTIME`, `GetTickCount64`) are
  called for real and the fallback paths are tested with injected clocks, but
  no real OS suspend/hibernate test was run. The `GetTickCount64` read returns
  milliseconds since boot; 64-bit wrap is not handled.
- **Linux runtime:** only cross-compilation was checked. `renameat2`, the
  hard-link fallback, `CLOCK_BOOTTIME`, and `unix://` VNC backends were not
  executed in tests on this Windows host.
- **RFB against real VNC servers / patched noVNC:** tests use an in-process
  fake VNC backend. Tight rectangles are inflated per rectangle with a fresh
  zlib reader and must inflate to the exact expected size; servers using
  persistent cross-rectangle zlib streams or Tight gradient layout/size
  beyond `w*h*3` will be closed fail-closed (`protocol_error`), not
  mis-parsed. Tight filters 3–4 are rejected as unsupported. Hextile parsing
  covers standard subencodings but was only exercised with synthetic tiles.
  Extended clipboard messages are bounded and gated but their flags/compressed
  payloads are treated as opaque bytes (no 64 KiB decompression enforcement of
  extended text beyond the wire payload bound). The separate Linux
  integration fixture covers a small Raw update through the Rust bridge.
  TightVNC, real compressed frames and the packaged WebView remain
  integration work.
- **SFTP scope:** minimal SFTP v3 read-only server (no write/rename/mkdir/
  remove/setstat/readlink/symlink/statvfs/posix-rename/fsync/limits
  extensions, no download quota, no concurrent request pipelining beyond
  sequential handling). Readdir returns at most 64 entries per packet and
  synthetic `.`/`..` entries using the root's attributes. Paths use `/`
  separators; leading `./` is rejected. Windows junction/reparse detection
  relies on `os.Root` and `os.FileInfo.Mode()` semantics (no separate
  `GetFileAttributes` reparse check).
- **Transfer:** records store destination relative paths in plaintext inside
  the OS-protected state directory (not encrypted). Temp expiry uses wall
  clock (`transfer_ttl`), not a monotonic clock. Commit re-verifies only the
  host-side temp (size/hash); the "source" is the client's declared size/mtime,
  so source changes can only be detected when the client presents new metadata
  on resume. There is no payload rate limiting, no upload quota, no
  concurrent-request handling (one request outstanding), and no automatic
  garbage collection of quarantine files or closed records. If persisting the
  `committed` record fails after a successful rename, the error is reported
  (`io_error`) even though the file was published.
- **Copy/fileop:** `copy` is single-file only and bounded by
  `max_transfer_bytes`; there is no trash retention/cleanup policy beyond
  listing/restoring; the trash directory and metadata are protected only by
  OS file modes (`0700`/`0600`).
- **Clipboard/rotation helpers:** the Linux clipboard script and the Windows
  `ownmesh-clipboard` helper are optional. VNC password-change helpers are not
  included on either platform.
  Without `clipboard_helper`/`rotate_helper` configured these execs return
  stable errors (`clipboard_unavailable`/`rotate_failed`). New-credential derivation from a
  passphrase is not performed by the host agent (the caller supplies the 8
  bytes). Outstanding rotation challenges and used-ticket digests are
  memory-only and reset on restart (fail-safe: old tickets no longer match
  any outstanding challenge).
- **Policy manager:** the `fetch_start`/deadline uses the injected clock and
  real HTTP transport; no background poll-loop happy-path test runs the real
  ticker for extended periods (renewal behavior is tested directly via
  `FetchOnce`). Host clock skew tolerance is ±5 min for payload `issued_at`
  future / expiry and key validity is checked strictly against the wall clock
  (a pinned key outside `[not_before, not_after]` fails closed). Initial pins
  must contain at least one host-policy key; ticket pins may be empty.
  `last_policy_revision` starts at 0, so a first payload with any non-negative
  revision is accepted.
- **Audit:** append-only file with no rotation/retention; in-memory ring is
  bounded at 8192 events; failures to write the audit sink are ignored.
- **No peercred/UDS support:** not needed for the current TCP-over-overlay
  listener, so no Linux-only peercred code exists.

## Manual smoke check

```powershell
go run ./cmd/host-agent -config host-agent.example.json -check-config
go run ./cmd/host-agent -config host-agent.example.json -print-fingerprint
```

`-print-fingerprint` creates the host key under the configured path if it does
not exist and prints its SHA-256 fingerprint for out-of-band verification
during target enrollment.
