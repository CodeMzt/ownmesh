# Remote desktop and files

English · [简体中文](../zh-CN/user-guide/remote-desktop-and-files.md)

Remote desktop and the file workspace are native-client features (desktop, HarmonyOS, Android).
The web console does not offer them: deep links to those routes show an explanatory page. Both
features are permission-gated from a source device to a target managed host and enforced by the
host agent. Design sources: [design 07 §3.6–§3.7](../design/07-ux-and-interaction.md),
[design 03 §6–§7](../design/03-network-tunnels-traffic.md), and
[`contracts/protocol/transfer-framing.md`](../../contracts/protocol/transfer-framing.md).

> **Status.** The host agent's RFB policy guard, transfer subsystem, and file operations are
> implemented and tested against in-process fake VNC backends on Windows. A Tauri 2 desktop
> shell and tests now exist under `apps/desktop/src-tauri`, but real host-agent/TightVNC
> end-to-end runs, Rust transfer/file-op payloads, and the mobile native engines are not done
> yet. See [milestones and evidence](../development/milestones-and-evidence.md).

## Remote desktop

### Before you connect

The client checks, before showing any connection UI:

1. The signed inventory has a grant for this source → target with remote `view` or `control`,
   and the target is online (not stale/offline).
2. A target certificate is present, valid, and its `revision` is strictly newer than the last
   accepted one for that target (`certificate_id` is an identifier, never an ordering value).
3. The SSH host key carried by that certificate matches the host key presented by the managed
   host. There is no trust-on-first-use fallback.

The client opens the host agent's `ownmesh-rfb` channel on the target's overlay address
`:22380` over in-process SSH; VncAuth is terminated in the client's trusted core. Raw VNC on
the host stays loopback-only and is reachable only by the agent.

### View only vs control

- A session always opens in **view-only** mode. A chip shows "View only" or "Controlling".
- Taking control is explicit (for example clicking the viewport on desktop, or tapping
  Control on mobile) and is refused if your grant is only View only.
- In view-only mode the client sends no keyboard or pointer events; the host guard rejects
  them if a modified client tries. Switching away, minimizing, or leaving the app releases
  capture and any held keys/buttons. On desktop, Right Ctrl releases capture.
- A permission change is re-checked at every message boundary. If your grant is removed or
  downgraded, the session ends; a lease expiry or target revocation closes all channels
  immediately.

### Quality tiers (update cadence)

1.x does not negotiate lossy RFB codecs or enable Continuous Updates. The only quality-like
control is the **update cadence**, which paces `FramebufferUpdateRequest` messages:

| Tier | Requested cadence |
|---|---|
| Smooth | 60 updates/s |
| Balanced | 30 updates/s |
| Low bandwidth | 15 updates/s |
| Auto | Switches between the tiers using latency and queue hysteresis and shows the active tier |

- Labels always show the **requested cadence** and the **achieved FPS** separately (for
  example "Smooth · 60/s requested · 42 fps achieved"). Achieved FPS may be lower; it is never
  guaranteed.
- The RFB path is lossless: resolution, colour depth, Tight quality/compression, and JPEG/PNG
  sub-encodings are not user controls in 1.x, and the client always sends the canonical
  pixel format (32 bpp, depth 24, little-endian, true-colour, maxima 255, shifts 16/8/0).
  Servers or clients that need a different pixel format or an unlisted encoding are rejected
  fail-closed (`unsupported_pixel_format`, `unsupported_encoding`).
- Audio, file transfer over RFB, and clipboard beyond the explicit controls below are not part
  of remote desktop.

### Desktop password (VncAuth)

- Desktop passwords are asked for in the client's native/trusted UI, never in the web console.
  A saved credential is tried automatically only when it was saved for the exact binding
  (device, account, host key, client key) and only after a successful authentication.
- A wrong password shows "That desktop password didn't work" inline and keeps the form; you
  can retry without leaving the session.
- VncAuth requires the server to select the VncAuth security type. A server offering only
  "None" security is rejected (`insecure_security_type`); there is no insecure fallback.
- The saved password is never shown in logs or diagnostics, and clipboard text, desktop
  passwords, and ticket payloads are never logged.

### Clipboard sharing

Clipboard is available only when your grant has **remote = Can control** and **clipboard
sharing = on**. It is off in view-only sessions and never read in the background.

- **Copy from remote:** use the explicit "Copy from remote" toolbar action or the shortcut.
  The toast "Copied from remote" appears when the local clipboard is updated; if the local
  clipboard changed since the request started, your local value is kept and you are informed.
- **Paste to remote:** use the toolbar action or shortcut.
- Text must be valid UTF-8, contain no NUL, and be at most 64 KiB (65,536 bytes). Over-limit
  text shows an inline error and is never silently truncated.
- Both the client bridge (Rust/patched noVNC or the mobile engine) and the host-agent RFB guard
  enforce control + clipboard. If the grant loses clipboard or control, the relay closes at the
  next message or immediately on revocation.

### Toolbar, displays, reconnect, ending

- The HUD shows the connection chip (direct/relay, latency, achieved FPS when available), the
  view/control toggle, the cadence menu, a display selector for multi-monitor hosts,
  fullscreen, the clipboard menu when granted, and End session. It auto-hides in fullscreen.
- **Reconnect:** after an unexpected transport drop while in the foreground with a stored
  credential, the client tries once (within about 2 s of transport restoration), re-fetches
  inventory, opens a fresh channel and policy lease, and pauses input until you press
  **Continue control**. If a relevant grant changed or was revoked, or the lease expired, the
  session ends with an explanation. After a network switch, control is not resumed until you
  confirm. A rejected authentication clears a saved credential only after you confirm.
- **End session** disconnects immediately and releases keys, clipboard, channel, and the
  loopback bridge. No pixel streaming continues in the background. If a file transfer or
  reconnect is pending, leaving asks for confirmation.
- The host policy lease is short (120 s default, 300 s maximum; polled every 15 s). A managed
  host that cannot refresh its lease closes remote sessions by design; reconnect after the
  host is healthy. See [error codes](error-codes.md) and
  [troubleshooting](../troubleshooting/remote-desktop-and-files.md).

## File workspace

### First use and permissions

- The local pane starts with **Choose a folder**; the app never assumes access to your home
  directory. The native picker registers an opaque local root id; the journal never stores a
  plaintext path.
- The remote pane browses the managed host through the read-only SFTP subsystem starting at
  the account's shared root. Without File access, the workspace explains that it is read-only
  or unavailable and does not offer write operations.
- With **Read only** you can browse and download. Uploads and remote mutations require **Read
  and write**.

### What you can do

- Browse (breadcrumb, editable path, back/up), sort, select single or multiple files.
- Upload/download **files** (folders are not recursively copied in 1.x; the UI explains this on
  attempt). Drag between panes on desktop or use Upload/Download on all platforms.
- Remote file operations: New folder, Rename, Move, Copy (single regular files only), Trash
  (moves into a host-managed hidden trash) and Restore. Hidden files and internal names
  (`.ssh`, `.ownmesh-part-*`, `.ownmesh-trash*`, Windows reserved names) are rejected by
  policy.
- Active remote mutations are disabled while a transfer is running; local browsing remains
  usable.

### Transfer queue, limits, and conflicts

- At most one active upload and one active download run at a time; additional files wait in a
  FIFO queue (depth 32). The header rate-limit selector offers Unlimited, 256 KiB/s, 1 MiB/s,
  4 MiB/s, and 10 MiB/s; it limits payload streaming, not verification readback.
- Each item shows name, direction, progress, transferred/total, speed, ETA, and state: Queued,
  Transferring, Paused, Verifying, Completed, Failed, Canceled, or **Needs reselect**. Actions:
  Pause, Resume, Cancel, Retry, Remove completed. Pause all / Resume all are available.
- **No silent overwrite.** A same-name destination prompts Rename / Skip / Cancel. The server
  enforces no-overwrite: an existing destination fails with `destination_exists`, and if the
  destination appears before commit, commit fails without overwriting and the item returns to
  the conflict prompt.
- **Uploads** use the host-owned `ownmesh-transfer` subsystem: `begin`, `resume`, `write`,
  `commit`, `abort`, `status`. The host allocates the opaque `transfer_id` and a random
  `.ownmesh-part-<uuid>` temp file; the client never sends or sees temp/trash paths. A chunk is
  65,536 bytes. Verification ("Verifying…") reflects host-side readback with SHA-256 and an
  atomic **no-replace** commit; percent never jumps backward. Cancel with bytes > 0 asks for
  confirmation and sends `abort`, and the host removes its temp file.
- **Downloads** stage locally under the client's staging name (`.ownmesh-dl-*`), verify, and
  remove staging through the encrypted locator.

### Resume and `needs_reselect`

Interrupted transfers resume only after the client verifies the local context:

1. The local root registry resolves the opaque root id; journal paths are decrypted with the
   device-held journal key.
2. The journal binding hash, source size, source mtime, and committed prefix digest must match.
3. For uploads, the host must accept `status`/`resume` for the same authenticated
   principal/device binding, root, and destination, and the host-observed committed prefix and
   size must match.

Outcomes:

| Situation | What you see | What to do |
|---|---|---|
| Folder/file permission lost, root moved or missing, locator undecryptable | Item shows **Needs reselect** with "Choose the folder again" / "Choose the file again" and Reselect / Cancel | Choose the same folder or file again. Resume proceeds only if the binding hash, source size/mtime, and prefix digest match |
| You select the wrong folder/file | A notice says the transfer cannot be resumed from that selection and restarts from zero | Never a silent wrong-file append. Select the right source or cancel |
| Host transfer record expired or missing, or the source/prefix no longer matches | "Transfer session expired — Restart" with Restart / Cancel | Restart from zero; the old partial transfer is not resumable |
| A mismatched or malicious host response | Generic "This transfer can't be resumed"; no identifiers or temp paths are revealed | Cancel and retry; report the host if it repeats |
| Cancelling a Needs reselect item | The item stays paused in `needs_reselect`; removing it discards the journal | Reselect later or remove it |

After a successful resume the UI says "Resumed from {N}%" once. Encrypted paths and host temp
or trash identifiers are never displayed. Journals expire after 7 days; corrupt entries are
quarantined. Orphan local staging files are cleaned only through journal locators, never by
scanning arbitrary folders; if a locator cannot be resolved, a non-blocking notice says some
partial files could not be cleaned automatically.

### Background and lifecycle

- On Android and HarmonyOS, leaving the app pauses after the current chunk and keeps queue
  state; returning shows "Transfer paused while away" with Resume.
- On desktop the transfer continues while the session is open.
- Losing the network pauses active items; they resume only after the session is re-established,
  the grant is re-verified, and the host accepts the same-principal binding. An expired host
  transfer switches to the Restart prompt.

### Current implementation gaps

- The desktop Rust crates currently implement the SSH channel allowlist and opening, but not
  the transfer/file-op protocol payloads yet. The Tauri 2 shell exists with core/http/remote
  wiring and tests, but it is not a verified installable package and real host-agent/VNC E2E
  is not done.
- Android and HarmonyOS native engines are not linked; transfer queue logic exists as domain
  code with unit tests (Android also has an unsigned debug APK without the native engines).
- The host agent transfer, SFTP, and file-op behavior is tested on Windows; Linux runtime
  behavior (for example atomic rename paths) is not yet exercised.
