# Remote desktop and files

English · [简体中文](../zh-CN/user-guide/remote-desktop-and-files.md)

Remote desktop and the file workspace are native-client features (desktop, HarmonyOS, Android).
The web console does not offer them: deep links to those routes show an explanatory page. Both
features are permission-gated from a source device to a target managed host and enforced by the
host agent. Design sources: [design 07 §3.6–§3.7](../design/07-ux-and-interaction.md),
[design 03 §6–§7](../design/03-network-tunnels-traffic.md), and
[`contracts/protocol/transfer-framing.md`](../../contracts/protocol/transfer-framing.md).

> **Check the package.** For HarmonyOS use a trial build with VPN and the remote
> engine. The standard HAP only verifies the bootstrap. Android requires the full
> package. See the [tested scope](../development/milestones-and-evidence.md) before
> following the intended workflow below.

## Replace a missing device key

If you can sign in but cannot open a folder, check the grant for that computer first. Pair again only when the app reports a missing key. The sign-in key authenticates the user. The remote desktop and files key connects this device to other computers. A browser has its own sign-in key.

Use the original app. If its sign-in key was revoked, sign in with the admin password. Open **Remote desktop** or **Files** on a computer, or open device pairing on a phone or tablet. Check which key the app will replace, confirm and reauthenticate if prompted. Replacing one missing key preserves the other. An existing grant is still required. Reconnect once the host has received the updated policy.

If the app cannot identify its registration or reports `duplicate_key`, refresh **Security → Trusted devices** and check the device and key purpose. Check that both client and control plane support replacement before retrying. Keep local data and avoid revoking keys by label alone.

## Remote desktop

### On a phone

1. Connect to the mesh without enabling an exit. Wait for the connection to finish, sign in with the phone's key, select the computer and open **Remote desktop**. If asked for a desktop password, use the computer's VNC password.
2. Turn the phone sideways for a wide desktop. On HarmonyOS, **More → Use landscape** overrides rotation for the current view. **Follow system** restores it. **Fit** shows the whole desktop. **Fill** crops the edges. Locate the target first, then spread two fingers around it. Zoom changes only your local view.
3. Choose **Take control** when ready. In trackpad mode, slide to move the pointer, tap to click and hold for a right-click. To drag, tap once, then touch and hold as you move. Scroll with two fingers or the handle on the right.
4. If zoom puts the pointer out of view, the first tap brings it back. Check its location before tapping again. For Chinese text, focus the remote field, open **Keys** or **Keyboard** and select the intended characters before checking the remote result.
5. Release control or end the session when finished. Check the picture and your permissions before taking control again after switching apps or reconnecting.

### On a computer

Select the target and connect. In a session that allows control, choose **Capture input** to start sending keyboard and pointer events. Choose **Release input** or press Right Ctrl to return to local input. Switching windows releases capture.

### If you cannot connect or take control

- Check [host setup and pairing](first-run.md) and the [direction of the grant](devices-and-access.md). A view-only grant does not allow input. File access is granted separately.
- The client checks the signed inventory, target certificate and SSH host key. Ask the host operator to investigate a mismatch. Keep the raw VNC server on the host's loopback interface.
- If permissions or the host policy have expired, restore access before reconnecting. See [error codes](error-codes.md) or [troubleshooting](../troubleshooting/remote-desktop-and-files.md).

## Other desktop controls

The following sections describe the full client design. Available options depend on your build and grants.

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

Enter the remote computer’s desktop password in the phone or desktop app. Choose to remember it only on a device you trust. The app saves it after a successful connection and tries it once when you reconnect to the same computer. Enter it again if you switch devices, pair again or replace the host key.

If the computer rejects a saved password, enter the new one. A network interruption leaves the saved entry intact. Forgetting the password removes the local entry and leaves the remote computer’s password unchanged.

Keep desktop passwords out of the web console. The client requires VncAuth and rejects servers that offer only unauthenticated access (`insecure_security_type`). The client keeps passwords, clipboard text and ticket payloads out of logs and diagnostics.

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

### Take a file back to your phone

Open **Files** on the same computer, select a regular file and choose where to save it in the system picker. Wait for completion before opening it. Read-only grants allow downloads. Uploads need write access.

On HarmonyOS the picker may create an empty document before transfer. If the system asks whether to replace a file, choose a new name or cancel to preserve the original. Check any empty file left after a failed or cancelled transfer before removing it. If you upload to the original folder and the host reports a name conflict, rename or cancel. The host keeps the original.

### File tools by build

The queue and resume rules below describe the full workspace. A phone using a system picker may ask you to select the file again or start over. Follow the actions offered by the installed build.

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
