# Devices, permissions, and lifecycle actions

English · [简体中文](../zh-CN/user-guide/devices-and-access.md)

This page covers the device list, directional permissions, and what each lifecycle action does
to a device. It follows [design 07 §3.4–§3.5](../design/07-ux-and-interaction.md),
[design 02 §7](../design/02-control-plane-data-api.md), and
[`contracts/protocol/actions.json`](../../contracts/protocol/actions.json).

## Device states

| State | Meaning | Lifecycle actions offered |
|---|---|---|
| `pending` | Created or reset; no active enrollment yet | Enroll (Fresh), Revoke |
| `active` | Enrolled and usable | Disable, Rotate token, Rotate credential, Revoke; host actions separately |
| `disabled` (`proxy_only` or valid overlay node) | Temporarily switched off; node, tokens, and keys are kept | Enable (Fresh), Revoke |
| `disabled` (overlay node or addresses missing/invalid) | Membership is no longer valid | Reset enrollment (Fresh), Revoke; Enable may be attempted and returns `409 device_state_invalid` |
| `revoked` | Terminal; identity retired | None — create and enroll a new device |

A device is also shown as **online**, **offline**, or **stale** ("data is not current"):
stale is never shown as offline. Actions are disabled with a one-line reason when the device
is offline, proxy-only, unauthorized, or stale.

## Permissions

Permissions are directional: from a **source** device to a **target** device. Access is
default-deny; nothing is granted until you save an explicit rule.

- **Source picker:** every active device with `kind ∈ {client, target}`.
- **Target picker:** every active device that has an active `targets` row and
  `kind ∈ {client, target}` (a managed host). A dual-role computer appears in both lists, but
  a device is never offered as its own target. `infrastructure` and `proxy_only` devices never
  appear in either picker.
- **Rule editor controls:**
  - Remote desktop: Disabled / View only / Can control
  - File access: Disabled / Read only / Read and write
  - Clipboard sharing: switch, enabled only when Remote desktop is Can control; forced off
    otherwise. It is not a fourth independent grant.
- **Save permissions** is enabled only when the rule is dirty; pickers lock while dirty so a
  draft cannot be saved against another target. There is no optimistic save.
- Saving requires a **Fresh** session (`403 fresh_login_required` opens the step-up dialog and
  keeps the draft). If another change won (`409` policy revision conflict), the editor shows a
  conflict banner, reloads the matrix, keeps your draft, and asks you to review and save again.
- Picking a source does not grant anything until Save permissions succeeds. Changes bump the
  policy/inventory revisions so clients and hosts pick them up on their next refresh.

### What each permission allows

| Permission | Effect | Enforced by |
|---|---|---|
| Remote desktop = View only | See the screen; no keyboard, mouse, pointer, or clipboard | Host-agent RFB guard and client |
| Remote desktop = Can control | View plus input; clipboard still needs the clipboard switch | Host-agent RFB guard and client |
| File access = Read only | Browse and download over the read-only SFTP subsystem | Host-agent SFTP and transfer |
| File access = Read and write | Read plus upload, folder/rename/copy/trash/restore via fixed file operations | Host-agent |
| Clipboard sharing | Explicit copy from remote and paste to remote while controlling | Host-agent, Rust bridge, patched noVNC, mobile engines |

Permissions are enforced on the managed host, not only in the UI. A client cannot turn view
into control, use denied clipboard, or keep a channel open after a grant is removed or the
host policy lease expires.

## Lifecycle actions: what changes and what you must do next

All lifecycle actions except Rename and browsing require a **Fresh** session. Freshness is
minted by admin password + verification code; a trusted-device-only session becomes Fresh only
through the step-up dialog.

| Action | Allowed when | What it does | What you must do next |
|---|---|---|---|
| **Enroll** | `pending` | Issues a one-time `enroll` bundle (with QR) and supersedes any earlier pending bundle; enters join → final onboarding | Import the bundle on the device |
| **Disable** | `active` | Immediately stops network, remote desktop, files, and egress/host use for the device; revokes its sessions; `/sub` and the public bootstrap lookup return a uniform 404 so the client stops polling. Headscale node, tokens, and keys are **kept**; existing grants are retained as data but are not usable while disabled | Nothing on the client (it stops polling) |
| **Enable** | `disabled`, `proxy_only`, or overlay device with a valid node and addresses | Returns the device to `active`. For `proxy_only` devices no Headscale node is needed | **Create a reauthorization bundle** (Rotate token, Fresh). Clients stopped polling on 404 and need a new `reauth` bundle to resume |
| **Enable** | `disabled` overlay device with missing/invalid node or addresses | Refused with `409 device_state_invalid` and `recovery: "reset-enrollment"` | Use **Reset enrollment**, then Enroll. Never try to enroll while disabled |
| **Reset enrollment** | Only `disabled` overlay devices with invalid/missing node; never `proxy_only`, never `revoked` | One transaction: revokes tokens, credentials, keys, certificates, grants, and sessions; clears pinned addresses; deletes the invalid node; returns the **same device id and name** to `pending`. Returns metadata only — no bundle | **Enroll** from `pending` to get a new one-time `enroll` bundle; the client treats it as a fresh enrollment |
| **Revoke** | Any non-revoked device; typed exact-name confirmation | Terminal: disables the device, deletes sessions and trusted keys, revokes tokens and target certificates, bumps the credential epoch so derived proxy credentials fail, and enqueues node/egress/host cleanup. The device cannot be re-enabled | Create and enroll a new device, then grant permissions again |
| **Rotate token** | `active` | Revokes the old subscription token **immediately** and returns a one-time `reauth` bundle (no membership key), delivered by locator or JSON copy without QR. While a device is disabled the bundle cannot be consumed until it is enabled | Deliver the reauth bundle locally; the device replaces its token without re-enrolling |
| **Rotate credential** | `active` | Returns only `{credential_epoch, subscription_rev}` metadata — no bundle, QR, or token. The device refreshes its profile with its existing token on the next sync and gets new derived egress credentials | Nothing; wait for the next sync (the console says "Credential rotated — device will refresh on next sync") |

### Why Enable needs a reauthorization bundle

When a device is disabled, its subscription returns 404 and the client stops polling, so it
cannot notice by itself that it was re-enabled. After Enable, the operator issues a reauth
bundle (Rotate token). This applies to `proxy_only` devices and to overlay devices whose node
and addresses remained valid.

A revoked device is terminal. There is no Enable, Enroll, or Reset enrollment for it; create a
new device. The console never offers an impossible Enroll on a disabled device. If Enable
returns `409 device_state_invalid` with `recovery: "reset-enrollment"`, the dialog preserves
the Fresh step-up and switches to the Reset enrollment confirmation.

### Admin password and TOTP changes

- Changing the admin password revokes password-minted sessions and keeps trusted devices;
  those devices need a step-up for sensitive actions.
- Rotating TOTP rejects the old seed immediately. TOTP is mandatory whenever the server has an
  `admin.totp` seed; removing the seed file is the only way to disable it, and login without
  TOTP is refused while the file exists.

## Trusted devices and sessions

- **Active sessions:** each row shows device name, source address, auth method, created, and
  last used. "Sign out" ends another session immediately (ordinary action, no Fresh needed);
  sign-out of the current session lives in the account menu.
- **Trusted devices:** P-256 device keys registered after a fresh password + verification-code
  sign-in. Revoking a key requires Fresh, ends the sessions that key authorized, and shows a
  confirmation first. Registering a new key also happens only in a Fresh session or after
  step-up.
- A trusted-device session is never Fresh, even right after signing in with the device key.
  Browsing, rename, preferences, session revoke, and recheck never prompt for Fresh.

## Recovery isolation and trust changes (user-visible impact)

If the operator restores the instance from a backup, the restored server starts in **restore
quarantine** and stays there until the operator runs the offline reconciliation (`meshctl
restore --quarantine` on the server).

What you see while quarantine is active:

- The console shows a persistent, non-dismissible banner: "Restored instance in quarantine —
  devices, hosts, and access changes are blocked until the operator finishes server
  reconciliation."
- Data-plane, permission, trusted-key, device lifecycle, egress, and signing/key-management
  actions are disabled with a one-line reason. Sign-in, read-only views, and diagnostics keep
  working. The UI never offers to lift quarantine or retries blocked changes.
- Server responses for blocked routes use `503 restore_quarantined`; `/readyz` reports
  `503 not_ready` with `mode: "quarantined"`. Egress authentication is denied and host-policy
  leases serve empty grants.

What happens after reconciliation lifts quarantine:

- All admin sessions, pending challenges, trusted-device keys, device credentials and tokens,
  target certificates, grants, host policies, and inventory documents are invalidated.
- All restored issued bootstrap bundles are erased; any saved locator or bundle stops working
  and returns the uniform 404.
- Devices return to `pending` (revoked devices stay revoked), targets must be enrolled again,
  and egress registration returns to `pending` and must be re-registered.
- Every device and managed host needs a **new bundle / reauthorization** — old bundles,
  reauth links, or cached trust do not recover the old state.

What clients and hosts show when server trust changes unexpectedly (unknown authority keys,
rolled-back revision/sequence, equivocation, or a restored instance):

- The client fails closed: no remote desktop or file launch, no use of unsigned device data,
  active sessions end, and the app shows "Server trust changed or the instance was restored —
  import a new bundle."
- The only action is bundle import / re-bootstrap. There is no "trust anyway", no automatic
  adoption of new keys, and no way for you to reset local high-water marks. Routine
  authority-key rotation inside the documented overlap/catch-up window stays transparent.
- Hosts fail closed when their persisted policy pins cannot verify a fresh lease; a corrupt
  `policy-keys.json` requires re-enrollment, and a restart always needs a fresh lease.
