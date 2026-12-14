# Console, auth, and devices troubleshooting

English · [简体中文](../zh-CN/troubleshooting/console-auth-and-devices.md)

Covers reaching the admin console, sign-in and TOTP, Fresh/step-up, sessions and trusted
devices, permissions, device lifecycle recovery, and restore quarantine. Design references:
[design 07 §2.3–§2.6, §2.4, §3.4–§3.5, §3.9](../design/07-ux-and-interaction.md),
[design 10 §4.6, §5.5–§5.6](../design/10-deployment-and-operations.md), [design 04](../design/04-security-trust-model.md);
acceptance IDs UX-01, UX-04, UX-06, UX-11, UX-12, UX-15 and G2-10/G2-13 (design 14 §2).

## Admin console unreachable, 403, 404, or 502

**Likely causes**

- The browser is not on an overlay-enrolled device (or is on a split-tunnel/LAN path): the
  console requires the host OS overlay plus the signed DNS rule for `admin.<domain>`.
  A browser on a non-overlay host cannot reach it — this is by design.
- `admin.<domain>` resolves publicly or to the wrong address (a public record is a security
  defect); or DNS rules were never installed/refreshed on the device.
- Caddy cannot reach the control plane: control-plane not running, `/run/ownmesh/control`
  missing/wrong mode (`0750` `10001:ownmesh-http`), Caddy not in `ownmesh-http`, or
  `app.sock` absent (`0660`). The control plane has no Caddy-facing TCP port.
- TLS mismatch/expired certificate, stale Caddy volume, or the request hit the wrong vhost.
- On the public portal, `/` and other `/api/*` paths return 404 by design; only `/sub/*`,
  `/usage/*`, `GET /api/v1/well-known/mesh`, and `GET /api/v1/bootstrap/<32 lowercase hex>`
  are served. The bootstrap lookup is never available on `admin` or `internal`.

**Safe diagnosis**

1. From an enrolled device: confirm the overlay is connected and the overlay address is
   present; resolve `admin.<domain>` — it must resolve through the signed overlay DNS rule to
   the control node's adopted overlay address, not to a public IP.
2. Check what kind of failure it is: TLS error / connection refused / HTTP 403 / HTTP 404 /
   HTTP 502. Use client diagnostics for connection-level failures.
3. Operator: check control-plane and Caddy logs; verify config with `meshctl config validate
   --strict --config ...` and `meshctl doctor --config ... --state-root ... --security`;
   inspect `/run/ownmesh/control` directory ownership and `app.sock` presence; verify the
   control-plane renders `server.public_origin = https://admin.<domain>`. The design's
   `meshctl status` / `doctor overlay` are not implemented in the current CLI skeleton.
4. Do not test by calling `127.0.0.1:8002`/`8003` or adding public DNS/hosts entries.

**Fix**

- Re-import/re-enroll a valid bundle so the two-phase join/final profile and signed DNS rules
  are applied; reconnect the overlay.
- Remove any public `admin`/`internal` DNS record. Fix socket directory ownership/group
  membership and restart Caddy/control-plane in the target deployment (not yet verified under
  Compose). References: [design 10 §5.6](../design/10-deployment-and-operations.md),
  [design 07 §2.5](../design/07-ux-and-interaction.md), C-01.

## Sign-in fails or loops back to the login page

| Symptom / code | Likely cause | What to do |
|---|---|---|
| `invalid_credentials` (401) | Wrong admin password or verification code | Re-enter carefully; check device and server clocks if TOTP always fails. Repeated failures are rate limited |
| `rate_limited` (429) | Shared persistent login/step-up budget exhausted (sliding window) | Wait for the retry time; the UI disables submit. Do not create parallel login loops |
| TOTP always rejected | Clock skew > ±1 time step (30 s), seed mismatch, or replayed code | Fix NTP on the client and server (`timedatectl`/NTP status); re-enroll TOTP only from the host shell. A verification code is single-use; wait for the next step or retry after a fresh code |
| `source_not_enrolled` (403) | Password sign-in from a source that is not an active enrolled device (rightmost `X-Forwarded-For` on the Caddy socket is not an overlay device address) | Use an enrolled device on the overlay; check the device is `active` (not `disabled`/`revoked`) |
| `untrusted_proxy` (403) | Request reached the control plane without the trusted Caddy socket path | Use `https://admin.<domain>` through Caddy; do not call loopback listeners directly |
| `csrf_failed` / `origin_mismatch` (403) | Missing/mismatched CSRF token (HKDF-derived from the session token) or wrong `Origin`/`Content-Type` | Reload the admin origin and sign in again; do not use stale tabs from another origin |
| `verifier_upgrade_failed` (503) | The control plane could not atomically upgrade/write `admin.verifier` (legacy scrypt → Argon2id) in the auth-secrets volume; no session is created | Retry. If persistent, the operator checks auth-secrets ownership/mode (`10001:10001`, dir `0700`, file `0400`), writeability and free space; never fall back to a legacy verifier or move the verifier into the read-only roots |
| `session_invalid` (401) | Session revoked/expired, password changed, verifier digest changed on startup, or restore reconciliation | Sign in again. This is the only global expiry path; drafts and step-up dialogs are preserved for all other errors |
| Device-key button missing or rejected | Key missing in this browser profile, revoked, or origin changed | Use password sign-in and re-register the device key; if the admin hostname changed, trusted-device keys must be re-registered |

References: `services/control-plane/tests/test_auth.py`, `test_cli.py`, UX-01, UX-11,
[design 07 §2.3, §2.6](../design/07-ux-and-interaction.md). TOTP is mandatory whenever
`admin.totp` exists; the seed is removed only by the operator on the host; there is no config
toggle.

## Step-up / Fresh problems

- **`fresh_login_required` (403)** is not a failure: the action is sensitive and the session is
  not Fresh. Sensitive actions are create/enroll, disable/enable, revoke, reset-enrollment,
  rotate-token, rotate-credential, enroll-target, rotate-host-key, access-rule saves,
  trusted-key register/revoke, and signing/key-management actions. Complete the step-up dialog
  (admin password + verification code if configured); the original action retries once with
  your preserved draft.
- **A trusted-device-only session is never Fresh**, even right after signing in with the device
  key; the first sensitive action triggers step-up. Browsing, rename, preferences, session
  revoke, and recheck never prompt.
- **`step_up_failed` (403)**: wrong password or wrong/replayed TOTP; stays inline in the dialog,
  does not sign you out, does not discard the draft, clears only the password field.
- **`rate_limited` (429)**: shared login/step-up budget; shows a countdown and disables Verify;
  no logout, session, CSRF, or draft is lost.
- **Only `401 session_invalid`** closes the dialog and returns to sign-in.
- **`maintenance_in_progress` (503)** during a coordinated backup freeze: shows the shared
  maintenance notice with Retry, preserves the draft, never logs out. Wait for the freeze to
  end; the operator can release it with `meshctl backup thaw --freeze-id <hex>`.
- `verifier_upgrade_failed` (503) stays inline with the operator-action message; it never
  falls back to a weak verifier.

Diagnosis: capture the error code and which action triggered it; confirm the session reports
`fresh:false` (trusted-device login or expired freshness). Operator: check the control-plane
auth/rate-limit logs and clock. References: `services/control-plane/tests/test_auth.py`,
`test_hostpolicy.py` (tickets), UX-11, G2-13, [design 10 §5.5](../design/10-deployment-and-operations.md).

## Permissions cannot be saved, or clipboard sharing is unavailable

**Likely causes**

- The rule is unchanged (Save is disabled until dirty) or the session is not Fresh.
- One picker is empty: sources must be active with `kind ∈ {client,target}`; targets must be
  active and have an active `targets` row with `kind ∈ {client,target}`. `infrastructure` and
  `proxy_only` devices never appear; a device is never offered as its own target (no
  self-pair).
- Clipboard sharing is forced off unless Remote desktop = Can control; it is not an
  independent fourth grant.
- A concurrent permission change returned `409` (policy revision conflict): the editor reloads
  the matrix and keeps your draft — review and save again.
- The target's host agent is not running, has no valid lease, or the client's inventory is
  stale (stale devices disable launch actions with a reason).

**Safe diagnosis and fix**

- Complete step-up when prompted; keep the draft and re-save after resolving the 409 conflict.
- Verify the target is `active`, has a `targets` row (managed host enrolled), and that the
  client refreshed inventory (subscription/inventory TTLs: inventory 15 minutes, refresh
  interval up to 24 hours configurable).
- On hosts, check the policy lease and `rfb_violation`/`channel_denied` audit events if actions
  still fail after a grant is visible. Never fix by editing the database; grants are
  directional and default-deny. References: UX-06, UX-14, `test_devices_inventory.py`,
  `test_hostpolicy.py`, [design 02 §7](../design/02-control-plane-data-api.md).

## Device disabled, Enable fails, or Reset enrollment is required

The designed behaviour (design 07 §3.5, G2-10, UX-12):

- **Disable** keeps the Headscale node, tokens, and keys; `/sub` and the public bootstrap lookup
  return a uniform 404 and the client stops polling; sessions are revoked; egress and host use
  are denied. Existing grants are data only while disabled.
- **Enable** returns to `active` for `proxy_only` devices and for overlay devices whose node and
  addresses are still valid — then the console offers **Create reauthorization bundle**
  (Rotate token, Fresh). The client needs that `reauth` bundle because it stopped polling.
- **Enable** on a disabled overlay device with a missing/invalid node returns
  `409 device_state_invalid` with `recovery:"reset-enrollment"`.
- **Reset enrollment** is allowed only from such a disabled overlay device (never `proxy_only`,
  never `revoked`). It revokes tokens/credentials/keys/certificates/grants/sessions, clears
  pinned addresses, deletes the invalid node, and returns the same device id/name to `pending`;
  it returns metadata only. Then **Enroll** issues a new one-time `enroll` bundle.
- **Revoked is terminal**: no Enable/Enroll/Reset enrollment. Create and enroll a new device.

**Safe diagnosis**

1. Check the device state in the console/API and the last lifecycle action in the audit log.
2. For Enable `409`, read the `recovery` field. For disabled devices with an invalid node,
   `enable` cannot succeed; do not retry it in a loop and never offer Enroll while disabled.
3. For a `reauth` bundle that "does nothing": it can only be consumed after the device is
   enabled; issue it after a successful Enable.
4. For interrupted resets, node deletion is enqueued to the control plane's outbox; the current
   M0.5 control plane has no outbox dispatcher and no real Headscale adapter, so cleanup may
   stay pending. Do not edit the database.

**Fix**: follow the state path (Enable → Rotate token, or Reset enrollment → Enroll). The
current CLI `meshctl device ...` is a placeholder (exit 4); use the console actions. References:
`services/control-plane/tests/test_devices_inventory.py`, `test_egress_ops.py`.

## Trusted devices and active sessions

- **Revoke key** (Security → Trusted devices): Fresh required; ends the sessions authorized by
  the key immediately; confirmation explains this. Key limit reached / duplicate / expired
  pairing challenge errors keep the local rollback and show the specific code.
- **Sign out another session** (Security → Active sessions): ordinary action, no Fresh needed;
  the row disables while in flight. Signing out the current session lives in the account menu.
- Changing the admin password revokes password-minted sessions but keeps trusted devices; TOTP
  rotation rejects old seeds immediately; a verifier digest change on startup revokes
  password-minted sessions. If every session vanished after a server restart, check whether the
  verifier file changed or restore reconciliation ran.
- These actions are single-row/auth-plane only; failures leave other sessions untouched.

References: UX-01, UX-11, `services/control-plane/tests/test_auth.py`,
[design 04 §4](../design/04-security-trust-model.md).

## Restore quarantine banner or `503 restore_quarantined`

**This is expected after a backup restore.** The restored instance starts quarantined until
the operator completes offline reconciliation:

- Console shows a persistent, non-dismissible banner; data-plane, permission, trusted-key,
  device lifecycle, egress, and signing/key actions are disabled with a reason; sign-in,
  read-only views, and diagnostics remain.
- API mutations return `503 restore_quarantined`; `/readyz` returns `503 not_ready` with
  `mode:"quarantined"`; egress auth is denied; host-policy leases serve short empty grants;
  portal profiles and bootstrap lookup are blocked; admin API is limited to
  `GET /api/v1/restore/status`.
- Clients/hosts fail closed and show "Server trust changed or the instance was restored —
  import a new bundle."

**Safe diagnosis and fix**

- Operator: confirm `restore_state.quarantined=1` or `OWNMESH_RESTORE_QUARANTINE=1`, and run
  `meshctl restore --quarantine --target-dir <restored-root> --admin-password-env VAR
  --confirm-node <id> ...` (see [backup and restore](../self-hosting/backup-restore-and-keys.md)).
  Failures or unreachable Headscale leave quarantine active and exit 4; resume markers make
  retries safe. Only `--confirm-node` Headscale nodes are kept; egress TLS/re-registration stay
  manual for composite restores.
- After lifting: all sessions/trusted devices/tokens/certificates/grants/host policies are
  cleared, issued bundles erased, devices reset to `pending` (revoked stay revoked), targets
  and egress registration need re-enrollment/re-registration. Expect to issue new bundles.
- Never clear the quarantine flag, delete `.ownmesh-restore.json` markers, or edit
  `restore_state` by hand. References: `services/control-plane/tests/test_routing_quarantine.py`,
  `tools/meshctl/tests`, [design 10 §5.2](../design/10-deployment-and-operations.md), UX-15.
