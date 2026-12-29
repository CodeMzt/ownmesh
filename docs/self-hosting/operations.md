# Operations

English · [简体中文](../zh-CN/self-hosting/operations.md)

This page covers day-2 operations: health and logs, maintenance freezes, upgrades and rollback,
key rotation with overlap, device/host lifecycle runbooks, and the security checklist. Target
behaviour is in [design 10 §5–§6](../design/10-deployment-and-operations.md); the current
`meshctl` subset is in [tools/meshctl/README.md](../../tools/meshctl/README.md).

> Check the [CLI reference](../../tools/meshctl/README.md) and local `meshctl --help`.
> Use `meshctl device add` for the first device. Manage later enrollments and grants in the console.

## Health, logs, metrics

| Check | Target | Today |
|---|---|---|
| Liveness | `GET /healthz` on loopback `127.0.0.1:8003` | Check the control process is alive |
| Readiness | `GET /readyz` on `127.0.0.1:8003`; 503 only for process servability (config, DB writable, schema at head, writer alive, signing keys loaded). Headscale/egress/traffic dependencies are reported but never change the status | Implemented in the control plane; returns `503 not_ready` with `mode:"quarantined"` during restore quarantine |
| Control metrics | `GET /metrics` on loopback `127.0.0.1:8003` | Implemented; never exposed through Caddy |
| Egress health/metrics/traffic | `egress-ctl` `:9100/tcp` HTTPS on the adopted overlay address (`/healthz`, `/metrics`, `/traffic`; Bearer metrics token, P-256 pin) | Check collector status and the latest sample. The usage API can return 503 without data. |
| Headscale health | Loopback `127.0.0.1:8080/health` | Check locally on the control host |
| Caddy health | Check the HTTPS virtual host from its intended network | Keep the admin API disabled |
| Local environment checks | `meshctl doctor [--security] [--ops-url URL]` | Implemented (`RUN`, `CFG`, `SEC`, `TLS`, `NET` codes; exit 3 on issues) |

Logs are structured JSON with redaction of tokens, cookies, passwords, subscription URLs, and
message bodies. Audit events are a hash chain in SQLite, retained per
`control.audit_retention_days` (default 180); pruning must be preceded by a signed archive
(export tooling is not implemented). Caddy and application access logs redact `/sub/<token>`,
`/usage/<token>`, and `/api/v1/bootstrap/<id>`; query strings are not logged on admin/internal
routes. `deploy/alerts/ownmesh.rules.yml` referenced by the design is **not present** in this
repository; bring your own Prometheus/Alertmanager or uptime monitor. The product sends no
outbound notifications in 1.x and collects no telemetry.

## Maintenance freeze and backups

The backup helper pauses mutations without taking the service down:

- `POST /ops/v1/maintenance/freeze` and `POST /ops/v1/maintenance/thaw` on loopback
  `127.0.0.1:8003` require the bearer `ops.token` from `<state_root>/secrets/ops.token`
  (`0400`, `10001:10001`, immutable root; never auth-secrets).
- While frozen, mutations return `503 maintenance_in_progress` (the sole maintenance error
  code) with `Retry-After`; reads, health, egress auth, host-policy, and ops remain available.
  The freeze has `freeze_id` and `expires_at` (TTL 60–600 s; default 600 s in `backup create`),
  auto-expires, and is cleared on control-plane restart with an audit event. Thaw is idempotent
  for the matching `freeze_id`.
- The helper acquires an exclusive backup lock and always thaws in a `finally` block; a failed
  run removes partial outputs and releases the lock.
- Stuck freeze recovery (operator):

```sh
# Release the exact freeze id (idempotent if already cleared)
meshctl backup thaw --freeze-id <hex> --state-root /srv/ownmesh
```

See [Backup, restore, and keys](backup-restore-and-keys.md) for creating backups and
`meshctl backup create --freeze-ttl 60..600`.

## Upgrades and rollback (target design; not implemented)

`meshctl upgrade check|apply|status|rollback` is in design 10 §5.1 and is **not** in the
current CLI. The intended procedure, for when releases exist:

1. Verify the signed release manifest against the pinned release key, preflight free disk
   (at least three times current data size), check NTP skew (< 2 s), and take a pre-upgrade
   backup with `meshctl backup create`.
2. Pull images by digest, run the forward-only expand migration job once (idempotent), then
   recreate in order: Headscale, control plane, `egress-ctl`/`egress-proxy`, Caddy (validated
   config → atomic replace → restart; there is no admin API).
3. Run `doctor` and smoke checks; record the upgrade.
4. Automatic rollback is limited to failures before a migration commits. After a committed
   migration, rollback restores the pre-upgrade backup and previous digests and refuses when
   the on-disk schema is newer than the target binary.
5. **Any restore (including upgrade rollback) enters quarantine** and requires the full
   `meshctl restore --quarantine` reconciliation before serving traffic. There is no silent
   restore path. Never downgrade binaries or edit schemas by hand.

Until release tooling lands, do not treat manual container restarts as a supported upgrade
path; the image lock digests are synthetic and images are not built.

## Key rotation with overlap

```sh
meshctl keys status --state-root /srv/ownmesh --backup-key-dir /etc/ownmesh
meshctl keys rotate <purpose> [--overlap 7d] [--plan-only] [--promote] --state-root /srv/ownmesh --backup-key-dir /etc/ownmesh
meshctl keys pins --purpose host-policy --state-root /srv/ownmesh
meshctl keys pins --purpose password-ticket --state-root /srv/ownmesh
```

Purposes: `host-policy`, `password-ticket`, `target-authority`, `audit-archive`,
`backup-signing`, `instance-master`, `egress-tls`. What the helper really does:

- **Signing purposes:** writes a new key file and updates `keys-manifest.json`; the old key
  becomes `retiring` with `overlap_until`. For `target-authority` the new key is `next` only
  and the old key stays `active` until promotion/reissue. A rotation plan
  (`secrets/rotation-plans/rotation-*.json`) records the remaining control-plane DB and
  announcement steps with `status: awaiting_control_plane_integration`. **It never edits
  `control.db`.** Control-plane `signing_keys` announcements and multi-signing after rotate are
  not implemented yet; this is an explicit skeleton limitation.
- **`instance-master`:** writes `master.key.new` and a plan (SQL for epoch bump and bundle
  erasure). Only explicit `--promote` swaps files and archives the old key; the DB epoch
  transaction is not executed by the helper.
- **`egress-tls`:** the helper does **not** rotate. It writes the staged-pin plan and exits 4;
  actual renewal/key change is owned by `egress-ctl` (stage pin → drain → atomic replace →
  reload over `control.sock` → retire old pin).
- Exit codes: 0 success, 2 configuration/usage error, 4 manual follow-up required
  (`egress-tls`).
- `keys status` recomputes public keys/fingerprints from private seeds, validates `master.key`
  and token files, compares with `keys-manifest.json`, and reports missing/mismatched/loose
  keys (exit 3 on issues). It never prints private material.
- On hosts, the **new** `host-policy` / `password-ticket` public keys are delivered through
  signed host-policy announcement arrays; a host verifies at least one signature under a
  persisted pre-existing pinned key, persists new bindings/tombstones atomically to
  `policy-keys.json` **before** applying them, and never falls back to stale installation
  pins. Hosts offline past the overlap need re-enrollment. `verify-pins` checks only the installation export.
  The host agent owns the persistent `policy-keys.json` file.

- `keys rotate` does not print or copy keys; existing secrets are not overwritten.

Overlap expectations from design 10 §5.3 (target; control-plane actions pending):

| Material | Effect and client/host impact | Cadence |
|---|---|---|
| Instance master key | New HKDF epoch for egress credentials and a new `bundle_key_epoch`; all outstanding sealed issued bundles of the old epoch are superseded/erased; subscriptions refresh; old epoch rejected immediately | 12 months or on suspicion |
| Admin password / TOTP | Atomic write to auth-secrets; password change revokes password-minted sessions and keeps trusted devices; TOTP rotation rejects old seeds immediately (admin CLI not yet implemented; use the control-plane operator helper `ownmesh-control` or the design flow) | 12 months / on suspicion |
| Host-policy key | During overlap, host-policy responses are signed by the active and every retiring key; hosts learn and persist new keys; after overlap only the active key signs; hosts offline past overlap need re-enrollment | 12 months or on compromise |
| Password-ticket key | Same multi-signature/announcement overlap in host-policy responses; tickets expire within 120 s; unknown witnesses ignored | 12 months or on compromise |
| Target authority | Inventory envelopes dual-signed old+new for 30 days; all active target certificates reissued under the new authority (higher `revision`, new `certificate_id`) before retiring the old; the old key stays verify-only until its certificates expire (max 180 days). Bundles not required during overlap | 24 months or immediately on compromise |
| Backup signing key | New key at `/etc/ownmesh/backup-signing-<kid>.key`; new manifests use the new `kid`; old public keys stay pinned offline | 12 months or on compromise |
| Audit-archive key | Signed archives before pruning; old public keys stay pinned to verify existing archives | 12 months or on compromise |
| Egress TLS key | Staged SPKI pins via control, ≥ `profiles.refresh_interval` drain or operator confirmation, atomic replace + proxy reload via `control.sock`, then retire old pin; failure keeps old pair active | 12 months or on suspicion |
| Egress service token | Control accepts old + new during overlap; writes the control verify copy and the `egress-ctl` present copy only; `egress-proxy` never holds tokens. Rotation command is not implemented yet (`meshctl egress rotate-token` is design-only) | 6 months or staff change |

Every rotation must be audited and old private material destroyed only after the overlap and
one verified backup.

## Device revocation and host-agent lifecycle runbook

### Configure a managed host

The host needs its own **system mesh address** on this instance. If it already has one,
skip enrollment. The agent cannot bind an app-only address. See [First run](../user-guide/first-run.md).

Prefer **Devices → Set up remote access**. Download `host-agent.json` for the computer's
platform and shared folder. Follow the [host package instructions](../../services/host-agent/INSTALL.md),
then confirm the locally generated fingerprint in step 2. The wizard requests the control
node's mesh IP (`internal_address`) for the agent.

**CLI alternative.** `meshctl` writes `internal_origin` without `internal_address`. The host
must resolve the internal name privately to the control node's mesh address. Desktop setup
uses `--accept-dns=false`. On the control host, use the device ID, immutable name and adopted
system IP from the console. For Windows use `--platform windows` and an absolute Windows path.

```sh
meshctl host-agent init-config --config /srv/ownmesh/config/deployment.toml \
  --target-id "$DEVICE_ID" --target-name "$DEVICE_NAME" --listen-address "$OVERLAY_IP" \
  --platform linux --files-root /srv/ownmesh-share --out host-agent.json
```

Transfer the config privately and install it as above. It includes `initial_pins` for first
boot and uses mesh port 22380 and loopback VNC on 5900. On Linux, check the installed file with
`/usr/local/bin/ownmesh-host-agent -config /etc/ownmesh/host-agent.json -check-config`.
This checks local settings only. Confirm the fingerprint and start the agent as the desktop
user. Look for `policy_applied` at startup and again after restart.

### Revoke a device

Use the console. Sensitive operations require a **Fresh** session.
Step up after `403 fresh_login_required`.

1. Confirm the device identity and reason in the audit log.
2. **Revoke** the device (typed exact-name confirmation). One transaction disables it, deletes
   sessions and trusted keys, revokes tokens and target certificates, bumps the credential
   epoch so derived proxy credentials fail, and enqueues Headscale node deletion, egress kick,
   certificate revocation, and host-policy revocation. Overlay cleanup is retried
   idempotently; if Headscale is unreachable the revocation stays pending and must be
   re-checked until resolved.
3. Managed host: the policy revision change or signed empty-grant policy removes grants from
   the next host-policy response; the agent closes affected channels immediately and at the
   latest at lease expiry (≤ 300 s, default 120 s). Rotate the VNC password when compromise is
   suspected and re-issue the target certificate. There is no `authorized_keys` to rewrite.
4. Egress: new authentications fail because the epoch bumped; terminate active proxy sessions
   (or restart the egress listeners when per-device termination is unsupported).
5. Verify the device shows `revoked`, sessions are gone, and host sessions closed by lease
   expiry at the latest.
6. On suspected compromise also rotate the instance master key, admin password, host-policy
   key, and target authority, and review managed hosts for persistence. Report through the
   private channels in [`SECURITY.md`](../../SECURITY.md).

Disable / enable / reset-enrollment triage:

- `proxy_only` or overlay device with a valid node: **Enable** → active → create a
  reauthorization bundle (Rotate token) so the client resumes.
- Disabled overlay device with missing/invalid node: Enable returns
  `409 device_state_invalid` with `recovery:"reset-enrollment"` → **Reset enrollment** (Fresh)
  → same device/name `pending` → **Enroll** for a new one-time bundle. Never Enroll while
  disabled; never reset a `revoked` device (terminal).
- The control worker retries Headscale cleanup after interrupted resets or revocations.
  Check egress termination separately. Never edit the database by hand.

Host-agent lifecycle notes:

- Start the packaged agent manually after each reboot. Keep the host's private state directory
  on upgrade. Verify any new `SHA256:...` fingerprint on the host before accepting it.
- After any agent restart, no SSH authentication is possible until a fresh nonce-bearing
  host-policy lease is verified against the persisted pins; grants and leases are memory-only.
- A corrupt or missing `policy-keys.json` after first boot fails closed and requires host
  re-enrollment. Never edit pins by hand.

## Security checklist

Use this before exposing an instance and after every upgrade. Design references:
[design 10 §4.5–§4.6, §6](../design/10-deployment-and-operations.md).

- [ ] No public DNS for `admin.<domain>` or `internal.<domain>`; public names limited to
      `mesh`, `hs`, `egress`; no wildcard public `A`/`AAAA`; `egress.<domain>` matches the HY2
      certificate SAN.
- [ ] Public inbound ports are only `80/tcp`, `443/tcp`, `443/udp` (with egress), and optional
      `3478/udp`. Provider firewall drops everything else, including `8002`, `8003`, `8080`,
      `50443`, `2019`, `9100`, `21090`, `21091`, `5900`.
- [ ] `127.0.0.1:8002`, `8003`, `8080` bind loopback only; `50443` is disabled or
      operator-private; there is no `127.0.0.1:2019` Caddy admin listener.
- [ ] Caddy sets `protocols h1 h2` on every server, has no HTTP/3/QUIC, and opens no UDP 443
      socket (verify with `ss -lunp`); UDP 443 is owned only by `egress-proxy`.
- [ ] Every service uses `network_mode: host`; no Compose `ports:`, no bridge networks, no
      Docker socket mounts, no `:latest` images; images are digest-pinned from the signed
      release.
- [ ] Per-service UID/GID and mounts match the matrix: control-plane `10001`, Caddy `20001` +
      `ownmesh-http`, Headscale `20002`, `egress-proxy` `10002`, `egress-ctl` `10003`,
      overlay-client `20003`; read-only rootfs; `cap_drop: [ALL]`; only needed capabilities.
- [ ] Secret modes/ownership hold: immutable roots `0700`/`0400` owned by consumers;
      `ops.token` `0400` `10001:10001` in the secrets root and **absent** from auth-secrets;
      auth-secrets volume `10001:10001` `0700`/`0400`; `egress-proxy` mounts no tokens or
      writable state; backup keys live only host-side under `/etc/ownmesh`.
- [ ] Runtime directories: `/run/ownmesh/control` `0750` `10001:ownmesh-http`; `/run/ownmesh/egress`
      `0750` `10003:ownmesh-egress`; `/run/ownmesh/egress/proxy` `0750` `10002:ownmesh-egress`;
      sockets `0660` with peer-UID checks (ctl accepts only 10002; proxy accepts only 10003).
- [ ] Egress firewall rules keyed to UID 10002/10003 are installed and match the matrix;
      `egress-proxy` has no loopback/private/overlay/metadata exceptions; `allow_private_targets`
      is `false`; blocked SMTP ports remain `[25, 465, 587]` unless intentionally changed.
- [ ] Caddy DNS credentials (`secrets/caddy/acme-dns.env`) are populated (for example via
      `meshctl secret set acme-dns --stdin`) and readable only by Caddy (`20001:20001`,
      `0400`); the Caddy image contains the pinned DNS provider module. R13 records a
      single-host production Let's Encrypt DNS-01 issuance; renewal and split public ACME
      remain untested.
- [ ] TLS certificates have more than 14 days left; ACME renewal works; HY2/metrics pins match
      the installed `egress-tls` pairs; `meshctl doctor --security` passes.
- [ ] SSH on the host is key-only, password/root login disabled, source-restricted; NTP is
      healthy (TOTP ±30 s, host-policy ±5 min, upgrade preflight < 2 s).
- [ ] Backups exist, verify without decryption, are copied off-host, and the encryption key is
      stored offline; a restore drill has been performed into quarantine and reconciled.
- [ ] `meshctl doctor`, `meshctl keys status`, console Security (active sessions, trusted
      devices, permissions), and audit review show nothing unexpected; no device is left
      `disabled` with an invalid node without a reset/enroll plan.
- [ ] Nothing was "fixed" by disabling TLS checks, pin validation, the bootstrap fingerprint
      confirmation, or the host RFB/policy guard.
