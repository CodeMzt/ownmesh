# Server and maintenance troubleshooting

English · [简体中文](../zh-CN/troubleshooting/server-and-maintenance.md)

Covers host-agent policy/pins/leases, Caddy/ACME/TLS, Headscale, Compose/Docker, maintenance
freeze, SQLite, restore quarantine reconciliation, readiness, and capacity/time issues. Design
references: [design 10 §5.1–§5.6, §6](../design/10-deployment-and-operations.md),
[design 04 §5–§6](../design/04-security-trust-model.md),
[design 12 §3.4–§3.5](../design/12-quality-testing-release.md);
acceptance IDs G2-02, G2-05, G2-08, G3-03, G3-08, D-01..D-03, C-01.

> **Current status.** `meshctl` local helpers are real and tested; real Docker/Compose,
> Headscale, Caddy ACME with the pinned DNS module, cross-UID Linux runtime, and restore drills
> against a real control DB/Headscale are **not verified**. Commands such as `meshctl status`,
> `meshctl caddy apply-config`, `meshctl upgrade`, `meshctl device ...`, `meshctl target ...`
> do not exist in the current CLI skeleton (some are placeholders exiting 4).

## Host-agent policy fetch fails / SSH auth denied after restart

**How it works:** the agent polls `GET https://internal.<origin>/internal/v1/host-policy?nonce=<32
lowercase hex>` (default every 15 s, ≤ 30 s) with a fresh CSPRNG nonce. Target auth requires the
rightmost forwarded overlay source address to match an active `targets` row. The signed lease is
120 s default (≤ 300 s max); the host verifies at least one signature under a persisted
pre-existing pinned key (unknown witnesses ignored; duplicate `kid`, pinned-but-invalid
signature, unknown fields, invalid pins fail closed). Grants, peers, and leases are memory-only.
After any restart, no SSH authentication is possible until a fresh nonce-bearing lease is
verified with persisted pins.

**Likely causes**

- `internal.<domain>` unreachable from the host (overlay down, signed DNS rule missing,
  Caddy internal vhost not proxying, control plane down) or TLS/CA mismatch (`control_ca`).
- Target device not `active`, no active `targets` row, or its overlay source address no longer
  matches the target's pinned addresses (re-enforcement after reset/re-enrollment).
- Verification failures: `signature_verification_failed`, `no_pinned_signature`,
  `key_not_eligible` (pinned key outside `[not_before, not_after]` at wall-clock time),
  `key_resurrected` (tombstoned kid re-announced), duplicate `kid`; clock skew beyond ±5 min for
  `issued_at`/expiry; lease reuse/nonce reuse (409).
- The host was offline past the key overlap window; or `policy-keys.json` is missing after
  initialization/corrupt, so the agent fails closed and never falls back to installation pins.
- The control plane has no real Headscale adapter and the current tree has no packaged agent
  service; the host-policy endpoints are implemented and tested at the API level only.

**Safe diagnosis**

1. Host-agent logs (JSON lines on stderr or `audit_file`): `policy_fetch_failed`,
   `policy_verification_failed`, `auth_failure`, `lease_expired`, `clock_step_detected`,
   `policy_revision_changed`. Audit events carry principal/session/channel/code/reason without
   secrets.
2. Check overlay connectivity and DNS resolution of `internal.<domain>` on the host, NTP, and
   that the host can reach the control plane's internal vhost; check the host-agent config
   (`internal_origin` must be `https` except loopback http or explicit test flag;
   `poll_interval` ≤ 30 s, `max_policy_ttl` ≤ 300 s).
3. Operator: verify the target has an active `targets` row and the source address appears in
   signed inventory; check control-plane `/internal/v1/host-policy` logs and that responses are
   multi-signed by active + every retiring host-policy key during overlap. The design's
   `meshctl target list`/`doctor overlay` are not implemented in the current CLI.
4. Never bypass by starting a shell, rewriting `authorized_keys`, or disabling policy checks;
   the agent exposes no shell/forwarding/direct-tcpip by design.

**Fix**

- Restore overlay/DNS/NTP/control-plane reachability and restart the agent so it fetches a fresh
  nonce-bearing lease; rotate/re-enroll keys if the host was offline past overlap. If pin state
  is corrupt, re-enroll the host (see next section). Lease expiry closing channels is by design.
  References: `services/host-agent/README.md` "Policy fetching, verification, and monotonic
  lease", G2-04, G3-03, design 10 §5.4.

## `policy-keys.json` missing, corrupt, or re-enrollment required

**Path and rules:** Linux `/var/lib/ownmesh/host-agent/policy-keys.json` (file `0600`, dir
`0700`); Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL restricted to the
service identity/SYSTEM/administrators). Contents: schema version 1, immutable public key
bindings for host-policy and password-ticket keys (`kid`, `purpose`, `public_key`, `not_before`,
`not_after`), `status` `pinned|retired` with tombstones, and display-only
`last_policy_revision`. No secret keys, grants, peers, or lease deadlines. Writes are
temp+fsync+atomic rename(+dir fsync), `0600`/`0700` on POSIX. Initial pins apply only on
genuine first boot (no state file and no `.initialized` marker); afterwards a missing or corrupt
state file fails closed and never falls back to installation pins.

**Symptoms:** `policy_verification_failed` with `key_not_eligible`/`no_pinned_signature`/
corrupt-state errors; agent fails to start; after any restart no lease can be verified.

**Safe diagnosis**

- Run `meshctl host-agent verify-pins <path>` (validates structure, public-key encodings,
  timestamps, duplicate kids, and forbids secret/grant fields; exit 3 on failure). Inspect the
  file's ownership/mode on Linux (`0600`/`0700`, service account/root) or ProgramData ACL on
  Windows. Compare pinned key objects with the active/retiring keys from
  `meshctl keys pins --purpose host-policy|password-ticket` and `keys-manifest.json`.
- Do not share the whole file publicly if you do not need to; it contains only public pins and
  tombstones, but is still host state.

**Fix**

- Fix ownership/ACLs/modes; fix NTP. If the file is truly corrupt (not merely wrong perms) or
  keys are lost, re-enroll the host: remove the corrupt state and generate fresh first-boot pins
  with `meshctl host-agent init-config --config <deployment.toml> --out <config> --pins-out
  <pins>` (it refuses to overwrite existing pins; `policy-keys.json` must not be hand-edited),
  then enroll the target (Fresh `enroll-target`) and update grants explicitly. Never force
  fallback to stale installation pins and never re-announce a tombstoned kid. References:
  `services/host-agent/README.md` "Persisted pin state", `tools/meshctl` tests, G3-03.

## Host-agent restart requires a fresh lease (expected) / channel denied

- **Restart:** grants, peers, and leases are memory-only; after startup the agent must fetch a
  fresh nonce-bearing verified policy lease before any SSH. This is expected, not a bug. If the
  policy fetch fails, the host stays unavailable until connectivity is fixed.
- **Channel denied / `exec_denied` / `forwarding_denied` / `sftp_denied`:** the client asked for
  something outside the allowlist or lacking a capability: only subsystems `sftp` (read-only),
  `ownmesh-transfer`, `ownmesh-rfb` and fixed exec commands `ownmesh-fileop-v1`,
  `ownmesh-clipboard-v1`, `ownmesh-rotate-v1` exist; shell, PTY, env, arbitrary exec, X11/agent
  forwarding, remote/Unix forwarding, `direct-tcpip`, SFTP write/create/truncate/rename/remove/
  symlink/readlink, hidden or internal names (`.ownmesh-part-*`, `.ownmesh-trash*`), and raw VNC
  access are rejected. Capability gating: sftp needs files read or write; transfer/file-op need
  `files=write`; rfb needs remote view/control; clipboard needs control + clipboard; rotate needs
  control. Check client version/allowlist and the grant; compare the host-agent fixed exec
  literal names with the client crate constants (README notes they must be reconciled). Do not
  use a shell to test the host. References: `services/host-agent/README.md` "SSH server and
  channel policy", UX-07/UX-08, G2-11/G2-12.

## Caddy configuration, ACME, or TLS problems

- **Config change has no effect / admin API call fails:** Caddy runs with `admin off`; there is
  no `127.0.0.1:2019` listener or admin socket in any profile. Apply changes as validate →
  atomic replace → restart (`meshctl caddy apply-config` is the design command, not implemented
  in the current CLI). `ss -ltnp` must show no 2019 listener; every server must declare
  `protocols h1 h2`, and `ss -lunp` must show no Caddy UDP 443 (UDP 443 belongs to
  `egress-proxy` HY2). Self-checks in `meshctl config validate --strict` cover admin off,
  protocols, no UDP/2019/8003, portal and `hs` allowlists, and overlay source matching.
- **ACME wildcard issuance fails:** DNS API/RFC 2136 rejected the `_acme-challenge.<domain>` TXT
  record, wrong zone, CAA denies the CA, or `secrets/caddy/acme-dns.env` was never populated
  (bootstrap writes a comment-only placeholder). Inspect `_acme-challenge.<domain>` TXT, CAA,
  provider credentials and Caddy logs. The rendered Caddy JSON uses `{env.*}` placeholders for
  the `rfc2136` provider fields and the pinned module's exact field names are **unverified**;
  verify the module was built into the image with the pinned version. Renewal starts 30 days
  before expiry; failure keeps serving the old cert. `meshctl doctor` (no `tls` subcommand in
  the current CLI) checks egress pin expiry and basic state only.
  Switch to `internal-ca` only for lab/offline. Do not add HTTP-01 or per-name DNS-01 for
  overlay-only names.
- **TLS mismatch / expired:** wrong vhost, stale Caddy volume, expired DNS-01 token, or a client
  hitting public DNS for an overlay name. Compare served and configured certificates; check
  NTP; re-render and restart Caddy; remove any public `admin`/`internal` DNS record. Clients
  must not bypass warnings. References: design 10 §4.1–§4.2, §5.6, G2-02, G2-05, D-01.
- **Portal/vhost returns the wrong thing:** public `mesh.<domain>` serves only `/sub/*`,
  `/usage/*`, `GET /api/v1/well-known/mesh`, `GET /api/v1/bootstrap/<32 lowercase hex>`, and
  ACME; `/`, other `/api/*`, malformed bootstrap paths, and `/healthz` return 404. `hs.<domain>`
  serves only the rendered Headscale allowlist and returns 404 for management gRPC/API/metrics/
  debug/swagger/unknown paths. `admin`/`internal` are served only on the shared 443 listener from
  overlay sources. The bootstrap lookup is absent from admin/internal/loopback/egress.

## Headscale unreachable or returning errors

- **Likely causes:** Headscale container not running/healthy, `headscale-data` volume
  missing/corrupt, loopback `127.0.0.1:8080` not reachable, `headscale.api_key` missing/wrong
  (`0400` `10001:10001`), `hs.<domain>` route allowlist not matching the pinned Headscale
  version, or clock/DB problems. The control plane currently has **no real Headscale adapter**
  (tests use `FakeHeadscale`); outbox node deletion/expiration jobs are not dispatched.
- **Symptoms:** `503 headscale_unavailable`, `504 headscale_timeout`, `409 headscale_conflict`,
  enrollment/revocation stuck pending, join profiles never adopting addresses, `hs` public
  routes failing.
- **Safe diagnosis:** Headscale logs and `/health` on loopback `127.0.0.1:8080`; control-plane
  logs; verify `hs.<domain>` TLS and only the pinned allowlist; confirm Headscale gRPC `50443`
  is operator-private or disabled and never proxied; verify `headscale.api_key` permissions.
  Do not expose Headscale management gRPC, `/api/v1`, `/metrics`, `/debug`, `/swagger` publicly.
- **Fix:** start/repair Headscale and its volume, fix the API key file, align the pinned
  Headscale version/allowlist. Never configure overlay addresses by hand (Headscale allocates
  sequentially; OwnMesh adopts). If a node/address conflict is reported, fix the allocation
  prefix/state and re-enroll; do not edit the control DB. References: design 10 §4.1, §4.4,
  §5.6, G2-05, G2-07.

## Compose / Docker issues

- **Not verified:** no image has been built; `docker compose config --quiet` is skipped with
  `CFG090` when Docker is absent; the egress image is a stub (entrypoints exit 70 because
  Hysteria 2/GOST binaries are not vendored); the control-plane image entrypoint is a stub until
  the app is copied/installed; the Caddy image needs Docker plus the pinned DNS module
  build-arg; overlay-client join injection is pending.
- **Image lock:** `deploy/images.lock.example.toml` digests are synthetic (`resolved = false`,
  `CFG092`); replace with the signed release lock. GIDs defaulting to 21001/21002 trigger
  `CFG091`; allocate real `ownmesh-http`/`ownmesh-egress` groups and pass/record GIDs.
- **Start failures in the target design:** bind-backed named volumes under
  `${MESH_STATE_ROOT}/volumes/*` and `${MESH_STATE_ROOT}/egress-tls` must exist (host-prep or
  bootstrap); runtime dirs must have the exact owners/modes; Compose files are generated from
  `meshctl.compose_render` and must not be hand-edited; every service uses `network_mode: host`
  with no `ports:` and no bridge networks; read-only rootfs; per-service `user:`.
- **Safe diagnosis:** re-render (`meshctl config render`), validate strictly, run Compose
  `config --quiet` on a Docker host, inspect container logs and `ss -lunpt` ownership. Do not
  add published ports, bridge networks, Docker socket mounts, `:latest`, or extra capabilities.
  Never run `meshctl validate`-suppressed config in production. References:
  [deploy/README.md](../../deploy/README.md), D-01, C-01, `tools/meshctl/README.md`.

## Maintenance freeze (`503 maintenance_in_progress`) or backup helper failure

- **Expected during backups:** the helper calls `POST /ops/v1/maintenance/freeze` on loopback
  `127.0.0.1:8003` with `secrets/ops.token`; mutations return `503 maintenance_in_progress` with
  `Retry-After: 5`; reads, health, egress auth, host-policy, and ops stay; hub publication is
  suspended; renewal/mismatch returns 409. The freeze auto-expires (TTL 60–600 s, default 600 in
  `backup create`), is cleared on control-plane restart with audit, and thaw is idempotent for
  the matching `freeze_id`. `maintenance_freeze` is a setting name, never an API error code.
- **Stuck freeze / helper failure:** helper killed, Headscale quiesce/start failed, thaw not
  called, disk full, or the helper could not read `ops.token`. Symptoms: mutations keep
  returning `503 maintenance_in_progress`, Headscale left stopped, partial backup files.
  Diagnosis: helper logs; `settings.maintenance_freeze` value/expiry (read-only inspection);
  Headscale container state; `secrets/ops.token` exists with `0400` `10001:10001` in the
  read-only root (never auth-secrets). Fix: re-run `meshctl backup create` (idempotent), release
  the old freeze with `meshctl backup thaw --freeze-id <hex> --state-root <root>`, confirm
  Headscale restarted, free disk; partial outputs are removed by the helper on failure. Do not
  update the `maintenance`/`settings` tables by hand. References: design 10 §5.2, G3-08,
  `tools/meshctl/README.md`.

## `database is locked` / `database_busy` / `database_full`

- **Likely causes:** long backup/freeze, migration, an external SQLite client, network
  filesystem (NFS/SMB unsupported; state root must be local), slow disk, or disk full. The
  control plane uses SQLite WAL, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout`, a single
  writer with `BEGIN IMMEDIATE`, and `query_only` readers; readiness stays 200 for lock/busy
  conditions but operations return `503 database_busy`/`database_full`.
- **Safe diagnosis:** control-plane logs and `/metrics` (`ownmesh_sqlite_lock_wait_seconds`);
  confirm local filesystem; inspect freeze expiry and helper activity; check disk space.
  `meshctl doctor --config ... --state-root ...` checks basic config/state (it does not check
  DB locks).
- **Fix:** stop external SQLite clients; let the backup finish or abort the stuck freeze with
  its id; move state off network filesystems; free disk; never run `sqlite3` writes against the
  live DB and never delete the WAL files manually. If corruption is suspected, take/verify a
  backup and use the restore-quarantine path. References: design 10 §5.6, `test_db.py`.

## Restore quarantine stuck / `restore --quarantine` fails

- **Expected state after restore:** `restore_state.quarantined=1` (or
  `OWNMESH_RESTORE_QUARANTINE=1`); admin limited to `GET /api/v1/restore/status`; mutations
  `503 restore_quarantined`; portal profiles/lookup blocked; egress auth denied; host policies
  short empty grants; `/readyz` `503 not_ready` `mode:"quarantined"`; console banner.
- **Reconciliation:** `meshctl restore --quarantine --target-dir <restored-root>
  --admin-password-env VAR [--confirm-node ID ...] [--headscale-url URL]` rotates keys
  (target-authority, host-policy, password-ticket, audit-archive, master, egress tokens/stats,
  ops token), replaces the admin verifier and TOTP, bumps `master_key_epoch`, erases restored
  issued bundles, clears sessions/challenges/tickets/idempotency/device keys/tokens/credentials/
  join tokens/host policies/inventory docs, deletes targets and target certificates, resets
  non-revoked devices to `pending` (revoked stay revoked) and egress to `pending`, reconciles
  Headscale nodes keeping only `--confirm-node` ids, and only then lifts quarantine. Failures or
  unreachable Headscale leave quarantine active and exit 4; resume markers prevent double
  rotation/epoch bumps. Composite restores update the egress marker after token propagation
  with an explicit note that egress TLS renewal/re-registration remain manual.
- **Safe diagnosis:** check the command output/JSON, failed step and logs; verify Headscale
  loopback API and API-key file (`<control-root>/secrets/headscale.api_key`); confirm
  `--headscale-url` (default `http://127.0.0.1:8080`) and `--confirm-node` ids. In split
  composites, complete control reconciliation and then the manual egress steps.
- **Fix:** fix the failing dependency and re-run (idempotent resume). Never delete markers,
  clear the quarantine flag, or edit DB rows by hand. After lifting: re-enroll every device and
  host with new bundles, register egress again, verify audit chain and revoked principals, and
  confirm restored bootstrap lookups return the uniform 404. References:
  [backup and restore](../self-hosting/backup-restore-and-keys.md), `tools/meshctl` tests,
  design 10 §5.2, D-11/D-12/D-13/D-38/D-39.

## Readiness failures, disk pressure, clock or certificate expiry

- **`not_ready` (503):** `/readyz` reports only process servability (config loaded, DB
  open/writable, schema at head, writer alive, signing keys loaded); dependency outages
  (Headscale, egress pending/active/degraded, traffic collector) are reported under
  `dependencies` and never change the status. If `/readyz` is 503, check config load errors,
  DB path/permissions/free space, Alembic schema at head, and signing key files
  (`secrets/signing/*`, `master.key`, `0400` `10001:10001`); check control-plane startup logs.
- **Disk pressure:** provider alert at < 15% free or projected to fill within 7 days. Prune
  images/logs, move backups off-host, check retention; state root growth is mostly SQLite,
  traffic buckets, audit, logs, and images.
- **Certificate expiry:** renew via Caddy (DNS-01 credentials/CAA/TXT); egress certs renew in
  `egress-ctl` before expiry (same-key keeps the pin); a certificate below 14 days remaining is
  an alert condition. `meshctl doctor` checks egress pin expiry only.
- **Clock skew:** NTP everywhere: TOTP ±1 step (30 s), host-policy `issued_at`/expiry ±5 min,
  host lease uses monotonic clocks and closes on backwards/step anomalies; upgrades preflight
  requires < 2 s skew. Fix NTP before chasing other auth/policy errors.
- **Logs/metrics/alerts:** structured JSON with redaction; audit is a hash chain pruned only
  after a signed archive (export tooling not implemented); Prometheus alert rules
  (`deploy/alerts/ownmesh.rules.yml`) are not included in this repository; the product has no
  outbound notifications or telemetry. References: design 10 §5.5–§5.6, §6.
