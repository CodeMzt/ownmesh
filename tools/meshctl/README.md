# meshctl — OwnMesh operator CLI

For a new control host, [single-host setup](../../deploy/SERVER.md) combines image preparation, bootstrap, DNS configuration and first boot. Preview with `meshctl up --domain example.test --email ops@example.test`. Apply requires an explicitly supplied release lock and DNS credentials. Egress registration remains separate.

`meshctl` provides the operator-facing local helper commands implemented for M0.5/M2 from
`docs/design/01 §6`, `02 §3/§5`, `04`, `10 §2–§5`, `12`, `14` and the G3/G4 decisions:
configuration validation/rendering, first-install bootstrap, host-side key status/rotation
plans, the host-side backup helper (freeze/thaw client, encrypted archives, signed manifests,
restore), restore-quarantine reconciliation, host-agent pin helpers, and `doctor`. It also
exposes explicit placeholders for commands that require the control-plane admin API or the
Compose/egress runtime. It is **not** a complete deployment orchestrator; the Commands table
and `--help` output are authoritative, and the status section below separates runnable
helpers, integration still in progress, and undelivered commands.

It is Python 3.12 (`typer` + `cryptography` + `argon2-cffi` + `jsonschema` + `PyYAML` +
`httpx`). Nothing here connects to production, reads `~/.ssh`, or ships real domains, keys or
credentials. Examples use `example.test` and synthetic image digests.

```powershell
# Windows dev setup from the repository root (Linux hosts use .venv/bin/python)
py -3.12 -m venv tools\meshctl\.venv
tools\meshctl\.venv\Scripts\python.exe -m pip install -r tools\meshctl\requirements.txt
$env:PYTHONPATH = (Resolve-Path tools\meshctl)
tools\meshctl\.venv\Scripts\python.exe -m meshctl --help
# console script after `pip install -e tools\meshctl`:
#   tools\meshctl\.venv\Scripts\meshctl.exe --help
```

`.venv/` is ignored by both the root `.gitignore` and `tools/meshctl/.gitignore`.

Integration evidence is recorded in [Linux report 3](../../docs/reviews/linux-integration-report-3.md),
[Linux report 4](../../docs/reviews/linux-integration-report-4.md) and the
[real recovery drill](../../docs/reviews/restore-drill.md); this README does not track
transient test totals. The Caddy image includes RFC2136 v1.0.0.
In ACME mode supply `ACME_DNS_NAMESERVER` (host:port), `ACME_DNS_TSIG_KEY_NAME`,
`ACME_DNS_TSIG_KEY` and `ACME_DNS_TSIG_ALGORITHM` via the Caddy-only
`secrets/caddy/acme-dns.env` mount; use `meshctl secret set acme-dns --stdin`
to validate those four KEY=VALUE lines and write the file atomically (0400
`20001:20001`, values never echoed). Keep it out of source control. R13 records
a real Let's Encrypt DNS-01 (rfc2136) production issuance and its boundaries.

## Commands

The adopted CLI help (`meshctl --help` and `<command> --help`) is the option reference;
this table summarizes implemented behavior.

| Command | What it really does | Exit codes |
|---|---|---|
| `meshctl config init [--out PATH] [--force]` | Writes the commented `deployment.example.toml` (or `deployment.toml` when `--out` is an existing directory). Refuses to overwrite existing files without `--force`. | 0, 2 |
| `meshctl config validate [--strict] [--config PATH] [--profile single-host\|control\|egress] [--json] [--image-lock PATH] [--no-compose]` | Validates against `contracts/config/deployment.schema.json` (draft 2020-12, unknown keys rejected), explicitly reports removed keys (`CFG040`), then applies semantic rules: hosts are distinct strict subdomains, overlay IPv4 `/16–/24` inside `100.64.0.0/10` and IPv6 `/48–/64` canonical/aligned inside `fd7a:115c:a1e0::/48` (so `fd00:64::/48` is rejected), distinct four origins, per-profile `egress_auth_url`, magic DNS suffix, port conflicts, traffic stale/retention, refresh interval 15m–24h, paths (absolute, no `..`, backup not inside secrets), `allow_private_targets=false`, supported ACME mode/DNS provider, secret-looking values rejected. `--strict` also renders in memory, validates rendered `control.toml` against `control.schema.json` + semantics (four distinct origins, loopback binds, cidrs, session bounds, pending egress URL/pin), self-checks Caddy (`admin off`, `protocols h1 h2`, no UDP/2019/8003, portal allowlist, hs allowlist, overlay source matcher), checks Compose invariants, checks image-lock digests (`sha256:<64hex>`, no `:latest`), self-checks the rendered egress plan (UID split 10002/10003, HY2 public wildcard UDP, SOCKS/metrics on the adopted-overlay placeholder, loopback-only stats 21090/21091, ctl allowlist [8002,21090,21091] + internal 443 + DNS 53, firewall deny ranges), and runs `docker compose config --quiet` when Docker is available (otherwise warning `CFG090`; `--no-compose` skips this check). JSON output uses `{code,path,message,hint,severity}`. | 0 valid, 2 errors |
| `meshctl config render --config PATH --out-dir DIR [--profile ...] [--http-gid N] [--egress-gid N] [--image-lock PATH]` | Renders non-secret runtime files: `control.toml`, `caddy/caddy.json`, `headscale/{config.yaml,allowlist.json}`, `egress/{egress-proxy.toml,egress-ctl.toml,firewall-matrix.json,firewall.nft}`, `overlay/join.template.json`, `.env`, `deployment.lock.json`, `render-report.json`, `compose/*.yml`. Never generates/reads/embeds secrets. GIDs persist across renders via `deployment.lock.json`; hand edits to `.env` are detected, flagged (`CFG095`) and discarded. | 0, 2 |
| `meshctl bootstrap [--apply] [--config ...] [--state-root DIR] [--with-egress] [--with-totp] [--admin-password-env VAR \| --admin-password-stdin \| --admin-password ...] [--json]` | **Dry-run by default**; `--apply` creates the state tree with best-effort modes (root on Linux also chowns and creates missing `ownmesh-http`/`ownmesh-egress` groups via `groupadd`), renders config into `<state_root>/config`, generates `master.key` (43-char base64url of 32 bytes), distinct Ed25519 signing seeds (`signing/host-policy-*`, `password-ticket-*`, `target-authority-*`, `audit-archive-*`), host-side backup signing key (`<backup_key_dir>/backup-signing-<kid>.key` + `.pub.json`), `ops.token` only in the immutable root, egress service/metrics token copies (control verify copy + egress copy, independent values), `headscale.api_key`, comment-only `secrets/caddy/acme-dns.env` placeholder, Argon2id PHC `admin.verifier` (m=65536 KiB, t=3, p=1, 16-byte salt, 32-byte tag) and optional `admin.totp` with one-time `otpauth://` URI. Existing secrets are never overwritten (idempotent; existing verifier kept and flagged). `--with-egress` adds P-256 self-signed HY2/metrics pairs, SPKI `pins.json`, local join-token file + an integration plan noting control DB `egress_join_tokens` must record its hash. No password is printed or defaulted. | 0, 1, 2 |
| `meshctl keys status [--secrets-dir DIR \| --state-root DIR] [--backup-key-dir DIR] [--json]` | Scans signing and backup signing key files, validates raw 32-byte seeds, derives public keys + `sha256:<hex>` fingerprints, validates `master.key` and token files, compares with `secrets/keys-manifest.json`, reports missing/mismatched/loose-mode keys. Never prints private material. | 0, 3 issues |
| `meshctl keys rotate <purpose> [--overlap 7d] [--plan-only] [--promote] [--json]` | Purposes: `host-policy`, `password-ticket`, `target-authority`, `audit-archive`, `backup-signing`, `instance-master`, `egress-tls`. Signing purposes write a new key file and update `keys-manifest.json` (old key `retiring` with `overlap_until`; `target-authority` new key is `next` only, old stays `active` until promotion/reissue) and write `secrets/rotation-plans/rotation-*.json` describing exactly which control-plane DB/announcement steps remain (`status: awaiting_control_plane_integration`). It never edits `control.db`. `instance-master` writes `master.key.new` + plan (SQL for epoch bump/bundle erasure); only explicit `--promote` swaps files and archives the old key. `egress-tls` is **not** performed by the helper; it writes the staged-pin plan and exits 4. | 0, 2, 4 (egress-tls) |
| `meshctl secret set acme-dns --stdin [--state-root DIR] [--json]` | Reads `KEY=VALUE` lines from stdin, accepts only `ACME_DNS_NAMESERVER`, `ACME_DNS_TSIG_KEY_NAME`, `ACME_DNS_TSIG_KEY`, `ACME_DNS_TSIG_ALGORITHM`, validates all formats, and atomically writes `<state_root>/secrets/caddy/acme-dns.env` (`0400`, `20001:20001`). Never echoes values; `--json` emits only `keys` and the file `sha256`. | 0, 2 |
| `meshctl keys pins --purpose host-policy\|password-ticket` | Prints active public key objects (`kid`, `public_key`, `not_before`, `not_after`) for initial host-agent pins. | 0 |
| `meshctl backup init-key` | Creates `<backup_key_dir>/backup-encryption.key` (32 random bytes as 43-char base64url, `0400`) if missing. Copy it offline. | 0, 1 |
| `meshctl backup create --state-root DIR [--node single-host\|control\|egress] [--ops-url ...] [--ops-token-file ...] [--freeze-ttl 60..600] [--headscale-quiesce-cmd CMD --headscale-start-cmd CMD] [--skip-headscale] [--skip-freeze --backup-id HEX32]` | Acquires an exclusive backup lock, freezes via `POST /ops/v1/maintenance/freeze` (bearer token from `secrets/ops.token`, never auth-secrets), snapshots `control.db` with the SQLite online backup API after quiesce hooks, snapshots Headscale DB (with operator-supplied stop/start hooks, or live with a warning), copies secrets/config/auth-secrets/egress-tls/egress-state trees (symlinks refused), thaws in `finally`, encrypts **before** hashing, writes `backup-<id>-<node>.tar.gz.enc` (0600), detached manifest and Ed25519 signature. Failures remove partial outputs, release the lock and thaw. Egress nodes require the shared `--backup-id` and skip freeze by default. | 0, 1, 2 |
| `meshctl backup verify (--manifest PATH ... \| --archive PATH)` | Verifies the detached manifest signature with an offline-pinned backup signing public key (`--public-key`, `--public-key-file`, `--backup-key-dir`, or `--signing-key` convenience) and each ciphertext's size/SHA-256 **without decryption**. Composites are verified recursively (node manifest hash, shared `backup_id`, roles). Never needs the encryption key. | 0, 3 |
| `meshctl backup combine --manifest control.json --manifest egress.json --out-dir DIR` | Verifies both node manifests/artifacts and writes a signed composite manifest for split `control` + `egress` backups sharing one `backup_id`. | 0, 1 |
| `meshctl backup restore --file ARCHIVE \| --manifest M --key-file KEY --target-dir DIR [--public-key-file ...]` (alias `meshctl restore --file ...`) | Verifies signature before touching the key/ciphertext, checks schema version ≤ supported, decrypts, safe-extracts (path traversal/symlink/device members rejected), runs SQLite `integrity_check`, refuses high-water rollback (settings.inventory_rev / subject sequences / target certificate revisions below the manifest), restores files, sets `restore_state.quarantined=1` when the table exists, writes `.ownmesh-restore.json` and **never lifts quarantine**. Composite restores unpack control/egress nodes under `nodes/<node>/`. | 0, 1, 2 |
| `meshctl backup thaw --freeze-id HEX` | Releases a maintenance freeze via the ops API (idempotent per control contract). | 0, 1 |
| `meshctl restore --quarantine --target-dir DIR --admin-password-env VAR [--confirm-node ID ...] [--headscale-url URL]` | Offline reconciliation of a quarantined restore: rotates `target-authority`, `host-policy`, `password-ticket`, `audit-archive` keys (old files moved to `quarantine/retired-secrets/`, DB `signing_keys` rows retired/inserted when the table exists), rotates `master.key`, replaces `admin.verifier` (required new password), re-enrolls TOTP when `admin.totp` existed or `--with-totp`, rotates egress tokens, legacy stats secret (if present) and ops token; in one SQLite transaction bumps `settings.master_key_epoch`, erases all restored issued bundle blobs (`erased_at`, NULL ciphertext/nonce/membership_key_enc; `issued→superseded`), clears sessions/challenges/tickets/idempotency/device keys/tokens/credentials/join tokens/host policies/inventory docs, deletes targets and target certificates, resets non-revoked devices to `pending` clearing addresses/preauth metadata (revoked stays revoked), resets egress registration to `pending`; reconciles Headscale nodes via loopback `GET /api/v1/node` + `DELETE /api/v1/node/{id}` keeping only `--confirm-node` ids; **only then** clears `restore_state.quarantined` and markers and writes `restore-plan.json`. Failures or unreachable Headscale leave quarantine active and exit 4; resume markers make retries continue without double-rotating keys or double-bumping the epoch. For composites, control reconciliation runs and the egress marker is updated after token propagation with an explicit note that egress TLS renewal/re-registration remain manual. | 0, 2, 4 |
| `meshctl egress join-token [--ops-url URL] [--token-file ...] [--bundle-dir DIR]` | Real call to `POST /ops/v1/egress/join-tokens` with the loopback ops bearer token; prints the one-time token once (optionally writing a split handoff bundle directory). | 0, 1 |
| `meshctl egress adopt --state-root DIR --role control\|egress [--node-id ID] [--identity-out FILE]` | Discovers/adopts the infrastructure overlay identity and writes the non-secret, tamper-evident identity file used by split `egress join`. | 0, 1, 2 |
| `meshctl egress join --state-root DIR [--bundle-dir DIR] [--identity-file FILE] [--join-token FILE] [--egress-ctl-bin PATH] [--dns-resolver IP:53 ...] [--control-overlay-ip IP ...]` | Implements the split bundle/identity flow: install handoff bundle and start overlay (`--bundle-dir` without identity), validate adopted identity/prefixes, verify firewall proof, render config, start/wait `egress-ctl`+`egress-proxy`, and poll registration to `active`. When `--join-token` supplies a replacement token, only `egress-ctl` is force-recreated (`--force-recreate --no-deps egress-ctl`) before the wait/start sequence so it reads the fresh token. | 0, 1, 2 |
| `meshctl device add --config deployment.toml --name NAME --platform PLATFORM --bundle-out NEW_FILE [--profile single-host\|control] [--state-root DIR] [--json]` | Local first client only. Run after `first-boot --apply`. The control service signs and stores the enrollment. A retry for the same pending client returns identical unconsumed bytes until expiry. The private file is created exclusively. Reports include the fingerprint and admin URL. Use the console for later devices. | 0, 1, 2 |
| `meshctl host-agent init-config --config deployment.toml --out FILE --target-id ID --target-name NAME --listen-address IP --files-root PATH [--pins-out FILE] [--secrets-dir DIR] [--platform linux\|windows] [--resolve-internal]` | Emit the Go runtime config with embedded `initial_pins`. Supply a Headscale-assigned address and an absolute path on the target. `--pins-out` exports installation metadata only. Keep `policy-keys.json` under the agent's control. | 0, 1, 2 |
| `meshctl host-agent verify-pins FILE` | Checks the CLI installation format only. It cannot validate the agent’s persisted state. | 0, 3 |
| `meshctl doctor [--config ...] [--state-root ...] [--security] [--ops-url ...] [--json]` | Basic environment/state checks (`RUN`, `CFG`, `SEC`, `TLS`, `NET` codes): Python ≥3.12, Docker presence warning, config strict validation, secrets scan, `ops.token` absence from `auth-secrets`, token independence, runtime dir modes (G4-01), egress pin expiry, optional ops `/healthz` and `/readyz` checks. `NET004` reports the running control plane’s last Headscale result. See [credential recovery](../../docs/troubleshooting/server-and-maintenance.md#headscale-service-credential). Explicitly lists what it did **not** verify (real listeners, DNS, containers). | 0, 3 |
| `egress register`, `egress status`, `meshctl device list/revoke`, `meshctl target list/enroll` | **Explicit placeholders** (exit 4): `egress register` is intentionally only an `egress-ctl` action; `egress status` and the `device`/`target` admin clients need the running control-plane admin API with Fresh session auth, which the current M0.5 CLI does not implement. (`egress join-token`, `egress adopt`, and `egress join` are implemented above.) | 4 |

If the target cannot resolve the internal hostname, add `--resolve-internal` on the
single-host control machine after first boot. This reads the adopted IPv4 from
the matching, unedited render in `<state_root>/config`. The agent uses that
address only for dialing and still verifies the original HTTPS hostname.
For split deployments or an unavailable render, download the configuration
from the admin console. Omit the flag for older agents that require DNS and
reject the optional `internal_address` field.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | runtime failure (I/O, HTTP/ops error, backup failure) |
| 2 | usage / configuration / validation error (bad flags, invalid `deployment.toml`, missing admin password) |
| 3 | verification failed (`backup verify`, `keys status`, `host-agent verify-pins`, `doctor` failures) |
| 4 | manual follow-up required (quarantine reconciliation incomplete/quarantined, deferred `egress-tls` rotation, unimplemented join/API commands) |

## Security model and on-host layout

- **No secret in rendered config.** `config render` writes only non-secret files; `.env`
  contains profile, state root, hostnames/ports, group GIDs, deployment lock hash and
  digest-pinned image references. It never emits tokens, keys, verifiers or passwords.
- **Immutable root** (`<state_root>/secrets/`, `0700`, files `0400`, owner `10001:10001` on the
  host): `master.key`, `signing/<kid>.key` (raw 32-byte Ed25519 seeds), `ops.token`,
  `headscale.api_key`. Per-service copies: `secrets/control/{egress.service_token,
  egress.metrics_token}` (control verify copies) and `secrets/egress/{...}` (egress-ctl
  copies), `secrets/caddy/acme-dns.env` (`20001:20001`, comment-only placeholder until the
  operator populates it), `secrets/headscale/` (`20002`), `secrets/overlay/control_url`
  (`20003`) and `secrets/egress/join.token` (`10003:10003` `0400`) during registration.
- **Host-side only** (`<backup_key_dir>`, default `/etc/ownmesh`, never inside `secrets_dir`
  and never mounted into containers): `backup-signing-<kid>.key` (`0400`), its `.pub.json`
  pin, and `backup-encryption.key` (`0400`, created lazily by `backup create`/`init-key`).
- **Writable auth-secrets** (`<state_root>/volumes/auth-secrets`, mirrors the `auth-secrets`
  volume mounted at `/var/lib/ownmesh/secrets`): `admin.verifier` (Argon2id PHC) and optional
  `admin.totp` (160-bit base32 seed). `ops.token` is never placed here.
- **Runtime directory ownership (G4-01)**: `<runtime_root>/control` = `/run/ownmesh/control`
  `0750 10001:ownmesh-http`; `<runtime_root>/egress` = `/run/ownmesh/egress`
  `0750 10003:ownmesh-egress` (egress-ctl provides `auth.sock`, `gost-auth.sock`, optional
  `proxy-stats.sock`, `0660`, peer UID 10002); `<runtime_root>/egress/proxy` =
  `/run/ownmesh/egress/proxy` `0750 10002:ownmesh-egress` (egress-proxy owns it and creates
  `control.sock`, `0660`, peer UID 10003; egress-ctl traverses through group membership).
  `--runtime-root`, `--state-root`, `--auth-secrets-dir`, `--backup-key-dir`,
  `--egress-tls-dir` exist so tests run in temp directories; production defaults match the
  Compose paths.
- **Host volume layout** (bind-backed named volumes in Compose): `<state_root>/volumes/
  {control-data,auth-secrets,headscale-data,caddy-data,caddy-config,egress-state,overlay-state}`
  and `<state_root>/egress-tls` (`0750 10003:ownmesh-egress`; `hy2/` cert `0644`/key `0440`
  group-readable by egress-proxy; `metrics/` dir `0700 10003:10003` with key `0400`).
- **Windows / non-root test mode**: POSIX modes and chown are best-effort/recorded only.
  `bootstrap` reports this in `limitations`; root on Linux applies ownership and can create
  missing groups (`groupadd --system --gid ...`). No group/user is modified when not root.
- **Keys at rest**: symmetric `master.key` is the HKDF root (32 bytes); Ed25519 keys are raw
  32-byte seeds interoperable with `cryptography.hazmat.primitives.asymmetric.ed25519` and
  the contract domain prefixes. `keys status` recomputes public keys and fingerprints from the
  private seeds; the manifest stores only public halves.

## Backup archive format v1 (explicit; AES-256-GCM instead of age)

Design 10 §5.2 uses age with an offline identity as the example. This M0.5 helper uses a
host-local symmetric key instead and records the format explicitly so nothing is confused:

```text
ciphertext file : "OMBK1\0" || nonce(12) || AES-256-GCM(key, plaintext=tar.gz, aad)
aad             : UTF8("OwnMesh backup v1\n" + backup_id + "\n" + node)
plaintext       : gzip tar of {metadata.json, control-data/control.db, headscale/state.sqlite,
                  secrets/..., auth-secrets/..., config/..., egress-tls/..., egress-state/...}
key             : 32 bytes from <backup_key_dir>/backup-encryption.key (43-char base64url, 0400)
```

- Filenames: `backup-<backup_id>-<node>.tar.gz.enc`, `...manifest.json`, `...manifest.json.sig`,
  and for split composites `backup-<backup_id>.composite.manifest.json` (+ `.sig`).
- The manifest records `backup_id`, `node`, `created_at`, `format_version`, `schema_version`,
  `inventory_rev`, `high_water{subjects,targets}`, `headscale_snapshot`, `logical_inputs`
  (SQLite/config files with SHA-256; secrets listed by name+size only, no hashes),
  `artifacts[{name,size,sha256}]` of the **ciphertext**, `crypto: "aes-256-gcm-v1"`, tool
  version, and signing kid. No secret values or host key paths appear in it.
- Signature: detached JSON `{kid, algorithm:"ed25519", canonical_json:"rfc8785-style-v1",
  signature}` over `canonical_json(manifest)` (RFC 8785-style profile reused from
  `contracts/version.json`). Signing uses the host-side `backup-signing-<kid>.key`.
- **Consequence / limitation:** the symmetric encryption key must be copied offline; losing it
  makes backups unrecoverable, and anyone holding both the server and the key file can decrypt
  backups. Replacing this with age (public recipient on the host, private identity offline) is
  the intended production step before M2; `verify` already needs no key and no decryption.

### Restoring the current control schema

The helper accepts the exact Alembic revision strings `0001_initial`,
`0002_traffic`, `0003_host_key_overlap`, and `0004_authority_overlap` and legacy numeric manifests for
those revisions. It checks
the revision in the restored SQLite file, both high-water maps and the
inventory revision. A control database is marked quarantined in private
staging before publication. Use a fresh directory. Restore never merges
an existing SQLite journal or follows a link in the destination tree.

Keep the restored service offline until the database and marker agree.
The control service reads integer restore timestamps, and signing key
validity is stored as epoch seconds. Before credentials are rotated, match
the restore ID and backup ID against the database. An interrupted Headscale
check leaves quarantine active. Re-run the same reconciliation to resume.
Use a separate loopback Headscale management origin containing only the
restored nodes. Validate the keep list carefully. Reconciliation deletes
every unconfirmed node and requires a second inventory read before release.
Recreate containers after atomically replacing file bind mounts.

The [real recovery drill](../../docs/reviews/restore-drill.md) documents the
service UID setup and remaining operational limits. To exercise the
control-plane migration in pytest set `OWNMESH_CONTROL_PYTHON` to the matching
control-plane Python executable.

## Rendering an egress node

The first render creates templates with unresolved identity fields. The Go agents
reject these templates until Headscale assigns the infrastructure node its ID and
addresses. For a single host, use the control node's identity. For a split
deployment, use the egress node's identity, set `--profile egress`, and omit
`control.egress_auth_url` from the example to select the internal HTTPS origin.

After adoption, supply the actual values to the renderer. Include IPv6 when
assigned. The ID and IPv4 must always be supplied together.

```sh
meshctl config render --config deployment.toml --out-dir "$STATE_ROOT/config" \
  --egress-ctl-bin /usr/local/libexec/ownmesh/egress-ctl \
  --egress-node-id "$HEADSCALE_NODE_ID" \
  --adopted-overlay-ipv4 "$NODE_IPV4" --adopted-overlay-ipv6 "$NODE_IPV6"
```

A repeated render reuses the binding only when the deployment digest, profile,
and previous `egress-ctl.toml` checksum still match. An explicit binding replaces
the entire tuple. The renderer validates the address ranges locally. Control
checks the tuple against Headscale during authenticated registration.

`egress-ctl` alone sees the read-only `/run/secrets/egress` directory. Initial
registration needs a valid one-time `join.token` there. The local bootstrap
token is inert until control records its hash. A node with a matching persisted
registration can restart without the token. The bootstrap certificate and key
paths are `egress-tls/{hy2,metrics}/{cert.pem,key.pem}`. If upgrading a legacy
bootstrap, stop both services and preserve each pair by renaming
`egress-tls.crt` to `cert.pem` and `egress-tls.key` to `key.pem` in its existing
directory. Bootstrap refuses to replace incomplete or legacy pairs.

Run `python -m pytest tests/test_egress_render.py` in `tools/meshctl` with Go
on PATH to check both strict Go loaders against freshly rendered files. This
test covers both profiles and the refusal of unbound templates. It uses no
network listeners or deployment credentials.

### Firewall generation and deployment gate

The **only** nftables generator is the Go `egress-ctl` binary from the same
build. Pass its trusted absolute path via `--egress-ctl-bin` on each render.
For split egress, also pass `--control-overlay-ip` for each adopted address
of the remote control node and `--dns-resolver` for each resolver endpoint,
including port 53. These options accept repeated arguments. For a single
host, omit DNS unless the controller actually needs it.

Check `egress_firewall` in the CLI JSON, `render-report.json` or
`deployment.lock.json`. The same status is in `egress/firewall-matrix.json`
under `firewall`. The matrix describes intended endpoints only.

| Plan | Meaning |
| --- | --- |
| `disabled` | The profile has no enabled egress node. |
| `blocked` | The identity or generator is missing. Keep both egress services stopped. |
| `rendered` | The generator produced a plan. Its SHA-256 is recorded. Kernel validation and enforcement remain outstanding. |

Pure Python bootstrap and render remain available before adoption. A
disabled or blocked render overwrites any previous `egress/firewall.nft`
with deliberately invalid input so a stale or empty plan cannot pass
`nft -c`. The CLI exits with an error if an explicitly requested generator
fails after adoption. Discard previous outputs after a failed render.

**A successful render never authorizes startup.** Kernel status remains
`not_checked`. Before starting either service, install the reviewed plan
in the target network namespace and verify live enforcement as described
in the [firewall guide](../../services/egress-agent/firewall/README.md).
Install the [host socket verifier](../../deploy/systemd/README.md) and check
`NET003` in `meshctl doctor`. It checks the verifier's peer UID, namespaces and
both file hashes. The two Go processes also verify their effective settings.
A skipped check provides no proof for an active node.

### Egress listeners and firewall plan

- `egress-proxy` (UID 10002) also binds loopback-only stats APIs: HY2 trafficStats
  `127.0.0.1:21090/tcp` and GOST API/metrics `127.0.0.1:21091/tcp`, authenticated with
  independent credentials. The controller creates `/run/ownmesh/egress/stats-auth.json`
  (`0640`, `10003:ownmesh-egress`). The proxy reads this runtime file via its
  supplementary group. It can reply to established stats connections on loopback.
  New connections from the proxy to loopback are denied.
- `egress-ctl` (UID 10003) narrow outbound allowlist: loopback `127.0.0.1:8002`/`[::1]:8002`
  (single-host egress-auth), overlay `internal.<domain>` TCP 443 (split registration/TLS),
  configured DNS resolver 53, and local stats ports `127.0.0.1:21090`, `127.0.0.1:21091`; all
  other loopback/private/link-local/CGNAT/overlay/metadata/multicast destinations are denied.
- Runtime sockets: `auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock` (provided by
  egress-ctl in `/run/ownmesh/egress`, dir `0750 10003:ownmesh-egress`, sockets `0660`, peer
  UID 10002) and `/run/ownmesh/egress/proxy/control.sock` (provided by egress-proxy in
  `/run/ownmesh/egress/proxy`, dir `0750 10002:ownmesh-egress`, socket `0660`, peer UID 10003,
  ctl traverses via group). Bootstrap sets directory ownership. The Go agents
  enforce the socket paths and peer UIDs at runtime.

## Implementation status: usable, integration in progress, planned

**Real, runnable local helpers:** `config init|validate|render`, `bootstrap` (dry-run by
default; `--apply` writes state), `keys status|rotate|pins`, `backup
init-key|create|verify|combine|restore|thaw`, `restore --quarantine` and the `restore
--file/--manifest` aliases, `host-agent init-config|verify-pins`, `doctor`, and `egress
join-token`. These are exercised by `tools/meshctl/tests/`: config schema/unknown/removed
keys/semantic validation and rendering (control.toml, Caddy JSON, Headscale YAML, egress
configs, firewall matrix/nft, `.env`/lock, Compose invariants and checked-in drift); bootstrap
dry-run/apply/idempotency/Argon2id/TOTP/P-256 pins/keys; key status/rotation plans/overlap;
backup freeze/thaw HTTP client against a local HTTP server (including 401/409/503
`maintenance_in_progress` and connection errors), quiesce/start hooks, SQLite
snapshot/integrity, AES-GCM round trip + AAD binding, manifest signing/tamper classes,
quarantine markers/high-water/rollback/newer-schema/unsafe tar, split composite backups and
CLI flows; quarantine reconciliation against a synthetic control DB and a fake Headscale API
including failure/resume idempotency and composite propagation; host-agent pins and doctor.

**Implemented helper behavior with integration still in progress or manual:** key rotation
writes host-side key files/manifests and `status: awaiting_control_plane_integration` plans;
it never edits `control.db`, and control-plane `signing_keys` announcements/multi-signing
remain unwired. For `instance-master`, only explicit `--promote` swaps the file; the DB
epoch/erase transaction is still a plan/SQL follow-up. `keys rotate egress-tls` does not
modify live TLS files and exits 4 (staged-pin rotation is delegated to `egress-ctl`).
`bootstrap --with-egress` creates local join-token material but the control DB
`egress_join_tokens` record remains an integration step. Backup uses host-local AES-256-GCM
instead of age; `restore --quarantine` leaves composite egress TLS renewal/re-registration
manual; `config validate --strict` skips the Docker Compose check with `CFG090` when Docker
is absent. Production ACME/DNS, systemd activation, split routing and clean-host recovery
remain independent deployment checks. Isolated Linux evidence is in [Linux report
4](../../docs/reviews/linux-integration-report-4.md) and the [restore
drill](../../docs/reviews/restore-drill.md); transient runtime totals are not repeated here.

**Explicit placeholders and planned / not delivered commands:** `egress register`,
`egress status`, `device list/revoke` and `target list/enroll` are explicit exit-4
placeholders; `egress register` is intentionally not a CLI action (only `egress-ctl` performs
it). `meshctl egress join-token`, `egress adopt` and the split `egress join` bundle/identity
flow are implemented (see the command table; R11/R12 evidence). The design-10 surface also
lists commands that are not delivered:
`meshctl up|down|status|upgrade|audit|admin|migrate-legacy|support bundle`, `meshctl caddy
apply-config`, and `meshctl egress rotate-token`. Applying egress-UID firewall rules and
`deploy/alerts/ownmesh.rules.yml` remain undone. Do not present any of these as operational.

## Relationship to Compose and deployment gates

`deploy/compose/compose.{single-host,split-control,split-egress}.yml` and `deploy/env.example`
are generated from `meshctl.compose_render`. A test asserts byte equality.
Review the [deployment sequence](../../deploy/README.md) and configure the
firewall socket before enabling egress. The isolated tests use a private
Docker network and their own CA. A deployment still requires a clean-host
run of the generated host-network templates and signed image locks; the M0.5
release gate remains open as recorded in the review records.

## Contract notes

- Schemas are loaded at runtime from `contracts/config/{deployment,control}.schema.json`.
- Defaults in `control.toml` follow `deploy/control.example.toml` and
  `contracts/config/README.md`; fields not mapped keep documented defaults.
- Image references in `.env` come from `deploy/images.lock.example.toml`, whose digests are
  synthetic placeholders (`status = "synthetic-example-unresolved"`, `resolved = false`) and are
  flagged by every strict validate/render (`CFG092`). Non-synthetic but unsigned/unresolved
  locks (for example an isolated R9 digest lock) are still flagged `CFG092` as unsigned and
  not a signed release manifest, without mislabeling their digests as synthetic placeholders.
  A generated `status = "release-unsigned"`, `resolved = true` lock is accepted by strict
  validation with a distinct unsigned-release `CFG092` warning (no error), but is still not a
  signed release manifest.
- Default GID placeholders (`21001` ownmesh-http, `21002` ownmesh-egress) are flagged (`CFG091`);
  real installs allocate them at bootstrap/host prep and render preserves them via `.env` +
  `deployment.lock.json`.
- Split profiles (`--profile control|egress`) require `control.egress_auth_url =
  https://<internal_host>/internal/v1/egress/auth`; the single-host loopback URL is rejected for
  split profiles (`CFG034`).
- For local checks run `tools/check_contracts.py` and `tools/check_repo.py` from the repository root.
