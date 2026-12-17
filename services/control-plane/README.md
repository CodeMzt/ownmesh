# OwnMesh control plane (M0.5 vertical slice)

FastAPI + SQLAlchemy 2 Core + SQLite (WAL, `synchronous=FULL`) implementation of the M0.5
trust, bootstrap, device, signed-inventory, host-policy, egress-control and ops contracts
from `docs/design/02`, `04`, `10`, `12`, `14`, `gpt-3-decisions.md` (G3-01/G3-02/G3-03/G3-08)
and the golden vectors in `contracts/protocol/vectors/`.

## Layout

```
app/
  config.py            strict control.toml + MESH__* env loader (four origins, binds, CIDR/TTL/rate bounds)
  errors.py            RFC 9457 problem details (status map mirrors contracts/protocol/errors.json)
  app.py               FastAPI factory, vhost/listener gate middleware and routes
  runtime.py           Runtime (DB, SecretStore, KeyService, Headscale adapter, EventHub, rate limiter)
  adapters/headscale.py  Headscale 0.27 HTTP client, identity checks, timeout and retry handling
  cli.py / __main__.py ownmesh-control operator helper (db/init/key/restore/serve)
  domain/
    canonical.py       RFC 8785-style canonical JSON (integers only, sorted keys, minimal escapes)
    crypto.py          Ed25519 encodings, HKDF, CSRF, egress credential, AES-256-GCM sealed bootstrap store, locators
    trust.py           client/host verifiers: inventory, host policy, tickets, target certs, bootstrap bundle
    password.py        Argon2id PHC + legacy scrypt (N=16384,r=8,p=1) first-login upgrade, atomic secret writes
    totp.py            RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 s, ±1 step, replay high-water)
  db/
    schema.py          SQLAlchemy Core tables/CHECKs/partial unique indexes + audit triggers (02 §5.3)
    database.py        PRAGMAs, single-writer BEGIN IMMEDIATE transactions, read-only snapshot connections
    migrate.py         programmatic Alembic runner (head `0004_authority_overlap`)
    migrations/        env.py, script.py.mako, versioned upgrades
  services/
    store.py           settings/revisions, audit hash chain, outbox, egress credential helpers
    secrets.py         immutable roots under secrets.dir + writable auth-secrets state_dir
    keys.py            signing keys (public DB / private 0400 files), document signing, key rotation
    devices.py         device CRUD, actions, Headscale address adoption, certificates
    headscale_jobs.py  durable node deletion and preauth cleanup worker
    traffic*.py        pinned metrics pull, replay-safe rollups, live and history queries
    reaper.py          bounded retention passes and expired bundle erasure
    bundles.py         bundle signing/sealing, G3-01 sealed store, lookup, /sub profiles, master-key rotation
    inventory.py       per-subject signed inventory documents/cache/ETag/304
    hostpolicy.py      host-policy leases, drain/quarantine empty policies, desktop-password tickets
    egress.py          egress credential auth, registration, TLS pin staging/retirement
    auth.py            admin verifier/TOTP, sessions/CSRF, pairing challenges, P-256 trusted keys, step-up, step-up budgets
    ops.py             maintenance freeze/thaw, egress join tokens, restore quarantine helpers
tests/                 pytest suite (vectors, config, DB, auth, bundles/portal, devices/inventory, host-policy, egress/ops, routing/quarantine, CLI)
```

## Environment and tests

A prepared `.venv` (Python 3.12) exists in this directory. To recreate it:

```powershell
python3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

Run the real test suite (SQLite via Alembic, real cryptography, Argon2id, TOTP, AES-256-GCM;
no network):

```powershell
.\.venv\Scripts\python.exe -m pytest
```

Tests use `tests/support.py` (`make_harness`) which builds a real `Runtime` over a temporary
directory with `app.config.write_test_config`-style settings, initializes secrets/keys, logs
in a seeded source device (`X-Forwarded-For: 100.64.0.10`) and talks to the real ASGI app
through `TestClient` for each listener/vhost (`admin`, `portal`, `internal`, `egress`, `ops`).
The vector tests load `contracts/protocol/vectors/*.json` directly and validate signatures,
fingerprints, locators, trust transitions and bootstrap schema/examples.

## Quick start (manual)

```powershell
# 1. Write a synthetic development config (do not use test keys/config in production)
.\.venv\Scripts\python.exe -c "from app.config import write_test_config; write_test_config(r'<tmp-dir>/ownmesh-dev')"

# 2. Migrate the database
.\.venv\Scripts\python.exe -m app.cli --config <tmp-dir>/ownmesh-dev\control.toml db upgrade

# 3. Initialize master.key, ops/egress tokens, base signing keys and the admin verifier
$env:OWNMESH_ADMIN_PASSWORD = "choose-a-strong-password"
# optional: $env:OWNMESH_TOTP_SEED = "<Base32 seed>"
.\.venv\Scripts\python.exe -m app.cli --config <tmp-dir>/ownmesh-dev\control.toml init

# 4. Serve the UDS app, the loopback egress-service listener (8002) or the ops listener (8003)
.\.venv\Scripts\python.exe -m app.cli --config <tmp-dir>/ownmesh-dev\control.toml serve --listener uds
.\.venv\Scripts\python.exe -m app.cli --config <tmp-dir>/ownmesh-dev\control.toml serve --listener egress
.\.venv\Scripts\python.exe -m app.cli --config <tmp-dir>/ownmesh-dev\control.toml serve --listener ops
```

`ownmesh-control` (console script in `pyproject.toml`) is equivalent to `python -m app.cli`.
Operator commands: `db upgrade|current`, `init`, `key list`,
`key announce-next-authority|promote-authority|transition-authority`,
`key add-host-key|activate-host-key|retire-host-key`, `restore status|enter-quarantine|clear-quarantine --confirm`,
`serve --listener uds|egress|ops|all`.

The Compose migration command runs `db upgrade --bootstrap-keys`. On an empty
signing table it checks the four active identities in the read-only meshctl manifest
against the local raw Ed25519 seeds. It uses only the mounted signing directory
and ignores host paths in the manifest. An existing signing table is left alone.
See [Linux integration report 3](../../docs/reviews/linux-integration-report-3.md)
for the isolated two-client, egress and quarantine checks.

The generated development config explicitly enables `FakeHeadscale`
(`runtime.fake_headscale.register_node(device_id, ipv4, ipv6?)`) and test/seed helpers.
An active enrolled admin source device is required before `POST /api/v1/session` password
login (the overlay source IP is resolved from the rightmost `X-Forwarded-For` entry on the
Unix-socket vhost). Production Caddy/socket directory ownership configuration is not built here.

## Headscale 0.27 integration

The control plane uses the [0.27.0 management API](https://github.com/juanfont/headscale/blob/v0.27.0/proto/headscale/v1/headscale.proto).
For a co-located Headscale, use these settings in `control.toml`.

```toml
[headscale]
base_url = "http://127.0.0.1:8080"
timeout_s = 2.0
retries = 1
circuit_open_s = 15

[development]
fake_headscale = false
```

Mount a valid Headscale API key at `<secrets.dir>/headscale.api_key` before starting the
runtime. On Linux the control-plane UID must own this regular file with mode `0400`.
Restart the control plane after rotation. A generated placeholder cannot authenticate to
Headscale. Keep this management endpoint private. Clients connect to the separate public
`server.headscale_url`. Setting `headscale.base_url=""` disables the integration. The
in-memory adapter requires both `development.fake_headscale` and `development.insecure_http`.

1. An authenticated admin issues `enroll` for a pending overlay device. A new device
   `dev_<suffix>` uses a dedicated local Headscale user `om-dev-<suffix>`. Existing
   `headscale_user` mappings are preserved. Reserve these users for OwnMesh only.
2. The client consumes its bootstrap bundle and joins with the single-use 15-minute
   membership key. The control plane stores identifiers and the sealed bootstrap material.
3. After joining, an admin invokes `recheck`. The first adoption requires exactly one
   unexpired node for the mapped user, the issued preauth ID, and unique in-prefix
   addresses. Subsequent checks use the pinned node ID and verify its owner. The next
   subscription refresh returns the final profile. Client hostnames confer no authority.
4. Egress registration checks the declared node and addresses against the mapped active
   infrastructure device. Its join token is consumed only after successful verification.

Headscale I/O runs outside SQLite write transactions. GET connection failures may retry
within the operation deadline. Key creation has a two-second upper bound and no automatic
retry. Three consecutive failures open the circuit. Readiness reports the last observed
dependency state, initially `unknown`, independently of local process readiness.

The UDS app in `serve --listener all` or `uds` dispatches `headscale_delete_node` and
`headscale_expire` jobs. Enrollment writes a compensation record before requesting a key
and removes it in the successful local commit. After an ambiguous timeout the worker looks
up unused keys for the dedicated user with the requested expiration, preserving the
currently issued key. Jobs retain only metadata and retry with capped backoff. An active
freeze or restore quarantine pauses cleanup. An in-flight Headscale mutation can return
`409` with `Retry-After` to a concurrent freeze request.

`tests/test_headscale.py` exercises the HTTP contract with an in-process mock transport,
including join-to-final profiles, malformed responses, deadlines and cleanup after a lost
response. See the [isolated Linux integration report](../../docs/reviews/linux-integration-report-4.md)
for the two-client join, data plane and cleanup checks. Production bootstrapping,
split deployment and public DNS validation remain separate gates.

## Egress traffic collection

Upgrade existing databases to `0004_authority_overlap` before serving. The collector uses the
authenticated registration's literal mesh IPv4 address, metrics port and dedicated
`metrics_spki_sha256`. On an older database the migration can recover this pin from a
matching registration audit record. If it cannot, repeat authenticated registration.
HY2 subscription pin staging grants no access to the metrics bearer. A changed metrics
key requires a new registration. The old traffic history survives registration.

The `register` request binds the metrics certificate. The subsequent `tls` stage request
identifies the HY2 key. Until a separate proxy pin is staged, profiles omit egress.
Re-registering the same node retains confirmed proxy pins. A different node starts
with an empty set. During migration only staged proxy pins traceable to the last
successful registration survive. If that registration cannot be established the
endpoint returns to `pending`. Downgrading drops traffic rollups and replay baselines.
Back up the database first. A metrics-only endpoint also returns to `pending` on
downgrade so a legacy server cannot publish the metrics key as a proxy pin.

The collector checks P-256 SPKI, IP SAN and validity on the connected TLS socket before
sending `egress.metrics_token`. The self-signed endpoint uses the enrolled key as its
trust anchor. Requests use HTTP/1.1 with a one-MiB response limit, no redirects or
ambient proxies. Disabled, pending, frozen and quarantined instances skip polling.
A failed pull leaves the latest sample intact and sets the dependency to `degraded`.
A new healthy sample returns it to `active`. The sample clock and counter baselines
survive restart. Replay of an already accepted timestamp never adds bytes.

Use `GET /api/v1/traffic` with `range=live|5m|24h|7d|30d`, `source=all|hy2|socks` and
optional `device=<id or name>`. Rates are client bytes per second. The Go wire fields
`rx` and `tx` correspond to upload and download respectively. Missing, reset and
insufficiently covered intervals give null rates. Totals include observed deltas even
for partial buckets. Unknown clients contribute to global totals only. The default
2-second, 1-minute and 1-hour tiers retain 15 minutes, 25 hours and 31 days. The
current Go cycle reports a time window and quota limit. vnStat usage is unavailable.

Each bucket tracks its own members. A reset or disappearing counter leaves a
zero-sample marker for the affected interval. It contributes no observed bytes
and does not make a later bucket wait for a departed device. If one device's
delta would exceed SQLite's signed integer capacity in any tier, the collector
records `counter_overflow`, skips that device/source interval across all tiers
and advances its baseline. Other devices continue normally. Queries that exceed
SQLite's integer arithmetic use exact integer aggregation in Python.

## Retention

The UDS lifespan runs independent batches of up to 500 records per table or traffic
tier. The reaper checks freeze expiry and pauses during maintenance and restore
quarantine. Expired bootstrap material is erased atomically. Terminal metadata stays
for 30 days. Credential cleanup preserves the highest epoch for each device, including
when every credential is revoked. Subsequent enrollment advances that epoch.
The reaper also retains inventory sequence high waters, unfinished outbox jobs,
advertised pins and audit history. Verified audit archive export and pruning remain
unimplemented, so audit storage needs independent capacity monitoring.

## Implemented contracts (with evidence)

- **Trust and signatures (`domain/trust.py`)**
  - Inventory envelope validation per 02 §4.6: unknown fields/duplicate kids rejected,
    pre-existing `active`/`retiring` signer authentication only, witness-only signatures
    ignored, authenticated catch-up (G3-02) for unseen kids from a pre-existing eligible
    signer, forward-only key transitions, permanent `verify_only`/`retired` tombstones,
    binding immutability, sequence/revision/content_digest rules, nested target-certificate
    verification with per-target revision ordering.
  - Host-policy/ticket unified pinned-envelope rule (G3-03): at least one valid signature
    under a pre-existing pin, unpinned witnesses ignored, duplicate kid / malformed encoding /
    pinned-but-invalid signature / unknown payload field fail closed.
  - Bootstrap bundle semantic validation (schema, origins, token↔subscription_url, key
    objects, membership_key/headscale_url conditionals, 900 s lifetime, 8 KiB cap, Ed25519
    signature under an included `active`/`retiring` authority key, fingerprint, locator).
  - All vector verdicts, transition diagnostics, fingerprints and locator accept/reject
    reasons match `contracts/protocol/vectors/*.json`; example bundles validate against
    `contracts/bootstrap/bootstrap-bundle.schema.json`.
- **Configuration (`config.py`)**: TOML + `MESH__<SECTION>__<KEY>` env overlay, unknown/removed
  keys rejected, four distinct canonical origins, absolute socket path, loopback-only
  `egress_auth_bind`/`ops_bind` (8002/8003 distinct), IPv4 inside `100.64.0.0/10` with
  `/16`–`/24`, optional IPv6 inside `fd7a:115c:a1e0::/48` with `/48`–`/64`, TTL/rate/retention
  bounds, and `test_config_dict`/`make_test_config`/`write_test_config` helpers.
- **Database**: Alembic head `0004_authority_overlap` includes all core tables (`devices`, `targets`,
  `access_rules`, `device_keys`, `pairing_challenges`, `sessions`, `subscription_tokens`,
  `bootstrap_bundles` with G3-01 sealed columns and CHECKs, `egress_credentials`,
  `egress_registration`, `egress_join_tokens`, `egress_tls_pins`, `maintenance`,
  `signing_keys`, `host_policies`, `inventory_documents`, `subject_inventory_state`,
  `target_certificates`, `password_tickets`, `audit_log`, `audit_archives`,
  `rate_limit_counters`, `idempotency_keys`, `outbox_jobs`, `restore_state`, `settings`,
  `traffic_latest`, `traffic_samples`, `traffic_collector_state`), audit hash-chain/append-only triggers, seed revision counters, the
  singleton pending egress row and maintenance row. PRAGMAs: WAL, `synchronous=FULL`,
  `foreign_keys=ON`, `busy_timeout`, `query_only=ON` readers; single-writer `BEGIN IMMEDIATE`
  transactions with rollback.
- **Auth / Fresh / step-up**: Argon2id PHC verifiers; legacy scrypt verifiers accepted and
  atomically upgraded on first successful login; write failure or commit failure returns
  `503 verifier_upgrade_failed` with no session; TOTP required whenever `admin.totp` exists
  with persisted replay high-water (`totp_last_step`); startup digest reconciliation for
  `admin.verifier`/`admin.totp`; session cookie
  `mesh_admin_session=...; Max-Age=...; Path=/; HttpOnly; Secure; SameSite=Strict`; raw
  SHA-256 token digests only; CSRF = HMAC(HKDF(master,"csrf-v1"), token); `Origin` and
  `Content-Type` checks; Fresh operations return `403 fresh_login_required`; trusted-key
  P-256 sessions are never Fresh until step-up; `POST /api/v1/session/step-up` preserves
  session id/token/cookie and returns `403 step_up_failed` for bad/replayed credentials,
  `429 rate_limited` when the shared persistent login budget is exhausted, and
  `401 session_invalid` only for a genuinely invalid/expired session; login/step-up failures
  use persisted sliding-fixed-window budgets in `rate_limit_counters`.
- **Bundles / portal (G3-01)**: enroll/reauth/proxy_only bundles signed by the active
  authority key and sealed with AES-256-GCM using
  `HKDF(master.key, salt="OwnMesh bootstrap-store v1", info="{instance_id}\n{bootstrap_id}")`,
  12-byte nonce and the 02 §5.4 AAD; stored in the same transaction before returning the
  bundle and `ownmesh://join/v1?s=…&b=…&f=…` locator; `GET /api/v1/bootstrap/{32hex}` on the
  portal vhost only decrypts, verifies hash/length/epoch and returns exact canonical bytes
  with `Cache-Control: no-store` without consuming; all misses/tamper/epoch mismatch are
  the same uniform `404 not_found` with audit on integrity failure. Consumption on first
  `GET /sub/{token}` with `X-OwnMesh-Bootstrap` atomically marks consumed, erases the blob
  and membership key, activates the token and (for `proxy_only`) promotes the device and
  creates a credential at the next epoch; replays return `409 bootstrap_consumed`. Refresh works by
  token alone, with strong ETag/304, `private, no-cache`, `Referrer-Policy: no-referrer`.
  Two-phase overlay profiles: `phase:"join"` (`control_url = headscale_url`, one-time
  `auth_key`, persistent `state_directory`, route-less link-only TUN address in
  `169.254.0.0/16`, no routes/egress) and `phase:"final"` (adopted overlay addresses,
  overlay + egress routes, `dns_rules`, `pins`, `egress_available` false while egress is
  pending); `proxy_only` renders a single-phase YAML profile. Disable keeps node/tokens/
  keys and makes `/sub`/lookup return 404; enable branches (proxy_only active, valid node
  active, invalid node `409 device_state_invalid` + `recovery:"reset-enrollment"`);
  reset-enrollment revokes/erases and returns to pending; rotate-token issues a reauth
  bundle without membership_key and revokes the old token immediately; rotate-credential
  returns only `{credential_epoch, subscription_rev}`. Master-key rotation supersedes and
  erases old-epoch issued bundles.
- **Devices / access / certificates / inventory**: device create/patch/rename, all 13
  actions with Fresh vs Write classes, directional access grants with source eligibility
  (active `client|target`) and target eligibility (active + active `targets` row +
  `client|target`), grant writes bump `access_rev`/`policy_rev`/`inventory_rev`; target
  certificates carry `{v,target_id,addresses,transport,ssh_host_fingerprint,not_before,
  not_after,revision,certificate_id}` signed by the active authority key with monotonic
  per-target revision and random 32-hex `certificate_id`; signed inventory is stored per
  subject (`inventory_documents` + `subject_inventory_state`), ETag `"rev-<revision>-seq-<sequence>"`,
  cached/304 while unexpired and at the current `inventory_rev`, expiry-only refreshes keep
  `content_digest`, issuance never bumps `inventory_rev`, never invalidates or re-sequences
  another subject and emits no `invalidate`; content/key changes bump `inventory_rev` and
  publish an in-process `invalidate` event; mandatory dual-signing by active + every
  retiring authority key during overlap.
- **Host policy / tickets**: `GET /internal/v1/host-policy?nonce=<32hex>` served only on the
  internal vhost; target auth from the rightmost `X-Forwarded-For` overlay address to a
  pinned `targets` row (empty grants while draining disabled/revoked targets within the
  TTL window, 403 afterwards; signed empty-grant lease ≤ 60 s in quarantine); payload has
  no `kid`, default lease 120 s (≤ `security.host_policy_ttl_s` ≤ 300 s), unique one-time
  nonce (409 on reuse), active + every retiring host-policy keys multi-sign; desktop
  password tickets signed by active + every retiring password-ticket key, single ticket
  per `(target, challenge)` returned on replay before expiry, 409 after expiry, nonce burned
  before proof verification, requires `remote=control` grant.
- **Egress / ops**: `POST /internal/v1/egress/auth` (Bearer `egress.service_token` only;
  HKDF credential recomputation in constant time; 200 `{ok:false}` for unknown/disabled/
  revoked/rotated/quarantined); `POST /internal/v1/egress/register` (one-time join token +
  service bearer, Headscale node/address match inside `mesh.cidrs`, infrastructure device
  identity, X.509 certificate SPKI pin and SAN verification, atomic activation with
  `subscription_rev` bump, `metrics_url = https://<ip>:<port>/traffic`); TLS pin
  `stage`/`retire` (multi-pin rotation, refuses to retire the last pin, re-selects the
  remaining pin); `/healthz`, `/readyz`, `/metrics` and token-authenticated ops routes on
  the ops listener only (`ops.token` from `secrets.dir/ops.token`); maintenance freeze
  (`freeze_id`, 60–600 s, `settings.maintenance_freeze` + `maintenance` row, 503
  `maintenance_in_progress` with `Retry-After: 5` for mutations, reads/health/egress auth/
  host-policy/ops remain available, hub publication suspended, renewal/mismatch 409,
  idempotent thaw, auto-expiry with audit, startup clear).
- **Routing / quarantine**: Unix-socket app selects exactly one vhost from `Host`
  (`admin`/`portal`/`internal`; unknown → 404); portal serves only `/sub/*`, `/usage/*`,
  `GET /api/v1/well-known/mesh`, `GET /api/v1/bootstrap/<32 lowercase hex>`; egress listener
  ignores `Host`/forwarded headers and serves only the three egress endpoints; ops listener
  serves only ops/health paths; restore quarantine (`restore_state.quarantined=1` or
  `OWNMESH_RESTORE_QUARANTINE=1`) restricts admin to `GET /api/v1/restore/status`, returns
  503 `restore_quarantined` on all other admin routes, portal profiles/lookup, egress
  registration/TLS and ops mutation routes, denies all egress auth (200 `{ok:false}`), serves
  short empty-grant host policies, and makes `/readyz` `503 not_ready` `mode:"quarantined"`.

## Traffic stream, mobile delivery and API checks

The admin endpoint `GET /api/v1/traffic/stream` serves SSE over the same
device-bound session as the dashboard. It checks the session at every tick,
limits each session to one stream, caps the process at 12 streams and
sends a heartbeat after 15 seconds of inactivity. Each subscriber has a
bounded queue. The process keeps up to 32 recent events within a two-MiB
budget. Reconnect with `Last-Event-ID` and refresh state after invalidation.
Invalidations become visible only after the database transaction commits.
Maintenance and quarantine suspend publication. Run one process.

Mobile profiles keep the same logical state directory through enrollment,
polling and adoption. The TUN uses `gvisor` for host-sized prefixes. Final
profiles also provide the explicit DNS resolver required by sing-box
1.14.3. Test with `tools/check_mobile_profiles.py` and a verified binary.
A pending poll cannot replay the erased membership key. The join response
at bundle consumption is its only delivery.

Host policy grants carry the full uncompressed 65-byte P-256 SEC1 point in
base64url. A hash alone cannot verify the presented SSH public key.
Regenerate and check the OpenAPI documents with `tools/export_openapi.py`
from the repository root using the control-plane Python environment. The
Web package checks its client against those documents and real HTTP replies.

## Retrying device writes

Send one `Idempotency-Key` matching `^[A-Za-z0-9_-]{8,128}$` for each
`POST /api/v1/devices`, `POST /api/v1/devices/{device}/actions` and
`DELETE /api/v1/devices/{device}`. Generate a random key for each new
intent. Keep the key, method, path, JSON values and `If-Match` unchanged
when a response is lost. Each retry still requires valid authorization,
CSRF checks and any applicable fresh login.

Receipts last for `retention.idempotency_hours` (default 24 hours, range
1–168; the configured value is the effective retention) per source device,
across login refreshes. A completed retry returns the original outcome with
`Idempotent-Replayed: true`. Refresh the device to see later changes. For
`enroll` and `rotate-token`, the receipt contains only `ok`, `device` and
`replay_secret_omitted: true`. If the original bundle was lost, explicitly
issue a replacement with a new key after checking device state. The previous
bundle will be superseded.

Concurrent retries return `409 idempotency_in_progress` with `Retry-After`.
Reusing a key for different input, or retrying an uncertain Headscale
issuance, returns `409 idempotency_conflict`. Reconcile before issuing
another request. A crash during external I/O can leave a stale pending
reservation (older than 30 seconds); retries with that key return
`409 idempotency_conflict` for the remainder of the retention period, and the
server does not automatically reissue a credential. After expiry a key has no
replay protection.

## Remaining M0.5 limits

- First-admin provisioning and node reconciliation need operator action.
  The dispatcher handles Headscale jobs. Egress kicks and host and
  certificate revocation notifications remain queued.
- `restore clear-quarantine --confirm` revokes local sessions, device keys,
  subscription tokens and egress credentials, erases issued bundles and
  advances the master-key epoch. An operator must also reconcile the
  independent Headscale and client state and rotate administrative and
  signing credentials. Read the [meshctl recovery notes](../../tools/meshctl/README.md)
  before restoring a deployment.
- Linux permissions govern production deployment. Windows development
  tests cannot establish POSIX file ownership and mode guarantees.
