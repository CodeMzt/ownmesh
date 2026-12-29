# GPT-6-Astra xhigh Round 2 · Canonical resolutions (G2-01 – G2-15)

Status: Authoritative decisions before round 3 · 2026-12

These decisions resolve every finding in `gpt-6-astra-xhigh-round-2.md`. They preserve the
Round 1 architecture (host agent, Fresh, signed inventory, quarantine restore) and close
the remaining contract gaps. Owning documents must be updated to match; this file prevails.

## G2-01 · Inventory signer roles are signed; retired keys cannot be re-promoted

- The signed inventory payload carries the authoritative authority-key metadata:
  `authority_keys: [{kid, purpose:"target-authority", public_key, not_before, not_after,
  status}]`, where `status ∈ {active, next, retiring, verify_only, retired}`. `status` is
  part of the signed payload and therefore covered by every signature. The canonical
  key-object schema for authority keys (bundle, inventory, well-known) includes this
  `status`; host-policy/password-ticket/backup key objects keep `{kid, purpose,
  public_key, not_before, not_after}` without a signer-status field.
- **Meaning:** `active` = current inventory signer; `retiring` = previous inventory signer
  during the ≥30-day overlap (may sign/verify); `next` = announced successor not yet a
  signer (may sign only after promotion); `verify_only` = certificate verification only,
  never an inventory signer; `retired` = terminal, never accepted again.
- **Client trust state** persists per `kid`: `public_key` (immutable once learned),
  `status`/eligibility, `added_revision`, and a key-state monotonicity record. Envelope
  `signatures` are **witness carriers only** and MUST NOT be used to derive or expand trust.
  Verification algorithm:
  1. Reject duplicate `kid`s, unknown fields, and any signature whose key binding is absent
     from both the persisted trust state and the verified payload.
  2. Require at least one valid signature under a key that is authorized to sign inventory
     **in the client's pre-existing trust state** (`active` or `retiring`, or `next` only
     after a previously verified promotion). Extra signatures from unauthorized, retired,
     or verify-only keys are ignored for authentication (valid or invalid); they can never
     add eligibility.
  3. Verify the payload (and its `revision`/`sequence` against 02 §4.6); only then apply
     forward-only key transitions from the verified payload: `next → active`,
     `active → retiring`, `active|retiring → verify_only`, any → `retired`; new kids may be
     added as `next` (or, for the initial bundle, `active`/`retiring`). Reject
     `verify_only|retired → active|next|retiring`, key changes for an existing `kid`,
     non-monotonic status, or removal of a still-valid active signer without a signed
     transition. After a key is `verify_only`/`retired`, no later document may make it a
     signer; the client fails closed and reports equivocation.
  4. A key previously seen as `next` may become `active` only through a payload verified by
     a pre-existing `active`/`retiring` signer. `verify_only` keys remain usable solely for
     target-certificate verification until the certificates they signed expire.
- **Bundle** `authority_keys` uses the same status schema; initial trust may seed
  `active`/`retiring` (and `next`); the bundle signature must verify under an included
  `active`/`retiring` key. `/api/v1/well-known/mesh` exposes the same signed/key metadata
  for discovery only (never trust-changing).
- **Rotation evidence:** golden vectors for initial issuance, expiry-only refresh, old→dual
  (active+retiring), promotion of `next`, retirement → verify_only, appended invalid
  signature by a retired key (ignored), appended valid signature by a retired key (ignored),
  stripped legitimate signature, and a malicious payload attempting `verify_only → active`
  (rejected).

## G2-02 · Caddy admin API disabled

- Caddy runs with **`admin off`** in every profile. There is no `127.0.0.1:2019` listener
  and no configuration API. Configuration changes are applied by `meshctl`/operator:
  validate rendered config (`caddy validate`), atomically replace the config file, then
  restart the Caddy service/container; health checks use public/overlay HTTPS vhosts and
  `meshctl status`, never the admin API.
- The app Unix socket remains the only Caddy→control-plane path. Acceptance tests from the
  actual Headscale and egress containers (host networking) must show Caddy configuration
  read/write/load/stop is impossible (no admin socket/port).
- Update 10 listener/Caddy table, health/reload procedures, D-01/listener tests; 02 trust
  statement; 04 supply-chain/host-network note; ADR-0004; 12 negative tests.

## G2-03 · Single wire encoding and signed-byte rules for all trust documents

- **Envelopes:** Inventory, host-policy, and desktop-password ticket responses are JSON
  objects `{payload: <JSON object>, signatures: [{kid, signature}, ...]}`. `payload` is
  never a base64 string. Signature bytes = Ed25519 over
  `ASCII(prefix) || RFC8785(payload_object)` with no trailing newline, where prefix is:
  `OwnMesh inventory v1\n`, `OwnMesh host policy v1\n`, or
  `OwnMesh desktop password v1\n`. `kid` strings are lowercase `[a-z0-9_-]{1,32}`;
  signatures/keys use unpadded base64url. Unknown fields rejected; signature list order is
  not semantically significant, duplicate kids rejected.
- **Host policy payload** is the object `{v, target_id, target, nonce, issued_at,
  expires_at, policy_revision, peers, grants, host_policy_keys, password_ticket_keys}`; no
  `kid` field inside payload; kid lives in envelope signatures. Server and clients use the
  same object; 02/03/04/08/09/10/ADR-0011 reference this definition rather than redefining
  encodings.
- **Password-ticket authorize response:** `{ticket: {payload: {v:1, source_id, target_id,
  challenge, expires, issued_at}, signatures:[{kid, signature}]}, expires_at}`. The ticket
  signature uses `OwnMesh desktop password v1\n` and the payload object. The control plane
  signs with the active password-ticket key; during ticket-key overlap the host verifies
  with any currently pinned password-ticket key and gets new keys from dual-signed host
  policy. Replay/single-use rules unchanged.
- **Bootstrap ID:** exactly 32 lowercase hexadecimal characters (128 bits) everywhere
  (02, 04, 09, 10, 13, contracts). Update the 04 example and any base64url mention.
- **Inventory content digest:** `content_digest = SHA-256(RFC8785(payload_object minus
  {sequence, issued_at, expires}))`. It includes `v`, `revision`, `subject_device_id`,
  `targets`, `revoked_targets`, `authority_keys`, `host_policy_keys`, and
  `password_ticket_keys`. Sequence/timestamp/expiry refresh at the same revision preserves
  the digest; equal revision with a different digest is rejected. Define this formula once
  in 02 §4.6/04 §3.3 and have 08/09/ADR-0011 reference it (no signed-byte hash variant).
- **Vectors:** `contracts/protocol/vectors/` freezes exact JSON+signature bytes for initial
  issuance, expiry-only refresh, overlap, retirement, host-policy dual-sign, ticket, and
  bundle; Python/Rust/Go/Kotlin/ArkTS/TS runners consume the same vectors. Update 03/04/08/
  09/10/13/14/12 and ADR-0011 accordingly.

## G2-04 · Monotonic, bounded policy lease

- Each host-policy fetch uses a nonce and records `fetch_start = monotonic_elapsed_clock()`
  where the clock continues across suspend (Linux `CLOCK_BOOTTIME`; Windows
  `QueryUnbiasedInterruptTime`/GetTickCount64 equivalent). The response must satisfy
  `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` and nonce match; local clock
  skew does not extend the lease.
- **Lease deadline** = `fetch_start + (expires_at - issued_at)` (signed duration), never
  `now_at_receipt + full TTL` and never derived from wall-clock `expires_at`. The maximum
  authorization after fetch start is therefore the signed duration (≤300 s, default 120 s),
  even if the host clock is 300 s behind or the response is delayed. A refresh starts a new
  deadline only after a fresh nonce-bearing request succeeds.
- Wall-clock steps are ignored for lease lifetime. On clock-step detection, resume from
  suspend, or failed refresh, the agent immediately evaluates the monotonic deadline; if
  expired, all OwnMesh SSH channels/relays close before further I/O. Platforms without a
  suspend-inclusive monotonic clock close all channels on resume and require a successful
  refresh before accepting I/O. Tests: host clock ±300 s, backward step, delayed response,
  partition at 120/300 s, suspend past expiry with an open channel.
- Update 03/04/10 (host-policy/lease), 12 tests, ADR-0011; keep 15/30 s polling and
  120/300 s TTL defaults.

## G2-05 · Remove public Headscale management gRPC

- The public `hs.<domain>` vhost MUST NOT expose `/headscale.v1.HeadscaleService/*` or any
  Headscale management/gRPC/metrics/debug endpoint. Headscale gRPC (`127.0.0.1:50443`) is
  operator-private only (the control adapter uses the loopback HTTP API `127.0.0.1:8080`);
  gRPC may be disabled if unused.
- The public allowlist is generated for the pinned Headscale version: only the Tailscale
  node-control/Noise/DERP HTTP routes actually required for client join/DERP (for example
  the pinned version's control/Noise upgrade path, key/node-map endpoints, `/derp*`, and
  health only if required by the allowlist test); every other path/method returns 404.
- Acceptance: a real pinned Tailscale/sing-box client joins and uses DERP through
  `https://hs.<domain>`; unauthenticated/public requests to gRPC management routes,
  `/api/v1`, `/metrics`, `/debug`, `/swagger`, and unknown paths fail with 404.
- Update 02/10/12/13?/01/ADR-0004; Caddy route table and config.

## G2-06 · Phase-specific profile validation and supported prefix defaults

- **Join profile (`phase=join`)** uses route-less bootstrap TUN link-only addresses from
  the profile envelope (IPv4 link-local `169.254.0.0/16`, no global/overlay routes; the
  validator forbids addresses/routes overlapping overlay/managed/egress/LAN ranges except
  its explicit link-only address and no default routes). The endpoint registers the node
  with Headscale; it carries `control_url = headscale_url`, one-time auth key, persistent
  state directory.
- **Final profile (`phase=final`)** MUST use the Headscale-adopted IPv4/IPv6 addresses
  (inside the configured supported overlay prefixes) for the overlay/TUN interface, the
  full overlay CIDRs/egress routes, and the same persistent state directory without a new
  membership key (no new node identity). Validation is phase-specific: final addresses are
  **required** to be inside the overlay prefix and match the adopted addresses reported by
  inventory/status; they are not rejected as "overlapping overlay". Join→final tests for
  IPv4 and IPv6; conflict/mismatch rejection.
- **IPv4 prefix:** must be contained in `100.64.0.0/10` (default `100.64.0.0/16`,
  allowed /16–/24 within that range).
- **IPv6 prefix:** default/required within Tailscale's supported ULA prefix
  `fd7a:115c:a1e0::/48`; `overlay.ipv6_cidr` MUST be a /48–/64 contained in
  `fd7a:115c:a1e0::/48` (reject arbitrary ULA prefixes such as `fd00:64::/48`). Update
  deployment examples, config validation, Headscale config template, docs 03/04/09/10/13.
- Update 03 §3/§4, 02 validation, 09 §2/§5, 10 config/example/validation, 12 tests.

## G2-07 · Pending egress state and single-host identity

- Egress lifecycle: `egress.phase ∈ {pending, active, degraded}` (persisted in control DB).
  A clean control node (single-host or split) starts with egress **pending** when
  `features.egress=true`: `egress.metrics_url`/pin/SOCKS endpoint are NOT required at
  startup; profiles in pending state omit the egress outbound/SOCKS endpoint and carry
  `egress_available:false` (overlay-only operation, ETag stable); Control health shows
  egress pending; no collector polling until active.
- **Registration on egress join:** after egress obtains its Headscale-adopted address and
  TLS key/cert, `meshctl egress join`/the egress agent calls the authenticated registration
  step (one-time join token plus service identity) with its adopted overlay address(es),
  TLS SPKI pin/certificate, metrics port, and node id. Control verifies the address belongs
  to the egress Headscale node and matches the expected transport, atomically stores the
  endpoint/pin, sets `egress.phase=active`, bumps `subscription_rev`, invalidates rendered
  profiles, and starts collection. Failure leaves phase pending and retries safely; no
  placeholder URL/address is invented.
- **Single-host identity:** one overlay identity for the server host (`control`
  infrastructure device); egress is co-located and binds SOCKS/metrics/HY2 on that same
  adopted address. It does NOT join a second overlay identity. **Split:** control node and
  egress node are separate infrastructure devices with distinct adopted addresses. Update
  01/02/03/10/12/14 (remove contradictory single-host egress-own-address text).
- Split clean-start test: control starts pending without egress; egress joins/registers;
  phase active; profiles gain egress; restart preserves state; registration failure
  retries. Update 02 config (`egress.metrics_url` required only when active; pending
  fields optional), 10 state machine/sequence, 03 profile validation (egress_available).

## G2-08 · Backup orchestration, quiesce, and manifest

- Backup is orchestrated by the **host-side `meshctl backup` helper** running as root/operator
  (or a dedicated backup service account with documented access), not by the in-process
  control API. The control-plane API remains without Headscale DB, private TLS keys, or
  out-of-scope volumes. The helper has explicit local-volume access on the control node and
  egress node; split profiles produce a composite backup with a shared `backup_id`.
- **Freeze protocol:** helper calls the loopback-only ops/admin maintenance endpoint
  (`POST /maintenance/freeze` on `127.0.0.1:8003`, root/host-authorized via local socket or
  file descriptor/token) to set `settings.maintenance_freeze` with `freeze_id`, `expires_at`
  (default 10 min, renewable). While frozen: API returns `503 maintenance_in_progress` for
  mutations, SSE pauses, background writers/collector pause, and the writer drains the
  current transaction; response reports `inventory_rev`, per-subject high-water snapshot,
  and freeze expiry. Helper then checkpoints/SQLite-backups `control.db` (consistent
  snapshot after freeze), **quiesces Headscale** (stop Headscale container briefly and use
  SQLite backup API/copy, or documented upstream quiesce mechanism; no concurrent
  registration during the cut), snapshots secrets/auth-secrets/immutable roots, and on the
  egress node the TLS state/volume. Helper thaws (`POST /maintenance/thaw`) and restarts
  Headscale; crash-safe rules: freeze auto-expires at `expires_at` or on control restart,
  helper retries/aborts idempotently, and a stale freeze is cleared with audit.
- **Manifest:** encrypt artifacts first, then hash the ciphertext; detached manifest
  includes `backup_id`, `created_at`, `format_version`, `schema_version`, `inventory_rev`,
  per-subject high-water map, Headscale snapshot metadata, logical input hashes as needed,
  and for each encrypted artifact its name, byte size, and ciphertext SHA-256. Sign the
  manifest with the dedicated backup signing key (host-side key, not in the API process).
  Host verification checks signature + ciphertext hash/size without decryption. Restore
  quarantine flow in 10 remains; helper restores both profiles' artifacts under the same
  `backup_id`.
- Update 02 §6/§9 (remove in-process backup task; maintenance endpoints/control fields; key
  ownership), 04 §6.3, 10 §5.2 (helper access, freeze/quiesce sequence, manifest),
  12 tests (both profiles, joins/key rotation during freeze, timeout/process death,
  restore quarantine), ADR-0010 as needed.

## G2-09 · Per-service UID/GID, mounts, and egress TLS renewal

- Publish one **service identity/mount matrix** in 10 §1/§3 (and align 02/04):
  - `control-plane`: UID/GID `10001:10001`; rw `control-data`, rw `auth-secrets` (verifier/
    TOTP only), rw socket dir; read-only immutable roots (master key, signing keys it uses);
    no Caddy/Headscale/egress TLS private access.
  - `caddy`: UID/GID `20001:20001`, supplementary group `ownmesh-http`; rw `caddy-data`/
    `caddy-config`; read-only config; read-only **own** DNS secret `secrets/caddy/
    acme-dns.env` (`20001:20001`, 0400) — never readable by control-plane. No admin API.
  - `headscale`: UID/GID `20002:20002`; rw `headscale-data`; read-only config/keys.
  - `egress`: UID/GID `10002:10002`; rw `egress-state`, rw dedicated `egress-tls` directory
    (owned `10002:10002`, `0700`, key `0400`, cert `0644`), read-only service/metrics
    tokens; no control-plane secrets.
  - `overlay-client`: UID/GID `20003:20003`; rw `overlay-state`; one-time join config.
  - Backup helper: host root/operator (or dedicated backup UID with read ACLs); holds the
    backup signing key at host path `/etc/ownmesh/backup-signing-<kid>.key` (`0400`, root or
    backup UID), not in control-plane API; reads volumes/artifacts.
- Remove blanket "all secret dirs owned 10001:10001" statements; each service owns only
  its secrets. app.sock dir `0750` owner `10001:ownmesh-http`, socket `0660`.
- **Egress TLS renewal:** immutable roots never change. Egress generates new key+cert in
  its writable `egress-tls` directory (temp+fsync+atomic rename), stages the new SPKI pin
  with control via the service registration/TLS endpoint (authenticated service token):
  control adds the new pin to the subscription pin set, bumps `subscription_rev`, and
  renders profiles before egress switches the listener; after the old-pin drain window
  (documented >= one refresh interval / operator confirmation) egress reloads with the new
  pair and control removes the old pin. Pending/failed staging leaves the old pair active.
  Atomic pair installation and reload tested in single-host and split under read-only
  rootfs and real UIDs.
- Update 10 listener/volume/secret tables and renewal section; 02 secrets access/ownership;
  04 §6/§7; 12 identity/tests; 14 M2.

## G2-10 · Reachable disable/enable/re-enrollment transitions

- Add explicit Fresh action **`reset-enrollment`** allowed from `disabled` overlay devices
  whose Headscale node/address is invalid or removed (not from `revoked`): in one
  transaction revoke tokens/credentials/keys/certificates/grants/sessions, enqueue
  `headscale_delete_node`/`egress_kick`/`host_revoke`, clear pinned addresses, set
  `status='pending'` (same device id/name; audit `reset-enrollment`), bump revisions. It
  returns metadata only; the operator/UI then calls `enroll` from `pending` to obtain a new
  one-time bundle (which may be a single combined action in CLI: `meshctl device reset-
  enrollment --enroll`, but API semantics are reset→pending then enroll).
- `enable`:
  - `proxy_only`: allowed from `disabled` without any Headscale node; restores active
    tokens/credentials/keys; clients need a `reauth` bundle due to 404-while-disabled.
  - overlay device with valid existing Headscale node/addresses: allowed → `active`; clients
    need a `reauth` bundle.
  - overlay device with missing/invalid node: returns `409 device_state_invalid` with
    `recovery:"reset-enrollment"`; UI never offers an impossible `enroll`; it offers
    "Reset enrollment" (Fresh) → pending → new bundle.
- Update 02 §7.1/§7.2 actions/state tables/API Fresh list; 04 §10.3; 07 bundle/disable UX
  (new button/flow, no dead end); 10 runbook; 12 matrix tests for proxy-only enable, valid
  overlay enable, invalid-node reset→enroll, revoked terminal.

## G2-11 · Host-owned transfer subsystem (no client temp paths)

- The host agent exposes an allowlisted `ownmesh-transfer` subsystem (alongside `sftp` and
  `ownmesh-rfb`) with binary/framed RPC; clients never send `.ownmesh-part-*` or
  `.ownmesh-trash*` paths. Raw SFTP and fixed `file-op` reject hidden/temp/internal names
  and cannot read, rename, or delete another transfer's temp/trash metadata.
- Upload protocol:
  - `begin(principal, dest_rel_dir, dest_name, size, source_mtime_ns, chunk_size)` binds
    to the authenticated SSH principal, current files grant, target root, destination
    (exists check/no-overwrite), and source metadata; host allocates `transfer_id`
    (128-bit random, opaque) and random temp `.ownmesh-part-<uuid>` in the destination
    directory (0600/exclusive), returns `transfer_id` plus server limits. Host persists a
    minimal transfer record (transfer_id, principal/device id, account, target root hash,
    dest relative path encrypted/hashed as appropriate, temp basename, source size/mtime,
    expiry, state) in the host agent's protected state; records expire/cleanup by policy.
  - `resume(binding_token or transfer_id, source metadata)` is accepted only from the same
    authenticated principal/device binding and same destination/root, returns the
    server-observed committed byte count/prefix digest capability; other principals/temp
    ids fail closed without oracle.
  - `write(transfer_id, offset, bytes)` streams bounded chunks; `commit(transfer_id)` makes
    the host close, read back/verify SHA-256 (host-side), and atomically rename no-replace
    to the user-visible destination; `abort(transfer_id)` removes the temp; `status` returns
    progress/prefix digest. Client-side payload rate limiting remains client policy; host
    records verification readback bandwidth.
  - Downloads use client-local temp files in the user-selected root (encrypted locator
    registry); remote side reads only regular files with SFTP/file-op. No host temp path is
    supplied by clients.
- Tests: real upload/readback/resume/commit/abort; malicious peer cannot address another
  principal's transfer_id/temp or raw SFTP temp; expiry/cleanup; client crash/resume.
- Update 03 §7 protocol/path policy/temp ownership, 04 host boundary/path corpus, 08/09
  engine flows (reference subsystem), 12 vectors/tests, 13/14 contracts.

## G2-12 · RFB guard permits and validates SetPixelFormat

- RFB post-auth client allowlist explicitly includes **SetPixelFormat (0)** for view and
  control: exact length 20, zero padding, and only the client-contract fixed 32-bpp
  true-colour format (32 bits-per-pixel, depth 24, big-endian-flag 0, true-colour 1,
  red/green/blue-max 255, shifts 16/8/0, alpha ignored/zero); any other pixel format is
  rejected/closed (clients must use the canonical format the products request).
- Allowlist also covers SetEncodings, FramebufferUpdateRequest, Fence, and gated
  KeyEvent/PointerEvent/ClientCutText; EnableContinuousUpdates and unsupported client
  messages remain rejected. Update 03 RFB tables and 12 vectors with a complete
  handshake→SetPixelFormat→SetEncodings→first-frame trace against real noVNC and mobile
  decoders plus hostile-message tests.

## G2-13 · Step-up failures stay local to the dialog

- `POST /api/v1/session/step-up` never returns 401 for wrong password/TOTP or rate limits.
  With an existing valid session: bad credentials → `403 step_up_failed` (generic, no
  oracle; counted in login-rate budgets); rate limited → `429 rate_limited`; only an
  actually invalid/expired session returns `401 session_invalid` and triggers global logout.
  Wrong TOTP replay uses `403 step_up_failed`.
- Clients dispatch 401/403 by endpoint + stable code: errors from the step-up endpoint with
  `step_up_failed`/429 stay inline in the dialog (session, CSRF basis, and drafts
  preserved); 401 `session_invalid` from any endpoint expires to sign-in. Update 02 error
  table/step-up row, 04 §5.4/rate table, 07 §2.6, 08 client 401 handling/Tauri adapter,
  09 mobile, 12 tests (wrong password, wrong/replayed TOTP, rate limit, then success;
  drafts preserved on Web and native).

## G2-14 · 24-hour soak runs on a self-hosted/external environment

- `soak-24h` executes on a dedicated self-hosted Linux runner/VM labeled `soak` (or an
  externally supervised VM) with a continuous 24-hour workload and durable evidence upload
  (metrics, logs, checksums, timestamps). GitHub-hosted 6-hour job limits are acknowledged;
  a hosted workflow may only orchestrate/dispatch and collect artifacts, never claim the
  soak. Cleanup: destroy/recycle stack, rotate temporary credentials, verify no residual
  containers/volumes. Missing runner/evidence → BLOCKED, not waived or replaced by several
  fresh 6-hour runs. Update 11/12/13/14 soak sections and job table.

## G2-15 · Final gate/custody wording alignment

- ADR-0007 distinguishes deterministic CI gates (including lab LCP budget in 11 §4.1) from
  hardware-sensitive tracked metrics; update its decision bullet accordingly.
- 09 mobile signing requirements cite the single-maintainer launch / second-maintainer
  dual-control rule from 13/ADR-0010 instead of restating an unqualified dual-control
  requirement. Ensure 12/13 release checklists have one classification and custody rule per
  artifact/stage.

## Resolution map

| ID | Status | Resolution evidence |
|---|---|---|
| G2-01 | Resolved | Signed `authority_keys[].status ∈ {active,next,retiring,verify_only,retired}` in bundles/inventory/well-known (`02 §4.6/§7.2`, `04 §3.3/§4.4`); client trust derives only from pre-existing trusted signers; signature lists are witness-only and appended retired/verify-only signatures (valid or invalid) never expand trust; forward-only state machine with immutable key binding and equivocation rejection; `next→active` only under pre-existing active/retiring signature (03/04/08/09/ADR-0011, vectors/tests in 12) |
| G2-02 | Resolved | Caddy runs `admin off` in all profiles; no `127.0.0.1:2019`/configuration API; changes validated, atomically written, restarted; health via HTTPS vhosts/`meshctl status`; container-level negative test from Headscale/egress containers (01/02/03/04/10/12, ADR-0004) |
| G2-03 | Resolved | One wire encoding: JSON object `{payload:<object>, signatures:[{kid,signature}]}` and Ed25519 over ASCII prefix + RFC 8785(payload object) for inventory, host-policy (payload has no `kid`), and desktop-password ticket response `{ticket:{payload:{v:1,source_id,target_id,challenge,expires,issued_at},signatures},expires_at}`; `bootstrap_id` 32 lowercase hex everywhere; single `content_digest` formula excluding `sequence/issued_at/expires`; exact-byte vectors across Python/Rust/Go/Kotlin/ArkTS/TS (02/03/04/08/09/10/13/ADR-0011, 12) |
| G2-04 | Resolved | Host lease = `fetch_start` (suspend-inclusive monotonic clock) + signed duration `expires_at − issued_at` (≤300 s), never receipt time/wall clock; skew/backward step/delay/suspend/refresh failure evaluate and close at the monotonic deadline; platforms without suspend-inclusive clock close on resume; tests at ±300 s, backward step, delay, partition, suspend (03/04/10/12, ADR-0011) |
| G2-05 | Resolved | Public `hs.<domain>` allowlist contains only the pinned Headscale version's node-control/Noise/DERP HTTP routes; `/headscale.v1.HeadscaleService/*`, management/metrics/debug/swagger/API/unknown paths return 404; 50443 is loopback/operator-private or disabled; control uses loopback 8080 HTTP (01/02/03/04/10/12, ADR-0004) |
| G2-06 | Resolved | Phase-specific validation: join TUN is route-less link-only `169.254.0.0/16`; final TUN/overlay is required to use Headscale-adopted addresses inside supported prefixes and is not rejected as overlapping overlay; IPv4 prefix within `100.64.0.0/10` (/16–/24), IPv6 within `fd7a:115c:a1e0::/48` (/48–/64; `fd00:64::/48` rejected); config templates/validation/order tests updated (02/03/04/09/10/12/13, ADR-0004/0011) |
| G2-07 | Resolved | `egress.phase pending|active|degraded` persisted in `egress_registration`; clean control starts pending without egress URL/pin; profiles carry `egress_available:false` with no egress outbound; egress registers adopted address/SPKI/metrics port with one-time join token at `POST /internal/v1/egress/register`, control activates atomically and bumps `subscription_rev`; single-host uses one server overlay identity (co-located egress), split uses two infrastructure identities (01/02/03/04/10/12/14, ADR-0004) |
| G2-08 | Resolved | Backups are orchestrated by the host-side `meshctl backup` helper (root/operator, explicit volume access; split composite under one `backup_id`), not the API; ops-loopback `POST /ops/v1/maintenance/freeze|thaw` with bearer `ops.token` drains writers/pauses SSE, returns revision/high-water, auto-expires on timeout/restart; helper checkpoints/SQLite-backs up control DB, quiesces Headscale (stop/backup; no concurrent registration), snapshots per-service secrets and egress TLS; manifest hashes/sizes ciphertext, signed by host-side `/etc/ownmesh/backup-signing-<kid>.key`; API audit archives use separate read-only `signing/audit-archive-<kid>.key` (02/04/10/12, ADR-0010) |
| G2-09 | Resolved | Per-service identity/mount matrix: control `10001:10001` (+ rw control-data/auth-secrets/socket dir), Caddy `20001:20001` + `ownmesh-http` (its own DNS secret), Headscale `20002`, egress `10002` (writable `egress-tls` key/cert dir, no private key to API), overlay `20003`, backup helper root/operator with host-side key; blanket 10001 rules removed. Egress TLS renewal stages new pin via `POST /internal/v1/egress/tls`, adds to subscription pin set/bumps `subscription_rev`, drains ≥ refresh interval/operator confirmation, reloads atomically, then retires old pin; failures keep old pair (01/02/04/10/12, ADR-0004/0010) |
| G2-10 | Resolved | Fresh `reset-enrollment` action from disabled overlay devices with invalid/missing node: clears tokens/keys/certs/grants/sessions/addresses, enqueues Headscale delete/egress kick/host revoke, sets pending; UI/CLI then enrolls from pending. `enable`: proxy-only works without Headscale; valid overlay node activates; invalid node returns `409 device_state_invalid` with `recovery:"reset-enrollment"`; revoked is terminal; no impossible Enroll affordance (02/04/07/09/10/12) |
| G2-11 | Resolved | Host agent exposes allowlisted `ownmesh-transfer` subsystem; clients never send `.ownmesh-part-*`/`.ownmesh-trash*` paths and raw SFTP/file-op deny internal names. Begin/resume/write/commit/abort/status are bound to the authenticated principal/device, root, destination, and source metadata; host allocates opaque `transfer_id` and random temp, persists minimal records with expiry/cleanup; commit closes, host read-back verifies SHA-256, and atomically renames no-replace; downloads use client-local temp + encrypted locator (03/04/08/09/10/12, ADR-0006) |
| G2-12 | Resolved | RFB guard allowlists SetPixelFormat(0) for view/control only in the exact canonical 20-byte format (32 bpp, depth 24, little-endian, true-colour, RGB max 255, shifts 16/8/0, zero padding); any other format closes the relay. Complete handshake→SetPixelFormat→SetEncodings→first-frame vectors with real noVNC/mobile decoders plus hostile cases (03/04/08/09/12, ADR-0009) |
| G2-13 | Resolved | Valid-session step-up failures return `403 step_up_failed` (generic, login-rate-limited) or `429 rate_limited`, never 401; only invalid/expired sessions return `401 session_invalid`. Clients dispatch by endpoint+stable code, keep the dialog/session/CSRF basis/drafts on failure, and only expire on `401 session_invalid` (02/04/07/08/09/12) |
| G2-14 | Resolved | `soak-24h` runs on a dedicated self-hosted Linux runner/VM labeled `soak` (or externally supervised VM) for a continuous 24 h with durable evidence upload and cleanup/credential rotation; GitHub-hosted 6 h cap acknowledged (hosted only dispatches/collects); missing runner/evidence is BLOCKED and multiple fresh 6 h runs do not substitute (11/12/13/14) |
| G2-15 | Resolved | ADR-0007 distinguishes deterministic CI gates (including lab LCP from 11) from hardware-sensitive Track metrics; 09 mobile signing cites the launch single-maintainer / second-maintainer dual-custody rule instead of restating unqualified dual control; release checklist uses one classification/custody rule (08/09/12/13, ADR-0007/0010) |

### Additional self-review hardening applied before round 3

- **Compact bootstrap locator (QR capacity).** The full bundle with four origins and keys
  approached/exceeded the old 2048-byte deep-link limit and cannot fit a high-error-correction
  QR. QR/deep links now carry only
  `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<32-hex bootstrap_id>&f=<64-hex full bundle fingerprint>`
  (≤512 bytes, single Q/H QR, no bundle/token in QR). After explicit user confirmation of
  the portal host/fingerprint the client fetches the signed bundle from the new public,
  non-consuming, no-store endpoint `GET /api/v1/bootstrap/{bootstrap_id}` on the portal vhost
  only (uniform 404 for unavailable bundles, rate-limited, log-redacted, ≤8 KiB), verifies
  signature/fingerprint/origin/id binding, then completes the normal full-field confirmation.
  Manual paste/file fallback remains full bundle JSON ≤8 KiB with no fetch. Updated in
  01/02/04/07/09/10/12/13 and ADR-0003/0011 with tests.
- **Host-policy active-signature invariant clarified.** The control plane MUST include the
  active key (dual-signed active+previous during overlap), while hosts verify at least one
  valid signature under a currently pinned key and do not attempt local active-vs-previous
  classification (no status field on host-policy keys); updated 04/08.

### Exit gate for implementation

The M0.5 vertical-slice gate in `14-delivery-roadmap.md` now includes the six Round 1
focused examples plus the Round 2 examples (retired-key signature append/promotion,
clock-skew lease, expiry-only refresh digest/session preservation, adjacent-container Caddy
admin denial, proxy-only enable / invalid-node reset-enrollment, SetPixelFormat + host
transfer upload/resume) and clean split startup, backup helper/freeze/quiesce, egress
pending→register, per-service UID/TLS renewal, and locator bootstrap flows.
