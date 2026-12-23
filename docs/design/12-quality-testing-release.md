# 12 · Quality, Testing, and Release Engineering

Status: Draft for review · Depends on: `10-deployment-and-operations.md`, `11-performance-engineering.md`, `13-open-source-governance.md`, `15-guards.md`

> **Solo-maintainer right-sizing ([ADR-0012](../adr/0012-solo-maintainer-gates.md), 2026-12-23):**
> Release, coverage, runner, and supply-chain gates in this document are right-sized for a
> solo maintainer under ADR-0012 while preserving all 9 core security invariants. Key v1.0
> deltas: no rigid ≥90%/≥80% branch-coverage CI gate; one-shot manual soak (4–6 h hosted OR
> 12–24 h local Linux) instead of a permanent `soak-24h` runner; local Win11 DevEco HAP
> builds (`build-hap.ps1`) instead of a permanent self-hosted HarmonyOS runner; Linux
> nftables on hosted CI and no privileged Windows WFP nightly runner; `amd64` server images
> required (`arm64` optional post-1.0); 1 pre-1.0 restore drill; 1 manual Win11 desktop↔host
> run and non-blocking LCP; Windows Authenticode optional when labeled `unsigned`; v1.0
> release MUST = `SHA256SUMS` + offline Ed25519 manifest + reproducible rebuild +
> `THIRD_PARTY_NOTICES.md` + GPL/MPL source bundle (Sigstore/OIDC, SLSA provenance, and full
> CycloneDX SBOM matrix deferred to 1.0.x/post-1.0).

## 1. Quality goals

- **Correctness where trust lives.** Authentication, authorization, key handling, host-policy
  signing, path validation, token hashing, and credential derivation require explicit
  positive and negative tests, including golden vectors across languages.
- **No private infrastructure in tests.** Every automated test runs from a clean checkout
  with synthetic domains (`*.example.test`), documentation addresses (`100.64.0.0/10`),
  ephemeral keys, and temporary directories. Production smoke tests are operator-run and
  never required for a pull request.
- **Fast feedback, layered verification.** Pull requests run deterministic unit/contract/
  component suites in minutes. Integration, packaging, emulator, and real-hardware checks
  run in scheduled, release, or manually approved jobs.
- **Vertical slice before parallel clients (G1-21/G3).** The M0.5 gate in
  `14-delivery-roadmap.md` (pinned Headscale + single-host and split clean-start Compose,
  two clients with per-subject dual-signed inventory, sealed issued-bundle storage/lookup/
  erasure, authenticated authority catch-up with MUST dual-sign, host-agent SSH/RFB guard/
  lease with persisted host-key pins and host-owned transfer, two profile bootstraps,
  host-side backup helper/freeze/quiesce including sealed bundle blobs and restore
  quarantine, egress-proxy/egress-ctl split with production UID firewall and TLS renewal,
  patched noVNC real wire trace, Caddy h1/h2 + public HY2 UDP 443 coexistence,
  GetTickCount64/resume-close lease tests, read-only ops.token path and sole
  maintenance_in_progress code, Caddy admin off, Fresh step-up, the G2 focused examples,
  and the six G3 closure cases) MUST run and pass before parallel client implementation is
  assigned.
- **Traceable requirements.** Each design requirement that can fail has a test ID; release
  acceptance records which manual checks were performed, by whom, on which build/device.
- **Evidence is binary (G1-21).** A required CI runner, device, build machine, or soak
  environment that is unavailable produces **BLOCKED evidence**; it is never reported as
  passed, skipped, or waived. Scope reduction is an owner-recorded decision per
  `14-delivery-roadmap.md`. A missing `soak` runner or durable 24 h evidence is BLOCKED
  and is never replaced by several fresh 6 h GitHub-hosted runs (G2-14).
- **Security depth where trust lives (ADR-0012).** Security and protocol critical modules
  carry explicit positive, negative, and golden-vector tests; rigid ≥90%/≥80% branch-coverage
  CI gates are dropped for v1.0.
- **Reproducible releases (ADR-0012).** For v1.0, CI build jobs produce unsigned artifacts
  plus `SHA256SUMS`, `THIRD_PARTY_NOTICES.md`, and the GPL/MPL source bundle from a tagged
  commit; the offline maintainer environment signs the Ed25519 release manifest (single key
  at launch; dormant two-person custody clause retained if a second maintainer joins,
  ADR-0010). Reproducible rebuild comparison is recorded. Sigstore/OIDC keyless image
  signing, SLSA provenance, and the full per-artifact CycloneDX SBOM matrix are deferred to
  1.0.x/post-1.0; Windows Authenticode is optional when artifacts are clearly labeled
  `unsigned`. Release classification and custody come from one rule per artifact/stage in
  `13` §5/§6 and ADR-0010 (G2-15).

## 2. Test pyramid and layers

| Layer | Scope | Runs | Tools |
|---|---|---|---|
| L0 Static | Format, lint, typecheck, schema validation, token parity, i18n parity, license/secret scan | Every PR | ruff, mypy/pyright (optional), ESLint/Stylelint, `tsc`, clippy, gofmt/go vet, shellcheck, custom scripts |
| L1 Unit | Pure domain logic, parsers, formatters, path policy, token/credential derivation, state machines | Every PR | pytest, Vitest, cargo test, go test, JUnit |
| L2 Contract | OpenAPI snapshots, golden protocol vectors, JSON schemas, i18n keys, token generation | Every PR | pytest + Node/Go/Rust/ArkTS vector runners |
| L3 Component | React components with mocked API, Compose screenshots/state, ArkUI logic extraction | Every PR | Testing Library + Vitest, Compose test, Node logic tests |
| L4 Integration | FastAPI with temp SQLite + fake Headscale/egress adapters; SSH/SFTP/RFB loopback fixtures including hostile raw clients; Compose config/render tests; host-agent loopback | Every PR | pytest + httpx, Go loopback fixtures, Playwright offline fixtures |
| L5 End-to-end | Real browser ↔ control plane (dev Compose); pinned-Headscale + single-host/split Compose vertical slice (M0.5); mobile VPN/remote flows | M0.5 gate, nightly, release | Playwright, Compose harness, emulator labs, manual real-device checklist |
| L6 Performance & security | Budgets, benchmarks, hosted short soak, self-hosted continuous 24 h soak, fuzz targets, dependency and container scanning | Nightly/weekly soak/release | size-limit, Lighthouse, Criterion, fuzzers, CodeQL, Trivy/Grype, soak harness |

Test code ownership follows the source tree. Contract vectors live in `contracts/` and are
executed by every language binding; adding a vector without updating all consumers fails CI.

## 3. Behavior coverage by area

### 3.1 Control plane

- **Auth/session**: password success/failure/TOTP replay/rate limits/lock expiry; TOTP is
  required whenever `admin.totp` exists (no deployment toggle); device key challenge
  purpose/origin/device/nonce domain separation; session fixation/rotation; logout; session
  revocation on key removal; CSRF and Origin enforcement; proxy-header trust only from
  configured CIDRs. **Fresh/step-up (G1-09):** every sensitive operation (device
  create/enroll/disable/enable/revoke/rotate-token/enroll-target/rotate-host-key, access
  rule writes, trusted-key register/revoke, and any signing/key-management API) returns
  `403 fresh_login_required` from a trusted-key-only session or an expired
   `fresh_until`; `POST /api/v1/session/step-up` succeeds with password+TOTP, preserves the
   session id/cookie and UI drafts, and the retried operation succeeds once; step-up is rate
   limited like login and rejects TOTP replay; ordinary operations (recheck, rename,
   preferences, session revoke) work without Fresh. **Step-up error locality (G2-13):**
   with an existing valid session, wrong password or wrong/replayed TOTP returns
   `403 step_up_failed` (generic, rate-budgeted) and rate limiting returns `429
   rate_limited`; the response never logs the client out and preserves session, CSRF basis,
   and drafts; only a genuinely invalid/expired session returns `401 session_invalid` and
   triggers global expiry. Web, Tauri, and mobile dispatchers test 401/403 by endpoint +
   stable code, and only `401 session_invalid` clears the session.
- **Pairing/keys**: registration requires fresh authenticated session; key limit; rollback
  on failure; challenge single-use and 90 s expiry; deleted key revokes its sessions.
- **Devices/actions**: create issues a pinned-Headscale preauth and adopts the exact
  addresses Headscale registers; address conflicts are quarantined and never promoted;
  duplicate names; rename/order/model; revoke cascades and audit; egress preference;
  invalid action input; dual-role eligibility (`kind ∈ {client,target}`, active `targets`
  row for target eligibility) including `enroll-target`/`rotate-host-key` on an active
  client that is also a managed host, without losing source eligibility.
   Revocation enqueues `headscale_delete_node`, `headscale_expire` (fallback),
   `egress_kick`, `cert_revoke`, and `host_revoke` in the same transaction and bumps
   revisions; outbox retries are idempotent. **Lifecycle recovery (G2-10):**
   `reset-enrollment` is allowed only from a `disabled` overlay device whose Headscale
   node/address is missing or invalid (never from `revoked`); in one transaction it revokes
   tokens/credentials/keys/certificates/grants/sessions, enqueues
   `headscale_delete_node`/`egress_kick`/`host_revoke`, clears pinned addresses, sets
   `status='pending'` (same device id/name, audit `reset-enrollment`), bumps revisions, and
   returns metadata only; `enroll` from `pending` then issues a new one-time bundle.
   `enable` allows `proxy_only` devices without a Headscale node and overlay devices with a
   valid existing node/address (both issue a `reauth` bundle); an overlay device with
   missing/invalid node returns `409 device_state_invalid` with
   `recovery:"reset-enrollment"`. Tests cover proxy-only disable→enable, valid overlay
   enable, invalid-node enable 409→reset-enrollment→pending→enroll, revoked terminal, and
   UI no-dead-end assertions.
- **Access rules**: default deny; clipboard only with control; source/target validation;
  self-target rejection; update revision bumps ETag; client-visible filtering per source.
- **Target certificates/host policies (G2-01/G2-03/G2-04)**: inventory, host-policy, and
  desktop-password ticket responses are JSON objects `{payload:<JSON object>,
  signatures:[{kid, signature}, ...]}` (`payload` is never base64), signed over
  `ASCII(prefix) || RFC8785(payload_object)` with no trailing newline using prefixes
  `OwnMesh inventory v1\n`, `OwnMesh host policy v1\n`, and
  `OwnMesh desktop password v1\n`. Host-policy payload is
  `{v, target_id, target, nonce, issued_at, expires_at, policy_revision, peers, grants,
  host_policy_keys, password_ticket_keys}` with no `kid` inside payload. Password-ticket
  authorize response is `{ticket:{payload:{v:1, source_id, target_id, challenge, expires,
  issued_at}, signatures:[...]}, expires_at}`. Unknown fields rejected; signature list
  order not semantically significant; duplicate kids rejected; `kid` lowercase
  `[a-z0-9_-]{1,32}`; signatures/keys unpadded base64url. Mismatch between stored target
  and certificate rejected, expiry, nonce replay, enabled grants only. Certificate
  documents carry monotonic per-target `revision` (safe integer) and random 32-hex
  `certificate_id`; clients accept only a strictly higher revision (or identical-document
  replay), never compare random IDs, and reissue under a new authority before retiring the
  old one. Signed inventory `authority_keys` carry `{kid, purpose:"target-authority",
  public_key, not_before, not_after, status}` with `status ∈ {active, next, retiring,
  verify_only, retired}`; host-policy/password-ticket/backup key objects keep the schema
  without a status field. Signer `status` is signed payload and trust state persists per
  `kid` (immutable public key binding/purpose, status/eligibility, `added_revision`,
  monotonicity/tombstone record); envelope `signatures` are witness carriers only and
  never derive or expand trust. Verification rejects duplicate kids/unknown fields/unbound
  signatures and requires at least one valid signature from a pre-existing eligible signer
  (`active` or `retiring` in the client's persisted trust state); extra signatures from
  unauthorized/retired/verify-only keys are ignored whether valid or invalid, and unknown/
  unpinned witness signatures are ignored (not treated as malformed). Only after payload
  verification are trust-state changes applied: for a `kid` already seen, only forward
  transitions are allowed (`next→active`, `active→retiring`, `active|retiring→verify_only`,
  any→`retired`); for a previously unseen `kid`, a payload authenticated by a pre-existing
  eligible signer (`active`/`retiring`) may introduce it directly as `active`, `retiring`,
  `verify_only`, or `next`, or record an unseen `retired` tombstone, and the client stores
  that binding/status from the verified payload (G3-02; the initial bundle may seed
  `active`/`retiring`); `next` cannot sign inventory until activated, and `verify_only`
  verifies only unexpired certificates. `verify_only|retired` remain permanent tombstones
  including their public-key binding; resurrection (`verify_only|retired→active|next|
  retiring`), reuse of a tombstoned `kid`, mutation of an established key's material/
  purpose, non-monotonic status, and removal of a valid active signer without a signed
  transition are rejected. An unknown kid listed as `active`/`retiring` in a payload
  verified only by witnesses or with no pre-existing eligible signer is rejected. Bundle
  `authority_keys` uses the same status schema and the bundle signature must verify under
  an included `active`/`retiring` key. During target-authority overlap every `active` and
  `retiring` authority key MUST sign the inventory envelope (server issuance invariant,
  not SHOULD); issuance during overlap is always dual-signed, so a client pinning only the
  old `retiring` key can verify and learn the active successor. Client verification still
  follows the pre-existing eligible-signer rule (a payload carrying a valid pre-existing
  active signature remains verifiable even if a retiring signature is missing, per
  02 §4.6/04 §4.4); issuance-conformance tests assert the full required active+retiring
  signature set, and a missing required signature is an issuance failure. Retired/
  verify-only keys stay certificate-verification-only in clients until their signed
  certificates expire (max 180 days) and are never trusted for new inventory. Tests cover:
  G3-02 unusual catch-up — client knows only K0, skips K1's announcement, returns during
  overlap while K1 is active and K0 retiring, accepts K1 and its reissued certificates,
  then rejects K0-only inventory after K0 moves to verify_only/retired; previously seen
  verify_only/retired kid cannot be resurrected; K1 introduced by an unsigned witness or a
  payload lacking a pre-existing eligible signer is rejected; overlap MUST dual-sign
  signature-set conformance; a certificate with ~150 days remaining verified by a retired
  key; rejection after overlap; and the G2-01/G3-02 vectors below.
  **Host-policy monotonic lease (G2-04/G3-07):** each nonce fetch records
  `fetch_start = monotonic_elapsed_clock()` on a clock that continues across suspend
  (Linux `CLOCK_BOOTTIME`; Windows `GetTickCount64`, which includes sleep/hibernation;
  `QueryUnbiasedInterruptTime` excludes sleep and MUST NOT be used as a suspend-inclusive
  clock). Responses must satisfy
  `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` and nonce match; lease
  deadline = `fetch_start + (expires_at - issued_at)` (signed duration), never
  `now_at_receipt + TTL` and never wall-clock `expires_at`. Clock steps are ignored for
  lease lifetime; on clock-step detection, suspend resume, or failed refresh the agent
  evaluates the monotonic deadline and closes all channels/relays before further I/O when
  expired; platforms/APIs without a suspend-inclusive monotonic clock use the documented
  resume-close/refresh-before-I/O fallback (close all channels on resume and require a
  successful refresh before accepting I/O). Tests cover host clock ±300 s, backward step,
  delayed response, partition at 120/300 s, and suspend past expiry with an open channel
  forced closed; Windows tests assert `GetTickCount64`-based elapsed time, a dedicated test
  covers the resume-close fallback path, and source/static scans assert no
  `QueryUnbiasedInterruptTime` suspend-inclusive clock usage remains.
  Host policy is fetched from
  `GET /internal/v1/host-policy?nonce=<32 hex>` on the internal listener through the
  overlay-only internal vhost, using Target auth (source address maps to an active target)
  with no host token; hosts persist host-policy/password-ticket key pins from the bundle/
  signed inventory into protected durable state, verify with the G3-03 pre-existing-pin
  rule (unknown witnesses ignored; malformed/duplicate/unknown fields fail closed), and
  poll every 15 s (max 30 s). Full pin/verification tests are in §3.4.
- **Signed inventory (G2-01/G2-03)**: `GET /api/v1/inventory` (Session auth, overlay-only
  admin vhost) returns the canonical signed JSON object envelope; verify signature under
  the pinned authority key, subject binding, expiry, key rollover, and signed
  `authority_keys[].status`; the content `revision` is the global `inventory_rev`, while
  each subject has an independent issuance `sequence`, with ETag
  `"rev-<revision>-seq-<sequence>"`. Content digest is
  `content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`;
  it covers `v`, `revision`, `subject_device_id`, `targets`, `revoked_targets`,
  `authority_keys`, `host_policy_keys`, and `password_ticket_keys`; equal revision with a
  different digest is rejected. Tests cover: A's refresh/TTL expiry signs a new sequence
  for A without changing the global `inventory_rev`, B's cached bytes, sequence, ETag, or
  SSE stream; no global
  `invalidate` is emitted for issuance; 304 remains stable while unexpired and
  content-unchanged; expiry re-signs with a strictly higher sequence; lower sequence, equal
  sequence with different bytes, or equal revision with different signed content is
  rejected; expiry-only refresh at unchanged revision (changed `sequence`/`issued_at`/
  `expires`) keeps `content_digest` identical and active sessions preserved, never closing
  the session; dual-signed authority overlap; rollback, wrong subject, unknown/retired
  keys, and tampered documents rejected. **G2-01 vectors:** appended invalid signature by
  a retired key ignored; appended valid signature by a retired key ignored;
  `verify_only→active` rejected; stripped legitimate signatures rejected; forward
  `next→active→retiring→verify_only→retired` transitions accepted; bundle seed accepted.
  **G3-02 catch-up vectors:** K0-only client returns during overlap with K1 active/K0
  retiring and accepts K1 plus its reissued certificates; later K0-only inventory is
  rejected after K0 moves to verify_only/retired; previously seen verify_only/retired
  tombstone cannot be resurrected; K1 introduced by an unsigned witness or a payload with
  no pre-existing eligible signer is rejected; overlap issuance carries the full active+
  retiring MUST dual-sign set (missing-signature client semantics per 02/04 rules);
  all existing promotion/tombstone vectors remain. Python/Rust/Go/Kotlin/ArkTS/TS runners
  consume the same exact-byte vectors. Display names never authorize; grants/certificates
  come only from the verified document.
- **Subscriptions/portal**: token digest lookup, constant-time compare where applicable,
  unknown/revoked/disabled/expired token returns uniform 404, profile cache invalidation on
  policy/epoch change, ETag/304 with `Cache-Control: private, no-cache` on portal and
  authenticated API GETs, `no-store` on secret-bearing/SSE/error/internal/public-bootstrap-lookup responses (lookup has no ETag/Last-Modified/cookie/CORS),
  `public, max-age=300` + ETag on `/api/v1/well-known/mesh`, derived credential consistency
  with the egress auth adapter (shared vector), HY2/SOCKS auth outcomes. **Bundle lifecycle
  (G1-13):** a pending device's first `GET /sub/{token}` requires
  `X-OwnMesh-Bootstrap: <bootstrap_id>` and atomically consumes the issued bundle while
  returning the join profile; missing header is rejected; replay returns
  `409 bootstrap_consumed`; expired/unused bundles fail; `rotate-token` issues a `reauth`
  bundle (no membership key); `rotate-credential` returns only
  `{credential_epoch, subscription_rev}` and never a token/bundle, and profile refresh uses
  the existing token; `disable` makes `/sub` and `/usage` return 404 while retaining node/
   keys, revokes sessions and denies egress/hosts; `enable` restores only when the node and
   addresses are still valid and otherwise returns `409 device_state_invalid`; revoked
   devices stay 404 and require re-enrollment; `reset-enrollment` from a disabled
   invalid-node overlay device returns to `pending` (metadata only) and `enroll` issues a
   new bundle. `bootstrap_id` is exactly 32 lowercase hexadecimal characters everywhere
   (G2-03). Two-phase profile: join profile fetch through the protected public portal, poll
   for `phase=final` with backoff (≤ 60 s), validate control/TLS pins, atomically switch
   with the same Tailscale state directory, and reopen the overlay-only admin origin; an
   active node refetches the final profile directly. **Pending egress (G2-07):** while
   `egress.phase=pending`, profiles omit the egress outbound/SOCKS endpoint, carry
   `egress_available:false`, and keep the overlay ETag stable; no collector polls; after
   authenticated egress join/adopt/register the server stores address/pin, sets
   `phase=active`, bumps `subscription_rev`, renders `egress_available:true`, and starts
   collection; registration failure leaves pending and retries; single-host uses one
   overlay identity, split uses distinct control/egress identities.
- **Bootstrap locator, QR, and public lookup (04 §4.2, 02 §4.3):** parser tests cover
  the canonical `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<32 lowercase hex>&f=<64 lowercase hex>`
  form: URL ≤512 ASCII bytes, only host `join`/path `/v1`, query exactly `s,b,f` in fixed
  order, canonical percent-encoding with uppercase hex and decode/re-encode identity, `s`
  canonical HTTPS portal origin (development loopback exception only), `b` 32 lowercase
  hex, `f` 64 lowercase hex full `OwnMesh bootstrap v1` fingerprint over the complete
  signed bundle including `signature`; reject missing/duplicate/unknown/reordered/empty
  params, extra path/port/fragment/userinfo, lowercase/double/non-canonical escapes,
  malformed `b`/`f`, URL >512 bytes, and legacy `?b=<base64url...>` links without any
  fetch. QR tests assert a single error-correction Q or H symbol fits the worst-case
  512-byte locator, QR is generated only for `purpose=enroll`, and QR never contains
  bundle JSON, token, or membership key. Server lookup and sealed-store tests (G3-01):
  `GET /api/v1/bootstrap/{bootstrap_id}` only on public portal `mesh` vhost (Caddy allowlist
  exact `/api/v1/bootstrap/<32 lowercase hex>`); the public portal serve set is exactly
  `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and
  `GET /api/v1/bootstrap/{32 lowercase hex}`; all other public API paths return 404 on
  `mesh`; `/api/v1/bootstrap` is reachable on the portal `mesh` vhost and unreachable
  (absent/404) on admin/internal/hs/ops `8003` and egress `8002` (03 portal allowlist
  alignment); no auth/cookie/CORS; GET no body; unknown query `400` without oracle.
  `bootstrap_bundles` adds sealed immutable storage columns: `bundle_ciphertext BLOB`
  (AES-256-GCM of the exact canonical signed bundle bytes, stored once and never
  regenerated), `bundle_nonce BLOB(12)`, `bundle_aead TEXT NOT NULL CHECK(bundle_aead =
  'aes-256-gcm')`, `bundle_key_epoch INTEGER NOT NULL`,
  `bundle_sha256 BLOB(32) NOT NULL`, `bundle_bytes INTEGER NOT NULL` (≤8192),
  `erased_at TEXT NULL`; storage key = HKDF-SHA256(ikm = instance master key, salt =
  UTF8 `OwnMesh bootstrap-store v1`, info = UTF8(`instance_id || "\n" || bootstrap_id`),
  length 32), 96-bit CSPRNG nonce, AAD = UTF8(`OwnMesh bootstrap-store v1\n` ||
  instance_id || `\n` || bootstrap_id || `\n` || device_id || `\n` || purpose || `\n` ||
  expires_at || `\n` || bundle_sha256_hex), derived in memory from the read-only
  `master.key` with no extra secret file. Issuance order: create bundle → sign → seal →
  insert row+sealed record in the same `BEGIN IMMEDIATE` transaction → commit durably →
  return bundle/locator; a row cannot be `issued` without a valid sealed blob
  (`erased_at IS NULL`). Retrieval decrypts with the current master epoch, verifies
  `bundle_sha256` and byte length, and returns the complete signed bundle JSON object
  verbatim (no wrapper, ≤8 KiB, same signature/fingerprint); 200 `no-store` only when
  `status='issued'` ∧ `erased_at IS NULL` ∧ `expires_at > now` ∧ device status in
  `{pending, active}`; otherwise uniform `404 not_found` (a disabled device returns uniform
  404 while disabled; its blob may remain until expiry or erasure). Repeated lookups do
  not consume or activate the bundle; first `/sub` with `X-OwnMesh-Bootstrap` still
  consumes atomically (one 200 + one 409 on concurrent double `/sub`); lookup after
  consumed/expired/superseded/revoked/unknown/not-issued, after master rotation supersedes
  old-epoch blobs, and after restore-quarantine reconciliation is indistinguishable
  uniform `404 not_found` body/timing (never `bootstrap_invalid`/`bootstrap_consumed`).
  Persistence/rotation tests: issue → close console → lookup → restart service → lookup
  returns identical bytes/fingerprint; reauth and proxy-only bundles (no membership key);
  authority-key rotation while issued does not alter stored bytes/fingerprint (stored
  signed bundle remains valid under its included authority keys within validity/overlap
  rules until consumed/expired); master-key rotation changes `bundle_key_epoch` and
  supersedes/erases all outstanding old-epoch issued blobs in the same rotation
  transaction. Erasure tests: first `/sub` consumption, supersede (new bundle/token reset/
  enrollment reset), expiry reaper, device revoke/reset-enrollment, and restore-quarantine
  reconciliation atomically set `erased_at = now`, NULL ciphertext, retain only audit
  metadata, and all later lookups are uniform 404; disable need not erase but is 404 while
  disabled. Tamper/bounds: AAD or ciphertext tampering (wrong epoch/instance/bootstrap/
  device/purpose/expiry/hash/length) fails closed (500/404, never returns partial or
  mismatched bytes and leaks no oracle); 8 KiB bound enforced on issuance and response;
  real Caddy route test; backup includes sealed blobs + master key and restore quarantine
  erases all restored issued blobs under a new master epoch, forcing fresh enrollment
  bundles. Headers `Cache-Control: no-store`, no ETag/Last-Modified/Set-Cookie/CORS;
  per-source-IP rate limit and generic `429 rate_limited`; path/ID absent from access logs,
  metrics labels, and `problem.instance`; issuance rejects a signed bundle >8 KiB.
  Client-flow tests: no request before explicit
  portal-host + fingerprint-summary "Fetch bundle" confirmation; fetch is GET with no
  body/cookie/Authorization/token, redirects and proxies disabled, on the protected
  physical-network socket; response >8 KiB, 404, 429, TLS/network failure →
  `bootstrap_fetch_failed`; `s`/`b`/`f` mismatch (`portal_origin != s`, `bootstrap_id != b`,
  fingerprint != `f`), signature/schema/expiry failure → `bootstrap_invalid`; every
  failure stores no trust/partial state; manual JSON paste/file ≤8 KiB never fetches and
  >8 KiB rejects; manual and fetched paths enter full §4.3 confirmation before storage;
  already-enrolled re-bootstrap is destructive and preserves old trust until new state is
  fully stored; locator, QR, and bundle parsers are fuzzed.
- **Traffic**: normalization, clock/counter reset gaps, dedupe of replayed packets, device
  attribution, 2 s/60 s/3600 s aggregation, retention boundaries, source/device filtering,
  stale snapshot, quota cycle math, SSE event ordering and session expiry. **Coverage
  (G1-19):** valid deltas add `elapsed_ms` to each width's `covered_ms`; a point is returned
  only when `covered_ms ≥ min_bucket_coverage × width × 1000` (default 0.90); missing
  intervals inside a nonempty minute/hour, one failed source, restart, and queries after
  raw retention pruning return `null` for partial buckets while totals remain exact
  observed bytes; cross-source and cross-device aggregation preserves the same rule and
  never carries source A's coverage into source B.
- **Persistence/migrations**: fresh migrate, upgrade from every previous revision in CI,
  backup/restore round trip, unique/foreign-key/index constraints, concurrent reader/writer;
  audit hash-chain verification and signed archive export before pruning, with a failed
  archive blocking deletion; backup manifest signatures and ciphertext hash/size
  verification without decryption; restore drills exercised offline. **Durability and
  quarantine (G1-08):** control DB and security mutations commit with
  `journal_mode=WAL`, `synchronous=FULL` before ack/signature/SSE/outbox; power-loss fixtures
  preserve acknowledged revocations and issued sequences. **Host-side backup (G2-08) and
  G3-08 maintenance contract:** the host `meshctl backup` helper (root/operator with
  documented local-volume access on control and egress nodes, not the control API) calls
  loopback maintenance freeze
  (`POST /ops/v1/maintenance/freeze|thaw` on `127.0.0.1:8003`, bearer
  `secrets.dir/ops.token`), where the token lives only in the read-only immutable
  secrets root at `secrets.dir/ops.token` (`0400`, `10001:10001`), never in the writable
  auth-secrets/verifier store, and the host-side helper reads it from the host secrets
  path/volume; the helper's actual ops.token file path is tested. Freeze/thaw failures use
  the sole maintenance error code `maintenance_in_progress` (HTTP 503) everywhere; no
  `maintenance_freeze` API error code exists (the DB setting `maintenance_freeze` may keep
  its name); a contract snapshot test asserts the sole code. The helper freezes API
  mutations/SSE/background writers, drains the current transaction, returns
  `inventory_rev` and per-subject high-water snapshot, checkpoints/SQLite-backups
  `control.db`, quiesces Headscale (stop/copy or documented SQLite backup), snapshots
  secrets/auth-secrets/immutable roots, egress TLS state, and sealed issued-bundle blobs
  plus the master key, thaws, and restarts Headscale;
  freeze auto-expires at `expires_at` or control restart, retries/aborts are idempotent, and
  stale freeze is cleared with audit. Artifacts are encrypted first, then hashed; the
  detached manifest carries `backup_id`, `created_at`, `format_version`, `schema_version`,
  `inventory_rev`, per-subject high-water map, Headscale snapshot metadata, and per
  artifact name/byte size/ciphertext SHA-256, and is signed with the host-side backup key
  (not in the API process); host verification checks signature plus ciphertext hash/size
  without decryption. Split profiles produce one composite backup sharing `backup_id`.
  Tests cover both profiles, helper actual ops.token path, freeze/thaw response codes and
  sole `maintenance_in_progress` contract snapshot, freeze/thaw/quiesce, parallel joins and
  key rotation during freeze, timeout/process death, manifest hash/size, sealed bundle
  backup/restore, and restore quarantine: restoring a pre-revocation backup enters
  quarantine, restores sealed issued-bundle blobs under a new master epoch and erases them
  all during `meshctl restore --quarantine` (forcing fresh enrollment bundles), existing
  clients/hosts fail closed on unknown keys, revoked principals stay denied, and only
  operator re-authorization/re-enrollment (new bundles, rotated target-authority/host-policy/
  password-ticket keys, Headscale reconciliation, master rotation, session/challenge
  revocation) lifts quarantine; no restoration path preserves high-water marks without
  re-authorization.
- **Per-service identity, mounts, and verifier migration (G1-14/G2-09):** tests run with
  the published service identity/mount matrix under read-only rootfs and real service UIDs:
  `control-plane` `10001:10001` (rw `control-data`, `auth-secrets`, socket dir; read-only
  immutable roots it uses; no Caddy/Headscale/egress TLS secret access), `caddy`
  `20001:20001` (rw caddy data/config; read-only own DNS secret only), `headscale`
  `20002:20002`, `egress-proxy` `10002:10002` (no writable state or service/metrics
  tokens; config plus read-only HY2 cert/key via group access), `egress-ctl` `10003:10003`
  (rw `egress-state` and writable `egress-tls` dir; read-only service/metrics tokens; owns
  registration/pin staging/TLS renewal), `overlay-client` `20003:20003`; app.sock dir
  `0750` `10001:ownmesh-http`, socket `0660`; shared `/run/ownmesh/egress` dir `0750`
  `10003:ownmesh-egress` with sockets `0660`; `egress-tls` dir `0750`
  `10003:ownmesh-egress` whose group includes proxy UID 10002, `hy2/` cert+key readable by
  the proxy group (key `0440` root/10003-group-readable), `metrics/` readable only by ctl
  (key `0400`); each service cannot read another service's secrets; `ops.token` exists only
  in the read-only immutable secrets root (`secrets.dir/ops.token`, `0400`,
  `10001:10001`); the backup signing key exists only on the host path, never in the API
  process. `admin.verifier`/`admin.totp` live in the writable secrets volume for
  `control-plane`; first-login scrypt→Argon2id upgrade writes temp + fsync + atomic rename
  and records the verifier digest; a write failure (read-only/full/injected EIO) returns
  `503 verifier_upgrade_failed` and creates no session; startup reconciles a changed digest
  and bumps `verifier_rev`, revoking password-minted sessions; interrupted replacement
  leaves the old verifier valid. Egress TLS renewal (owned by `egress-ctl`) writes a new
  key/cert pair in its writable `egress-tls` directory (temp+fsync+atomic rename), stages
  the new HY2/metrics SPKI pins with control via `POST /internal/v1/egress/tls` (control
  adds pin, bumps `subscription_rev`, renders profiles), waits for pin set/subscription
  propagation (≥ refresh interval or operator confirmation), atomically replaces cert/key
  and signals `egress-proxy` reload over UDS, then retires the old pin; pending/failed
  staging leaves the old pair active. Issuance/renewal/reload/old-pair fallback/failure are
  tested in single-host and split under read-only rootfs and real UIDs; UDS peer-UID checks
  (`egress-ctl` accepts only UID 10002; the proxy never exposes these sockets to clients)
  and socket ownership via `ps`/`ss` are asserted.
- **Static assets**: path traversal attempts, immutable cache headers, compression negotiation,
  SPA fallback and 404 for `/assets/*`.

### 3.2 Web and desktop UI

- **Unit**: island layout/slot/clamp math, traffic series append/gap logic, rate formatting,
  relative time, quality meter hysteresis, clipboard state machine, user identifier
  validation, desktop password derivation vectors.
- **Component/a11y**: login states, device list filters and empty/loading/error states,
  permission dirty/save/cancel with keyboard, picker combobox keyboard semantics, dialog
  focus trap and background inert, chart slider keyboard/touch, reduced-motion and
  forced-colors.
- **E2E offline fixtures**: 320/345/390/768/840/1240/1440 widths × light/dark; reduced motion; stale and
  offline states; token expiry returns to login; route deep links; browser back/forward;
  no horizontal overflow; no unexpected network requests. Remote/files flows use stubbed
  Tauri IPC for UI and loopback fixtures for protocol. The Web build (`VITE_TARGET=web`)
  MUST NOT register remote/files routes or load their chunks: E2E asserts direct Web
  remote/files paths are unavailable and the entry graph contains zero `@tauri-apps`
  strings and zero remote/files chunks. **Step-up and lifecycle (G2-10/G2-13):** wrong
  password/TOTP or rate-limited step-up (`403 step_up_failed`/`429 rate_limited`) stays
  inline in the dialog and preserves session/CSRF/draft; only `401 session_invalid` from
  any endpoint expires to sign-in. Disabled `proxy_only` devices can be enabled; a disabled
  overlay device with invalid membership shows "Reset enrollment" (never an impossible
  enroll) → pending → new bundle; revoked devices show terminal state; no dead-end action.
- **Desktop Rust**: admin allowlist, path/selection rules, RFB frame parser (valid, malformed,
  oversized, fragmented), clipboard text protocol, resume isolation, vault key binding,
  canonical SetPixelFormat (fixed 32-bpp) acceptance and hostile pixel-format rejection,
  host-owned transfer client (`begin`/`resume`/`write`/`commit`/`abort`, client-local
  download temp, no client-supplied host temp paths), signed-inventory `authority_keys`
  status/trust-state verification with `content_digest` stability across expiry refresh,
  Rust-owned VncAuth termination (hard 1.0/M3 deliverable, ADR-0009: native
  prompt/derivation/vault; VncAuth handshake in Rust; ephemeral loopback token-bound
  single-use WebSocket RFB bridge with None security to noVNC; strict `Host`/`Origin`
  validation against Tauri app origins; single client; immediate close on disconnect/policy
  change; CSP `connect-src` allows only `'self' ipc: http://ipc.localhost ws://127.0.0.1:*`
  and tests run the production CSP in release Tauri WebViews on Windows and Linux; token is
  256-bit single-use with 30 s redemption and redacted from logs; no credential crossing
  IPC, logs, or WebView; zeroization of credential buffers; wrong-origin, wrong/expired
  token, second-client, and navigation attempts rejected), in-process `russh` with a
  vault/CNG P-256 `Signer` (no system OpenSSH, no temp key files, cancellation and
  non-exportable Windows CNG / Linux vault paths), single-instance behavior, command input
  bounds.
- **Patched noVNC integration and real RFB wire trace (G3-05):** the packaged desktop
  app uses only `apps/desktop/third_party/novnc/`: a pinned upstream release (exact
  version pinned in `contracts/version.json`, e.g. upstream 1.7.0) plus a first-party
  narrow patch with MPL-2.0 notices, patch file, and build script; upstream noVNC is not
  shipped unmodified. CI deterministically fetches/checks out the pinned upstream tag and
  applies/compares the patch (reproducibility vs pinned upstream, pinned version check) and
  verifies notices/source manifest. Tests run the actual packaged noVNC through the Rust
  loopback WebSocket bridge and the real host-agent guard against real TightVNC and
  TigerVNC servers and assert: exact SetPixelFormat bytes (32 bpp, depth 24, little-endian,
  true-colour 1, maxima 255, red shift 16, green 8, blue 0, zero padding), exact
  SetEncodings allowed list (Raw(0), CopyRect(1), Hextile(5), Tight(7) with filter types
  0–4 only, DesktopSize(-223), ExtendedDesktopSize(-308), Fence(-312), text extension only
  when clipboard is granted), no Continuous Updates(-313)/`EnableContinuousUpdates` (never
  offered, sent, or enabled even when the server advertises it), no Tight JPEG/PNG
  subencodings, QualityLevel/CompressLevel, ZRLE/TRLE, or unknown encodings, colored first
  frame with correct RGB red/green/blue on a test pattern (shifts 16/8/0), request pacing
  at 60/30/15 requested updates/s for Smooth/Balanced/Low, clipboard gating, and
  release-WebView integration on Windows and Linux with production CSP. VncAuth remains
  terminated in Rust before the bridge (None security to noVNC); no credential crosses
  IPC/logs/WebView. Mobile native decoders compile the same canonical pixel format and
  allowed encodings and share cross-language format/encoding tests; the guard keeps
  admitting only the canonical format/allowlisted encodings for all clients and closes
  unsupported messages/encodings/pixel formats with audit.
- **Journal and file ABI (G1-17/G1-18/G2-11)**: journal rows persist encrypted locators
  (`local_root_id`, `local_rel_path_enc`, `remote_root_id`, `remote_rel_path_enc`),
  `binding_hash`, `source_mtime_ns`, `source_size`, `chunk_ranges`, `prefix_sha256`, and
  client-local download `temp_name` or opaque host `transfer_id` (the host persists its own
  transfer record; clients never send `.ownmesh-part-*`/`.ownmesh-trash*` host paths);
  restart/size-mtime/prefix-hash mismatch handling; missing or expired folder/SAF/picker
  grants move the journal to `needs_reselect` and UI asks for reselection; reselecting a
  similarly named wrong file fails the binding hash; orphan cleanup touches only
  client-local temp names inside journal-referenced roots and marks unavailable locators
  for later cleanup without recursive scans. The shared engine borrows and
  duplicates caller fds (`dup`/`F_DUPFD_CLOEXEC`) and never closes the caller's fd; Android
  JNI closes the detached `ParcelFileDescriptor` original in `finally`; tests cover error,
  cancel, fd reuse, repeated operations, and engine failures at the JNI boundary.
- **Bootstrap locator onboarding UI (07 §2.2, 04 §4.2):** locator review shows the target
  portal host and fingerprint summary and makes no request before explicit "Fetch bundle";
  cancel/back performs no fetch and stores nothing; fetch failure (network/TLS/404/429/
  oversize), schema/signature/expiry failure, `s`/`b`/`f` binding mismatch, and fingerprint
  mismatch show stable `bootstrap_invalid`/`bootstrap_fetch_failed` states with no trust
  stored and old enrollment preserved; successful fetch enters the full fingerprint/field
  confirmation screen and stores state only after explicit confirmation; manual bundle
  paste/file accepts ≤8 KiB, rejects >8 KiB, never fetches, and uses the same confirmation
  screen; already-enrolled re-bootstrap requires destructive confirmation + unlock/PIN and
  wipes old trust only after the new state is fully stored; locator/QR/bundle data never
  appears in history, clipboard by default, or logs.
- **Packaging**: NSIS/deb/user-install payloads start on clean VMs; rollback script works;
  Linux desktop entry and user-service sidecar work under Xvfb; Windows service install and
  uninstall scripts are idempotent. Windows unsigned builds are allowed only when clearly
  labeled `unsigned` in release notes, artifact names/metadata, and updater UI.

### 3.3 Mobile (HarmonyOS and Android)

- **Shared Go engine** (runs on host and device): protocol parser unit tests, SSH/SFTP/RFB
  loopback fixtures, path policy, host-owned `ownmesh-transfer`
  begin/resume/write/commit/abort client flows and hostile temp-path rejection, clipboard limits, target
  certificate proof, password derivation golden vectors, `-race`, fuzz targets for JSON/
  RFB/SFTP name handling; journal locator/`needs_reselect`/prefix-hash/orphan-boundary
  tests; fd borrow/dup/close tests including JNI error, cancel, and reuse; signature
  verification in Rust/Go/Kotlin/ArkTS/TS for JSON object envelopes, signed
  `authority_keys.status` forward transitions and G3-02 authenticated catch-up (pre-existing
  eligible signer may introduce unseen kids; tombstones permanent; witness-only/unsigned
  introduction rejected; overlap MUST dual-sign active+retiring), `content_digest`
  (expiry-only refresh keeps digest and sessions), and retired/verify-only authority keys;
  exact-byte vectors cover appended valid/invalid retired-key signatures ignored,
  `verify_only→active` rejected, stripped signatures, bundle seed, K0-only→K1 catch-up, and
  retired-only rejection; mobile native RFB decoders compile the same canonical pixel
  format (32 bpp, depth 24, LE, true-colour, max 255, shifts 16/8/0) and allowed encodings
  (Raw, CopyRect, Hextile, Tight filters 0–4, DesktopSize, ExtendedDesktopSize, Fence; no
  Continuous Updates, Tight JPEG/PNG, QualityLevel/CompressLevel, ZRLE, TRLE) with shared
  cross-language format/encoding tests.
- **HarmonyOS**: Node logic tests for pure TypeScript; HUKS signing tests on emulator/device;
  ArkUI isolated flows (login empty/error, device island selection/drag/reset, traffic range
  switch, security toggle, remote reconnect, file picker cancel/upload/download) using the
  offline harness; HAP content checks (permissions, exported components, API level, ABI,
  license files, forbidden strings); two-phase join/final profile switch, Fresh step-up
  dialog preserving drafts with 403/429 local errors, bundle reauth after a 404/disable→
  enable, reset-enrollment recovery from a disabled invalid-node device (no dead end),
  pending-egress profile (`egress_available:false`→`true`), host-owned transfer
  upload/resume/download, canonical SetPixelFormat and allowed-encoding acceptance with
  cross-language decoder format/encoding tests, retired-key verify-only certificate
  acceptance with signed status transitions, and G3-02 catch-up (K0-only client accepts K1
  and reissued certificates; retired-only inventory rejected).
- **Android**: JUnit for viewmodels/reducers, network clients and token storage; Robolectric
  for Keystore/EncryptedFile wrappers where possible; Compose UI tests for key flows; JNI
  wrapper tests with loopback fixture; VpnService lifecycle unit tests with a fake builder;
  instrumentation on emulator (VPN permission dialog may be manual); APK content checks.
  `libbox` is built from the pinned sing-box source tag with fixed Go/NDK/gomobile
  toolchains in CI/release (checksums, SBOM, notices; no assumption of an official prebuilt
  AAR); tests cover refresh while the tunnel is down/rebuilding; background file transfers
  pause after the current chunk and resume on return with no data-sync foreground service;
  two-phase profiles (including pending egress `egress_available`), Fresh/step-up on
  sensitive actions with 403/429 local dialog errors preserving session/CSRF/draft, bundle
  lifecycle/reauth, reset-enrollment→pending→enroll recovery, host-owned transfer
  upload/resume with client-local download temp, JNI fd borrow/dup/close
  (error/cancel/reuse), journal locator reselect, and dual-sign/status/content_digest
  verification/rotation including G3-02 catch-up vectors; remote-desktop native decoder
  compiles the same canonical pixel format/allowed-encoding list (no Continuous Updates)
  and passes cross-language format/encoding tests.
- **Bootstrap locator and lookup (mobile, 09 §2.3):** QR/deep-link parsing tests reject
  duplicate/unknown/reordered parameters, non-canonical percent-encoding, extra
  path/port/fragment, >512-byte URLs, and legacy bundle links; QR scan shows portal host +
  fingerprint summary and performs no fetch until explicit "Fetch bundle"; fetched lookup
  uses GET with no cookie/Authorization/token/body over the protected physical-network
  socket, redirects/proxy disabled, ≤8 KiB; uniform 404/expired/consumed/superseded/revoked
  states and invalid/unknown responses show `bootstrap_fetch_failed` without oracle;
  `bundle.portal_origin != s`, `bootstrap_id != b`, fingerprint mismatch, signature/schema/
  expiry failure show `bootstrap_invalid` and store no trust; manual JSON paste/file ≤8 KiB
  never fetches and >8 KiB rejects; full §4.3 confirmation precedes secure storage; QR only
  for enrollment and never containing bundle/token/membership key; a single Q/H
  symbol fits the 512-byte locator; destructive re-bootstrap preserves old state until the
  new state is fully stored.
- **Manual real-device acceptance** (recorded, not automated): VPN permission and tunnel up/down,
  scan locator → explicit Fetch bundle confirmation → full fingerprint confirmation (and manual JSON paste/file fallback), uniform 404/fingerprint mismatch/>8 KiB failure with no trust stored, screen-off background operation and honest limits, network switch, process-kill recovery,
  remote desktop visual/keyboard/clipboard, file picker/upload/download, app upgrade
  preserving data, revocation disconnect within 30 s, join→final profile switch, Fresh
  step-up including a failed local retry, reauth bundle after disable→enable,
  reset-enrollment recovery, host transfer resume, and fail-closed behavior after a
  quarantined restore (re-enrollment required).

### 3.4 Managed host agent (shared Go, Windows and Linux)

The host agent in `services/host-agent/` is tested with hostile-but-enrolled clients and
raw VNC/RFB/SSH inputs:

- **SSH surface (G1-02/G1-03/G2-11):** only allowlisted channels are implementable: `sftp`
  (path-confined), `ownmesh-rfb`, allowlisted `ownmesh-transfer` subsystem (binary/framed
  `begin`/`resume`/`write`/`commit`/`abort`/`status`; host allocates opaque
  `transfer_id` and `.ownmesh-part-<uuid>` temp with exclusive 0600 and persists a
  principal/destination-bound record), and fixed `file-op`/clipboard/password-rotation exec
  requests; malicious clients attempting `direct-tcpip`, `shell`, arbitrary exec,
  agent/X11 forwarding, remote/Unix forwarding, `ssh -N`, or port forwarding are rejected
  with an audit event; raw VNC (`5900/5901`, loopback listener) is unreachable from the
  overlay/LAN and reachable only by the host-agent service identity; host configuration
  contains no `authorized_keys`/OpenSSH dependency and no password-authentication path.
- **RFB policy guard (G1-02/G2-12/G3-05):** post-auth client messages allow only canonical
  fixed 32-bpp `SetPixelFormat` (type 0, exact 20 bytes, zero padding, depth 24,
  big-endian 0, true-colour 1, max 255, shifts 16/8/0, alpha ignored), `SetEncodings`
  limited to the allowlisted encodings/pseudo-encodings (Raw(0), CopyRect(1), Hextile(5),
  Tight(7) with filter types 0–4 only, DesktopSize(-223), ExtendedDesktopSize(-308),
  Fence(-312), and text extension only when clipboard is granted; no Continuous Updates,
  Tight JPEG/PNG subencodings, QualityLevel/CompressLevel, ZRLE/TRLE, or unknown offers),
  `FramebufferUpdateRequest`, `Fence`, gated `KeyEvent`/`PointerEvent`/`ClientCutText`;
  hostile pixel formats (wrong length/padding/endian/true-colour/max/shifts) or non-
  allowlisted encodings are rejected and close the relay; `EnableContinuousUpdates`/
  `ContinuousUpdates`/unsupported messages remain rejected. A raw independently written
  RFB client authenticated to the agent cannot turn a view-only grant into control:
  `KeyEvent`, `PointerEvent`, and `ClientCutText` are rejected and the relay is closed
  with a policy-violation audit; clipboard (both directions) is enabled only for
  `remote=control && clipboard=true`; a downgrade or revocation during an existing
  connection closes it; unsupported/invalid RFB messages close the relay; VncAuth is still
  forwarded end-to-end to loopback VNC without exposing a direct socket. Tests run against
  both loopback fixture servers, the supported UltraVNC/X0tigervnc reference installs, and
  real TightVNC/TigerVNC servers with the actual packaged patched noVNC (pinned upstream +
  first-party patch under `apps/desktop/third_party/novnc/`) through the Rust bridge and
  real host guard plus mobile native decoders: exact SetPixelFormat bytes (shifts 16/8/0),
  exact SetEncodings allowed list, no Continuous Updates/`EnableContinuousUpdates`, colored
  first frame with correct RGB, request pacing 60/30/15 requested updates/s, clipboard
  gating, and desktop release-WebView integration (G3-05).
- **Host-owned transfer (G2-11):** real `begin`/`resume`/`write`/`commit`/`abort` flows
  verify commit readback SHA-256 and atomic no-replace rename; a malicious peer cannot
  address another principal's `transfer_id`, temp, or raw SFTP temp/trash metadata; records
  expire and clean up by policy; crash/restart resume works for the same bound principal;
  host restart cleans orphaned temp records; client crash/resume reuses the same binding;
  raw SFTP and fixed `file-op` reject hidden/temp/internal names; downloads use
  client-local temp files in the user-selected root only.
- **Policy lease (G1-04/G2-04/G3-07):** hosts poll `GET /internal/v1/host-policy?nonce=`
  every 15 s (max 30 s) and record `fetch_start` on a suspend-inclusive monotonic clock
  (Linux `CLOCK_BOOTTIME`; Windows `GetTickCount64`; `QueryUnbiasedInterruptTime` is not
  used because it excludes sleep; a source/static scan asserts no residue); response
  validation requires `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` and nonce
  match; lease deadline = `fetch_start + (expires_at - issued_at)`, never receipt time or
  wall-clock `expires_at`. Verified renewal with unchanged grants performs no state/file
  rewrite and no channel churn; clock steps are ignored, and on clock-step detection,
  suspend resume, failed refresh, or partition the agent evaluates the monotonic deadline
  and immediately closes all agent SSH sessions/channels/relays and denies new
  authentications when expired (with channels open across suspend past expiry closed
  before further I/O); policy revocation/disable closes channels within 30 s when online;
  an hour of unchanged grants keeps working through renewals; service restart, control
  partition at 120/300 s, host clock ±300 s, backward step, and delayed response are
  tested; a real suspend-past-expiry test closes an open channel at the deadline even if
  the wall clock moves. Platforms/APIs without a suspend-inclusive clock use the
  resume-close/refresh-before-I/O fallback (close all channels on resume and require a
  successful refresh before accepting I/O) tested explicitly; no `QueryUnbiasedInterruptTime`
  suspend-inclusive clock usage remains in docs, code, or tests.
- **Authority catch-up, host verification, and durable pins (G1-11/G2-01/G3-02/G3-03):**
  inventory authority verification uses the G3-02 catch-up rule (only a pre-existing
  eligible signer may introduce unseen kids; immutable bindings; permanent tombstones;
  overlap MUST dual-sign all active+retiring keys; appended retired/unknown witness
  signatures ignored; malformed signatures/duplicate kids/unknown fields/unknown kid with
  known non-verifying signature fail closed). Host-policy and password-ticket responses
  use one host acceptance rule: envelope `{payload:<object>, signatures:[{kid,signature}]}`;
  the host verifies at least one valid signature under a key in its persisted pre-existing
  pinned host-policy/password-ticket key set (pinned binding, current/not retired at
  verification); witness signatures from unknown/unpinned kids are ignored (neither
  authentication nor malformed); malformed signature encoding, duplicate kids, unknown
  envelope/payload fields, invalid key objects, payload/pin mismatches fail closed. Server
  issuance invariant: the active host-policy key MUST sign every response and during
  overlap the active key and every retiring key MUST sign; password tickets use the same
  rule and include active+every retiring key during overlap; hosts do not classify active
  vs previous locally (key objects have no status). Password-ticket keys remain distinct
  from host-policy keys. An offline host returning inside the 7-day overlap verifies a
  dual-signed host-policy response with its old pinned key and learns the new announced
  key; after the overlap the old key no longer signs and a host offline past the support window requires a new
  bundle/re-enrollment. **Durable pins:** protected state files Linux
  `/var/lib/ownmesh/host-agent/policy-keys.json` (root/service UID, `0600`, dir `0700`) and
  Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL restricted to
  host-agent service identity/SYSTEM, administrators only). Contents: schema version,
  immutable pinned key bindings for host-policy/password-ticket keys (`kid`, `purpose`,
  `public_key`, `not_before`, `not_after`), status/retirement/tombstone records (removed/
  retired kids retained as tombstones), last verified `policy_revision` (display only);
  grants, peer lists, and lease deadlines stay memory-only. Writes use temp+fsync+atomic
  rename and directory fsync; installation config supplies initial pins only when no
  persisted state exists (absent file on first boot), a missing state file with stale
  install pins fails closed, corrupt state fails closed and requires re-enrollment, learned
  keys/pins are persisted atomically before new authorization is applied, upgrades
  preserve pins, and a restart never rolls back to stale installation pins. After any
  restart the agent denies all SSH until it fetches a fresh nonce-bearing host-policy
  response using persisted pins and verifies a fresh lease; no stale grant is reused. The
  backup helper treats host pin state as node-local config (not required for server backup;
  re-enrollment is possible if lost). Tests: old-only host returns during overlap and
  learns new keys; complete process/OS restart after the old signer stops uses persisted
  pins, obtains a fresh lease, requests no new bundle, and has no stale grants; missing
  state file with stale install pins fails closed; corrupt state fails closed; installation
  pins do not roll back learned state; unknown witness signature ignored; malformed
  signature/duplicate kid rejected; payload pinned to old key after retirement rejected;
  host-policy and ticket verification rules; Windows and Linux paths/atomic writes (mode/
  ACL, temp+fsync+rename, crash points) tested.
- **Packaging/platform adapters:** Windows and Linux adapters build from the same Go
  module with identical policy tests; Windows path corpus, Linux units/X0tigervnc, and
  install/uninstall/rollback scripts are exercised on their platform runners.
- **Dual-role desktops (G1-12):** two Windows and two Linux desktops each act as source and
  target; bidirectional remote-desktop and file sessions use separate directional grants,
  each host serves its own RFB guard/lease, migration maps transport-bearing desktops to
  `kind:"target"` or adds a `targets` row on a `client` without losing source eligibility,
  and `enroll-target`/`rotate-host-key` work on an active client/target.

### 3.5 Deployment and operations

- `deployment.toml` schema validation; invalid/missing values produce actionable errors.
  Tests enforce Headscale-authoritative addressing (no `overlay.control_address`,
  `overlay.egress_address`, or `address_index` in config/DB), `[tls.acme]` nesting with
  wildcard DNS-01 default, `server.socket_path`/`server.egress_auth_bind`/`server.ops_bind`
  keys, rejection of removed `bind`/`behind_proxy`/`trusted_proxies` rows, and reject any
  TOTP deployment toggle. **Prefix validation (G2-06):** `overlay.ipv4_cidr` is contained in
  `100.64.0.0/10` (default `100.64.0.0/16`, allowed /16–/24); `overlay.ipv6_cidr` is a
  /48–/64 contained in `fd7a:115c:a1e0::/48`; arbitrary ULA prefixes such as
  `fd00:64::/48` are rejected at config validation. Phase validation: `phase=join` uses
  route-less link-only TUN addresses in `169.254.0.0/16` with no global/overlay/default
  routes; `phase=final` requires the Headscale-adopted IPv4/IPv6 addresses inside the
  configured overlay prefix and rejects overlap/mismatch during join validation rather than
  rejecting the adopted final address.
- Compose config renders and validates in CI (`docker compose config -q`); images build for
  amd64 and arm64 on release runners (missing runner is BLOCKED evidence); container
  healthchecks pass in a smoke stack; server containers use `network_mode: host` with Caddy
  owning public `:80/:443` and explicitly configuring `protocols h1 h2` on every server
  (HTTP/2 over TLS, no HTTP/3/QUIC, no Caddy UDP 443); control exposed to Caddy only through
  `/run/ownmesh/control/app.sock` (dir `0750` `10001:ownmesh-http`), control loopback
  `127.0.0.1:8002` (egress auth, bearer-only) and `127.0.0.1:8003` (ops), Headscale loopback
  `127.0.0.1:8080`/`:50443` plus STUN `3478/udp`; Caddy runs with **`admin off`** (no
  `127.0.0.1:2019` listener/configuration API; `caddy validate` + atomic config replace +
  service restart, health via public/overlay HTTPS vhosts and `meshctl status`); per-service
  UID/GID and mount matrix (control-plane `10001:10001`, caddy `20001:20001` with only its
  own DNS secret, headscale `20002:20002`, `egress-proxy` `10002:10002`, `egress-ctl`
  `10003:10003` with writable `egress-tls` and `egress-state`, overlay-client `20003:20003`);
  single-host and split Compose each define both `egress-proxy` and `egress-ctl` services
  with host network, distinct users, and a shared `/run/ownmesh/egress` tmpfs/volume (`0750`
  `10003:ownmesh-egress`, sockets `0660`); listeners: HY2 public/wildcard UDP address
  (`0.0.0.0:443/udp` default, public entry owned by `egress-proxy`, independent of the
  adopted overlay identity), GOST SOCKS5 on the adopted overlay address `:21080/tcp` and
  relay range `:21100-21199/udp` (owned by `egress-proxy`), traffic/metrics/health HTTPS on the
  adopted overlay address `:9100/tcp` with pinned SPKI and Bearer `egress.metrics_token`
  constant-time, `no-store` (`/traffic` JSON collector `{at, generation, counters, clock,
  cycle, earlier[]}`, `/metrics` Prometheus text, `/healthz` liveness; owned by
  `egress-ctl`), loopback-only stats APIs `127.0.0.1:21090/tcp` (HY2 trafficStats) and
  `127.0.0.1:21091/tcp` (GOST API/metrics) with proxy-owned secrets, and UDS
  `/run/ownmesh/egress/auth.sock` (HY2 `/auth/hy2`), `/run/ownmesh/egress/gost-auth.sock`
  (GOST gRPC plugin, group-restricted to proxy; no IP loopback), and optional
  `proxy-stats.sock` (auxiliary/diagnostic only, not the sole stats source) with peer-UID
  checks (`egress-ctl` accepts only UID 10002; the proxy never exposes these sockets to
  clients). Egress firewall/cgroup policy: `egress-proxy` outbound denies all loopback,
  RFC1918 private, link-local, CGNAT/overlay, multicast, metadata (`169.254.169.254`/
  `169.254.0.0/16`) and host-local destinations, allowing public Internet only (its loopback
  stats binds are inbound listeners, not a client outbound loopback exception); `egress-ctl`
  outbound allowlist is only loopback `127.0.0.1:8002` (or `[::1]:8002`), loopback
  `127.0.0.1:21090`/`127.0.0.1:21091` for local proxy stats APIs with secrets, overlay
  control `internal.<domain>` TCP 443, and the configured DNS resolver UDP/TCP 53, with no
  other private/loopback/link-local/CGNAT/metadata destinations; ctl inbound is only the
  adopted overlay `:9100/tcp` plus local UDS, never public. No bridge-network or fixed-address
  assumptions remain. `network_mode: host` behavior and real production UIDs/firewall rules
  are exercised in Linux integration tests in single-host and split, not only by config
  rendering.
- Process-count assertion: the control-plane container runs one application process with
  no per-request shell/child-process spawn (asserted from the process list during the
  fixture suite and in the Compose smoke stack), referencing `11-performance-engineering.md`
  §1/§5.1; the host agent runs one service process with raw VNC loopback-only; the egress
  node runs exactly two services, `egress-proxy` (HY2/GOST only) and `egress-ctl` (no HY2/
  GOST), asserted via `ps`/process and socket ownership (`ss`) in the Compose smoke stack.
- Headscale is the pinned release with sequential allocation; tests cover reversed,
  concurrent, expired-preauth, and hole-inducing joins, address adoption and conflict
  quarantine, restart, and both single-host and split profiles against the real pinned
  Headscale process (not just a fake adapter). Two-phase join/final profiles are exercised
  end to end: clean host → public portal join profile (link-only `169.254.0.0/16` TUN,
  routeless) → node registration → adopted IPv4 and IPv6 addresses inside the configured
  overlay prefixes → final profile poll (≤ 60 s) → atomic switch → overlay-only admin
  login; existing nodes fetch the final profile directly; invalid prefix configurations
  are rejected. **Clean split startup (G2-07):** a clean split control starts with
  `egress.phase=pending` and no egress metrics URL/pin required, renders profiles with
  `egress_available:false` and stable ETag, and starts no collector; `egress-ctl` joins,
  adopts its overlay address, and calls `POST /internal/v1/egress/register` (one-time join
  token plus service token) with address/TLS SPKI/metrics/node id; control atomically stores
  the endpoint/pin, sets `phase=active`, bumps `subscription_rev`, renders
  `egress_available:true`, and starts collection. Registration failure leaves pending and
  retries; restart preserves active/pending state; single-host keeps one overlay identity
  (egress SOCKS/traffic/metrics bound to the control host's adopted address; HY2 public wildcard),
  split uses distinct control/egress identities.
- Caddy routing: public `mesh.<domain>` returns 404 for `/`, all other `/api/*`, malformed
  bootstrap paths, and `/healthz`, and 200 for the complete public portal serve set —
  `/sub/*`, `/usage/*`, `/api/v1/well-known/mesh`, and exact
  `GET /api/v1/bootstrap/<32 lowercase hex>`; all other public API paths return 404; the
  bootstrap lookup is reachable on the portal `mesh` vhost and absent/404 on
  admin/internal/hs/ops `8003`/egress `8002` (03 portal allowlist alignment tests),
  unauthenticated, no cookie/CORS, returns complete signed bundle JSON ≤8 KiB only for
  issued/unexpired/unerased bundles whose device status is in `{pending, active}` (disabled
  returns uniform 404 while disabled; its blob may remain until expiry/erasure), never
  consumes, answers every other valid-format state with uniform 404, and emits `no-store`
  with no ETag/Last-Modified/Set-Cookie/CORS;
  Caddy/app access logs redact `/api/v1/bootstrap/<bootstrap_id>`, `/sub/<token>`,
  `/usage/<token>`, and never log bootstrap IDs or locator query strings; admin/internal
  are overlay-only with no public DNS record; internal vhost proxies to the Unix socket
  `/run/ownmesh/control/app.sock` and trusts forwarded identity only from Caddy. Public
  `hs.<domain>` exposes ONLY the pinned Headscale version allowlist of node-control/Noise/
  DERP HTTP routes required for client join/DERP (generated for the pinned version; health
  only if the allowlist test requires it); every other path/method — including
  `/headscale.v1.HeadscaleService/*`, `/api/v1`, `/metrics`, `/debug`, `/swagger`, and
  unknown paths — returns 404. Headscale gRPC `127.0.0.1:50443` is operator-private only
  (may be disabled if unused). A real pinned Tailscale/sing-box client joins and uses DERP
  through `https://hs.<domain>`. Cache headers match the A-12 policy (portal
  `private, no-cache` + ETag/304, secret/SSE/errors/bootstrap-lookup `no-store` with no
  ETag/cookie/CORS for the lookup, well-known `public, max-age=300`).
- Listener and exposure tests cover actual container-to-container auth, healthchecks,
  source-IP restrictions, egress traffic/metrics TLS identity/trust (`/traffic`, `/metrics`, `/healthz` with constant-time `egress.metrics_token`, `no-store`), and that no public route
  reaches `/internal/*`, raw VNC, Headscale metrics/admin/debug, or control loopback ports.
  **Caddy admin boundary (G2-02):** from the actual Headscale and egress-proxy/egress-ctl
  containers (host networking), attempts to read/write/load/stop Caddy configuration fail
  (no admin listener/admin off); health checks use public/overlay HTTPS vhosts and `meshctl
  status`, never the admin API. Public `hs` negative/positive tests assert 404 for
  management gRPC/API/metrics/debug/swagger/unknown and successful real pinned client join/
  DERP (G2-05).
- **Egress split, firewall, TLS, and Caddy+HY2 coexistence (G3-04/G3-06):** in both
  single-host and split with production UIDs and firewall/cgroup rules: registration/TLS
  staging and a public HY2 authentication succeed; `egress-proxy` (UID 10002) direct IP
  egress to public Internet succeeds while requests to loopback, private/LAN, control
  `8002`/`8003`, overlay internal/admin, metadata, link-local, CGNAT, and multicast
  destinations are rejected/fail closed; `egress-ctl` (UID 10003) reaches only its narrow
  allowlist (loopback `8002`, loopback stats `21090`/`21091`, overlay internal `443`/DNS
  `53`) and nothing else; UDS peer-UID restriction is tested (`egress-ctl` accepts only UID
  10002 on `auth.sock` (`/auth/hy2`), `gost-auth.sock` (GOST gRPC plugin), and optional
  `proxy-stats.sock` (auxiliary/diagnostic only, not the sole stats source); `egress-proxy`
  creates and rebinds its `control.sock` on clean start/restart inside the provider-created
  writable `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`), accepts only peer UID
  10003 on `control.sock`, and `egress-ctl` connects via group traversal; proxy never exposes
  these sockets to clients); loopback stats API secrets are verified and never usable as
  client destinations or exposed through the proxy; TLS renewal tests old-pair fallback/reload with pin staging/retire,
  subscription propagation, and reload signaling; socket ownership is asserted via
  `ss`/process/`ps` (`egress-proxy` owns public `0.0.0.0:443/udp` HY2 and overlay
  `:21080/tcp`/`:21100-21199/udp` plus loopback `127.0.0.1:21090`/`:21091`;
  `egress-ctl` owns overlay `:9100/tcp` serving `/traffic`, `/metrics`, `/healthz`).
  Caddy+HY2 coexistence: start both together; `ss`/process shows no Caddy UDP 443/HTTP3
  socket; Caddy HTTPS works over h1 and h2; a real external HY2 connection authenticates
  through UDS/ctl/control; SOCKS/traffic/metrics remain overlay-only in single-host and split.
- `meshctl bootstrap` in an isolated temp directory creates config/secrets per the published
  per-service UID/GID matrix with directories `0700`, files `0400` (app.sock dir `0750`
  `10001:ownmesh-http`, socket `0660`; shared `/run/ownmesh/egress` dir `0750`
  `10003:ownmesh-egress`, sockets `0660`); Caddy reads only its own DNS secret,
  `egress-ctl` owns writable `egress-tls`/`egress-state` with `hy2/` cert+key readable by
  the proxy group (key `0440` root/10003-group-readable) and `metrics/` readable only by
  ctl (key `0400`), control-plane owns auth secrets, and `ops.token` exists only in the
  read-only immutable secrets root (`secrets.dir/ops.token`, `0400`, `10001:10001`), never
  in the writable verifier/auth-secrets store; no service can read another's secrets; no
  group/world bits; `meshctl` as root creates/chowns; repeated runs are idempotent; secrets
  are never printed. Backup signing key is host-side at
  `/etc/ownmesh/backup-signing-<kid>.key` (root/backup UID, `0400`) and never in the API;
  control-plane's read-only audit archive key is `signing/audit-archive-<kid>.key`
  (purpose `audit_archive`). Secret permissions are also asserted after restore.
- Clean-host quick start (C-01): download `meshctl.pyz`, `SHA256SUMS`, detached signature, and
  release key; verify the release-key SHA-256 fingerprint from the independent channel and
  verify the checksum signature with OpenSSL or minisign; then execute §2.4 of
  `10-deployment-and-operations.md` on a fresh host and pass its clean-host checklist.
- Migration `meshctl migrate-legacy --from <legacy-dir> --config <control.toml> [--dry-run|--apply]`
  fixture: preserves subscription token hashes (old URLs work), trusted-device P-256 keys,
  SSH public keys, admin verifier (`salt_hex:hash_hex` scrypt parsed/rehashed; unparsable
  fails without reset), and all three traffic widths (2 s/60 s/3600 s) gap-preserving;
  imports legacy `desktop.sign` only as `host-policy-legacy-1`; generates a distinct
  password-ticket key; reissues egress credentials on the new HKDF epoch with no grace.
- Backup verification and helper (G2-08): host `meshctl backup verify` checks the detached
  manifest signature with the offline-pinned backup signing public key and the encrypted
  artifact SHA-256/size without decryption; the host never holds the age private identity;
  the offline quarterly drill decrypts/restores with the age identity and preserves
  ownership/modes. The host-side `meshctl backup` helper (not the control API) calls
  `POST /ops/v1/maintenance/freeze` / `thaw` on loopback `127.0.0.1:8003` with bearer
  `secrets.dir/ops.token` from the read-only immutable secrets root (`0400`,
  `10001:10001`; helper runs as root/operator and reads the host secrets path/volume; its
  actual ops.token path is tested), freezes mutations/SSE/writers, drains the transaction,
  records `inventory_rev` and per-subject high-water map, checkpoints/backs up `control.db`,
  quiesces Headscale (stop/copy or SQLite backup), snapshots keys/secrets/outbox, egress
  TLS state, and sealed issued-bundle blobs + master key, then thaws/restarts. Freeze
  auto-expires at `expires_at` or control restart; retries/aborts are idempotent;
  timeout/process death and parallel joins/key rotations during freeze are tested. Freeze/
  thaw error responses use only `maintenance_in_progress` (503) with no `maintenance_freeze`
  API error code; a contract snapshot asserts the sole code. The detached manifest carries
  `backup_id`, `created_at`, `format_version`, `schema_version`, `inventory_rev`, per-subject
  high-water map, Headscale snapshot metadata, and per-artifact name/byte size/ciphertext
  SHA-256; split profiles produce a composite backup sharing `backup_id`. Restore enters
  quarantine, restores sealed issued-bundle blobs under a new master epoch and erases them
  all during `meshctl restore --quarantine` (forcing fresh enrollment bundles), and the
  reconciliation checks in §3.1 pass. Egress TLS renewal tests cover
  `POST /internal/v1/egress/tls` pin staging/retire, profile render before listener
  reload, old-pair retention on failed staging, and read-only rootfs/real UIDs in both
  profiles. Audit archive signature uses the control-plane read-only
  `signing/audit-archive-<kid>.key` (purpose `audit_archive`).
- Subscription and egress auth end-to-end through the Compose stack with the real pinned
  Headscale and pinned Hysteria 2/GOST binaries in the split `egress-proxy`/`egress-ctl`
  services (fake adapters are unit-test-only), including UDS peer-UID auth, public HY2
  authentication through ctl/control, Caddy `protocols h1 h2` + public HY2 UDP 443
  coexistence, and egress TLS renewal reload.
- **M0.5 vertical slice gate (G1-21/G2/G3):** before parallel client development, one
  scripted run on pinned Headscale + single-host and split clean-start Compose (host
  network + Unix socket, Caddy `admin off`, `protocols h1 h2`) covers bootstrap of two
  clients, sealed issued-bundle storage/retrieval/erasure across restart, per-subject
  dual-signed inventory/304 with G3-02 catch-up, host-agent SSH/RFB guard and monotonic
  lease with persisted host-key pins, join and final profile bootstrap (IPv4/IPv6),
  host-side backup helper/freeze/Headscale quiesce (including sealed blobs) and restore
  quarantine, per-service UID/mounts, egress-proxy/egress-ctl split with production-UID
  firewall and egress TLS renewal, egress pending/register, patched noVNC real wire trace,
  host transfer and SetPixelFormat, Caddy+HY2 UDP coexistence, reset-enrollment, and Fresh
  step-up. It records the G2 focused examples (retired authority appended signatures
  ignored, clock-skew lease, inventory refresh digest/session preservation,
  adjacent-container Caddy admin denial, disabled lifecycle recovery, host transfer
  upload/resume, clean split startup, backup helper/freeze, per-service UID/TLS renewal)
  and the six G3 closure cases: (1) locator persistence across restart and authority
  rotation with terminal erasure/real Caddy route; (2) missed announcement catch-up with a
  K0-only client; (3) host rotation restart with persisted pins and a fresh lease; (4)
  egress firewall with production UIDs/rules, public proxy auth, and rejection of private/
  overlay/metadata destinations; (5) actual packaged patched noVNC through the Rust bridge/
  host guard with exact wire offers, correct colors and request-based pacing; (6)
  Caddy+HY2 coexistence with UDP socket ownership and public HY2 reachability while
  internal listeners stay overlay-only; plus GetTickCount64/resume-close testing,
  maintenance helper path/error-code tests, and HAP tag gate wording in release checks.
  Its evidence is recorded in `docs/reviews/` or the release ticket and must pass before
  client workstreams are assigned (see `14`); any missing runner/build machine/environment
  makes it BLOCKED.
- **Guards (optional WFP/nftables safety rails)**: tests per `15-guards.md` and the WS9/M5
  deliverables in `14-delivery-roadmap.md`; unit tests run in the required `guards` CI job,
  Linux nftables namespace and Windows WFP kernel tests run nightly on privileged
  self-hosted runners.

## 4. Cross-language contracts and golden vectors

Sources in `contracts/`:

| Contract | Format | Consumers | Validation |
|---|---|---|---|
| Control API | FastAPI-exported `openapi.json` + generated TS types | Web, generated TS client; Kotlin/ArkTS contract tests use JSON fixtures | CI fails if exported schema differs from committed snapshot or TS types are stale |
| Protocol constants | JSON (`limits.json`, `errors.json`, `actions.json`) | Rust desktop core, Go remote engine, TS UI, Kotlin/ArkTS | Schema validation + generated constants or compile-time assertions; `errors.json` includes the sole maintenance code `maintenance_in_progress` (HTTP 503) and no `maintenance_freeze` API error |
| Bootstrap and config | `contracts/bootstrap/*.schema.json`, `contracts/config/*.schema.json` | Control plane, `meshctl`, clients, Compose renderer | Schema validation, unknown-key rejection, golden bundle/signed-inventory examples, compact locator grammar (`ownmesh://join/v1?s=...&b=...&f=...`, ≤512 bytes, only ordered `s`/`b`/`f`, canonical percent-encoding, `b` 32 lowercase hex, `f` 64 lowercase hex full signed-bundle fingerprint including `signature`), complete signed bundle JSON ≤8 KiB everywhere (paste/file/response), no bundle/token/membership key in QR, no `role`/`version` fields, `bootstrap_id` exactly 32 lowercase hex, sealed issued-bundle store key/AAD derivation fixtures (`OwnMesh bootstrap-store v1`, AEAD `aes-256-gcm`, ≤8192), IPv4/IPv6 prefix constraints (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), phase-specific join/final rules, Caddy `protocols h1 h2` config fixture, service names/UID matrix `egress-proxy` `10002`/`egress-ctl` `10003` |
| Golden vectors | JSON (`password-derivation.json`, `pairing-message.json`, `target-proof.json`, `host-policy.json`, `bootstrap.json`, `bootstrap-locator.json`, `inventory.json`, `vnc-auth.json`, `rfb-*.bin` fixtures, `guard-recovery.json`; exact JSON+signature bytes for initial issuance, expiry-only refresh, dual-signed overlap, retirement, host-policy dual-sign, desktop-password ticket, and bundle; full signed-bundle fingerprint including `signature`; locator canonicalization/valid/invalid/malformed/legacy vectors and Q/H QR capacity fixture; appended invalid/valid retired-key signatures, stripped signatures, `verify_only→active`, forward status transitions; G3-02 catch-up vectors: K0-only client accepts K1 active/K0 retiring plus reissued cert, later K0-only rejected, tombstone non-resurrection, witness-only/no-pre-existing-signer introduction rejected, overlap full active+retiring MUST dual-sign set; G3-03 host-policy/ticket verification vectors (unknown witness ignored, malformed/duplicate kid fail closed, pinned signer eligibility); sealed bundle store HKDF/AAD/tamper fixtures; certificate `revision`/`certificate_id` ordering above 2^53, retired-key certificate verification; SetPixelFormat/pixel-format, patched-noVNC exact wire (`SetPixelFormat` shifts 16/8/0, exact `SetEncodings` allowlist, no Continuous Updates, 60/30/15 request trace) and host-transfer fixtures; GetTickCount64/resume-close monotonic-clock fixtures) | Python, Rust, Go, Kotlin, ArkTS, and TS implementations | Each runner must reproduce exact bytes/hashes; adding a vector without all six consumers fails CI |
| noVNC patch pin | `apps/desktop/third_party/novnc/` (pinned upstream tag/commit + first-party patch + build script + MPL-2.0 notices), exact version in `contracts/version.json` | Desktop build, `novnc-patch` job, release source bundle | Pinned version sync; deterministic patch apply/diff against pinned upstream; MPL notices and patched-source manifest verified in `novnc-patch`/release |
| Design tokens | `tokens.json` (primitive/semantic) | CSS variables, Harmony resources, Android theme | Generator check in CI |
| i18n | glossary + per-app catalogs | Web, Harmony, Android | Logical message-key and placeholder parity after normalizing locale-valid plural suffixes; zero/one/many fixtures in EN/zh-CN; no empty or untranslated values (G1-24) |

**Signed trust documents (G2-03).** Inventory, host-policy, and desktop-password ticket
envelopes are JSON objects `{payload:<JSON object>, signatures:[{kid, signature}, ...]}`
(`payload` is never base64). Signature bytes are Ed25519 over
`ASCII(prefix) || RFC8785(payload_object)` with no trailing newline; prefixes are
`OwnMesh inventory v1\n`, `OwnMesh host policy v1\n`, and
`OwnMesh desktop password v1\n`. Host-policy payload is
`{v, target_id, target, nonce, issued_at, expires_at, policy_revision, peers, grants,
host_policy_keys, password_ticket_keys}` (no `kid` in payload); ticket response is
`{ticket:{payload:{v:1, source_id, target_id, challenge, expires, issued_at},
signatures:[...]}, expires_at}`. `kid` is lowercase `[a-z0-9_-]{1,32}`; signatures/keys
are unpadded base64url; unknown fields and duplicate kids are rejected; signature order is
not semantically significant. The exact JSON+signature byte vectors live under
`contracts/protocol/vectors/` and are consumed unchanged by Python, Rust, Go, Kotlin,
ArkTS, and TS runners in CI. Inventory `authority_keys[].status`, G3-02 authenticated
catch-up rule (pre-existing eligible signer may introduce unseen kids; tombstones
permanent; overlap MUST dual-sign all active+retiring keys), and
`content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`
are computed/frozen by the same vectors; host-policy/password-ticket verification vectors
cover the G3-03 pre-existing-pin rule (unknown witness signatures ignored; malformed
signature/duplicate kid/unknown fields/payload mismatch fail closed; overlap contains
active+every retiring signer). The patched-noVNC wire fixtures (exact SetPixelFormat bytes,
SetEncodings allowlist, no Continuous Updates, request pacing) and sealed-bundle store
AAD/key-epoch fixtures are versioned in the same vector set and consumed by all applicable
runners. Vectors also cover boundary, tamper, and malformed inputs.

## 5. CI/CD design

### 5.1 Pull request required jobs

| Job | Runner | Commands (conceptual) |
|---|---|---|
| `contracts` | ubuntu-24.04 | OpenAPI export diff, bootstrap/config schema validation (complete signed JSON ≤8 KiB, locator grammar ≤512 bytes and canonical query, sealed bundle store key/AAD fixtures, public bootstrap lookup contract/cache/error semantics, Caddy `protocols h1 h2` fixture, `egress-proxy` 10002/`egress-ctl` 10003 service names), exact-byte protocol vectors (inventory/host-policy/ticket/bundle, full signed-bundle fingerprint including signature, content_digest, authority status, global `inventory_rev` and per-subject `sequence`, dual-signed overlap, G3-02 catch-up/tombstone/MUST dual-sign vectors, G3-03 host verification vectors, certificate revision/certificate_id ordering) run in Python/Rust/Go/Kotlin/ArkTS/TS, version sync (including pinned noVNC version), changelog/version match |
| `python` | ubuntu-24.04 | `ruff check`, `pytest` (unit + integration with fake adapters) including Fresh/step-up 403/429 semantics, bundle/reset-enrollment lifecycle, sealed issued-bundle store (issue→seal→durable commit→lookup→restart identical bytes/fingerprint, reauth/proxy-only, authority rotation while issued, master rotation erase/supersede, consume/expire/supersede/revoke/reset/restore erase→uniform 404, disable 404, AAD/ciphertext tamper fail closed, 8 KiB, real Caddy route/portal allowlist, backup/restore quarantine erasure), public bootstrap lookup/non-consumption/uniform 404/no-store/rate-limit/log redaction and 8 KiB issuance cap, locator parser/validation, G3-02 catch-up vectors, per-subject inventory issuance/content_digest, monotonic lease/clock rules, host-side backup/freeze/helper actual `ops.token` path/sole `maintenance_in_progress` error code, verifier migration, per-service identity (`egress-proxy`/`egress-ctl` UIDs/mounts/UDS), quarantine restore, `covered_ms`; coverage thresholds (≥90% branch for security/protocol critical modules, ≥80% line/branch for other critical packages), migration test |
| `web` | ubuntu-24.04 | `npm ci`, `lint`, `typecheck`, `vitest`, `build`, `size-limit`, offline Playwright suite including Web-target remote/files/route/chunk assertions, `@tauri-apps` absence, step-up local errors/draft preservation, reset-enrollment UI no dead end, logical-key i18n parity with plural fixtures |
| `desktop-linux` | ubuntu-24.04 | `cargo fmt --check`, `clippy -D warnings`, `cargo test --locked` (build web dist first for Tauri context); packaged noVNC comes only from `apps/desktop/third_party/novnc/` (pinned upstream + patch, MPL notices) |
| `desktop-windows` | windows-latest | clippy, `cargo test --locked`, Tauri build check; packaged noVNC path/pin check; no installer upload |
| `remote-go` | ubuntu-24.04 | `gofmt -l`, `go vet`, `go test -race ./...`, shared-library build smoke, host transfer client flows, canonical SetPixelFormat/allowed-encoding vectors, G3-02 catch-up vectors, mobile-decoder format/encoding cross-language tests |
| `host-agent` | ubuntu-24.04 + windows-latest | shared `services/host-agent` Go tests with `-race`: SSH/channel allowlist and `ownmesh-transfer` begin/resume/write/commit/abort, RFB guard raw-client corpus including legal SetPixelFormat/allowed encodings and hostile pixel formats/encodings, G3-02 catch-up, monotonic policy lease (`GetTickCount64`/resume-close fallback; no `QueryUnbiasedInterruptTime`), G3-03 pre-existing-pin host-policy/ticket verification, durable pin state paths/atomic writes (Windows/Linux), dual-sign verification, Windows path corpus and Linux policy/units; no signing material |
| `guards` | ubuntu + windows (unit) | Python unit tests per `15-guards.md` on every PR; nftables namespace and Windows WFP kernel tests run nightly on privileged self-hosted runners, not on PRs |
| `android` | ubuntu-24.04 + SDK | PR: Gradle `lintDebug testDebugUnitTest assembleDebug` with cached SDK; `libbox` built from the pinned sing-box source tag with fixed Go/NDK/gomobile and checksums. Tags: required unsigned release APK build for offline signing; no signed release upload |
| `harmony-static` | ubuntu-24.04 | PR only: Node logic tests, ArkTS/manifest and HAP content checks, G3-02 catch-up and decoder format/encoding tests; no DevEco build and no signing |
| `harmony-build` | self-hosted Windows or designated build machine | Tags (mandatory release-tag gate) build the unsigned release HAP: DevEco unsigned release HAP build, ABI/license/content verification; signing only in the offline environment; PR runs `harmony-static` only; optional nightly smoke builds are a separate non-gating convenience, never a release exemption. A missing/misconfigured build machine is BLOCKED, never optional for the tag |
| `novnc-patch` | ubuntu-24.04 | Verify exact noVNC upstream version pin in `contracts/version.json`; fetch/checkout the pinned upstream tag; deterministically apply/compare `apps/desktop/third_party/novnc/` patch and build script (diff vs pinned upstream reproducible); verify MPL-2.0 notices, patch file, patched-source/source-bundle manifest; run patched noVNC format/encoding/pacing unit tests (real TightVNC/TigerVNC trace runs in nightly/M0.5) |
| `license-secret-scan` | ubuntu-24.04 | gitleaks, REUSE/license allowlist, `tools/check_personal_data`, brand/name/affiliation scan, SBOM dry run; verify patched noVNC MPL-2.0 notices, patch/source files, and release source-bundle inclusion |
| `docs` | ubuntu-24.04 | markdown lint, link check, Mermaid render, bilingual structure/heading parity, `docs/zh-CN` mirror staleness |
| `codeql` | ubuntu-24.04 | CodeQL for Python, JS/TS, Go, Kotlin, Rust where supported |

Branch protection requires all mandatory jobs, approvals per `13-open-source-governance.md`
§3 launch rules (maintainer approval while <3 maintainers; two approvals once ≥3 exist), and
linear history. Flaky tests are quarantined with an owner and issue within one week; they
cannot remain silently skipped. The required PR job set matches `13` §5: `contracts`,
`python`, `web`, `desktop-linux`, `desktop-windows`, `remote-go`, `host-agent`, `guards`
(unit), `android`, `harmony-static`, `novnc-patch`, `license-secret-scan`, `docs`, and
`codeql`. `harmony-build` is a mandatory release-tag gate, not a PR job; PR static checks
and optional nightly smoke builds are distinct and never a release exemption (G3-09).

### 5.2 Scheduled and release jobs

| Job | Runner | Triggers | Key steps | Timeout | Evidence / blocking |
|---|---|---|---|---|---|
| `nightly` (includes `soak-short`) | ubuntu-24.04 + privileged self-hosted Linux/Windows (guards kernel) | Nightly | Compose acceptance single-host/split with real pinned Headscale and egress-proxy/egress-ctl, clean split pending-egress startup, G2 acceptance (Caddy admin off, public hs allowlist, clean split, per-service UID/TLS renewal, lifecycle reset-enrollment, step-up 403/429, backup helper/freeze/quiesce), G3 closure cases (sealed bundle locator persistence/restart/authority rotation/master rotation/terminal erasure/backup restore + real Caddy route; missed rotation K0-only catch-up; host rotation restart with persisted pins/fresh lease/no new bundle/no stale grants; egress production-UID firewall + registration/TLS staging + public HY2 auth + denied private/loopback/control/overlay/metadata/link-local/CGNAT/multicast + UDS peer UID + TLS old-pair fallback; actual packaged patched noVNC through Rust bridge/host guard/real TightVNC/TigerVNC with exact wire offers/colors/pacing/clipboard/release WebView + patch reproducibility/MPL notices; Caddy+HY2 coexistence with `ss`/process UDP 443 ownership, Caddy h1/h2, public external HY2 auth, overlay-only SOCKS/traffic/metrics), GetTickCount64/resume-close, maintenance helper path/sole `maintenance_in_progress`, bootstrap locator/public-lookup acceptance (mesh-only allowlist, uniform 404, no-store/no ETag/no CORS, log redaction, non-consumption, 8 KiB cap, QR Q/H capacity), local ACME CA, emulator jobs, fuzz seeds, benchmarks, Lighthouse, scans, SBOM drift, guards kernel tests, `soak-short` ≤180 min (hosted), synthetic perf | 180 min | Nightly gate |
| `soak-short` | ubuntu-24.04 (GitHub-hosted) | Nightly | Short soak + Compose acceptance + synthetic perf on single-host and split; completes within 180 min including setup; unbounded growth/timeout fails | 180 min | Nightly gate |
| `soak-24h` (superseded by ADR-0012) | Manual one-shot run (GitHub-hosted Linux 4–6 h OR local Ubuntu host 12–24 h) | Once before 1.0 tag | Saved metrics, logs, `SHA256SUMS`, and cleanup check; no permanent `[self-hosted, linux, soak]` runner or weekly 24 h cadence required | 4–6 h / 12–24 h | 1.0 RC gate |
| `release` | protected `release` environment | Tags, after `build` and offline signing | Verify tag/version, Ed25519 release manifest and platform signatures, hashes, SBOMs, image keyless signatures/provenance, patched noVNC patch/source/MPL-notice inclusion in the release source bundle, HAP mandatory tag-build evidence wording (PR static/optional nightly smoke distinct), G3 closure evidence; publish only | 30 min | Release gate |

- **Nightly (job ≤180 min, hosted):** Compose acceptance for single-host and split with the
  real pinned Headscale and `egress-proxy`/`egress-ctl`, `soak-short` + synthetic perf (per
  `11` §6.1), emulator jobs, fuzz seeds (Go/Rust), Criterion/pytest benchmarks, Lighthouse,
  dependency/container scans, SBOM drift, guards nftables namespace and Windows WFP kernel
  tests on privileged self-hosted runners, libbox pinned-source build verification,
  per-subject inventory/304 and digest/session-stability tests, host-side backup/freeze/
  quiesce and manifest tests (including sealed issued-bundle blob backup/restore-quarantine
  erasure), real pinned noVNC patch reproducibility check and the actual packaged patched
  noVNC wire trace through the Rust bridge/host guard against real TightVNC/TigerVNC, the
  six G3 closure cases (locator persistence, missed rotation, host rotation restart, egress
  firewall, real desktop negotiation, UDP coexistence), GetTickCount64/resume-close and
  maintenance helper path/error-code tests, and a local ACME CA certificate/lifecycle run.
  A hosted runner never runs the 24 h soak.
- **Continuous 24 h soak (`soak-24h`, G2-14, independent job):** runs on the self-hosted
  Linux runner/VM labeled `soak` (`runs-on: [self-hosted, linux, soak]`) or an externally
  supervised VM, with a continuous ≥24 h workload on one stack and durable evidence upload
  per `11` §6.1. GitHub-hosted job limits are 6 h; a hosted workflow may only dispatch and
  collect. Cleanup (stack/volume destruction or recycling, temporary credential rotation,
  no residual containers/volumes) is verified and uploaded. A missing `soak` runner or
  evidence is **BLOCKED**, never waived or replaced by several fresh 6 h runs. Its result
  is release evidence, not post-1.0 reporting; a weekly failure is investigated before the
  next tag, and the pre-1.0 24 h soak is a release gate below.
- **Release tag (`v*`), split build → offline/HSM sign → publish verify:**
  1. **Build:** CI build jobs produce unsigned artifacts plus SHA-256 hashes, CycloneDX SBOM,
     and build provenance. No release-signing private key exists in workflow variables,
     runners, or general CI.
  2. **Offline/HSM signing:** the offline release-signing environment (air-gapped workstation
     or org HSM/hardware token) signs the Ed25519 release manifest and platform packages
     (Windows Authenticode, APK, HAP) with keys that never enter general CI: the single
     maintainer operates the offline hardware token at launch, and two-person custody is
     mandatory once a second maintainer is appointed (G1-21, ADR-0010, `13` §6). Android and
     HarmonyOS package signing happens here, not in ordinary CI. The HarmonyOS HAP is built
     by the mandatory `harmony-build` tag job on its self-hosted Windows/designated build
     machine and only signed here; the Android release APK build is likewise required from
     the tag job. Windows Authenticode SHOULD be present for official builds; unsigned builds
     are permitted only when clearly labeled `unsigned` in release notes, artifact
     names/metadata, and updater UI, and `--require-platform-signatures` enforces signing for
     official signed releases. Dual-signed host-policy/inventory overlap vectors and
     rotated/retired authority keys (including exact-byte JSON object envelopes, ticket,
     bundle, `content_digest`, G3-02 catch-up, and status-transition vectors in all six
     runners) are verified before publication; the release source bundle includes the pinned
     upstream noVNC source/patch and patched files with MPL-2.0 notices. G3 closure evidence
     (six cases) and the maintenance/clock/HAP-wording checks are linked.
  3. **Publish verify:** the CI release/publish job only verifies signatures and publishes
     the GitHub Release with artifacts, SBOMs, provenance, hashes, detached signatures, and
     verification instructions. Container images are signed keylessly with Sigstore/OIDC
     plus provenance in the release workflow. `meshctl` and clients verify the release
     manifest and artifact hashes against the pinned release key. Reproducibility is
     verified by a rebuild comparison from the same commit/toolchain/lockfiles or by the
     recorded non-reproducible inputs. Missing platform evidence (HarmonyOS HAP mandatory
     release-tag build, Android build, Windows/Linux host integration, real Headscale/
     Compose, self-hosted `soak-24h` evidence/cleanup, patched noVNC source/notice evidence)
     is **BLOCKED**, never a pass; the release record names the owner and any approved scope
     reduction.

### 5.3 Caching and reliability

- Cache dependencies by lockfile hash (`package-lock.json`, `Cargo.lock`, `go.sum`,
  `uv.lock`, Gradle caches) with bounded size; never cache secrets or build outputs keyed
  only by branch.
- Every job has a timeout; services use healthchecks instead of sleeps.
- CI workflows use least privilege (`contents: read` by default), pin third-party actions to
  commit SHAs, and avoid `pull_request_target`.

## 6. Versioning and release process

- **Single source:** root `VERSION` (SemVer `MAJOR.MINOR.PATCH[-prerelease]`), initially
  `1.0.0`. A sync script writes/validates derived versions: web package, Tauri/Cargo,
  Harmony `versionName`/`versionCode`, Android `versionName`/`versionCode`. CI fails if any
  manifest differs.
- **Version code formula** (shared across mobile, canonical definition in
  `13-open-source-governance.md` §2): `major*1_000_000 +
    minor*10_000 + patch*100 + suffix`, where suffix is 1–29 for `-alpha.N`, 31–59 for
  `-beta.N`, 61–89 for `-rc.N`, and 90 for a stable release (so `1.0.0-rc.1` = 1,000,061
  and `1.0.0` = 1,000,090). The encoding is documented in the sync script and tests.
- **Stages:** alpha (internal, unsigned/debug), beta (platform packages signed in the
  offline/HSM signing environment, migration-stable), stable.
  Prereleases publish to a separate tag prefix (`v1.0.0-rc.1`).
- **Changelog:** Keep a Changelog sections; generated PR links; manual release notes highlight
  security fixes, breaking changes, migrations, and performance deltas.
- **Artifacts per release:**
  - Web bundle (`web-<version>.tar.gz`, SHA-256, SBOM, provenance; unsigned build artifact).
  - Windows desktop: NSIS installer + portable ZIP + update manifest; Authenticode is
    applied in the offline/HSM signing environment for official builds. Unsigned builds are
    permitted only when clearly labeled `unsigned` in release notes, artifact names/metadata,
    and updater UI; `--require-platform-signatures` enforces signed official releases.
  - Linux desktop: `.deb` + user-install tarball for amd64 (x86_64).
  - HarmonyOS: unsigned release HAP for arm64 built by the mandatory `harmony-build` tag job
    on its self-hosted Windows/designated build machine, then signed in the offline/HW
    signing environment (never in ordinary CI); debug HAP includes x86_64 for emulator;
    license rawfiles, corresponding source manifest.
  - Android: unsigned release APK built by the required tag job, then signed in the
    offline/HSM signing environment (never in ordinary CI), AAB optional; mapping/native
    symbols archived; libbox built from the pinned sing-box source tag with checksums, SBOM,
    and notices.
  - Server images: `ghcr.io/<owner>/ownmesh-control-plane` and the egress image (e.g.
    `ownmesh/egress`, providing the `egress-proxy` and `egress-ctl` services/entrypoints)
    with digest, SBOM attestation, keyless Sigstore/OIDC signature, and provenance from the
    release workflow.
  - Source bundle: corresponding source for GPL components, plus the pinned upstream noVNC
    source tag, `apps/desktop/third_party/novnc/` patch/build script, patched files, and
    MPL-2.0 notices for the packaged desktop app.
  - `meshctl.pyz` (Python 3.12 zipapp) and wheel, `SHA256SUMS`, and detached signature by the
    offline release key; SBOM.
- **Release checklist:** clean tag, CI green, build artifacts unsigned with hashes/SBOM/
  provenance, offline/HSM release-manifest and platform-package signatures verified, publish
  job only verified and published, reproducible rebuild comparison recorded (or
  non-reproducible inputs documented), M0.5 vertical-slice evidence linked (including the
  G2 focused examples and the six G3 closure cases — locator persistence, missed rotation,
  host rotation restart, egress firewall, real desktop negotiation, UDP coexistence — plus
  GetTickCount64/resume-close, maintenance helper path/sole-code, HAP tag-gate wording; clean
  split startup/backup helper/freeze/per-service UID/TLS renewal), pre-1.0 continuous 24 h
  soak on the self-hosted `soak` runner/VM with durable evidence/cleanup + benchmark ledger
  recorded, required platform evidence recorded (HarmonyOS HAP release-tag mandatory build,
  Android build, Windows/Linux host integration, real pinned Headscale + Compose single-host/
  split, guards kernel tests; missing evidence is BLOCKED with owner and any scope reduction;
  PR static checks and optional nightly smoke builds are distinct and never a release
  exemption), exact-byte trust-document vectors across all six runners verified, one
  classification/custody rule per artifact/stage from `13` §5/§6 and ADR-0010 (mobile signing
  uses that same launch single-maintainer token / second-maintainer two-person rule, no
  separate rule; G2-15), patched noVNC source/notice/license obligations verified (pinned
  upstream version check, deterministic patch apply, MPL-2.0 notices, patched source/patch/
  build script included in the release source bundle),
  design/review records linked, `docs/zh-CN` mirrors complete and linked (translation
  execution remains a release gate until complete; stale mirrors block 1.0), all
  personal-data/brand checks pass, clean-host quick start checklist passed, upgrade from
  previous stable tested, backup host-side verification and offline restore drill evidence
  recorded, license notices present, release notes published.
- **1.0 gate (A-17, G1-21, G1-22):** self-review, GPT-6-Astra xhigh design-review rounds,
  threat-model verification, and automated security tests pass with all blocking findings
  closed; the M0.5 vertical slice passed before parallel client implementation; one complete
  continuous 24 h soak on the self-hosted `soak` runner/VM plus the benchmark ledger
  (metrics/logs/checksums/timestamps and cleanup evidence) is recorded before the 1.0 stable
  tag (not deferred to post-1.0; missing runner/evidence is BLOCKED and is never replaced by
  several fresh 6 h hosted runs); G2-01..G2-15 and G3-01..G3-09 focused acceptance/closure
  evidence is recorded (including the six G3 closure cases, GetTickCount64/resume-close,
  maintenance helper/sole code, and patched noVNC wire/license/source evidence); all
  required platform and host-integration evidence is present, with the HarmonyOS HAP
  release-tag build mandatory (PR static checks and optional nightly smoke builds distinct,
  never a release exemption); patched noVNC MPL-2.0 notices/source and release source-bundle
  contents verified; launch staffing
  and signing custody are named (single maintainer offline hardware token at launch;
  two-person custody once a second maintainer is appointed). A required runner, device, or
  build machine or soak environment that is missing makes the corresponding evidence
  **BLOCKED**; it is never
  written as passed, and any scope reduction must be recorded by the owner in the release
  review. An independent third-party penetration test is recommended before exposing an
  instance to untrusted networks but is not a 1.0 release blocker; its status and accepted
  residual risks are recorded.
- **Rollback:** artifacts of previous stable remain available; server upgrade keeps previous
  image digest and pre-migration DB backup. Client downgrade may not open newer DB/schema;
  document compatibility window.

## 7. Acceptance traceability matrix

| Requirement source | Verification |
|---|---|
| Product scope: platform capability matrix | Per-platform release checklist + packaging smoke tests |
| System architecture: deployment profiles, Caddy routing, and public bootstrap lookup allowlist | Compose integration + deployment smoke script + public/overlay route tests (mesh-only exact bootstrap route, absent admin/internal/ops/egress, no-store/no ETag/no CORS/log redaction; sealed bundle store tests in §3.1/G3-01) |
| Security model: trust chains, tokens, sessions, host policies, signed inventory | Unit + integration security tests, golden vectors, rollback/wrong-key tests, G3-02 catch-up/G3-03 pin tests, threat-model review sign-off |
| Host agent (`services/host-agent/`): SSH/RFB policy guard (SetPixelFormat), monotonic lease, key overlap, host-owned transfer, fd/journal boundaries | Raw/malicious-client security tests, loopback fixtures, Windows/Linux platform tests (§3.4), actual packaged patched noVNC through Rust bridge/host guard against real TightVNC/TigerVNC with exact wire offers/colors/pacing, mobile decoder trace, M0.5 gate |
| Fresh/step-up (403/429 locality), bundle lifecycle, compact locator/public lookup, reset-enrollment, dual-role, dual-sign rotation, restore quarantine, per-service UID/TLS renewal, verifier migration | Contract/integration/security tests in §3.1/§3.2/§3.3/§3.5 plus M0.5 vertical slice |
| Trust documents: inventory/host-policy/ticket/bundle JSON object envelopes, authority status transitions, content_digest, bootstrap_id 32hex, locator/full signed-bundle fingerprint and 8 KiB limits, cross-language vectors (G2-01/G2-03/G3-02/G3-03) | Exact-byte vectors in Python/Rust/Go/Kotlin/ArkTS/TS; locator parser/QR Q-H capacity/s-b-f binding/manual no-fetch/confirm-before-fetch/public-lookup tests; appended retired-key signature ignored, verify_only→active rejected, expiry refresh preserves digest/sessions; G3-02 K0-only catch-up/tombstone/non-resurrection/MUST dual-sign vectors; G3-03 host-policy/ticket pre-existing-pin verification vectors; M0.5 gate |
| Network: subscription/join-final profiles (link-only 169.254/16, adopted IPv4/IPv6 in supported prefixes), egress pending/register, single-host identity, traffic gaps/rollups/`covered_ms` | Contract + integration tests with fixtures; invalid prefix rejection; real pinned HY2/GOST smoke in split egress-proxy/egress-ctl Compose acceptance; public HY2 `0.0.0.0:443/udp` + Caddy `protocols h1 h2` coexistence (G3-06); egress production-UID firewall tests (G3-04); missing runner = BLOCKED |
| Deployment boundary: Caddy `admin off`, public hs allowlist (no management gRPC), mesh bootstrap-lookup allowlist, adjacent-container admin denial, backup helper/freeze/Headscale quiesce/manifest ciphertext, per-service mounts, egress split/firewall/TLS renewal, sole `maintenance_in_progress`, read-only `ops.token` (G2-02/G2-05/G2-07/G2-08/G2-09/G3-04/G3-06/G3-08) | Actual-container negative tests (Headscale/egress-proxy/egress-ctl host-network), real pinned client join/DERP, `ss`/process socket-ownership assertions, bootstrap lookup route/404/header/log tests, sealed bundle backup/restore-quarantine tests, host-side backup/restore drills, helper actual ops.token path/freeze response contract snapshot, read-only-rootfs/UID tests, M0.5 gate |
| Mobile (`09-mobile-harmony-android.md`): VPN lifecycle, background, remote/files, locator/review/fetch/confirmation and 8 KiB bundle handling | Emulator functional tests + recorded real-device acceptance; shared canonical format/encoding decoder tests and G3-02 catch-up vectors |
| Deployment and operations (`10-deployment-and-operations.md`) | Compose config, per-service secret ownership, host-side backup/restore and freeze/quiesce, migration, clean-host quick start, guards; egress-proxy/egress-ctl UIDs 10002/10003 and Caddy h1/h2/HY2 UDP 443 ownership |
| Performance budgets (`11-performance-engineering.md`) | CI size/latency gates (including lab LCP) + benchmark ledger + hosted nightly `soak-short` ≤180 min + pre-1.0 self-hosted continuous `soak-24h` with durable evidence/cleanup (missing runner/evidence = BLOCKED); no duplicated numeric budgets here |
| Guards (`15-guards.md`, WS9/M5 in `14-delivery-roadmap.md`) | Required unit job + nightly/self-hosted kernel tests (missing self-hosted runner = BLOCKED) |
| Release signing and supply chain | Build/offline-sign/publish verification, single-maintainer launch token then two-person custody, SBOM/provenance, keyless image signatures, reproducibility verification, clean-host verification, patched noVNC MPL notices/source and release source bundle |
| Bilingual docs and UI | Logical-key/placeholder plural parity CI (G1-24) + zero/one/many EN/zh-CN fixtures + `docs/zh-CN` mirror staleness gate (translation execution remains a release gate until complete) |
| G3 closure evidence (G3-01..G3-09) | Six focused M0.5/nightly cases (locator persistence, missed rotation, host rotation restart, egress firewall, real desktop negotiation, UDP coexistence) + GetTickCount64/resume-close + maintenance helper path/sole code + HarmonyOS tag/PR/optional-nightly wording check; missing environment = BLOCKED |
| M0.5 vertical slice and mandatory evidence | Scripted pinned-Headscale single-host/split Compose run (G2 focused examples, six G3 closure cases, clean split startup, backup helper/freeze including sealed blobs, per-service UID/TLS renewal) recorded before parallel client work; missing runner/device/build machine/soak runner = BLOCKED, never pass |
| Open-source governance (`13-open-source-governance.md`) | License/notice/secret/version checks in CI; pinned noVNC version/patch apply-vs-upstream determinism, MPL-2.0 notices and patched-source/source-bundle inclusion (`novnc-patch`, `license-secret-scan`) |

Manual acceptance records are stored outside the repository (operator-private) or in a
release ticket with redacted device identifiers; the repository keeps only templates and
synthetic test evidence.

## 8. Defect handling and quality metrics

- Severity: S0 security/data loss/remote compromise; S1 core feature broken with no
  workaround; S2 degraded feature; S3 cosmetic. S0/S1 block release.
- Track: test flakiness rate, escaped defects, focused security/protocol negative-test
  coverage (rigid ≥90%/≥80% branch-coverage CI gate dropped per ADR-0012), restore-drill
  result (1 pre-1.0 drill), and security findings aging. Third-party penetration-test
  findings, when run, are tracked as residual risk with an owner; the test is recommended
  but not a 1.0 release blocker.
- Evidence gaps are tracked as BLOCKED with the missing runner/device/build machine/soak
  environment and an owner; they block release and are not closed as skipped or waived.
- Post-incident reviews for S0/S1 and any privacy/trust issue become ADR or test updates
  before closure.
