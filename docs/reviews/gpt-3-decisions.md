# GPT-6-Astra xhigh Round 3 · Canonical resolutions (G3-01 – G3-09)

Status: Authoritative decisions closing the Round 3 conditional approval · 2026-12

Verdict addressed: APPROVE WITH REQUIRED CHANGES (0 Blocker / 6 Major / 3 Minor). These
decisions close G3-01..G3-09 without changing the selected architecture. All owning docs,
ADRs, tests, and M0.5 evidence lists must match. Where older text conflicts, this file wins.

## G3-01 · Immutable stored issued bundles for the locator endpoint

- **Storage:** `bootstrap_bundles` gains sealed, immutable bundle bytes stored in the same
  `BEGIN IMMEDIATE` transaction that creates the bundle row, before the bundle is shown or
  its locator is returned:
  - columns: `bundle_ciphertext BLOB` (AES-256-GCM ciphertext of the exact canonical signed
    bundle bytes), `bundle_nonce BLOB(12)`, `bundle_aead TEXT NOT NULL CHECK(bundle_aead
    = 'aes-256-gcm')`, `bundle_key_epoch INTEGER NOT NULL` (instance master-key epoch),
    `bundle_sha256 BLOB(32) NOT NULL` (SHA-256 of the plaintext canonical signed bytes),
    `bundle_bytes INTEGER NOT NULL` (≤8192), `erased_at TEXT NULL`. The signed canonical
    bytes are stored once and never regenerated; Ed25519 signing is deterministic so the
    fingerprint is stable.
  - **Key/AAD:** storage key = HKDF-SHA256(ikm = instance master key, salt = UTF8
    `"OwnMesh bootstrap-store v1"`, info = UTF8(`instance_id || "\n" || bootstrap_id`),
    length 32); 96-bit CSPRNG nonce; AAD = UTF8(
    `"OwnMesh bootstrap-store v1\n" || instance_id || "\n" || bootstrap_id || "\n" ||
    device_id || "\n" || purpose || "\n" || expires_at || "\n" || bundle_sha256_hex`).
    The key is derived in memory from the read-only `master.key`; no extra secret file.
  - **Issuance:** create bundle → sign → seal → insert row+sealed record → commit durably →
    return bundle/locator. A bundle row MUST NOT exist as `issued` without a valid sealed
    blob (`erased_at IS NULL`).
  - **Retrieval:** `GET /api/v1/bootstrap/{bootstrap_id}` (public portal vhost only, existing
    allowlist) decrypts with the current master epoch, verifies `bundle_sha256` and byte
    length, and returns the stored bytes verbatim (same signature/fingerprint). It returns
    200 `no-store` only for `status='issued'` ∧ `erased_at IS NULL` ∧ `expires_at > now` ∧
    device not `revoked`; otherwise uniform `404 not_found`. It never consumes or mutates
    the bundle. Ordinary `/sub` lookup remains digest-only.
  - **Erasure/terminal states:** atomically set `erased_at = now`, NULL the ciphertext, and
    retain only audit metadata on: first `/sub` consumption, supersede (new bundle/token
    reset/enrollment reset), expiry reaper, device revoke/disable? (disable keeps issued
    bundles? define: disable does NOT need to erase; retrieval is denied because device is
    disabled? The stated 200 predicate is issued/unexpired/not revoked; for consistency use
    "device status in {pending, active}"; disabled returns uniform 404 while disabled, and
    the blob may remain until expiry; on reset-enrollment/revoke/restore reconciliation it is
    erased), and restore-quarantine reconciliation. After erasure, retrieval is uniform 404.
  - **Key rotation:** rotating the instance master key changes `bundle_key_epoch`; all
    outstanding issued bundle blobs from the old epoch are superseded/erased in that same
    rotation transaction (issued bundles live ≤15 min; devices receive new bundles).
    Authority-key rotation while a bundle is issued does NOT alter the stored bytes or
    fingerprint; the stored signed bundle remains valid under its included authority keys
    (within their validity/overlap rules) until consumed/expired.
  - **Backups/restore:** backup includes the sealed blobs and master key; restore enters
    quarantine and `meshctl restore --quarantine` erases all restored issued bundle blobs
    (new master epoch), forcing fresh enrollment bundles.
- **Portal allowlist alignment:** fix `03` references that say only `/api/v1/well-known/mesh`
  is public: the public portal serve set is `/sub/*`, `/usage/*`,
  `GET /api/v1/well-known/mesh`, and `GET /api/v1/bootstrap/{32 lowercase hex}`. All other
  public API paths return 404. Update 01/02/03/04/10/12/13 and tests.
- **Tests:** issue → close console → lookup → restart service → lookup returns identical
  bytes/fingerprint; reauth/proxy-only bundles (no membership key); authority rotation while
  issued; master-key rotation erases/supersedes; consume/expire/supersede/revoke/reset/
  restore erase and return uniform 404; ciphertext/AAD tamper fails closed 500/404; real
  Caddy route; 8 KiB bounds.

## G3-02 · Authenticated catch-up for missed authority announcements

- **Rule change (offline overlap recovery):** keep immutable key bindings and permanent
  tombstones, but allow a payload authenticated by a **pre-existing eligible signer**
  (`active` or `retiring` in the client's persisted trust state) to introduce a previously
  **unseen** `kid` directly as `active`, `retiring`, `verify_only`, or `next` (or record an
  unseen `retired` tombstone). The client stores the new key binding and status from that
  verified payload. This models a client that was offline and missed the `next`
  announcement/promotion; trust comes only from the pre-existing eligible signer, never
  from envelope witnesses or an untrusted payload.
- **Preserved safety:** for any `kid` the client has seen before, only forward transitions
  are allowed (`next → active`, `active → retiring`, `active|retiring → verify_only`, any
  → `retired`); `verify_only|retired → active|next|retiring` is always rejected, `retired`
  and `verify_only` stay tombstones forever (including their public-key binding), and a new
  `kid` cannot reuse a tombstoned `kid` or change an established key's material/purpose.
  An unknown kid listed as `active`/`retiring` in a payload verified only by witnesses or
  by no pre-existing eligible signer is not accepted. `next` still cannot sign inventory
  until activated. `verify_only` still verifies only unexpired certificates.
- **Mandatory dual-signing:** during target-authority overlap, **every** `active` and
  `retiring` authority key MUST sign the inventory envelope (not SHOULD; fix `02:327` and
  all doctypes). New issuance during overlap is always dual-signed; a client pinning only
  the old `retiring` key can verify and learn the active successor from the signed payload.
- **Vectors/tests:** client knows only K0 (never saw K1 announcement), returns during
  overlap while K1 is active and K0 retiring, accepts K1 and its reissued certificates;
  later K0-only inventory after K0 moves to verify_only/retired is rejected; previously
  seen verify_only/retired kid cannot be resurrected; K1 introduced by an unsigned witness
  or payload lacking a pre-existing eligible signer is rejected; all existing promotion and
  tombstone vectors remain. Update 02/04/08/09/ADR-0011/12/14.
- Update the general trust-state algorithm in 02 §4.6, 04 §4.4, 08 §9.2, 09 §2.3,
  ADR-0011 and tests; bundle initialization semantics remain.

## G3-03 · Consistent host-policy verification and durable host key pins

- **One host acceptance rule (matches 04 §3.3 / 08 §12):**
  - Envelope JSON object `{payload:<object>, signatures:[{kid,signature}]}`.
  - Host verifies **at least one valid signature under a key in its persisted, pre-existing
    pinned host-policy key set** (eligibility: pinned key binding, current/not retired at
    verification time). Witness signatures from unknown/unpinned `kid`s are ignored (neither
    accepted as authentication nor treated as a malformed envelope). Malformed signature
    encoding, duplicate `kid`s, unknown envelope/payload fields, unknown `kid` with a known
    but non-verifying signature, invalid key objects, or payload/pin mismatches fail closed.
  - Server issuance invariant: the active host-policy key MUST sign every response; during
    overlap, the active key and every retiring key MUST sign (dual/multi-sign); hosts do not
    try to classify active vs. previous locally (host-policy key objects have no status).
  - Password tickets use the same rule: at least one valid signature under a persisted
    pinned password-ticket key; unknown/unpinned witness signatures ignored; during overlap
    the control plane MUST include the active and every retiring password-ticket key.
- **Durable host key pins:** persistent protected state files for the host agent:
  - Linux: `/var/lib/ownmesh/host-agent/policy-keys.json` (`root`/service UID, `0600`,
    directory `0700`); Windows: `%ProgramData%\OwnMesh\host-agent\policy-keys.json`
    (ACL restricted to the host-agent service identity/SYSTEM, administrators only).
  - Contents: schema version, immutable pinned key bindings for host-policy and
    password-ticket keys (`kid`, `purpose`, `public_key`, `not_before`, `not_after`),
    status/retirement/tombstone records (removed/retired kids retained as tombstones), and
    last verified `policy_revision`? Revision is display only; grants stay memory-only.
    Self-signed/integrity: file is local state protected by OS ACLs (not secret key
    material); writes use temp+fsync+atomic rename and directory fsync.
  - Installation config supplies initial pins **only when no persisted state exists**.
    Startup loads persisted key state; a missing/corrupt state with existing install config
    uses initial pins only if the file is absent (first boot); corruption fails closed and
    requires re-enrollment. After learning keys/updating pins from a verified payload, the
    state is persisted atomically before applying new authorization. A restart never falls
    back to stale installation pins once persisted state exists.
  - Grants, peer lists, and lease deadlines remain memory-only; after any restart the agent
    fetches a fresh nonce-bearing host-policy response using persisted pins and denies all
    SSH until a fresh lease is verified (no stale grant reuse).
  - Persisted pins are preserved across agent upgrades; host-key fingerprint/target pinning
    is separate and unchanged. Backup helper treats host pin state as node-local config
    (not required for server backup; re-enrollment possible if lost).
- **Tests:** old-only host returns during overlap and learns new keys; complete process/OS
  restart after old signer stops: persisted pins, fresh lease, no new bundle, no stale
  grants; missing state file with stale install pins fails closed; corrupt state fails
  closed; unknown witness signature ignored; malformed signature/duplicate kid rejected;
  payload pinned to old key after retirement rejected; both Windows and Linux paths/atomic
  write tests.
- Update 02 §7.5/§7.1 host policy, 03 §6.5/host protocol, 04 §3.3/§5.6, 08 §12,
  09 host references (hosts, not mobile), 10 host-agent install/state/paths, 12 tests,
  14 M0.5, ADR-0011.

## G3-04 · Egress process split and narrow destination firewall

- **Split the egress container into two processes/services on the egress node (both
  profiles):**
  - **`egress-proxy`**, UID/GID `10002:10002`: runs HY2 and GOST SOCKS5 only. It has no
    control-plane service tokens, no API/metrics tokens, and no control credentials. It
    authenticates proxy clients over a local Unix-domain socket `/run/ownmesh/egress/
    auth.sock` provided by `egress-ctl`, and sends proxy stats/metrics over
    `/run/ownmesh/egress/proxy-stats.sock`. It reads only its config and HY2 TLS
    certificate/private key (read-only group access from `egress-tls/hy2/`, below).
    Firewall/cgroup policy: **outbound deny to all loopback, RFC1918 private, link-local,
    CGNAT/overlay, multicast, metadata (169.254.169.254/169.254.0.0/16) and host-local
    destinations; allow public Internet only**. Unix sockets are local (not IP) and
    permitted via restricted runtime directory mode `0750` owner `10003:ownmesh-egress`
    with socket `0660`; no IP loopback exception is needed.
  - **`egress-ctl`**, UID/GID `10003:10003`: runs the auth adapter, metrics/health/TLS
    manager, registration/pin staging, and TLS renewal. It owns the writable runtime/state
    and `egress-tls` directory. Outbound allowlist only: loopback `127.0.0.1:8002` (or
    `[::1]:8002`) for single-host control egress-auth; overlay control `internal.<domain>`
    TCP 443 (split profiles) for egress auth/register/TLS endpoints; the configured DNS
    resolver (UDP/TCP 53) needed to resolve the internal origin (no other private/loopback/
    link-local/CGNAT/metadata destinations); metrics scrape from control inbound is not
    outbound. Inbound only on the adopted overlay address: metrics/health HTTPS `:9100/tcp`
    and local UDS auth/metrics sockets; no public inbound.
- **Listener ownership (links G3-06):**
  - HY2: public/wildcard configured UDP address, default `0.0.0.0:443/udp` (public clients;
    owned by `egress-proxy`).
  - GOST SOCKS5: adopted overlay address `:21080/tcp` and UDP relay range
    `:21100-21199/udp` (owned by `egress-proxy`).
  - Metrics/health HTTPS: adopted overlay address `:9100/tcp` (owned by `egress-ctl`,
    P-256 pin staged with control; `egress.metrics_token`).
  - Auth/metrics UDS: `/run/ownmesh/egress/{auth,proxy-stats}.sock` with peer UID checks
    (ctl accepts only UID 10002; proxy never exposes these to clients).
- **TLS ownership:** `egress-tls` owned by `egress-ctl` (`0750` `10003:ownmesh-egress`,
  group includes proxy UID 10002): `hy2/` cert+key readable by proxy group (key 0440
  `root/10003` group-readable by proxy), `metrics/` readable only by ctl (key 0400). Renewal
  is managed by `egress-ctl`: generate new pair → stage new HY2/metrics SPKI pins with
  control (`POST /internal/v1/egress/tls`) → wait for pin set/subscription propagation
  (≥ refresh interval or operator confirmation) → atomically replace cert/key and signal
  proxy reload over UDS → retire old pin; on any failure keep old pair active. Renewal,
  registration, and auth adapter calls use ctl's narrow outbound allowlist.
- **UID/mount/firewall matrix:** update 01/02/03/04/10/11/12/13/14 and ADR-0004: service
  `egress` becomes `egress-proxy` and `egress-ctl`; config keys unchanged where possible but
  add `egress.ctrl_uid`? No config needed (image entrypoints/Compose users fixed); secrets
  matrix: proxy has only HY2 cert/key read; ctl has service/metrics tokens, writable TLS
  state, ops register; overlay-client remains UID 20003. `ps`/port ownership assertions in
  tests.
- **Tests:** with production UIDs/firewall rules in both single-host and split: complete
  registration/TLS staging and a public HY2 authentication while rejecting proxy requests
  to loopback, control 8002/8003, overlay internal/admin, host LAN/private, metadata,
  link-local, multicast; proxy UID's own direct IP egress except public Internet fails;
  ctl UID reaches only allowed `8002`/overlay 443/DNS; UDS peer UID restriction; TLS renewal
  old-pair fallback and reload.
- **Config/Compose:** single-host/split compose definitions run both services (two service
  definitions, host network, distinct users, shared `/run/ownmesh/egress` tmpfs/volume);
  egress join/register helper starts both and waits for ctl registration; control stores
  one egress registration (node address) and pins. Update 10 §1/§2.4/§4.5, D-tests,
  Container/service table in 01/ADR-0004, 02 secrets/ownership and egress endpoints, 11
  measurement notes, 14 M2/M6/WS2.

## G3-05 · Owned noVNC integration for the strict RFB guard

- Adopt a **first-party maintained narrow patch** of a pinned noVNC release (pin exact
  version in `contracts/version.json`; e.g., upstream 1.7.0) under
  `apps/desktop/third_party/novnc/` (MPL-2.0 notices, patch file and build script; patched
  source available in repo/release source bundle; no fork of unrelated behavior). The
  packaged desktop app MUST use only this patched noVNC; upstream noVNC is not shipped
  unmodified. Tests fetch/checkout the pinned upstream tag and apply/compare the patch
  deterministically.
- **Patch scope (minimal):**
  1. `SetPixelFormat` emits the exact canonical format allowed by the guard: 32 bpp, depth
     24, little-endian, true-colour 1, maxima 255, **red shift 16, green 8, blue 0**, zero
     padding, with color decoding adjusted accordingly (verify red/blue correctness against
     a test pattern and real TightVNC/TigerVNC servers).
  2. `SetEncodings` offers only guard-allowed encodings/pseudo-encodings: Raw (0), CopyRect
     (1), Hextile (5), Tight (7) with filter types 0–4 only, DesktopSize (-223),
     ExtendedDesktopSize (-308), Fence (-312), and text extension only if clipboard is
     granted. It MUST NOT offer Continuous Updates (-313), Tight JPEG/PNG subencodings,
     QualityLevel/CompressLevel, ZRLE/TRLE, or other unknown encodings.
  3. Never send `EnableContinuousUpdates`; never request or enable it even if the server
     advertises it. Ignore/close unsupported server offers per protocol; continue using
     request-based `FramebufferUpdateRequest` pacing for Smooth/Balanced/Low (requested
     cadence 60/30/15; achieved FPS reported, not guaranteed).
  4. Preserve VncAuth handling outside noVNC (Rust core terminates VncAuth before handing
     the authenticated stream to the bridge/noVNC); no credentials cross IPC.
- **Guard remains strict:** it accepts only the canonical pixel format and allowlisted
  encodings above for all clients (desktop patched noVNC and mobile native decoders);
  unsupported messages/encodings/pixel formats close the relay and audit.
- **Tests:** actual packaged noVNC through the Rust loopback WebSocket bridge and real
  host-agent guard against real TightVNC/TigerVNC: assert exact SetPixelFormat bytes
  (shifts 16/8/0), exact SetEncodings list, absence of Continuous Updates/EnableContinuousUpdates,
  colored first frame with correct red/green/blue, request pacing under each quality preset,
  clipboard gating, and desktop release-WebView integration. Mobile decoders compile the
  same allowed encodings/format; cross-language tests.
- Update 03 §6.1/§6.7, 04 §4.7, 06/07 quality text if needed, 08 §9.3/§9.4/§9.5,
  09 §2/§5/§6, ADR-0009, 12 test/vectors, 13 third-party notices (MPL-2.0 modifications
  published), 14 M3, `THIRD_PARTY_NOTICES.md` (patched noVNC).

## G3-06 · UDP listener ownership and Caddy protocols

- **Caddy:** explicitly configure `protocols h1 h2` (HTTP/2 over TLS, no HTTP/3/QUIC) on
  every Caddy server in all profiles; Caddy must not open UDP 443. Update 10 Caddy
  config/route tables, ADR-0004, 01/03 ports and tests.
- **HY2:** binds the configured public/wildcard UDP listener, default `0.0.0.0:443/udp`
  (public egress entry), owned by `egress-proxy` UID 10002. Its public reachability is
  independent of the adopted overlay identity. SOCKS/relay UDP range and metrics/health
  bind the adopted overlay address only (proxy 21080/tcp, 21100-21199/udp; ctl 9100/tcp).
  Clarify in 03/10 that one overlay identity ≠ one listener address: identity is the
  Headscale-adopted overlay address used for overlay-only services; HY2 uses a separate
  public wildcard bind.
- **Tests:** start Caddy and HY2 together; verify UDP socket ownership via `ss`/process and
  no Caddy UDP 443; real external HY2 connection authenticates through UDS/ctl/control;
  Caddy HTTPS h1/h2 works; SOCKS/metrics remain overlay-only in both profiles; single-host
  and split.
- Update 01/02? (02 config egress hy2.listen already public; check consistent)/03/04/10/12,
  ADR-0004, 11 (port/socket assertions if any), 14 M2.

## G3-07 · Correct Windows monotonic clock API example

- Replace every mention of `QueryUnbiasedInterruptTime` as suspend-inclusive with
  **`GetTickCount64`** (includes sleep/hibernation; monotonic, 64-bit) or another explicitly
  verified suspend-inclusive mechanism. If a platform API excludes sleep, the agent MUST
  use the documented resume-close / refresh-before-I/O fallback (already required for
  platforms without suspend-inclusive clocks). Keep the real suspend-past-expiry test
  (open channel closes at deadline even if wall clock moves).
- Update 04 §3/§4, 08 §12, 12 tests, ADR-0011, and any other occurrences (search all docs).

## G3-08 · Maintenance token path and sole error code

- `ops.token` lives only in the read-only immutable secrets root at
  `secrets.dir/ops.token` (`0400`, `10001:10001`), never in the writable auth-secrets/
  verifier store. The host-side helper runs as root/operator and reads it from the host
  secrets path/volume. Remove any statement placing it in the writable verifier store
  (04 §6.1 etc.).
- The single maintenance error code is **`maintenance_in_progress`** everywhere (HTTP 503).
  Remove/rename any `maintenance_freeze` error-code occurrence (the DB setting
  `maintenance_freeze` may keep its name, but API errors and tests use only
  `maintenance_in_progress`).
- Tests cover the helper's actual ops.token file path, freeze/thaw response codes, and
  contract snapshot for the sole code. Update 02/04/10/12/13 as needed.

## G3-09 · Product summary HarmonyOS release wording

- Amend 00's summary so it does not call HarmonyOS self-hosted builds optional: HarmonyOS
  tag build is mandatory for release tags (self-hosted Windows runner/build machine); PR
  checks are static and optional nightly smoke builds are distinct. Retain the canonical
  release gate wording already in 12/13. Update 00 (and scan 01/05/READMEs if they echo the
  old optional wording).

## Closure evidence to add to M0.5 / conformance plan

Add the six focused cases from the Round 3 report: locator persistence across restart and
authority rotation with terminal erasure/real Caddy route; missed-announcement catch-up
with K0-only client; host rotation restart with persisted pins and fresh lease; egress
firewall with production UIDs/rules and public proxy auth while rejecting private/overlay/
metadata requests; actual packaged patched noVNC through Rust bridge/host guard with exact
wire offers, color correctness, pacing; Caddy+HY2 coexistence with UDP socket ownership and
public HY2 reachability while internal listeners stay overlay-only. Also include
GetTickCount64/resume-close testing, maintenance helper path/error-code tests, and HAP tag
gate wording in the release checks.

## Resolution map

| ID | Status | Resolution evidence |
|---|---|---|
| G3-01 | Resolved | `bootstrap_bundles` now stores the exact canonical signed bundle bytes sealed with AES-256-GCM (`bundle_ciphertext`, 96-bit nonce, `bundle_key_epoch`, `bundle_sha256`, `bundle_bytes ≤8192`, `erased_at`) in the same durable transaction as issuance; key = HKDF-SHA256(master.key, salt `"OwnMesh bootstrap-store v1"`, info `instance_id\nbootstrap_id`), precise AAD/version rules; `GET /api/v1/bootstrap/{32hex}` on the public portal vhost decrypts/verifies/returns stored bytes verbatim for issued+unexpired+pending/active non-revoked devices only, uniform 404 otherwise, non-consuming; terminal erasure on consume/supersede/expiry/revoke/reset/restore; master-key rotation erases old-epoch blobs in-transaction; authority rotation leaves bytes/fingerprint untouched; 03 portal allowlist corrected to `/sub/*`, `/usage/*`, well-known, and bootstrap lookup. Updated in 01/02/03/04/10/12/13 and ADR-0004/0010/0011 with restart/rotation/tamper/route tests |
| G3-02 | Resolved | Trust catch-up: a payload authenticated by a pre-existing eligible signer (`active`/`retiring`) may introduce an unseen `kid` as `active`/`retiring`/`verify_only`/`next` or record a `retired` tombstone; seen kids remain forward-only with immutable bindings and permanent tombstones; witnesses/unauthenticated payloads never introduce keys; overlap issuance is MUST dual-signed by every active and retiring authority key. Updated vectors/tests (client knowing only K0, missed K1 announcement, overlap acceptance + reissued certs, later K0-only rejection). 02/03/04/08/09/ADR-0011/12/14 |
| G3-03 | Resolved | One host-policy/ticket acceptance rule: host verifies at least one valid signature under a persisted pre-existing pinned key; unknown/unpinned witness signatures are ignored; malformed/duplicate kid/unknown fields/payload mismatch fail closed; server invariant requires active and (during overlap) all retiring keys to sign; hosts do not classify active/previous locally. Host agent persists public key bindings/tombstones in OS-protected `policy-keys.json` (Linux `/var/lib/ownmesh/host-agent/policy-keys.json` 0600/dir 0700; Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` restricted ACL), atomic temp+fsync+rename, initial install pins only when no state exists, loaded on startup, corrupt state fails closed, stale install pins never regained; grants/peers/lease remain memory-only and restart requires a fresh nonce-bearing lease. 02/03/04/08/10/12/14, ADR-0004/0011 |
| G3-04 | Resolved | Egress split into `egress-proxy` (UID 10002: HY2 + GOST SOCKS5; no service/metrics tokens; local UDS auth/proxy-stats; read-only HY2 TLS pair) and `egress-ctl` (UID 10003: auth adapter, metrics/TLS manager, registration/pin staging/renewal; narrow outbound only loopback 8002 or overlay internal 443 + configured resolver; inbound only adopted overlay :9100 + UDS). Per-UID firewall rules deny proxy outbound to loopback/private/link-local/CGNAT-overlay/metadata/multicast while allowing public Internet; UDS runtime dir `/run/ownmesh/egress` 0750 `10003:ownmesh-egress`, sockets 0660 with peer-UID validation; `egress-tls` split into `hy2/` (proxy group-readable cert/key) and `metrics/` (ctl only); TLS renewal stage→propagate→atomic replace+UDS reload→retire, old pair retained on failure; Compose services/mounts/secret matrices/tests updated. 01/02/03/04/10/12/13/14, ADR-0004 |
| G3-05 | Resolved | Desktop ships a pinned upstream noVNC release with a first-party narrow patch under `apps/desktop/third_party/novnc/` (MPL-2.0 notices, reproducible patch/build, modified source available). Patch only: canonical `SetPixelFormat` shifts 16/8/0 with matching colour decode; `SetEncodings` constrained to Raw/CopyRect/Hextile/Tight filters 0–4/DesktopSize/ExtendedDesktopSize/Fence/granted text extension; never offers/requests/enables Continuous Updates (-313); request-paced 60/30/15 cadence. Guard remains strict. Tests use the actual packaged patched noVNC through the Rust loopback WebSocket bridge and real host guard/real TightVNC/TigerVNC, asserting exact wire bytes/list, correct RGB, pacing, clipboard gating, and release WebView integration. 03/04/06/07/08/09/12/13/14, ADR-0007/0009, THIRD_PARTY_NOTICES |
| G3-06 | Resolved | Caddy/server protocols explicitly `h1 h2` (HTTP/3/QUIC disabled; no Caddy UDP 443). HY2 binds the configured public/wildcard UDP listener (default `0.0.0.0:443/udp`, egress-proxy) independently of the adopted overlay identity; SOCKS (21080/tcp + 21100-21199/udp) and metrics (9100/tcp) remain on the adopted overlay address. Socket-ownership/public-HY2/HTTPS/overlay-only tests in single-host and split. 01/02/03/04/10/12/14, ADR-0004/0011 |
| G3-07 | Resolved | `QueryUnbiasedInterruptTime` removed as a suspend-inclusive example; Windows uses `GetTickCount64` (includes sleep/hibernate) with the resume-close/refresh-before-I/O fallback for excluding clocks; real suspend-past-expiry tests retained. 01/02/03/04/08/11/12/13, ADR-0011 (negative-only mentions retained in test assertions) |
| G3-08 | Resolved | `ops.token` is only in the read-only immutable secrets root `secrets.dir/ops.token` (0400, 10001:10001), never in auth-secrets/verifier store; sole maintenance error code is HTTP 503 `maintenance_in_progress` (DB setting name `settings.maintenance_freeze` explicitly not an error code); helper path/contract tests. 02/04/10/12/13, ADR-0004/0010/0011 |
| G3-09 | Resolved | 00 now states the HarmonyOS HAP tag build is mandatory via self-hosted Windows runner/build machine, while PR static checks and optional nightly smoke builds are distinct and not release waivers; release checklist aligned in 12/13. |
| Closure evidence | Added | M0.5 gate now includes the six G3 focused cases (locator persistence across restart/rotation/erasure + real Caddy route; missed-announcement catch-up; host rotation restart with persisted pins; production-UID egress firewall; actual packaged patched noVNC wire/color/pacing; Caddy+HY2 UDP coexistence) plus existing G1/G2 cases. |
