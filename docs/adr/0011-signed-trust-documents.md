# ADR-0011 · Signed inventory, target certificates, and host policies as canonical trust documents

Status: Accepted (2026-12)

## Context

The legacy clients compiled peer lists and a target-authority key into binaries; new
clients accept runtime bootstrap bundles. The security model requires clients and hosts to
verify inventory, grants, target descriptors, and host policies against pinned Ed25519
authority keys, with rollback protection, expiry, and rotation. The canonical wire
contracts are owned by `02-control-plane-data-api.md` §4.6/§7.4/§7.5 and
`04-security-trust-model.md` §3.3/§4.1/§5.6/§5.7; this ADR records the decision and the
cross-cutting rules that clients, hosts, and profile consumers must share.

## Decision

- **Canonical encoding and envelopes:** all signed JSON uses RFC 8785 canonical JSON and
  rejects unknown fields and duplicate `kid`s; `kid` strings are lowercase
  `[a-z0-9_-]{1,32}` and keys/signatures are unpadded base64url. Inventory, host-policy,
  and desktop-password ticket wire responses are JSON objects
  `{payload:<JSON object>, signatures:[{kid,signature}, ...]}`; `payload` is never a
  base64 string and signature-list order is not semantically significant. Each signature
  is Ed25519 over `ASCII(prefix) || RFC8785(payload_object)` with no trailing newline,
  using `OwnMesh inventory v1\n`, `OwnMesh host policy v1\n`, or
  `OwnMesh desktop password v1\n`. Host-policy and ticket payloads carry no `kid` field;
  the `kid` lives only in envelope signatures. Target certificates use the canonical
  payload and prefix in `04` §3.3. Shared golden vectors in
  `contracts/protocol/vectors/` freeze exact JSON+signature bytes for initial issuance,
  expiry-only refresh, overlap (all active and retiring authority keys MUST sign), `next`
  promotion, retirement → `verify_only`, appended invalid and appended valid retired
  signatures (ignored), stripped legitimate signature, `verify_only → active` (rejected),
  missed-announcement catch-up (K0-only client returns while K1 is active and K0 retiring,
  accepts K1 and its reissued certificates; K1 introduced by a witness-only/untrusted
  payload or without a pre-existing eligible signer is rejected; resurrecting a seen
  `verify_only`/`retired` kid is rejected), host-policy dual/multi-sign and
  witness/malformed/duplicate-kid rejection, ticket, and bundle; Python, Rust, Go, Kotlin,
  ArkTS, and TS runners consume the same vectors.
- **Authority key objects and status:** authority keys in bundles, inventory, and
  `/api/v1/well-known/mesh` are signed status-bearing objects
  `{kid, purpose:"target-authority", public_key, not_before, not_after, status}` with
  `status ∈ {active, next, retiring, verify_only, retired}` covered by every inventory
  signature. `active` is the current inventory signer; `retiring` is the previous signer
  during the ≥30-day overlap (may sign/verify); `next` is an announced successor not yet a
  signer (may sign only after promotion); `verify_only` is certificate verification only,
  never an inventory signer; `retired` is terminal and never accepted again. Host-policy,
  password-ticket, and backup key objects keep
  `{kid, purpose, public_key, not_before, not_after}` without a signer-status field.
  Key purposes are distinct: `target-authority`, `host-policy`, `password-ticket`,
  `backup`, `audit_archive`, and `release`; migration never reuses a legacy key across
  purposes.
- **Bundle trust initialization and lifecycle:** a bootstrap bundle carries the fields in
  `02` §7.2/`04` §4.1, with `authority_keys` using the same status-bearing schema; initial
  trust may seed `active`/`retiring` (and `next`), and the bundle signature MUST verify
  under an included `active`/`retiring` key. `bootstrap_id` is exactly 32 lowercase hex
  characters (128 bits) everywhere. `/api/v1/well-known/mesh` exposes the same signed key
  metadata for discovery only and is never trust-changing. Bundles are single-use: the
  pending first `GET /sub/{token}` requires `X-OwnMesh-Bootstrap: <bootstrap_id>` and
  atomically consumes the bundle (`409 bootstrap_consumed` on replay); after consumption
  phase refresh is authorized by the durable token alone. `purpose=enroll` carries a
  one-time `membership_key` for overlay nodes; `purpose=reauth` carries no
  `membership_key` and replaces the token without re-enrollment. `rotate-token` returns a
  `reauth` bundle; `rotate-credential` returns metadata only (`{credential_epoch,
  subscription_rev}`); `disable` makes `/sub` return `404` (clients stop polling) while
  keeping the Headscale node/tokens/keys. `enable` is allowed for `proxy_only` devices
  without a Headscale node and for overlay devices whose node/addresses remain valid
  (both return to `active`; clients still need an operator-issued `reauth` bundle because
  they stopped polling on `404`). For a disabled overlay device whose node/addresses are
  missing or invalid, `enable` returns `409 device_state_invalid` with
  `recovery:"reset-enrollment"`; UI never offers Enroll on a disabled device.
  `reset-enrollment` is allowed only from `disabled` overlay devices with an invalid/
  missing node (never `proxy_only`, never `revoked`): in one transaction it revokes tokens/credentials/keys/
  certificates/grants/sessions, enqueues `headscale_delete_node`/`egress_kick`/
  `host_revoke`, clears pinned addresses, returns metadata only, and sets the same device
  id/name to `pending`; the operator/UI then calls `enroll` from `pending` for a new
  one-time bundle (API semantics reset → pending → enroll, even when a CLI combines the
  two). `revoked` is terminal; re-enrollment creates a new device id.
- **Sealed immutable issued bundle store (G3-01):** `bootstrap_bundles` stores the exact
  canonical signed bundle bytes once, sealed and immutable, in the same durable
  `BEGIN IMMEDIATE` transaction that creates the bundle row, before the bundle is shown or
  its locator returned: `bundle_ciphertext BLOB` (AES-256-GCM ciphertext of the exact
  canonical signed bundle bytes), `bundle_nonce BLOB(12)`, `bundle_aead TEXT NOT NULL
  CHECK(bundle_aead = 'aes-256-gcm')`, `bundle_key_epoch INTEGER NOT NULL` (instance
  master-key epoch), `bundle_sha256 BLOB(32) NOT NULL` (SHA-256 of the plaintext canonical
  signed bytes), `bundle_bytes INTEGER NOT NULL` (≤8192), and `erased_at TEXT NULL`. The
  storage key is `HKDF-SHA256(IKM = instance master key, salt = UTF8("OwnMesh
  bootstrap-store v1"), info = UTF8(instance_id || "\n" || bootstrap_id), L = 32)`, with
  a 96-bit CSPRNG nonce and `AAD = UTF8("OwnMesh bootstrap-store v1\n" || instance_id ||
  "\n" || bootstrap_id || "\n" || device_id || "\n" || purpose || "\n" || expires_at ||
  "\n" || bundle_sha256_hex)`; the key is derived in memory from the read-only
  `master.key` and no extra secret file exists. Issuance order is create bundle → sign →
  seal → insert row + sealed record → durable commit → return bundle/locator; a row MUST
  NOT exist as `issued` without a valid sealed blob (`erased_at IS NULL`). The signed
  canonical bytes are stored once and never regenerated; Ed25519 signing is deterministic,
  so the bytes and fingerprint are stable across console close, service restart, and
  authority-key rotation. Retrieval decrypts with the current master epoch, verifies
  `bundle_sha256` and byte length, and returns the stored bytes verbatim; it returns `200`
  `no-store` only for `status = 'issued'` ∧ `erased_at IS NULL` ∧ `expires_at > now` ∧
  `bundle_key_epoch = settings.master_key_epoch` ∧ device status ∈ `{pending, active}`,
  otherwise uniform `404 not_found`, and never
  consumes or mutates the bundle (ordinary `/sub` lookup remains digest-only). Terminal
  transitions atomically set `erased_at = now`, NULL the ciphertext, and retain only audit
  metadata on first `/sub` consumption, supersede (new bundle/token reset/enrollment
  reset), expiry reaper, device revoke, reset-enrollment, and restore-quarantine
  reconciliation; `disable` does not erase the blob (retrieval is denied while device
  status is not `pending`/`active`; the blob may remain until expiry); after erasure
  retrieval is uniform 404. Rotating the instance master key changes `bundle_key_epoch`;
  all outstanding issued bundle blobs from the old epoch are superseded/erased in that
  same rotation transaction (issued bundles live ≤15 min; devices receive new bundles).
  Authority-key rotation while a bundle is issued does NOT alter the stored bytes or
  fingerprint; the stored signed bundle remains valid under its included authority keys
  within their validity/overlap rules until consumed/expired. Backups include the sealed
  blobs and master key; restore enters quarantine, and `meshctl restore --quarantine`
  erases all restored issued bundle blobs (new master epoch), forcing fresh enrollment
  bundles; while restore quarantine is active the lookup returns uniform
  `503 restore_quarantined` and never decrypts restored blobs.
- **Bootstrap locator, public lookup, fingerprint, and limits:** the complete signed
  bootstrap bundle JSON is capped at 8 KiB (8192 bytes) in every delivery path (paste, file
  import, public lookup response, issuance). QR/deep links encode only the compact locator
  `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<64-lowercase-hex fingerprint>`
  (ASCII ≤512 bytes; scheme `ownmesh`, host `join`, path `/v1`, query exactly `s,b,f` in
  order, canonical percent-encoding, no duplicates/unknown/reordered params, `b` 32
  lowercase hex, `f` 64 lowercase hex; single Q/H QR; QR only for `purpose=enroll`; never
  bundle/token/membership key). `f` is the full `OwnMesh bootstrap v1` fingerprint =
  `SHA-256(UTF8("OwnMesh bootstrap v1\n") || RFC8785(complete signed bundle object))`
  including `signature` (04 §3.3); the bundle signature itself covers the canonical bundle
  excluding `signature`. `GET /api/v1/bootstrap/{bootstrap_id}` on the public portal vhost
  `mesh.<domain>` only (Caddy exact allowlist; absent admin/internal/hs/ops/egress) is
  unauthenticated, no cookie/CORS, no-store/no ETag, returns the stored signed bytes only
  while the bundle is issued, unexpired, unerased, and its device status ∈ `{pending,
  active}`, never consumes, and returns uniform 404 for every other state; the path/ID is
  redacted from logs/problem details and rate limited per source IP. The public portal
  serve set is `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and
  `GET /api/v1/bootstrap/{32 lowercase hex}`; all other public API paths return 404.
  Clients require an explicit "Fetch bundle" confirmation after
  showing portal host and fingerprint summary, fetch only `<s>/api/v1/bootstrap/<b>` with
  no body/cookie/token, redirects/proxy disabled, over the protected physical-network
  socket, verify schema/signature/`portal_origin == s`/`bootstrap_id == b`/recomputed
  fingerprint == `f`/≤8 KiB, then show the full fingerprint/field confirmation (04 §4.3)
  before storing. Manual paste/file fallback is full bundle JSON ≤8 KiB with no
  locator/fetch and the same confirmation. Any mismatch/404/expiry/oversize fails with
  stable `bootstrap_invalid`/`bootstrap_fetch_failed` and stores no trust; already-enrolled
  re-bootstrap is destructive and old trust is wiped only after the new state is fully
  stored; locator/QR/bundle are not placed in history, clipboard by default, or logs.
- **Signed inventory:** `GET /api/v1/inventory` returns one immutable per-subject envelope
  `{payload, signatures:[{kid,signature},...]}` with payload `{v:1, revision, sequence,
  issued_at, expires, subject_device_id, targets:[{target_id, name, addresses, transport,
  ssh_host_fingerprint, certificate:{document, signature, kid}, grant:{remote, files,
  clipboard}}], revoked_targets, authority_keys, host_policy_keys, password_ticket_keys}`;
  signatures cover `OwnMesh inventory v1\n || RFC8785(payload_object)`. `sequence` is the
  per-subject issuance counter (new on every issuance/expiry refresh), `revision` is the
  content revision (increments only on content/key-set changes), `inventory_documents` is
  keyed by `(subject_device_id, sequence)`, and the ETag is
  `"rev-<revision>-seq-<sequence>"`. Issuance for subject A never invalidates, re-signs,
  or re-sequences subject B; `inventory_rev` increments only on content changes and
  triggers SSE `invalidate`; cached documents are reused while unexpired and
  `revision == inventory_rev`. The **content digest** is
  `content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`
  (`02` §4.6/`04` §3.3); it covers `v`, `revision`, `subject_device_id`, `targets`,
  `revoked_targets`, `authority_keys` (including signed `status`), `host_policy_keys`, and
  `password_ticket_keys` and
  excludes `sequence`, timestamps, and signatures — there is no signed-byte hash variant.
  Expiry refresh at the same revision preserves the digest and never interrupts sessions;
  equal revision with a different digest is rejected. Clients persist per subject the
  highest accepted `sequence`, `revision`, and content digest, reject lower
  sequence/revision, equal sequence with different canonical payload bytes, equal revision
  with a different digest, and higher revision with non-higher sequence; they accept
  higher sequence with the same revision only when the digest matches. Updates to
  sessions/remote state occur only on relevant grant/target/address/certificate/
  revocation/trust-key content changes.
- **Inventory verification and key-state monotonicity (G2-01/G2-03/G3-02):** envelope
  `signatures` are witness carriers only and MUST NOT be used to derive or expand trust:
  never set a trust set to the `signatures[].kid` set, and appended unknown, `next`,
  `verify_only`, or `retired` signatures (valid or invalid) are ignored for
  authentication and never add eligibility. During target-authority overlap every
  `active` and every `retiring` authority key MUST sign the inventory envelope (mandatory
  dual/multi-signing, not SHOULD; new issuance during overlap is always multi-signed), so
  a client pinned only to the old `retiring` key can verify and learn the active successor
  from the signed payload.
  1. Reject duplicate `kid`s, unknown fields, malformed key/signature encodings, and any
     signature whose key binding is absent from both the persisted trust state and the
     verified payload.
  2. Require at least one valid signature under a key authorized to sign inventory in the
     client's **pre-existing** trust state (`active` or `retiring`); a key seen only as
     `next` is not yet an inventory signer. Unknown, unauthorized, or witness-only
     signatures never add eligibility, and a stripped legitimate signature fails closed
     when no pre-existing eligible valid signature remains.
  3. Verify the payload and its `revision`/`sequence` (`02` §4.6) before applying key
     transitions announced in the verified payload. **Authenticated catch-up:** a payload
     authenticated by a pre-existing eligible signer (`active` or `retiring` in persisted
     trust state) may introduce a previously **unseen** `kid` directly as `active`,
     `retiring`, `verify_only`, or `next`, or record an unseen `retired` tombstone; the
     client stores that key binding and status from the verified payload. This recovers a
     client that was offline and missed a `next` announcement/promotion; trust comes only
     from the pre-existing eligible signer, never from envelope witnesses or an untrusted
     payload. For any `kid` already seen, only forward transitions are allowed:
     `next → active`, `active → retiring`, `active|retiring → verify_only`, any →
     `retired`; `verify_only|retired → active|next|retiring` is always rejected, and
     `retired`/`verify_only` stay permanent tombstones forever including their public-key
     binding. A new `kid` cannot reuse a tombstoned `kid` or change an established key's
     material, purpose, or validity; reject any such attempt, non-monotonic status, or
     removal of a still-valid active signer without a signed transition, and fail closed
     reporting equivocation.
  4. `next` keys cannot sign inventory until activated; `verify_only` keys remain usable
     solely for target-certificate verification until the certificates they signed expire.
     Newly learned bindings/statuses are persisted before they are used to authorize
     anything.
  Persist per `kid`: `public_key` (immutable once learned), `status`/eligibility,
  `added_revision`, and a key-state monotonicity record. An unknown kid introduced in a
  payload verified only by witnesses or lacking a pre-existing eligible signer is
  rejected; initial bundle seeding (`active`/`retiring`/`next`) remains unchanged.
- **Target certificates:** canonical payload `{v:1, target_id, addresses, transport,
  ssh_host_fingerprint, not_before, not_after, revision:<positive integer ≤2^53-1>,
  certificate_id:"<32 lowercase hex>"}` signed under
  `OwnMesh target-certificate v1\n || RFC8785(payload_object)`. `certificate_id` is a
  random 128-bit identifier encoded as fixed lowercase hex (never a JSON number and never
  a serial/order key); `revision` is a per-target monotonic counter. Verify under an
  unexpired `active`, `retiring`, or retained `verify_only` authority key; `next`,
  `retired`, and unknown keys never verify certificates. Clients accept only a strictly
  higher `revision` than the last accepted for that target (or an exact identical replay),
  and never compare random IDs or integers above 2^53. Before retiring an old authority
  from signing, all active target certificates are reissued under the new authority;
  `verify_only` keys stay for verification until every certificate they signed expires
  (maximum validity 180 days). Display names are not signed and never authorize.
- **Host policy, durable host pins, and monotonic lease (G2-04/G3-03):** `GET
  /internal/v1/host-policy?nonce=<32 lowercase hex>` returns the unified envelope
  `{payload:<object>, signatures:[{kid,signature},...]}` whose payload object is `{v,
  target_id, target, nonce, issued_at, expires_at, policy_revision, peers, grants,
  host_policy_keys, password_ticket_keys}` with no `kid` field; each signature covers
  `OwnMesh host policy v1\n || RFC8785(payload_object)`. Server issuance invariant: the
  active host-policy key MUST sign every response, and during the ≥7-day (and ≥2 poll
  interval) overlap the active key and **every** `retiring` key MUST sign (dual/multi-sign).
  Host-policy key objects carry no signer-status field, and hosts do not try to classify
  active vs. previous locally. One host acceptance rule: the host verifies at least one
  valid signature under a key in its **persisted, pre-existing pinned** host-policy key
  set (eligible: pinned key binding, current/not retired at verification time); witness
  signatures from unknown/unpinned `kid`s are ignored (neither accepted as authentication
  nor treated as a malformed envelope). Malformed signature encoding, duplicate `kid`s,
  unknown envelope/payload fields, invalid key objects, a signature under a pinned `kid`
  that does not verify, an unknown `kid` with a known but non-verifying signature,
  payload/pin mismatches, or an envelope with no valid pinned signature fail closed. The
  agent extracts the signed `host_policy_keys`/`password_ticket_keys`
  announcements only from the verified payload and updates pins only after verification.
  Key-set changes do not bump `policy_revision`; `policy_revision` covers grants; hosts
  never write `authorized_keys`.
  **Durable host key pins:** managed hosts persist protected key state in
  `policy-keys.json`: Linux `/var/lib/ownmesh/host-agent/policy-keys.json` (owner
  root/service UID, `0600`, directory `0700`); Windows
  `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL restricted to the host-agent
  service identity/SYSTEM and administrators only). Contents: schema version, immutable
  pinned key bindings for host-policy and password-ticket keys (`kid`, `purpose`,
  `public_key`, `not_before`, `not_after`), status/retirement/tombstone records
  (removed/retired kids retained as tombstones), and last verified `policy_revision`
  (display only). The file is local state protected by OS ACLs (not secret key material);
  writes use temp + fsync + atomic rename and directory fsync. Installation config
  supplies initial pins **only when no persisted state exists**; startup loads persisted
  key state, a missing file on first boot uses initial pins, corruption fails closed and
  requires re-enrollment, and once persisted state exists a restart never falls back to
  stale installation pins. After learning keys/updating pins from a verified payload, the
  state is persisted atomically **before** applying new authorization. Grants, peer
  lists, and lease deadlines remain memory-only; after any restart the agent fetches a
  fresh nonce-bearing host-policy response using persisted pins and denies all SSH until
  a fresh lease is verified (no stale grant reuse). Persisted pins are preserved across
  agent upgrades; host-key fingerprint/target pinning is separate and unchanged; the
  backup helper treats host pin state as node-local config (not required for server
  backup; re-enrollment is possible if lost).
  **Monotonic authorization lease:** each fetch records
  `fetch_start = monotonic_elapsed_clock()` on a suspend-inclusive monotonic clock (Linux
  `CLOCK_BOOTTIME`; Windows `GetTickCount64`, which includes sleep/hibernation; a platform
  API that excludes sleep is insufficient and MUST use the resume-close /
  refresh-before-I/O fallback) before sending the request, requires
  `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` and nonce match, and sets
  **lease deadline = `fetch_start + (expires_at - issued_at)`** (signed duration, default
  120 s, max 300 s). It never uses `now_at_receipt + full TTL` or wall-clock `expires_at`;
  clock skew ±300 s or a delayed response cannot extend authorization. A new deadline
  requires a fresh nonce-bearing request; wall-clock steps are ignored. On clock-step
  detection, suspend resume, or failed refresh the agent immediately evaluates the
  monotonic deadline and, if expired, closes all OwnMesh SSH channels/relays before
  further I/O; platforms without a suspend-inclusive monotonic clock close all channels on
  resume and require a successful refresh before accepting I/O. Hosts poll every 15 s
  (max 30 s). Disabled/revoked targets receive signed empty-grant policies during the
  bounded drain window, otherwise the lease expires.
- **Desktop password ticket (G3-03):** `POST /api/v1/desktop-password/authorize` returns
  `{ticket:{payload:{v:1, source_id, target_id, challenge, expires, issued_at},
  signatures:[{kid,signature},...]}, expires_at}`. The payload object has no `kid`; each
  signature covers `OwnMesh desktop password v1\n || RFC8785(payload_object)` by the
  active password-ticket key and, during overlap, **every** `retiring` password-ticket key
  (MUST; dual/multi-sign). The host verifies with the same acceptance rule as host
  policy — at least one valid signature under a persisted, pre-existing pinned
  password-ticket key; unknown/unpinned witness signatures ignored; malformed signature
  encoding, duplicate `kid`s, unknown fields, invalid key objects, non-verifying
  pinned-key signatures, unknown `kid` with a known but non-verifying signature, and
  payload/pin mismatches fail closed — and checks the immutable
  `target_id`/`source_id`, challenge, expiry (45 s default, 120 s max), single use, and an
  active control grant before rotating the VNC credential. Pinned ticket keys are learned
  from verified multi-signed host-policy payloads and persisted atomically as above. No
  base64url signed-byte payload variant exists.
- **Phase-specific profiles, supported prefixes, and egress pending:** join profiles
  (`phase=join`) use a route-less bootstrap TUN inbound with link-only addresses from
  `169.254.0.0/16`, no global/overlay/LAN/default routes, and no address/route overlap
  with overlay/managed/egress/LAN ranges beyond that explicit link-only address; they
  carry `control_url == headscale_url`, one-time `auth_key`, and a persistent
  `state_directory`. Final profiles (`phase=final`) MUST use the Headscale-adopted IPv4/
  IPv6 addresses inside the configured supported overlay prefixes and allowed ranges,
  full overlay/egress routes, DNS rules, TLS pins, and the same state directory without a
  new membership key or node identity; final addresses are not rejected as overlapping
  overlay and must match adopted addresses reported by inventory/status. IPv4 prefixes
  must be contained in `100.64.0.0/10` (default `100.64.0.0/16`, allowed /16–/24);
  `overlay.ipv6_cidr` must be /48–/64 contained in `fd7a:115c:a1e0::/48` (arbitrary ULA
  such as `fd00:64::/48` is rejected). Join→final IPv4 and IPv6 cases plus mismatch/
  conflict rejection are tested against the pinned binaries. Egress lifecycle is
  `egress.phase ∈ {pending, active, degraded}` persisted in control DB: a clean control
  start with `features.egress=true` begins `pending` without requiring `metrics_url`/
  pin/SOCKS; pending profiles omit the egress outbound/SOCKS endpoint and carry
  `egress_available:false` (overlay-only, stable ETag); no collector polling occurs until
  active. The egress node runs two processes in both profiles: `egress-proxy` (UID/GID
  `10002:10002`; HY2 and GOST SOCKS5 only, authenticates proxy clients over
  `/run/ownmesh/egress/auth.sock` from `egress-ctl` (HY2 command helper `/auth/hy2`) or the
  gRPC plugin `gost-auth.sock` (GOST), binds loopback-only stats APIs `127.0.0.1:21090/tcp`
  (HY2 trafficStats) and `127.0.0.1:21091/tcp` (GOST API/metrics) protected by independent
  random secrets in proxy-owned `0400` config that ctl polls (binding them is inbound only
  and grants no outbound loopback exception for client traffic), reads only its config and
  HY2 TLS cert/key, and owns provider-created `/run/ownmesh/egress/proxy`
  (`0750` `10002:ownmesh-egress`) where it creates/rebinds `control.sock` `0660`) and
  `egress-ctl` (UID/GID `10003:10003`; auth adapter, traffic/metrics/health/TLS manager,
  registration/pin staging, TLS renewal; owns writable runtime/state and `egress-tls`).
  Listener ownership: HY2 binds the configured public/wildcard UDP listener (default
  `0.0.0.0:443/udp`) and GOST SOCKS5 binds the adopted overlay address `:21080/tcp` plus
  UDP relay `:21100-21199/udp` (both owned by `egress-proxy`); HTTPS on the adopted overlay
  address `:9100/tcp` (owned by `egress-ctl`; P-256 pin, every request Bearer
  `egress.metrics_token` constant-time, `no-store`) serves `GET /traffic` JSON
  `{at, generation, counters, clock, cycle, earlier[]}` for the control collector
  (`egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`),
  `GET /metrics` Prometheus text for operations, and `GET /healthz` liveness. Auth/metrics
  UDS are `/run/ownmesh/egress/auth.sock` (HY2 `/auth/hy2`) and
  `/run/ownmesh/egress/gost-auth.sock` (GOST gRPC plugin, group `ownmesh-egress` includes
  proxy UID 10002; no IP loopback), plus optional `proxy-stats.sock` auxiliary/diagnostic
  only and not the sole stats source, created by `egress-ctl` in its `0750`
  `10003:ownmesh-egress` parent directory (`egress-ctl` accepts only UID `10002`); the
  reload UDS is `/run/ownmesh/egress/proxy/control.sock` in the proxy-owned writable
  subdirectory `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`, `egress-proxy`
  accepts only UID `10003`, `egress-ctl` connects via group traversal). `egress-tls` is
  owned by `egress-ctl` (`0750`
  `10003:ownmesh-egress`, group includes proxy UID `10002`), `hy2/` cert+key group-readable
  by the proxy (key `0440` root/`10003`), `metrics/` readable only by `egress-ctl` (key
  `0400`). Caddy explicitly configures `protocols h1 h2` (HTTP/2 over TLS, no HTTP/3/QUIC)
  on every server in all profiles and MUST NOT open UDP 443; one overlay identity is not
  one listener address. Egress outbound firewall policy denies loopback, private,
  link-local, CGNAT/overlay, multicast, metadata, and host-local destinations for
  `egress-proxy` (public Internet only) and allows only loopback `127.0.0.1:8002` (or
  `[::1]:8002`), loopback `127.0.0.1:21090`/`127.0.0.1:21091` for polling local proxy stats
  APIs with their secrets, overlay control `internal.<domain>` TCP 443, and configured DNS
  for `egress-ctl`. Its inbound is only adopted-overlay `:9100/tcp` HTTPS and local UDS
  (`auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock`, and connecting
  `/run/ownmesh/egress/proxy/control.sock`); no public inbound. After `egress-ctl` obtains the node's adopted addresses and stages its
  TLS pair, it registers via
  `POST /internal/v1/egress/register` with one-time join token/service identity, adopted
  address(es), TLS SPKI pin/certificate, metrics port, and node id; control verifies the
  address belongs to the egress Headscale node and expected transport, atomically stores
  endpoint/pin, sets phase `active`, bumps `subscription_rev`, invalidates rendered
  profiles, and starts collection; failure leaves `pending` and retries safely with no
  placeholder URL/address. Desktop final profiles may therefore be overlay-only, and
  after the profile refresh with `egress_available:true` the desktop validates and swaps
  atomically; profile fetch/switch is governed by the subscription token/ETag, not a
  host-policy lease. Single-host deployments use one overlay identity for the server host
  (egress co-located on it); split deployments use distinct control/egress infrastructure
  devices and addresses.
- **Backup orchestration, freeze, and manifest:** backup is orchestrated by the host-side
  `meshctl backup` helper running as root/operator (or a dedicated backup service account
  with documented access), not by the in-process control API; the API keeps no Headscale
  DB/private TLS/out-of-scope volume access. The helper has explicit local-volume access
  on the control node and egress node; split profiles produce a composite backup under a
  shared `backup_id`. The helper freezes via the loopback ops endpoint
  `POST /ops/v1/maintenance/freeze` on `127.0.0.1:8003` (root/host-authorized), setting
  `freeze_id` and renewable `expires_at` (default 10 min); the helper authenticates with
  the bearer `ops.token` read from the read-only immutable secrets root
  `secrets.dir/ops.token` (`0400`, owned `10001:10001`), never from the writable
  auth-secrets/verifier store. While frozen mutations return
  `503 maintenance_in_progress` (the sole maintenance error code; `maintenance_freeze`
  remains only the internal DB setting name), SSE pauses, background writers/collector
  pause, and the
  writer drains; the response reports `inventory_rev`, per-subject high-water snapshot,
  and freeze expiry. The helper then checkpoints/SQLite-backs up `control.db`, quiesces
  Headscale (brief stop + SQLite backup API/copy, no concurrent registration), snapshots
  secrets/auth-secrets/immutable roots, and snapshots egress TLS on the egress node, then
  calls `POST /ops/v1/maintenance/thaw` and restarts Headscale. Freeze auto-expires at
  `expires_at` or on control restart; helper retries/aborts idempotently and stale freezes
  are cleared with audit. Artifacts are encrypted first and the ciphertext is hashed; the
  detached manifest includes `backup_id`, `created_at`, `format_version`,
  `schema_version`, `inventory_rev`, per-subject high-water map, Headscale snapshot
  metadata, logical input hashes as needed, and for each encrypted artifact its name,
  byte size, and ciphertext SHA-256. The manifest is signed by the dedicated backup
  signing key held host-side at `/etc/ownmesh/backup-signing-<kid>.key` (`0400`, root or
  backup UID), never in the control API process; host verification checks signature and
  ciphertext hash/size without decryption. Restore enters quarantine per `10` and `04`.
- **Service identity, secret ownership, egress TLS renewal, and audit archives:** the
  service identity/mount matrix in `10` §1/§3 is normative: `control-plane` UID/GID
  `10001:10001` (rw control-data, auth-secrets verifier/TOTP only, socket dir; read-only
  immutable roots it uses; no Caddy/Headscale/egress TLS keys); `caddy`
  `20001:20001` with its own read-only `secrets/caddy/acme-dns.env` and no admin API;
  `headscale` `20002:20002`; `egress-proxy` `10002:10002` (HY2 and GOST SOCKS5 only; reads
  only its config and HY2 TLS cert/key; no control-plane/API/metrics tokens or control
  credentials); `egress-ctl` `10003:10003` (auth adapter, traffic/metrics/health/TLS
  manager, registration/pin staging, TLS renewal; owns service/metrics tokens, writable
  runtime/state, and `egress-tls` directory `0750` `10003:ownmesh-egress`, group includes
  proxy UID `10002`, `hy2/` cert+key group-readable by the proxy with key `0440`; owns
  `/run/ownmesh/egress` (creates `auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock`)
  and traverses
  `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`) to connect `control.sock`
  root/`10003`, `metrics/` readable only by `egress-ctl` with key `0400`);
  `overlay-client` `20003:20003`; backup helper host root/operator (or dedicated backup
  UID); `app.sock` directory `0750` owner `10001:ownmesh-http`, socket `0660`; blanket
  "all secrets owned 10001" statements are removed. Immutable roots never change; egress
  renewal is managed by `egress-ctl`: generate a new key+cert, stage the new HY2/metrics
  SPKI pins via `POST /internal/v1/egress/tls` with the authenticated service token,
  wait for pin set/subscription propagation (≥ refresh interval or operator
  confirmation), atomically replace cert/key (temp+fsync+atomic rename) and signal proxy
  reload over UDS, then retire the old pin; on any failure keep the old pair active.
  The audit archive signing key is control-plane read-only
  `signing/audit-archive-<kid>.key` with purpose `audit_archive`; backup signing and audit
  archive signing remain distinct from all other purposes.
- **Host-owned transfer subsystem (no client temp paths):** the host agent exposes the
  allowlisted `ownmesh-transfer` subsystem alongside `sftp` and `ownmesh-rfb` with
  binary/framed RPC `begin`/`resume`/`write`/`commit`/`abort`/`status`. Clients never send
  `.ownmesh-part-*` or `.ownmesh-trash*` paths. `begin` binds to the authenticated SSH
  principal, current files grant, target root, destination (exists/no-overwrite), and
  source metadata; the host allocates an opaque 128-bit `transfer_id` and random
  `.ownmesh-part-<uuid>` temp basename in the destination directory (`0600`/exclusive)
  and persists a minimal protected-state record (transfer_id, principal/device id,
  account, target-root hash, destination protected as appropriate, temp basename, source
  size/mtime, expiry, state) with expiry/cleanup by policy. `resume` is accepted only from
  the same authenticated principal/device binding and same destination/root and returns
  the server-observed committed byte count/prefix-digest capability; other principals or
  temp ids fail closed without oracle. `write` streams bounded chunks; `commit` makes the
  host close, read back/verify SHA-256 host-side, and atomically no-replace rename to the
  user-visible destination; `abort` removes the temp; `status` returns progress/prefix
  digest. Host readback bandwidth is recorded; client payload rate limiting remains
  client policy. Raw SFTP and fixed `file-op` reject hidden/temp/internal names and cannot
  read, rename, or delete another transfer's temp/trash metadata (fixed `file-op` retains
  user-visible mkdir/rename/move/copy/trash/restore). Downloads use client-local temp
  files in the user-selected root with the encrypted locator registry; the remote side
  reads only regular files. Client journals store encrypted host `transfer_id`/resume
  capabilities and locators; host transfer expiry/mismatch causes a restart prompt and
  cross-principal/malicious access fails closed. Tests cover real upload/readback/resume/
  commit/abort, malicious cross-principal/temp access, expiry/cleanup, and client crash/
  resume (`03` §7, `08` §9.3, `12`).
- **Signatures and binding rules:** target certificates bind immutable `target_id`,
  addresses, transport, and SSH host fingerprint; inventory binds `subject_device_id`,
  content revision, issuance sequence, and content digest; host policy binds `target_id`,
  nonce, and `policy_revision`; tickets bind immutable `source_id`, `target_id`,
  challenge, and expiry. Unsigned display names, presentation fields, and compiled peer
  lists never authorize. Source eligibility is any active device with
  `kind ∈ {client,target}`; target eligibility requires an active `targets` row and
  `kind ∈ {client,target}`; `infrastructure` and `proxy_only` are never sources or
  targets. Security decisions (launching remote/files, exposing host access) use only
  verified documents.
- **Restore quarantine and high-water marks:** restore never silently resumes. A restored
  instance enters quarantine (egress auth denied, host-policy leases empty, admin UI shows
  a restore notice) until the operator runs `meshctl restore --quarantine`, which rotates
  target-authority, host-policy, and password-ticket keys, rotates the instance master,
  revokes sessions and pending challenges, reconciles Headscale nodes against the active
  list, erases all restored issued bundle blobs (new master epoch), and forces
  re-enrollment/re-authorization of every device and host with new bundles; clients and
  hosts fail closed on unknown keys, unauthorized reverse key-status transitions,
  equivocation, lower `revision`/`sequence`, or witness-signature attempts, and catch up
  on unseen successors only from a verified payload under pre-existing eligible trust.
  No restoration mode preserves client/host high-water marks without re-authorization.

## Consequences

- `contracts/bootstrap`, `contracts/protocol`, and OpenAPI tests must stay synchronized;
  any field change requires golden-vector updates and a version bump where the prefix
  changes. All client/host implementations import the same vectors and field definitions
  from `02`/`04`; no document redefines a different envelope, digest, or key-object shape.
- `/devices` remains a display/read model; clients must fetch `/api/v1/inventory` (and
  revalidate on SSE `invalidate` for `inventory_rev` changes / refresh interval) before
  acting on grants, and verify it under the pre-existing status-bearing trust state with
  witness signatures ignored, authenticated catch-up for unseen successors from a
  pre-existing eligible signer, and forward-only transitions/tombstones enforced for
  seen kids.
- Offline use is allowed only while cached signed inventory is unexpired; after expiry new
  remote/file launches fail closed. Rotation continuity works through mandatory
  dual/multi-signing by all active and retiring keys during overlap, authenticated
  catch-up of unseen successors from a pre-existing eligible signer, and `verify_only`
  key retention within the support windows; bundles after those windows require
  re-enrollment, and restored instances require quarantine reconciliation.
- Host agents, clients, and profile consumers share the phase-specific profile and
  `egress_available` rules, monotonic lease deadline, transfer subsystem boundary, and
  service-ownership matrix; inconsistent local implementations are contract failures.
  Host agents persist authenticated host-policy/password-ticket pins in their protected
  local state file, never fall back to stale installation pins after a restart, and keep
  grants/leases memory-only; egress runs as `egress-proxy`/`egress-ctl` with the narrow
  destination firewall, Caddy serves only h1/h2 without UDP 443, HY2 owns public
  `443/udp`, and SOCKS/traffic/metrics listeners stay overlay-only.
- Contract and client tests cover locator canonicalization/512-byte bound/ordered `s`/`b`/`f`/
  duplicate-unknown rejection, single Q/H QR capacity without bundle/token/membership key,
  full signed-bundle fingerprint including `signature`, 8 KiB paste/file/response limits,
  explicit confirmation before fetch/storage, uniform 404/no-store/log redaction of the
  public lookup, non-consumption, destructive re-bootstrap state preservation, and issued
  bundle persistence across API restart/authority rotation with identical bytes/
  fingerprint, master-key rotation erasure, terminal erasure returning uniform 404,
  tamper fail-closed, the real Caddy route, and the 8 KiB bound; plus missed-announcement
  catch-up and resurrection/witness rejection vectors; host pin persistence across
  restart/upgrade, missing/corrupt state fail-closed, witness/malformed/duplicate-kid
  rejection, fresh lease with no stale grants, and `GetTickCount64` suspend-past-expiry
  with resume-close fallback; egress-proxy/egress-ctl identity/listener/firewall
  assertions and Caddy h1/h2 with no UDP 443.
