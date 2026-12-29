# GPT-6-Astra xhigh Round 1 · Canonical resolutions (G1-01 – G1-24)

Status: Authoritative decisions applied before round 2 · 2026-12

This file resolves every finding in `gpt-6-astra-xhigh-round-1.md`. Where earlier
documents conflict, these decisions and the owning documents updated from them prevail.

## Architecture-level changes introduced by these resolutions

- **Host agent replaces system OpenSSH + forced-command gate.** Both Windows and Linux
  managed hosts run the shared Go **`services/host-agent`** (previous Windows Exchange and
  Linux host scripts merge into one codebase with platform adapters). The host agent is an
  in-process SSH server (`x/crypto/ssh`) listening on the host's Headscale-assigned overlay
  address `:22380` (overlay firewall/ACL only). It supports only allowlisted channels:
  SFTP session subsystem `sftp` (path-confined), RFB relay subsystem `ownmesh-rfb`, and
  fixed `file-op`/clipboard/password-rotation exec requests. Generic `direct-tcpip`,
  `shell`, arbitrary exec, agent/X11 forwarding, and remote/Unix forwarding are not
  implemented. Every channel is owned by the authenticated SSH principal and tracked by
  the agent. Raw VNC (UltraVNC/X0tigervnc) remains loopback-only and reachable only by the
  host-agent service identity (Unix socket or loopback TCP restricted to the agent
  UID/group; host firewall blocks 5900 from overlay/LAN). No client can reach raw VNC.
- **Host-side RFB policy guard.** `ownmesh-rfb` is terminated inside the host agent. It
  parses RFB 3.8 post-authentication client messages and enforces the current signed
  policy for that principal: view-only grants reject/close on any KeyEvent, PointerEvent,
  or ClientCutText; control grants allow input; ClientCutText and ServerCutText (clipboard)
  are enabled only when `remote=control && clipboard=true`; unsupported/invalid messages
  close the relay with a policy-violation audit. VncAuth is forwarded end-to-end to the
  local VNC server; the agent never exposes a direct socket to clients. RFB relay policy,
  channel ownership, and session lifecycle are bound to the verified policy lease below.
- **Policy lease replaces authorized_keys expiry.** Host agents no longer write
  `authorized_keys`. They poll `GET https://internal.<domain>/internal/v1/host-policy?nonce=`
  every 15 s (max 30 s). Each verified response carries `policy_revision` (grants) and
  `expires_at` (120 s default, max 300 s); that expiry is the **authorization lease** for
  both new authentications and all active channels/relays. Agents refresh the lease on every
  verified response without rewriting anything or pretending grants changed. If fetching
  or verification fails, the last valid signed lease remains authoritative only until its
  `expires_at`; at expiry all OwnMesh SSH sessions/channels/relays close (fail closed) and
  new authentications are denied. A target that is disabled/revoked receives a signed
  empty-grant policy while Target-auth remains possible for disabled/revoked-just-now
  targets during a bounded drain window (see G1-04); otherwise the lease simply expires.
  `policy_revision` changes trigger immediate channel-grant checks; lease renewal does not.
- **Compose host-network + Unix-socket matrix.** Server-side containers (Caddy, Headscale,
  control-plane, egress, overlay sidecar) run with `network_mode: host` on Linux (all
  profiles). Caddy owns public `:80/:443` and vhost routing. Control-plane has **no
  Caddy-facing TCP port**: Caddy proxies vhosts to Unix socket
  `/run/ownmesh/control/app.sock` (shared dir `0750` owned `10001:ownmesh-http`; Caddy runs
  as UID/GID in that group). Host header and `X-Forwarded-For/Proto` from this socket are
  trusted only from Caddy; all other callers cannot reach it. Control-plane additionally
  listens on `127.0.0.1:8002` for egress auth (bearer service token only, ignores forwarded
  headers, loopback-only) and `127.0.0.1:8003` for ops (`/healthz`, `/readyz`, `/metrics`;
  loopback only, never routed by Caddy). Headscale binds loopback `127.0.0.1:8080` and
  `127.0.0.1:50443`, and STUN `3478/udp`; Caddy `hs.<domain>` proxies only the pinned
  Headscale HTTP/control/DERP relay routes and the exact gRPC service path(s) required by
  Tailscale clients (`/headscale.v1.HeadscaleService/*` h2c to 127.0.0.1:50443); Headscale
  metrics/admin/debug endpoints are never exposed publicly. Egress listens on the host's
  actual overlay address: HY2 `:443/udp` public; SOCKS `:21080/tcp`, `:21100-21199/udp`,
  and HTTPS metrics/health `:9100/tcp` on the overlay address with its P-256 certificate
  (control verifies the pinned SPKI delivered during egress join; token
  `egress.metrics_token`). Caddy admin API binds `127.0.0.1:2019`. No bridge-network
  cross-service assumptions remain.
- **Headscale-authoritative addressing + two-phase profile.** OwnMesh no longer
  preallocates overlay addresses or refuses activation on mismatch. Headscale (pinned
  version, sequential allocation from configured prefixes) assigns node IPv4/IPv6; the
  control plane adopts the exact addresses from Headscale after node registration, verifies
  they are inside configured prefixes and unique, quarantines conflicts, and stores them.
  `overlay.control_address`/`egress_address` and device `address_index` are removed from
  operator config/DB; infrastructure addresses are discovered after each node joins and
  used to render DNS rules/endpoints/templates. Subscription rendering is two-phase:
  * **join profile** (`phase=join`): minimal sing-box config with `tailscale` endpoint
    (`control_url = bundle.headscale_url = https://hs.<domain>`, one-time `auth_key`,
    persistent `state_directory`) and a route-less bootstrap TUN inbound with link-only
    addresses; it registers the node with Headscale and brings up the overlay client. Native
    hosts use `tailscale.system_interface=true`.
  * **final profile** (`phase=final`): rendered once the device is active (Headscale node
    observed with adopted addresses); uses the assigned overlay address(es) in TUN/interface
    configuration and the full overlay/egress routes/TLS pins; same persistent Tailscale
    state directory, no new node identity. Clients fetch the join profile over the public
    physical-network portal (protected socket), start VPN, poll the subscription endpoint
    with backoff until phase=final (≤60 s), validate and atomically switch to the final
    profile, then log in to the overlay-only admin origin. Proxy-only devices get a final
    subscription in one phase. Existing nodes on reconnect fetch final profile directly.
- **Hostnames:** distinct origins are frozen: `headscale_url = https://hs.<domain>` (public,
  Tailscale control/DERP/gRPC), `origin = https://admin.<domain>` (overlay-only admin),
  `portal_origin = https://mesh.<domain>` (public subscription/usage/well-known),
  `internal_origin = https://internal.<domain>` (overlay-only host policy/egress auth for
  split). Profile validation checks the Tailscale `control_url` against `headscale_url`,
  never against `origin`.
- **Control DB durability and quarantined restore.** `control.db` uses
  `journal_mode=WAL` and `synchronous=FULL`; security mutations and the signed-inventory
  document/counter update commit durably before any response, SSE event, signature release,
  or outbox side effect. Backups are coordinated under a maintenance freeze (pause new
  writes, checkpoint control DB, SQLite-backup Headscale DB, snapshot keys/secrets/outbox,
  record `inventory_rev`, per-subject high-water map, backup id/time) and encrypted with age
  + detached signed manifest. **Restore never silently resumes**: restored instances enter
  **quarantine** (egress auth denied, host-policy leases empty until explicitly approved,
  admin UI shows restore notice) and the operator must run
  `meshctl restore --quarantine` reconciliation: rotate target-authority, host-policy and
  password-ticket keys, force re-enrollment/re-authorization of every device/host (new
  bundles; clients/hosts fail closed on unknown keys), reconcile Headscale nodes against
  the intended active list (delete nodes not explicitly confirmed), rotate instance master
  (new egress epochs), revoke sessions/pending challenges, and only then lift quarantine.
  There is no restoration mode that preserves client/host high-water marks without
  re-authorization. Documented in 02/04/10.
- **Fresh authorization and step-up.** `Fresh` means a password+TOTP-minted session with
  `fresh_until > now` (default 300 s, config 60–900 s). Trusted-device-only sessions are
  never Fresh. Add `POST /api/v1/session/step-up` (body password + optional TOTP; rate
  limited like login; requires existing session; preserves session id/cookie; extends
  `fresh_until` on success). Sensitive endpoints/actions require Fresh as listed below; on
  failure return `403 fresh_login_required`; UI opens a step-up dialog preserving drafts
  and retries once after success.
- **Host policy dual-signed key rotation.** Host policy responses use
  `{payload, signatures:[{kid,signature},...]}`. During host-policy/password-ticket key
  overlap, responses are signed by **both** the active key and the previous overlap key (at
  least one active signature required); a host verifies with any currently pinned key,
  extracts the signed key-announcement arrays, and updates pins. Thus an offline host
  returning during the 7-day overlap can verify with the old key and learn the new one.
  After overlap only the active key signs; hosts offline past the overlap require a new
  bundle/re-enrollment. Inventory envelopes follow the same multi-signature rule during
  target-authority overlap (old+new signatures) so offline clients within the 30-day
  overlap can verify and learn the new authority key. Before retiring an old authority key
  from signing, all active target certificates are reissued under the new authority; retired
  authority keys remain in clients' verify-only trust set until every certificate they signed
  expires (max certificate validity 180 days); clients retain them for verification but not
  for new inventory trust. Bundles are needed only for initial enrollment, re-enrollment,
  recovery, or after the rotation support window.
- **Target certificate ordering fields.** Certificate document becomes
  `{v:1, target_id, addresses, transport, ssh_host_fingerprint, not_before, not_after,
  revision:<positive integer ≤ 2^53-1>, certificate_id:"<32 lowercase hex>"}`. `certificate_id`
  is a random 128-bit identifier encoded as fixed hex (never a JSON number); `revision` is
  per-target monotonic (incremented on each issuance/reissuance). Clients accept a
  certificate only if `revision` is strictly higher than the last accepted for that target
  (or same document replay); never compare random IDs or numbers >2^53. Display names are
  not signed.
- **Dual-role devices.** `kind ∈ {client, target, infrastructure, proxy_only}` remains, but
  source eligibility is any active device with `kind ∈ {client, target}`; target eligibility
  requires an active `targets` row and `kind ∈ {client, target}`. `infrastructure` and
  `proxy_only` are never sources or targets. `enroll-target`/`rotate-host-key` are allowed
  for active `client` or `target` devices. A desktop may therefore be both source and
  managed host; bundle for a managed computer uses `kind:"target"` (includes host key
  objects) and remains source-eligible after activation. Migration maps transport-bearing
  desktops to `kind:"target"` (or enrolls a `targets` row on a `client`) without losing
  source eligibility. Tests cover two bidirectional Windows/Linux desktops.
- **Bundle lifecycle.** `bootstrap_bundles(bootstrap_id PK, device_id, purpose
  CHECK('enroll','reauth'), issued_at, expires_at, consumed_at, consumed_request_id,
  payload_hash, status)`; bundle includes `purpose` (`enroll` with one-time `membership_key`
  for overlay nodes or `proxy_only`; `reauth` without membership_key for token replacement
  on already-enrolled devices). `GET /sub/{token}` for a pending device requires
  `X-OwnMesh-Bootstrap: <bootstrap_id>` and atomically transitions the bundle from issued to
  consumed while returning the join profile; a second use of the same bundle id returns
  `409 bootstrap_consumed`; after consumption, profile phase refresh is authorized by the
  durable token alone. Expired/unused bundles fail validation; operator can issue a new
  bundle via `rotate-token` (old token revoked, returns `reauth` bundle) or `enroll`
  (only while device still pending). `rotate-credential` returns metadata only
  (`{credential_epoch, subscription_rev}`), never a bundle/token; devices refresh profile
  with existing token. `disable` keeps the Headscale node, tokens and keys, returns 404 on
  `/sub` while disabled, revokes sessions and denies egress/hosts; `enable` restores if the
  Headscale node/addresses are still valid; clients must obtain a `reauth` bundle because
  they stopped polling on 404. If the node was removed/expired, `enable` returns
  `409 device_state_invalid` and re-enrollment is required.
- **Mutable verifier store.** Immutable roots (`master.key`, signing keys, egress TLS keys)
  are read-only mounts. `admin.verifier` and `admin.totp` live in a writable secrets volume
  `/var/lib/ownmesh/secrets/` (owner `10001:10001`, files `0400`, dir `0700`). First-login
  scrypt→Argon2id upgrade writes temp + fsync + atomic rename and records verifier digest;
  if write fails login fails closed with 503 `verifier_upgrade_failed`; startup reconciles
  digest changes and bumps `verifier_rev`, revoking password-minted sessions. Host `meshctl`
  password/TOTP commands use the same atomic path.
- **Desktop in-process SSH.** Desktop uses Rust `russh` with a `Signer` trait backed by OS
  vault/CNG non-exportable P-256 keys (Windows CNG handle; Linux Secret Service key loaded
  only into zeroized memory); no system OpenSSH dependency, no temporary key files. Host
  agent accepts these P-256 keys directly.
- **RFB WebSocket bridge/CSP.** Rust serves a loopback-only WebSocket RFB bridge for noVNC on
  an ephemeral `127.0.0.1:<port>` with single-use 256-bit token (30 s redemption, URL query
  accepted by noVNC, redacted from logs), strict `Host` and `Origin` validation against the
  Tauri app origins, single client, immediate close on disconnect/policy change. CSP
  `connect-src` allows `'self' ipc: http://ipc.localhost ws://127.0.0.1:*` only (no other
  network origins); VncAuth stays in Rust; tests run production CSP in release Tauri
  WebViews on both OSes.
- **Journal locator lifecycle.** Journal schema adds encrypted locator fields:
  `local_root_id`, `local_rel_path_enc`, `remote_root_id`, `remote_rel_path_enc`, plus
  `binding_hash`, `source_mtime_ns`, `source_size`, `chunk_ranges`, `prefix_sha256`,
  `temp_name`. Paths are encrypted with an app-local AEAD key held in OS vault/Keystore;
  root registries store desktop folder paths / Android persistable SAF tree URIs /
  HarmonyOS picker grants keyed by opaque root id. On restart, resume resolves root +
  decrypts paths, verifies file size/mtime/prefix hash and binding hash; if a root/URI grant
  is missing or expired, journal state becomes `needs_reselect`, and UI asks the user to
  re-select the folder/file; resume proceeds only if the recomputed binding hash and prefix
  digest match, otherwise restart from zero. Orphan cleanup scans only engine-generated
  temp files in directories referenced by journals (never arbitrary recursive scans); if
  the locator is unavailable, the journal/orphan is marked for later cleanup and shown to
  the user. No plaintext paths/filenames are stored in journals.
- **File descriptor ABI.** The shared Go engine **borrows** every supplied fd for the call
  duration and duplicates it internally (`dup`/`F_DUPFD_CLOEXEC`); the caller always owns
  and closes its fd on success and failure. Android's JNI shim detaches a
  `ParcelFileDescriptor` fd, passes it to the engine (which duplicates), and closes the
  detached original in a `finally` block; engine-side failures/cancellations never close
  caller fds. Tests cover error, cancel, fd reuse, and repeated operations at the JNI
  boundary.
- **Traffic bucket coverage.** `traffic_samples` adds `covered_ms INTEGER NOT NULL`; each
  valid delta adds `elapsed_ms` to its width buckets. A bucket's expected duration is
  `width*1000`; a point is returned only when `covered_ms >= min_bucket_coverage *
  expected_ms` (config `traffic.min_bucket_coverage`, default 0.90, range 0.50–1.00);
  otherwise the point is `null` (gap). Bucket rate = sum(bytes) / (covered_ms/1000); totals
  remain exact observed bytes. Tests cover missing intervals inside a minute/hour, one
  failed source, restart, and querying after raw retention pruning.
- **Continuous Updates and quality pacing.** 1.x does not negotiate or enable RFB
  Continuous Updates; the server-message path may parse it for safety but clients only use
  incremental `FramebufferUpdateRequest` pacing. Smooth/Balanced/Low bandwidth caps (60/30/15
  requested updates/s) therefore apply to all supported VNC servers; achieved FPS may be
  lower and is labeled as requested cadence, not guaranteed. Post-1.0 continuous-mode flow
  control is an explicit follow-up.
- **Governance and mandatory evidence.** Initial open-source launch has one human maintainer
  (founder) and may use agents/contributors; significant decisions require the maintainer +
  7-day lazy consensus while <3 maintainers, and 2 approvals once ≥3 maintainers exist.
  Release signing is performed by the maintainer offline with a hardware token; two-person
  custody is required once a second maintainer is appointed (do not claim dual control at
  launch). All must-have acceptance evidence (real pinned Headscale + Compose profiles,
  managed-host Windows/Linux integration, mobile builds where 1.0 must) is mandatory; a
  missing runner/environment is **BLOCKED evidence**, not a pass or waiver. HarmonyOS HAP
  build is a mandatory tag gate (self-hosted Windows runner/build machine); PR checks remain
  static. No parallel client implementation starts before the M0.5 vertical slice passes.
- **Performance ledger.** 11 is the single ledger. `/sub` cached response: server target
  p95 ≤30 ms, CI gate p95 ≤50 ms, cache miss p95 ≤250 ms. 09 duplicates no numeric budgets;
  it references 11. Soak: nightly job ≤180 min covers short soak/compose/perf, weekly job
  runs 24 h soak; one 24 h soak + benchmark ledger is required before 1.0 stable (not
  deferred).
- **Plural catalog parity.** Catalog parity is at the logical message key + placeholder
  level, allowing locale-valid plural forms (English `_one/_other`, Chinese `_other`;
  Android plurals/HarmonyOS plural resources as appropriate). CI normalizes plural suffixes,
  compares logical keys/placeholders, and tests zero/one/many fixtures in EN/zh-CN.

## Finding-by-finding resolutions

| ID | Resolution summary | Owning docs |
|---|---|---|
| G1-01 | Per-subject immutable signed inventory: signed doc carries `revision` (content revision) and `sequence` (per-subject issuance counter, new on every issuance/expiry refresh); `inventory_documents` keyed per subject `(subject_device_id, sequence)` with `revision`, ETag `"rev-<revision>-seq-<sequence>"`. Cached doc reused while unexpired and `revision == inventory_rev`; issuance for A never invalidates B and emits no global invalidate. `inventory_rev` increments only on content changes (targets/grants/certs/revocations/availability/key sets) and triggers SSE invalidate. Client persists per-subject highest `sequence`, `revision`, content digest; rejects lower sequence/revision, equal sequence+different bytes, or equal revision with different signed content; accepts higher sequence with same revision only when content digest matches, and updates sessions only when relevant grant/target/key content changes. | 02, 03, 04, 08, 09, 11, ADR-0011 |
| G1-02/03/04 | Host agent (shared Go, both OS) terminates SSH and RFB; allowlisted channels only; RFB guard enforces view/control/clipboard per authenticated principal & policy; policy lease from signed host-policy expires ≤300 s and closes all channels/relays; no authorized_keys, no direct-tcpip/forwarding/shell; raw VNC loopback reachable only by host agent; disable/revoke gives signed empty policy while reachable or closes by lease expiry. | 03, 04, 08, 10, 14, 15 |
| G1-05 | Distinct origins: public `headscale_url=https://hs.<domain>` vs overlay-only `origin=https://admin.<domain>` vs public portal; bundle adds conditional `headscale_url`; profile control_url validates against headscale_url. Non-circular bootstrap: local prep/keys/schema/seed → start Caddy+Headscale (public hs/caddy) → control node joins overlay via host/headscale client, address adopted → control plane starts/renders actual addresses/DNS/templates → first bundle → egress joins. Client onboarding: join profile from public portal over protected physical socket → start VPN/register → final profile → overlay admin login. | 02, 03, 04, 09, 10, 13, 14, ADR-0011 |
| G1-06 | Headscale authoritative IPAM; OwnMesh adopts/validates addresses after registration; conflicts quarantined; no preallocation/address_index/fixed control/egress addresses; infrastructure addresses discovered after join and used to render configs/templates; two-phase join/final profile handles unknown address before registration. | 01, 02, 03, 04, 09, 10, 11, 13, 14 |
| G1-07 | Host-network Compose + Unix-socket control matrix; public Caddy vhosts, exact Headscale routes/gRPC allowlist; internal listener via app.sock only; egress-auth loopback 8002 bearer-only; ops loopback 8003; egress metrics HTTPS on actual overlay IP with pinned SPKI; no bridge assumptions; listener/config keys updated (`server.socket_path`, `server.egress_auth_bind`, `server.ops_bind`; remove bind/behind_proxy/trusted_proxies config rows). | 01, 02, 10, 12, 13, ADR-0004 |
| G1-08 | `synchronous=FULL`; durable commit before ack/signing/outbox/SSE; coordinated backup under maintenance freeze capturing control DB+Headscale DB+keys+counters; restore enters quarantine + rotates trust keys + forces re-enrollment/re-auth + reconciles Headscale nodes; never silently resumes; tests for power-loss and pre-revocation restore. | 02, 04, 10, 12, 13, 14, ADR-0010 |
| G1-09 | Fresh = password+TOTP session freshness; add step-up endpoint; operation-level auth table: Fresh required for device create/enroll/disable/enable/revoke/rotate-token/enroll-target/rotate-host-key, access rule writes, trusted-key register/revoke, and any signing/key-management API; ordinary Write for recheck/rename/preferences/session revoke; step-up UX preserves drafts; negative tests. | 02, 04, 07, 08, 12, 14 |
| G1-10 | Target certificate `revision` monotonic safe integer + `certificate_id` 32 hex; update payload, vectors, clients; tests with IDs and renewal ordering. | 02, 04, 09, 12 |
| G1-11 | Dual-signed host-policy and inventory envelopes during overlap; certificate reissue under new authority before retiring old; verify-only retention of retired authority keys until signed certs expire (180 d); offline support windows; 10 runbook removes bundle re-import mandate. | 02, 04, 09, 10, 13, 14, ADR-0011 |
| G1-12 | Source eligibility `kind ∈ {client,target}`; target eligibility active targets row + kind in {client,target}; enroll-target allowed for active client/target; dual-role migration/tests; UI pickers reflect both. | 00, 02, 04, 07, 08, 13, 14 |
| G1-13 | `bootstrap_bundles` lifecycle/purpose; pending first profile requires bootstrap header consumed atomically; 409 replay; reauth bundle; rotate-credential metadata only; disable/enable semantics & 404 effects; tests. | 02, 03, 04, 09, 10, 12, 14 |
| G1-14 | Writable auth secrets volume for verifier/TOTP; immutable roots remain read-only; atomic rehash with digest reconciliation and fail-closed write errors; tests as UID 10001 with read-only root. | 02, 04, 10, 12 |
| G1-15 | Desktop in-process russh + Signer trait via OS vault/CNG; no system OpenSSH/temp key files; host agent accepts P-256 keys; end-to-end tests. | 00, 04, 08, 10, 14 |
| G1-16 | Loopback WebSocket RFB bridge spec, single-use token, Host/Origin checks, CSP allow `ws://127.0.0.1:*` only, cleanup/tests in release WebViews. | 04, 08, ADR-0009, 12 |
| G1-17 | Journal schema with encrypted locators/root IDs; root registries; needs_reselect flow; bounded orphan cleanup; tests. | 03, 07, 08, 09, 12 |
| G1-18 | Engine borrows + duplicates fd; caller owns/closes on all paths; Android JNI shim closes detached fd in finally; tests. | 03, 09, 12 |
| G1-19 | `covered_ms` + `min_bucket_coverage` (0.90 default); partial buckets return null; totals observed bytes; schema/query/tests. | 02, 03, 12 |
| G1-20 | Persistent WFP objects in transaction; dynamic session only for recovery; nft reply only via ct direction reply; rescue endpoint only via signed grant; TCP teardown / ct mark drop on recovery expiry; tests. | 15, 04, 14 |
| G1-21 | Launch governance: one founder maintainer + lazy consensus; dual custody when 2nd maintainer exists; mandatory evidence, blocked ≠ pass; M0.5 vertical slice gate before parallel clients; HarmonyOS build tag gate mandatory; classify parity vs polish. | 13, 14, 12, ADR-0010 |
| G1-22 | 11 single ledger (`/sub` gate 50 ms/target 30 ms); 09 references 11; soak jobs split (nightly 180 min short + weekly 24 h), 24 h soak required pre-1.0. | 02, 09, 11, 12, 13, 14 |
| G1-23 | 1.x disables Continuous Updates; quality presets use incremental request pacing; requested vs achieved cadence documented and tested. | 03, 09, 06, 07, 12 |
| G1-24 | Logical-key/placeholder plural parity; locale-valid plural resources; zero/one/many EN/ZH fixtures. | 08, 12, 13 |

## Mandatory exit evidence for round 2 / pre-implementation vertical slice

1. Empty-host bootstrap reaches public Headscale, adopts addresses, and admits first client
   to overlay-only admin in both profiles.
2. Two clients polling inventory across >2 TTLs and unrelated/relevant policy changes show
   bounded per-subject issuance, stable 304s, and no unrelated disconnects.
3. Malicious raw RFB/SSH client from an authorized overlay identity cannot turn view into
   control, use denied clipboard, open generic forwarding/shell, reach raw VNC, or keep a
   channel past lease expiry.
4. Restore of a pre-revocation backup enters quarantine, fails closed for existing
   clients/hosts, requires re-authorization, and cannot revive revoked access; power-loss
   test preserves acknowledged security changes.
5. Fresh-password gate rejects trusted-key/stale sessions for every sensitive action;
   step-up succeeds and preserves drafts; rotation preserves verification for offline
   supported clients and unexpired target certificates.
6. Launch maintainers/custodians and required platform evidence are named; missing evidence
   is BLOCKED; HarmonyOS tag build, Android build, Windows/Linux host integration, and
   Headscale/Compose vertical slice are explicit gates.

## Resolution map

| ID | Status | Primary evidence after revision |
|---|---|---|
| G1-01 | Resolved | `02 §4.6` (per-subject revision+sequence, `{payload,signatures}`, ETag `rev-<r>-seq-<s>`, no cross-subject invalidation, digest/relevant-diff rules); `04 §4.4/§5.2`; `08 §9.2`; `09 §2/§4`; `11` inventory budget; `14 M1`; ADR-0011 |
| G1-02 | Resolved | `03 §6` (host RFB guard enforcing view/control/clipboard at the host agent); `04 §4.7/§7.5`; `08 §9.3/§10`; `14 M0.5/M2`; `12` host-agent adversarial tests |
| G1-03 | Resolved | `01` container/flow model (`services/host-agent` in-process SSH; allowlisted channels only; no shell/forwarding/direct-tcpip); `03 §2.1/§6/§7`; `04 §7.5`; `08 §10`; ADR-0004 |
| G1-04 | Resolved | `03`/`04` policy lease (15 s poll, 120 s/300 s TTL; lease expiry closes all OwnMesh channels; empty-grant drain policy); no `authorized_keys`; `14` service health acceptance |
| G1-05 | Resolved | Four frozen origins (`headscale_url`, `origin`, `portal_origin`, `internal_origin`); non-circular server bootstrap state machine in `10 §2.4`; client join/final onboarding in `01 §4.1`, `03 §3`, `04 §4.3`, `09 §2`; `headscale_url` in bundle schema across `02/04/09/10/13` |
| G1-06 | Resolved | Headscale-authoritative addressing (adopt/validate/quarantine; no preallocation/fixed infra addresses); two-phase join/final profiles (`01/02/03/04/09/10/11/13/14`); infrastructure addresses discovered after join and rendered |
| G1-07 | Resolved | `10 §1/§4` host-network + Unix-socket matrix; `02 §2/§3` listener config (`socket_path`, `egress_auth_bind`, `ops_bind`); Caddy vhost/route table with Headscale gRPC allowlist; egress HTTPS metrics on overlay IP with pinned SPKI; ADR-0004; `12`/`13` listener acceptance |
| G1-08 | Resolved | `02 §5.1/§9` `synchronous=FULL`, durable-before-release, coordinated backup manifest and restore quarantine; `04 §3.4/§6.3`; `10 §5.2` `restore --quarantine` runbook; `12` power-loss/restore tests; `14 M0.5/M2` |
| G1-09 | Resolved | `02 §4.1/§4.2` operation-level Fresh table, step-up endpoint, `403 fresh_login_required`; `04 §5.4` (aligned: step-up from any existing authenticated session sets `fresh_until`; trusted-key-only never Fresh until step-up); `06`, `07 §2.6`, `08 §4.4`, `09 §2.4`; `12`/`14` tests |
| G1-10 | Resolved | Target certificate payload `{revision, certificate_id}` (monotonic safe-integer revision per target + 32-hex random ID) in `02 §4.6/§7.2`, `03 §6`, `04 §3.3/§5.8`, `09 §2.3`, `12` tests |
| G1-11 | Resolved | Dual-signed host-policy and inventory envelopes during overlap; certificate reissue under new authority before retiring old; verify-only authority retention until certificates expire; offline support windows and rotation runbook in `02/04/09/10/13/14`, ADR-0011 |
| G1-12 | Resolved | Dual-role eligibility (`client`/`target` both source-eligible; target requires active `targets` row + kind ∈ client/target; `enroll-target`/`rotate-host-key` on either); `00/02/04/07/08/13/14`, with bidirectional desktop tests |
| G1-13 | Resolved | `bootstrap_bundles` lifecycle, `purpose`, atomic first-profile consumption with `X-OwnMesh-Bootstrap`, 409 replay, reauth bundle, metadata-only `rotate-credential`, disable/enable/revoke semantics across `02/03/04/09/10/12/14` |
| G1-14 | Resolved | Mutable auth secrets volume vs read-only roots; atomic scrypt→Argon2id upgrade, digest reconciliation, 503 fail-closed on write error; `02 §3.3/§6`, `04 §3.4/§6`, `10 §1/§3`, `12` UID-10001 tests |
| G1-15 | Resolved | Desktop in-process `russh` + `Signer` (Windows CNG non-exportable, Linux Secret Service zeroized memory), no system OpenSSH/temp key files; host agent accepts P-256; `08 §9.1–9.3`, `03/04`, `10`, `14` |
| G1-16 | Resolved | Loopback WebSocket RFB bridge for noVNC (ephemeral port, single-use token, Host/Origin validation, single client, immediate close, CSP `ws://127.0.0.1:*` only, release WebView tests); `04 §4.7`, `08 §9.3/§9.4`, ADR-0009, `12` |
| G1-17 | Resolved | Journal schema with AEAD-encrypted locators/root IDs, root grants (desktop root registry, Android persistable SAF tree URI, Harmony picker grants), `needs_reselect` flow, bounded orphan cleanup; `03 §7.3`, `07`, `08 §9.3`, `09`, `12` |
| G1-18 | Resolved | Engine borrows + duplicates caller fds; caller closes own fd on all paths; Android JNI shim closes detached fd in `finally`; `03 §8`, `09`, `12` boundary tests |
| G1-19 | Resolved | `traffic_samples.covered_ms`, `traffic.min_bucket_coverage=0.90`, null for incomplete buckets, observed totals; `02 §3/§5/§6`, `03 §5`, `12` coverage tests |
| G1-20 | Resolved | Persistent WFP objects installed transactionally (dynamic session only for temporary recovery); nftables reply-only via conntrack reply direction; rescue endpoint only via signed grant; recovery expiry closes tracked TCP connections and bounds UDP residue; `15` + `12` + `14 M5` |
| G1-21 | Resolved | Launch governance: one founder maintainer, lazy consensus, single-maintainer offline hardware-token signing at launch, dual custody when second maintainer exists (no false dual-control claims); mandatory evidence = BLOCKED if missing; M0.5 vertical-slice gate before parallel clients; HarmonyOS HAP tag build mandatory; `13`, `14`, ADR-0010, `12` |
| G1-22 | Resolved | 11 is single performance ledger; `/sub` server target 30 ms / CI gate 50 ms / miss 250 ms; 02/09 reference 11; nightly 180-min + weekly 24-h soak jobs with 24-h soak + ledger as 1.0 RC gate; `11/12/13/14` |
| G1-23 | Resolved | 1.x never negotiates/enables Continuous Updates; quality presets pace incremental `FramebufferUpdateRequest` cadence (60/30/15 requested/s, achieved FPS labeled); `03`, `06`, `07`, `08`, `09`, `12` |
| G1-24 | Resolved | Parity at logical message key + placeholder level with locale-valid plural resources and zero/one/many EN/ZH fixtures; `08 §5`, `12`, `13`, ADR-0005 |

### Mandatory exit evidence (for round 2 and the pre-implementation M0.5 slice)

The six acceptance scenarios listed in `gpt-1-decisions.md` under “Mandatory exit
evidence” are adopted verbatim as the M0.5 vertical-slice gate (`14 §1.2/M0.5`) and the
release evidence list (`12 §7`, `13`). Round 2 should verify that these are now
implementable from the specified contracts (not that code exists yet).
