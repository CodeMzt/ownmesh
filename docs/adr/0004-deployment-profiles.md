# ADR-0004 · Single-host Compose default with split-node profile

Status: Accepted (2026-12)

## Context

The legacy deployment needs two servers (control and egress) plus multiple manual
hardening stages, and lacks installers for several required binaries. Most individuals
want one reachable server, while the author's topology separates control and egress.
A host-network + Unix-socket matrix, a single authoritative address allocator, a
non-circular bootstrap order, a Caddy admin-off boundary, and per-service identities are
required for the deployment contract to be executable.

## Decision

- Ship the same container images (`control-plane`, the `egress` image run as **`egress-proxy`**
  and **`egress-ctl`**, plus pinned Caddy, Headscale, and the config-managed overlay client)
  with two supported Compose profiles:
  - **Single-host (default):** one Linux host runs Caddy, Headscale, control-plane,
    `egress-proxy` and `egress-ctl` (optional), and the config-managed overlay client. The
    server host has **one** overlay identity: the `control` infrastructure device.
    `egress-proxy` binds SOCKS/UDP relay on that adopted overlay address and HY2 on the
    configured public/wildcard UDP address; `egress-ctl` binds metrics/health on the same
    adopted overlay address; neither joins a second overlay identity. All server containers
    use `network_mode: host` on Linux. Only Caddy's public `80/tcp`/`443/tcp` (every server
    explicitly setting `protocols h1 h2`; HTTP/3/QUIC disabled, so Caddy never opens UDP
    443), Hysteria 2 `443/udp` on `egress-proxy` (default `0.0.0.0:443/udp`), and optional
    STUN `3478/udp` are public. One overlay identity is not one listener address: HY2 uses
    the separate public wildcard bind, independent of the adopted overlay address.
  - **Split:** control and egress run on separate nodes with separate infrastructure
    devices and distinct Headscale-adopted addresses; each runs its own config-managed
    overlay client. On the egress node `egress-ctl` authenticates/registers/TLS-manages
    through the overlay-only `internal.<domain>` vhost (single-host uses loopback
    `127.0.0.1:8002`) and serves the control collector at
    `https://<adopted-egress-overlay-address>:9100/traffic` with a pinned P-256 SPKI
    (`/metrics` Prometheus text and `/healthz` liveness share the listener; every request
    requires Bearer `egress.metrics_token` constant-time, `no-store`);
    `egress-proxy` authenticates HY2 clients only through the command helper on
    `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and GOST clients through the gRPC plugin on
    `/run/ownmesh/egress/gost-auth.sock`, binds loopback-only stats APIs
    `127.0.0.1:21090/tcp` (HY2 trafficStats) and `127.0.0.1:21091/tcp` (GOST API/metrics)
    with independent random secrets in proxy-owned `0400` config, and keeps no outbound
    loopback exception for client traffic; optional `proxy-stats.sock` is auxiliary/diagnostic
    only and not the sole stats source.
- **Egress lifecycle and pending startup (`egress.phase ∈ {pending, active, degraded}`
  persisted in the single-row `egress_registration` control table; join-token hashes in
  `egress_join_tokens`):** a clean control node (single-host or split) starts
  with egress **pending** when `features.egress=true`. `egress.metrics_url`, the SPKI pin,
  and the SOCKS endpoint are not required at startup; pending profiles omit the egress
  outbound/SOCKS endpoint and carry `egress_available:false` (overlay-only operation with a
  stable ETag), control health reports egress pending, and no collector polls until active.
  After egress obtains its Headscale-adopted address and TLS key/cert, `egress-ctl`'s
  authenticated registration step (`POST /internal/v1/egress/register`; one-time join token
  plus service token, called only by `egress-ctl` over its narrow allowlist) submits its
  adopted overlay address(es), TLS SPKI pin/certificate, metrics port, and node id;
  `meshctl egress join` starts **both** `egress-proxy` and `egress-ctl` and waits for this
  registration transaction to commit while `egress-proxy` holds no token. Control verifies
  the address belongs to the egress Headscale node and matches the expected transport, then
  atomically stores the single endpoint/pin set, sets `egress.phase=active`, bumps
  `subscription_rev`, invalidates/re-renders profiles, and starts collection. Failure leaves
  the phase pending and retries safely with no invented placeholder URL or address; a
  restart preserves an active phase; runtime failure enters degraded with the last verified
  endpoint retained until recovery, or pending when the endpoint/pin is invalidated.
- **Host-network listener matrix:** Caddy owns public TCP `:80/:443` and the vhosts `mesh`,
  `hs`, `admin`, `internal`; every Caddy server in every profile explicitly configures
  `protocols h1 h2` (HTTP/1.1 and HTTP/2 over TLS only; no HTTP/3/QUIC), so Caddy never
  opens UDP 443. UDP 443 is owned solely by `egress-proxy` HY2 (default `0.0.0.0:443/udp`).
  Caddy runs with **`admin off` in every profile**; there is no `127.0.0.1:2019` listener
  and no configuration API. Configuration changes are applied by `meshctl`/the operator:
  validate the rendered config (`caddy validate`), atomically replace the config file, then
  restart the Caddy service/container; health checks use public/overlay HTTPS vhosts and
  `meshctl status`, never an admin API. `admin` and `internal` are overlay-source-restricted
  and proxy to the control-plane Unix socket `/run/ownmesh/control/app.sock` (shared
  directory mode `0750`, owner `10001:ownmesh-http`, socket `0660`; Caddy runs as UID/GID
  `20001:20001` with supplementary group `ownmesh-http`). The control-plane has **no
  Caddy-facing TCP port**; its only TCP listeners are loopback `127.0.0.1:8002` (egress
  auth, bearer service token only, forwarded headers ignored) and `127.0.0.1:8003` (ops:
  health/readiness/metrics, `POST /ops/v1/maintenance/freeze`,
  `/ops/v1/maintenance/thaw`, `/ops/v1/egress/join-tokens`, bearer `secrets.dir/ops.token`
  `0400`/`10001:10001` in the read-only immutable secrets root, readable by the host
  root/operator helper and never in auth-secrets; loopback only, never routed by Caddy).
  Headscale binds loopback `127.0.0.1:8080` (HTTP API/DERP used by the control adapter) and
  operator-private `127.0.0.1:50443` gRPC (or that gRPC listener is disabled), plus public
  STUN `3478/udp`. Caddy `hs.<domain>` exposes only the allowlist generated for the pinned
  Headscale version covering the Tailscale node-control/Noise/DERP HTTP routes required for
  client join and DERP; it MUST NOT proxy `/headscale.v1.HeadscaleService/*` or any
  management/admin/metrics/debug/swagger/API path, and every other path/method returns 404.
  The control adapter talks to Headscale only over the loopback `127.0.0.1:8080` HTTP API.
  Egress listeners: `egress-proxy` (UID 10002) owns public/wildcard HY2 (`0.0.0.0:443/udp`
  default) and adopted-overlay SOCKS5 `:21080/tcp` plus UDP relay `:21100-21199/udp`;
  `egress-ctl` (UID 10003) owns adopted-overlay HTTPS traffic/metrics/health `:9100/tcp`
  only (`GET /traffic` JSON for the control collector, `GET /metrics` Prometheus text for
  operations, `GET /healthz` liveness; no public inbound). Both services share host runtime
  directory `/run/ownmesh/egress` (`0750` `10003:ownmesh-egress`): `egress-ctl` owns the
  parent directory and provides `auth.sock`, `gost-auth.sock`, and optional `proxy-stats.sock`
  (`0660`), while `egress-proxy` owns the provider-created writable subdirectory
  `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`) and creates/rebinds
  `control.sock` (`0660`) there; `egress-ctl` traverses the group-accessible subdirectory to
  connect. `egress-ctl` accepts only peer UID 10002 on `auth.sock`/`gost-auth.sock` (and
  optional `proxy-stats.sock`, auxiliary/diagnostic only, not the sole stats source) while
  `egress-proxy` accepts only peer UID 10003 on `control.sock` for TLS reload; none are
  client-reachable.
- **Headscale-authoritative addressing and supported prefixes:** the pinned Headscale
  version's sequential allocator assigns node IPv4/IPv6 from the configured prefixes, and
  the rendered Headscale config template uses exactly those prefixes. `overlay.ipv4_cidr`
  MUST be contained in `100.64.0.0/10` and be a `/16`–`/24` (default `100.64.0.0/16`);
  `overlay.ipv6_cidr` MUST be a `/48`–`/64` contained in Tailscale's supported ULA prefix
  `fd7a:115c:a1e0::/48` (default/required; arbitrary ULA prefixes such as `fd00:64::/48`
  are rejected by config validation). OwnMesh removes `overlay.control_address`,
  `overlay.egress_address`, and device `address_index`/preallocation; after node
  registration the control plane adopts the reported addresses, verifies they are inside
  the configured prefixes and unique, quarantines conflicts, and stores them. Profile
  validation is phase-specific: the join profile (`phase=join`) uses route-less bootstrap
  TUN link-only addresses; the final profile (`phase=final`) requires the Headscale-adopted
  addresses inside the overlay prefix for the overlay/TUN interface and reuses the same
  persistent state directory and node identity. Infrastructure addresses (control and
  egress) are used to render DNS rules, endpoints, and templates; templates are re-rendered
  when an infrastructure address changes (rare: bootstrap, egress join, re-enrollment). One
  overlay identity is not one listener address: the adopted overlay address applies to
  overlay-only services (`egress-proxy` SOCKS/relay, `egress-ctl` traffic/metrics/health), while HY2
  uses the separate public/wildcard UDP bind on `egress-proxy`.
- **Non-circular bootstrap order:** local prep/keys/schema/seed with no running-service
  dependency → start Caddy and Headscale (public `hs`/Caddy) → control node overlay client
  joins Headscale, receives an address, and control adopts it → start the control-plane on
  the Unix socket/loopback listeners with egress **pending** and render actual-address DNS
  rules, endpoints, and templates without egress endpoints (`egress_available:false`) →
  issue the first bundle (sealing its exact signed bytes in `bootstrap_bundles` in the same
  committed transaction before returning the locator) → egress joins, receives/adopts its
  address, starts both `egress-ctl` and `egress-proxy`, and `egress-ctl` registers its
  adopted address(es), TLS SPKI pin/certificate, metrics port, and node id with the
  one-time join token and service token (`meshctl egress join` waits for this commit) →
  control atomically sets `egress.phase=active`, bumps `subscription_rev`, renders profiles
  with egress, and starts the collector → `doctor`/smoke. Client profiles are two-phase
  (`join` then `final`) with `headscale_url = https://hs.<domain>` distinct from the
  overlay-only `origin = https://admin.<domain>`.
- `meshctl bootstrap` generates configuration, secrets, and Compose overrides from one
  documented schema; it is idempotent and never prints secret values. Service identities
  are per-service and numeric: `control-plane` `10001:10001` (rw `control-data`, rw
  `auth-secrets` for verifier/TOTP only, rw socket dir, ro immutable roots it uses; no
  Caddy/Headscale/egress TLS private material); `caddy` `20001:20001` plus supplementary
  group `ownmesh-http` (rw `caddy-data`/`caddy-config`, ro config, ro its own DNS secret
  `secrets/caddy/acme-dns.env` `20001:20001` `0400`; no admin API); `headscale`
  `20002:20002` (rw `headscale-data`, ro config/keys); `egress-proxy` `10002:10002` with
  supplementary group `ownmesh-egress` (ro config, ro `/var/lib/ownmesh/egress-tls/hy2/`
  cert+key readable through the group, shared `/run/ownmesh/egress` runtime dir, tmpfs
  `/tmp`; **no** service/metrics tokens, no control credentials, no writable state volume,
  no control-plane secrets); `egress-ctl` `10003:10003` with supplementary group
  `ownmesh-egress` (rw `egress-state`, rw dedicated `egress-tls` directory
  `/var/lib/ownmesh/egress-tls` owned `10003:ownmesh-egress` `0750` with `hy2/` cert
  `0644` + key `0440` group-readable by `egress-proxy` and `metrics/` dir `0700`
  `10003:10003` with key `0400`, ro service/metrics tokens owned `10003:10003`, ro
  config, rw shared `/run/ownmesh/egress` socket dir; no master key, signing keys, or auth
  secrets); `overlay-client` `20003:20003` (rw `overlay-state`, one-time join config).
  `secrets.dir/ops.token` is `0400` `10001:10001` in the read-only immutable secrets root
  (readable by the host root/operator helper, never in auth-secrets). There is no blanket
  "all secrets owned by 10001". Egress TLS renewal is managed only by `egress-ctl`: generate
  new HY2/metrics pairs inside the writable `egress-tls` directory (temp + fsync + atomic
  rename), stage new HY2 and metrics SPKI pins through `POST /internal/v1/egress/tls`
  (stage; authenticated service token, ctl only), and only after control adds the pins to
  the subscription pin set, bumps `subscription_rev`, and re-renders profiles, and the
  old-pin drain window has elapsed does `egress-ctl` atomically replace the cert/key,
  signal `egress-proxy` reload over `/run/ownmesh/egress/proxy/control.sock` (peer UID 10003),
  reload its own metrics listener, and have control retire the old pins through the same
  endpoint; any failure keeps the old pair and pins active. Immutable roots (`master.key`,
  signing keys the control plane uses,
  including the read-only `audit-archive` key) remain read-only; the backup signing key is
  held only by the host-side backup helper at `/etc/ownmesh/backup-signing-<kid>.key`
  (`0400`, root/operator or a dedicated backup UID) and is not mounted into the
  control-plane API process.
- **Egress process split and narrow destination firewall (G3-04, both profiles):**
  `egress-proxy` (`10002:10002`) runs HY2 and GOST SOCKS5 only; it has no service token, no
  metrics token, no control credential, and no API token, and reads only its config and the
  HY2 TLS cert/key (`egress-tls/hy2/`). It authenticates HY2 clients through the command
  helper on `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and GOST clients through the gRPC
  plugin on `/run/ownmesh/egress/gost-auth.sock`, both provided by `egress-ctl` under the
  `0750` `10003:ownmesh-egress` runtime dir with sockets `0660` and peer UID 10002 checked
  (GOST plugin access is group-restricted to the egress proxy; no IP loopback); optional
  `proxy-stats.sock` may carry auxiliary/diagnostic data only and is not the sole stats
  source. Proxy binds loopback-only stats APIs (`127.0.0.1:21090/tcp` HY2 trafficStats,
  `127.0.0.1:21091/tcp` GOST API/metrics) with independent random secrets in proxy-owned
  `0400` config; `egress-ctl` polling allowances include exactly those loopback stats ports,
  while proxy retains no outbound loopback exception for client traffic (binding its own
  loopback stats is an inbound listener, not a client-traffic outbound exception). The UDS
  are local (not IP) in parent runtime dir `0750` `10003:ownmesh-egress`, sockets `0660`,
  with peer UID 10002 checked. The proxy's TLS-reload endpoint lives in its own provider-owned writable
  subdirectory `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`) as
  `control.sock` (`0660`, peer UID 10003 check). Its outbound policy denies all loopback, RFC1918 private, link-local,
  CGNAT/overlay, multicast, metadata (`169.254.169.254`, `169.254.0.0/16`, `fd00:ec2::254`),
  and host-local destinations and allows public Internet only (SMTP 25/465/587 denied); no
  IP loopback exception exists, so authenticated clients cannot proxy to control `8002/8003`,
  overlay `internal`/`admin`, LAN, metadata, or any private/link-local/multicast address.
  `egress-ctl` (`10003:10003`) runs the auth adapter, traffic/metrics/health/TLS manager,
  registration/pin staging, and renewal; it owns the writable runtime/state and the
  `egress-tls` directory (`0750` `10003:ownmesh-egress`; group includes the proxy; key
  `0440` group-readable for `hy2/`, `0400` ctl-only for `metrics/`). Its outbound allowlist
  is only loopback `127.0.0.1:8002` (or `[::1]:8002`) for single-host auth/register/TLS,
  loopback `127.0.0.1:21090` and `127.0.0.1:21091` for polling local HY2/GOST stats APIs
  with their secrets, overlay `internal.<domain>` TCP 443 (split), and the configured DNS
  resolver UDP/TCP 53 needed to resolve the internal origin (no other private/loopback/
  link-local/CGNAT/metadata destinations); its inbound is only adopted-overlay `:9100/tcp`
  HTTPS (`GET /traffic` JSON for the control collector, `GET /metrics` Prometheus text,
  `GET /healthz` liveness; every request Bearer `egress.metrics_token` constant-time,
  `no-store`) plus local UDS (`auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock`,
  and connecting `/run/ownmesh/egress/proxy/control.sock`), with no public inbound. The matrix is enforced by host firewall/cgroup-v2/eBPF rules
  keyed to the real UIDs/cgroups, installed by `meshctl`, default-deny, recorded in the
  deployment lock, and fail-closed if missing or broader (startup and `doctor` checks).
- **Backup orchestration (updated for G3-01/G3-08):** backups are produced by the host-side
  `meshctl backup` helper running as root/operator (or a dedicated backup UID with
  documented access), which has explicit local-volume access on the control node and, for
  split, the egress node (both artifacts form one composite backup under a shared
  `backup_id`). The helper reads `secrets.dir/ops.token` (`${state_root}/secrets/ops.token`,
  `0400` `10001:10001`) from the read-only immutable secrets root (never the writable
  auth-secrets/verifier store) and freezes control via the loopback maintenance endpoints
  (`POST /ops/v1/maintenance/freeze` and `/ops/v1/maintenance/thaw` on `127.0.0.1:8003`);
  while frozen, mutations return the sole maintenance error code
  `503 maintenance_in_progress` (`settings.maintenance_freeze` is only the DB setting name).
  The helper drains writers, snapshots control and quiesced Headscale databases (including the
  sealed issued bootstrap bundle blobs and the master key needed to decrypt them),
  secrets/auth-secrets, and egress TLS state (including `egress-ctl`-owned `egress-tls`),
  thaws/restarts, then encrypts artifacts, hashes ciphertext, and signs a detached manifest
  containing encrypted artifact name/size/SHA-256 and logical metadata/high-water with the
  host-side backup signing key. Audit archives are signed inside the control plane with its
  read-only `signing/audit-archive-<kid>.key` (purpose `audit_archive`) before covered rows
  are pruned; the helper copies verified archives off-host. Host verification checks
  signature and ciphertext hash/size without decryption; the age private identity never
  exists on the server; freeze auto-expiry/restart clearing with audit, idempotent helper
  retry/abort, and restore quarantine remain as specified in `10` §5.2. Restore enters
  quarantine, and `meshctl restore --quarantine` rotates the instance master key (new
  `bundle_key_epoch`) and in the same transaction supersedes/erases all restored issued
  bootstrap bundle blobs (`erased_at` set, ciphertext NULL), forcing fresh enrollment
  bundles. Node-local host-agent `policy-keys.json` pin state is never part of server
  backups (loss requires host re-enrollment).
- Server roles (Caddy, Headscale, control-plane, `egress-proxy`, `egress-ctl`, overlay
  client) are **containers only** in 1.x; there is no native server deployment or
  operations path. Managed-host agents are native services and unchanged across profiles:
  both Windows and Linux run the unified Go `services/host-agent` on the host overlay
  address `:22380` with an in-process SSH server exposing only allowlisted channels
  (`sftp`, `ownmesh-transfer`, `ownmesh-rfb`), raw VNC loopback reachable only by the agent
  service identity, host-owned transfer temp/trash state, and no system
  OpenSSH/`authorized_keys`. Managed hosts additionally persist durable host-policy and
  password-ticket key pins in OS-protected `policy-keys.json` — Linux
  `/var/lib/ownmesh/host-agent/policy-keys.json` (`0600`, dir `0700`, root/service UID),
  Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL restricted to the
  host-agent service identity/SYSTEM and administrators) — holding only schema version,
  immutable public key bindings, status/retirement tombstones, and display-only
  `policy_revision` (no secret key material, no grants). Installation pins initialize the
  file only when it is absent (first boot); startup loads persisted state; corruption fails
  closed and requires re-enrollment; a restart never falls back to stale installation pins.
  Writes are temp + `fsync` + atomic rename + directory `fsync` and complete before new
  authorization applies; grants, peer lists, and lease deadlines remain memory-only, so
  after any restart the agent must fetch a fresh nonce-bearing host-policy response using
  persisted pins and verify a fresh lease before any SSH (no stale grants). Persisted pins
  survive upgrades and are removed on uninstall.
- TLS uses Caddy with an ACME **wildcard** certificate for `*.<domain>` issued via DNS-01
  by default (so Certificate Transparency logs do not disclose overlay-only `admin`/
  `internal` hostnames); operators without DNS-01 automation may select
  `tls.provider=internal-ca` (lab/offline; CA delivered in the signed bootstrap bundle as
  `control_ca`). Per-name DNS-01 for overlay-only names is not supported. Every Caddy
  server explicitly sets `protocols h1 h2` so HTTP/3/QUIC is disabled and UDP 443 stays
  available to `egress-proxy` HY2.
- **Sealed issued bootstrap bundles and public portal allowlist (G3-01):** the exact
  canonical signed bundle bytes are sealed with AES-256-GCM (key derived in memory from the
  read-only master key via HKDF-SHA256 salt `"OwnMesh bootstrap-store v1"` and info
  `instance_id || "\n" || bootstrap_id`; 96-bit CSPRNG nonce; versioned AAD; 12-byte nonce;
  `bundle_key_epoch`; `bundle_sha256`; `bundle_bytes ≤ 8192`; `erased_at`) and stored in
  `bootstrap_bundles` in the same committed transaction that creates the bundle row, before
  the bundle or locator is returned. Signed bytes are stored once and never regenerated;
  retrieval decrypts with the current master epoch, verifies SHA-256/length, and returns
  them verbatim (`200 no-store`) only when `status='issued' ∧ erased_at IS NULL ∧
  expires_at > now ∧ device status ∈ {pending, active}`; every other state, including
  disabled, returns uniform 404, and lookup never consumes. Consumption, supersede, expiry,
  revoke, reset-enrollment, and restore reconciliation atomically set `erased_at`, NULL the
  ciphertext, and retain only audit metadata; instance-master rotation supersedes/erases
  outstanding old-epoch blobs in the same transaction; authority-key rotation while issued
  does not alter stored bytes or fingerprint. The public portal serve set is exactly
  `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and `GET
  /api/v1/bootstrap/{32 lowercase hex}` (Caddy `mesh.<domain>` only; absent from every
  other vhost/listener; all other public API paths return 404; bootstrap IDs redacted in
  logs).

## Consequences

- New users follow one quickstart; advanced users change profile files, not code.
- Container images must be multi-arch (amd64, arm64) and released with digests.
- Compose templates render `network_mode: host` with no bridge networks and no published
  port mappings, and render `server.socket_path=/run/ownmesh/control/app.sock`,
  `server.egress_auth_bind=127.0.0.1:8002`, and `server.ops_bind=127.0.0.1:8003`.
  `server.bind`, `server.port`, `server.internal_bind`, `server.internal_port`,
  `behind_proxy`, and `trusted_proxies`, along with the legacy bind-proxy configuration
  and container-network listener model, are removed and rejected as unknown keys; host
  `Host`/`X-Forwarded-*` headers are trusted only over the Caddy socket. Caddy has no
  admin listener (`admin off`) and explicit `protocols h1 h2` on every server (HTTP/3/QUIC
  disabled; no Caddy UDP 443), so every config change is validate → atomic replace →
  restart, and acceptance tests from the actual Headscale, `egress-proxy`, and `egress-ctl`
  containers must show Caddy config read/write/load/stop is impossible, no Caddy UDP 443
  socket exists, and real public HY2 authenticates through UDS/`egress-ctl`/control.
- The control-plane root filesystem is read-only with only the auth-secrets volume,
  data volume, and socket directory writable; each service sees only its own secrets;
  `egress-ctl` owns the dedicated writable `egress-tls` directory for renewal (dir `0750`
  `10003:ownmesh-egress`, `hy2/` key `0440` group-readable by `egress-proxy`, `metrics/`
  key `0400` ctl-only), while `egress-proxy` mounts only config, `hy2/` (ro), its runtime
  subdir `/run/ownmesh/egress/proxy` (rw, `10002:ownmesh-egress`), and the shared
  `/run/ownmesh/egress` runtime dir. `secrets.dir/ops.token` is `0400` `10001:10001` in the
  read-only root and never in auth-secrets; the host root/operator helper reads it from
  that path.
- Split requires a second host with its own overlay join; both nodes receive addresses
  from Headscale, and no address appears in operator config. Split clean start passes
  through egress pending → `egress-ctl` registration → active, `meshctl egress join` starts
  both services and waits for registration, and restart preserves active state. HY2's
  public wildcard bind is independent of the adopted overlay address.
- The egress UID firewall/cgroup destination matrix is mandatory in both profiles and
  fail-closed (not optional): `egress-proxy` reaches only public Internet plus UDS (its
  loopback stats APIs `21090`/`21091` are inbound listeners, not outbound exceptions);
  `egress-ctl` reaches only loopback `8002`, loopback `21090`/`21091` for local proxy stats
  APIs, or overlay `internal` 443 plus the configured resolver 53 and serves only overlay
  `9100` (`/traffic` for the collector, `/metrics` Prometheus, `/healthz`, Bearer
  `egress.metrics_token`). `ps`/`ss` socket-ownership assertions and the UDS peer-UID checks
  (`auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock`, `control.sock`) are part of
  the deployment acceptance matrix (D-35, D-36).
- Backups run from the host-side helper rather than the API process; the API never holds
  Headscale DB, egress TLS private keys, or the backup signing key. Backups include the
  sealed issued-bundle blobs and master key; restore quarantine erases all restored issued
  bundle blobs under the new master epoch before serving. Node-local host-agent
  `policy-keys.json` is not included in server backups; losing it requires host
  re-enrollment.
- Host agents persist only public key pins/tombstones in `policy-keys.json`
  (`0600`, dir `0700`, Windows ProgramData ACL restricted) and keep grants/leases in memory;
  after any restart a fresh nonce-bearing policy response and lease are required before SSH.
- Development uses a dev Compose profile with fake adapters and synthetic fixtures.
