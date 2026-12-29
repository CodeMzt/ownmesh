# 01 · System Architecture

Status: Draft for review · Owner: Architecture · Depends on: `00-product-scope.md`

## 1. Architectural drivers

| Driver | Consequence |
|---|---|
| Self-hosted by one person | One deployable control-plane image with SQLite; no external queue, cache, or identity provider required |
| Runs on one VPS or several machines | Same images support single-host and split profiles; all cross-service calls use explicit, authenticated protocols; server containers use host networking and Unix-socket/loopback boundaries |
| Sensitive remote/file access | Control plane never proxies pixels or file bytes; data paths are direct SSH channels to the shared managed-host agent over the overlay (allowlisted channels only); raw VNC stays loopback-only and reachable only by the agent |
| Heterogeneous clients | Stable HTTP/OpenAPI contracts + shared Go remote engine for HarmonyOS/Android + Rust core (in-process `russh`) for desktop + React UI for web/desktop |
| Open-source supply chain | Mature upstreams (Headscale, sing-box, Hysteria 2, GOST, Caddy, VNC, Go `x/crypto/ssh`) stay external and pinned; our code stays small |
| Auditable security | Explicit trust anchors, signed descriptors, status-bearing signer keys, uniform JSON-object trust envelopes, hashed bearer secrets, one writer per database, durable security commits, append-only audit log |

## 2. System context

```mermaid
flowchart LR
    subgraph User["Owner & devices"]
        WEB["Web console<br/>(browser)"]
        DESK["Desktop app<br/>Windows / Linux<br/>Tauri + React + russh"]
        HARM["HarmonyOS app<br/>ArkTS + Go"]
        ANDR["Android app<br/>Compose + Go/libbox"]
        HOST["Managed hosts<br/>services/host-agent<br/>Windows / Linux"]
    end

    subgraph Edge["Public edge (host network)"]
        PROXY["Caddy<br/>:80/:443 TLS, vhost routing"]
    end

    subgraph Server["OwnMesh server"]
        CP["Control plane<br/>FastAPI + SQLite<br/>app.sock + loopback 8002/8003"]
        HS["Headscale<br/>authoritative IPAM + DERP"]
        EGP["egress-proxy (UID 10002)<br/>Hysteria 2 + GOST SOCKS5<br/>HY2 0.0.0.0:443/udp; SOCKS overlay"]
        EGC["egress-ctl (UID 10003)<br/>auth adapter + traffic/metrics/TLS<br/>overlay :9100 (/traffic, /metrics, /healthz); registration"]
    end

    WEB --> PROXY
    DESK --> PROXY
    HARM --> PROXY
    ANDR --> PROXY
    PROXY -->|"mesh vhost (public: /sub/*, /usage/*, well-known, GET /api/v1/bootstrap/{32hex})"| CP
    PROXY -->|"admin/internal vhosts (overlay-only)"| CP
    PROXY -->|"hs vhost: pinned node-control/Noise/DERP allowlist"| HS
    HS <-->|"overlay WireGuard / DERP"| DESK
    HS <-->|"overlay"| HARM
    HS <-->|"overlay"| ANDR
    HS <-->|"overlay"| HOST
    HS <-->|"overlay (egress node)"| EGC
    DESK <-->|"SOCKS :21080 overlay; HY2 public 443/udp"| EGP
    HARM <-->|"SOCKS :21080 overlay; HY2 public 443/udp"| EGP
    ANDR <-->|"SOCKS :21080 overlay; HY2 public 443/udp"| EGP
    DESK <-->|"SSH :22380 allowlisted channels"| HOST
    HARM <-->|"SSH :22380 allowlisted channels"| HOST
    ANDR <-->|"SSH :22380 allowlisted channels"| HOST
    EGP <-->|"auth.sock (/auth/hy2) / gost-auth.sock (GOST gRPC) / optional proxy-stats.sock (UDS, peer UID)"| EGC
    EGC -->|"poll loopback proxy stats 127.0.0.1:21090/21091 with secrets"| EGP
    EGC -->|"egress auth (loopback 8002 / overlay internal 443)"| CP
    EGC -->|"authenticated registration: adopted address, pin, metrics port"| CP
    CP -->|"traffic HTTPS GET /traffic on overlay :9100 (egress active only)"| EGC
    CP -->|"node & key API, address adoption"| HS
```

The control plane is on the management path only. Desktop pixels, keystrokes, clipboard
text, and file bytes travel directly between clients and the managed host's shared
`host-agent` over the overlay (`:22380`); the agent's RFB guard enforces view, control,
and clipboard per SSH principal, and raw VNC never leaves loopback. The egress node is
optional; without it, OwnMesh is still a complete overlay, access-control,
remote-desktop, and file-transfer product. Caddy runs with `admin off` and explicit
`protocols h1 h2` (no HTTP/3/QUIC and no UDP 443): no configuration API exists and the app
Unix socket remains the only Caddy→control-plane path. The public portal serve set is
exactly `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and
`GET /api/v1/bootstrap/{32 lowercase hex}`; every other public API path returns 404. The
public `hs` vhost exposes only the pinned Headscale version's node-control/Noise/DERP HTTP
routes; Headscale management gRPC stays operator-private (loopback, or disabled) and is
never public. In single-host mode the server host has one overlay identity (the `control`
infrastructure device); both egress services are co-located and do not join a second
identity, while split deployments give control and egress separate infrastructure devices
and addresses. One overlay identity is not one listener address: Hysteria 2 binds the
public/wildcard UDP listener (default `0.0.0.0:443/udp`, owned by `egress-proxy`) while
SOCKS/relay/metrics bind only the adopted overlay address. A clean start may have egress
`pending`: rendered profiles omit the egress endpoint and carry `egress_available:false`
until authenticated registration by `egress-ctl` makes it `active`.

## 3. Runtime containers and responsibilities

| Container | Technology | Owns | Must never |
|---|---|---|---|
| **Control plane** (`control-plane`, UID/GID `10001:10001`) | Python 3.12, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2, Alembic | Control DB (`WAL`, `synchronous=FULL`), authentication, Fresh/step-up gating, authorization, per-subject signed inventory (`revision` + `sequence`, status-signed authority keys, JSON-object envelopes), dual-role eligibility, target certificates, password tickets, subscription rendering (join and final profiles, `egress_available`), bootstrap bundle lifecycle (`enroll`/`reauth`) with sealed immutable issued-bundle storage in `bootstrap_bundles` (AES-256-GCM under an HKDF key from read-only `master.key`, stored before the locator/bundle is returned), non-consuming public bootstrap lookup (`GET /api/v1/bootstrap/{32 lowercase hex}` on the public portal vhost only; decrypts and returns stored signed bytes verbatim), egress lifecycle (`pending`/`active`/`degraded`), `POST /internal/v1/egress/register` and `POST /internal/v1/egress/tls` pin staging, traffic aggregation, SSE, admin static assets, loopback ops listener (`127.0.0.1:8003`, bearer read-only `secrets.dir/ops.token` in the immutable secrets root, never the writable verifier store) with `POST /ops/v1/maintenance/freeze`, `POST /ops/v1/maintenance/thaw`, and `/ops/v1/egress/join-tokens`; listens only on `/run/ownmesh/control/app.sock` for Caddy, `127.0.0.1:8002` for egress auth, and `127.0.0.1:8003` for ops | Read pixels/files, bind host VNC, expose Headscale DB, open a Caddy-facing TCP listener, run the backup producer or hold the Headscale DB, egress TLS private keys or backup signing key, or acknowledge a security mutation before its durable commit |
| **Headscale** (`headscale`, UID/GID `20002:20002`) | Pinned Headscale release | Authoritative overlay IPAM (IPv4 prefixes within `100.64.0.0/10`, default `100.64.0.0/16`, allowed /16–/24; IPv6 prefixes /48–/64 within `fd7a:115c:a1e0::/48`; sequential allocation), node registry, pre-auth keys, ACL policy, DERP coordination; loopback HTTP API `127.0.0.1:8080` (control adapter) and operator-private gRPC `127.0.0.1:50443` (never public; may be disabled) and STUN `3478/udp`; rw `headscale-data` | Be exposed through an unauthenticated public admin path or public management gRPC, expose `/api/v1`, metrics, debug or swagger publicly, or have its allocation tables preallocated or mutated by OwnMesh |
| **Egress proxy** (`egress-proxy`, UID/GID `10002:10002`) | Hysteria 2 + GOST SOCKS5 only | Public/wildcard Hysteria 2 UDP listener, default `0.0.0.0:443/udp` (public clients, independent of the adopted overlay identity); GOST SOCKS5 `:21080/tcp` and UDP relay `:21100-21199/udp` on the node's actual Headscale-adopted overlay address only (single-host: the control node's adopted address, never a second overlay identity; split: its own infrastructure device address); reads only its config and HY2 certificate/key from `egress-tls/hy2/` (group `ownmesh-egress`, read-only); authenticates HY2 clients through the command helper on `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and GOST clients through the gRPC plugin on `/run/ownmesh/egress/gost-auth.sock` provided by `egress-ctl` (local UDS under `0750` `10003:ownmesh-egress`, sockets `0660`, peer UID `10002`, GOST socket group-restricted to proxy; optional `proxy-stats.sock` auxiliary/diagnostic only and not the sole stats source); binds loopback-only stats APIs `127.0.0.1:21090/tcp` (HY2 trafficStats) and `127.0.0.1:21091/tcp` (GOST API/metrics) with independent random secrets in proxy-owned `0400` config; outbound firewall allows public Internet only and denies all loopback, RFC1918 private, link-local, CGNAT/overlay, multicast, metadata (`169.254.169.254/16`) and host-local destinations (UDS is local, not IP; the loopback stats binds are inbound listeners, not an outbound exception for client traffic) | Hold control-plane service tokens, API/metrics tokens, or control credentials; write runtime/TLS state or accept client-supplied auth/stats socket paths; accept non-public proxy destinations; expose `auth.sock`/`gost-auth.sock`/`proxy-stats.sock` or loopback stats APIs to clients; bind SOCKS/relay on public addresses |
| **Egress control** (`egress-ctl`, UID/GID `10003:10003`, group `ownmesh-egress`) | Small Go auth adapter, traffic/metrics/health/TLS manager, registration/pin staging, TLS renewal | Egress lifecycle (`egress.phase ∈ {pending, active, degraded}`, persisted in the control DB); owns writable runtime/state and `egress-tls` (`0750` `10003:ownmesh-egress`; `hy2/` cert+key group-readable by proxy with key `0440` `root/10003`, `metrics/` readable only by ctl with key `0400`); serves auth/traffic UDS in `/run/ownmesh/egress` (`0750` `10003:ownmesh-egress`, sockets `0660`, accepts only peer UID `10002`): `auth.sock` (HY2 `/auth/hy2`), `gost-auth.sock` (GOST gRPC plugin, group-restricted to proxy), optional `proxy-stats.sock` (auxiliary/diagnostic only, not the sole stats source), and connects `/run/ownmesh/egress/proxy/control.sock`; HTTPS traffic/metrics/health `:9100/tcp` on the adopted overlay address (P-256 pin staged with control, every request Bearer `egress.metrics_token` constant-time, `no-store`: `GET /traffic` JSON `{at, generation, counters, clock, cycle, earlier[]}` for the control collector, `GET /metrics` Prometheus text for operations, `GET /healthz` liveness); narrow outbound allowlist only: loopback `127.0.0.1:8002` (or `[::1]:8002`) in single-host, loopback `127.0.0.1:21090` and `127.0.0.1:21091` for polling local HY2/GOST stats APIs with their secrets, overlay `internal.<domain>` TCP 443 in split (egress auth/register/TLS endpoints), and the configured DNS resolver (UDP/TCP 53); P-256 certificate/key generation and renewal via `POST /internal/v1/egress/tls` before switching; authenticated registration after join via `POST /internal/v1/egress/register` (one-time join token plus service identity) with adopted address(es), SPKI pin/cert, metrics port and node id; per-device counters, vnStat/interface quota sampling; no public inbound | Require `egress.metrics_url`, pin or SOCKS endpoint at clean startup before registration; invent placeholder addresses/URLs; join a second overlay identity in single-host mode; store owner credentials, make authorization decisions on its own, assume bridge-network namespaces or fixed overlay addresses, or open any inbound beyond overlay `:9100` and local UDS |
| **Overlay client** (`overlay-client`, UID/GID `20003:20003`) | Pinned Headscale/Tailscale client in host mode (`tailscale.system_interface=true`) | Joins the host to the overlay as its single `infrastructure` device (control node in every profile; egress node in split); rw `overlay-state`; one-time join config/membership key; exposes the adopted address for control-plane rendering and egress binding | Join a second identity on a single-host server, receive a preallocated address, or expose management endpoints |
| **Edge proxy** (`caddy`, UID/GID `20001:20001`, supplementary group `ownmesh-http`) | Caddy 2 | Wildcard TLS termination (ACME DNS-01, internal-CA alternative) on TCP `:80/:443` with explicit `protocols h1 h2` only (HTTP/1.1 + HTTP/2 over TLS; no HTTP/3/QUIC); public `mesh` vhost with the exact public portal serve set `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and exact `GET /api/v1/bootstrap/<32 lowercase hex>` public lookup (all other public API paths 404), public `hs` vhost with the pinned-Headscale-version node-control/Noise/DERP HTTP allowlist only (no management gRPC, `/api/v1`, `/metrics`, `/debug`, `/swagger`; all other paths 404), overlay-only `admin`/`internal` vhosts proxying to Unix socket `/run/ownmesh/control/app.sock`; compression, security headers, request size limits; **admin API disabled (`admin off`, no `127.0.0.1:2019` listener or configuration API)** — configuration changes only by `meshctl`/operator: validate (`caddy validate`), atomic file replace, restart; health checks via public/overlay HTTPS vhosts and `meshctl status` | Perform application authorization, route management paths on public vhosts, open UDP 443 or enable HTTP/3/QUIC, expose Headscale admin/metrics/debug endpoints or gRPC, or enable a Caddy admin listener/API |
| **Managed host agent** (`services/host-agent`, Windows and Linux builds) | Shared Go with platform adapters; in-process SSH server (`x/crypto/ssh`), RFB policy guard, host-owned `ownmesh-transfer` subsystem, SFTP/file operations, clipboard and password-rotation handlers; raw VNC (UltraVNC or X0tigervnc) loopback-only | Publickey-only SSH on the host's Headscale-assigned overlay address `:22380`; allowlisted channels only (`sftp`, `ownmesh-rfb`, `ownmesh-transfer`, fixed `file-op`/clipboard/password-rotation exec); RFB post-authentication guard bound to the SSH principal and verified policy lease, permitting validated `SetPixelFormat` (canonical 32-bpp true-colour format only, shifts 16/8/0), `SetEncodings` (allowlist Raw/CopyRect/Hextile/Tight filters 0–4/DesktopSize/ExtendedDesktopSize/Fence/granted text extension only), `FramebufferUpdateRequest`, `Fence`, and gated input/clipboard; host-policy polling every 15 s (max 30 s); host verifies at least one valid signature under its persisted, pre-existing pinned host-policy key set (unknown/unpinned witness signatures ignored; malformed signature encoding, duplicate kids, unknown envelope/payload fields, invalid key objects, or payload/pin mismatches fail closed); persistent protected node-local key-pin state (`/var/lib/ownmesh/host-agent/policy-keys.json`, `root`/service UID, `0600`, dir `0700`; Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`, restricted ACL) loaded at startup with installation pins used only when no persisted state exists and keys/status written atomically before applying new authorization; grants, peer lists, and lease deadlines memory-only (restart requires a fresh nonce-bearing lease; no stale grants); lease deadline = `fetch_start` + signed `(expires_at − issued_at)` (120 s default, max 300 s) on a suspend-inclusive monotonic clock (`CLOCK_BOOTTIME`; Windows `GetTickCount64`, never wall-clock expiry), governing new authentication and all active channels/relays; transfer temp names and bounds allocated host-side | Listen on public interfaces, bind VNC beyond loopback, let any client reach raw VNC, implement `shell`/arbitrary exec/`direct-tcpip`/agent or X11 or remote or Unix forwarding, maintain SSH key files, accept client-supplied temp paths or raw SFTP access to `.ownmesh-part-*`/`.ownmesh-trash*`, accept non-canonical pixel formats or non-allowlisted encodings, accept an envelope with no valid signature under a persisted pinned key, resurrect retired/tombstoned pins, reuse grants after restart, or authorize past the monotonic lease deadline |
| **Desktop app** | Tauri 2, Rust, embedded web UI; in-process `russh` with a `Signer` backed by OS vault/CNG non-exportable P-256 keys; loopback WebSocket RFB bridge for the first-party patched pinned noVNC at `apps/desktop/third_party/novnc/` (narrow patch; MPL-2.0 notices, patch and build script; ADR-0009) | Local UI, OS vault, SSH/RFB/transfer transport to host-agent `:22380`, local file access, tray | Embed deployment-specific domains, peers, or trust anchors in the binary; depend on external SSH binaries, temporary key files, or accept caller-supplied host/port; ship unmodified upstream noVNC |
| **HarmonyOS app** | ArkTS/ArkUI, C++ NAPI bridge, Go `remote-go`, sing-box core | UI, HUKS keys, Asset Store, VPN extension (join/final profile lifecycle), RFB/transfer engine | Depend on a fixed domain or built-in personal peer list, or assume a preallocated overlay address |
| **Android app** | Kotlin, Jetpack Compose, sing-box `libbox`, Go `remote-go` via JNI | UI, Android Keystore, VpnService, foreground service, RFB/transfer engine, SAF integration (persistable tree grants for journals) | Require Google services or a Play Store account, or assume a preallocated overlay address |
| **Web console** | React 19, Vite, TypeScript, served by control plane/Caddy | Admin UX only | Ship desktop/Tauri code in the web entry chunk |

### 3.0 Service identities, mounts, and backup access

The canonical per-service matrix is owned by `10-deployment-and-operations.md` §1/§3; summary:

| Service | UID:GID | Writable | Read-only / notes |
|---|---|---|---|
| `control-plane` | `10001:10001` | `control-data`, `auth-secrets` (verifier/TOTP only), socket dir | Immutable roots it uses (master key, target-authority/host-policy/password-ticket signing keys, read-only `signing/audit-archive-<kid>.key` for purpose `audit_archive`, read-only `secrets.dir/ops.token` at `0400` `10001:10001` — never in writable `auth-secrets`/verifier store); no Caddy/Headscale/egress TLS private access; no Headscale DB; backup signing key is host-side only |
| `caddy` | `20001:20001` + supplementary `ownmesh-http` | `caddy-data`, `caddy-config` | Config; own `secrets/caddy/acme-dns.env` (`20001:20001`, `0400`, never readable by control-plane); `admin off` |
| `headscale` | `20002:20002` | `headscale-data` | Config/keys; management gRPC operator-private or disabled |
| `egress-proxy` | `10002:10002` | none (read-only config) | HY2 certificate/private key read-only via group `ownmesh-egress` from `egress-tls/hy2/` (key `0440` `root/10003`); `/run/ownmesh/egress/auth.sock` (HY2 `/auth/hy2`), `/run/ownmesh/egress/gost-auth.sock` (GOST gRPC plugin; group-restricted to proxy), and optional `proxy-stats.sock` (`0660`, ctl-created, peer UID 10002 checked, shared runtime dir; `proxy-stats.sock` auxiliary/diagnostic only and not the sole stats source); loopback-only stats APIs `127.0.0.1:21090/tcp` and `127.0.0.1:21091/tcp` with independent random secrets in proxy-owned `0400` config; plus provider-owned `/run/ownmesh/egress/proxy` subdir (`0750` `10002:ownmesh-egress`) with `control.sock` (`0660`, peer UID 10003 checked); **no** API/metrics tokens or control credentials; outbound public Internet only (deny all loopback for client traffic, RFC1918, link-local, CGNAT/overlay, multicast, metadata, host-local) |
| `egress-ctl` | `10003:10003` (+ group `ownmesh-egress`) | `egress-state`; `egress-tls` (`0750` `10003:ownmesh-egress`; `hy2/` group-readable by proxy, `metrics/` only ctl with key `0400`; temp+fsync+atomic rename renewal); shared `/run/ownmesh/egress` (`0750` `10003:ownmesh-egress`; owns `auth.sock`/`gost-auth.sock` and optional `proxy-stats.sock` auxiliary/diagnostic only, traverses `proxy/` to connect `control.sock`) | `egress.service_token`, `egress.metrics_token`, ops registration, auth adapter/traffic/metrics/health (`/traffic`, `/metrics`, `/healthz`), registration/pin staging and TLS renewal; narrow outbound allowlist only (loopback `127.0.0.1:8002`/`[::1]:8002` single-host, loopback `127.0.0.1:21090`/`127.0.0.1:21091` for local proxy stats APIs with secrets, overlay `internal.<domain>` TCP 443 split, configured DNS UDP/TCP 53); no public inbound; no control-plane secrets or owner credentials |
| `overlay-client` | `20003:20003` | `overlay-state` | One-time join config |
| backup helper (`meshctl backup`) | host root/operator (or dedicated backup UID with documented ACLs) | Explicit local control/egress volumes and backup artifacts | Holds backup signing key at host path `/etc/ownmesh/backup-signing-<kid>.key` (`0400`), never in the API process |

`app.sock` directory is `0750` owned by `10001:ownmesh-http`; the socket is `0660`.
`/run/ownmesh/egress` is `0750` owned by `10003:ownmesh-egress` (group includes proxy UID
`10002`) and holds the ctl-created `auth.sock`, `gost-auth.sock`, and optional
`proxy-stats.sock` (`0660`; `proxy-stats.sock` auxiliary/diagnostic only and not the sole
stats source; GOST plugin access group-restricted to the proxy; no IP loopback);
`egress-ctl` accepts only peer UID `10002`. Since group members cannot create pathname
sockets in that parent directory, `egress-proxy` owns the provider-created writable
subdirectory `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`), creates/rebinds
`control.sock` (`0660`) inside it, and accepts only peer UID `10003`; `egress-ctl`
traverses the group-accessible subdirectory to connect. Neither proxy exposes these
sockets to clients. `egress-tls`
is owned by `egress-ctl` (`0750` `10003:ownmesh-egress`): `hy2/` certificate and key are
readable by the proxy group, `metrics/` is readable only by ctl. Each service owns only
its own secrets; blanket "all secret dirs owned 10001" statements do not apply.

### 3.1 Control plane internal modules

```text
services/control-plane/
  app/
    main.py                 # ASGI app factory, lifespan, routers, static mounting
    config.py               # Pydantic Settings from TOML + env; no defaults with personal data
    db/
      engine.py             # SQLite engine, WAL, synchronous=FULL, busy_timeout, transaction helpers
      models.py             # SQLAlchemy declarative models
      migrations/           # Alembic revisions (single head)
    domain/
      devices.py            # Device lifecycle, presentation, dual-role eligibility, address adoption/quarantine
      access.py             # Directional grants, trusted keys, pairing challenges, Fresh gating
      identity.py           # Target certificates (revision + certificate_id), monotonic host-policy lease, password-ticket envelopes
      inventory.py          # Per-subject signed inventory: revision, sequence, content digest, Etag, status-bearing keys, JSON-object envelopes
      bootstrap.py          # Bundle issuance/redemption (purpose enroll|reauth), sealed immutable issued-bundle store (issue → sign → seal → row+blob → commit before locator), erasure/rotation rules, disable/enable/reset-enrollment transitions, rotate-token/rotate-credential rules
      sessions.py           # Admin sessions, CSRF, rate limiting, Fresh/step-up (403 step_up_failed / 429 local; 401 session_invalid only)
      egress.py             # Derived credentials, subscription tokens, egress pending/active/degraded lifecycle, registration/pin staging, egress-proxy/egress-ctl ownership, join/final profile rendering, cache
      traffic.py            # Sampler, coverage-aware rollups, retention, query snapshots
    adapters/
      headscale.py          # Headscale API client (+ pinned CLI fallback), node observation and address adoption
      egress_metrics.py     # HTTPS client to egress-ctl (pinned SPKI, egress.metrics_token)
      system.py             # clock, DNS/TLS probes, optional service health, maintenance freeze state
      signing.py            # Ed25519 keys, canonical JSON, uniform JSON-object envelopes, status-bearing authority key metadata
    api/
      auth.py               # /api/v1/session, /session/step-up, /pairing, /trusted-devices
      overview.py           # /api/v1/overview, /devices, actions
      traffic.py            # /api/v1/traffic, /traffic/stream (SSE)
      access.py             # /api/v1/access, /sessions, /capabilities
      internal.py           # /internal/v1/egress/auth, egress registration/pin staging, host-policy ticket exchange
      ops.py                # loopback-only /healthz, /readyz, /metrics, /ops/v1/maintenance/freeze|thaw, /ops/v1/egress/join-tokens (bearer secrets.dir/ops.token)
      wellknown.py          # /api/v1/well-known/mesh (bootstrap metadata)
      portal.py             # /sub/{token} (join/final, bootstrap header), /usage/{token}, public GET /api/v1/bootstrap/{bootstrap_id} (non-consuming)
      assets.py             # immutable hashed assets, SPA fallback, gzip/brotli
    services/
      polling.py            # cache refresher + traffic collector as asyncio tasks
      delivery.py           # SSE hub, subscription cache, conditional responses
    i18n/
      en.json, zh-CN.json   # server-side messages where unavoidable (errors are codes)
```

Dependency rule: `api → domain → adapters/db`; adapters never import `api`. Domain
functions are pure or receive a repository/session object so they can be unit-tested
without HTTP or system services.

### 3.2 Request path invariants

1. Server containers run with `network_mode: host` on Linux; there are no bridge-network
   cross-service assumptions. Caddy owns public TCP `:80/:443` and routes vhosts with
   explicit `protocols h1 h2` only (HTTP/1.1 and HTTP/2 over TLS; HTTP/3/QUIC is disabled
   and Caddy must never open or bind UDP 443) and runs
   with its admin API **disabled** (`admin off`) in every profile: there is no
   loopback configuration listener and no configuration API. Configuration changes are
   applied only by `meshctl`/operator: render → `caddy validate` → atomic file replace →
   restart the Caddy service/container; health checks use public/overlay HTTPS vhosts and
   `meshctl status`, never an admin API. Acceptance tests from the actual Headscale and
   egress containers (host networking) confirm configuration read/write/load/stop is
   impossible. The control plane has no Caddy-facing TCP
   listener: Caddy proxies `mesh` (public portal) and `admin`/`internal` (overlay-only
   sources) to `/run/ownmesh/control/app.sock`. The public `mesh` serve set is exactly
   `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`, and
   `GET /api/v1/bootstrap/<32 lowercase hex>`; all other public API paths, `/internal/*`,
   `/healthz`, `/readyz`, and `/metrics` return 404. The public `hs` vhost proxies only the
   pinned-Headscale-version node-control/Noise/DERP HTTP allowlist to `127.0.0.1:8080`;
   `/headscale.v1.HeadscaleService/*`, `/api/v1`, `/metrics`, `/debug`, `/swagger`, and
   unknown paths/methods return 404. Headscale management gRPC (`127.0.0.1:50443`) is
   operator-private only (the control adapter uses loopback HTTP `127.0.0.1:8080`) and may
   be disabled. Host header and `X-Forwarded-For/Proto` are trusted only from Caddy on the
   app socket. Egress auth is `127.0.0.1:8002` (bearer service token only, ignores
   forwarded headers, called only by `egress-ctl` UID 10003; `egress-proxy` UID 10002
   holds no token); ops `/healthz`, `/readyz`, `/metrics` are `127.0.0.1:8003` and never
   routed by Caddy; loopback-only `POST /ops/v1/maintenance/freeze` and
   `POST /ops/v1/maintenance/thaw` (and `/ops/v1/egress/join-tokens`) require the host-side
   ops bearer token (read-only immutable `secrets.dir/ops.token`, `0400` `10001:10001`,
   never in writable `auth-secrets`/verifier store). Headscale
   admin/metrics/debug/gRPC endpoints are never exposed publicly.
2. `source` is derived from the connection (or from Caddy on the trusted Unix socket) and
   must belong to the owner's peer inventory or a registered management network. Unknown
   sources are rejected. Egress auth resolves the device only by canonical `device_id` and
   validates the derived credential against the current epoch.
3. State-changing requests require `Origin` match, session cookie, and CSRF header.
4. Domain operations validate against SQLite constraints and invariants; no shell strings
   are constructed from request content.
5. Long-running external calls (Headscale, egress probe) happen in background refreshers or
   bounded `asyncio.to_thread` calls; HTTP handlers never sleep on them without a timeout.
6. Secrets are resolved from files (`/run/secrets` or mounted config), never logged, and
   redacted in exception reporting.
7. Security mutations (grants, revocations, key sets, target certificates, inventory
   `revision`/`sequence`, bundle consumption, restore state) commit durably before any
   response, SSE event, signature release, or outbox side effect. Signed documents are
   never released ahead of their durable counter update.
8. Sensitive operations require a Fresh session and bootstrap consumption is atomic; see
   §4.2 and §4.3.

## 4. Data and control flows

### 4.1 Device enrollment and subscription

```mermaid
sequenceDiagram
    participant Owner
    participant CP as Control plane
    participant HS as Headscale
    participant EGP as egress-proxy
    participant EGC as egress-ctl
    participant Dev as New device

    Note over CP,HS: Clean-host order: local secrets/schema/seed → Caddy (admin off, protocols h1 h2)+Headscale → control node joins overlay and address is adopted → control plane starts and renders with actual addresses, egress pending → first bundle (sealed + committed) → egress-proxy/egress-ctl start and ctl registers
    Owner->>CP: Create device (name, kind client/target, optional targets row)
    CP->>CP: Issue bundle (purpose=enroll, one-time membership_key, headscale_url, authority_keys)
    CP->>CP: Sign → seal exact signed bytes (HKDF master.key, AES-256-GCM, AAD) → insert bundle row + sealed record → commit durably → only then return locator/bundle
    Owner->>Dev: Show enrollment QR/deep link locator (ownmesh://join/v1?s=...&b=...&f=...) or deliver full bundle JSON (≤8 KiB, file/paste)
    Dev->>Dev: Parse locator (only host join/path /v1, ordered s,b,f, canonical percent-encoding, ≤512 bytes); show portal host + fingerprint summary; require explicit "Fetch bundle" confirmation (manual JSON skips fetch)
    Dev->>CP: GET /api/v1/bootstrap/{bootstrap_id} over protected physical socket (no cookie/token/body; redirects/proxy off; ≤8 KiB)
    CP-->>Dev: Decrypt+verify stored sealed bytes and return them verbatim: complete signed bundle JSON (only status=issued, erased_at IS NULL, unexpired, device status in {pending, active}; non-consuming; uniform 404 otherwise; no-store/no ETag)
    Dev->>Dev: Verify schema/signature (included active/retiring), portal_origin==s, bootstrap_id==b, full fingerprint==f; show full confirmation; explicit confirm (re-bootstrap destructive) then store state
    Dev->>CP: GET /sub/{token} + X-OwnMesh-Bootstrap over protected physical socket
    CP->>CP: Atomically consume bundle; render phase=join
    CP-->>Dev: Join profile (tailscale control_url=headscale_url, auth_key, state_directory, route-less TUN)
    Dev->>HS: Start VPN; register node with one-time auth key
    HS-->>CP: Registered node with assigned overlay IPv4/IPv6
    CP->>CP: Adopt addresses; verify prefix and uniqueness; quarantine conflicts; render phase=final
    loop Poll ≤60 s with backoff
        Dev->>CP: GET /sub/{token} (If-None-Match)
        CP-->>Dev: phase=join (retry) or phase=final
    end
    Dev->>Dev: Validate final profile (control_url == headscale_url, adopted addresses), atomic switch
    Dev->>CP: Login at overlay-only origin (admin.<domain>); register keys
    Note over CP,EGP: Egress is pending until registration: final profiles carry egress_available:false and omit the egress outbound/SOCKS endpoint
    EGC->>CP: Authenticated registration by egress-ctl (adopted address(es), SPKI pin/cert, metrics port, node id)
    CP->>CP: Verify address belongs to egress Headscale node; atomically store endpoint/pin, set egress.phase=active, bump subscription_rev, invalidate profiles, start collector
    Dev->>EGP: Authenticate via Hysteria 2 (public 0.0.0.0:443/udp) / SOCKS5 (overlay :21080) with derived credentials
    EGP->>EGC: HY2 auth over /run/ownmesh/egress/auth.sock (/auth/hy2); GOST auth over gost-auth.sock gRPC (peer UID 10002)
    EGC->>CP: Credential check (loopback 8002 single-host / internal.<domain> split)
    CP-->>EGC: Allow/deny + device identity
    EGC-->>EGP: Allow/deny (never cached positive)
```

Invariants:

- **Distinct, frozen origins.** `headscale_url = https://hs.<domain>` (public; Tailscale
  node-control, Noise, DERP only; no management gRPC), `origin = https://admin.<domain>`
  (overlay-only admin API/SSE),
  `portal_origin = https://mesh.<domain>` (public serve set exactly `/sub/*`, `/usage/*`,
  `GET /api/v1/well-known/mesh`, and `GET /api/v1/bootstrap/{32 lowercase hex}`), and
  `internal_origin = https://internal.<domain>` (overlay-only host policy, split egress
  auth). A bundle includes conditional `headscale_url` (required for overlay devices;
  `proxy_only` omits it). The join/final profile's Tailscale `control_url` is validated
  against `headscale_url`, never against `origin` or the portal. DNS rules and the admin
  origin are reachable only through the overlay tunnel.
- **Non-circular clean-host bootstrap.** (1) Local preparation generates secrets/keys,
  applies schema, and seeds required rows; (2) Caddy (`admin off`, protocols `h1 h2` only)
  and Headscale start and
  the public `hs.<domain>` endpoint is reachable; (3) the control node joins the overlay
  via its host overlay client as its `infrastructure` device and Headscale assigns its
  address, which control adopts; (4) the control plane starts and renders using the
  adopted addresses, DNS rules, and templates; when `features.egress=true` the egress phase
  starts `pending` and `egress.metrics_url`, pin and SOCKS endpoint are not required at
  startup — profiles omit the egress outbound/SOCKS endpoint and carry
  `egress_available:false` and no egress update policy (overlay-only, stable ETag), Control
  health shows egress pending, and no collector polling runs; (5) the first bootstrap bundle
  is issued (create → sign → seal → row + sealed record → durable commit, only then is the
  locator/bundle returned); (6) the egress node's `overlay-client` joins and obtains its
  Headscale-adopted address(es); `egress-proxy` and `egress-ctl` start in the same Compose
  project (two services, host network, distinct UIDs, shared `/run/ownmesh/egress`), and
  `egress-ctl` generates the TLS key/cert and calls `POST /internal/v1/egress/register`
  (one-time join token plus service identity from `meshctl egress join`) reporting its
  adopted address(es), TLS SPKI pin/certificate, metrics port, and node id. Control
  verifies the
  address belongs to the egress Headscale node and matches the expected transport,
  atomically stores the endpoint/pin, sets `egress.phase=active`, bumps
  `subscription_rev`, invalidates rendered profiles, and starts collection. A failed
  registration leaves the phase `pending` and retries safely; no placeholder URL or
  address is invented. No step depends on an overlay address that is learned later.
- **Single-host and split identity.** Single-host has exactly one overlay identity for the
  server host: the `control` infrastructure device. Both egress services are co-located and
  do NOT join a second overlay identity: SOCKS/relay (`egress-proxy`) and metrics
  (`egress-ctl`) bind that same adopted overlay address, while Hysteria 2 (`egress-proxy`)
  binds the separate public/wildcard UDP listener default `0.0.0.0:443/udp` (one overlay
  identity is not one listener address). Split deployments give the control node and
  egress node separate
  `infrastructure` devices with distinct adopted addresses. Split clean start follows the
  same order on the control node with egress pending, then the egress node joins and
  registers; state (including `egress.phase=active` and endpoint/pin) survives restarts.
- **Headscale-authoritative addressing.** OwnMesh never preallocates overlay addresses and
  has no `overlay.control_address`, `overlay.egress_address`, or device `address_index`.
  Headscale assigns node IPv4/IPv6 from configured prefixes; after each registration the
  control plane adopts the exact addresses, verifies they are inside the configured
  prefixes and unique, quarantines conflicts (the node is shown with a conflict and is not
  eligible for grants or profile rendering until resolved), stores the result, and renders
  DNS rules, endpoints, and templates from it. Supported prefixes: IPv4 `overlay.ipv4_cidr`
  MUST be contained in `100.64.0.0/10` (default `100.64.0.0/16`, allowed /16–/24); IPv6
  `overlay.ipv6_cidr` MUST be a /48–/64 contained in `fd7a:115c:a1e0::/48` (arbitrary ULA
  prefixes such as `fd00:64::/48` are rejected at configuration validation). The
  `/devices` display shows adopted addresses only.
- **Two-phase subscription.** The join profile (`phase=join`) is a minimal sing-box config
  containing a `tailscale` endpoint (`control_url = headscale_url`, one-time `auth_key`,
  persistent `state_directory`) and a route-less bootstrap TUN inbound with link-only
  addresses (IPv4 link-local `169.254.0.0/16`, no global/overlay routes). Validation is
  phase-specific: the join profile's link-only address may not overlap overlay/managed/
  egress/LAN ranges and carries no default route; the final profile (`phase=final`) MUST
  use the Headscale-adopted IPv4/IPv6 addresses (required to be inside the configured
  supported overlay prefixes and to match the adopted addresses from inventory/status) in
  TUN/interface configuration, with full overlay/egress routes and TLS pins; it keeps the
  same `state_directory` and node identity and no new membership key. While egress is
  pending, final profiles omit the egress outbound/SOCKS endpoint and carry
  `egress_available:false` and any egress update policy (ETag stable); after egress becomes
  active the `subscription_rev` bump invalidates the cache, the profile gains the egress
  outbound, and clients refresh/reconnect. Native hosts use `tailscale.system_interface=true`.
  `proxy_only` devices receive a final subscription in one phase; existing nodes fetch the
  final profile directly.
- **Compact bootstrap locator and public lookup.** The QR/deep link carries only
  `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex fingerprint>`
  (query exactly `s,b,f` in order, path exactly `/v1`, ASCII ≤512 bytes, canonical
  percent-encoding, `b` 32 lowercase hex, `f` the full `OwnMesh bootstrap v1` fingerprint
  over the complete signed bundle including `signature`, 04 §3.3). A single Q/H-level QR
  must fit the locator; it never contains the bundle, subscription token, membership key,
  or other credentials, and QR is generated only for `enroll`. Full bundle JSON is the
  manual fallback (paste or file import ≤8 KiB) and the complete signed bundle JSON is
  ≤8 KiB in every path. The client validates the locator, shows the target portal host and
  fingerprint summary, and requires an explicit "Fetch bundle" action before any network
  request; it then fetches only `GET <s>/api/v1/bootstrap/<b>` with no body/cookie/token,
  redirects/proxy disabled, on the protected physical-network socket, verifies schema,
  signature under an included `active`/`retiring` key, `bundle.portal_origin == s`,
  `bootstrap_id == b`, recomputed full fingerprint == `f`, expiry and ≤8 KiB, and only
  then shows the full confirmation screen (04 §4.3); trust is stored only after explicit
  confirmation. Already-enrolled re-bootstrap is destructive and keeps old trust until
  the new state is fully stored. The public lookup exists only on `mesh.<domain>` (Caddy
  allowlist exact `GET /api/v1/bootstrap/<32 lowercase hex>` and never admin/internal/hs/
  ops/egress), takes no auth/cookie/CORS, returns `Cache-Control: no-store` with no ETag
  and the complete signed bundle JSON only for `status='issued'` ∧ `erased_at IS NULL` ∧
  `expires_at > now` ∧ device status in `{pending, active}` (disabled devices get uniform
  404 while disabled; the sealed blob may remain until expiry, while reset-enrollment/
  revoke/restore reconciliation erases it), decrypts the stored sealed record and verifies
  `bundle_sha256` and byte length before returning the stored bytes verbatim, never
  consumes, and returns uniform 404 for every
  other state; it is rate-limited per source IP and its path/ID is redacted from logs and
  `problem.instance`. Manual JSON paste/import never fetches, and legacy bundle-embedded
  deep links are rejected.
- **Sealed issued-bundle storage.** `bootstrap_bundles` stores the complete issued bundle
  sealed and immutable in the same `BEGIN IMMEDIATE` transaction that creates the bundle
  row, before the bundle is shown or its locator is returned: `bundle_ciphertext BLOB`
  (AES-256-GCM ciphertext of the exact canonical signed bundle bytes),
  `bundle_nonce BLOB(12)`, `bundle_aead='aes-256-gcm'`, `bundle_key_epoch` (instance
  master-key epoch), `bundle_sha256 BLOB(32)` (SHA-256 of the plaintext canonical signed
  bytes), `bundle_bytes INTEGER NOT NULL` (≤8192), and `erased_at TEXT NULL`. The signed
  canonical bytes are stored once and never regenerated. Key/AAD: storage key =
  HKDF-SHA256(ikm = instance master key from read-only `master.key`, salt = UTF8
  `"OwnMesh bootstrap-store v1"`, info = `UTF8(instance_id || "\n" || bootstrap_id)`,
  length 32), 96-bit CSPRNG nonce, AAD = UTF8(`"OwnMesh bootstrap-store v1\n" ||
  instance_id || "\n" || bootstrap_id || "\n" || device_id || "\n" || purpose || "\n" ||
  expires_at || "\n" || bundle_sha256_hex`); no extra secret file. Issuance order: create
  bundle → sign → seal → insert row + sealed record → commit durably → only then return
  bundle/locator; a row MUST NOT exist as `issued` without a valid sealed blob
  (`erased_at IS NULL`). Retrieval decrypts with the current master epoch, verifies
  `bundle_sha256` and byte length, and returns the stored bytes verbatim (same signature/
  fingerprint); ordinary `/sub` lookup remains digest-only. Erasure atomically sets
  `erased_at = now`, NULLs the ciphertext, and retains only audit metadata on first `/sub`
  consumption, supersede (new bundle/token reset/enrollment reset), expiry reaper,
  revoke/reset-enrollment, and restore-quarantine reconciliation; disabling does not erase
  (retrieval returns uniform 404 while disabled and the blob may remain until expiry).
  After erasure retrieval is uniform 404. Rotating the instance master key changes
  `bundle_key_epoch` and supersedes/erases all outstanding issued blobs from the old epoch
  in the same rotation transaction (issued bundles live ≤15 min; devices receive new
  bundles); authority-key rotation while a bundle is issued does not alter the stored bytes
  or fingerprint. Backups include the sealed blobs and master key; restore enters
  quarantine and `meshctl restore --quarantine` erases all restored issued bundle blobs
  under a new master epoch, forcing fresh enrollment bundles. Tests cover issue → close
  console → lookup → restart service → lookup with identical bytes/fingerprint,
  reauth/`proxy_only` bundles, authority rotation while issued, master-key rotation
  erasure, consume/expire/supersede/revoke/reset/restore erasure with uniform 404,
  ciphertext/AAD tamper failing closed, the real Caddy route, and 8 KiB bounds.
- **Bundle lifecycle.** `bootstrap_bundles` records `bootstrap_id` (exactly 32 lowercase
  hexadecimal characters), `device_id`, `purpose`
  (`enroll` carries a one-time `membership_key` for overlay nodes, or is used for
  `proxy_only`; `reauth` has no `membership_key` and replaces the token for an
  already-enrolled device), issuance/expiry, consumption, and status. The first
  `GET /sub/{token}` for a pending device requires `X-OwnMesh-Bootstrap: <bootstrap_id>`
  and atomically transitions the bundle from issued to consumed, erases the sealed blob
  (`erased_at`, ciphertext NULL, audit metadata only), and returns the join
  profile; a public lookup does not consume or activate the bundle, and a second use of
  the bundle id after consumption returns `409 bootstrap_consumed`. After consumption,
  phase refresh is authorized by the durable token alone. Expired or unused bundles fail
  validation (public lookup uniformly 404).
  `rotate-token` revokes the old token and returns a `reauth` bundle; `rotate-credential`
  returns metadata only (`{credential_epoch, subscription_rev}`), never a bundle or token;
  `disable` keeps the Headscale node, tokens, and keys, returns 404 on `/sub` while
  disabled, revokes sessions, and denies egress/hosts; issued sealed bundle blobs may
  remain until expiry while public lookup returns uniform 404, and reset-enrollment
  erases them. `enable` branches explicitly:
  `proxy_only` is allowed from `disabled` without any Headscale node and restores active
  tokens/credentials/keys; an overlay device with a valid existing Headscale node and
  addresses is allowed; both restore `active` and clients need a new `reauth` bundle
  because they stopped polling on 404. An overlay device whose Headscale node/addresses
  are invalid or removed gets `409 device_state_invalid` with
  `recovery:"reset-enrollment"`; the UI never offers an impossible `enroll`. Fresh action
  `reset-enrollment` (from `disabled` only, never `revoked`) revokes
  tokens/credentials/keys/certificates/grants/sessions and enqueues node deletion/egress
  kick/host revoke in one transaction, clears pinned addresses, sets `status='pending'`
  (same device id/name, audit `reset-enrollment`), and returns metadata only; the
  operator/UI then calls `enroll` from `pending` for a new one-time bundle.
- **Dual-role devices.** Source eligibility applies to any active device with
  `kind ∈ {client, target}`; target eligibility requires an active `targets` row and
  `kind ∈ {client, target}`. `infrastructure` and `proxy_only` are never sources or
  targets. `enroll-target` and `rotate-host-key` are allowed for active `client` or
  `target` devices. A managed desktop uses `kind:"target"` (bundle includes host key
  objects) and remains source-eligible after activation; migration preserves source
  capability.
- **Subscription tokens and caches.** Tokens are 256-bit random values, stored only as raw
  32-byte SHA-256 digests, and bound to one device. Unknown, revoked, disabled, or expired
  tokens all return the same uniform `404`; token rotation returns a `reauth` bundle and
  revokes the old token immediately (no overlap window except through the reauth flow).
  Rendered profiles are cached by `(device_id, profile_kind, phase, platform,
  template_version, policy_version, egress_pref, credential_epoch, pin_set,
  subscription_rev, adopted_address_rev)` with a strong `ETag`.
- **Per-subject signed inventory.** The signed document carries `revision` (content
  revision) and `sequence` (per-subject issuance counter, new on every issuance or expiry
  refresh); `ETag` is `"rev-<revision>-seq-<sequence>"`. The wire form is a JSON object
  envelope `{payload: <JSON object>, signatures: [{kid, signature}, ...]}` — `payload` is
  never a base64 string; every signature is Ed25519 over
  `ASCII("OwnMesh inventory v1\n") || RFC8785(payload_object)` with no trailing newline,
  lowercase `[a-z0-9_-]{1,32}` kids, unpadded base64url signatures/keys, unknown fields and
  duplicate kids rejected. The payload's `authority_keys` carries the signed, authoritative
  key metadata `{kid, purpose:"target-authority", public_key, not_before, not_after,
  status}` with `status ∈ {active, next, retiring, verify_only, retired}`; host-policy/
  password-ticket key objects keep `{kid, purpose, public_key, not_before, not_after}`
  without a signer-status field. Clients verify against their **pre-existing trust state**
  (at least one valid signature by a key that was `active`/`retiring` — or promoted
  `next` — before this document); envelope `signatures` are witness carriers only and never
  derive or expand trust, so extra signatures from retired/verify-only/unauthorized keys
  are ignored whether valid or invalid. Only after verification are signed key transitions
  applied: a payload authenticated by a pre-existing eligible signer (`active` or
  `retiring` in persisted client state) may introduce a previously unseen `kid` directly
  as `active`, `retiring`, `verify_only`, or `next` (or record an unseen `retired`
  tombstone); this is authenticated catch-up for an offline client that missed a `next`
  announcement/promotion, and trust comes only from the pre-existing eligible signer,
  never from envelope witnesses or an untrusted payload. For any `kid` already seen, only
  forward transitions are allowed (`next→active`, `active→retiring`,
  `active|retiring→verify_only`, any→`retired`); the initial bundle seeds
  `active`/`retiring`/optionally `next`. `verify_only|retired→active|next|retiring` is
  always rejected, `verify_only` and `retired` stay permanent tombstones forever
  (including their public-key binding), a new `kid` cannot reuse a tombstoned `kid` or
  change established key material/purpose, and key changes for an existing kid,
  non-monotonic status, or removal of a still-valid active signer without a signed
  transition are rejected as equivocation and fail closed. An unknown kid listed as
  `active`/`retiring` in a payload verified only by witnesses or by no pre-existing
  eligible signer is not accepted; `next` cannot sign inventory until activated and
  `verify_only` verifies only unexpired certificates. The content digest is
  `SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))` (includes `v`,
  `revision`, `subject_device_id`, `targets`, `revoked_targets`, `authority_keys`,
  `host_policy_keys`, `password_ticket_keys`), defined once in 02 §4.6 / 04 §3.3, so an
  expiry-only refresh at the same revision preserves the digest; equal revision with a
  different digest is rejected. Known rotation vectors are frozen in
  `contracts/protocol/vectors/`. The server reuses a cached document only when
  `revision == inventory_rev` and more than 60 s remain. On the first request in the final
  60 s it issues a higher sequence, preserving the digest if content is unchanged.
  Issuance for subject A never invalidates or re-signs subject B and emits no global
  `invalidate`. `inventory_rev`
  increments only on content changes (targets, grants, certificates, revocations,
  availability, key sets) and triggers SSE `invalidate`. Clients persist the highest
  accepted per-subject `sequence`, `revision`, and content digest, and update sessions only
  when relevant grant, target, or key content changes. During target-authority overlap
  (≥30 days), **every** `active` and **every** `retiring` authority key MUST sign the
  inventory envelope (mandatory dual/multi-signing; issuance during overlap is always
  dual-signed), so a client pinning only the old `retiring` key can verify and learn the
  active successor from the signed payload. The bundle
  `authority_keys` seeds `active`/`retiring` (optionally `next`) and its signature must
  verify under an included `active`/`retiring` key, while keys transitioned to
  `verify_only` remain usable only for unexpired certificates they signed (certificate
  validity ≤180 days); `retired` keys are terminal, never accepted again, and neither
  `verify_only` nor `retired` keys are ever re-promoted. Details are owned by
  `02-control-plane-data-api.md` §4.6,
  `04-security-trust-model.md` §3.3, and ADR-0011. Rotation vectors cover initial
  issuance, expiry-only refresh, overlap, promotion, retirement, appended retired
  signatures ignored, stripped signatures, forbidden `verify_only`→`active`, mandatory
  all-active-plus-retiring signing, and authenticated catch-up (a K0-only client missing
  the K1 announcement returns during overlap, accepts K1 as active with its reissued
  certificates, later rejects K0-only inventory after K0 moves to `verify_only`/`retired`,
  rejects K1 introduced by witnesses or without a pre-existing eligible signer, and never
  resurrects a `verify_only`/`retired` kid).
- **Derived credentials.** Proxy credentials are derived from the instance master key with
  epoch metadata using the single canonical HKDF construction in
  `04-security-trust-model.md` §3.3 (salt `SHA-256("OwnMesh hkdf v1")`, L=32). The
  database stores epoch/algorithm metadata, never plaintext credentials. Rotating an epoch
  invalidates the old credential at the next egress authentication request; egress never
  caches positive authorization.
- **Trust documents.** Enrollment material, signing payloads, and trust-document formats
  are owned by `contracts/` and referenced by `04-security-trust-model.md`; inventory,
  host-policy, and desktop-password ticket responses are uniform JSON object envelopes
  `{payload: <JSON object>, signatures:[{kid, signature}]}` signed over
  `ASCII(prefix) || RFC8785(payload_object)` with prefixes `OwnMesh inventory v1\n`,
  `OwnMesh host policy v1\n`, and `OwnMesh desktop password v1\n`. The host-policy payload
  object has no `kid` field (kid lives in the envelope signatures) and uses key objects
  without signer-status; the password-ticket authorize response is
  `{ticket: {payload: {v:1, source_id, target_id, challenge, expires, issued_at},
  signatures:[{kid, signature}]}, expires_at}`. The host acceptance rule and durable host
  key pins are specified in §4.3; host-policy and password-ticket envelopes include the
  active key and every retiring key during overlap, and hosts persist pinned key bindings
  and statuses atomically while grants stay memory-only. Clients and
  hosts verify the signed inventory, target certificates, and host policies before every
  remote/file launch or channel. A restored control database enters quarantine and forces
  re-enrollment/re-authorization rather than silently resuming (`04`, `10`).

### 4.2 Admin authentication

- **Password login:** Argon2id verifier in a writable secret file (legacy scrypt
  `salt_hex:hash_hex` accepted and atomically rehashed on login; write failure fails closed
  with `verifier_upgrade_failed`). TOTP is required whenever the TOTP seed file exists.
  Failed attempts use a persistent sliding-window limiter keyed by source and account.
- **Fresh authorization:** `Fresh` means a password+TOTP-minted session with
  `fresh_until > now` (default 300 s, config 60–900 s). Trusted-device-only sessions are
  never Fresh. Sensitive operations — device create/enroll/disable/enable/reset-enrollment/
  revoke/rotate-token/rotate-credential/enroll-target/rotate-host-key, access-rule writes,
  trusted-key register/revoke, and signing/key-management APIs — require Fresh per the
  canonical operation-level authorization table in `02-control-plane-data-api.md` and
  `04-security-trust-model.md`, and return `403 fresh_login_required` otherwise. Ordinary
  writes (recheck, rename, preferences, session revocation) do not require Fresh.
  `POST /api/v1/session/step-up` (password plus optional TOTP, rate-limited like login,
  existing session required, session id/cookie preserved) extends `fresh_until`; the UI
  opens a step-up dialog that preserves drafts and retries once (`07-ux-and-interaction.md`;
  mobile interaction in `09-mobile-harmony-android.md` §2.4). Step-up never returns `401`
  for bad credentials or rate limits: with an existing valid session, wrong password/TOTP
  (including replayed TOTP) → `403 step_up_failed` (generic, no oracle, counted in
  login-rate budgets); rate limited → `429 rate_limited`; only a genuinely invalid/expired
  session → `401 session_invalid` and global logout. Clients dispatch by endpoint and
  stable code: step-up errors stay inline in the dialog with session, CSRF basis, and
  drafts preserved; `401 session_invalid` from any endpoint expires to sign-in.
- **Trusted device login:** Browser/desktop/mobile generates a non-exportable P-256 key
  (WebCrypto non-extractable key in IndexedDB; HUKS on HarmonyOS; Android Keystore on
  Android). Registration happens only inside an authenticated Fresh session with a fresh
  challenge; login uses a 90-second server nonce and the exact domain-separated bytes in
  `04-security-trust-model.md` §3.3 / `contracts/protocol/vectors/pairing-message.json`:
  base `OwnMesh v1\n{origin}\n{purpose}\n{device_id}\n{nonce}`, with purpose-specific
  suffixes for `register` (optional SSH key line) and `desktop-password`
  (`\n{target_id}\n{challenge}`), and no trailing newline.
- **Sessions:** opaque 256-bit session cookie (`HttpOnly`, `Secure`, `SameSite=Strict`),
  stored server-side as SHA-256 digest with source binding, CSRF token, created/last-used/
  expiry timestamps. Server-side logout and key removal revoke all related sessions; a
  `verifier_rev` change revokes password-minted sessions.
- Without TLS (development only), cookies are not marked Secure; production startup refuses
  to run in insecure mode unless an explicit local-dev flag is set.

### 4.3 Access grant and host policy

1. Owner edits a rule for `(source, target)` with `remote ∈ {deny, view, control}`,
   `files ∈ {deny, read, write}`, and `clipboard` permitted only when `remote=control`.
   `source` must be an active device with `kind ∈ {client, target}`; `target` requires an
   active `targets` row and `kind ∈ {client, target}`. Infrastructure and proxy-only
   devices are never sources or targets.
2. The control plane stores rules in SQLite and records an audit event durably.
3. Security decisions use the per-subject signed inventory from `GET /api/v1/inventory`
   (Session auth, overlay-only admin vhost): target records, grants, revocations, and the
   authority key set signed by target-authority keys with signed signer `status`.
   `/devices` is a display/read model only. The signed envelope is
   `{payload: <JSON object>, signatures:[{kid, signature}, ...]}` with the exact
   signed-byte and key-object rules in §4.1/`02` §4.6/`04` §3.3; verification uses the
   client's pre-existing trust state and ignores extra witness signatures. A payload
   authenticated by a pre-existing eligible signer (`active`/`retiring` in persisted
   state) may introduce an unseen successor `kid` per §4.1 authenticated catch-up; for
   seen kids only forward transitions and permanent tombstones apply. The payload
   carries `revision` and per-subject `sequence`, `ETag "rev-<revision>-seq-<sequence>"`,
   and during overlap **every** active and **every** retiring target-authority key MUST
   sign it. Clients persist the highest accepted per-subject `sequence`, `revision`, and content
   digest (defined excluding `sequence`/timestamps so expiry refresh preserves it), reject
   rollback, reject equal-revision documents with a different digest, accept a higher
   sequence with unchanged revision only when the digest matches, reuse verified cached data
   only while unexpired at the current revision, and re-fetch on SSE `invalidate` or at
   the inventory refresh interval (15 s). Issuance for one subject never invalidates
   another; permissions take effect on the next verified refresh, and active sessions
   compare the captured grant/target snapshot and disconnect only on relevant downgrade,
   removal, certificate, or identity changes.
4. Host authorization is a renewable, bounded **policy lease**. Host agents poll
   `GET https://internal.<domain>/internal/v1/host-policy?nonce=<32 hex>` every 15 s (max
   30 s) over the overlay-only `internal.<domain>` vhost (Target auth: source overlay
   address belongs to an active `targets` row; a disabled/revoked-just-now target retains
   Target auth during the bounded drain window defined in `02`/`04`; no host token). The
   response is the `OwnMesh host policy v1` JSON-object envelope: payload object
   `{v, target_id, target, nonce, issued_at, expires_at, policy_revision, peers, grants,
   host_policy_keys, password_ticket_keys}` with **no `kid` field** (kid lives in envelope
   signatures), signed over `ASCII("OwnMesh host policy v1\n") || RFC8785(payload_object)`;
   key objects in those arrays have no signer-status field. The response must satisfy
   `0 < expires_at − issued_at <= host_policy_ttl_s <= 300 s` (120 s default) and nonce
   match. **One host acceptance rule:** the envelope is the JSON object
   `{payload:<object>, signatures:[{kid,signature}]}`; the host verifies at least one
   valid signature under a key in its persisted, pre-existing pinned host-policy key set
   (pinned key binding, current/not retired at verification time). Witness signatures
   from unknown/unpinned `kid`s are ignored (neither accepted as authentication nor
   treated as malformed); malformed signature encoding, duplicate `kid`s, unknown
   envelope/payload fields, an unknown `kid` with a known but non-verifying signature,
   invalid key objects, or payload/pin mismatches fail closed. Server issuance invariant:
   the active host-policy key MUST sign every response, and during overlap the active key
   and **every** retiring key MUST sign (dual/multi-sign); host-policy key objects carry
   no status, so hosts never classify active vs. previous locally. During key overlap a
   host verifies with any persisted pinned key and learns announced keys from the verified
   payload. **Durable host key pins:** persistent protected state files hold policy key
   pins: Linux `/var/lib/ownmesh/host-agent/policy-keys.json` (`root`/service UID, `0600`,
   directory `0700`); Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL
   restricted to the host-agent service identity/SYSTEM, administrators only). Contents:
   schema version, immutable pinned host-policy and password-ticket key bindings (`kid`,
   `purpose`, `public_key`, `not_before`, `not_after`), status/retirement/tombstone
   records (removed/retired kids retained as tombstones), and last verified
   `policy_revision` (display only). The file is local state protected by OS ACLs (not
   secret key material) and is written temp+fsync+atomic rename with directory fsync.
   Installation config supplies initial pins only when no persisted state exists: startup
   loads persisted key state; a missing state with existing installation config uses
   initial pins only if the file is absent (first boot); corruption fails closed and
   requires re-enrollment. After learning keys/updating pins from a verified payload, the
   state is persisted atomically before applying new authorization; a restart never falls
   back to stale installation pins once persisted state exists. Grants, peer lists, and
   lease deadlines remain memory-only: after any restart the agent fetches a fresh
   nonce-bearing host-policy response using persisted pins and denies all SSH until a
   fresh lease is verified (no stale grant reuse). Persisted pins survive agent upgrades;
   host-key fingerprint/target pinning is separate and unchanged; the backup helper treats
   host pin state as node-local config (not required for server backup; re-enrollment
   possible if lost). Each fetch records `fetch_start` on a suspend-inclusive monotonic
   clock (`CLOCK_BOOTTIME`; Windows `GetTickCount64`, which includes sleep/hibernation), and
   the lease deadline is `fetch_start + (expires_at − issued_at)`, never
   `now_at_receipt + TTL` and never wall-clock `expires_at`; local clock skew does not
   extend it, and wall-clock steps are ignored. The monotonic deadline governs new
   authentications and all active channels/relays: agents refresh on every verified
   response without rewriting grants or pretending they changed; `policy_revision`
   changes trigger immediate channel-grant checks. On clock-step detection, resume from
   suspend, or failed refresh, the agent immediately evaluates the deadline; if expired,
   all OwnMesh SSH sessions/channels/relays close before further I/O and new
   authentications are denied. Platforms without a suspend-inclusive monotonic clock close
   all channels on resume and require a successful refresh before accepting I/O. A
   disabled/revoked target receives a signed empty-grant policy while reachable, otherwise
   the lease simply expires. Host agents never maintain SSH key files; raw VNC remains
   loopback-only and the RFB guard enforces the policy. Tests cover an old-only host
   returning during overlap and learning new keys; a complete process/OS restart after the
   old signer stops with persisted pins, a fresh lease, no new bundle, and no stale
   grants; missing state file with stale installation pins failing closed; corrupt state
   failing closed; unknown witness signature ignored; malformed signature/duplicate kid
   rejected; a payload pinned to the old key after retirement rejected; and both Windows
   and Linux paths/atomic-write behavior.
5. Desktop password-rotation tickets are signed by a **separate** password-ticket key
   (never the host-policy key) and bound to immutable `source_id`/`target_id` with a 45 s
   default / 120 s max expiry. The authorize response is
   `{ticket: {payload: {v:1, source_id, target_id, challenge, expires, issued_at},
   signatures:[{kid, signature}]}, expires_at}`, where each signature is Ed25519 over
   `ASCII("OwnMesh desktop password v1\n") || RFC8785(ticket.payload)`. Password tickets
   use the same host acceptance rule: at least one valid signature under a persisted,
   pre-existing pinned password-ticket key; unknown/unpinned witness signatures ignored;
   malformed/duplicate/unknown fields fail closed. The control plane MUST include the
   active password-ticket key and **every** retiring password-ticket key during overlap;
   hosts verify with any persisted pinned password-ticket key and learn new keys from
   verified dual/multi-signed host policy. Replay/single-use rules are unchanged. Rotation
   runs through the host agent's fixed password-rotation exec channel.
6. Target certificates are Ed25519-signed descriptors over immutable fields `{v:1,
   target_id, addresses, transport, ssh_host_fingerprint, not_before, not_after, revision,
   certificate_id}`; display names are not signed. `revision` is a positive integer
   ≤2^53−1, monotonic per target and incremented on each issuance/reissuance;
   `certificate_id` is a random 128-bit identifier encoded as 32 lowercase hex characters
   and is never ordered. Clients accept a certificate only if `revision` is strictly higher
   than the last accepted revision for that target (or the same document is replayed),
   never compare random IDs, and verify certificates plus the signed inventory against
   trusted target-authority keys from the bundle/pre-existing trust state (`active`,
   `retiring`, and `verify_only` keys retained for certificate verification; `next` keys
   are not yet certificate signers). An offline client that knows only K0 accepts a K0
   (and all active/retiring keys) signed overlap payload that introduces active successor
   K1, and verifies K1-reissued certificates; after K0 moves to `verify_only`/`retired`,
   a K0-only inventory is rejected. `transport` stays `exchange` or `linux-ssh`; both mean
   "connect to the host agent on overlay `:22380`". The control plane may emit a
   certificate only when every signed field matches its stored `targets` row. Before
   retiring an old authority key, all active target certificates are reissued under the new
   authority; keys transition `active → retiring → verify_only` for unexpired certificates
   they signed (max 180 days), while `retired` keys are terminal and never accepted again.
   Neither `verify_only` nor `retired` keys are re-promoted to signers or used for new
   inventory trust. Bundles are needed only for initial enrollment, re-enrollment,
   recovery, or after the rotation support window.

### 4.4 Traffic collection

```mermaid
flowchart LR
    subgraph Egress["Egress node (active, every 2s)"]
        PROXY["egress-proxy (UID 10002)<br/>HY2 + GOST SOCKS5<br/>no control tokens"]
        CTL["egress-ctl (UID 10003)<br/>counters + traffic/metrics/health/TLS"]
        C1["cgroup / interface counters"] --> RING["8-sample in-memory ring in egress-ctl"]
        PROXY -->|"poll loopback stats APIs 127.0.0.1:21090/21091 with proxy-owned secrets (optional proxy-stats.sock auxiliary/diagnostic only)"| RING
    end
    RING -->|"HTTPS GET /traffic on overlay :9100 (pinned SPKI + egress.metrics_token)"| COL["Traffic collector task (only when egress.phase=active)"]
    COL -->|"validate, normalize, dedupe by timestamp"| BUF["Single SQLite writer batch"]
    BUF --> DB[("control SQLite: traffic_samples + latest snapshot")]
    DB --> Q["Query service (5m/24h/7d/30d, device volumes)"]
    Q --> SSE["SSE hub / conditional GET"]
    SSE --> CLIENTS["Web, desktop, mobile"]
```

- While `egress.phase=active`, `egress-ctl` collects counters from `egress-proxy` by
  polling the loopback-only stats APIs `127.0.0.1:21090` (HY2 trafficStats) and
  `127.0.0.1:21091` (GOST API/metrics) with proxy-owned secrets (optional
  `proxy-stats.sock` is auxiliary/diagnostic only and not the sole stats source), and its own
  cgroup/interface probes every 2 seconds; Hysteria 2
  counters are attributed by
  authenticated device, GOST SOCKS5 counters by overlay client address resolved through
  inventory. Unknown addresses are aggregated only in the total. No collector polling runs
  while egress is `pending`; degraded egress marks traffic stale.
- Samples store raw deltas with elapsed time and added `covered_ms`; each valid delta adds
  `elapsed_ms` to its width buckets. A generation/clock change or counter rollback creates
  a gap (`null` rate), never a zero. A bucket point is returned only when `covered_ms >=
  min_bucket_coverage × width × 1000` (config default 0.90, range 0.50–1.00); otherwise the
  point is `null`. Totals remain exact observed bytes and gaps survive aggregation as
  missing buckets.
- The single-writer batch inserts raw (2 s), 1-minute, and 1-hour buckets in one transaction
  and updates the latest snapshot. Retention: 2 s buckets 15 min, 1 min buckets 25 h, 1 h
  buckets 31 days; configurable in the rendered control-plane config `control.toml`
  (generated from operator `deployment.toml`, see `10-deployment-and-operations.md`).
- Quota cycle uses vnStat's public-interface counters (configurable interface, cycle day,
  quota bytes). The UI displays the source and the window explicitly.
- SSE connections (`/api/v1/traffic/stream`) emit `traffic` events at the sampling cadence,
  `invalidate` events for inventory/access content changes (`inventory_rev`), and `reset`
  when `Last-Event-ID` predates the buffer; each connection revalidates the session on every
  tick and closes on logout or expiry. The hub caps connections (`traffic.max_streams=12`,
  one per session), uses per-stream queues of depth 4, sends 15 s heartbeats, and
  disconnects a slow consumer whose queue overflows (never silently drops events). Clients
  reconnect with backoff, `Last-Event-ID`, and a `reset` → history refetch.
- Egress traffic snapshots are fetched over HTTPS from `egress-ctl` at
  `egress.metrics_url = https://<egress-adopted-overlay-address>:9100/traffic` using the
  pinned SPKI learned during authenticated egress registration
  (`POST /internal/v1/egress/register`) and the separate `egress.metrics_token` (`/metrics`
  Prometheus and `/healthz` liveness share the listener); missing or
  mismatched tokens/pins fail closed, mark traffic stale, and set `egress.phase=degraded`
  in health while the last registered endpoint/pin/outbound remain in profiles (registered
  but failing; auth fails closed).

### 4.5 Remote desktop and file path

- Clients connect over the overlay to the managed host's `services/host-agent` on the
  host's Headscale-assigned address `:22380` (publickey-only). The target certificate and
  signed host policy are the only source of address, transport, and host key; clients
  verify the signed inventory, target certificate, and SSH host key before opening the
  transport. The host agent accepts the client's P-256 device key only when it appears in
  the current verified policy lease.
- The embedded SSH server implements only allowlisted requests: SFTP subsystem `sftp`,
  RFB relay subsystem `ownmesh-rfb`, host-owned transfer subsystem `ownmesh-transfer`, and
  fixed exec requests `file-op`, clipboard, and password-rotation. Generic `direct-tcpip`,
  `shell`, arbitrary exec, agent/X11 forwarding, and remote/Unix forwarding are not
  implemented. Every channel is owned by the authenticated SSH principal and tracked by
  the agent; closing the lease closes all channels and relays.
- **RFB guard.** `ownmesh-rfb` is terminated inside the host agent. It parses RFB 3.8
  post-authentication client messages and enforces the current signed policy for that
  principal. The post-authentication client allowlist explicitly permits `SetPixelFormat`
  (type 0) for view and control only with exact length 20, zero padding, and the fixed
  32-bpp true-colour client format (32 bits-per-pixel, depth 24, big-endian-flag 0,
  true-colour 1, red/green/blue-max 255, shifts 16/8/0, alpha ignored/zero); any other
  pixel format is rejected and closed. `SetEncodings` is allowed only for the guard
  allowlist: Raw (0), CopyRect (1), Hextile (5), Tight (7) with filter types 0–4 only,
  DesktopSize (−223), ExtendedDesktopSize (−308), Fence (−312), and the text extension
  only when clipboard is granted; it MUST NOT offer or accept Continuous Updates (−313),
  Tight JPEG/PNG subencodings, QualityLevel/CompressLevel, ZRLE/TRLE, or unknown
  encodings. It also permits `FramebufferUpdateRequest`, `Fence`, and the gated
  `KeyEvent`/`PointerEvent`/`ClientCutText`; `EnableContinuousUpdates` and unsupported
  messages remain rejected.
  View-only grants reject/close on any `KeyEvent`, `PointerEvent`, or
  `ClientCutText`; control grants allow input; `ClientCutText`/`ServerCutText` are enabled
  only when `remote=control && clipboard=true`; unsupported or invalid messages close the
  relay with a policy-violation audit. VncAuth is forwarded end-to-end to the local VNC
  server; the desktop Rust core terminates VncAuth before the post-authentication stream
  reaches the loopback bridge/patched noVNC, so VNC credentials never cross the WebView
  IPC boundary. Raw VNC (`127.0.0.1:5900`) is loopback-only and reachable only by the host-agent
  service identity (Unix socket or loopback restricted to the agent UID/group; host
  firewall blocks 5900 from overlay/LAN); no client can reach raw VNC. Clients use the same
  guard contract: 1.x does not negotiate or enable RFB Continuous Updates; Smooth,
  Balanced, and Low quality presets pace incremental `FramebufferUpdateRequest` at 60, 30,
  and 15 requested updates/s; Auto switches tiers with hysteresis; achieved cadence may be
  lower and is labeled as requested cadence, not a guaranteed frame rate. The desktop app
  ships only a first-party narrow patch of a pinned noVNC release under
  `apps/desktop/third_party/novnc/` (MPL-2.0 notices, patch file, build/verify script,
  patched source in repo/release source bundle; pin in `contracts/version.json`): the
  patch is limited to these four areas (canonical `SetPixelFormat` and colour decode,
  `SetEncodings` allowlist, disabling Continuous Updates, and request pacing) with no
  unrelated fork behavior; it emits the exact canonical `SetPixelFormat` (32 bpp, depth 24, little-endian,
  true-colour 1, maxima 255, red/green/blue shifts 16/8/0, zero padding, colour decode
  adjusted to match), offers exactly the allowlisted encodings/pseudo-encodings above,
  never sends or enables `EnableContinuousUpdates` even when advertised, and keeps
  request-based pacing; unmodified upstream noVNC is not shipped. Mobile native decoders
  compile the same canonical format and allowed encodings. Tests run the **actual packaged
  patched noVNC** through the Rust loopback WebSocket bridge and the real host-agent guard
  against real TightVNC/TigerVNC servers: exact `SetPixelFormat` bytes (shifts 16/8/0),
  exact `SetEncodings` list, absence of Continuous Updates/`EnableContinuousUpdates`,
  correct red/green/blue in the first frame, per-preset request pacing, clipboard gating,
  deterministic upstream-tag checkout + patch apply/compare, and packaged desktop
  release-WebView integration; mobile native decoders run the same guard-interop,
  allowlist, and colour tests.
- **Files.** SFTP is rooted to the user's home (Windows adapter: `/Shared`), with fixed
  `file-op` exec for managed mutations (mkdir, rename/move, copy, trash, restore). Path
  checks reject traversal, symlinks, hidden/ADS/reserved names where applicable.
  Uploads use the host-owned `ownmesh-transfer` subsystem (`begin`, `resume`, `write`,
  `commit`, `abort`, `status`): `begin` binds to the authenticated SSH principal, current
  files-write grant, target root, destination, and source metadata; the host allocates an
  opaque 128-bit `transfer_id` and a randomized `.ownmesh-part-<uuid>` temp in the
  destination directory (`0600`/exclusive), persists a minimal transfer record, and
  returns `transfer_id` plus server limits. `resume` is accepted only from the same
  authenticated principal/device binding and same destination/root; other principals or
  temp ids fail closed without oracle. `write` streams bounded chunks; `commit` makes the
  host close, read back/verify SHA-256, and atomically no-replace rename to the
  user-visible destination; `abort` removes the temp; `status` returns progress/prefix
  digest. Clients never send `.ownmesh-part-*` or `.ownmesh-trash*` paths: raw SFTP and
  fixed `file-op` reject hidden/temp/internal names and cannot read, rename, or delete
  another transfer's temp/trash metadata. Downloads use client-local temp files in the
  user-selected root (encrypted locator registry); remote reads use only regular files via
  SFTP/file-op. Journals store only encrypted locator fields and opaque root IDs
  (`local_root_id`, `local_rel_path_enc`, `remote_root_id`, `remote_rel_path_enc`,
  `transfer_id` for resumable uploads, plus `binding_hash`, `source_mtime_ns`,
  `source_size`, `chunk_ranges`, `prefix_sha256`); no host temp names are stored. The AEAD
  key lives in the OS vault/Keystore, and root registries map desktop folder paths, Android
  persistable SAF tree URIs, or HarmonyOS picker grants to root IDs. No plaintext paths or
  filenames are stored in journals. A missing or expired root/URI grant yields
  `needs_reselect` and the user re-selects the target; resume proceeds only if the
  recomputed binding hash and prefix digest match. Orphan cleanup is bounded to
  engine-generated client-local temp files in journal-referenced roots and to host
  transfer-record expiry; no arbitrary recursive scan. The shared engine borrows every
  supplied fd and duplicates it internally; the caller owns and closes its fds on success,
  failure, and cancellation.
- Mobile engines and desktop core expose the same logical state machine and limits from
  `contracts/protocol/`; golden vectors test password derivation, target proof fields,
  target-certificate canonicalization, JSON-object trust envelopes, inventory verification
  (status-bearing keys, pre-existing trust, authenticated catch-up for unseen successors
  from pre-existing eligible signers, mandatory active-plus-all-retiring dual-signing,
  forward-only transitions/permanent tombstones, content digest), host-policy and ticket
  envelopes (persisted-pin acceptance, unknown witness ignored, fail-closed malformed/
  duplicate/unknown fields), RFB message guard/SetPixelFormat/SetEncodings allowlist,
  colour decode, and request pacing,
  `ownmesh-transfer` framing and journal hashing, and text-sharing framing across
  languages.

### 4.6 Backup, maintenance freeze, and manifest

- **Orchestration.** Backup is executed by the host-side `meshctl backup` helper running
  as root/operator (or a dedicated backup service account with documented access), not by
  the control-plane API process. The API process does not receive the Headscale DB, egress
  TLS private keys, out-of-scope volumes, or the backup signing key. The helper has
  explicit local-volume access on the control node and the egress node; split profiles
  produce a composite backup with a shared `backup_id`. The audit-archive signing key
  (`purpose audit_archive`) is a separate control-plane read-only key at
  `signing/audit-archive-<kid>.key`. Backups include `control.db` with the sealed issued
  bootstrap bundle blobs and the instance master key; restore quarantine erases all
  restored issued bundle blobs under a new master epoch, forcing fresh enrollment bundles.
- **Freeze protocol.** The helper authenticates to the loopback ops listener
  (`127.0.0.1:8003`, bearer read-only immutable `secrets.dir/ops.token` at `0400`
  `10001:10001`, never in the writable `auth-secrets`/verifier store) and calls
  `POST /ops/v1/maintenance/freeze`, which sets `settings.maintenance_freeze` with
  `freeze_id` and `expires_at` (default 10 min, renewable). While frozen: API mutations
  return `503 maintenance_in_progress` (the sole maintenance error code; the
  `settings.maintenance_freeze` DB setting retains its name), SSE pauses, background
  writers and the collector
  pause, and the writer drains the current transaction; the response reports
  `inventory_rev`, the per-subject high-water snapshot, and freeze expiry. The helper then
  checkpoints/SQLite-backs-up `control.db` (consistent snapshot after freeze), **quiesces
  Headscale** (stop the Headscale container briefly and use the SQLite backup API/copy, or
  the documented upstream quiesce mechanism; no concurrent registration during the cut),
  snapshots `auth-secrets` and immutable roots (including the instance master key, with
  the sealed bootstrap blobs backed up inside `control.db`), and on the egress node the
  TLS state/volume. It then calls `POST /ops/v1/maintenance/thaw` and restarts Headscale.
  Crash-safety: freeze auto-expires at `expires_at` or on control restart; the helper
  retries/aborts idempotently, and a stale freeze is cleared with audit.
- **Manifest.** Artifacts are encrypted first, then ciphertext is hashed. The detached
  manifest includes `backup_id`, `created_at`, `format_version`, `schema_version`,
  `inventory_rev`, the per-subject high-water map, Headscale snapshot metadata, logical
  input hashes as needed, and for each encrypted artifact its name, byte size, and
  ciphertext SHA-256. It is signed with the dedicated backup signing key, which is
  host-side (`/etc/ownmesh/backup-signing-<kid>.key`, `0400`) and never in the API
  process. Host verification checks the signature and ciphertext hash/size without
  decryption. Restore enters quarantine and follows the quarantine flow in `10`; the
  helper restores both profiles' artifacts under the same `backup_id`.

## 5. Deployment topologies

### 5.1 Single-host profile (default for individuals)

```text
Internet ──443/tcp──▶ Caddy (network_mode: host; admin off; protocols h1 h2 only — no HTTP/3/QUIC, no UDP 443; wildcard TLS via DNS-01; :80→:443)
                    ├─ mesh.<domain> (public): /sub/*, /usage/*, /api/v1/well-known/mesh, GET /api/v1/bootstrap/{32hex}
                    │                         → Unix socket /run/ownmesh/control/app.sock
                    ├─ hs.<domain> (public): pinned Headscale node-control/Noise/DERP HTTP allowlist only
                    │                         → 127.0.0.1:8080
                    └─ admin.<domain>, internal.<domain> (overlay-only sources)
                                              → /run/ownmesh/control/app.sock
UDP 443 ───────────▶ egress-proxy (Hysteria 2, UID 10002) public wildcard 0.0.0.0:443/udp
Egress node (host network, both services in every profile):
  egress-proxy UID 10002: HY2 0.0.0.0:443/udp; GOST SOCKS5 21080/tcp + relay 21100-21199/udp on the
    adopted overlay address; UDS auth.sock/gost-auth.sock (+ optional proxy-stats.sock auxiliary/diagnostic only);
    loopback-only stats APIs 127.0.0.1:21090/21091 with proxy-owned secrets; no API/metrics tokens;
    outbound public Internet only (no client loopback exception)
  egress-ctl UID 10003 (+group ownmesh-egress): auth adapter, traffic/metrics/health 9100/tcp (/traffic,
    /metrics, /healthz) on the adopted overlay address, TLS/registration/renewal; narrow outbound only (loopback 8002,
    loopback 21090/21091 for local stats APIs, or overlay internal 443 + DNS)
Headscale: 127.0.0.1:8080; 127.0.0.1:50443 operator-private (may be disabled); STUN 3478/udp.
Caddy admin API: off (no 127.0.0.1:2019 listener); config changes: validate → atomic replace → restart.
Control-plane: app.sock (Caddy only), 127.0.0.1:8002 (egress auth, bearer token only,
ignores forwarded headers), 127.0.0.1:8003 (ops /healthz /readyz /metrics,
/ops/v1/maintenance/freeze|thaw, /ops/v1/egress/join-tokens, bearer ops.token; never routed).
All server containers use network_mode: host; no bridge-network assumptions remain.
Per-service UID/GID and mount ownership follow §3.0 (no blanket single owner).
```

The control node itself joins the overlay via its host overlay client as the host's single
`infrastructure` device (adopting the address Headscale assigns) before the control plane
renders any profile or DNS rule. In single-host mode both egress services (`egress-proxy`
and `egress-ctl`) are co-located and do not join a second overlay identity: SOCKS/relay
and metrics bind that same adopted address, while Hysteria 2 binds the separate public
wildcard `0.0.0.0:443/udp` (one overlay identity is not one listener address). The
admin and internal vhosts are reachable only from overlay sources. The public
`mesh.<domain>` serve set is exactly `/sub/*`, `/usage/*`, `GET /api/v1/well-known/mesh`,
and `GET /api/v1/bootstrap/<32 lowercase hex>`; all other public paths/API paths,
`/internal/*`, `/healthz`, `/readyz`, and `/metrics` return 404; the bootstrap lookup is
absent from admin/internal vhosts and never reachable through loopback listeners. The
`hs.<domain>` vhost routes only the pinned Headscale
node-control/Noise/DERP HTTP allowlist; gRPC management (`/headscale.v1.HeadscaleService/*`),
`/api/v1`, `/metrics`, `/debug`, `/swagger`, and unknown paths return 404. Only Caddy's
public TLS listener, that `hs.<domain>` allowlist, STUN, and Hysteria 2's UDP listener face
the public internet; Caddy never opens UDP 443/QUIC. There is no fixed control or egress
overlay address: in single-host
the egress shares the control infrastructure device's adopted address, and split egress
nodes are separate infrastructure devices with their own adopted addresses.

**Bootstrap order (non-circular).** Local secret/key generation, schema migration, and
seed → start Caddy (`admin off`, protocols `h1 h2`) and Headscale so `hs.<domain>` is publicly reachable →
control node joins the overlay and its address is adopted → start the control plane and
render addresses/DNS/templates (egress `pending`; `egress.metrics_url`/pin/SOCKS not
required; profiles carry `egress_available:false` and omit the egress outbound) → issue the
first bundle (sealed and durably committed before the locator/bundle is returned) → egress
node joins, obtains its adopted address, `egress-proxy` and `egress-ctl` start (two
Compose services, host network, distinct UIDs, shared `/run/ownmesh/egress`), `egress-ctl`
creates TLS key/cert and calls
`POST /internal/v1/egress/register` with one-time join token, service identity, adopted
address(es), SPKI pin/cert, metrics port, and node id; control verifies the address belongs
to the egress Headscale node, atomically stores endpoint/pin, sets `egress.phase=active`,
bumps `subscription_rev`, invalidates profiles, and starts collection. Registration failure
leaves egress `pending` and retries safely without inventing an address; `egress join`
starts both services and waits for ctl registration. Egress TLS renewal is managed by
`egress-ctl`: generate a new HY2/metrics pair in the writable `egress-tls` directory →
stage new SPKI pins with control (`POST /internal/v1/egress/tls`) → wait for pin
set/subscription propagation (≥ refresh interval or operator confirmation) → atomically
replace cert/key and signal `egress-proxy` reload over UDS → retire the old pin; any
failure keeps the old pair active (ctl uses its narrow outbound allowlist). A control
database restored from backup enters quarantine and follows
the reconciliation procedure in `04`/`10` before serving clients; see §8.

### 5.2 Split profile

The same container images are deployed as two or more nodes:

- **Control node:** Caddy (`admin off`, protocols `h1 h2`), control-plane, Headscale (host network), plus the
  control node's own `overlay-client` (`infrastructure`). Optionally Caddy also fronts the
  portal; no egress listeners. With `features.egress=true` it starts with
  `egress.phase=pending`: no `egress.metrics_url`, pin, or SOCKS endpoint is required,
  profiles omit egress and carry `egress_available:false`, Control health shows egress
  pending, and no collector polling runs until registration.
- **Egress node(s):** `egress-proxy` (UID 10002) and `egress-ctl` (UID 10003) run as two
  host-network services with distinct users and a shared `/run/ownmesh/egress`, plus its
  own `overlay-client` as a separate
  `infrastructure` device (distinct from the control node's identity and address); joins
  the overlay after the control node is ready, obtains its adopted overlay address(es) and
  TLS key/cert in its writable `egress-tls` directory, then `egress-ctl` calls the control node's
  `POST /internal/v1/egress/register` over the overlay (one-time join token plus service
  identity) with adopted address(es), metrics TLS SPKI pin/certificate, metrics port, and
  node id; the egress join/register helper starts both services and waits for ctl
  registration. Control verifies the address belongs to the egress Headscale node, atomically
  stores endpoint/pin, sets `egress.phase=active`, bumps `subscription_rev`, invalidates
  rendered profiles, and starts collection; failure leaves the phase pending and retries
  safely. The state survives restarts. Egress is reachable by clients over the overlay for
  SOCKS5 (`:21080/tcp` and relay `:21100-21199/udp` on the adopted overlay address) and
  via public wildcard `0.0.0.0:443/udp` for Hysteria 2; traffic/metrics/health `:9100/tcp`
  bind the adopted overlay address only (public HY2 reachability is independent of the
  adopted overlay identity; `/traffic` JSON for the control collector, `/metrics` Prometheus
  text, `/healthz` liveness; every request Bearer `egress.metrics_token` constant-time,
  `no-store`). `egress-ctl` calls the control node's
  `https://internal.<domain>/internal/v1/egress/auth` endpoint over the overlay using its
  `egress.service_token` and its narrow outbound allowlist; `egress-proxy` authenticates
  HY2 clients only over `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and GOST clients over
  `/run/ownmesh/egress/gost-auth.sock` (gRPC plugin), with loopback-only stats APIs
  `127.0.0.1:21090`/`:21091` protected by proxy-owned secrets and no client outbound
  loopback exception; control pulls traffic from `egress.metrics_url =
  https://<egress-adopted-overlay-ip>:9100/traffic` from `egress-ctl` over the overlay
  using the separate
  `egress.metrics_token` and the pinned SPKI (only while active). Wrong or missing
  tokens/pins return 401, auth is fail-closed with no positive cache, and health/traffic
  mark egress degraded.
- Hosts and clients are unchanged. Ports, tokens, endpoints, and addresses come from
  generated configuration and runtime adoption, not source code or preallocation. Control
  stores one egress registration (node address) and pins; the egress join/register helper
  starts both services and waits for ctl registration.

### 5.3 Development profile

`docker compose -f deploy/compose/compose.dev.yml up` runs control-plane with a fake
Headscale adapter, an in-memory/synthetic egress fixture, seeded demo data, and the Vite
dev server, using the same Unix-socket/loopback listener contract. It must not contain any
real domain, token, or user. All UI E2E tests run against this profile or static fixtures.

## 6. Repository layout

```text
ownmesh/
├─ LICENSE                         # GPL-3.0-or-later
├─ README.md / README.zh-CN.md
├─ CHANGELOG.md CONTRIBUTING.md SECURITY.md CODE_OF_CONDUCT.md
├─ SUPPORT.md TRADEMARK.md REUSE.toml
├─ THIRD_PARTY_NOTICES.md
├─ VERSION                         # single source of truth (SemVer)
├─ security/                       # release-key.pub, release-keys.json, disclosure metadata
├─ design/
│  └─ brand/                       # OwnMesh mark, wordmark, app icon, social card, brand sheet
├─ docs/
│  ├─ design/                      # this design set (English)
│  ├─ zh-CN/design/                # translated design set
│  ├─ adr/                         # architecture decision records (bilingual)
│  ├─ reviews/                     # self-review and external review records
│  └─ user-guide/, self-hosting/, development/, troubleshooting/  (bilingual user docs)
├─ contracts/
│  ├─ api/openapi.json             # exported from FastAPI in CI
│  ├─ bootstrap/                   # signed bootstrap bundle schema + examples
│  ├─ config/                      # deployment.schema.json, control.schema.json
│  ├─ protocol/                    # constants, state machines, transfer framing; vectors/ frozen JSON+signature suites
│  ├─ design/tokens.json           # design tokens source
│  ├─ i18n/glossary.json           # shared terminology
│  └─ version.json                 # schema versions + compatibility ranges
├─ apps/
│  ├─ web/                         # React admin console + shared UI; desktop-only routes build-gated
│  ├─ desktop/                     # Tauri app, Rust crates (russh + Signer), Windows/Linux packaging
│  │  └─ third_party/novnc/        # pinned upstream noVNC + first-party narrow patch, MPL-2.0 notices, patch/build scripts, patched source
│  ├─ harmony/                     # HarmonyOS app + native bridge + HAP build scripts (mandatory tag release build)
│  └─ android/                     # Kotlin/Compose app + JNI bridge + Gradle
├─ packages/
│  ├─ remote-go/                   # shared Go SSH/SFTP/RFB/transfer engine (C ABI + JNI)
│  ├─ guards/                      # optional WFP/nftables safety rails
│  └─ policy/                      # subscription templates and routing policy compiler
├─ services/
│  ├─ control-plane/               # FastAPI control plane (Python package)
│  ├─ egress-proxy/                # Hysteria 2 + GOST SOCKS5 only (UID 10002); no API/metrics tokens
│  ├─ egress-ctl/                  # auth adapter, traffic/metrics/health/TLS manager, registration/renewal (UID 10003)
│  └─ host-agent/                  # shared Go managed-host agent (Windows/Linux adapters):
│                                  #   SSH :22380, RFB guard (SetPixelFormat/SetEncodings allowlist), SFTP/files,
│                                  #   ownmesh-transfer subsystem, clipboard, monotonic policy lease,
│                                  #   persistent host-policy/password-ticket key pins (policy-keys.json)
├─ deploy/
│  ├─ compose/                     # host-network single-host + split compose (egress-proxy + egress-ctl, distinct users)
│  ├─ images/                      # Dockerfiles (control-plane, egress-proxy, egress-ctl)
│  ├─ deployment.example.toml      # documented configuration schema
│  └─ scripts/                     # bootstrap, secret generation, migration helpers
├─ tools/                          # meshctl CLI: bootstrap, egress join/register, Caddy config
│                                  #   validate/replace/restart, host-side backup/restore helper,
│                                  #   release signing, token sync, license/secret scans
├─ tests/                          # cross-component fixtures, golden vectors, e2e harness
└─ .github/                        # workflows, issue/PR templates, CODEOWNERS
```

### 6.1 Asset ownership rules

- Product source, deployment templates, synthetic fixtures, and governance files live in
  this repository. Real operator configuration, keys, subscriptions, device inventories,
  acceptance records from personal environments, agent-specific tooling, and host-side
  backup/audit-archive signing keys live outside.
- Generated files (API clients, token outputs, SBOM, release manifests) are produced by
  scripts and validated in CI; lockfiles are committed.
- Large native binaries are build artifacts, never committed. HarmonyOS and Android builds
  fetch pinned upstream sources or artifacts via checksum-verified scripts, or consume
  prebuilt native libraries produced by a documented CI job with SBOM and signature.
- The historical three-direction review demo artifact is not part of the product
  repository (it has been moved outside the repository); `design/brand/` remains the only
  design asset tree.
- `apps/desktop/third_party/novnc/` is first-party maintained source: a pinned upstream
  noVNC tag recorded in `contracts/version.json`, a narrow patch file plus deterministic
  build/patch-verify scripts, MPL-2.0 notices, and modified source shipped in the
  repository and release source bundle; the packaged desktop app uses only this patched
  noVNC.
- HarmonyOS tag builds are mandatory for every release tag on the self-hosted Windows
  runner/build machine (unsigned HAP with SBOM/provenance/source bundle; missing evidence
  is BLOCKED). PR checks are static; optional nightly smoke builds are a distinct,
  non-gating lane. Signing stays in the offline release-signing environment (ADR-0010).
- CI jobs and quality gates are defined in `12-quality-testing-release.md` §5 (the
  `host-agent` job covers both Ubuntu and Windows builds; §3.4 covers host-agent test
  coverage); governance and release custody follow `13-open-source-governance.md` §3/§6
  and ADR-0010; workstream ownership and milestones follow `14-delivery-roadmap.md`
  §1–§2.

## 7. Architecture decision index

| ADR | Decision |
|---|---|
| ADR-0001 | Clean new repository; whole-repository GPL-3.0-or-later; personal operations stay private |
| ADR-0002 | Control plane: Python 3.12 + FastAPI + SQLAlchemy/SQLite + Alembic; single deployable with background tasks |
| ADR-0003 | Runtime bootstrap and signed inventory; no deployment-specific values compiled into clients |
| ADR-0004 | Single-host Compose default (host-network + Unix-socket matrix, Caddy `admin off` with explicit `protocols h1 h2` and no HTTP/3/QUIC/UDP 443, per-service identities, egress split into `egress-proxy` UID 10002 and `egress-ctl` UID 10003 with shared `/run/ownmesh/egress`, `egress-tls` ownership, per-UID destination allowlists, HY2 public wildcard `0.0.0.0:443/udp` vs overlay-only SOCKS/relay/metrics, one overlay identity for the single-host server with co-located egress, pending→active egress) + split-node profile from the same images with separate control/egress identities; no bridge-network assumptions |
| ADR-0005 | Frontend: React 19 + Vite + TanStack Router/Query + CSS Modules + generated tokens + i18next |
| ADR-0006 | Mobile: native UI, shared Go remote engine, sing-box libbox/core; desktop keeps Rust core |
| ADR-0007 | Performance budgets are part of the definition of done; measure baseline, then optimize; `11-performance-engineering.md` is the single budget ledger (Track vs Gate per metric) |
| ADR-0008 | Visual and interaction direction: warm-orbit base with native mobile layout, grouped lists, and keyboard/density cues (`05-brand-identity-and-voice.md`, `06-design-system.md`, `07-ux-and-interaction.md`) |
| ADR-0009 | Rust terminates RFB authentication; WebView never receives desktop credentials; loopback token-bound single-use WebSocket RFB bridge to the first-party patched pinned noVNC at `apps/desktop/third_party/novnc/` (canonical `SetPixelFormat` shifts 16/8/0, guard-allowlisted encodings only, no Continuous Updates, request pacing, MPL-2.0 notices/source) with strict CSP |
| ADR-0010 | Build CI is unsigned; release manifest and platform packages are signed in an offline/HSM environment; publish job only verifies and releases |
| ADR-0011 | Signed inventory (per-subject `revision` + `sequence`, signed authority-key `status`, pre-existing trust verification with authenticated catch-up for unseen successor kids from pre-existing eligible signers, forward-only seen-key transitions and permanent `verify_only`/`retired` tombstones, mandatory signing by every active and retiring key during overlap, content digest excluding sequence/timestamps), target certificates (`revision` + `certificate_id`), bootstrap bundles (`purpose`, conditional `headscale_url`, 32-hex `bootstrap_id`, complete signed JSON ≤8 KiB, full signed-bundle fingerprint including `signature`) with compact 512-byte locator, sealed immutable AES-256-GCM issued-bundle storage under an HKDF key from read-only `master.key` with erasure/key-epoch/restore rules, and non-consuming public lookup, and host policies (object payload without `kid`, active-plus-all-retiring signing, persisted host-pin acceptance rules, durable host key pins, bounded monotonic lease) are canonical Ed25519 JSON-object documents bound to pinned authority keys; retired keys stay verify-only for unexpired certificates and are never re-promoted |

## 8. Failure modes and degradation

| Failure | Expected behavior |
|---|---|
| Headscale unreachable | Admin login and existing grants still work from DB; inventory freshness marked stale; enrollment/actions return a problem-details error; clients keep last signed inventory until expiry |
| Headscale assigns a conflicting or out-of-prefix address | Control quarantines the node, marks it ineligible for grants/profile rendering, shows the conflict in the UI, and never rewrites Headscale's allocation silently; operator resolves it in Headscale and control re-adopts. Configured prefixes outside `100.64.0.0/10` or IPv6 outside `fd7a:115c:a1e0::/48` (or not a /48–/64) are rejected at configuration validation before startup |
| Public `hs` management route or unknown path probed | Caddy returns 404 for `/headscale.v1.HeadscaleService/*`, `/api/v1`, `/metrics`, `/debug`, `/swagger`, and any path/method outside the pinned node-control/Noise/DERP HTTP allowlist; Headscale management gRPC listens only on operator-private loopback (or is disabled) and is never reachable through Caddy. Pinned real Tailscale clients still join and use DERP |
| Caddy configuration change fails | `meshctl`/operator validates the rendered config with `caddy validate`; failure leaves the previous config running and is reported. On success the file is atomically replaced and the Caddy service/container restarted; a failed restart is detected by public/overlay HTTPS vhost checks and `meshctl status`, and the previous validated config is restored. No admin API exists to bypass this path (`admin off`) |
| Caddy tries HTTP/3/QUIC or UDP 443 | Caddy configures `protocols h1 h2` explicitly in every profile (TLS HTTP/1.1 + HTTP/2 only; no HTTP/3, no QUIC, no UDP 443). UDP 443 belongs solely to `egress-proxy` Hysteria 2 on the public/wildcard listener (`0.0.0.0:443/udp`); tests start Caddy and HY2 together, assert UDP socket ownership via `ss`/process, no Caddy UDP 443, Caddy HTTPS h1/h2, and a real external HY2 authentication through UDS/ctl/control while SOCKS/traffic/metrics stay overlay-only |
| Adjacent host-network process attempts Caddy admin calls | No Caddy admin listener/port/socket exists in any profile (`admin off`); configuration read/write/load/stop attempts from Headscale/egress/other containers fail. `app.sock` remains the only Caddy→control path |
| Control-plane restart before durable security commit | `synchronous=FULL` prevents acknowledging a security change that can roll back; on startup the DB is reconciled against outbox/Headscale and pending work resumes idempotently |
| Backup and restore | Backup is orchestrated by the host-side `meshctl backup` helper (root/operator), never the API process: it freezes via loopback `POST /ops/v1/maintenance/freeze` (read-only `secrets.dir/ops.token` in the immutable secrets root), checkpoints/SQLite-backs-up `control.db` (including sealed issued bootstrap bundle blobs), briefly quiesces Headscale for a consistent cut, snapshots secrets/immutable roots (including the instance master key) and egress TLS state, encrypts artifacts, hashes ciphertext, signs a detached manifest with the host-side backup key, and thaws/restarts Headscale. Split profiles produce one composite backup under a shared `backup_id`. A restored instance enters quarantine (egress auth denied, host-policy leases empty, admin restore notice); `meshctl restore --quarantine` rotates target-authority, host-policy, and password-ticket keys, revokes sessions/pending challenges, forces new bundles/re-enrollment, erases all restored issued bootstrap bundle blobs under a new master-key epoch, reconciles Headscale nodes (removing unconfirmed nodes), rotates the instance master (new egress epochs), and only then lifts quarantine. No silent resume and no preservation of client/host high-water marks without re-authorization |
| Backup freeze timeout, restart, or helper death | `settings.maintenance_freeze` auto-expires at `expires_at` (default 10 min, renewable) or on control restart; helper retries/aborts idempotently and a stale freeze is cleared with audit. Headscale is restarted; manifest verification fails if ciphertext hash/size or signature does not match |
| Egress pending (clean start or join not yet registered) | `egress.phase=pending`: control starts without `egress.metrics_url`/pin/SOCKS endpoint; rendered profiles omit the egress outbound/SOCKS endpoint and carry `egress_available:false` (overlay-only, stable ETag); Control health shows egress pending; no collector polling. `egress-proxy` and `egress-ctl` start together; registration failures (`egress-ctl` → `POST /internal/v1/egress/register`) leave the phase pending and retry safely; no placeholder URL/address is invented. On successful registration control verifies the address belongs to the egress Headscale node, atomically stores endpoint/pin, sets `active`, bumps `subscription_rev`, invalidates profiles (which gain egress), and starts collection |
| Egress TLS renewal or pin staging fails | `egress-ctl` generates a new HY2/metrics key+cert only in the writable `egress-tls` directory by temp+fsync+atomic rename, stages new SPKI pins via authenticated `POST /internal/v1/egress/tls`, waits for pin set/subscription propagation (≥ refresh interval or operator confirmation), atomically replaces cert/key, signals `egress-proxy` reload over UDS, then retires the old pin. Any staging/renewal failure leaves the old pair active; the old pin is removed only after the drain window |
| Egress metrics unreachable | `egress.phase=degraded` (registered but health/auth/collection failing): last registered endpoint/pin/outbound remain in profiles, auth fails closed, traffic live state becomes stale (`stale=true`), chart shows gaps; subscriptions remain served from last cached render; admin health shows degraded. `egress-ctl` serves `/traffic` JSON (the collector source at `egress.metrics_url = https://<adopted-egress-overlay-address>:9100/traffic`), `/metrics` Prometheus text, and `/healthz` on the adopted overlay address `:9100` (every request Bearer `egress.metrics_token` constant-time, `no-store`); `egress-proxy` stats are polled from loopback-only `127.0.0.1:21090`/`:21091` with proxy-owned secrets, and optional `proxy-stats.sock` is auxiliary/diagnostic only and not the sole stats source |
| Egress auth unreachable | `egress-ctl` auth adapter/UDS unreachable or control denies: `egress-proxy` denies all new proxy authentications (fail closed); existing connections may continue until closed; health shows error/degraded |
| Egress split/firewall violation attempt | `egress-proxy` (UID 10002) holds no API/metrics tokens or control credentials; its outbound firewall denies all loopback, RFC1918 private, link-local, CGNAT/overlay, multicast, metadata (`169.254.169.254/16`) and host-local destinations, allowing public Internet only (its loopback-only stats APIs `127.0.0.1:21090`/`:21091` with proxy-owned secrets are inbound listeners, not an outbound exception); client requests through the proxy to loopback/control 8002/8003/overlay internal/admin/LAN/private/metadata/link-local/multicast fail. `egress-ctl` (UID 10003) reaches only loopback `127.0.0.1:8002` or `[::1]:8002` (single-host), loopback `127.0.0.1:21090`/`127.0.0.1:21091` for local proxy stats APIs with secrets, overlay `internal.<domain>` TCP 443 (split), and DNS UDP/TCP 53; it has no public inbound beyond overlay `:9100` (`/traffic` JSON, `/metrics` Prometheus, `/healthz`; Bearer `egress.metrics_token` constant-time, `no-store`) and local UDS (`auth.sock`, `gost-auth.sock`, optional `proxy-stats.sock`, and connecting `proxy/control.sock`). `/run/ownmesh/egress` is `0750` `10003:ownmesh-egress`, sockets `0660`, ctl accepts only peer UID `10002`; `/run/ownmesh/egress` is local (no IP loopback exception). `egress-tls/hy2/` is group-readable by proxy; `metrics/` only by ctl |
| Host policy fetch or verification fails | Hosts verify at least one valid signature under a persisted pre-existing pinned host-policy key; unknown/unpinned witness signatures are ignored; malformed signature encoding, duplicate kids, unknown envelope/payload fields, invalid key objects, or payload/pin mismatch fail closed. Missing state with stale installation pins or corrupt persisted pins fail closed and require re-enrollment. Last valid signed lease remains authoritative only until the monotonic deadline `fetch_start + (expires_at − issued_at)` (signed duration ≤300 s, default 120 s; wall-clock skew/steps ignored). On expired deadline, clock-step detection, or resume without a suspend-inclusive monotonic clock, all OwnMesh SSH sessions/channels/relays close before further I/O and new authentications are denied; grants stay memory-only and a restart requires a fresh nonce-bearing lease |
| Target disabled or revoked | Signed empty-grant policy during the bounded drain window if reachable, otherwise lease expiry closes all channels/relays; raw VNC stays loopback-only; clients stop polling and require a `reauth` bundle on re-enable |
| Disabled device enable or reset-enrollment | `proxy_only`: enable is allowed without a Headscale node and restores `active`; valid overlay node/addresses: enable allowed; both require a new `reauth` bundle because clients stopped polling on 404. Missing/invalid overlay node: enable returns `409 device_state_invalid` with `recovery:"reset-enrollment"`; UI never offers an impossible `enroll`. Fresh `reset-enrollment` (from `disabled`, never `revoked`) revokes tokens/credentials/keys/certificates/grants/sessions, enqueues node deletion/egress kick/host revoke, clears pinned addresses, sets `pending` (same id/name), and returns metadata only; operator/UI then calls `enroll` for a new one-time bundle |
| Bundle replay or expiry | First pending profile consumes the bundle atomically (a prior public lookup never consumes), erases the sealed blob (`erased_at=now`, ciphertext NULL, audit metadata only), and replay returns `409 bootstrap_consumed`; expired/unused bundles fail validation; consume/supersede/expiry/revoke/reset/restore erasure makes the public lookup uniformly 404; operator issues `enroll` (pending device only) or `rotate-token` (`reauth`) |
| Bootstrap locator or public lookup failure | Malformed/legacy locators, `s`/`b`/`f` mismatch, fingerprint mismatch, signature/bundle validation failure, or >8 KiB input show a stable error (`bootstrap_invalid`/`bootstrap_fetch_failed`) and store no trust; lookup returns no-store signed bundle JSON only for `status='issued'` with `erased_at IS NULL`, unexpired, and device status in `{pending, active}`; unknown/expired/consumed/superseded/revoked/disabled/erased/not-issued lookup states are uniformly 404 from the public `mesh` vhost with `no-store`, no ETag, no cookie/CORS and redacted path/ID, while network/TLS failures surface `bootstrap_fetch_failed`; admin/internal/ops/egress never expose the lookup |
| Bootstrap sealed-store integrity failure | A missing sealed blob for an issued row, ciphertext/nonce/AAD tamper, or `bundle_sha256`/byte-length mismatch fails closed: never regenerate or return unverified bytes; public retrieval returns uniform 404 and the inconsistency is audited (internal 500 for write-path/consistency failure). The stored signed bytes are immutable; authority-key rotation while issued does not alter them; master-key rotation erases old-epoch issued blobs in the rotation transaction; restore quarantine erases all restored issued blobs under the new master epoch |
| Retired/verify-only authority signature appended to inventory | Envelope signatures are witness carriers only: extra signatures from retired, verify-only, or unauthorized keys are ignored whether valid or invalid and never add eligibility. A signed transition `verify_only`/`retired` → `active`/`next`/`retiring`, a changed key for an existing `kid`, a new `kid` reusing a tombstoned `kid`, or a non-monotonic status is rejected as equivocation and the client fails closed |
| Offline client missed successor announcement | A payload authenticated by a pre-existing eligible signer (`active` or `retiring` in persisted client state) may introduce an unseen successor directly as `active`, `retiring`, `verify_only`, or `next` (or record an unseen `retired` tombstone); during overlap every active and every retiring authority key MUST sign, so a K0-only client returns while K1 is active and K0 retiring, accepts K1 and its reissued certificates, and later rejects K0-only inventory after K0 moves to `verify_only`/`retired`. A new kid listed as `active`/`retiring` in a payload verified only by witnesses or with no pre-existing eligible signer is rejected; `verify_only`/`retired` tombstones and their public-key bindings are permanent and never resurrected; `next` cannot sign until activated; `verify_only` verifies only unexpired certificates |
| Inventory issuance for another subject | No re-sign, no invalidation, no SSE `invalidate`, and no disconnect for unrelated subjects; only relevant grant/target/key changes affect a session |
| Fresh step-up failed | Sensitive endpoint returns `403 fresh_login_required`; UI opens the step-up dialog preserving drafts and retries once after success; trusted-key-only sessions are never Fresh. Wrong password/TOTP or replayed TOTP from an existing valid session returns `403 step_up_failed` (generic, rate-budgeted) and rate limits return `429 rate_limited`; both stay inline in the dialog with session/CSRF/drafts preserved. Only `401 session_invalid` (genuinely invalid/expired session) triggers global sign-in |
| Host offline | Device status offline; remote/file attempts fail before password prompt with a clear offline state; existing sessions disconnect on transport loss |
| Target certificate revoked or changed | Clients reject connection, invalidate cached target entry, and require refreshed signed inventory; host agents close affected active channels/relays within lease/30 s when online; `revision` must increase for a new certificate |
| Grant revoked or downgraded | Signed inventory `inventory_rev`/per-subject issuance updates and clients close sessions on the next relevant refresh; host agents close affected channels/relays on the next verified policy/lease (within 30 s online) and never maintain SSH key files |
| Raw VNC or SSH bypass attempt | Host firewall blocks VNC from overlay/LAN; the agent implements no shell/exec/forwarding beyond the allowlist; the RFB guard closes invalid or policy-violating relays with an audit record |
| Invalid RFB client message or pixel format | Guard admits `SetPixelFormat` only with exact length 20, zero padding, and the fixed 32-bpp true-colour format (shifts 16/8/0); `SetEncodings` only for the allowlist Raw (0), CopyRect (1), Hextile (5), Tight (7) filter types 0–4 only, DesktopSize (−223), ExtendedDesktopSize (−308), Fence (−312), and text extension only when clipboard is granted; any other pixel format/encoding, `EnableContinuousUpdates`/Continuous Updates (−313), Tight JPEG/PNG subencodings, QualityLevel/CompressLevel, ZRLE/TRLE, or unsupported message closes the relay with audit. `FramebufferUpdateRequest`, `Fence`, and gated input/clipboard are permitted |
| Desktop patched noVNC negotiation | Only the pinned upstream + first-party narrow patch at `apps/desktop/third_party/novnc/` ships (MPL-2.0 notices, patch/build scripts, patched source in repo/release source bundle); the patch emits exact canonical `SetPixelFormat` shifts 16/8/0 with matching colour decode, offers only guard-allowlisted encodings, never sends/enables Continuous Updates even when advertised, and keeps request pacing. Tests run the actual packaged noVNC through the Rust loopback WebSocket bridge and real host-agent guard against real TightVNC/TigerVNC servers: exact `SetPixelFormat` bytes, exact `SetEncodings` list, no Continuous Updates/`EnableContinuousUpdates`, correct red/green/blue first frame, pacing per quality preset, clipboard gating, deterministic patch apply/compare, and desktop release-WebView integration |
| Client-supplied temp path or cross-transfer access | Clients never send `.ownmesh-part-*`/`.ownmesh-trash*`; raw SFTP and fixed `file-op` reject hidden/temp/internal names. `ownmesh-transfer` binds `transfer_id` and temp to the authenticated SSH principal, device, files-write grant, root, and destination; another principal's `transfer_id`/temp fails closed without oracle. Host verifies SHA-256 readback and commits with atomic no-replace; expiry/cleanup policy removes stale transfers |
| SSH host key mismatch | Hard failure with fingerprint mismatch explanation; no "trust anyway" shortcut |
| Profile final phase not observed within 60 s | Client keeps polling with bounded jittered backoff and shows "pending activation"; it never registers a second node or switches to an unvalidated profile; operator can inspect the pending headscale node in the admin UI |
| Client backgrounded | Polling/SSE pauses (web); mobile VPN continues under system rules with dataTransfer/foreground notification; UI state re-syncs on resume |
| Disk full / SQLite busy | Control plane returns 503 with retry-after and logs; collector skips batch rather than corrupting data; existing samples remain readable; security writes fail closed rather than committing partially |
| Upgrade failure | Compose keeps previous image tag; database migrations are forward-only with a pre-migration backup taken through the host-side helper; rollback procedure documented and tested |

## 9. What changes from the legacy repository

| Legacy state | Target state |
|---|---|
| 55 tracked files, mainline code untracked | One clean baseline commit containing all product source and lockfiles |
| `mesh/` combined script toolbox with hard-coded paths/domains | `services/control-plane` package + adapters + generated config; no personal defaults |
| Five SQLite files with ad-hoc `CREATE TABLE IF NOT EXISTS` | One control database with Alembic migrations and explicit backup/restore |
| `admin_web` + `admin_control` + `portal` + collector as per-request processes | One FastAPI control process with background tasks and in-process cache/SSE hub |
| Devices, addresses, trust anchors compiled into desktop/Harmony | Bootstrap bundle + runtime signed inventory, verified against pinned authority key |
| Separate Windows and Linux host scripts with system SSH gates and key files | One shared `services/host-agent` (Go) on both platforms: in-process SSH `:22380`, allowlisted channels, RFB guard, policy lease; no shell/forwarding/direct-tcpip |
| Reachable Caddy admin API (`:2019`) on the shared host network, public Headscale management gRPC | Caddy `admin off` (no `:2019`; validate + atomic replace + restart only); public `hs` vhost limited to pinned node-control/Noise/DERP routes; management gRPC loopback-only or disabled |
| Ad-hoc backup scripts and in-process API backup assumptions | Host-side `meshctl backup` helper (root/operator) with freeze/thaw, Headscale quiesce, ciphertext manifest, and host-side signing key |
| Only legacy Android subscription flow | Native Android app in `apps/android` sharing `packages/remote-go` with HarmonyOS |
| No CI, no LICENSE, no bilingual docs | GPL-3.0, CI gates, governance files, bilingual design and user docs |
| Old Tailscale/Mihomo fallback in main tree | Moved to private archive; migration notes only |
