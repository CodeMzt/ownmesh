# OwnMesh egress agent (`egress-ctl` + `egress-proxy`)

Go 1.24.5 module implementing the OwnMesh egress node processes in the split
model of `docs/design/10` §1.1/§4.5, `docs/design/03` §3/§5, `docs/design/04`
§3.2/§7.6 and the G3-04/G3-06/G4-01 decisions:

| Process | UID:GID (+ group) | Role |
|---|---|---|
| `egress-ctl` | `10003:10003` + `ownmesh-egress` | auth adapter (`auth.sock`, `gost-auth.sock`), metrics/health HTTPS on the adopted overlay IP (`:9100`), registration, TLS manager + pin-staged renewal, traffic sampler polling the proxy's loopback stats APIs. Holds `egress.service_token`, `egress.metrics_token` and the one-time join token (file paths only). |
| `egress-proxy` | `10002:10002` + `ownmesh-egress` | Supervises pinned Hysteria 2 (public wildcard UDP) and GOST v3 SOCKS5/relay (adopted overlay IP only). No tokens or control credentials. Forces client authentication through `auth.sock`/`gost-auth.sock`, serves `control.sock` for TLS reload, exposes loopback-only stats APIs consumed by `egress-ctl`. |

**UIDs are assigned by the container/Compose `user:` field.** The code never
calls `setuid`/`setgid`; configured UIDs are used for peer-credential checks
and diagnostics only.

> **Verification status.** Everything in this module is unit/integration tested
> with real Go code, real Unix sockets and fake upstream children
> (`go test ./...`). The environment used for development has **no Docker, no
> Linux kernel firewall, and no Hysteria/GOST binaries**. Therefore the
> following are **rendered/validated but NOT runtime-verified** and remain M0.5
> gates: real Hysteria 2.14.0 / GOST 3.3.3 binaries and generated configs,
> real per-UID nftables/iptables enforcement, real Linux `0750/0660/0440/0400`
> ownership matrix under Compose, real `SO_PEERCRED` across UIDs, and real
> overlay/public networking. See [Unverified items / M0.5 checklist](#unverified-items--m05-checklist).

---

## 1. Layout

```
services/egress-agent/
├── cmd/egress-ctl/          # main: --config, --print-firewall-plan nft|iptables, --version
├── cmd/egress-proxy/        # main: --config, auth-helper subcommand, --version
├── internal/
│   ├── authclient/          # control-plane HTTP client (auth/register/tls), fail-closed
│   ├── authserver/          # auth.sock HTTP adapter, gost-auth gRPC plugin, HY2 command helper
│   ├── config/              # strict TOML configs (ctl + proxy) + validators + stats-auth descriptor
│   ├── ctlapp/              # egress-ctl runtime wiring (registration, renewal, sampling, servers)
│   ├── firewall/            # nftables/iptables per-UID plan generator
│   ├── fsutil/              # atomic temp+fsync+rename helpers
│   ├── gostplugin/authproto/ # vendored MIT proto from github.com/go-gost/plugin v0.8.1
│   ├── logx/                # JSON logger with credential redaction
│   ├── metrics/             # Prometheus registry + HTTPS server + SPKI-pinned cert reload
│   ├── proxy/               # egress-proxy runtime: child supervisor, control.sock handler
│   ├── proxycfg/            # Hysteria/GOST config renderer + fail-closed auth validators
│   ├── proxyctl/            # control.sock protocol (client/server)
│   ├── state/               # egress-state/state.json (no secrets)
│   ├── stats/               # HY2/GOST loopback pollers, sampler ring, /traffic schema, aux push
│   ├── tlsmgr/              # P-256 pairs, SPKI pins, atomic install/rollback, renewal workflow
│   ├── testutil/
│   └── uds/                 # safe UDS listen/unlink, SO_PEERCRED checker, filtered listener
├── deploy/                  # example TOML configs + reference Compose snippet (not authoritative)
├── firewall/                # generated reference plans from deploy/egress-ctl.example.toml
└── go.mod / go.sum
```

Dependencies: `github.com/BurntSushi/toml`, `gopkg.in/yaml.v3`,
`golang.org/x/sys` (SO_PEERCRED on Linux), `google.golang.org/grpc` +
`google.golang.org/protobuf` (GOST gRPC plugin server).

---

## 2. Paths, ownership and UDS matrix

Bootstrap/install (`meshctl`, Compose) creates the directories; the processes
enforce/check what they own. Rendered configs set `identity.egress_gid` to the
GID allocated for `ownmesh-egress` at install.

| Path | Mode / owner | Created by | Used by |
|---|---|---|---|
| `/run/ownmesh/egress` | `0750` `10003:ownmesh-egress` | install/bootstrap (ctl creates if missing) | traverse for proxy (group `r-x`), rw for ctl |
| `/run/ownmesh/egress/auth.sock` | `0660` `10003:ownmesh-egress` | ctl (unlink stale socket + listen) | proxy connects (HY2 helper); ctl accepts only peer UID `10002` |
| `/run/ownmesh/egress/gost-auth.sock` | `0660` `10003:ownmesh-egress` | ctl | GOST gRPC plugin; ctl accepts only peer UID `10002` |
| `/run/ownmesh/egress/proxy-stats.sock` | `0660` `10003:ownmesh-egress` | ctl (optional auxiliary) | optional stats push from UID `10002` |
| `/run/ownmesh/egress/stats-auth.json` | `0640` `10003:ownmesh-egress` | ctl (generated, secrets inside) | ctl polling + proxy rendering; no control tokens |
| `/run/ownmesh/egress/proxy` | `0750` `10002:ownmesh-egress` | **bootstrap only** (proxy refuses to start if missing, G4-01) | proxy owns/creates socket + configs |
| `/run/ownmesh/egress/proxy/control.sock` | `0660` `10002:ownmesh-egress` | proxy (unlink + rebind on every start) | ctl connects; proxy accepts only peer UID `10003` |
| `/run/ownmesh/egress/proxy/generated/{hysteria.yaml,gost.yaml,hy2-auth.sh}` | dir `0700`, yaml `0400`, sh `0500` | proxy | upstream children + Hysteria command auth; contain only ephemeral stats secrets |
| `/var/lib/ownmesh/egress-tls` | `0750` `10003:ownmesh-egress` | ctl | writable only by ctl |
| `…/egress-tls/hy2/` | dir `0750`, cert `0644`, key `0440` (group `ownmesh-egress`) | ctl | proxy reads cert+key read-only |
| `…/egress-tls/metrics/` | dir `0700` `10003`, cert `0644`, key `0400` | ctl | ctl only |
| `/var/lib/ownmesh/egress-state/state.json` | dir `0700`, file `0600` | ctl | registration/TLS pin status only (no secrets) |

Peer-credential checks: Linux uses `SO_PEERCRED`; any lookup failure, error or
non-Linux platform **fails closed** (all peers rejected). Tests inject a
`PeerUIDProvider`; a Linux-only test exercises real `SO_PEERCRED`.

Secrets custody: `egress-ctl` alone receives `egress.service_token`,
`egress.metrics_token` and the join token (read-only files, multi-line overlap
supported for the two tokens; the first line is current). `egress-proxy` never
receives them. Logs redact credential-like fields and inline `Bearer …` values.

---

## 3. Configuration

Copy `deploy/egress-ctl.example.toml` and `deploy/egress-proxy.example.toml`.
Both loaders are **strict TOML**: unknown keys, inline secrets or missing
required values fail startup. Key rules enforced by validation:

* `egress-ctl`: `ctl_uid`/`proxy_uid` distinct non-zero; `overlay_ipv4` required
  and inside the configured `overlay_prefixes` (default `100.64.0.0/10`,
  `fd7a:115c:a1e0::/48`, canonical ranges only); `metrics_bind` must equal an
  adopted overlay IP (default = `overlay_ipv4`) and can never be wildcard,
  RFC1918 or public. Loopback metrics bind is accepted **only** with
  `allow_loopback_metrics_for_tests = true`. `control.base_url` is a loopback
  `http://127.0.0.1:<port>`/`http://[::1]:<port>` origin (single-host) or an
  `https://internal.<domain>` DNS origin (split; IP literals rejected; optional
  `ca_file`/`server_name`). `auth_timeout_ms` ≤ 2000 (default 1000).
  `egress.profile` (`single-host` default, or `split`) must agree with the
  control origin style (loopback http ↔ single-host, https ↔ split) and drives
  the firewall plan shape; `egress.transport` (`both` default, `hy2`,
  `socks5`) is the registration transport submitted to control.
  `stats.*_poll_url` must be plain HTTP on `127.0.0.1:<port>` with paths
  `/traffic` and `/metrics`.
* `egress-proxy`: `listeners.overlay_ip` is the adopted overlay IPv4 (SOCKS
  bind = `overlay_ip:21080`, UDP relay range `21100-21199`); `hy2_listen` is
  `0.0.0.0:443`, `[::]:443` or a public unicast IP (never loopback/RFC1918/
  overlay/link-local/multicast); `stats.*_stats_bind` must be
  `127.0.0.1:<port>` (defaults `21090`, `21091`, distinct); `egress_resolver`
  is a public unicast IP on port 53 (host stub/private resolvers rejected);
  `paths.config_dir` and `control_socket` must live inside `paths.proxy_dir`
  (the only writable mount); `reload.mode` ∈ `hot|signal|restart`.

Environment variables are only used for `OWNMESH_LOG_LEVEL`; no secrets or
overrides come from environment variables.

---

## 4. egress-ctl

Startup order (`ctlapp.New` → `Run`): load tokens → load/recover state → ensure
TLS pairs (generate 365-day P-256 self-signed if missing/corrupt) → create
runtime dir + `stats-auth.json` → build metrics registry/server → bind UDS
servers + `metrics_bind:metrics_port` HTTPS listener → start sampler,
registration loop, renewal loop.

### 4.1 `auth.sock` HTTP JSON protocol

* Listener: Unix stream socket `0660`, only peer UID `proxy_uid` (10002).
* Exactly two routes: `POST /auth/hy2` and `POST /auth/socks`. Anything else
  is `404`; non-POST is `405`. POST only.
* Request: `Content-Type: application/json`, `Content-Length` in `1..4096`, no
  `Transfer-Encoding`, no `Content-Encoding`. Body (strict JSON, unknown fields
  rejected, no trailing data):
  `{"protocol":"hy2"|"socks5","username":"<device_id>","password":"<credential>"}`.
  `protocol` must match the path (`hy2` for `/auth/hy2`, `socks5` for
  `/auth/socks`). Username 1..128, password 1..512 printable non-space bytes.
* Adapter calls control `POST /internal/v1/egress/auth` with
  `Authorization: Bearer <current egress.service_token>` and body
  `{"protocol":"hy2"|"socks5","username":...,"password":...}` (rebuilt request,
  no forwarded/caller headers, no cookies, timeout `auth_timeout_ms`, no
  redirects, proxy env ignored, response ≤ 64 KiB).
* Response: `200 {"ok":true,"id":"<device_id>"}` only for control HTTP 200 with
  `ok=true` and non-empty `device_id`; every other outcome (deny, 401/429/5xx,
  timeout, malformed, unreachable) is `200 {"ok":false}` (fail closed, no
  oracle). Malformed requests get `400/415` with `{"ok":false}`. All responses
  are `Cache-Control: no-store`.
* Hysteria auth string: `device_id:credential` (`docs/design/03` §3.2). The
  proxy helper splits at the first `:` and posts `/auth/hy2`.
* Nothing is cached; each request asks control. Credentials and usernames are
  never logged; only protocol + outcome (+ device id/epoch on allow) are logged.

### 4.2 `gost-auth.sock` gRPC plugin

GOST v3.3.3 only supports HTTP/gRPC authenticator plugins addressed over TCP;
HTTP plugins cannot dial Unix sockets. To keep the proxy's "no loopback egress"
firewall intact, `egress-ctl` serves the upstream GOST gRPC authenticator
service on `gost-auth.sock`:

* Proto: `proto.Authenticator/Authenticate` from `github.com/go-gost/plugin`
  **v0.8.1** (MIT), vendored unmodified under `internal/gostplugin/authproto`
  (upstream requires Go 1.26; generated code only uses gRPC v1.32+ APIs).
* Proxy config: `authers[].plugin: {type: grpc, addr: unix:///run/ownmesh/egress/gost-auth.sock}`.
  (gRPC-Go's built-in `unix:` resolver supports this form; verified only with
  our own gRPC client in tests — real GOST binary validation is M0.5.)
* Server requires peer UID `proxy_uid`, verifies `service == "ownmesh-socks5"`,
  validates credential lengths, calls the same fail-closed authorizer with
  protocol `socks5` and a 2 s deadline (a decision arriving after the deadline
  never authorizes), returns `{ok, id: device_id}`; control/transport errors
  are `ok=false` (no gRPC error/oracle).

### 4.3 Registration (`POST /internal/v1/egress/register`)

* Bearer service token; body (exact key set, matching the control plane):
  `{"join_token","node_id","addresses":{"ipv4","ipv6"?},"metrics_port","spki_sha256","certificate_pem","transport"}`.
  `spki_sha256` + `certificate_pem` are the **metrics** pair (matching
  `egress.spki_sha256` in `docs/design/02` §3.1/§4.2; its IP SANs include the
  declared adopted addresses). `transport` is the registered proxy transport
  `both | hy2 | socks5` from `egress.transport` (default `both`; this is
  distinct from `egress.profile = single-host|split`, which selects the control
  origin style and firewall plan shape and is **not** sent to control). The
  join token is a 43-char unpadded base64url string; agent version is sent as
  `User-Agent`.
* The join token is read from `secrets.join_token_file` at each attempt; it is
  never logged. A missing file leaves the node pending/failed without calling
  control and is retried with backoff (`registration.retry_min_ms/retry_max_ms`).
* Control returns `{phase:"active", subscription_rev, metrics_url}`; the
  control-plane implementation returns `metrics_url = https://<ip>:<port>/traffic`,
  i.e. its collector polls **`GET /traffic`** with the metrics bearer token on
  the pinned metrics certificate. `egress-ctl` records whatever URL control
  returns.
* On success the local state records active registration, subscription
  revision and `metrics_url` (atomically persisted), then the current **HY2**
  pin is staged through `/internal/v1/egress/tls` (`action:"stage"`) and must
  appear in the returned `pin_set`; otherwise staging is retried.
* Restart with an active, matching registration (node id, addresses, metrics
  port/pin) skips both register and initial pin staging — no second join token
  is consumed. If the metrics key pair had to be regenerated the pin no longer
  matches and a fresh authenticated registration (new join token) is required;
  a regenerated HY2 key re-runs only pin staging.

### 4.4 TLS manager and pin-staged renewal

Pairs are ECDSA P-256, self-signed 365 days (`tls.cert_validity_days`),
renewed inside `tls.renew_before_days`. `tls_dir` is ensured with `0750`,
`hy2/` `0750`, `metrics/` `0700`; files are written temp+fsync+rename with the
modes in §2.

HY2 key rotation (`RenewalManager.RenewHY2`):

1. Generate new P-256 pair (current: default), no file changes yet.
2. `POST /internal/v1/egress/tls {action:"stage", spki_sha256:<new pin>}`;
   response `pin_set` must contain the new pin.
3. Wait for propagation (`tls.drain_mode = "wait"` sleeps `tls.drain_wait_s`,
   which in production must be ≥ `profiles.refresh_interval`; or
   `"operator-confirm"` waits until `tls.operator_confirm_file` contains the
   staged pin or `confirm:<pin>` / `confirm`).
4. Atomically replace `hy2/key.pem` then `hy2/cert.pem` (snapshot kept).
5. Signal `egress-proxy` reload over `control.sock`. On failure the old pair is
   restored, reload is re-issued for the old pair, the new pin is retired as
   compensation and the old pin is never retired; the error is returned.
6. `POST /internal/v1/egress/tls {action:"retire", spki_sha256:<old pin>}`. A
   retire failure does not undo the rotation: the old pin stays in
   `state.tls.pending_retire` and is retried on later ticks/restart.

Metrics certificate renewal is **same-key**: SPKI pin stays equal to the pin
recorded at registration, so no control pin update is needed. The HTTPS
listener reloads via `GetCertificate` after the files are atomically replaced.
Metrics key rotation is not automatic: it changes the pin and requires a fresh
authenticated registration (documented limitation; rotate during a
re-registration window). ACME issuance is not implemented in this module
(`tls_mode = pinned-self-signed`).

Crash leftovers: a `staged` pin recorded in state without an installed pair is
retired best-effort on the next renewal loop start.

### 4.5 Metrics / health / traffic HTTPS (`metrics_bind:metrics_port`)

* Binds the adopted overlay IP only (never `0.0.0.0`/private/public; double
  checked in `metrics.NewServer`). TLS uses `egress-tls/metrics/` (TLS ≥ 1.2,
  P-256, SPKI pin from registration). No pprof by default; `debug.pprof_bind`
  is loopback-only when explicitly enabled.
* `GET /healthz` — no token, lightweight liveness:
  `200 {"status":"ok","service":"egress-ctl","version":"..."}`, `no-store`.
* `GET /metrics` — `Authorization: Bearer <egress.metrics_token>`; all
  configured token lines are compared via SHA-256 digests and
  `subtle.ConstantTimeCompare` with no early exit. Missing/wrong token → `401`
  + `WWW-Authenticate`. Returns Prometheus text (`text/plain; version=0.0.4`,
  `Cache-Control: no-store`) with:
  `ownmesh_egress_uptime_seconds`, `ownmesh_egress_build_info`,
  `ownmesh_egress_auth_requests_total{protocol,outcome}`,
  `ownmesh_egress_auth_request_duration_seconds_{sum,count}`,
  `ownmesh_egress_registration_phase{phase}`,
  `ownmesh_egress_registration_active`,
  `ownmesh_egress_registration_attempts_total{outcome}`,
  `ownmesh_egress_proxy_stats_polls_total{protocol,outcome}`,
  `ownmesh_egress_proxy_stats_stale{protocol}`,
  `ownmesh_egress_proxy_tx_bytes{protocol}` / `_rx_bytes`,
  `ownmesh_egress_proxy_counters{protocol}`,
  `ownmesh_egress_proxy_stats_aux_pushes_total{protocol}`,
  `ownmesh_egress_tls_spki_info{pair,spki_sha256}`,
  `ownmesh_egress_tls_cert_not_after_timestamp_seconds{pair}`,
  `ownmesh_egress_tls_staged_pin{pair}`, `ownmesh_egress_tls_pending_retire_pins`,
  `ownmesh_egress_tls_renewals_total{outcome}`, `ownmesh_egress_goroutines`.
  Device ids are never Prometheus labels.
* `GET /traffic` — same bearer token; JSON sampler document for the
  control-plane collector (`docs/design/03` §5.1/§5.2):

```json
{
  "at": 1765000006,                 // unix seconds aligned to the sample interval (2 s)
  "generation": "…32 hex…",         // sha256[:16] of boot id + stats secrets; changes on reboot/regeneration
  "clock": 8.0,                     // sender monotonic seconds
  "cycle": {"start": 1764547200, "end": 1767225600, "quota_bytes": 0},
  "counters": {
    "hy2":   {"<device_id>": {"tx": 1024, "rx": 512}},
    "socks": {"<client_ip>": {"tx": 0, "rx": 0}}
  },
  "earlier": [ /* up to ring_size-1 previous samples, ascending by at */ ]
}
```

  **Counter direction**: `tx` = server → client (client download / down),
  `rx` = client → server (client upload / up), matching Hysteria
  trafficStats naming. HY2 keys are authenticated device ids (the id printed by
  the command helper); SOCKS keys are overlay client IPs because GOST labels
  metrics by `client` address (control resolves them via inventory).
  `503 {"error":"no_samples_yet"}` before the first complete tick.
* All other paths `404`; non-GET/HEAD `405`.

### 4.6 Stats pipeline (lead decision 2026-12-14)

`egress-proxy` binds Hysteria `trafficStats` and GOST `metrics` to
`127.0.0.1:21090` and `127.0.0.1:21091` with two independent random secrets.
`egress-ctl` polls both every `stats.sample_interval_ms` (default 2 s, aligned)
and pushes the result into its ring (default 8). A sample is recorded only if
**both** sources answer; any failure leaves a gap (no zero-fill). Polls:
HY2 `GET /traffic` with the raw secret in `Authorization`; GOST `GET /metrics`
with HTTP Basic auth (`ownmesh` / secret), parsing
`gost_service_transfer_{output,input}_bytes_total{client=…,service=…}` by
client IP. Response bodies are capped at 4 MiB, counters at 100k keys.

`stats-auth.json` is generated by ctl (`0640`, ctl:ownmesh-egress) with
independent 32-byte hex secrets and the exact loopback listen addresses;
it is reused while the ports match. Proxy waits up to
`stats.stats_auth_wait_s` for it, refuses mismatching listeners, and copies the
secrets into its `0400` generated configs. Ephemeral stats secrets are the only
secrets shared with proxy and are not control credentials.

`proxy-stats.sock` is an **optional auxiliary** NDJSON push channel (ctl
creates/serves, peer UID 10002): one JSON object per line
`{"type":"stats","protocol":"hy2"|"socks","sample":{"at":…,"clock":…,"generation":"…","counters":{…}}}`,
≤ 1 MiB/line, unknown fields rejected, stale `at` rejected. Its latest counters
are merged only for aggregate metrics; the primary path is ctl polling.

### 4.7 Firewall plan CLI

```
egress-ctl --config deploy/egress-ctl.example.toml --print-firewall-plan nft --dns-resolver 1.1.1.1:53
egress-ctl --config deploy/egress-ctl.example.toml --print-firewall-plan iptables --dns-resolver 1.1.1.1:53
```

`--print-firewall-plan` loads and validates the ctl config, derives the plan
and prints it (rendering only; nothing is installed). Reference outputs from the
example config are committed under `firewall/` and checked by
`internal/firewall` tests. Matrix:

* `egress-proxy` (UID 10002, chain `egress_proxy_out` / `OWNMESH-PROXY-OUT`):
  IPv4 `0.0.0.0/8, 10/8, 100.64.0.0/10, 127/8, 169.254.0.0/16, 172.16/12,
  192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168/16, 198.18/15,
  198.51.100.0/24, 203.0.113.0/24, 224/4, 240/4` drop; IPv6 `::/128, ::1/128,
  ::ffff:0:0/96, 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, 2001:db8::/32,
  fc00::/7, fe80::/10, ff00::/8` drop; TCP and UDP dports `25, 465, 587`
  drop; then `accept`. **No loopback allow exists in the proxy chain** (auth
  and stats never use loopback from UID 10002).
* `egress-ctl` (UID 10003, chain `egress_ctl_out` / `OWNMESH-CTL-OUT`):
  accepts only configured DNS resolver(s) UDP/TCP 53, `127.0.0.1` TCP dports
  `21090, 21091`, and either loopback control port `8002`
  (`127.0.0.1` + `::1`, single-host) **or** TCP 443 inside the adopted overlay
  prefixes (split, no 8002 rule); final `drop`.

The generator unit tests assert rule order (all denies before any accept in the
proxy chain, allowlist-then-drop in the ctl chain) and CIDR/port coverage for
both backends and both control modes. Kernel execution is not tested here.

---

## 5. egress-proxy

`proxy.NewRuntime` validates config, requires the provider-created
`/run/ownmesh/egress/proxy` directory, reads the HY2 pair, renders + validates
the upstream configs and writes the artifacts into `proxy/generated/`. `Run`
unlinks/rebinds `control.sock` (`0660`, peer UID `ctl_uid`), serves it, starts
the children and blocks until shutdown (then stops children with signal/kill
and unlinks the socket).

### 5.1 Upstream rendering (pinned sources, not runtime-verified)

Hysteria 2.14.0 (`hysteria server -c <hysteria.yaml>`):

* `listen: <hy2_listen>` (public wildcard default `0.0.0.0:443`), `tls: {cert,key,sniGuard: disable}`
  (Hysteria re-reads cert/key on every handshake); `trafficStats: {listen: 127.0.0.1:21090, secret}`;
  `resolver: {type: udp, udp: {addr: <public resolver>, timeout: 4s}}`.
* `auth: {type: command, command: <generated>/hy2-auth.sh}` — the wrapper runs
  `<egress-proxy> auth-helper --socket <auth.sock> --protocol hy2 -- "$@"`;
  Hysteria calls `command addr auth tx` and allows only exit 0, using stdout as
  the client id. No loopback TCP is involved.
* `acl.rules`: (1) reject every non-public IPv4/IPv6 CIDR (same list as the
  firewall), (2) reject configured blocked ports, (3) unconditional direct.
* Renderer refuses to emit a config that does not pass `ValidateHY2Config`
  (`auth.type == command`, helper path, TLS paths, trafficStats secret, ACL
  present). If authentication config is missing/tampered, the proxy does not
  start (fail closed).

GOST 3.3.3 (`gost -C <gost.yaml>`, go-gost/x v0.28.1):

* One service `ownmesh-socks5`: `addr: <overlay_ip>:21080`, `listener.type: tcp`,
  `handler.type: socks5`, `handler.auther: ownmesh-auther`,
  `metadata: {udp: true, bind: false, publicAddr: <overlay_ip>, "udp.bindRange.min": 21100, "udp.bindRange.max": 21199, udpBufferSize: 65535}`
  (flat dotted keys are how v0.28.1 metadata lookup reads them),
  `resolver: ownmesh-resolver`.
* `authers: [{name: ownmesh-auther, plugin: {type: grpc, addr: unix:///…/gost-auth.sock}}]`;
  `resolvers: [{name: ownmesh-resolver, nameservers: [{addr: <public resolver>, timeout: 4s}]}]`.
* `metrics: {addr: 127.0.0.1:21091, path: /metrics, auth: {username: ownmesh, password: <secret>}}`.
* Renderer refuses wildcard SOCKS/metrics binds and any config whose SOCKS5
  handler does not force `ownmesh-auther` with the grpc UDS plugin.
* GOST has no destination ACL in this generated config; per-UID firewall rules
  are the enforcement layer for SOCKS/relay destinations (plus the non-loopback
  public resolver and the mandatory network policy). This is a documented gap
  vs. "proxy enforces its own ACL" for GOST and must be covered by M0.5
  firewall evidence (blocked port/private target tests).

UDP relay ports are chosen from `21100-21199` on the overlay IP by GOST's
`udp.bindRange`; BIND is disabled.

### 5.2 `control.sock` protocol and reload

One JSON line request / one JSON line response per connection (≤ 4 KiB
request, ≤ 64 KiB response):

* `{"command":"reload"}` → validates the HY2 pair from disk; then applies
  `reload.mode`:
  * `hot` (default): Hysteria picks up the new pair on the next handshake; no
    child restart/signal, recorded pin/expiry updated.
  * `signal`: sends `SIGHUP` to every child (POSIX only; Windows returns an
    error and callers should use `restart`/`hot`).
  * `restart`: stops and restarts all children (new PIDs).
  Success: `{"ok":true,"command":"reload","reloaded_at":…,"tls_pin":"…","tls_not_after":…,"mode":…,"children":[…]}`
  Failure (unreadable/mismatched pair, signal/restart error):
  `{"ok":false,"command":"reload","error":"tls_invalid: …"}` and the previously
  recorded pin remains active.
* `{"command":"status"}` → `ok:true` with `tls_pin`, `tls_not_after`,
  `reloaded_at`, `mode`, `children:[{name,running,pid,restarts,last_exit}]`.
* `{"command":"ping"}` → `{"ok":true,"command":"ping"}`.
* Unknown commands/fields → `ok:false` with `unknown_command`/`bad_request`.

Unexpected child exits are restarted with exponential backoff
(0.5 s → 15 s) and counted in `restarts`; missing/non-executable binaries fail
startup with a clear error naming the binary and path. On shutdown children get
`os.Interrupt`, then are killed after the grace period.

---

## 6. Build, run, and test

```
cd services/egress-agent
go build ./...
go test ./...
go vet ./...
GOOS=linux GOARCH=amd64 go build ./...
GOOS=linux GOARCH=arm64 go build ./...
GOOS=linux GOARCH=amd64 go vet ./...      # compiles Linux-only files/tests
```

Binaries:

```
egress-ctl   --config /etc/ownmesh/egress-ctl.toml [--log-level info]
egress-ctl   --config … --print-firewall-plan nft|iptables [--dns-resolver ip:53 ...]
egress-ctl   --version
egress-proxy --config /etc/ownmesh/egress-proxy.toml [--log-level info]
egress-proxy --version
egress-proxy auth-helper --socket /run/ownmesh/egress/auth.sock --protocol hy2 -- <addr> <auth> <tx>
```

Signals: `SIGINT`/`SIGTERM` trigger graceful shutdown for both processes.
`OWNMESH_LOG_LEVEL=debug|info|warn|error` (default `info`); logs are JSON lines
on stderr.

Tests (`go test ./...`) cover: config validation; UDS stale-socket
handling/rebind, peer checker abstraction and filtered listener; Linux-only
real `SO_PEERCRED` and POSIX permission assertions (skipped on Windows via
`runtime.GOOS`); control client success/deny/timeout/redirect/oversize/TLS-CA;
auth HTTP adapter limits/fail-closed/no-credential-logs, HY2 command helper,
GOST gRPC plugin (incl. timeout & peer rejection); TLS generation, validity,
modes, atomic install/restore, full renewal happy path and stage/verify/drain/
reload/retire failure paths, operator-confirm drain; metrics token constant-time
comparison, HTTPS server endpoints/pin/reload, bind restrictions; traffic
pollers/parsers, sampler ring/`earlier`/gap semantics, push protocol; proxy
config render + tamper validation + child specs; proxyctl protocol; firewall
rule-order/scope tests for nft and iptables in both modes and golden reference
files; child supervisor with a real fake child process (restart, signal,
restart-all, stop), runtime hot/restart reload, invalid TLS reload rejection,
clean socket rebind, peer rejection; full `ctlapp` integration with a mock
control plane, mock loopback stats APIs, fake proxy control socket, real UDS
auth/gRPC/stats clients, registration retry, restart without join token,
renewal success and reload-failure rollback.

---

## 7. Unverified items / M0.5 checklist

Honest list of what this environment could not execute (no Docker/Linux
firewall/Hysteria/GOST binaries), to be evidenced on Linux in M0.5:

1. **Real Hysteria 2.14.0** with the rendered `hysteria.yaml`: `auth.type:
   command` helper invocation (`addr auth tx` argument order, stdout id
   semantics), per-handshake certificate re-read after ctl replacement,
   `acl.rules` expression evaluation, `resolver` behavior, `trafficStats`
   `/traffic` JSON with the Authorization secret, `0.0.0.0:443/udp` bind,
   coexistence with Caddy (Caddy must not own UDP 443).
2. **Real GOST 3.3.3** with the rendered `gost.yaml`: gRPC plugin over
   `unix:///…/gost-auth.sock` (gRPC-Go unix resolver inside GOST), the
   `AuthenticateReply` id returned to logs/observer, SOCKS5 UDP ASSOCIATE on
   the overlay IP with relay ports `21100-21199` and `publicAddr`/`udp.bindRange.*`
   flat metadata keys of go-gost/x v0.28.1, `metrics` service Basic auth,
   `resolvers` usage for domain targets.
3. **Per-UID firewall**: installing the generated nftables/iptables plans on a
   Linux host with real UID 10002/10003 processes; verifying proxy can reach
   only public Internet (loopback/RFC1918/link-local/CGNAT/overlay/metadata/
   multicast/host-local/SMTP ports all rejected for both TCP and UDP, including
   DNS-rebinding attempts), and ctl reaches only configured DNS:53, loopback
   `8002`, `127.0.0.1:21090/21091` and (split) overlay internal TCP 443; cgroup
   / eBPF alternatives mentioned in design docs are not implemented here.
   `--print-firewall-plan` rendering only; no kernel test was run.
   GOST destination ACL relies on these rules (no GOST-native ACL generated).
4. **Compose / image**: `deploy/compose.egress.example.yaml` is a reference
   snippet only. Real image digest pinning, `/run/ownmesh/egress` and
   `proxy/` directory creation/ownership (`0750 10003:ownmesh-egress`,
   `0750 10002:ownmesh-egress`), TLS volume modes, read-only rootfs, distinct
   `user:` values, tmpfs `/tmp`, capability drops and the generated config
   mounts are owned by the deployment workstream.
5. **Real UIDs and `SO_PEERCRED` across processes**: tests use the platform
   provider with the same UID (Linux-only test) and injected UID providers
   elsewhere; cross-UID acceptance/rejection on real Linux processes
   (10002↔10003) and socket permissions `0750/0660/0440/0400/0640` under real
   ownership require M0.5.
6. **Control-plane endpoints**: the real control plane must accept the exact
   payloads used here (`transport`: `both`/`hy2`/`socks5`; register uses the
   **metrics** SPKI/cert; initial + rotated **HY2** pins use `/internal/v1/egress/tls`
   stage/retire; auth `protocol` is `hy2`/`socks5`). Mock servers in tests
   follow our reading of `docs/design/02` §4.2/§4.4; align with the
   control-plane agent during integration.
7. **Control-plane traffic collector**: `/traffic` JSON field names/counter
   direction (`tx` = server→client/down, `rx` = client→server/up; HY2 keyed by
   device id, SOCKS keyed by client IP) and the UTC-month `cycle` (with
   `quota_bytes: 0` = unknown/unlimited) are this module's concrete encoding of
   `docs/design/03` §5.2 and must be matched by the collector. Prometheus
   `/metrics` is additive per lead's ruling.
8. **TLS**: no ACME issuance, no automatic metrics-key rotation (same-key cert
   renewal only; metrics key rotation requires re-registration with a fresh
   join token). Renewal drain in production must wait ≥ the subscription
   refresh interval or operator confirmation.
9. **Split deployment**: `ca_file`/`server_name` for `https://internal.<domain>`
   are implemented and unit-tested with a custom CA, but not against real
   Caddy/overlay.
10. **pprof** is off by default and only bound to loopback when configured; no
    runtime pprof exposure was tested.
11. **Firewall presence self-check**: `docs/design/10` §4.5 says egress services
    must fail startup if the per-UID firewall rules are missing. Neither process
    can portably inspect the host netfilter ruleset, so this module only renders
    the plan; `meshctl`/`doctor` and M0.5 must verify that the rules are
    installed and enforce startup ordering. This is a known gap.
12. **Crash windows**: renewal state is crash-recoverable for abandoned staged
    pins and for a crash after pair installation (previous pin queued for
    retirement on restart), but the two-file cert/key replacement is not a
    single atomic transaction across both files (key is written first, then
    cert; Hysteria fails handshakes rather than serving a mismatched pair).
    Pair installation is followed by a proxy reload before the old pin is
    retired; an unreachable proxy triggers rollback of both files.

## 8. Licensing note

`internal/gostplugin/authproto` contains unmodified generated code and
`auth.proto` from `github.com/go-gost/plugin` v0.8.1 (MIT); see the LICENSE
file in that directory and the repository `THIRD_PARTY_NOTICES.md`.
