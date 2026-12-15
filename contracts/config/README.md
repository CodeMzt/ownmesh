# Configuration contracts

Two JSON Schema (draft 2020-12) files define the operator and runtime configuration,
following `docs/design/10-deployment-and-operations.md` §3 and
`docs/design/02-control-plane-data-api.md` §3. Both reject unknown keys at every level
(`additionalProperties: false`).

| File | Validates | Example |
|---|---|---|
| [`deployment.schema.json`](deployment.schema.json) | Operator-edited `deployment.toml` (`schema = 1`) | [`../../deploy/deployment.example.toml`](../../deploy/deployment.example.toml) |
| [`control.schema.json`](control.schema.json) | Rendered runtime `control.toml` read by the control plane | [`../../deploy/control.example.toml`](../../deploy/control.example.toml) |
| [`guard-policy.schema.json`](guard-policy.schema.json) | Optional per-host WFP/nftables guard policy JSON (`15-guards.md` §2) | [`examples/guard-policy.linux.example.json`](examples/guard-policy.linux.example.json), [`examples/guard-policy.windows.example.json`](examples/guard-policy.windows.example.json) |

The example files are synthetic (`example.test`, no real domains, credentials, keys, or
deployment values) and are validated by `tools/check_contracts.py`.

## Render and validate pipeline

```text
deployment.toml --(meshctl config validate --strict: schema + semantic rules, no secrets)-->
    --> meshctl config render: control.toml + Caddy/Headscale/egress configs + generated .env
    --> validate control.toml against control.schema.json + startup self-check
    --> containers start (read-only rootfs; mounted config)
```

- `deployment.toml` is the operator input; `meshctl config init` generates it, validates it
  with unknown-key rejection, and `meshctl config render` derives per-service runtime files.
  Rendering never generates, reads, or embeds secrets.
- `control.toml` is the control plane's non-secret runtime configuration. Operators normally
  edit `deployment.toml`; development/direct runs MAY author `control.toml` by hand. One TOML
  file is read at startup; unknown keys and unknown `MESH__*` variables fail startup.
- Precedence: `MESH__<SECTION>__<KEY>` (uppercase, `__` between section and key) > TOML >
  default. Arrays/booleans use JSON syntax, numbers TOML syntax. The only environment paths
  for secrets are `MESH__SECRETS__DIR` and `MESH__SECRETS__STATE_DIR`; secret **values**
  never come from TOML, environment, or the API.
- Deployment-specific keys have no usable default and fail startup if absent:
  `control.server.public_origin`, `server.portal_origin`, `server.internal_origin`,
  `server.headscale_url`, and `control.mesh.cidrs` (plus `instance.domain` and
  `instance.acme_email` in `deployment.toml`).

## `deployment.toml` → `control.toml` mapping

| `deployment.toml` | Rendered runtime value |
|---|---|
| `instance.domain`, `instance.admin_host`, `instance.portal_host`, `instance.internal_host`, `instance.headscale_host` | `control.server.public_origin = https://<admin_host>`, `portal_origin = https://<portal_host>`, `internal_origin = https://<internal_host>`, `headscale_url = https://<headscale_host>`; Caddy vhosts; Headscale allowlist selection. Defaults are `mesh.`, `hs.`, `admin.`, `internal.` subdomains of `domain`. |
| Fixed container listener matrix | `control.server.socket_path = /run/ownmesh/control/app.sock`, `egress_auth_bind = 127.0.0.1:8002`, `ops_bind = 127.0.0.1:8003`. No Caddy-facing TCP listener; ops never routed by Caddy. |
| `overlay.ipv4_cidr`, `overlay.ipv6_cidr`, `overlay.magic_dns_suffix` | `control.mesh.cidrs` (IPv4 first, optional IPv6), identical Headscale allocation prefixes, MagicDNS base suffix, profile DNS suffix. Infrastructure addresses are adopted from Headscale, never rendered from config. |
| `features.egress` | `control.egress.enabled`. A clean database with egress enabled starts in `egress.phase=pending`; `metrics_url`/`spki_sha256` stay empty until authenticated registration activates egress. |
| `ports.egress_metrics` | `control.egress.metrics_url = https://<adopted-egress-address>:<port>/traffic` only after activation. |
| `traffic.sample_seconds` | `control.traffic.collector_interval_s` (and egress sampling cadence). |
| `traffic.collector_stale_after` | `control.egress.stale_after_s`. |
| `traffic.retention.{raw,minute,hour}` | `control.traffic.retention_{raw,minute,hour}_s` (defaults 900, 90000, 2678400). |
| `traffic.quota_bytes`, `quota_cycle_day`, `quota_interface`, `instance.timezone` | Egress agent configuration and profile quota metadata; control stores/displays only the returned cycle snapshot. |
| `control.audit_retention_days` | `control.retention.audit_days`. |
| `instance.egress_host`, `ports.hy2_udp`, `ports.socks_tcp` | `control.egress.hy2_host`, `hy2_port` and `socks_port`. The first is public HY2 DNS/SNI. SOCKS always uses the adopted overlay address. |
| `profiles.resolver_ip` | `control.subscription.resolver_ip` and the Headscale global resolver. Mobile issuance requires a public unicast IPv4 resolver. An empty value keeps Headscale's previous default and disables mobile issuance. |
| `profiles.template_dir`, `profiles.refresh_interval` | `control.subscription.templates_dir`, `control.subscription.refresh_interval_s` (900–86400 s); refresh interval is embedded in rendered profiles. |
| `features.clash_subscription` | Subscription template selection. TOTP has no toggle: required whenever `admin.totp` exists. |
| `instance.*`, `tls.*`, `ports.*`, `egress.*`, `paths.*` | Caddy, Headscale, `egress-proxy`, `egress-ctl`, and secret mount rendering. Caddy uses `admin off`, explicit `protocols h1 h2` on every server, no HTTP/3/QUIC, and never binds UDP 443. |

Keys not listed (cache sizes, rate limits, logging, development flags, security TTLs)
keep their documented `control.schema.json` defaults or can be overridden only in
direct/development `control.toml`.

## Validation rules

Schema checks (unknown keys, types, enums, patterns, ranges) are necessary but not
sufficient. `meshctl config validate --strict` and `tools/check_contracts.py` also enforce:

- `instance.*_host` values are strict subdomains of `instance.domain`, distinct where
  required, lowercase, and without path/port/userinfo. `admin.<domain>` and
  `internal.<domain>` have no public DNS records.
- `overlay.ipv4_cidr` is network-aligned, `/16`–`/24`, inside `100.64.0.0/10`;
  `overlay.ipv6_cidr` is network-aligned, `/48`–`/64`, inside `fd7a:115c:a1e0::/48`
  (for example `fd00:64::/48` is rejected). Same bounds apply to `control.mesh.cidrs`.
- `overlay.magic_dns_suffix` ends in `.internal` and is never under `instance.domain`.
- `traffic.collector_stale_after >= 3 × sample_seconds`; `profiles.refresh_interval` is
  15m–24h; `traffic.retention.hour >= minute >= raw`; `quota_cycle_day` is 1–28;
  `stun_udp = 0` disables STUN; ports are in range and do not conflict.
- `egress.allow_private_targets` is always `false`; `true` is rejected.
- `paths.*` are absolute local paths, contain no `..`, and `backup_dir` is not inside
  `secrets_dir`; secrets are owned/moded per the per-service matrix in 10 §3.2 and are
  never validated as part of TOML.
- In `control.toml`: the four origins are distinct canonical origins; `http` requires
  `development.insecure_http = true` (which in turn requires a private socket directory or
  `dev_bind` on loopback); `egress_auth_bind != ops_bind`; `session_idle_s <= session_ttl_s
  <= 7 days`; `mesh.inventory_stale_s >= 2 × inventory_refresh_s`; `headscale.base_url` is
  loopback/private/overlay or empty; `db.auto_migrate = true` requires `insecure_http`;
  `development.fake_headscale`/`seed_demo` require `insecure_http`; egress `metrics_url`
  and `spki_sha256` are required once egress is active; `spki_sha256` is 43-character
  unpadded base64url.
- `.env` at `${state_root}/config/.env` is generated, secret-free (profile, state root,
  digest-pinned image references, hostnames/ports, group GIDs, deployment lock hash), and
  hand edits are discarded and flagged.

## Removed keys (explicitly rejected)

Unknown-key rejection rejects all of these; they have no fallback semantics:

- `deployment.toml`: `overlay.control_address`, `overlay.egress_address`, address
  preallocation keys, and any `server.*` listener keys.
- `control.toml`: `server.bind`, `server.port`, `server.internal_bind`,
  `server.internal_port`, `server.behind_proxy`, `server.trusted_proxies`,
  `mesh.address_index_min`, `mesh.address_index_max`, `db.backup_schedule_s`,
  `db.backup_freeze_timeout_s`. There is no `security.require_totp`,
  `traffic.quota_cycle_timezone`, or `egress.phase` config key (`egress.phase` is persisted
  database state).

Validation errors use stable codes, a field path, and a remediation hint, for example
`error[CFG014] overlay.ipv4_cidr: ...`; `meshctl config validate --strict --json` returns
`{code, path, message, hint}`. `meshctl config validate --strict` also rejects unpinned
image references, unsupported ACME modes, DNS providers absent from the selected Caddy
image, and missing/overbroad egress UID firewall rules; it should run
`docker compose config --quiet` on the rendered project and must redact secrets from
diagnostics.

## Fixed service identities and guard policy

Service UIDs, GIDs, group membership, and socket/TLS path ownership are **fixed runtime
identities**, not operator configuration keys; they are recorded as the
`x-ownmesh-fixed-identities` annotation in both schemas and enforced by
`tools/check_contracts.py`:

| Service | UID:GID | Supplementary group(s) | Notes |
|---|---|---|---|
| `control-plane` | `10001:10001` | — | rootfs read-only; socket dir `/run/ownmesh/control` `0750` `10001:ownmesh-http`; `app.sock` `0660` |
| `egress-proxy` | `10002:10002` | `ownmesh-egress` | HY2 + GOST SOCKS5 only; no tokens; owns `/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`) and creates/rebinds `control.sock` (`0660`, ctl peer UID `10003`) there |
| `egress-ctl` | `10003:10003` | `ownmesh-egress` | auth adapter, metrics/health `:9100`, registration/TLS; owns `/run/ownmesh/egress` (`0750`) and `/var/lib/ownmesh/egress-tls` (`0750`); `hy2/` key `0440` group-readable by proxy, `metrics/` dir `0700` ctl-only |
| `caddy` | `20001:20001` | `ownmesh-http` | `admin off`, explicit `protocols h1 h2`, no UDP 443 |
| `headscale` | `20002:20002` | — | loopback HTTP API/DERP, operator-private/disabled gRPC |
| overlay client | `20003:20003` | — | config-managed Headscale client with persistent state |

`ownmesh-http` and `ownmesh-egress` GIDs are allocated at install and recorded in the
generated `.env`; no image compiles node names, addresses, or keys.

Guard policy is separate from `deployment.toml`: guards are optional WFP/nftables safety
rails, disabled by default, configured by an administrator-owned JSON file per host and
validated against `guard-policy.schema.json`. The schema rejects unknown keys and enforces
platform-specific subject/interface shapes, rescue ports `{22, 443, 63333}`, a 64-hex
Ed25519 recovery key, and `mode = "block-except-allowed"`. Semantic checks (also in
`tools/check_contracts.py`) require `rescue.subject` to be included in `subjects`,
`rescue.ip` to be a unicast literal, Linux subjects to be non-zero UID/GID integers, and
Windows subjects to be absolute executable paths. The policy fingerprint is
`SHA-256(canonical_json(policy))`; recovery grants are signed with the offline recovery key
over `OwnMesh guard recovery v1\n` + canonical grant JSON, valid ≤300 s and single-use.
