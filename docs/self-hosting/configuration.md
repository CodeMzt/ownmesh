# Configuration

English · [简体中文](../zh-CN/self-hosting/configuration.md)

OwnMesh configuration is split into three layers: the operator's `deployment.toml`,
non-secret rendered runtime files plus `.env`, and the per-host secret tree. This page covers
the first two and the DNS/TLS decisions that affect them. The secret tree is summarized here
and detailed in [design 10 §2.2 and §3.2](../design/10-deployment-and-operations.md).

Sources of truth: [`deploy/deployment.example.toml`](../../deploy/deployment.example.toml),
[`deploy/control.example.toml`](../../deploy/control.example.toml),
[`contracts/config/README.md`](../../contracts/config/README.md), and
[`tools/meshctl/README.md`](../../tools/meshctl/README.md). The current CLI is a skeleton:
commands and flags below exist; check `meshctl <command> --help` for the exact surface.

## Files

| File | Role |
|---|---|
| `deployment.toml` | Operator input (`schema = 1`), validated against `contracts/config/deployment.schema.json`. Never contains secrets |
| `<state_root>/config/` | Rendered runtime files from `meshctl config render` or `meshctl bootstrap --apply` |
| `.env` | Generated, secret-free Compose interpolation file (`0640` root:docker on hosts); hand edits are detected (`CFG095`) and discarded |
| `deploy/images.lock.example.toml` | Example image lock with **synthetic, unresolved** digests (`resolved = false`) — flagged `CFG092` until replaced with real release digests |
| `deploy/compose/compose.{single-host,split-control,split-egress}.yml` | Generated Compose projects; a test asserts they match the renderer, so edit the renderer, not the YAML |

## Creating and editing `deployment.toml`

```sh
sudo install -d -m 0750 /srv/ownmesh
meshctl config init --out /srv/ownmesh/deployment.toml
```

`config init` writes a commented example (including when `--out` is an existing directory, it
writes `deployment.toml`). It refuses to overwrite an existing file without `--force`. The
checked-in example uses `example.test`; replace every value with your own.

Key fields (the full schema and constraints live in `contracts/config/`):

| Section | Fields and constraints |
|---|---|
| `instance` | `domain` (apex; every host is a strict subdomain), `portal_host` (`mesh.<domain>`), `headscale_host` (`hs.<domain>`), `admin_host` (`admin.<domain>`), `internal_host` (`internal.<domain>`), `egress_host` (`egress.<domain>`), `timezone` (IANA, default `UTC`), `acme_email` |
| `overlay` | `ipv4_cidr` `/16`–`/24` inside `100.64.0.0/10` (default `100.64.0.0/16`); `ipv6_cidr` `/48`–`/64` inside `fd7a:115c:a1e0::/48` (default and required); `magic_dns_suffix` (`.internal` only, default `mesh.internal`); `derp_region_code` |
| `ports` | `http` 80, `https` 443, `hy2_udp` 443, `stun_udp` 3478 (`0` disables), `socks_tcp` 21080, `socks_udp_range` `21100-21199`, `egress_metrics` 9100 |
| `control` | `internal_url` (overlay base), `egress_auth_url` (single-host loopback `http://127.0.0.1:8002/internal/v1/egress/auth`; split must use `https://internal.<domain>/internal/v1/egress/auth`), `audit_retention_days` (default 180) |
| `egress` | `tls_mode` (`pinned-self-signed` default; `acme` is the other documented mode), `allow_private_targets` **must be `false`** (rejected otherwise), `blocked_ports` (default `[25, 465, 587]`) |
| `traffic` | `sample_seconds` (default 2), `quota_bytes` (`0` disables), `quota_cycle_day` 1–28, `quota_interface`, `collector_stale_after` (≥ 3 × `sample_seconds`, default `8s`), `retention.raw`/`.minute`/`.hour` (`15m`/`25h`/`31d`) |
| `profiles` | `template_dir` (default `/etc/ownmesh/profiles`), `refresh_interval` 15m–24h (default `1h`) |
| `paths` | `state_root` (default `/srv/ownmesh`), `backup_dir` (not inside `secrets_dir`), `secrets_dir` — absolute, local, no symlinks |
| `tls` | `provider` `acme` (default) or `internal-ca`; `[tls.acme] mode = "wildcard-dns-01"` (the only supported ACME mode), `dns_provider` (must be compiled into the selected Caddy image; example uses `rfc2136`) |
| `features` | `egress`, `embedded_derp`, `clash_subscription` |

Rules enforced by validation:

- Unknown keys are rejected. Removed keys (`overlay.control_address`, `overlay.egress_address`,
  `server.bind`, `server.internal_bind`, `server.behind_proxy`, `server.trusted_proxies`, and
  any address-preallocation key) report `CFG040`. There are no overlay address keys: Headscale
  assigns addresses and OwnMesh adopts them.
- Hosts must be distinct strict subdomains of `instance.domain`; the four origins must be
  distinct; `admin`/`internal` names must not have public records (checked by `doctor` in the
  target design).
- TOTP has **no config toggle**: it is required whenever `admin.totp` exists in the
  auth-secrets directory. Removing the seed file is the only way to disable it.
- `egress_auth_url` must match the profile: the loopback URL is rejected for split profiles
  (`CFG034`); split profiles require `https://internal.<domain>/internal/v1/egress/auth`.

## Validate and render

```sh
# Strict validation (schema, semantic rules, render self-checks, Compose invariants)
meshctl config validate --strict --config /srv/ownmesh/deployment.toml --profile single-host

# Render non-secret runtime files
meshctl config render --config /srv/ownmesh/deployment.toml \
  --out-dir /srv/ownmesh/config --profile single-host \
  --http-gid <ownmesh-http-gid> --egress-gid <ownmesh-egress-gid> \
  --image-lock /path/to/images.lock.toml
```

`config validate` checks the schema, unknown/removed keys, hosts, overlay prefixes, origins,
ports, TTL/retention, paths, ACME mode/provider, and rejects secret-looking values. `--strict`
also renders in memory, validates the rendered `control.toml` against
`contracts/config/control.schema.json`, self-checks Caddy (`admin off`, `protocols h1 h2`, no
UDP/2019/8003, portal allowlist, `hs` allowlist, overlay source matcher), checks Compose
invariants, image-lock digests (`sha256:<64hex>`, no `:latest`), and the rendered egress plan
(UID split 10002/10003, HY2 public wildcard UDP, loopback-only stats 21090/21091, ctl allowlist,
firewall deny ranges). When Docker is available it also runs `docker compose config --quiet`;
otherwise it warns `CFG090`. `--json` returns `{code, path, message, hint, severity}`.

On the checked-in synthetic example, strict validation **succeeds with four warnings**:
`CFG092` (image lock digests are synthetic and unresolved), `CFG091` twice (skeleton GIDs
21001/21002 were not supplied), and `CFG090` (Docker not available, Compose config skipped).

`config render` writes into `--out-dir`: `control.toml`, `caddy/caddy.json`,
`headscale/{config.yaml,allowlist.json}`,
`egress/{egress-proxy.toml,egress-ctl.toml,firewall-matrix.json,firewall.nft}`,
`overlay/join.template.json`, `.env`, `deployment.lock.json`, `render-report.json`, and copies
of the three Compose files under `compose/`. It never generates, reads, or embeds secrets. GIDs
persist across renders through `deployment.lock.json`. Hand edits to `.env` are flagged
(`CFG095`) and discarded.

`meshctl bootstrap --apply` also renders config into `<state_root>/config` after generating
the secret tree; see [Install and bootstrap](install-and-bootstrap.md).

## Images and the image lock

- Deployments must reference images by digest from a signed release manifest; never `:latest`.
- `deploy/images.lock.example.toml` is a placeholder with `status = "synthetic-example-unresolved"`
  and `resolved = false`. Every strict validate/render flags it as `CFG092`; it must be
  replaced with the real release image lock before deploying.
- `.env` records the image references plus non-secret values (profile, state root, hostnames,
  ports, group GIDs, deployment lock hash). It never holds tokens, keys, verifiers, or
  passwords.

## DNS, ACME, and internal CA

- **Public records:** `mesh`, `hs`, `egress` have `A`/`AAAA`. `admin` and `internal` have
  **none** and resolve only through signed overlay DNS rules delivered in bundles and
  subscription profiles. Do not create a public record for them, and do not use a public
  wildcard `A`/`AAAA` record.
- **Default TLS (`tls.provider = "acme"`):** one wildcard `*.<domain>` certificate via ACME
  DNS-01 covering `mesh`, `hs`, `admin`, and `internal`; this keeps overlay-only names out of
  Certificate Transparency logs. `tls.acme.mode = "wildcard-dns-01"` is the only supported mode;
  HTTP-01 and per-name DNS-01 for overlay-only names are not used. Renewal happens in-process
  in Caddy (starts 30 days before expiry) without config changes or an admin API. Renewal
  failure keeps serving the old certificate.
- **DNS provider credentials:** `meshctl bootstrap` writes a comment-only placeholder at
  `secrets/caddy/acme-dns.env` (`20001:20001`); the operator must populate the provider
  variables. The rendered Caddy JSON currently uses `{env.*}` placeholders for the `rfc2136`
  provider fields, and the pinned module's exact field names are **unverified**. The DNS
  provider must be compiled into the selected Caddy image (see
  `deploy/images/caddy/Dockerfile`); changing it requires rebuilding the image.
- **Internal CA (`tls.provider = "internal-ca"`):** lab/offline only. Caddy's internal CA signs
  all names; clients and hosts trust the CA delivered in bundles as `control_ca` (base64url
  DER). Never use it for a public deployment.
- **Caddy administration:** Caddy runs with `admin off`; there is no `127.0.0.1:2019` listener
  and no admin API. Configuration changes are validate → atomic replace → restart
  (`meshctl caddy apply-config` in the design; not implemented in the current CLI skeleton).
  Every server sets `protocols h1 h2`; HTTP/3 and QUIC are disabled and Caddy never opens UDP
  443 (that socket belongs to `egress-proxy` HY2).
- **Caddy vhost routing (target):** public `mesh.<domain>` serves only `/sub/*`, `/usage/*`,
  `GET /api/v1/well-known/mesh`, the exact `GET /api/v1/bootstrap/<32 lowercase hex>` lookup,
  and ACME; everything else 404. `hs.<domain>` proxies only the rendered pinned-version Headscale
  allowlist. `admin.<domain>` and `internal.<domain>` are overlay-source restricted.

## Egress TLS and pins

- Default `egress.tls_mode = "pinned-self-signed"`: HY2 and metrics/health use P-256
  self-signed certificates (365 days) generated into the writable `egress-tls` directory and
  pinned by SPKI SHA-256 in profiles. The HY2 pair is readable by `egress-proxy` through group
  `ownmesh-egress` (`hy2/` cert `0644`, key `0440`); the metrics pair is readable only by
  `egress-ctl` (`metrics/` dir `0700`, key `0400`).
- Same-key renewal at 30 days remaining keeps the pin stable. A new key is staged through
  control (`POST /internal/v1/egress/tls`, stage/retire), waits for propagation (at least
  `profiles.refresh_interval`, default 1 h, or operator confirmation), then the listener is
  reloaded over `control.sock` and the old pin retired. `egress-ctl` owns this workflow;
  `meshctl keys rotate egress-tls` only writes a staged-pin plan and exits 4.
- `meshctl bootstrap --with-egress` generates initial HY2/metrics pairs, SPKI `pins.json`, an
  independent proxy stats secret, and a local join-token file plus an integration plan noting
  that the control DB `egress_join_tokens` table must record its hash.
- ACME mode for egress certificates is documented in the design but not implemented in the
  egress module (`tls_mode = pinned-self-signed`); metrics key rotation requires a fresh
  authenticated registration with a new join token.

## Secrets (summary)

| Location | Content |
|---|---|
| `<state_root>/secrets/` (`0700`, files `0400`, per-service owner) | `master.key`, `signing/{host-policy,password-ticket,target-authority,audit-archive}-<kid>.key`, `ops.token` (`10001:10001`; never in auth-secrets), `headscale.api_key`, egress token copies (`secrets/control/`, `secrets/egress/` — only `egress-ctl` gets the egress copies), `caddy/acme-dns.env` (`20001:20001`), `overlay/control_url` (`20003:20003`), `egress-proxy/stats.secret` (`10002`, `0440`) |
| `<state_root>/volumes/auth-secrets` (`0700`, files `0400`, `10001:10001`) | `admin.verifier` (Argon2id PHC), optional `admin.totp` |
| `/etc/ownmesh` (host-side only) | `backup-signing-<kid>.key` and `.pub.json`, `backup-encryption.key`; never mounted into containers |
| `<state_root>/egress-tls` | Egress P-256 cert/key pairs (writable by `egress-ctl` only) |

`meshctl bootstrap --apply` on Linux as root applies ownership/modes and can create missing
`ownmesh-http`/`ownmesh-egress` groups via `groupadd`; existing secrets are never overwritten.
On Windows/non-root runs POSIX modes and chown are best-effort and reported in `limitations`.
The backup encryption key is a host-local AES-256-GCM key, not the age identity shown in the
design example; see [Backup, restore, and keys](backup-restore-and-keys.md).
