# Install and bootstrap

English · [简体中文](../zh-CN/self-hosting/install-and-bootstrap.md)

This page walks from an empty Linux host to a prepared state tree using the commands that
exist today, and then describes the start-up flow from
[design 10 §2.4](../design/10-deployment-and-operations.md).

> **Current status (2026-12).** `meshctl bootstrap --apply` prepares the local state tree and
> rendered config; it does not by itself start Caddy, Headscale, the control plane, or the
> overlay client. Production images are reproducibly built offline (R9), a single-host public
> deployment has bounded acceptance evidence (R11), and an isolated-KVM split reboot/outage
> run has bounded evidence (R12) — see [docs/reviews](../reviews/m0.5-evidence-index.md).
> `meshctl` implements configuration validation/rendering, bootstrap, first-boot, `egress
> join-token`, `egress adopt`, the split `egress join` bundle/identity flow, backup/restore,
> and `doctor`. `meshctl egress register|status`, `device`, and `target` CLI commands remain
> explicit placeholders (exit 4). This is not a signed production installer; the full clean-host
> **M0.5 gate has not passed** ([m0.5-exit](../reviews/m0.5-exit.md)).

## 0. Get `meshctl`

No release artifacts exist yet (see [Install and verify](../user-guide/install-and-verify.md)).
For now run `meshctl` from the repository with Python 3.12:

```sh
py -3.12 -m venv .venv                                   # Windows; Linux: python3 -m venv .venv
.venv/bin/python -m pip install -r tools/meshctl/requirements.txt
PYTHONPATH=tools/meshctl .venv/bin/python -m meshctl --help
# or install the console script: .venv/bin/pip install -e tools/meshctl
```

The README also documents the Windows equivalents
([tools/meshctl/README.md](../../tools/meshctl/README.md)). When releases exist, the intended
procedure is: download `meshctl.pyz`, `SHA256SUMS`, `SHA256SUMS.sig`, `release-key.pub`;
verify the release-key fingerprint through an independent channel; verify the checksum
signature with `minisign` or OpenSSL; check hashes; then run ([security/README.md](../../security/README.md),
[design 10 §2.4](../design/10-deployment-and-operations.md)). Release verification tooling is
not shipped yet.

## 1. Host preparation

The design requires (target; values are examples):

```sh
sudo install -d -m 0750 /srv/ownmesh
```

`deploy/scripts/host-prep.sh` is the root helper that creates the `ownmesh-http` and
`ownmesh-egress` groups, bind-volume directories under the state root, and runtime directories
including `/run/ownmesh/control`, `/run/ownmesh/egress`, and the G4-01
`/run/ownmesh/egress/proxy` (`0750` `10002:ownmesh-egress`). `deploy/scripts/ownmesh-runtime.conf`
is a `tmpfiles.d` fragment to recreate `/run/ownmesh/*` at boot; replace the placeholder GIDs
with those recorded in `.env`. Both are review-before-running helpers and were **not executed**
in the repository test environment.

The exact directory tree the target expects:

| Path | Owner / mode | Notes |
|---|---|---|
| `<state_root>/config` | root-readable | Rendered config and Compose copies |
| `<state_root>/secrets` | `0700`, files `0400` | Immutable roots, per-service ownership |
| `<state_root>/volumes/{control-data,auth-secrets,headscale-data,caddy-data,caddy-config,egress-state,overlay-state}` | per-service | Bind-backed named volumes; must exist before `docker compose up` |
| `<state_root>/egress-tls` | `10003:ownmesh-egress` `0750` | Writable by `egress-ctl`; `hy2/` and `metrics/` subdirs |
| `/run/ownmesh/control` | `10001:ownmesh-http` `0750` | `app.sock` `0660` |
| `/run/ownmesh/egress` | `10003:ownmesh-egress` `0750` | egress auth/stats/reload sockets |
| `/run/ownmesh/egress/proxy` | `10002:ownmesh-egress` `0750` | Created by host prep/bootstrap; proxy owns `control.sock` |
| `/etc/ownmesh` | root/operator `0700` | Host-side backup keys |

Group GIDs for `ownmesh-http` and `ownmesh-egress` are allocated on the host and recorded in
`.env`; pass them to `meshctl` (`--http-gid`, `--egress-gid`) or let `bootstrap --apply` as
root create missing groups. Skeleton defaults 21001/21002 trigger `CFG091`.

## 2. Configure

```sh
meshctl config init --out /srv/ownmesh/deployment.toml
# edit instance.domain, hosts, acme_email, overlay CIDRs, paths, tls, features, traffic...
meshctl config validate --strict --config /srv/ownmesh/deployment.toml --profile single-host
```

Use a real image lock with release digest pins instead of `deploy/images.lock.example.toml`
before rendering or bootstrapping for real. See [Configuration](configuration.md) for every
field and constraint.

## 3. Dry-run bootstrap (recommended first)

`bootstrap` is a **dry run by default**. It prints the plan and writes nothing:

```sh
meshctl bootstrap --config /srv/ownmesh/deployment.toml \
  --state-root /srv/ownmesh --profile single-host --with-egress --json
```

Review the plan. Add `--with-totp` if you want bootstrap to generate the TOTP seed and print
the one-time `otpauth://` provisioning URI.

## 4. Apply bootstrap

```sh
# Password from the environment (or --admin-password-stdin); never pass it as an argument in production.
export MESHCTL_ADMIN_PASSWORD='choose-a-strong-password'
meshctl bootstrap --apply --config /srv/ownmesh/deployment.toml \
  --state-root /srv/ownmesh --profile single-host --with-egress \
  --admin-password-env MESHCTL_ADMIN_PASSWORD
unset MESHCTL_ADMIN_PASSWORD
```

What `--apply` actually does today (per [tools/meshctl/README.md](../../tools/meshctl/README.md)):

1. Creates the state tree with best-effort modes; as root on Linux also chowns and creates
   missing `ownmesh-http`/`ownmesh-egress` groups via `groupadd`.
2. Renders non-secret config into `<state_root>/config` (via `config render`).
3. Generates `master.key` (32 random bytes, base64url), distinct Ed25519 signing seeds under
   `signing/` (`host-policy-*`, `password-ticket-*`, `target-authority-*`, `audit-archive-*`),
   and the host-side backup signing key under `<backup_key_dir>` (default `/etc/ownmesh`) with
   its `.pub.json`.
4. Writes `ops.token` only in the immutable root (never auth-secrets), independent egress
   service/metrics token copies, `headscale.api_key`, a comment-only
   `secrets/caddy/acme-dns.env` placeholder (populate with `meshctl secret set acme-dns
   --stdin`), and `admin.verifier` (Argon2id PHC), optionally
   `admin.totp` with a one-time provisioning URI.
5. With `--with-egress`: adds P-256 self-signed HY2/metrics pairs, SPKI `pins.json`, an
   independent proxy stats secret, and a local join-token file plus an integration plan noting
   that the control DB `egress_join_tokens` table must record its hash.

Existing secrets are never overwritten (idempotent; an existing verifier is kept and flagged).
No password is printed or defaulted. Exit codes: 0 success, 1 runtime failure, 2 usage/config
error.

**What it does not do yet:** it does not start services, join the overlay, adopt Headscale
addresses, register egress, or issue the first device bundle. In the target design those are
steps 2–8 of `bootstrap` (Caddy + Headscale, overlay join, actual-address render, control plane,
first bundle, egress join/registration, doctor); in this skeleton, issuing device bundles and
egress orchestration require the admin API / `meshctl device` / `meshctl egress join`, which are
not implemented. On Windows or non-root, POSIX modes/chown are best-effort and reported in
`limitations`.

## 5. Start the stack

The generated Compose projects live under `<state_root>/config/compose/`. After the target
bootstrap has started local prep and the secrets exist, the intended commands are:

```sh
# Validate the rendered project
docker compose --env-file /srv/ownmesh/config/.env \
  -f /srv/ownmesh/config/compose/compose.single-host.yml config --quiet

# Single-host (egress is the opt-in `egress` profile)
docker compose --env-file /srv/ownmesh/config/.env --profile egress \
  -f /srv/ownmesh/config/compose/compose.single-host.yml up -d
```

Split: `compose.split-control.yml` on the control node; `compose.split-egress.yml` on the
egress node after it is joined. Pinned-digest deployments have bounded evidence in isolated
KVM split and public single-host acceptance records ([R9](../reviews/r9-offline-images-firstboot-evidence.md),
[R11](../reviews/r11-public-hy2-evidence.md), [R12](../reviews/r12-split-reboot-evidence.md));
production clean-host acceptance and the M0.5 gate remain OPEN. The production images,
including the egress image, are real built images (not the earlier placeholder stub). Plain
`docker compose up` is supported only after bootstrap and image preparation. Never add
`ports:` mappings, bridge networks, a Docker socket mount, or `:latest` tags.

## 6. Egress (target flow)

- **Single-host:** egress uses the control node's single overlay identity; enable the `egress`
  Compose profile. A clean control node starts with `egress.phase=pending`; profiles omit the
  egress endpoint and carry `egress_available:false`. Egress becomes `active` only after
  `egress-ctl` registers with an authenticated call (`POST /internal/v1/egress/register`:
  one-time join token + service token, adopted overlay address(es), metrics SPKI pin and
  certificate, metrics port, node id, transport `both|hy2|socks5`), which bumps
  `subscription_rev` and re-renders profiles.
- **Split:** the control node starts with `--profile control`. On the egress node:
  `meshctl egress join-token --bundle-dir <dir>` on the control node → copy the bundle →
  `meshctl egress join --bundle-dir <dir>` on the egress node (overlay-ready) → `meshctl egress
  adopt --role egress --identity-out <file>` on control → copy the non-secret identity →
  `meshctl egress join --identity-file <file> --dns-resolver ... --egress-ctl-bin ...` on the
  egress node (add `--join-token <file>` to write a replacement token; the command recreates
  only `egress-ctl` so it reads the fresh token). R12 records an isolated-KVM split run;
  production split host-network/systemd acceptance remains open.
  **Split egress host prerequisites:**
  - `internal.<domain>` on the egress host must resolve to the control node's **adopted
    overlay IP** (for example `100.64.0.1` / its `fd7a:115c:a1e0::` address), not the control
    node's underlay IP. Use the matching `--dns-resolver` and `--control-overlay-ip` values for
    the firewall verifier.
  - Container `/etc/hosts` is snapshotted at container creation. After changing the host
    `/etc/hosts` or resolver mapping, recreate the affected containers (for example
    `docker compose ... up -d --force-recreate <service>`); a plain restart may keep the old
    snapshot.
  - `/etc/ownmesh` is reserved for **backup keys only** (`backup-signing-*`,
    `backup-encryption.key*`). Any operator file there (for example `admin-password`, config,
    tokens, or scratch files) makes `meshctl bootstrap` reject the tree with `BOOT013`. Store
    operator files outside `/etc/ownmesh` (for example root-owned 0600 under `/root`) and keep
    rendered configuration under the state root, such as `/srv/ownmesh/config/egress`.
- **Egress commands:** `meshctl egress join-token` calls
  `POST /ops/v1/egress/join-tokens` on the loopback ops listener with the `ops.token` bearer
  and prints the one-time token once (handle as a secret):

  ```sh
  meshctl egress join-token --ops-url http://127.0.0.1:8003 \
    --token-file /srv/ownmesh/secrets/ops.token
  ```

  `meshctl egress adopt` and `meshctl egress join` (bundle/identity flow) are implemented.
  `meshctl egress register|status` remain explicit placeholders (registration is performed by
  `egress-ctl` UID 10003, not by the CLI). The egress node's TLS/pin renewal is owned by
  `egress-ctl`; `meshctl keys rotate egress-tls` only writes a plan and exits 4. Full target
  behaviour and failure handling: [design 10 §1.4, §4.3](../design/10-deployment-and-operations.md) and
  [services/egress-agent/README.md](../../services/egress-agent/README.md).

## 7. Verify

```sh
meshctl doctor --config /srv/ownmesh/deployment.toml --state-root /srv/ownmesh \
  --security --ops-url http://127.0.0.1:8003 --json
```

`doctor` runs checks in the `RUN`, `CFG`, `SEC`, `TLS`, `NET` families: Python ≥ 3.12, Docker
presence (warning), strict config validation, a secrets scan, `ops.token` absence from
auth-secrets, token independence, runtime directory modes (G4-01), egress pin expiry, and an
optional ops `/healthz` probe. Exit codes: 0 ok, 3 issues. It explicitly lists what it did
**not** verify: real listeners, DNS, containers, and actual runtime integration. Real health
checks (`/healthz`, readiness, `/readyz`, Headscale `/health`, egress `/healthz`) are target
design steps and require the stack to be running.

## Clean-host acceptance checklist (target, C-01)

[Design 10 §2.4](../design/10-deployment-and-operations.md) defines the clean-host checklist
that a fresh Linux VM must pass before the quick start is considered verified: release-key
fingerprint and checksum verification; `config init`/`validate --strict`/`bootstrap` without
preinstalled repository state; all services on host networking with no bridges or published
ports; loopback-only control listeners; Caddy `admin off` and `h1 h2` only; control node overlay
join and address adoption before the control plane starts; per-service ownership and modes;
public bootstrap lookup allowlist and redaction; first device join → final; host-side backup
and quarantine restore drill; `meshctl doctor --security`. Bounded evidence for several rows is
recorded under [docs/reviews](../reviews/m0.5-evidence-index.md) (including R9, R11, and R12),
but the M0.5 gate remains OPEN; its evidence gate is listed in
[design 14 §2](../design/14-delivery-roadmap.md).
