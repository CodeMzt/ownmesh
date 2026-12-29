# Install and bootstrap

[Single-server setup](../../deploy/SERVER.md) · [Connect computers and phones](../user-guide/connect-devices.md)

English · [简体中文](../zh-CN/self-hosting/install-and-bootstrap.md)

This page walks from an empty Linux host to a prepared state tree using the commands that
exist today, and then describes the start-up flow from
[design 10 §2.4](../design/10-deployment-and-operations.md).

> **Development only.** `meshctl bootstrap --apply` prepares local state and configuration.
> Local first-client issuance is available. Installed-client onboarding still needs
> [verification](../development/milestones-and-evidence.md).

## 0. Get `meshctl`

No signed stable release exists yet (see [Install and verify](../user-guide/install-and-verify.md)).
For now run `meshctl` from the repository with Python 3.12:

```sh
py -3.12 -m venv .venv                                   # Windows; Linux: python3 -m venv .venv
.venv/bin/python -m pip install -r tools/meshctl/requirements.txt
PYTHONPATH=tools/meshctl .venv/bin/python -m meshctl --help
# or install the console script: .venv/bin/pip install -e tools/meshctl
```

See [meshctl](../../tools/meshctl/README.md) for Windows. For a signed release follow
the [release checklist](../reviews/release-readiness-v1.0.md) to verify the trusted
fingerprint, signed manifest and artifact hashes.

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
# Work in a private directory outside the state root with the matching images.lock.toml.
meshctl config init --out ./deployment.toml
# edit instance.domain, hosts, acme_email, overlay CIDRs, paths, tls, features, traffic...
meshctl config validate --strict --config ./deployment.toml --image-lock ./images.lock.toml --profile single-host
```

Use a real image lock with release digest pins instead of `deploy/images.lock.example.toml`
before rendering or bootstrapping for real. See [Configuration](configuration.md) for every
field and constraint.

## 3. Dry-run bootstrap (recommended first)

`bootstrap` is a **dry run by default**. It prints the plan and writes nothing:

```sh
meshctl bootstrap --config ./deployment.toml --image-lock ./images.lock.toml \
  --state-root /srv/ownmesh --profile single-host --with-egress --json
```

Review the plan. Add `--with-totp` if you want bootstrap to generate the TOTP seed and print
the one-time `otpauth://` provisioning URI.

## 4. Apply bootstrap

```sh
# Password from the environment (or --admin-password-stdin); never pass it as an argument in production.
read -rs -p "Admin password: " MESHCTL_ADMIN_PASSWORD && echo
export MESHCTL_ADMIN_PASSWORD
meshctl bootstrap --apply --config ./deployment.toml --image-lock ./images.lock.toml \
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

**Scope.** Starting services, joining the overlay, adopting addresses, registering
egress and issuing the first bundle are separate steps. See [meshctl](../../tools/meshctl/README.md)
for `first-boot` and `egress join`. First enrollment from a clean install is still open.

## 5. Start the stack

Once keys, DNS and images are ready on the control host, inspect the plan before applying
it. Add `--profile control` to both commands for a split deployment. The older Caddy image
lacks Web assets. Update the image and the rendered config together.

```sh
# For ACME, install the private DNS file. Manual installs require preloaded images.
meshctl secret set acme-dns --state-root /srv/ownmesh --stdin < /root/ownmesh-dns.env
meshctl first-boot --config /srv/ownmesh/config/deployment.toml
meshctl first-boot --config /srv/ownmesh/config/deployment.toml --apply
```

The control plane receives a service credential with [Headscale’s usual 90-day lifetime](https://headscale.net/stable/ref/remote-cli/). Record the issue date and plan maintenance before expiry. Existing valid credentials retain their expiry dates. The short-lived device join authorization has its own lifetime.

Split: `compose.split-control.yml` on the control node; `compose.split-egress.yml` on the
egress node after it is joined. Pinned-digest deployments have bounded evidence in isolated
KVM split and public single-host acceptance records ([R9](../reviews/r9-offline-images-firstboot-evidence.md),
[R11](../reviews/r11-public-hy2-evidence.md), [R12](../reviews/r12-split-reboot-evidence.md));
installed client acceptance remains open. The production images,
including the egress image, are real built images (not the earlier placeholder stub). Plain
`docker compose up` is supported only after bootstrap and image preparation. Never add
`ports:` mappings, bridge networks, a Docker socket mount, or `:latest` tags.

### Deliver the first enrollment

Use matching CLI and control builds on the control host after `dev_control` has its adopted
address. Wait until the recipient is ready. Add `--profile control` for a split stack.

```sh
meshctl device add --config /srv/ownmesh/config/deployment.toml \
  --name work-pc --platform windows --bundle-out /root/first.json
```

Transfer this credential privately, verify the fingerprint independently and delete the
file after import. Keep it out of chat, email and logs. Use a new file each time. The same
name and platform can recover an unused bundle during its 15-minute lifetime. Check the
join status before retrying a consumed enrollment.

After consumption the control service checks node ownership, preauthorization ID and
addresses with Headscale. Once the client receives `final`, open the admin URL on the
overlay. Sign in with the admin password and verification code if configured. Enroll later
devices in the console. Installed desktop import and routing remain unverified.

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
meshctl doctor --config /srv/ownmesh/config/deployment.toml --state-root /srv/ownmesh \
  --security --ops-url http://127.0.0.1:8003 --json
```

`doctor` checks the environment, configuration, file permissions, credentials and egress pins. With `--ops-url` it checks `/healthz` and then reads dependencies from `/readyz`. A live process can still have its Headscale requests rejected. Check `NET004` and see [service credential recovery](../troubleshooting/server-and-maintenance.md#headscale-service-credential). Failures return 3. Warnings alone return 0, so inspect the report. Verify public listeners, DNS and device enrollment separately.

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
with installed client progress in the [product acceptance table](../reviews/release-readiness-v1.0.md).
