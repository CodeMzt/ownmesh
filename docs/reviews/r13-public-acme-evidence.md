<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R13: public single-host ACME DNS-01 (rfc2136) production acceptance evidence

**Verdict: PASS (bounded).** Date: 2026-12-18 (UTC). R13 records a complete
single-host OwnMesh deployment on one public VPS using real Let's Encrypt
DNS-01 (RFC 2136) wildcard issuance for `*.om.maziteng.cn`, public DNS/TSIG
security checks, bootstrap/first-boot/egress join/subscription/public TLS,
external HY2 over public TLS, external port probes, and two VPS reboots
(one fail-closed without nftables persistence, one healthy with persistence).

**What R13 does and does not change.** R13 provides production evidence for
the **ACME/DNS**, **public VPS reboot (including nftables persistence and
fail-closed)** and **external HY2 (public TLS)** sub-items in the single-host
scope. It does **not** close M0.5 rows: #1b stays OPEN, #6/#8.4/#8.6 and
G3-04/G3-06 stay PARTIAL/BLOCKED, G2-06/G2-07 are unchanged, M0.5 stays OPEN
and M1 E1–E11 evidence awaits maintainer review. Split-profile public ACME,
split production host-network/systemd, split external HY2/SOCKS, ACME renewal,
DNS redundancy/independent failure domain and a signed release still lack
evidence.

No local paths, machine names, operator/agent identifiers, real public IP
addresses, credentials, private-key values or subscription tokens are recorded
here. The public certificate domain `*.om.maziteng.cn` and its public DNS names,
and the certificate issuer/serial/validity evidence are recorded as permitted.
The evidence directory is repository-external and read-only; this document
references it and does not copy its IP, hostnames or paths.

## 1. Evidence identity and hashes

- `RESULT.md`: 7,459 bytes, SHA-256
  `5631214c16b36979daa2b5ca3735a27495c76c7613cf0ed9350e3c0060321c87`.
- `SHA256SUMS`: 2,059 bytes, SHA-256
  `f3554e50718d2244cc6630989321e4e78be8b56e207559cdb3b6d9633896b7eb`.
- The `RESULT.md` entry in `SHA256SUMS` matches the digest above. `SHA256SUMS`
  lists 22 files (RESULT.md plus 21 supporting command/log/config files) and
  does not list itself; `sha256sum -c SHA256SUMS` verified **all entries OK**.
  The two top-level file hashes and sizes were independently re-computed and
  matched before recording this document.
- The evidence bundle contains the top-level result/checksum files, `commands/`
  (deployment.toml, external HY2 positive/negative probes, flow, snapshot,
  first-boot/teardown/bootstrap and egress scripts) and `logs/` (public probes,
  bootstrap/first-boot, egress join, enrollment/subscription, pre-reboot,
  reboot #1/#2, nft persistence, external HY2 client and port probes,
  secret-free DNS/nft config, cleanup). One external-client log filename
  contains a host label and is therefore omitted/sanitized here; its hash is
  listed in section 9.

## 2. Baseline and changes vs R11

- The R11 deployment (single-host, internal CA, old test hostname) was backed
  up and torn down. Its state backup is outside the repository and is not
  referenced by path. The new deployment uses the same public VPS with a fresh
  state tree.
- **Authoritative DNS:** Knot DNS 3.3.4 runs on the same public VPS on UDP and
  TCP port 53 (public and loopback listeners). The parent domain delegates
  `om.maziteng.cn` to `omns.maziteng.cn`; authoritative records publish A
  records only for `mesh.om.maziteng.cn`, `hs.om.maziteng.cn` and
  `egress.om.maziteng.cn`. `admin.om.maziteng.cn` and
  `internal.om.maziteng.cn` are **not published** (public NXDOMAIN; external
  forced-resolve probes to the public VPS return Caddy 404). This removes the
  R11 wildcard admin/internal DNS leakage boundary for this deployment.
- **TSIG ACL:** update is allowed only for signed requests, only record type
  TXT, and only at owner `_acme-challenge`. Signed TXT add/delete at
  `_acme-challenge` passed; signed TXT at any other owner was refused; signed A
  at `_acme-challenge` was refused; unsigned update was refused. The TSIG key
  uses hmac-sha256; key name/key values and the key-file path are not recorded.
  The key file is reported as mode 0640 owned `root:knot`.
- **Recursion/AXFR:** recursion is REFUSED with and without RD; AXFR fails.
  The secret-free DNS/nft configuration is recorded in the external evidence
  (`logs/vps-dns-nft-config.txt`).
- **Images/source:** the same R9 fixed OCI manifest digests as R11 — control
  `b8e1085b…f07e`, Caddy `44718e8c…5012`, egress `caf27aec…5bf28`, Headscale
  `9e3d3057…1fe0`, overlay `1ea8638a…3834`; source tree from `854c37d`
  (functional source matching `237fdcb`). These are the R9 **unsigned local**
  builds, served once through a one-time loopback registry, **not GHCR or a
  signed release**; the image lock is not a signed release.
- **Deployment config:** `commands/deployment.toml` (SHA-256
  `1b7dca70589740b51061da7b671fea71f65a05e18bfefde0cf0fde931a3eb6e7`,
  matching `commands/deployment.toml` in `SHA256SUMS`), with
  `tls.provider = "acme"`, `tls.acme.mode = "wildcard-dns-01"` and
  `dns_provider = "rfc2136"`.
- **Caddy DNS secret:** `secrets/caddy/acme-dns.env` has mode `0400` owned
  `20001:20001`; it contains `ACME_DNS_NAMESERVER=127.0.0.1:53` and TSIG key
  name/key/algorithm environment fields. Values are never printed or recorded.
  It was installed manually; see finding 1.

## 3. ACME certificate evidence

- **Let's Encrypt staging:** standalone pinned Caddy image completed DNS-01 for
  `*.om.maziteng.cn` from issuer `(STAGING) Baloney Bulgur YE2`; authorization
  became valid in about 10 s.
- **Let's Encrypt production:** the deployed Caddy obtained a single wildcard
  order for `*.om.maziteng.cn` via DNS-01: `CN=*.om.maziteng.cn`, issuer
  Let's Encrypt YE1, serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`, notAfter
  2027-03-18. Only the wildcard was ordered; **no per-host orders** were
  created.
- **Public TLS clients:** Windows schannel with the default system trust store
  returned `ssl_verify_result=0`; `GET /api/v1/well-known/mesh` returned 200;
  HTTP→HTTPS returned 308.
- **Public vhost exposure:** public `hs.om.maziteng.cn/key` returned 200;
  public `hs.om.maziteng.cn/api/v1/node` returned 404; unknown SNI returned
  404; admin/internal were unresolvable publicly and returned 404 when forced
  to the public VPS address.
- **Issuance count/renewal:** exactly one production issuance was performed.
  Automatic renewal was **not exercised** (Let's Encrypt rate limits make
  repeated production runs undesirable); renewal uses the same DNS-01 path
  that staging and production both proved, but renewal remains unverified.

## 4. Bootstrap, first-boot, egress join, subscription and external HY2

- **Bootstrap/first-boot:** moving the R11 admin password out of `/etc/ownmesh`
  resolved BOOT013. Bootstrap and first-boot with `provider=acme` then passed;
  **4/4 core** services were healthy. The `stage1`/`stage1b` logs record the
  step evidence.
- **Egress join (single-host):** registration reached `active`, the HY2 pin
  was staged, and `doctor` passed **14/14**.
- **Subscription over public TLS:** a device was enrolled and
  `/sub/<token>` was fetched with the **default system trust** (no internal
  CA); the profile reported `egress_available: true` and its SPKI pin matched
  the deployed HY2 certificate.
- **External HY2 client:** a Linux hysteria 2.x client taken from the egress
  image, on a different network, connected to public UDP `443` with SNI
  `egress.om.maziteng.cn` and egressed through the public VPS (confirmed by the
  Cloudflare trace exit being the VPS public address; the address is not
  recorded). Wrong password returned `auth error, HTTP 404` and left no SOCKS
  listener.
- **External TCP probes:** only TCP ports 22, 53, 80 and 443 were open;
  3478/tcp, 8002, 8003, 8080, 9100, 21080, 21090 and 21091 were
  closed/filtered. R13 did not probe UDP ports beyond 443 (R11 covered those
  probes).

## 5. VPS reboot evidence

- **Reboot #1 (egress nft table not persisted):** control, Caddy and the Let's
  Encrypt certificate recovered, but `egress-ctl`/`egress-proxy` refused to
  start with `firewall: invalid verifier reply` (18 restarts); nothing listened
  on UDP 443; registration reported `degraded`. This is **fail-closed** but an
  outage. Each refused verifier check left a failed
  `ownmesh-firewall@.service` instance (18+ per minute) and the system went
  `degraded`; see findings 2 and 3.
- **Fix applied on the VPS:** `/etc/nftables.conf` was given an include of the
  rendered `firewall.nft` with **no `flush ruleset`**, and `nftables.service`
  was enabled to make the table persistent.
- **Reboot #2 (nft persisted):** recovered in **65 s**; **6/6** containers
  healthy; registration `active`; the same certificate serial was served; **0
  failed units**; the same `registered_at` was retained (no re-registration);
  the audit log remained **10** entries.
- **Cleanup:** test device `r13pub` was revoked; the client configuration,
  staging Caddy data and pending DNS env copy were deleted; external temporary
  directories were removed; stale old UFW rules were disabled. The deployment
  **remains running** on the VPS as the public test instance (6 containers,
  Knot DNS and `nftables.service` enabled).

## 6. Findings for the repository (addressed by follow-up H; R13 docs did not fix them)

1. **`meshctl secret set acme-dns --stdin` is not implemented** although
   [design 10 §3.2](../design/10-deployment-and-operations.md) lists it.
   Bootstrap writes only a comment-bearing placeholder, so the operator must
   install `secrets/caddy/acme-dns.env` manually with ownership `20001:20001`
   and mode `0400`. **Follow-up H:** implemented `meshctl secret set acme-dns
   --stdin` (four-key validation, atomic `0400` `20001:20001` write, no value
   echo, JSON keys/sha256 only) with tests.
2. **Firewall persistence guidance is unsafe as written.**
   [deploy/systemd/README.md](../../deploy/systemd/README.md) currently points
   at the host nftables service without warning that Ubuntu/Debian's stock
   `/etc/nftables.conf` starts with `flush ruleset`, which can wipe the Docker
   and fail2ban tables. **Follow-up H:** documented the scoped include without
   `flush ruleset` for the rendered `firewall.nft` and the fail-closed outage
   when the table is not persisted.
3. **`ownmesh-firewall@.service` accumulates failed verifier instances.**
   Add `CollectMode=inactive-or-failed` to stop failed instances accumulating
   (18+ in a minute while egress crash-loops; system becomes `degraded`), while
   retaining journal evidence for diagnosis. **Follow-up H:** added
   `CollectMode=inactive-or-failed` with a unit-content regression test.
4. **BOOT013 also trips on operator files in `/etc/ownmesh`.** R11's admin
   password there blocked re-bootstrap; combine this with R12 finding 6 in the
   runbook: `/etc/ownmesh` must hold only backup-signing key material.
   **Follow-up H:** runbook now limits `/etc/ownmesh` to backup keys and states
   that any operator file (such as `admin-password`) triggers `BOOT013`.
5. **R11 defects re-confirmed, handled by task F.** The R11 profile
   `egress.server` overlay-IP defect for a `proxy_only` device, the missing
   generic-profile egress credentials, the stale egress-join documentation and
   the misleading CFG092 "synthetic placeholders" wording were re-confirmed
   while preparing R13. They have been addressed by commit `c34ada3` (task F);
   R13 does **not** list them as open findings or repeat the old errors.

## 7. Boundaries

- **Single-host only.** The split profile with public ACME was **not run**, and
  split production host-network/systemd, split external HY2/SOCKS and split
  Caddy + HY2 coexistence remain unverified.
- **Images are the R9 unsigned local build**, served once from a loopback
  registry. They are **not a GHCR pull or signed release**; release signing and
  SBOM/provenance remain outside R13.
- **Only one production issuance.** Automatic renewal was **not tested**
  (Let's Encrypt rate limits); the renewal path is the same DNS-01 path that
  staging and production both proved, but renewal evidence is still missing.
- **DNS shares the failure domain.** Knot DNS runs on the same VPS as the
  service, so DNS and service share a failure domain; there is **no secondary
  NS** and no DNS redundancy evidence.
- **External HY2 client scope.** The external client was Linux hysteria 2.x
  from the egress image, not a mobile or desktop client. R13 did not probe UDP
  ports beyond 443; those probes are covered by R11.
- **Deployment state.** The deployment remains running on the VPS as the
  public test instance (6 containers, Knot DNS, `nftables.service` enabled).
- **Other boundaries retained:** cloud/public-TLS only for this single host;
  overlay SOCKS/UDP relay from an overlay client, split overlay 443/DNS 53
  narrow allowlist, ACME renewal, DNS redundancy and signed release remain
  unverified or open.

## 8. Authority clauses and status impact

The authority clauses quoted below are unchanged from
[design 14 §2 M0.5](../design/14-delivery-roadmap.md) and
[design 14 §1.4/§1.5](../design/14-delivery-roadmap.md).

- **M0.5 #6 (criterion 6)** — clause: *"Permissions/identity: real service
  UID/mount matrix under read-only rootfs (`egress-proxy` 10002/`egress-ctl`
  10003, UDS peer-UID checks, socket ownership via `ps`/`ss`); each service
  cannot read another's secrets; Caddy reads only its DNS secret; egress TLS
  issuance/renewal/pin staging (`POST /internal/v1/egress/tls`)/reload/old-pair
  fallback/failure with old pair active; `ops.token` only in read-only immutable
  secrets root; backup signing key is not in the API process. … G3-04/G3-06:
  production UIDs/firewall in single-host and split; registration/TLS staging +
  public HY2 auth succeed; proxy requests to private/loopback/control
  8002/8003/overlay/metadata/link-local/CGNAT/multicast are rejected; ctl
  reaches only narrow destinations; Caddy+HY2 coexistence with `ss`/process
  UDP 443 ownership, Caddy HTTPS h1/h2, real external HY2 auth, overlay-only
  SOCKS/traffic/metrics."* **R13 update:** the ACME/DNS sub-item now has
  production certificate evidence (single-host wildcard DNS-01 via rfc2136,
  Caddy-only DNS secret `0400 20001:20001`, public TLS verification and
  public vhost restrictions); public VPS reboot now has fail-closed #1 /
  active #2 evidence (6/6 healthy, 0 failed units); external HY2 over public
  TLS is recorded. Still missing: split profile public ACME, split production
  host-network/systemd, split external HY2/SOCKS, ACME renewal, DNS
  redundancy/independent failure domain, signed release and overlay-client
  SOCKS/UDP relay or overlay-only SOCKS/traffic/metrics verification. **Status
  remains PARTIAL/BLOCKED.**
- **M0.5 #8.4 / criterion 8 closure case 4 / G3-04** — clause: *"egress firewall
  with production UIDs/rules, public proxy auth, and rejection of
  private/overlay/metadata destinations"*; G3-04 row: *"Real production
  UIDs/firewall in single-host and split: registration/TLS staging and public
  HY2 auth succeed; proxy requests to loopback/private/control
  8002/8003/overlay/metadata/link-local/CGNAT/multicast rejected; ctl reaches
  only narrow allowlist (loopback 8002, loopback stats 21090/21091, or overlay
  443/DNS 53); UDS peer-UID check (`auth.sock`/`gost-auth.sock`, optional
  `proxy-stats.sock`); TLS renewal old-pair fallback/reload; socket ownership
  via `ps`/`ss`; two services/UIDs 10002/10003."* **R13 update:** R13 adds
  production evidence for single-host ACME/DNS issuance/public TLS and public
  HY2 authentication plus reboot firewall persistence (fail-closed without
  persistence, healthy after persistence). Still missing: split production
  host-network/systemd UID/firewall live evidence, split public proxy
  auth/full split deny matrix, split external HY2/SOCKS, ACME renewal, DNS
  redundancy/independent failure domain and signed release. **Status remains
  PARTIAL/BLOCKED.**
- **M0.5 #8.6 / criterion 8 closure case 6 / G3-06** — clause: *"Caddy+HY2
  coexistence with UDP socket ownership and public HY2 reachability while
  internal listeners stay overlay-only"*; G3-06 row: *"Caddy `protocols h1 h2`
  only/no HTTP3/UDP 443; UDP socket ownership via `ss`/process; real external
  HY2 connection authenticates through UDS/ctl/control; Caddy HTTPS h1/h2
  works; SOCKS/traffic/metrics overlay-only in single-host and split; HY2 public
  `0.0.0.0:443/udp`."* **R13 update:** R13 adds single-host public TLS
  certificate evidence (production wildcard), external HY2 over public TLS on
  UDP 443, public vhost checks and reboot persistence evidence. Still missing:
  split external HY2/Caddy coexistence (split production host-network/systemd),
  split overlay-only SOCKS/traffic/metrics, ACME renewal, DNS
  redundancy/independent failure domain and signed release. **Status remains
  PARTIAL/BLOCKED.**
- **M0.5 #1b** — stays **OPEN**: R13 is single-host only; it does not provide
  split public ACME, split production host-network/systemd, split Compose
  ordering or split external HY2/SOCKS evidence.
- **G2-09** — clause: *"Real UID/mount matrix under read-only rootfs;
  cross-secret isolation; Caddy only DNS secret; egress TLS
  issuance/renewal/pin staging/reload/failure old pair active; backup signing
  key not in API."* R13 adds production confirmation of Caddy-only DNS secret
  ownership (`0400 20001:20001`) and wildcard issuance; the manual file install
  (missing `meshctl secret set acme-dns`, finding 1) is recorded. G2-09 keeps
  its existing CLOSED scope (isolated single-host authority clause); ACME
  renewal remains unexercised.
- **G2-06/G2-07** — unchanged PARTIAL/BLOCKED; R13's single-host
  bootstrap/egress join does not change the split/clean-host gaps.
- **M0.5 #9** — clause: *"The evidence (commands, environment, pinned versions,
  results, G2 focused outputs, G3 closure outputs) is recorded in
  `docs/reviews/` or the release ticket. A missing runner/build
  machine/environment makes this gate BLOCKED; client workstreams are not
  assigned until the gate passes."* R13 is recorded in `docs/reviews/` and
  supplements the evidence index; #9 remains PARTIAL (derived state) and the
  missing split/ACME-renewal/DNS-redundancy/signed-release evidence keeps the
  gate from passing.
- **Overall:** M0.5 remains **OPEN**; M1 E1–E11 evidence awaits maintainer
  review and is unchanged.

## 9. Evidence artifacts and links

| Artifact | Recorded identity | Location/status |
|---|---|---|
| `RESULT.md` | 7,459 B; SHA-256 `5631214c16b36979daa2b5ca3735a27495c76c7613cf0ed9350e3c0060321c87` | Repository-external read-only evidence root |
| `SHA256SUMS` | 2,059 B; SHA-256 `f3554e50718d2244cc6630989321e4e78be8b56e207559cdb3b6d9633896b7eb`; all 22 entries OK | Repository-external read-only evidence root |
| `commands/deployment.toml` | SHA-256 `1b7dca70589740b51061da7b671fea71f65a05e18bfefde0cf0fde931a3eb6e7` | Same bundle; `tls.provider=acme`, `wildcard-dns-01`, `rfc2136` |
| `logs/public-probes.txt` | SHA-256 `8c828619df42f15b60ce51ddeffdab744733dd2667c7576f40069db9f8490f3b` | DNS/public probes, public TLS/vhosts, port probes |
| `logs/stage1.txt`, `logs/stage1b.txt` | `f444b9b4…3dd8`, `1a661efa…4208` | Bootstrap/first-boot evidence |
| `logs/stage2.txt` | `948a6afd…9804` | Egress join active / HY2 pin / doctor 14/14 |
| `logs/snap-0-before-reboot.txt` | `c4864fac…f488` | Production cert before reboot #1 |
| `logs/snap-1-reboot-no-nft-persist.txt` | `6dc0479d…7143` | Reboot #1 fail-closed evidence |
| `logs/persist-nft.txt` | `5c6df9ae…f34d0` | Safe `/etc/nftables.conf` include/no flush and `nftables.service` |
| `logs/snap-2-reboot-nft-persisted.txt` | `a32794b8…de86` | Reboot #2 healthy/active/same serial evidence |
| `logs/enroll-r13pub.txt` | `1fa3ddc4…4b4b` | Device enrollment/public TLS subscription |
| `logs/cleanup-vps.txt` | `4f0b2e55…751a` | Device revoke, temp cleanup, UFW cleanup |
| `logs/vps-dns-nft-config.txt` | `d9b0a999…e8c7c` | Secret-free Knot/nft config record |
| External HY2 positive/negative logs | positive `ac1d6bd5…6129`, probes `550e7565…9240` | External Linux client, wrong-password 404/no SOCKS, TCP probes; machine-specific names omitted |
| External HY2 command scripts | positive `13a7eb0f…4465`, wrong `6ca2497e…a799` | Same bundle |
| Supporting command/log hashes | `commands/ownmesh_flow.py` `127c5d9a…0f59`; `commands/snap.sh` `a1c706c6…01e7`; stage scripts `b1d124ab…6d2f` / `3e78cd0e…ec1` / `d03bd562…a166` | Full list in `SHA256SUMS`; all entries OK |

Repository records updated or referenced with R13:
[r11-public-hy2-evidence.md](r11-public-hy2-evidence.md),
[host-network-security-evidence.md](host-network-security-evidence.md),
[m0.5-exit.md](m0.5-exit.md),
[m0.5-exit-detail.md](m0.5-exit-detail.md),
[m0.5-evidence-index.md](m0.5-evidence-index.md),
[release-readiness-m0.5.md](release-readiness-m0.5.md),
[client-integration.md](client-integration.md) and
[m1-control-plane.md](m1-control-plane.md). Historical run reports
([R9](r9-offline-images-firstboot-evidence.md),
[R10](windows-suspend-r10-real-evidence.md),
[R11](r11-public-hy2-evidence.md),
[R12](r12-split-reboot-evidence.md), Linux integration reports) retain their
point-in-time boundaries; this document adds the later R13 update.

## 简短中文索引

- **判定与日期：** R13 **PASS（有界）**，2026-12-18 UTC。单台公网 VPS 上完成
  single-host OwnMesh；真实 Let's Encrypt DNS-01（RFC 2136）为
  `*.om.maziteng.cn` 签发生产证书。仅 **ACME/DNS、公网 VPS 重启（含 nft
  持久化/fail-closed）、外部 HY2（public TLS）** 子项取得生产证据；**不关闭**
  #1b（保持 OPEN）、#6/#8.4/#8.6（保持 PARTIAL/BLOCKED）、G3-04/G3-06（保持
  PARTIAL/BLOCKED）、G2-06/G2-07 不变；M0.5 仍 OPEN，M1 E1–E11 待维护者复核。
- **证据哈希：** `RESULT.md` 7,459 bytes，SHA-256
  `5631214c16b36979daa2b5ca3735a27495c76c7613cf0ed9350e3c0060321c87`；
  `SHA256SUMS` 2,059 bytes，SHA-256
  `f3554e50718d2244cc6630989321e4e78be8b56e207559cdb3b6d9633896b7eb`；
  22 条清单（RESULT.md + 21 个命令/日志文件）经 `sha256sum -c` **全部 OK**。
- **R9/R11 基础与变更：** 镜像/R9 固定 digest 同 R11（control `b8e1085b…`、
  caddy `44718e8c…`、egress `caf27aec…`、headscale `9e3d3057…`、overlay
  `1ea8638a…`），源码 `854c37d`；R9 为未签名本地构建经一次性回环 registry
  提供，非 GHCR/signed release。R11 部署备份后拆除；新权威 DNS Knot 3.3.4
  同机运行（UDP/TCP 53），父域 `om.maziteng.cn` 委托到 `omns.maziteng.cn`，
  仅发布 `mesh`/`hs`/`egress` A 记录；`admin`/`internal` 不发布（NXDOMAIN；
  forced resolve 外部 404）。TSIG ACL 仅允许签名更新 owner
  `_acme-challenge` 的 TXT；递归 REFUSED、AXFR 失败。`deployment.toml` SHA-256
  `1b7dca70…6e7`，`tls.provider=acme`、`wildcard-dns-01`、`rfc2136`；
  `secrets/caddy/acme-dns.env` 0400 `/20001:20001`，含
  `ACME_DNS_NAMESERVER=127.0.0.1:53` 及 TSIG 字段，值未打印。
- **证书证据：** staging 签发者 `(STAGING) Baloney Bulgur YE2`（authz 约 10 s
  有效）；production `CN=*.om.maziteng.cn`、issuer Let's Encrypt YE1、serial
  `06A4EEE8B8898D7E333BCE10B747EFD50DAC`、notAfter 2027-03-18，仅 wildcard 单
  订单、无 per-host 订单；Windows schannel 默认信任 `ssl_verify_result=0`，
  `/api/v1/well-known/mesh` 200，HTTP→HTTPS 308；`hs /key` 200、
  `hs /api/v1/node` 404、未知 SNI 404；`admin`/`internal` 外部 404。
- **部署/外部验证：** BOOT013（`/etc/ownmesh` 中 R11 admin password）移走后
  bootstrap+first-boot 成功、4/4 core healthy；egress join active、HY2 pin
  staged、doctor 14/14；默认系统信任抓取 `/sub/<token>`，`egress_available:
  true`、SPKI pin 与部署 HY2 证书一致；外部 Linux hysteria 2.x（egress 镜像，
  不同网络）连接公网 `443/udp`、SNI `egress.om.maziteng.cn`、出口为该 VPS；
  错误口令 `auth error, HTTP 404` 且无 SOCKS listener；外部 TCP 仅 22/53/80/443
  开放，3478/tcp、8002/8003/8080/9100/21080/21090/21091 closed/filtered。
- **VPS 重启：** #1 未持久化 nft 表：control/Caddy/LE 证书恢复，但
  egress-ctl/egress-proxy 以 `firewall: invalid verifier reply` 拒绝启动
  （18 次重启），UDP 443 无监听，registration `degraded`（fail-closed 但
  outage）；随后 `/etc/nftables.conf` include 且无 `flush ruleset`，
  `nftables.service` 持久化；#2 65 s 恢复、6/6 healthy、registration active、
  同一证书 serial、0 failed units、同 `registered_at`（无重新注册）、audit
  保持 10 条。清理：测试设备 `r13pub` revoked，client config、staging Caddy
  data、pending DNS env copy、外部临时目录删除，停用旧 UFW 规则；部署仍作为
  公网测试实例运行（6 容器、Knot、nftables.service enabled）。
- **发现（已由后续任务 H 修复；R13 文档本身不声称已修）：** ① design 10 §3.2
  `meshctl secret set acme-dns --stdin` 已实现（四键校验、原子写入
  `0400` `20001:20001`、不回显值、JSON 仅键名与 sha256，带测试）；②
  `deploy/systemd/README.md` 已给出无 `flush ruleset` 的安全 include 片段与
  未持久化时 egress fail-closed 不启动说明；③ `ownmesh-firewall@.service` 已加
  `CollectMode=inactive-or-failed` 并带测试；④ runbook 已明确 `/etc/ownmesh`
  只能放备份密钥，任何操作员文件（如 admin-password）会触发 BOOT013；⑤ 重确认
  的 R11 缺陷已由任务 F `c34ada3` 处理，不再列为 open。
- **边界：** 仅 single-host；split profile + public ACME 未测；镜像为 R9 未签名
  本地构建经一次性回环 registry，非 GHCR/signed release；仅一次 production
  签发，**未测自动续期**（LE rate limit；续期路径与 staging/production 相同
  DNS-01 但无证据）；DNS 与服务同机共享故障域，无 secondary NS；外部 HY2
  客户端为 Linux hysteria 2.x（非 mobile/desktop），R13 未做 UDP 443 之外端口
  探测（R11 覆盖）；部署仍作为公网测试实例运行。状态：ACME/公网重启/外部 HY2
  子项有生产证据，但 split public ACME、split 生产 host-network/systemd、split
  外部 HY2/SOCKS、ACME 续期、DNS 冗余/独立故障域、signed release 等子句仍缺
  证据，所有主状态不变。
