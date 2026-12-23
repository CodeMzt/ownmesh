<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R9: offline reproducible production images and full split first-boot (isolated KVM)

**Verdict: PASS (run7 image build, run8 split first-boot).** This is
repository-external, read-only evidence for the M0.5 production-image and clean
split first-boot work. `run7` built all four production images offline from a
clean source archive, and `run8` completed the full split first-boot sequence end
to end in an isolated KVM guest with two empty engines linked by veth and no
`FB010`. **This record does not close #1b/G2-07 (or #6/#8.4/G2-06/G2-07) by
itself:** production host-network/systemd acceptance, Compose ordering across a
real reboot, split public ACME, ACME renewal, DNS redundancy/independent failure
domain, external internet DERP, split public HY2, overlay
SOCKS/UDP relay, split VPS reboot/boot ordering and a published digest-pinned unsigned
release image cold start remain open. R11 subsequently records single-host public
HY2 acceptance on these R9 digests ([R11 evidence](r11-public-hy2-evidence.md)),
with internal CA only at R11 (no ACME), unsigned variant and single-host
boundaries; it does not close this record's gaps. [R13](r13-public-acme-evidence.md)
later records single-host public ACME DNS-01 on these R9 unsigned local images
(served once through a one-time loopback registry, not GHCR/signed release),
public VPS reboot fail-closed/persistent and external HY2 over public TLS, with
single-host only, one production issuance/no renewal test, DNS same VPS/no
secondary NS/shared failure domain, external HY2 Linux hysteria 2.x only/no UDP
probes beyond 443 and findings 1–4 subsequently fixed by task H `7a99b90`
(CI `50362963955` success) and hardened by task I `8ef0ad7`/`c2340fc` (CI
`50370337461` success; live re-verification pending); it does not close this
record's split/renewal/DNS-redundancy/signed-release gaps.
[R12](r12-split-reboot-evidence.md) later
records isolated KVM two-guest split active+firewall/reboot/outage bounded PASS
(not production host-network/systemd, no split external HY2/Caddy coexistence,
no fresh registration under outage; R12 §5 findings 1/2/4 fixed in
`d23d947`/`8ef0ad7` and 6 documented in `d23d947`/`7a99b90`, finding 3 open,
finding 5 optional/unchanged); statuses remain
unchanged. #1a stays PARTIAL, #1b stays OPEN,
#6/#8.4/#8.6/G2-06/G2-07 and G3-06 stay PARTIAL/BLOCKED, G3-04 stays
PARTIAL/BLOCKED (R11 single-host firewall supplement), M0.5 stays OPEN, and M1
E1–E11 evidence still awaits maintainer review.

No machine names, local paths or task/agent identifiers are recorded here.

## Retained evidence and source

- Retained `RESULT.md` (4,508 bytes), SHA-256
  `9ac7a6c2bc5f98a0dfc432c1e0bcdc8fccf75bb837dbec6ac3f624846e088190`.
- Retained `built-hashes.txt`, SHA-256
  `686a0811f397f40732529141f3e07f352b7876d2b642c167418d6da5633d32e0`.
- Retained `source.sha256`, SHA-256
  `e1d7a73b57ce022c3bc6661d558cb23b6167e6cbf60f1288b1d6cf3371213dc7`;
  retained source archive `src.tgz`, SHA-256
  `d94ee71ae566c732a629b47d70a581af3919cecb0ba0077520abb314c8a9396f`.
- Source: clean `git archive` of
  `237fdcb25be63dfd0f9f7553ec203559d498352d`, extracted under **umask 077**.
  That extraction mode is the condition that exposed the COPY permission defect
  in run4–run6.

## Input verification

- Base images were fetched by index digest from registry-1.docker.io. Every
  manifest, config and layer was checked, including each layer's `diff_id`
  (`images.py`):

| Base image | Index digest |
|---|---|
| `python:3.12-slim-bookworm` | `sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64` |
| `caddy:2.10.2-builder` | `sha256:01668408cc26e2e00c9d067c30cb43b2ba14ad1f2808beda55503cb2a31f59dc` |
| `caddy:2.10.2` | `sha256:c3d7ee5d2b11f9dc54f947f68a734c84e9c9666c92c88a7f30b9cba5da182adb` |
| `golang:1.24.5-bookworm` | `sha256:ef8c5c733079ac219c77edab604c425d748c740d8699530ea6aced9de79aea40` |
| `golang:1.26.12-bookworm` | `sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff` |
| `debian:bookworm-slim` | `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` |
| `docker/dockerfile:1` | `sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183` |

- Build dependencies:
  - 26 wheels, each matched against the hash in `requirements.lock`.
  - Go module trees for Caddy, egress and gost: 468 zips, `go mod verify`
    passed, and the repository `go.sum` was unchanged.
  - Hysteria v2.14.0 and gost 3.3.3 source checked against the hashes in
    `build-upstreams.sh`.
  - buildx v0.39.1, SHA-256
    `903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4`,
    from the GitHub release digest.

## Build (run7): NIC-less guest, empty dockerd 29.1.3

The guest had no external NIC. The only network was loopback, serving a
digest-only registry mirror, a PEP 503 index and a GOPROXY file tree.

Counters: 41 mirror requests, **0 tag requests refused**, 26 wheels, 158 module
zips.

| Image | Manifest digest | Config | Layers | User | Notes |
|---|---|---|---|---|---|
| control-plane | `sha256:b8e1085b51ac7b30468255b096613a94e1d48f1f95842884c9a567ac8858f07e` | `45e9c2a2…` | 12 | 10001 | 0 files under `/app` unreadable by other |
| caddy | `sha256:44718e8c5423b2ec8cf81129829279560e69cd56c3547e282d3a470c13595012` | `23c113b2…` | 9 | 20001 | v2.10.2; `dns.providers.rfc2136` present |
| egress (core) | `sha256:cc4cf6fd7a46d2f4e6ba7beaa15da407619e04dfda0c9b460e9e7f8b54b57e07` | `b2ef7568…` | 9 | 10003 | |
| egress-dataplane | `sha256:caf27aec9af3e26c2d4acfa57d07f69dbb2a80869ec5f80ceedabffc15e5bf28` | `c9fcd6f8…` | 11 | 10003 | hysteria v2.14.0, gost 3.3.3-ownmesh.1 (go1.26.12) |

All four images carry `org.opencontainers.image.revision=237fdcb`. Saved tar
hashes are recorded in `built-hashes.txt`:

| Saved artifact | SHA-256 |
|---|---|
| `built/caddy.oci.tar` | `5ddc201ba9ba4b092589cc40b0a397c78a141c04780af87b8c02bb3f611342ca` |
| `built/control-plane.oci.tar` | `d5d7f29d2fa86e6643525af68fa9c688da7bf8e6b4105a00969fce42885f114a` |
| `built/egress-dataplane.oci.tar` | `70846d23329c736c01febfb94d273198ec2cb1d96908b6d487e899e983e19bc9` |
| `built/egress.oci.tar` | `024881d00910337394ad81d9f84de271d357ddb4128b072a6acfcfe7b79f0947` |
| `built/caddy.build.log` | `cc2d2ab9a65c16a0ca0b9a178cea5b7d3cc9566f3cb0833a8a48d8aca60dc2bb` |
| `built/egress.build.log` | `b98b53280710862f8749eb0ecb1ace1422d856199f7f63f52ae2a0e830055fca` |

## Split first-boot (run8): two empty engines, deployed by digest

- Host prerequisites were set explicitly, not bypassed:
  `ip_unprivileged_port_start=0` and `/dev/net/tun` mode `0666`. The real
  `FB015`/`FB016` preflight from `c67e78d` ran and passed.
- `meshctl first-boot --apply` (control) ran these steps:
  `headscale-start`, `headscale-api-key`, `core-start`, `overlay-ca`,
  `overlay`, `adopt-addresses`, `adopt-infrastructure` (adopted), `render`,
  `core-reload` (completed).
- `migrate` exited 0.
- control-plane: healthy, UID 10001, read-only root, running the R9 digest.
- caddy (the real image, not the standalone binary used in R8): healthy,
  UID 20001, read-only root. TLS against the internal CA returns HTTP/1
  management 404 and h2 over ALPN.
- Original `containerboot` overlay on both nodes, with official Headscale
  0.27.0:
  - egress join phase1 reached `overlay_ready`;
  - HMAC tampering returns `EGH037`; a wrong address returns `EGJ020`;
  - TSMP over IPv4 and IPv6;
  - after force-recreate, keys and IPs are unchanged and the invalid auth file
    is unused; node counts were `0-1-2-2-2`.
- Ended with `compose down`; both engines stopped and QEMU exited 0.

## Defect found and fixed during R9

- run4–run6: `migrate` failed with `PermissionError: /app/app/__init__.py`.
  `COPY` kept the build context's `0600` modes, so image content depended on
  the builder's umask.
- `237fdcb` fixed this: every `COPY` now gets an explicit `--chmod`, and
  `check_repo` enforces it. The run7 rebuild from the same umask-077 source
  passed.

CI context at the time of this record: `1cf9d67` run `50294912224` and
`b02005a` run `50297278757` completed **13/13 all jobs successful**; `237fdcb`
run `50299437562` is **12/13** (sole failure was the meshctl outdated COPY
assertions, fixed in `ed1dd1a`). Subsequent runs: `db33b5a` run `50302083131`
was cancelled; `854c37d` run `50305543620`, `2f4ca22` run `50307703396`,
`d23d947` run `50353762287`, `c34ada3` run `50355956426`, `c4ccd4a` run
`50360876457`, `7a99b90` run `50362963955`, `c2340fc` run `50370337461` and
`de9e736` run `50380362030` (unsigned GHCR workflow, **not yet dispatched**)
completed **success** (`ce79a32` run `50313103179` and `8ef0ad7` run
`50369483259` cancelled; `7170d84` run `50351396162` failure, races fixed in
`d23d947`).

## Boundaries (not covered)

- Not a signed release. The image lock is isolated
  (`status=isolated-r9-unsigned`) and the images are local builds, not
  published artifacts.
- Isolated KVM with no external network. The two hosts are linked by veth inside
  one guest kernel; there are no host-network systemd units and no production
  host-network/systemd deployment.
- Egress was taken only to `overlay_ready`. Registration to `active` needs the
  firewall proof; R6 covered the systemd firewall verifier separately, but R9
  did not combine them. R12 later records isolated KVM two-guest split
  active+firewall combined/reboot/outage bounded PASS
  ([R12 evidence](r12-split-reboot-evidence.md)), still not production
  host-network/systemd, not split external HY2/Caddy coexistence and not split
  external HY2/public proxy auth or split full deny matrix; G3-04/G3-06 and #8.4
  split production host-network evidence remain PARTIAL/BLOCKED.
- Phase-0 cold start only. Host reboot persistence was covered in R8 with the
  earlier images and is not repeated here.
- Owned-guest/systemd complete first boot is still missing; the explicit
  guest-init prerequisites are not a code exemption. A published digest-pinned
  unsigned release image cold start, Compose ordering across a real reboot,
  split public ACME, ACME renewal, DNS redundancy/independent failure domain,
  external internet DERP and split public HY2 remain unrecorded;
  single-host public HY2 acceptance on these R9 digests is recorded separately by
  [R11](r11-public-hy2-evidence.md) (internal CA only at R11, unsigned variant,
  single-host) and single-host public ACME DNS-01, public VPS reboot
  fail-closed/persistent and external HY2 over public TLS by
  [R13](r13-public-acme-evidence.md) (R9 unsigned local images via one-time
  loopback registry, one issuance/no renewal test, DNS same VPS/no secondary NS,
  findings 1–4 subsequently fixed by task H `7a99b90` and hardened by task I
  `8ef0ad7`/`c2340fc`); R12 adds isolated KVM two-guest split
  active+firewall/reboot/outage bounded PASS only (isolated KVM/private L2, no
  production host-network/systemd, no split external HY2/Caddy coexistence or
  fresh registration under outage, R12 §5 findings 1/2/4 fixed in
  `d23d947`/`8ef0ad7` and 6 documented, finding 3 open, finding 5 optional/unchanged).
- Therefore R9 is focused progress, not full production acceptance:
  #1b/G2-07 are not closed and remain OPEN/PARTIAL; #6/#8.4/G2-06/G2-07 remain
  PARTIAL/BLOCKED; #1a stays PARTIAL; M0.5 stays OPEN.

## 简短中文索引

- **判定：** R9 **PASS**（`run7` 离线构建生产镜像，`run8` 隔离 KVM/veth 完整 split
  first-boot，无 `FB010`）。源为 clean `237fdcb25be63dfd0f9f7553ec203559d498352d`
  的 `git archive`，umask 077 检出；证据 `RESULT.md` SHA-256
  `9ac7a6c2…8190`、`built-hashes.txt` `686a0811…32e0`、`source.sha256`
  `e1d7a73b…3dc7`、`src.tgz` `d94ee71a…396f`。
- **输入校验：** python/caddy-builder/caddy/golang 1.24.5/golang 1.26.12/debian/
  dockerfile 基础镜像按 index digest 拉取并逐 manifest/config/layer/`diff_id`
  校验；26 wheels 哈希匹配 `requirements.lock`；Go 模块树 468 zips、
  `go mod verify` 通过、仓库 `go.sum` 不变；hysteria v2.14.0/gost 3.3.3 源码与
  buildx v0.39.1 校验。run7 仅 loopback registry mirror + PEP503 + GOPROXY 文件树：
  41 mirror requests、0 tag requests refused、26 wheels、158 module zips。
- **镜像：** control-plane manifest `b8e1085b…8f07e`/config `45e9c2a2…`/12 层/
  UID 10001；caddy `44718e8c…95012`/`23c113b2…`/9 层/UID 20001；egress core
  `cc4cf6fd…57e07`/`b2ef7568…`/9 层/UID 10003；egress-dataplane
  `caf27aec…5bf28`/`c9fcd6f8…`/11 层/UID 10003（hysteria v2.14.0、gost
  3.3.3-ownmesh.1、go1.26.12）；均带 `org.opencontainers.image.revision=237fdcb`。
- **first-boot：** 两空引擎按 digest 部署；前置条件显式设置而非绕过
  （`ip_unprivileged_port_start=0`、`/dev/net/tun` 0666），真实 `c67e78d`
  preflight `FB015`/`FB016` 通过；`meshctl first-boot --apply` 控制步骤全部完成、
  `migrate` exit 0；control-plane/caddy 真实镜像 healthy、只读 root、UID
  10001/20001，caddy 内部 CA TLS HTTP/1 management 404 + h2 ALPN；原版
  containerboot 双节点 + 官方 Headscale 0.27.0：join phase1 `overlay_ready`、
  HMAC 篡改 `EGH037`、错地址 `EGJ020`、TSMP v4/v6、force-recreate 身份/IP 不变、
  节点数 0-1-2-2-2；compose down 后两引擎停止、QEMU exit 0。
- **缺陷与修复：** run4–run6 `migrate` 因 `COPY` 保留 umask 077 的 0600 权限报
  `PermissionError: /app/app/__init__.py`；`237fdcb` 为全部 `COPY` 加显式
  `--chmod` 并由 `check_repo` 强制，run7 以同样 umask 源重建通过。
- **边界与状态：** 非 signed release（lock `status=isolated-r9-unsigned`、本地
  构建）；隔离 KVM 无外网、两 host 经同一 guest kernel 内 veth、无 host-network
  systemd units；egress 仅到 `overlay_ready`，未与 firewall proof 合并（R6 仅单独
  验证 systemd firewall verifier）；仅 phase-0 cold start，host reboot persistence
  由 R8 早镜像覆盖未重复；owned-guest/systemd 完整首启仍缺。后续 R11 使用这批
  R9 digest 记录单机公网 HY2 验收 PASS（[R11 证据](r11-public-hy2-evidence.md)；
  R11 仅 internal CA、未签名变体、单机边界），R13 使用同批 R9 未签名本地镜像经
  一次性回环 registry 记录单机公网 ACME DNS-01 PASS (bounded)（[R13 证据](r13-public-acme-evidence.md)：
  默认信任公网 TLS、公网 VPS 重启 fail-closed/persistent、外部 HY2 public TLS；
  仅 single-host、一次签发/未测续期、DNS 同机无 secondary NS、发现 1–4 后续已由任务 H `7a99b90` 修复并由 `8ef0ad7`/`c2340fc` 加固）；
  split 公网 ACME、ACME 续期、DNS 冗余/独立故障域、split 公网 HY2、overlay SOCKS、
  split VPS 重启/boot ordering 与签名 release 仍 open。**不关闭
  #1b/G2-07**：#1b 仍 OPEN，G2-06/G2-07 及 #6/#8.4/#8.6 与 G3-06 仍
  PARTIAL/BLOCKED，G3-04 仍 PARTIAL/BLOCKED（R11 单机 firewall 补证），#1a
  PARTIAL，M0.5 仍 OPEN，M1 E1–E11 待维护者复核。R12 后续记录隔离 KVM 双 guest
  split active+firewall/reboot/outage bounded PASS（审计日志不变、无重新注册；
  非生产 host-network/systemd、未测 split 外部 HY2/Caddy 共存、T2 未走
  pending→retry→active/outage 下全新注册，R12 §5 findings 1/2/4 已由 `d23d947`/`8ef0ad7` 修复、6 已文档化，finding 3 仍 open、finding 5 可选/未改），主状态不变。
  CI 事实：`1cf9d67`
  run `50294912224` 与 `b02005a` run `50297278757` 均 13/13 全部成功；`237fdcb`
  run `50299437562` 12/13（唯一失败 meshctl 旧 COPY 断言，已在 `ed1dd1a` 修复）；
  `db33b5a` run `50302083131` 取消；`854c37d` run `50305543620`、`2f4ca22` run
  `50307703396`、`d23d947` run `50353762287`、`c34ada3` run `50355956426`、
  `c4ccd4a` run `50360876457`、`7a99b90` run `50362963955`、`c2340fc` run
  `50370337461` 与 `de9e736` run `50380362030`（未签名 GHCR 工作流，尚未 dispatch）
  均 **success**（`ce79a32` run `50313103179` 与 `8ef0ad7` run `50369483259` 取消，
  `7170d84` run `50351396162` 失败且两处竞态已在 `d23d947` 修复）。
