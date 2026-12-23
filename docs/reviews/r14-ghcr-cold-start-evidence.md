<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R14: unsigned GHCR release, independent rebuild comparison, and single-host VPS cold start

**Verdict: PASS (bounded).** Date: 2026-12-23 (UTC). R14 records the first
manual dispatch of `.github/workflows/release-images.yml` (unsigned M0.5
images published to public GHCR), an independent 5/5 reproducible rebuild
comparison on a separate Ubuntu 22.04 host (`ma-work`), and a single-host
digest-pinned cold start from public GHCR on the same public VPS as R11/R13
(`om-vps`). This record also logs commits `b6579a4..a1b7303`, culminating in
public CI run `51273574828` on `a1b7303` (**13/13 success**).

**What R14 does and does not change.** R14 resolves the "unsigned GHCR
workflow not yet dispatched" and "single-host unsigned GHCR digest-pinned cold
start not run" operational items. It does **not** change any M0.5 gate verdict:
**M0.5 stays OPEN**, `#1a` stays **PARTIAL**, `#1b` stays **OPEN**,
`#6/#8.4/#8.6` and `G3-04`/`G3-06`/`G2-06`/`G2-07` stay **PARTIAL/BLOCKED**,
`#8.5b`/`G2-11`/`G2-12`/`G3-05` stay **PARTIAL**, and **M1 E1–E11** evidence
awaits maintainer review. Signed release (cosign/SBOM/provenance — M6), split
production host-network/systemd, split public ACME, split external HY2/Caddy
coexistence, overlay SOCKS/UDP relay, ACME renewal, DNS redundancy/independent
failure domain, real mobile emulator host-guard trace, and the G2-11 download
streaming pipeline remain open.

No real public IP addresses, operator/agent identifiers, personal home paths,
credentials, private-key values, or subscription tokens are recorded here. The
public wildcard certificate domain `*.om.maziteng.cn` and its
issuer/serial/validity fields match R13.

## 1. Evidence identity and SHA-256 verification

All 8 entries in the repository-external read-only R14 evidence bundle's
`SHA256SUMS` were re-computed locally and matched byte-for-byte before
recording this document:

| File | SHA-256 |
|---|---|
| `RESULT.md` | `14823fac95b8cba5b2c44d7e9667d0d6ae90dc9a70c6c26cfc0484cac61776d9` |
| `images.lock.toml` | `29d8faba14fb4869a57a092059a0ce0b54b0729a176e4768ce146766ab017185` |
| `release-manifest.json` | `80251738b351aec044b387db1091e9e42ec1bcb83179c447bd1c5ba35e1ac75b` |
| `mawork-rebuild-compare.log` | `5f7c89ff122ccf1ed3978507be4fa51935d80837b698ea15b7f9aa62931bd6a9` |
| `mawork-r9-compare.log` | `dd5bf55b0ab9670e1ae08418c994aece7170cd7145d8187d364ad520f73208ee` |
| `vps-step-a-pull.log` | `15a0b64abe3a39bd0f634b406f023203f0dd4c9d456942e245cc346fb406ae8a` |
| `vps-step-b-join.log` | `071d244906184289bf525eb031b73cc3b41250dd395bebf77549f8bd6f0dce1d` |
| `vps-verify-final.log` | `b3f005fa90aaad13458c197369f516503ef9113dbaae407d0636f149562f71a7` |

## 2. Unsigned GHCR release workflow (`51266297476`)

- Source commit built: `359f54e0218609450f410eb825028d9a8efdc0a3`
  (`SOURCE_DATE_EPOCH=1798005859`, tag `sha-359f54e02186`).
- Preceding CI run: `359f54e` CI run `51262118351` completed **13/13 success**
  on attempt 2 (after cancelling a hung desktop runner).
- Release workflow: `.github/workflows/release-images.yml`
  (`workflow_dispatch`), run `51266297476` on `359f54e02186`, duration 8m48s,
  **success** (logged in `m0.5-ci-ledger.json` under `359f54e02186` with
  `workflow: "release-images.yml"`).
  - BuildKit: `moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c`.
  - Buildx: `github.com/docker/buildx v0.39.1 334b63fe2bb0f0e89a8fd067704a0d113f57ec25`.
  - Platform: `linux/amd64`.
  - Status: `unsigned-m0.5` (`signed: false`, `provenance: false`, `sbom: false`).
  - Lock file: `images.lock.toml` (`status = "release-unsigned"`, `resolved = true`).
  - Two fresh builders (A, B `--no-cache`) produced identical manifest and
    config digests for all 4 pushed images and internal `egress-core`.
  - Tagging used `--prefer-index=false`, publishing single-platform OCI
    manifests with exact matching digests at `sha-359f54e02186`.
  - Go VCS metadata check ran under Go `1.26.12` (captured outside `if` with
    module-info assertion): clean for Caddy, overlay binaries, `egress-ctl`,
    `egress-proxy`, and `gost`.
- Public GHCR visibility: all 4 packages are publicly pullable (anonymous token
  plus manifest GET returned HTTP 200 with matching digest).

| Image | Ref | Manifest Digest | Config Digest |
|---|---|---|---|
| `control` | `ghcr.io/codemzt/ownmesh-control-plane` | `sha256:0fd96cd6e3259646ff7a69b07bbc87cf4a10c7760a1463a351cf2b6388b4115e` | `sha256:330cbe16c7a19cda90f0560ef130d9bf3b5af840d3455a1d81dc44bc52c2bf14` |
| `caddy` | `ghcr.io/codemzt/ownmesh-caddy` | `sha256:15975232d56ebf0d315a07026175527823987f3910ba37214ffa74cb12c0415d` | `sha256:d826091c83da86143b786722cc2ed4accc09dadc16124f2e5027d72ab6030286` |
| `egress` | `ghcr.io/codemzt/ownmesh-egress` | `sha256:60b3f24c731ea850a3e5aaef6733bc263e897328f46f15ef1bba31695f97c6eb` | `sha256:307aae96593234b3ff04dc3a945253bb4b295443614e995ff1d5736c121670af` |
| `overlay` | `ghcr.io/codemzt/ownmesh-overlay` | `sha256:280ba67993f043693ea12337bd091b5e0b4d1f8b3e3e2410ac5aba14ec730b6e` | `sha256:8409976239c5fd6e5634f49fbbea1ea27224ac32c8dd415d639dbcad5e760ea8` |
| `egress-core` (internal, not pushed) | — | `sha256:c7775daaf3be2bd196739c51ed7890a64446eda605c8fa1d0b4b748f4362bd19` | `sha256:cd0adb10cbd08ec2bf8c45270d984e62d5a533f2abac35b154b5173a297a60b5` |
| `headscale` (upstream) | `docker.io/headscale/headscale` | `sha256:7df600913703726b2ff43ee36daf1d52d281623983469856666f7c001802c2ce` | — |

## 3. Independent rebuild verification (`ma-work`)

- Host: `ma-work` (Ubuntu 22.04, Docker 29.1.3, SHA-256-verified
  `docker-buildx v0.39.1`, Python 3.12).
- Evidence: `mawork-rebuild-compare.log` (`tools/release/rebuild-compare.py`,
  4m20s, exit 0).
- Result: **5/5 MATCH** — both manifest AND config digests match the GitHub
  Actions `ubuntu-24.04` build for `egress-core`, `control`, `caddy`, `egress`,
  and `overlay`, and `images.lock.toml` matches `release-manifest.json`.
- Informational R9 comparison (`mawork-r9-compare.log`,
  `tools/release/r9-compare.py`):
  - **MATCH** vs R9 classic-builder OCI tars: `/usr/bin/caddy`,
    `/usr/local/libexec/ownmesh/egress-proxy`,
    `/usr/local/libexec/ownmesh/hysteria`,
    `/usr/local/libexec/ownmesh/gost`,
    `/usr/local/bin/ownmesh-control-plane`, and
    `/usr/local/bin/ownmesh-migrate`.
  - Expected diffs: `egress-ctl` (task E `d23d947` + task I `8ef0ad7` changes)
    and `/usr/local/lib/python3.12/site-packages` (`1656` files vs `2568`
    files — `--no-compile` omits `.pyc` files).

## 4. Single-host VPS cold start (`om-vps`)

- R13 state was backed up to `/root/r13-state-backup.tgz` (`5.2M`, `0600`,
  `tar -tzf` verified); `/root/r11-state-backup.tgz` was left untouched.
- The R13 stack was torn down (`compose down -v`), `/srv/ownmesh` removed, and
  R9 images pruned (`607.3MB` reclaimed). All 5 digest-pinned images were
  pulled directly from public GHCR and Docker Hub (`vps-step-a-pull.log`, 1m07s;
  `3.1G` disk free / 65% used after pull).
- `meshctl` and systemd units were updated from `git archive 359f54e` (staged
  under `/opt/ownmesh-test`).
- `config validate --strict --image-lock` against the unsigned release lock
  returned `ok: true`, `errors: []`, and the distinct `CFG092` warning
  `"unsigned release lock; digests are not a signed release manifest"`.
- `bootstrap --apply --profile single-host --with-egress --image-lock ... --admin-password-stdin`
  succeeded on fresh `/srv/ownmesh` (reusing `/root/ownmesh-admin-password`
  outside `/etc/ownmesh`, avoiding `BOOT013`).
- The R13 Let's Encrypt production wildcard certificate (`CN=*.om.maziteng.cn`,
  issuer Let's Encrypt YE1, serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`,
  notAfter `2027-03-18`) was preserved to avoid duplicate production issuance
  (rate limit); the plaintext carryover directory was deleted after
  verification.
- `meshctl secret set acme-dns --stdin --state-root /srv/ownmesh --json`
  succeeded with zero echoed secrets, writing mode `400` owned `20001:20001`
  (dir `700 20001:20001`), SHA-256
  `c6c00e289f1e1cb54dec857cf4d2fddc6a93bf48647657bac2485727c4df1b1f`.
- `first-boot --apply` (`--pull never`): 4/4 core containers healthy (`control`,
  `caddy`, `headscale`, `overlay-client`).
- `egress-ctl` was extracted from
  `ghcr.io/codemzt/ownmesh-egress@sha256:60b3f24c…`; updated
  `ownmesh-firewall@.service` (`CollectMode=inactive-or-failed`) was installed
  and `ownmesh-firewall.socket` restarted.
- The first `egress adopt` hit transient `EGH009` while Caddy was still binding
  port 443; the second run succeeded cleanly (`node_id: 1`, `100.64.0.1`,
  `fd7a:115c:a1e0::1`), followed by `render` (firewall plan SHA-256
  `9a04cbea6dd099331321ffd6cccbb5ff6cbab52fb57dc2046b741823ff6a0eaa`),
  `nft -c -f` / `nft -f`, and `egress join` reaching `status: active`,
  `hy2_pin_staged: true`, `subscription_rev: 3` (`vps-step-b-join.log`).

## 5. Verification (`vps-verify-final.log` + workstation probes)

- **6/6 containers** running `healthy`, every `Config.Image` pinned by
  `@sha256:...`.
- `meshctl doctor --security`: `ok: True`, `14 ok, 1 skip, 0 fail`.
- `CollectMode=inactive-or-failed` verified on
  `/etc/systemd/system/ownmesh-firewall@.service`; `nftables.service` `enabled`
  (no `flush ruleset`); `ownmesh-firewall.socket` `active`; **0 failed systemd
  units**.
- Listeners: `UDP 443` solely `hysteria` (`0.0.0.0:443`); `TCP 80/443` solely
  `caddy`.
- Public WebPKI probes from workstation: `well-known=200 verify=0`,
  `HTTP->HTTPS 308`, `hs/api/v1/node=404`, forced `admin=404`, forced
  `internal=404`.
- Resources: `3.1G` disk free (65% used), `228Mi` RAM available + `761Mi` swap
  free.

## 6. Boundaries and rollback

- **Unsigned M0.5 release** (`signed: false`, no cosign/SBOM/provenance — M6).
- **Single-host only.** Split production host-network/systemd, split public
  ACME, split external HY2/Caddy coexistence, overlay SOCKS/UDP relay, ACME
  renewal, and DNS redundancy/independent failure domain remain open.
- **LE cert preserved from R13** (no duplicate production issuance); ACME
  renewal remains untested.
- **VPS reboot persistence and external HY2 client** were exercised in R13
  against the same `nftables.service` + `firewall.nft` pattern, not re-run in
  R14.
- **Transient `EGH009`** right after `first-boot` is logged as a minor
  operator timing observation (retry succeeded immediately).
- **Deployment state:** remains running on `om-vps` as the public test
  instance.
- **Rollback:** R13 state backup `/root/r13-state-backup.tgz` (`0600`); deeper
  fallback `/root/r11-state-backup.tgz`.

## 7. Post-R13 commits `b6579a4..a1b7303` and CI `51273574828`

| Commit | CI run | Conclusion | Summary |
|---|---|---|---|
| `def308d` | — | — | Hardens transfer crash/expiry cleanup and local download temp safety (G2-11; download streaming pipeline remains open, G2-11 stays PARTIAL). |
| `359f54e` | `51262118351` | `success` | Reconciles M0.5 CI ledger, stale review docs, guards README, and zh-CN docs index; 13/13 on attempt 2 (after cancelling hung desktop runner). Preceded `release-images.yml` `51266297476` on `359f54e02186` (`success`, 8m48s). |
| `ed03975` | — | — | Emits rendered split firewall verifier drop-in from `meshctl` (**R12 finding 3** fixed, with real Go `test_firewall_plan_uses_agent_output`; live split re-verification still pending). |
| `4a655fc` | `51266375133` | `cancelled` | Fixes `remote-go` Ed25519/fingerprint SSH interop and adds CI `TestRealHostGuard`; first run exposed pseudo-update black first frame, and desktop Step 8 hung. |
| `626b547` | `51269461662` | `cancelled` | Adds `Event.PixelRects` to skip non-pixel RFB updates before first frame and resize-only clears; `-race` caught `register.go` `init` data race; `TestRealHostGuard` exposed TigerVNC 1.13.1 same-size `ExtendedDesktopSize` livelock. |
| `36471ce` | `51270402279` | `cancelled` | Builds `rfb.open` response before starting reader goroutine to fix `register.go` data race; `-race` passed; `TestRealHostGuard` timed out with 600 non-incremental requests in 10s; desktop Step 8 hung. |
| `be98caf` | `51272802303` | `cancelled` | Fail-fast diagnostics in `TestRealHostGuard` confirmed exact `set_pixel_format_hex` / `set_encodings_hex` and 600 `fbur_ms` livelock. |
| `a1b7303` | `51273574828` | `success` | **13/13 success.** Treats same-size `DesktopSize`/`ExtendedDesktopSize` as confirmation to avoid TigerVNC livelock; `TestRealHostGuard` (shared Go engine → real `host-agent` RFB guard → real `Xtigervnc 1.13.1`) PASS in 0.79s, `revoke` closed live relay in 64.97ms, exact `640x480` `#102030ff` `CRC32=4e4cf8f5` across `60/30/15` fps. |

Across `4a655fc..a1b7303`, `TestRealHostGuard` uncovered and fixed **5 real
bugs**: (1) Ed25519 SSH interop, (2) padded SHA-256 fingerprint interop,
(3) pseudo-update black first frame (`Event.PixelRects`), (4) `register.go`
`init` data race, and (5) TigerVNC 1.13.1 same-size `ExtendedDesktopSize`
livelock. Note that `TestRealHostGuard` runs the shared Go engine directly in
CI; a real Android/HarmonyOS mobile emulator trace through the real host-agent
RFB guard is still unrecorded, so `#8.5b`/`G2-12`/`G3-05` stay **PARTIAL**.

## 简短中文索引

- **判定与日期：** R14 **PASS（有界）**，2026-12-23 UTC。完成未签名 M0.5
  GHCR 镜像发布工作流首次手动 dispatch、独立 Ubuntu 22.04 构建机（`ma-work`）
  5/5 可复现重建核对，以及公网 VPS（`om-vps`）单机 digest-pinned 冷启动；同时
  记录 `b6579a4..a1b7303` 及公开 CI `51273574828`（**13/13 全部成功**）。
- **哈希核验：** 外部只读证据包 `SHA256SUMS` 全部 8 项重新计算均完全一致。
- **GHCR 发布与复现：** `.github/workflows/release-images.yml` run
  `51266297476`（源码 `359f54e02186`，前置 CI `51262118351` attempt 2 13/13
  成功），8m48s **success**，`unsigned-m0.5`（`signed: false`、`provenance:
  false`、`sbom: false`），`images.lock.toml` `status = "release-unsigned"`、
  `resolved = true`；4 个 GHCR 包均匿名可读且 digest 匹配；`ma-work`
  `rebuild-compare.py`（4m20s）**5/5 MATCH**（manifest 与 config 双匹配）；
  `r9-compare.py` 中 6 项二进制与 R9 一致，`egress-ctl` 与 `--no-compile`
  `site-packages`（1656 vs 2568）为预期差异。
- **VPS 冷启动与验证：** R13 备份至 `/root/r13-state-backup.tgz`（`0600`），
  保留 LE 生产通配符证书（serial `06A4EEE8B8898D7E333BCE10B747EFD50DAC`）；
  `meshctl secret set acme-dns --stdin` 零回显写入 `400 20001:20001`；
  `first-boot --apply`（`--pull never`）4/4 core healthy；
  `CollectMode=inactive-or-failed` 生效；首次 `egress adopt` 因 Caddy 绑定 443
  瞬间出现 `EGH009`，重试即成功至 `active`、`hy2_pin_staged: true`、
  `subscription_rev: 3`；最终 6/6 容器 healthy（全 `@sha256:` pin）、
  `doctor --security` 14 ok/1 skip/0 fail、UDP 443 仅 `hysteria`、TCP 80/443
  仅 `caddy`、公网 `well-known=200 verify=0`、`308`、
  `admin`/`internal`/`hs/api/v1/node` 均为 404。
- **提交与 CI（`b6579a4..a1b7303`）：** `def308d` 加固 G2-11 崩溃/过期清理与本地
  下载临时文件安全（下载流式管线仍 open）；`ed03975` 修复 R12 finding 3（split
  drop-in 渲染输出，实机 split 复验待做）；`4a655fc`/`626b547`/`36471ce`/`be98caf`
  均 `cancelled`；`a1b7303` run `51273574828` **13/13 成功**，`TestRealHostGuard`
  （共享 Go 引擎 → 真实 host-agent RFB guard → 真实 `Xtigervnc 1.13.1`）0.79s
  PASS，`revoke` 64.97ms 关闭中继，修复 5 个真实 bug（Ed25519、padded SHA-256
  fingerprint、pseudo-update 黑屏首帧、`register.go` 数据竞态、TigerVNC 同尺寸
  `ExtendedDesktopSize` 活锁）。
- **边界与门禁状态不变：** 未签名 release、仅 single-host、沿用 R13 LE 证书未测续期、
  未重跑重启/外部 HY2；**M0.5 仍 OPEN**，`#1a` PARTIAL，`#1b` OPEN，
  `#6/#8.4/#8.6` 与 `G3-04`/`G3-06`/`G2-06`/`G2-07` PARTIAL/BLOCKED，
  `#8.5b`/`G2-11`/`G2-12`/`G3-05` PARTIAL，M1 E1–E11 待维护者复核。
