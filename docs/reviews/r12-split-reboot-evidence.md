<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R12: split-profile reboot and outage acceptance evidence (isolated KVM)

**Verdict: PASS (bounded).** Date: 2026-12-18. Source commit
`ce79a32d2aaa2ad3c6f4bd1667320703d78b4024`. R12 records split-profile
reboot, outage and recovery acceptance in an isolated two-guest KVM
environment. It does **not** promote or close M0.5: row #1b stays **OPEN**;
rows #6/#8.4/#8.6 and G3-04/G3-06 stay **PARTIAL/BLOCKED**; G2-06/G2-07 stay
**PARTIAL/BLOCKED**; M0.5 remains **OPEN** and M1 E1–E11 evidence still owes
maintainer review/sign-off. R12 records six findings for the repository but
does not fix them (no code, design or contract change is claimed here).
**Later R13 update:** [R13](r13-public-acme-evidence.md) records single-host
public ACME DNS-01 (RFC 2136), public VPS reboot fail-closed/persistent and
external HY2 over public TLS; R12's own boundaries below remain point-in-time
(isolated KVM, internal CA, no ACME, split external HY2 not run), and R13 does
not close split public ACME, split production host-network/systemd, split
external HY2/SOCKS, split Caddy+HY2 coexistence, ACME renewal, DNS
redundancy/independent failure domain or signed release (R13 is single-host
only, R9 unsigned local images via one-time loopback registry, one production
issuance/no renewal test, DNS same VPS/no secondary NS, external HY2 Linux
hysteria 2.x only/no UDP probes beyond 443, findings 1–4 pending task H). Main
row statuses are unchanged.
The evidence is repository-external and read-only; this document references it
and does not modify it. No local paths, machine names, operator/agent
identifiers, credential values or real public IP addresses are recorded here;
the RFC 5737 test addresses (`192.0.2.0/24`, `198.51.100.0/24`) and the overlay
test addresses remain test-lab locations only.

## 1. Evidence identity and integrity

- `RESULT.md`: 5,302 bytes, SHA-256
  `ddd2d5b4e2218a14e3b4253c54f2885fd896349529fd98ac5f88bcfabbf4913b`.
- `SHA256SUMS`: 2,080 bytes, SHA-256
  `2cc72a4520490572bba2db3b6b385a0f6ad38a15dbfea50ae2a2453fc8f64209`.
- `SHA256SUMS` contains 24 file entries and covers every evidence-bundle file
  except itself; all 24 entries verify, including the `RESULT.md` entry, which
  matches the digest above. The bundle contains 25 files including
  `SHA256SUMS` itself, so all 25 bundle file identities are accounted for
  (24 parsed manifest entries plus the manifest digest recorded here).
- Source commit (`src.commit`, SHA-256
  `84c00e5219d220a34d71018484213ac6fee647ef99898b0e1ef7cb6316b4fc98`):
  `ce79a32d2aaa2ad3c6f4bd1667320703d78b4024`.
- The OCI tar hashes are recorded in `oci.sha256` (SHA-256
  `6e4495409076004a0f420246ef18cf9b557ff24f53ba5f2f7a9861eebbc6e31b`):
  - `oci/caddy.oci.tar`
    `5ddc201ba9ba4b092589cc40b0a397c78a141c04780af87b8c02bb3f611342ca`;
  - `oci/control-plane.oci.tar`
    `d5d7f29d2fa86e6643525af68fa9c688da7bf8e6b4105a00969fce42885f114a`;
  - `oci/egress-dataplane.oci.tar`
    `70846d23329c736c01febfb94d273198ec2cb1d96908b6d487e899e983e19bc9`;
  - `oci/headscale.oci.tar`
    `0361d9ed0ab60af60aff05ac15ac166de84840badd30469f4980bc30a4a66958`;
  - `oci/overlay.oci.tar`
    `868faa675bc598b72a794bd446724b5f2dc3051ae009b36dd1eed0cec8dd5885`.

## 2. Setup and flow

- **Environment:** two KVM guests on non-root QEMU, `-nic none`, L2 socket
  link only; control guest `192.0.2.1`; egress guest `192.0.2.2` plus eth1
  `198.51.100.2`. PID 1 is systemd; each guest has a persistent 8 GB ext4
  disk. The guest kit is `start_qemu.py`, `build_guest.py`, `seriald.py`,
  `serial_cmd.py` and `rootfs/init`. There is no NAT or Internet path.
- **Control flow:** `bootstrap` → `first-boot`.
- **Egress flow:** `egress join-token --bundle-dir` → `egress join
  --bundle-dir` → `egress adopt --role egress --identity-out` → `egress join
  --identity-file --dns-resolver 192.0.2.1:53 --egress-ctl-bin ...`.
- **Split firewall verifier:** `ownmesh-firewall.socket` with drop-in
  `ownmesh-firewall@.service.d/split.conf` adding `--dns-resolver
  192.0.2.1:53 --control-overlay-ip 100.64.0.1 --control-overlay-ip
  fd7a:115c:a1e0::1`.

## 3. Recorded results (all six PASS)

| Test | Result | Evidence | SHA-256 |
|---|---|---|---|
| Egress joins, registration active | PASS: node 2, `registered_at` 1797613579, HY2 pin `vmzxpqIi…` staged/active, nft `inet ownmesh_egress`, firewall socket active | `ev/r12-snap-0-active.txt` | `a4a7e4c9d73e58edb7127a9741f569cd84b2423609290f34f2491a209855b836` |
| Egress-only reboot | PASS: new boot_id after ~93 s, 3/3 healthy, same nodekey/IPs, same `registered_at` and pin, nft restored, no new join token consumed | `ev/r12-snap-1-egress-reboot.txt` | `8bc73c9766a316ba4c3a105ce352a26669f9a4c27d8187144e62d6aad424bfce` |
| Control-only reboot | PASS: new boot_id after ~93 s, 4/4 healthy, same container IDs/nodekey/IPs, registration active | `ev/r12-snap-2-control-reboot.txt` | `01367a4015305cba0b22072f1a4dd4c9cd4e3cc40f24767ad1f6323a4ac349e2` |
| Both guests rebooted simultaneously | PASS: both new boot_ids by +107 s, control 4/4 and egress 3/3 healthy by +107 s, same nodekeys/IPs, registration active, same `registered_at`/pin, join tokens 3 issued / 1 consumed | `ev/r12-snap-3-both-reboot.txt`, `ev/reboot-both.sh` | `a04627c468ceecf6ba5ae818c14bf1d2c1161e686973bc13ba0f63af567a7158`, `0ddc5d3a8dce59136260a0ca27c698e5d09a7576bc65ec3fb652ee3818640a1a` |
| egress-ctl stopped (T1) | PASS: control marks `degraded` (`last_error=metrics_transport`) within 40 s; returns to `active` within 40 s of restart | `ev/r12-t4-outage.txt` T1 | `ed7478319db449d796800826b9a0efaad968ce870746c74b75d3e3854e0e4e0d` |
| Control-plane stopped, egress-ctl restarted during outage (T2) | PASS: egress-ctl stays up/healthy on persisted state, no re-registration needed; after control-plane restart registration is `active`, health fresh | `ev/r12-t4-outage.txt` T2 | `ed7478319db449d796800826b9a0efaad968ce870746c74b75d3e3854e0e4e0d` |

The audit log after all reboots holds only the original 8 events (adopt ×2,
join-token ×3, register, tls-stage, verifier-reconciled): no re-adoption and no
re-registration occurred. The reboot helper scripts are `ev/reboot-one.sh`
(SHA-256 `9b3fe0f8dd4f6799eb95b2b4eb83d53e4ff32019c6b7438e02cb2c3224d5c293`)
and `ev/reboot-both.sh`; the T4 script is `ev/outage.sh` (SHA-256
`0e22d0aae1c5847002815d26921d39f52097bee406716a7670da3aa4fba9a62b`).

## 4. `subscription_rev` growth and finding 5

`subscription_rev` grew 4 → 6 (egress reboot) → 10 (control reboot) → 12
(both rebooted) → 13/14 (T1). The bumps come from
`services/traffic.py:_health`, which bumps only on an `active`↔`degraded`
transition ("The final profile embeds egress.phase. Invalidate only on a
transition"). Each outage is one degraded/active pair (+2). The control reboot
produced +4, i.e. two pairs: the collector marks degraded once before the
overlay path to egress is up after boot. This matches the design expectation
(the profile embeds the phase), with minor churn at boot. It is not a defect;
it is recorded as finding 5. **No `services/traffic.py` semantics change is
made or claimed by R12 or by this record.**

## 5. Findings for the repository (recorded only, not fixed here)

The six items below are recorded from R12 as follow-up findings. They are
**not fixed by R12**, no fix is claimed in this record, and any fix belongs to
separate follow-up changes with their own verification:

1. **`meshctl egress join --join-token` does not restart a running egress-ctl.**
   The new token is written, but the running container keeps retrying with the
   expired token (403 `join_token_invalid`) until it is recreated. Fix options:
   recreate/restart egress-ctl after writing a token, or have egress-ctl re-read
   the token file per attempt.
2. **Split DNS requirement is undocumented.** On the egress host,
   `internal.<domain>` must resolve to the control overlay IP (`100.64.0.1`),
   not the control underlay IP. Container `/etc/hosts` is snapshotted at create,
   so a hosts change requires container recreation. Both points need to be
   documented in the split runbook.
3. **Split verifier drop-in is manual** (already documented in
   `deploy/systemd/README.md:29-36`). Consider having `meshctl egress join`
   emit or install it.
4. **egress-ctl crash-loops ~4 times on every egress boot** with
   `metrics: listen 100.64.0.2:9100: bind: cannot assign requested address`
   until the overlay address exists. The restart policy recovers within the
   boot window, but egress-ctl should wait for the overlay address (retry bind
   with bounded backoff, or a Compose healthcheck dependency on overlay-client)
   instead of exiting.
5. **Boot-time degraded flap on control:** one extra `subscription_rev` pair
   per control boot (section 4). Low priority; optional grace period before the
   first degraded transition after collector start. Not a defect.
6. **Setup notes (not code defects):** config files must not live in
   `/etc/ownmesh` (BOOT013 backup-key directory); busybox `install -o` is
   unsupported in the guest, so `cp`/`chown`/`chmod` were used for egress-ctl.

## 6. Boundaries (not covered or not closed)

- Isolated KVM, not production hardware; underlay is a private L2 link, with
  no NAT/Internet path.
- Internal CA, no ACME.
- External HY2 client over eth1 was not run here; public HY2 is covered by
  [R11](r11-public-hy2-evidence.md) for a single host only; the split-profile
  external HY2/SOCKS path remains open.
- Hard power loss was exercised only incidentally (guests killed after `sync`
  before `systemd-shutdown` was installed) and recovered; it was not a scripted
  test.
- T2 did not exercise the "pending → retry → active" path, because egress-ctl
  keeps its registration state across restarts; a fresh-registration-under-
  outage test was not run.
- R12 did not deploy or test production host-network/systemd acceptance;
  although both guests run PID 1 systemd, they are isolated KVM guests linked
  by an L2 socket, not production hosts. Clean split production
  host-network/systemd and Compose ordering across reboot remain open.
- Split Caddy `h1 h2` + public HY2 coexistence, split external HY2
  authentication/egress, split full proxy deny matrix/public proxy auth, and
  split overlay-only SOCKS/traffic/metrics data paths were not exercised in
  R12. R12 only shows HY2 pin staged/active, nft restored, firewall socket
  active, and control's `metrics_transport` health dependency.
- No real public network, public DNS/ACME, external DERP or signed release is
  covered; no 24 h soak, backup/restore or mobile/host-agent acceptance is
  claimed.

## 7. Relationship to M0.5 criteria and why rows stay open

The authority is [design 14 §2 M0.5](../design/14-delivery-roadmap.md)
criteria 1–9, unchanged.

- **#1b (stays OPEN).** Authority clause: "Clean split startup: control pending
  with no metrics URL/pin, `egress_available:false`/stable ETag/no collector;
  `egress-ctl` joins/adopts/registers via `POST /internal/v1/egress/register`;
  control stores address/pin, phase active, `subscription_rev` bump, profiles
  true; failure/restart preserves/retries; clean split production
  host-network/systemd and Compose ordering/reboot; Caddy `h1 h2` and public HY2
  `0.0.0.0:443/udp` coexist in split." R12 adds bounded isolated-KVM split
  active+firewall, egress/control/both reboot and outage evidence, but does not
  cover the clean split pending→register failure/retry path, production
  host-network/systemd, Compose ordering/reboot in production, or split Caddy
  `h1 h2` + public HY2 coexistence. The row stays OPEN.
- **#6 (stays PARTIAL/BLOCKED).** Authority clause: "Real service UID/mount
  matrix under read-only rootfs (proxy 10002/ctl 10003, UDS peer-UID, `ps`/`ss`
  ownership); per-service secret isolation, Caddy only DNS secret, backup key
  not API process; egress TLS issuance/renewal/pin staging/reload/old-pair
  fallback/failure with old pair active; `ops.token` only read-only immutable
  root; G2-02 actual Headscale/egress host-network containers: Caddy admin
  config/read/load/stop all fail and health independent; G2-05 public `hs` 404
  for gRPC/api/metrics/debug/swagger/unknown + real pinned client joins/DERP;
  G3-04/G3-06 production UIDs/firewall single+split, registration/TLS/public
  HY2 auth, full proxy deny matrix, narrow ctl allowlist, Caddy HTTPS `h1 h2`
  /external HY2 auth, Caddy+HY2 UDP 443 ownership, overlay-only
  SOCKS/traffic/metrics." R12 adds isolated split active+firewall/reboot/outage
  evidence, but not production hardware/real network, split external HY2
  auth/egress or the split full proxy deny matrix, and it does not re-verify
  split overlay-only SOCKS/traffic/metrics endpoints. R13 later adds single-host
  public ACME DNS-01, public VPS reboot fail-closed/persistent and external HY2
  over public TLS evidence only; it does not close this row. The row stays
  PARTIAL/BLOCKED.
- **#8.4 (stays PARTIAL/BLOCKED).** Authority clause (G3 case 4): "egress
  firewall with production UIDs/rules, public proxy auth, and rejection of
  private/overlay/metadata destinations." R12 adds isolated-KVM split egress
  active+firewall combined, reboot and outage evidence, but production
  hardware/real network, the split external proxy path/public proxy auth and a
  split full deny matrix remain open; the internal-CA/no-ACME boundary and
  unrun external HY2 client apply. The row stays PARTIAL/BLOCKED.
- **#8.6 (stays PARTIAL/BLOCKED).** Authority clause (G3 case 6): "Caddy+HY2
  coexistence with UDP socket ownership and public HY2 reachability while
  internal listeners stay overlay-only." R12 shows the split control Caddy
  containers healthy and egress HY2 pin staged/active across reboots, but the
  split external HY2 client/Caddy coexistence path was not run; only R11
  records single-host public HY2 and R13 later records single-host public ACME
  DNS-01, public TLS/vhosts, external HY2 over public TLS and reboot persistence
  evidence (split external HY2/Caddy coexistence remains unverified). The row
  stays PARTIAL/BLOCKED.
- **G3-04/G3-06 (stay PARTIAL/BLOCKED)** and **G2-06/G2-07 (stay
  PARTIAL/BLOCKED)**: R12 is added as bounded split active/firewall/reboot/
  outage evidence; production host-network/systemd, split external HY2/Caddy
  coexistence, split full deny matrix and fresh-registration-under-outage
  boundaries keep the rows open. **M0.5 stays OPEN; M1 E1–E11 evidence awaits
  maintainer review.**

## 8. Evidence file hashes

All values are from the verified `SHA256SUMS` manifest:

| File | SHA-256 |
|---|---|
| `RESULT.md` | `ddd2d5b4e2218a14e3b4253c54f2885fd896349529fd98ac5f88bcfabbf4913b` |
| `build-meta.json` | `d795226df31d193a00daedc35a1817dcd4300e4c3ac1ee9af29919def290b7a3` |
| `build_guest.py` | `3f94fa2047c3434e301a5ec5d41441c3d28f8954b014067fa3a4f85f0e1867a1` |
| `deployment.toml` | `98fedbcdf737165929e8ce52aa4ac21927f3bd9535f65109402967efb18bae45` |
| `ev/01_baseline_control.txt` | `95b67ccd95a283c9d7c3d087e7ef2e1f43fbb75a95b848852a733a7d51b3141b` |
| `ev/01_baseline_egress.txt` | `56054ac81a8e9c3db4e0f7d640ae9a9d7adaa2ecf2464d1e3e59bd002e86bcd6` |
| `ev/01_prep_control.txt` | `0ca5c9a01250776b28bc36cbc009ee2fedfc97fa2ca7f1add5606810d6198ce6` |
| `ev/01_prep_egress.txt` | `0ca5c9a01250776b28bc36cbc009ee2fedfc97fa2ca7f1add5606810d6198ce6` |
| `ev/outage.sh` | `0e22d0aae1c5847002815d26921d39f52097bee406716a7670da3aa4fba9a62b` |
| `ev/r12-snap-0-active.txt` | `a4a7e4c9d73e58edb7127a9741f569cd84b2423609290f34f2491a209855b836` |
| `ev/r12-snap-1-egress-reboot.txt` | `8bc73c9766a316ba4c3a105ce352a26669f9a4c27d8187144e62d6aad424bfce` |
| `ev/r12-snap-2-control-reboot.txt` | `01367a4015305cba0b22072f1a4dd4c9cd4e3cc40f24767ad1f6323a4ac349e2` |
| `ev/r12-snap-3-both-reboot.txt` | `a04627c468ceecf6ba5ae818c14bf1d2c1161e686973bc13ba0f63af567a7158` |
| `ev/r12-t4-outage.txt` | `ed7478319db449d796800826b9a0efaad968ce870746c74b75d3e3854e4e0d` |
| `ev/reboot-both.sh` | `0ddc5d3a8dce59136260a0ca27c698e5d09a7576bc65ec3fb652ee3818640a1a` |
| `ev/reboot-one.sh` | `9b3fe0f8dd4f6799eb95b2b4eb83d53e4ff32019c6b7438e02cb2c3224d5c293` |
| `images.lock.toml` | `d50626a37c94204251bf92a76e19804abbb892b3f296ace81bc159dc6990bb3b` |
| `oci.sha256` | `6e4495409076004a0f420246ef18cf9b557ff24f53ba5f2f7a9861eebbc6e31b` |
| `rootfs/init` | `65f95178310558946111c1a776e6385bab7a3bd0baead8479a1a8ca4371b0a9f` |
| `serial_cmd.py` | `ebb4044cf570359311fe7de4edc08b7e916a2d197e86770335ae7a7f4ea51624` |
| `seriald.py` | `7d8c56776f7b03dc39b04fb29d49b1c735d3d1e05197b03f7fee61f1860b0099` |
| `source.sha256` | `e7db67afb4e8d056ae3004f92a97b60ab186b3473aa530fdc56609d103be760d` |
| `src.commit` | `84c00e5219d220a34d71018484213ac6fee647ef99898b0e1ef7cb6316b4fc98` |
| `start_qemu.py` | `2beea3c8a47b9294f04b2737b7a073c972c2657a4c0aa0a967ff26ff72c74b71` |

## 简短中文索引

- **范围与判定：** R12 在隔离 KVM 双 guest（非 root QEMU、`-nic none`、仅 L2
  socket 互联；control `192.0.2.1`、egress `192.0.2.2` + eth1 `198.51.100.2`；
  PID 1 systemd；每 guest 持久化 8 GB ext4 盘）完成 split-profile reboot/outage
  验收，**PASS (bounded)**，日期 2026-12-18，源码 `ce79a32d…`。证据
  `RESULT.md` SHA-256 `ddd2d5b4…913b`（5,302 bytes）、`SHA256SUMS`
  `2cc72a45…4209`（2,080 bytes）；清单 24 项与自哈希共 25/25 文件身份核对通过；
  OCI tar 哈希见 `oci.sha256`。
- **Setup/flow：** control 走 `bootstrap`→`first-boot`；egress 走 `egress
  join-token --bundle-dir`→`egress join --bundle-dir`→`egress adopt --role
  egress --identity-out`→`egress join --identity-file --dns-resolver
  192.0.2.1:53 --egress-ctl-bin ...`；split firewall verifier 为
  `ownmesh-firewall.socket` + drop-in `ownmesh-firewall@.service.d/split.conf`
  （`--dns-resolver`、`--control-overlay-ip 100.64.0.1` 与 `fd7a:115c:a1e0::1`）。
- **6 项结果全部 PASS：** egress join/registration active（node 2、
  `registered_at 1797613579`、HY2 pin staged/active、nft `inet ownmesh_egress`、
  firewall socket active）；egress-only reboot（~93 s 新 boot_id、3/3 healthy、
  nodekey/IP/registered_at/pin 不变、nft 恢复、无新 join token 消耗）；
  control-only reboot（~93 s、4/4 healthy、容器 ID/nodekey/IP 不变、registration
  active）；双 guest 同时 reboot（+107 s 双新 boot_id、control 4/4 与 egress 3/3
  healthy、nodekey/IP 不变、registration active、registered_at/pin 不变、join
  token 3 issued/1 consumed）；T1 停 egress-ctl（control 40 s 内 degraded
  `last_error=metrics_transport`，重启后 40 s 内 active）；T2 停 control-plane
  并重启 egress-ctl（egress-ctl 保持健康、持久状态无需重新注册，control 恢复后
  registration active、health 刷新）。全部 reboot 后审计日志仍只有原始 8 条事件
  （adopt×2、join-token×3、register、tls-stage、verifier-reconciled），无
  re-adoption/re-registration。
- **subscription_rev/finding 5：** 4→6（egress reboot）→10（control reboot）→12
  （both）→13/14（T1）；bump 只来自 `services/traffic.py:_health` 的
  active↔degraded 转换（profile 嵌入 egress.phase）；control reboot 的 +4 为
  boot 时 collector degraded flap（两对）；符合设计、属轻微抖动，不是缺陷；仅记录
  finding 5，**未修改 `traffic.py` 语义**。
- **findings 1–6（R12 原文记录，均未修复，不声称已修）：** ① `meshctl egress
  join --join-token` 不重启运行中的 egress-ctl，容器继续用旧 token 重试直至
  403 `join_token_invalid`/重建；② split DNS 要求未文档化（egress host 上
  `internal.<domain>` 必须解析到 control overlay `100.64.0.1` 而非 underlay；
  `/etc/hosts` 在容器创建时快照，修改需重建容器）；③ split verifier drop-in
  手工配置（已在 `deploy/systemd/README.md:29-36`），可考虑 meshctl 自动生成/安装；
  ④ egress-ctl 每次 egress boot 崩溃重启约 4 次
  （`metrics: listen 100.64.0.2:9100: bind: cannot assign requested address`），
  应等待 overlay 地址或有界退避而非退出；⑤ control boot 时额外一次
  subscription_rev 对（低优先级、可选 grace period，非缺陷）；⑥ setup 注意：
  config 不得放 `/etc/ownmesh`（BOOT013 backup-key 目录），guest busybox 不支持
  `install -o`，egress-ctl 用 cp/chown/chmod。
- **边界：** 隔离 KVM 非生产硬件；underlay 为私有 L2 链路，无 NAT/Internet 路径；
  仅 internal CA、无 ACME（单机公网 ACME DNS-01 后续由 R13 记录）；未在 eth1 上
  运行外部 HY2 客户端（公网 HY2 仅由 R11 单机覆盖；R13 后续记录单机公网 ACME
  DNS-01、公网 VPS 重启 fail-closed/persistent 与外部 HY2 public TLS，仍不覆盖
  split external HY2/Caddy 共存，split-profile 外部 HY2/SOCKS 路径仍 open）；硬断电仅偶然发生（`sync`
  后、systemd-shutdown 安装前 kill guest）并恢复，非脚本化测试；T2 未走
  pending→retry→active（egress-ctl 跨重启保留注册状态），未做 outage 下全新注册
  测试；未覆盖生产 host-network/systemd、生产 Compose ordering/reboot、split
  Caddy h1 h2 + 公网 HY2 共存、split 外部 HY2 认证/egress、split 完整 deny matrix/
  公网 proxy auth、split overlay-only SOCKS/traffic/metrics；R12 无真实公网/DNS/
  ACME/DERP（单机公网 ACME DNS-01、公网 VPS 重启与外部 HY2 public TLS 后续由 R13
  记录）、无签名 release、无 24 h soak/备份恢复/移动端。
- **状态：** 不关闭任何主状态：**#1b 仍 OPEN**（authority clause 还缺 clean split
  pending→register failure/retry、生产 host-network/systemd 与 Compose
  ordering/reboot、split Caddy h1h2 + 公网 HY2 共存）；**#6/#8.4/#8.6 与 G3-04/
  G3-06、G2-06/G2-07 仍 PARTIAL/BLOCKED**（引用各自 authority clause 的剩余缺口；
  R12 仅增加隔离 KVM split active+firewall/reboot/outage bounded 证据）；M0.5 仍
  OPEN，M1 E1–E11 待维护者复核。
