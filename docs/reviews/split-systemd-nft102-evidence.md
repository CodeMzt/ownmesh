<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Split native systemd socket activation and nftables 1.0.2 firewall verifier evidence (R6)

**Scope and status.** This record adds repository-external read-only evidence for
the native systemd socket-activation path and the Ubuntu Jammy nftables 1.0.2
firewall verifier in an isolated KVM guest. It supplements the
[clean split startup](m0.5-split-startup-evidence.md),
[host-network egress/TLS renewal](egress-host-network-renewal-evidence.md) and
[host-network security matrix](host-network-security-evidence.md) evidence for
M0.5 #1, #6, #8.4, G2-09 and G3-04. **M0.5 remains OPEN**, and #1/#6/#8.4 and
G3-04 remain PARTIAL/BLOCKED; G2-09 keeps its existing isolated-single-host-scope
CLOSED status. The later [R12 split reboot evidence](r12-split-reboot-evidence.md)
records isolated KVM two-guest split active+firewall/reboot/outage bounded PASS,
still not production host-network/systemd, not split external HY2/Caddy
coexistence and not a split full deny matrix; statuses remain unchanged. M1 E1–E11 keep their recorded evidence, with maintainer
review/sign-off pending. This is a focused verifier supplement, not a full
two-host clean split deployment, Compose ordering, real network/service/reboot
acceptance, full systemd stack deployment or digest-pinned unsigned release/digest
cold start. No machine names, local paths or task/agent identifiers are recorded here.

## Inputs and isolation

- **Inputs:** clean `1080dc4ad9fdc6eeb49016df80b98e1659509139` Git blobs
  matched 113/113; the input files have no diff against `e8430d4`.
- **Binary:** the original repository `egress-ctl` was compiled unmodified with
  Linux Go 1.24.5; its SHA-256 is
  `124befcdf3ee85911439de737d43a18a78dd724557752dc4c585958516a21b76`.
- **Environment:** non-root QEMU 6.2.0 with KVM, Linux `6.8.0-149-generic`,
  `-nic none`; only loopback `lo` was present, with no disk or host mounts.
- **Guest init:** minimal root real PID1 systemd `249.11-0ubuntu3.23`; Ubuntu
  Jammy nftables/libnftables1 `1.0.2-1ubuntu3.1` with the native
  `nftables.service`.
- **Repository inputs:** the repository's original `ownmesh-firewall.socket` and
  `ownmesh-firewall@.service`, the README's original split drop-in, synthetic
  dual-stack addresses/IDs, and the repository `meshctl` builders and
  `_egress_firewall` rendering. The repository was never modified.

## Recorded results

### Native systemd socket activation

- The verifier socket was owned by `root:21002` with mode `0660` and
  `Accept=yes`; the installed units were exercised through real systemd socket
  activation.
- `SO_PEERCRED` on the verifier connection reported `1:0:0`; the proof bound the
  expected network/user namespace and both raw configuration digests
  (`egress-ctl.toml` and `egress-proxy.toml`).
- `NAccepted` advanced 0→19; the journal recorded 19 service starts and four
  expected verifier exit-1 failures: three policy-drift cases and one missing
  split argument.

### nftables 1.0.2 firewall verifier

- The actual `nft -s -n` listing SHA-256 was
  `f9254178c72838b5b2ef976f27ebf3f0ad112c1c463098099916e9cb271f0f2a`; its final
  segment was an explicit range.
- The current equivalence normalization
  (`224.0.0.0-255.255.255.255` ↔ `224.0.0.0/3`, `ff00::-...` ↔ `ff00::/8`)
  passed against the nftables 1.0.2 listing.
- Python 3.12.11 with the seven direct pins ran the real
  `meshctl doctor --profile egress`: `NET003` returned 7 ok / rc 0 for cold
  start, socket start/restart, restored rules/drop-in, `nftables.service`
  restart and counters; four negative cases returned fail / rc 3 (stopped
  socket, client digest drift, one extra rule, missing split argument).
- A small Go probe exercised the real `Require` check for UIDs 10002/10003:
  four positive and six negative cases.
- Real TCP loopback checks on `21090` and `8002`: root passed both; UID 10002
  was rejected on both; UID 10003 passed only `21090`. Every rejection
  incremented the corresponding drop counter by one.

### Run validity, cleanup and digests

- run1/guest1 was not counted because manager logs were directed to the console
  with no journal starts. run2 changed log collection and added instance
  assertions; its package tests and the guest/VM exited 0.
- Cleanup recorded `PRIVATE_RUN_REMOVED` and `RECHECK_ABSENT`.
- The offline audit `python -I -B audit.py` passed.
- `run2/boot.log` SHA-256:
  `85901f53feebc81312fbe59025c22cbcc1d09a0d44830079f4f59aa856bc10da`; the
  56-entry `SHA256SUMS` self-digest:
  `edbd135363db94093b03020acb1ccf8096164f939c883a01472aafca03b5ad3e`.

## Interpretation and boundaries

**What this proves:** in an isolated non-root KVM guest with a real PID1 systemd
and the native `nftables.service`, the repository's original verifier socket and
service units (with the README split drop-in) are activated by systemd socket
activation; the verifier authenticates the root peer, namespace and both raw
configuration digests; and the real `egress-ctl` verifier/`meshctl doctor` path
accepts the Jammy nftables 1.0.2 listing with the existing explicit-range
equivalence normalization. The positive and negative doctor, UID, loopback and
drop-counter cases behave as designed.

**What remains open / not claimed:**

- Not a full two-host clean split deployment and not clean-host production
  host-network acceptance; Compose ordering and the full service startup/health/
  restart path are not covered.
- Not real external networking or services: external internet DERP, ACME/public
  DNS and public HY2 are not covered by this run, and no real reboot/OS restart
  test is recorded. The later [R11 evidence](r11-public-hy2-evidence.md) records
  single-host public HY2 acceptance and [R13](r13-public-acme-evidence.md) records
  single-host public ACME DNS-01, public VPS reboot fail-closed/persistent and
  external HY2 over public TLS (single-host only, R9 unsigned local images via
  one-time loopback registry, one issuance/no renewal test, DNS same VPS/no
  secondary NS; findings 1–4 subsequently fixed by task H `7a99b90` and
  hardened by `8ef0ad7`/`c2340fc`); split public ACME, ACME renewal,
  DNS redundancy/independent failure domain, external DERP, split production,
  overlay SOCKS/UDP relay, split VPS reboot/boot ordering and signed release
  remain open.
- Not a real full systemd stack deployment; only the native socket-activated
  firewall verifier path is exercised.
- Not a digest-pinned unsigned release/digest cold start.
- M0.5 remains OPEN. #1a stays PARTIAL and #1b is OPEN; #6/#8.4/#8.6 and
  G3-04/G3-06 remain PARTIAL/BLOCKED for the remaining clean split production,
  Compose ordering, real network/reboot, split public ACME, ACME renewal, DNS
  redundancy/independent failure domain, overlay SOCKS/UDP relay, split VPS
  reboot/boot ordering, signed-release and external-network gaps (single-host
  public HY2 acceptance is recorded by [R11](r11-public-hy2-evidence.md) and
  single-host public ACME DNS-01/public VPS reboot/external HY2 over public TLS
  by [R13](r13-public-acme-evidence.md)); G2-09
  keeps its existing isolated-scope CLOSED status. `a55e2b3` supersedes the earlier Caddy xcaddy prefetch boundary
  and `c67e78d` adds preflight `FB015`/`FB016` with owned-guest/systemd full first
  boot still missing. The later [R9 evidence](r9-offline-images-firstboot-evidence.md)
  built all four production images offline by digest and completed the isolated
  KVM/veth full split first-boot PASS (real `FB015`/`FB016` preflight under explicit
  guest prerequisites, control-plane UID 10001 and real Caddy UID 20001 healthy,
  `migrate` exit 0, egress join phase1 `overlay_ready`), but it is not
  host-network/systemd production acceptance, did not combine egress
  active/firewall proof, is phase-0 cold start only, and its lock is
  `status=isolated-r9-unsigned` (local builds, not a signed release); this
  document does not claim a whole-gate pass. [R12](r12-split-reboot-evidence.md)
  later adds isolated KVM two-guest split active+firewall combined/reboot/outage
  bounded PASS (registration active, nft restored, audit unchanged, no
  re-registration; not production host-network/systemd, no split external
  HY2/Caddy coexistence, no fresh registration under outage, internal CA,
  R12 §5 findings 1/2/4 fixed in `d23d947`/`8ef0ad7` and 6 documented, finding
  3 open, finding 5 optional/unchanged); #1b stays OPEN and #6/#8.4/#8.6, G3-04/G3-06 stay
  PARTIAL/BLOCKED.

The recorded code CI baseline remains `1080dc4` with public CI run
`50115584042` (**13/13 all jobs successful**); `e8430d4` run `50119068907`,
`05e32e7` run `50120661070` and `fab61c2` run `50122989248` all completed
**13/13 all jobs successful**.

## 简短中文索引

- **范围与状态：** 补充 [clean split startup](m0.5-split-startup-evidence.md)、
  [host-network egress/TLS renewal](egress-host-network-renewal-evidence.md) 与
  [host-network security matrix](host-network-security-evidence.md)，对应 M0.5
  #1/#6/#8.4、G2-09/G3-04。仓库外只读证据；**M0.5 仍 OPEN**，#1/#6/#8.4 与
  G3-04 仍 PARTIAL/BLOCKED，G2-09 保持既有隔离单机范围 CLOSED；M1 E1–E11 证据
  保留、待维护者复核。
- **输入与隔离：** clean `1080dc4ad9fdc6eeb49016df80b98e1659509139` Git blobs
  113/113（输入与 `e8430d4` 无 diff）；Linux Go 1.24.5 编译原版 `egress-ctl`
  SHA-256 `124befcdf3ee85911439de737d43a18a78dd724557752dc4c585958516a21b76`；
  非 root QEMU 6.2.0 KVM Linux `6.8.0-149-generic` `-nic none`，仅 `lo`，无磁盘/
  宿主挂载；最小 root 真实 PID1 systemd `249.11-0ubuntu3.23`，Ubuntu Jammy
  nftables/libnftables1 `1.0.2-1ubuntu3.1` 原生 `nftables.service`；使用仓库原版
  `ownmesh-firewall.socket`/`ownmesh-firewall@.service` 与 README 原文 split
  drop-in、合成双栈地址/ID、`meshctl` builders 与 `_egress_firewall` 生成；绝未修改
  仓库。
- **结果：** 实际 `nft -s -n` listing SHA-256
  `f9254178c72838b5b2ef976f27ebf3f0ad112c1c463098099916e9cb271f0f2a`，末段为
  显式范围，现行等价归一化（`224.0.0.0-255.255.255.255`↔`224.0.0.0/3`、
  `ff00::-...`↔`ff00::/8`）通过；systemd socket `root:21002` 0660 `Accept=yes`，
  `SO_PEERCRED` 1:0:0，namespace 与两份原始配置摘要验证通过；`NAccepted` 0→19、
  journal 19 starts、4 次预期 exit 1（策略漂移 3、缺 split 参数 1）；Python
  3.12.11 + 7 direct pins 真实 `meshctl doctor --profile egress` `NET003` 7 ok rc0
  （冷启、socket start/restart、恢复规则/drop-in、`nftables.service` restart、有计数），
  4 fail rc3（停 socket、客户端摘要漂移、规则多 1 条、缺 split 参数）；Go 小探针真实
  `Require` UID 10002/10003 正 4 负 6；TCP loopback `21090`/`8002` 实测 root 均通、
  UID 10002 均拒、UID 10003 仅 `21090` 通，拒绝均伴随 drop+1；run1/guest1 因 manager
  日志导 console 无 journal starts 不计，run2 改日志采集+实例断言与包测试 guest/VM
  exit 0；清理确认 `PRIVATE_RUN_REMOVED`/`RECHECK_ABSENT`；离线审计
  `python -I -B audit.py` 通过；摘要：`run2/boot.log` SHA-256
  `85901f53feebc81312fbe59025c22cbcc1d09a0d44830079f4f59aa856bc10da`，56 项
  `SHA256SUMS` 自身
  `edbd135363db94093b03020acb1ccf8096164f939c883a01472aafca03b5ad3e`。
- **边界：** 仅原生 systemd socket activation 与 nftables 1.0.2 firewall verifier
  聚焦补证；不是完整两主机 clean split、Compose 排序、真实联网/服务/reboot，不报整
  门禁通过；不覆盖外部互联网 DERP/ACME/公网 HY2、真实 systemd 全栈部署、pinned
  release digest 冷启动（单机公网 HY2 验收另由 R11 记录；单机公网 ACME DNS-01、
  公网 VPS 重启 fail-closed/persistent 与外部 HY2 public TLS 由 R13 记录，边界为
  single-host、R9 未签名本地镜像、一次签发/未测续期、DNS 同机；R12 后续记录隔离
  KVM 双 guest split active+firewall/reboot/outage bounded PASS，但非生产
  host-network/systemd、未测 split 外部 HY2/Caddy 共存与 outage 下全新注册，
  R12 §5 findings 1/2/4 已由 `d23d947`/`8ef0ad7` 修复、6 已文档化，finding 3 仍
  open、finding 5 可选/未改；split 公网 ACME/ACME 续期/DNS 冗余/overlay SOCKS/split VPS
  重启/签名 release 仍 open，主状态不变）。CI 基线保留 `1080dc4`/`50115584042` 13/13；`e8430d4`
  run `50119068907` 已完成 **13/13**，`05e32e7` run `50120661070` 与 `fab61c2` run
  `50122989248` 均已完成 **13/13 全部成功**。
