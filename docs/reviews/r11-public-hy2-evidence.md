<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R11: public HY2 and single-host public acceptance evidence

**Verdict: PASS with explicit boundaries and recorded defects.** R11 records a
single-host OwnMesh deployment on a public cloud VPS from fixed R9 offline image
digests. The deployment completed bootstrap, first-boot, egress join to active,
systemd socket firewall verification and nftables installation, real external
HY2 authentication and egress, rejection of wrong and revoked credentials,
external port probing, Caddy HTTPS HTTP/1.1 and HTTP/2, and Caddy/egress-proxy
restart retest. **R11 does not close M0.5 rows #6/#8.4/#8.6 or G3-06:** it
provides the external public HY2 and public-coexistence sub-item evidence for a
single host, while the rows remain PARTIAL/BLOCKED for split production
host-network/systemd acceptance, overlay SOCKS/UDP relay data-path verification,
ACME/DNS, VPS reboot/tmpfiles boot ordering, a signed release and the other
boundaries below. M0.5 remains OPEN and M1 E1–E11 evidence awaits maintainer
review.

**Later R13 update.** [R13](r13-public-acme-evidence.md) records single-host
public VPS ACME DNS-01 (RFC 2136) production wildcard issuance for
`*.om.maziteng.cn`, Knot DNS 3.3.4 on the same VPS with TSIG signed-TXT-only
`_acme-challenge` ACL and recursion REFUSED/AXFR failing, default-system-trust
public TLS/vhosts, external HY2 over public TLS, and public VPS reboot #1
fail-closed/#2 persistent. R13 boundaries: single-host only; split profile
public ACME untested; R9 unsigned local images via one-time loopback registry
(not GHCR/signed release); one production issuance/no renewal test; DNS same
VPS/no secondary NS/shared failure domain; external HY2 client Linux hysteria
2.x only/no UDP probes beyond 443; deployment remains running. Split public
ACME, split production host-network/systemd, split external HY2/SOCKS, ACME
renewal, DNS redundancy/independent failure domain and signed release remain
open. Findings 1–4 were subsequently fixed by task H `7a99b90` (CI
`50362963955` success) and hardened by task I `8ef0ad7`/`c2340fc` (CI
`50370337461` success; live re-verification pending); re-confirmed R11
defects 1/2/3/5 were handled by task F `c34ada3` (CI `50355956426` success).
Main row statuses stay
unchanged; the R11 run recorded below remains point-in-time with internal CA
and container restarts only.

No local paths, machine names, agent identifiers, real public IP addresses,
credentials or subscription tokens are recorded here. The evidence directory is
repository-external and read-only; this document references it and does not copy
or modify it.

## 1. Evidence identity and hashes

- `RESULT.md`: 19,964 bytes, SHA-256
  `5af58b0a622e4ba9a89a9d51d2a5e0bd468f6d3bb16ef88b7062cedaf4cdd853`.
- `SHA256SUMS`: 8,824 bytes, SHA-256
  `78b9c543ec3fb73e34bd335fe4a09173f0b892d3b139644c2bb5cf1d0bb1b97c`.
- The `RESULT.md` entry in `SHA256SUMS` matches the digest above; `SHA256SUMS`
  covers every evidence-directory file except itself, including `RESULT.md`.
- The evidence bundle contains `baseline/`, `logs/`, `deploy/`, `external/`,
  `images/`, `commands/`, `environment-versions.txt`, `source-provenance.txt`,
  `COMMANDS.md`, `RESULT.md` and `SHA256SUMS`. It contains no SSH/admin/HY2
  passwords, tokens, subscription URL text or private keys; the temporary HY2
  config containing extracted credentials was removed.
- The deployment remains running on the VPS. Cleanup/stop instructions are in
  section 6 of the external `RESULT.md`; this record does not reproduce its IP
  address, hostnames or paths.

## 2. Fixed inputs, images and source provenance

- **Source archive:** `git archive` of
  `854c37dba02cef2174d6d15c4f72484c817e5856` (the repository origin/main at task
  start), SHA-256
  `883ccb180fb8dd2ce3a4a8d4e2f8e8a0172ed59cbf835dc13dbdf5438e442e9f`.
  During the task the repository advanced to
  `2f4ca22f4dd124016edd4955068c5f06d767f8cf` with changes limited to the M0.5
  ledger/CI documentation and `tools/meshctl/tests/test_compose_deploy.py`
  assertions; functional meshctl code, `deploy/compose` and `deploy/systemd`
  are unchanged relative to `237fdcb25be63dfd0f9f7553ec203559d498352d`. The
  deployed archive therefore matches the R9 functional source; the repository
  was read-only for R11 and was not modified.
- **Images:** all five images are local R9/R5 builds from clean
  `237fdcb25be63dfd0f9f7553ec203559d498352d`; no replacement product image was
  pulled from the public network. Verified OCI manifest digests and OCI tar
  SHA-256 values:
  - control-plane: manifest
    `b8e1085b51ac7b30468255b096613a94e1d48f1f95842884c9a567ac8858f07e`,
    tar `d5d7f29d2fa86e6643525af68fa9c688da7bf8e6b4105a00969fce42885f114a`;
  - Caddy: manifest
    `44718e8c5423b2ec8cf81129829279560e69cd56c3547e282d3a470c13595012`,
    tar `5ddc201ba9ba4b092589cc40b0a397c78a141c04780af87b8c02bb3f611342ca`;
  - egress-dataplane (used for both `egress-ctl` and `egress-proxy`): manifest
    `caf27aec9af3e26c2d4acfa57d07f69dbb2a80869ec5f80ceedabffc15e5bf28`,
    tar `70846d23329c736c01febfb94d273198ec2cb1d96908b6d487e899e983e19bc9`;
  - Headscale: manifest
    `9e3d305746454e2bb19fadb95ede7e79caf6ad1824cf39a0db7235735b791fe0`,
    tar `0361d9ed0ab60af60aff05ac15ac166de84840badd30469f4980bc30a4a66958`;
  - overlay: manifest
    `1ea8638a605247974e70d301da4190f5c1f4199fdb56efcede8f18bf7bb03834`,
    tar `868faa675bc598b72a794bd446724b5f2dc3051ae009b36dd1eed0cec8dd5885`.
- **Transfer and digest pinning:** images were transferred in 8 MiB gzip chunks
  with compressed and raw SHA-256 verification, transferred to the VPS with
  per-tar SHA-256 verification, loaded with `docker load`, pushed/re-pulled by
  exact digest through a one-time loopback-only local TLS registry, and then the
  registry was stopped with its storage and keys removed. No replacement images
  were pulled from a public registry.
- **Image lock:** `status = "isolated-r9-unsigned-public-r11"`,
  `resolved = false`. The digests are real OCI manifest digests, but this is an
  unsigned public-acceptance variant, **not a release**. Strict config
  validation reports the expected CFG092 warning and no error.

## 3. Deployment and public acceptance results (PASS)

- **Fixed images and local registry:** five digest references match the R9
  manifest digests; the temporary registry is stopped and its former loopback
  port is no longer listening.
- **Config/bootstrap/first-boot:** strict config validation and
  `meshctl bootstrap --apply` completed (expected warnings only: unsigned lock
  CFG092, GID 21001/21002, EGR113 quota, EGR114 first-boot egress blocked).
  `first-boot --apply` completed with Headscale/control-plane/Caddy/overlay
  healthy: node 1, `100.64.0.1`, `fd7a:115c:a1e0::1`, `dev_control` adopted, four
  containers healthy and overlay CA copied.
- **Egress join and host firewall:** `egress setup`/`join` reached active;
  `ownmesh-firewall.socket` is active/enabled; nft `table inet ownmesh_egress` is
  loaded with a matching host firewall verifier; the plan digest is
  `9a04cbea6dd099331321ffd6cccbb5ff6cbab52fb57dc2046b741823ff6a0eaa`;
  `doctor --security` reported 14 ok / 0 fail / 1 skip (NET002 is a tool
  self-note; listeners were manually verified); HY2 pin is staged, phase active,
  metrics listener on the overlay address.
- **Listener and UID ownership:** Caddy UID 20001 listens only on TCP
  `*:80`/`*:443` with `protocols h1 h2` and admin disabled, with no UDP socket
  and no 2019 listener. Hysteria UID 10002 owns `0.0.0.0:443/udp` and
  `127.0.0.1:21090/tcp`. GOST UID 10002 listens on overlay `100.64.0.1:21080/tcp`
  and `127.0.0.1:21091/tcp`. Egress-ctl UID 10003 listens on overlay
  `100.64.0.1:9100/tcp`. Control-plane UID 10001 listens only on loopback
  `8002`/`8003` and its Unix socket. Headscale UID 20002 listens only on
  loopback `8080`/`9090` plus UDP `3478`. Overlay tailscaled runs as UID 20003.
  Containers use read-only rootfs, `cap_drop: ALL` and `no-new-privileges`.
- **Real device enrollment and subscription:** a `proxy_only` device was created
  through the control-plane Unix socket using a Fresh admin session, enrolled,
  and obtained its profile through Caddy HTTPS `GET /sub/<token>` with the
  bootstrap header; the response was 200 `application/yaml` with username,
  password and SPKI pins. The profile pin matched the deployed HY2 certificate
  SPKI pin. No credentials were fabricated. The subscription profile's
  server/port fields are wrong (section 6, follow-up 1); the external clients
  used the deployment's real public host/port and verified it with the profile
  SPKI pin.
- **External HY2 acceptance (two independent public vantage points):** a public
  cloud host and a separate external Linux client used real device credentials
  obtained from the subscription. Hysteria v2.14.0 authenticated to the VPS
  `443/udp`; egress-ctl logged `auth allowed`; control-plane
  `POST /internal/v1/egress/auth` returned HTTP 200 with matching audit entries
  through the UDS→ctl→control path; an HTTPS trace through the HY2 proxy showed
  the egress address equal to the VPS public IP (not reproduced here) with
  `http=http/2`.
- **Wrong and revoked credentials:** a wrong password failed with a Hysteria
  FATAL/curl connection failure; egress-ctl logged `auth denied` and the
  control-plane returned the uniform 200 deny response. Device B succeeded
  before revocation, then after revoke its device/credential were revoked in
  the audit DB and a fresh HY2 attempt was rejected (`auth denied`).
- **External probes and Caddy HTTPS:** from both external vantage points, TCP
  `2019`, `8002`, `8003`, `8080`, `9090`, `9100`, `21080`, `21090` and `21091`
  all timed out; TCP 80/443 were reachable; Caddy answered `--http1.1` with
  HTTP/1.1 200 and `--http2` with HTTP/2 200. External requests to the
  admin/internal/hs vhosts returned Caddy 404 under its source restrictions.
  Hysteria's UDP 443 behavior is recorded in section 5.
- **Restart retest:** restarting Caddy and egress-proxy left both healthy, with
  TCP 80/443 and UDP 443 listeners re-established, egress active and pin staged,
  a new external HY2 test succeeding with the VPS public egress address, and
  HTTP/1.1/HTTP/2 and forbidden-port probes unchanged.
- **Cleanup:** temporary client HY2 configs, registry TLS keys and registry
  storage were removed; the admin password was moved to a root-only file not
  included in evidence. External vantage cleanup restored the baseline
  containers/images/volumes/networks and listening-socket set (only PIDs of
  pre-existing processes differed in raw `ss` text; no service was added or
  changed). Legacy VPS services were cleaned/stopped as authorized and not
  restored; old UFW rules remain.

## 4. Boundaries (not covered or not closed)

- **ACME is not verified in R11.** Only the internal CA was used. Caddy supports only
  DNS-01 via RFC 2136 under `tls.provider=acme`; no DNS write service/TSIG
  credential was available and HTTP-01/TLS-ALPN are explicitly disabled in the
  rendered config. ACME issuance, renewal and DNS-01 are unverified in R11.
  **Later R13 update:** R13 records single-host public ACME DNS-01 issuance,
  default-system-trust TLS/vhosts and public VPS reboot fail-closed/persistent;
  ACME renewal, DNS redundancy/independent failure domain, split public ACME and
  signed release remain open (single-host only; unsigned R9 local images via
  one-time loopback registry; one production issuance/no renewal test; DNS on
  the same VPS with no secondary NS).
- **Unsigned local build.** The lock is the unsigned public-acceptance variant
  `isolated-r9-unsigned-public-r11` (`resolved=false`); not a signed release and
  not a published-registry cold start. Runtime depends on digest references
  already in the VPS Docker store.
- **Only container restarts in R11.** Only Caddy and egress-proxy were restarted. A VPS
  reboot, tmpfiles boot ordering and systemd reboot persistence were not tested
  in R11. **Later R13 update:** R13 records public VPS reboot #1 fail-closed
  (egress nft table not persisted, `firewall: invalid verifier reply`, UDP 443
  unbound, registration `degraded`) and #2 active with a no-`flush ruleset`
  include plus `nftables.service` (65 s, 6/6 healthy, 0 failed units, same
  certificate serial, same `registered_at`, 10 audit entries); single-host only.
- **No external Tailscale/Headscale join validation.** Join/DERP/STUN from an
  external Tailscale/Headscale client was not verified; the overlay management
  and registration flow used control-plane UDS plus X-Forwarded-For.
- **Wildcard DNS leakage.** The wildcard DNS service used for the public names
  also published public A records for admin/internal names (design expects no
  public records for them). Caddy `remote_ip` rules made external admin/internal
  requests return 404, but the DNS records themselves were not eliminated.
- **Public data plane only HY2.** SOCKS/GOST was only confirmed to listen on the
  overlay address as designed; overlay-client SOCKS/UDP relay traffic was not
  verified (external probes could not reach it). Public data-plane validation is
  HY2 only.
- **H3 probe on one vantage:** the second external Linux client could not run
  the aioquic HTTP/3 probe because its Python 3.10 environment was incompatible
  with the temporary aioquic wheels; the local Windows external point supplied
  the same probe result. All other second-vantage acceptance items passed.
- **Legacy VPS state:** old services (wireguard/UI, hbbs/hbbr, clash-sub, old
  hysteria2) were cleaned/stopped per authorization and not restored; old UFW
  rules (including 8443/8088/21115–21117) remain, though those services no
  longer listen.
- **Single-host only.** Split topology, split production host-network/systemd
  and split firewall were not deployed or tested by R11.
- **Other M0.5 rows not covered:** 24 h soak, backup/restore, mobile, host-agent
  and other criteria were not exercised by R11.

## 5. HTTP/3, QUIC and Hysteria masquerade: design-layer facts and assessment

**Design requirement.** Design 10 §4.1–§4.5 (Caddy routing/protocols in §4.1,
ACME certificate lifecycle in §4.2, Hysteria 2 certificate pinning in §4.3,
DNS bootstrap in §4.4 and the listener/exposure table in §4.5) together with
design 14 §1.5 G3-06 require every Caddy server in every profile to set
`protocols h1 h2` explicitly (HTTP/1.1 and HTTP/2 over TLS only; no HTTP/3/QUIC,
Caddy MUST NOT open UDP 443), reserve UDP 443 exclusively for `egress-proxy`
HY2 when egress is enabled, and define G3-06 around: Caddy not listening on
UDP/HTTP/3, the UDP 443 socket owned by egress-proxy via `ss`/process
inspection, real external HY2 authentication through UDS/ctl/control, Caddy
HTTPS h1/h2 working, overlay-only internal listeners, and HY2 public
`0.0.0.0:443/udp`. The design documents were not modified.

**Observed fact.** Hysteria v2.14.0 defaults to `http.NotFoundHandler()` when no
masquerade is configured (upstream `core/server/server.go:1620-1622`; generated
config reference in `services/egress-agent/README.md:368-374`). Therefore an
external HTTP/3/QUIC probe sent to the VPS UDP 443 receives `404 page not found`
as a QUIC response under Hysteria's self-signed certificate, not from Caddy. In
R11 the probe showed `quic_connected=true`, a Hysteria self-signed
`CN=egress.*` certificate, HTTP/3 `:status 404`, body `404 page not found`, and
Caddy-CA verification failure. `ss`/process inspection independently confirmed
UDP 443 belongs to egress-proxy's Hysteria process (UID 10002); Caddy (UID
20001) has no UDP socket and no 2019 listener, and its config contains only
`protocols=["h1","h2"]` with `admin.disabled=true`.

**Assessment.** Under the existing design text and G3-06 wording, this is **not
a violation**: Caddy still serves only h1/h2, has no UDP 443, and UDP 443 is
exclusively owned by egress-proxy/Hysteria. It is recorded as a design-layer
fact. However, if a stricter network-level acceptance criterion is adopted that
requires "UDP 443 must not return any QUIC response", then that stricter
criterion is **not satisfied** because Hysteria answers with a 404 over QUIC.
The recommended follow-up is to clarify the design wording later (outside this
task): "Caddy has no HTTP/3/UDP 443; Hysteria masquerade may answer QUIC
probes." This record does not change the design documents and does not weaken
the Caddy-side evidence.

## 6. Known defects and follow-ups found by R11 (not fixed in this commit)

These are recorded as open follow-ups. R11 did not modify design, contracts or
code, and no fix is claimed. **Later R13 update:** while preparing R13, defects
1/2/3/5 were re-confirmed and addressed by commit `c34ada3` (task F); this
section remains the R11 point-in-time record (defect 4 is the design-layer
masquerade fact above).

1. **`proxy_only` subscription profile HY2 endpoint is wrong (demonstrated).**
   `services/control-plane/app/services/bundles.py:505-511`
   `_egress_endpoint()` uses `egress["addresses"][0]` (the adopted overlay IPv4)
   as the public HY2 server and hard-codes port 443; `render_proxy_yaml()`
   (lines 627-661) outputs `server: 100.64.0.1` and port 443. The real endpoint
   should be the configured public host (`settings.egress.hy2_host` /
   `ports.hy2_udp` or the appropriate device endpoint). R11 clients used the
   deployment's real public host and verified it with the profile SPKI pin.
   Required follow-up: fix `_egress_endpoint()`/renderer and add regression
   tests.
2. **Generic overlay/desktop final profile omits egress username/password.**
   `services/control-plane/app/services/bundles.py:546-611`
   `render_final_profile()` emits only pin/endpoint and no credential, while
   HY2/SOCKS authentication requires `device_id:credential`. The `proxy_only`
   YAML (lines 652-661) and the mobile platform
   (`services/control-plane/app/services/mobile_profile.py:74-95`) do output a
   password. R11 used a `proxy_only` device and did not exercise the
   desktop/overlay final-profile application path. Required follow-up: fix the
   profile or document the contract boundary explicitly.
3. **Stale documentation about egress join.** `docs/self-hosting/install-and-bootstrap.md`,
   `docs/self-hosting/README.md`, `docs/troubleshooting/egress.md` and
   `tools/meshctl/README.md` still describe egress join as a placeholder/stub
   or state that the egress image/control plane has no real adapter, while R11
   demonstrated the real join/active flow. Follow-up: synchronize those
   documents.
4. (Design-layer item, not a repository fix item.) Hysteria default masquerade
   answers HTTP/3 probes with a 404; see section 5.
5. **Minor misleading CFG092 wording.** `tools/meshctl/meshctl/render.py:249-255`
   reports "synthetic placeholders" for any non-signed/unresolved lock, even
   when digests are real build digests. R11's
   `isolated-r9-unsigned-public-r11` lock triggers the warning while strict
   validation still passes. Follow-up: distinguish "unsigned but real digest"
   from "synthetic placeholder".

## 7. Status impact

- **Evidence added:** R11 completes the external public HY2 / public coexistence
  sub-item evidence for M0.5 #6/#8.4/#8.6 and G3-06 (single-host public VPS:
  fixed production-shaped images and UIDs, systemd socket + nft firewall, real
  external HY2 authentication/egress, wrong/revoked rejection, public port
  probes, Caddy HTTPS h1/h2, overlay-only listener checks, restart retest).
- **Main status stays unchanged:** #6, #8.4 and #8.6 remain **PARTIAL/BLOCKED**,
  and G3-06 remains **PARTIAL/BLOCKED**. Still open: split production
  host-network/systemd full acceptance, overlay SOCKS/UDP relay data path,
  split public ACME, ACME renewal, DNS redundancy/independent failure domain,
  split VPS reboot/tmpfiles boot ordering, split public Caddy h1/h2 + HY2
  coexistence, signed release/digest cold start and other remaining items.
  **Later R13 update:** [R13](r13-public-acme-evidence.md) records single-host
  public ACME DNS-01 (Let's Encrypt production wildcard for `*.om.maziteng.cn`,
  Knot 3.3.4 same VPS, TSIG signed-TXT-only `_acme-challenge` ACL, `admin`/
  `internal` not published), default-system-trust public TLS/vhosts, external
  HY2 over public TLS and public VPS reboot #1 fail-closed/#2 persistent; it
  does not close split public ACME, split production host-network/systemd,
  split external HY2/SOCKS, ACME renewal, DNS redundancy/independent failure
  domain or signed release. R13 boundaries: single-host only, R9 unsigned local
  images via one-time loopback registry (not GHCR/signed release), one
  production issuance/no renewal test, DNS same VPS/no secondary NS/shared
  failure domain, external HY2 Linux hysteria 2.x only/no UDP probes beyond
  443, deployment remains running; findings 1–4 fixed by task H `7a99b90` and
  hardened by task I `8ef0ad7`/`c2340fc` (live re-verification pending).
- **G3-06:** R11 is added as evidence with the explicit single-host boundary,
  overlay SOCKS not verified, and ACME not verified in R11 (R13 later records
  single-host public ACME DNS-01; split public ACME and split external HY2/Caddy
  coexistence remain open). G3-04 remains
  **PARTIAL/BLOCKED**; R11's production firewall socket/nft/public-port
  verification is a single-host supplement, while the split production firewall
  remains open.
- **#1a/#1b and M0.5:** #1a stays PARTIAL and #1b stays OPEN; R11's deployment is
  single-host and does not provide owned-guest/systemd split acceptance,
  Compose ordering across a real reboot or a signed release. M0.5 stays OPEN.
  M1 E1–E11 evidence remains recorded with maintainer review/sign-off pending.

## 简短中文索引

- **判定：** R11 **PASS（有明确边界与缺陷记录）**。在公网云 VPS 上用固定 R9
  离线镜像 digest（control-plane `b8e1085b…`、caddy `44718e8c…`、
  egress-dataplane `caf27aec…`、headscale `9e3d3057…`、overlay `1ea8638a…`）
  部署 single-host：bootstrap→first-boot→egress join active；systemd
  `ownmesh-firewall.socket` + nft `table inet ownmesh_egress` 生效；Caddy UID
  20001 仅 TCP 80/443 的 h1/h2（无 UDP/2019），hysteria UID 10002 独占
  `0.0.0.0:443/udp`；gost/ctl/control 仅 overlay/回环/UDS。两个外部公网
  vantage 用订阅获取的真实设备凭据通过 HY2 认证并经 VPS 公网 IP 出站，
  错误口令/撤销凭据被拒；外部 2019/8002/8003/8080/9090/9100/21080/21090/
  21091 timeout，80/443 可达且 h1/h2 200；外部 admin/internal/hs 为 Caddy
  404；Caddy/egress-proxy 重启后复测通过；清理后仅剩原监听。
- **镜像/来源：** 源码归档基于 `854c37d`（与 `237fdcb` 功能代码一致；
  origin/main 后续推进仅文档/CI/测试断言）；镜像为 R9 本地未签名构建，lock
  `status="isolated-r9-unsigned-public-r11"`、`resolved=false`，非 release。
- **H3/masquerade：** 设计 10 §4.1–§4.5（§4.2/§4.3 为 ACME/Hysteria 证书周期）与路线图 G3-06 要求 Caddy 每 server
  显式 `protocols h1 h2`（无 HTTP/3/QUIC、不得打开 UDP 443），UDP 443 由
  egress-proxy HY2 独占。Hysteria v2.14.0 未配置 masquerade 时默认
  `http.NotFoundHandler()`，外部 HTTP/3 探测 UDP 443 会收到 Hysteria 自签证书下
  的 QUIC `404 page not found`（不是 Caddy）；`ss`/进程确认 UDP 443 属
  egress-proxy，Caddy 无 UDP/2019。**按现有设计/G3-06 原文不违反**；若采用
  “UDP 443 不可有任何 QUIC 应答”的更严格网络级验收口径则不满足（已有 404），
  建议后续设计文字明确“Caddy 无 HTTP/3/UDP443；Hysteria masquerade 可应答
  QUIC 探测”。未修改设计文档。
- **已知缺陷/后续（本提交未修复；R13 重确认后缺陷 1/2/3/5 已由任务 F
  `c34ada3` 处理，R11 原文保留为历史记录）：** ① `proxy_only` 订阅 profile 的 HY2
  endpoint 错误（`bundles.py:505-511` 用 overlay IPv4 且硬编码 443，R11 客户端
  使用部署真实公网主机 + SPKI pin）；② overlay/desktop final profile 不输出
  egress 用户名/密码（`bundles.py:546-611`，HY2/SOCKS 认证需要
  `device_id:credential`）；③ 自托管/排障/meshctl 文档仍称 egress join 为
  stub/占位；⑤ 非签名 lock 的 CFG092 文案把真实 digest 称为 synthetic
  placeholders（轻微）。证据第 4 项 masquerade 为设计层事实（见上）。
- **边界：** R11 本轮仅 internal CA、ACME 未验证（Caddy 仅支持 DNS-01 RFC 2136，
  无 DNS 写入服务/TSIG；HTTP-01/TLS-ALPN disabled）；镜像未签名、本地构建；R11 仅
  Caddy/egress-proxy 重启，未做 VPS 重启/tmpfiles boot ordering；未从外部
  Tailscale/Headscale 客户端验证 join/DERP/STUN；通配 DNS 使 admin/internal
  也有公网 A 记录（Caddy remote_ip 规则外部 404，但 DNS 记录未消除）；公共
  数据面仅验证 HY2，SOCKS/GOST 未从 overlay 客户端验证；某一外部点 H3 因
  Python 3.10 未执行，由本地 Windows 外部点补充；旧 VPS 服务按授权清理/停止
  未恢复、旧 UFW 规则保留；仅 single-host 非 split；未覆盖其他 M0.5 行。
  **后续 R13 更新：** R13 记录单机公网 ACME DNS-01（Let's Encrypt production
  wildcard `*.om.maziteng.cn`，同机 Knot DNS 3.3.4，TSIG 仅签名 TXT
  `_acme-challenge`，递归 REFUSED/AXFR 失败，`admin`/`internal` 不发布）、默认
  系统信任公网 TLS/vhost、外部 HY2 public TLS，以及公网 VPS 重启 #1 fail-closed
  （nft 未持久化、`firewall: invalid verifier reply`、UDP 443 无监听、
  registration `degraded`）/#2 persistent（无 `flush ruleset` include +
  `nftables.service`，65 s、6/6 healthy、0 failed units、同一证书 serial、同
  `registered_at`、审计 10 条）。边界：仅 single-host；split profile + public
  ACME 未测；R9 未签名本地镜像经一次性回环 registry（非 GHCR/signed release）；
  仅一次 production 签发、未测续期；DNS 同机无 secondary NS/共享故障域；外部
  HY2 客户端仅 Linux hysteria 2.x、未探 UDP 443 之外端口；部署仍运行；发现 1–4
  后续已由任务 H `7a99b90` 修复并由任务 I `8ef0ad7`/`c2340fc` 加固（实机复验待做），R11 缺陷 1/2/3/5 已由任务 F `c34ada3` 处理。
- **状态：** R11 完成 #6/#8.4/#8.6 与 G3-06 的外部公网 HY2/公网共存**子项**
  证据；但 #6/#8.4/#8.6 与 G3-06 **主状态保持 PARTIAL/BLOCKED**（split 生产
  host-network/systemd、overlay SOCKS/UDP relay、split 公网 ACME、ACME 续期、
  DNS 冗余/独立故障域、split VPS 重启/boot ordering、签名 release 等仍 open；
  R13 后续记录单机公网 ACME DNS-01、公网 VPS 重启 fail-closed/persistent 与外部
  HY2 public TLS）。G3-04 保持 PARTIAL/BLOCKED，R11 仅为
  单主机生产 firewall socket/nft/公网端口补证，split production firewall 仍
  open。M0.5 OPEN；M1 待维护者复核。
- **证据哈希：** `RESULT.md` SHA-256
  `5af58b0a622e4ba9a89a9d51d2a5e0bd468f6d3bb16ef88b7062cedaf4cdd853`
  （19,964 bytes）；`SHA256SUMS` SHA-256
  `78b9c543ec3fb73e34bd335fe4a09173f0b892d3b139644c2bb5cf1d0bb1b97c`
  （8,824 bytes）；部署仍在运行，清理/停止方法见外部证据。
