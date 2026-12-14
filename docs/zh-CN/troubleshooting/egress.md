# 出口故障排查

[English](../../troubleshooting/egress.md) · 简体中文

覆盖可选出口节点：生命周期 `pending → active → degraded`、注册、TLS 固定值、认证拒绝、防火墙策略、
指标/流量与分离可达性。设计参考：
[设计 10 §1.4、§4.3、§4.5、§5.6](../design/10-deployment-and-operations.md)、
[设计 03 §3、§5](../design/03-network-tunnels-traffic.md)、
[设计 04 §3.2、§7.6](../design/04-security-trust-model.md)；验收编号 G2-07、G2-09、G3-04、G3-06、
UX-09。

> **当前状态。** `egress-ctl`/`egress-proxy` 是 Go 进程，使用真实 Unix 套接字、伪上游子进程与 mock
> 控制面测试。未随仓库提供真实 Hysteria 2.14.0/GOST 3.3.3 二进制（镜像是退出码 70 的桩），Docker/
> 按 UID 防火墙/真实跨 UID 套接字未验证，控制面也没有出口采集器（除非带外写入 `traffic_latest`，
> `/usage` 返回 `503 traffic_unavailable`）。`meshctl egress join|register|status` 是占位命令（退出
> 码 4）；只有 `meshctl egress join-token` 是真实实现。

## 出口保持 `pending` / 客户端显示"已连接 · 仅覆盖网络"

**设计行为（不是错误）：** 启用 `features.egress=true` 的干净控制节点以 `egress.phase=pending`
启动。待就绪配置省略出口出站与 SOCKS 端点并携带 `egress_available:false`（ETag 稳定）；采集器空闲。
客户端以仅覆盖网络方式应用 final 配置，显示"已连接 · 仅覆盖网络"，不提供假出口；出口变为 active 后
通过配置刷新获得出口。变为 `active` 需要 `egress-ctl` 完成认证注册：

- 出口节点加入覆盖网络，其已采纳覆盖地址在 `mesh.cidrs` 内通过校验并与 Headscale 节点匹配；
- `egress-proxy` 与 `egress-ctl` 都在运行（单主机使用 `egress` Compose 配置档案；分离使用两台主机）；
- `POST /internal/v1/egress/register` 携带精确键集合（`join_token`、`node_id`、`addresses{ipv4,ipv6?}`、
  `metrics_port`、`spki_sha256`、`certificate_pem`、`transport`）、有效的一次性加入 token（只存哈希；
  一次性使用）、出口服务 token，以及 IP SAN 覆盖声明地址的指标密钥对固定值/证书；
- 控制面原子地存储单个端点/固定值，设置 `egress.phase=active`，递增 `subscription_rev`，重渲染/失效
  配置并启动采集。

**持续 pending 的可能原因**

- 出口服务从未启动，或出口节点未加入/采纳。
- 加入 token 缺失/过期/已消费，服务 token 不匹配或不可读，地址与 Headscale 节点不匹配，或指标证书/
  固定值不匹配。
- 注册调用无法到达控制面（单主机回环 `127.0.0.1:8002`；分离覆盖网络 `https://internal.<domain>`
  TCP 443）——检查 egress-ctl 的窄允许列表、UID 10003 的 DNS 解析器 53、覆盖网络与 CA/
  `ca_file`/`server_name`。
- 当前代码树限制：出口镜像是桩，没有真实 Headscale 适配器，`meshctl egress join` 未实现（bootstrap
  也没有 `--join`）。

**安全诊断**

1. `meshctl config validate --strict --config <deployment.toml> --profile single-host|control|egress`
   （渲染/出口计划自检；同时渲染 `egress/firewall.nft` 与 `firewall-matrix.json`）。
   `meshctl doctor --config ... --state-root ... --security` 检查出口固定值到期与运行时目录模式；
   无法检查真实监听或容器。
2. 检查 egress-ctl/egress-proxy/控制面日志（JSON 行，凭据已脱敏）中的注册尝试与结果。用
   `egress-ctl --print-firewall-plan nft|iptables` 检查渲染计划（仅渲染，不安装）。
3. 在主机上检查监听/所有权（`ss -lunpt`）：`egress-proxy` 拥有 `0.0.0.0:443/udp`（HY2）与已采纳
   覆盖地址 `:21080/tcp`/`21100-21199/udp`；`egress-ctl` 拥有已采纳覆盖地址 `:9100/tcp` 与
   `/run/ownmesh/egress` 套接字；`control.sock` 位于 `/run/ownmesh/egress/proxy`，属主 UID 10002。
4. 通过只读检查确认控制数据库中的 `egress_registration` 阶段，或使用设计中的
   `meshctl egress status`（今天为占位命令）。绝不手写指标 URL 或固定值。

**修复**

- 启动两个出口服务、加入出口节点，让 `egress-ctl` 用新的一次性加入 token 注册；失败时幂等重跑注册。
  分离模式需确保控制节点 `internal.<domain>` vhost 只把 `/internal/v1/egress/{auth,register,tls}` 与
  `/internal/v1/host-policy` 从覆盖来源代理到 `app.sock`。已有匹配活动注册的重启会跳过重新注册，
  不消费第二个加入 token；若指标密钥对被重新生成，需要新加入 token 重新认证注册（仅 HY2 密钥重新
  生成只需重新暂存固定值）。不要编造占位端点。参考：`services/egress-agent/README.md` §4.3、控制面
  出口测试、G2-07。

## 出口认证总是拒绝 / 代理客户端无法连接

**拒绝的表现：** HY2 认证经命令助手 → `auth.sock` `POST /auth/hy2`（`device_id:credential` 在
第一个 `:` 处分割）；SOCKS5 认证经 GOST 在 `gost-auth.sock` 上的 gRPC 插件（`service ==
"ownmesh-socks5"`）。`egress-ctl` 用服务 bearer token 调用控制面 `POST /internal/v1/egress/auth`。
所有失败（未知、禁用、撤销、轮换、隔离设备、错误密码/epoch、超时、401/429/5xx、畸形响应、不可达）
都变成 `200 {"ok":false}`——失败即关闭、无探测、不缓存。撤销/epoch 变化在下一次认证时生效。

**可能原因**

- 设备被禁用/撤销/重置、订阅过期，或凭据 epoch 变化（主密钥轮换、`rotate-credential`、撤销）；客户端
  必须用持久 token 刷新配置或导入 reauth bundle。
- 出口服务 token 不匹配（控制面验证副本与 `egress-ctl` 持有副本不一致，或轮换只完成一半），或出口
  服务 token 缺失/不可读（`0400` `10003:10003`）；`egress-proxy` 绝不应持有 token。
- `egress-ctl` 无法到达控制面出口认证端点：单主机回环 `127.0.0.1:8002`/`[::1]:8002`，或分离模式
  `https://internal.<domain>` TCP 443（配置的公网 DNS 解析器端口 53、可选 CA）；UID 10003 的防火墙
  允许列表必须包含回环 8002 或覆盖 443 加解析器 53，以及回环 `127.0.0.1:21090`/`21091`。
- UDS 权限/对端 UID 不匹配：`/run/ownmesh/egress` `0750` `10003:ownmesh-egress`，套接字 `0660`；
  ctl 只接受对端 UID 10002（SO_PEERCRED 在非 Linux 或查询失败时失败即关闭）；`control.sock` 位于
  `/run/ownmesh/egress/proxy` `0750` `10002:ownmesh-egress`，代理只接受 UID 10003。
- 出口阶段不是 `active`、注册未完成，或设备/地址不匹配。
- 真实二进制/配置不匹配（未运行时验证）：`egress-proxy` 要求 HY2 `auth.type: command` 助手与 GOST
  `ownmesh-auther` gRPC 插件；渲染器拒绝缺少它们的配置。

**安全诊断**

1. 比较客户端订阅中的出口端点/固定值、设备凭据 epoch 与控制面注册；在控制台检查设备状态。
2. egress-ctl 日志记录协议 + 结果（允许/拒绝），允许时记录设备 ID/epoch；绝不记录凭据或用户名。控制
   面日志记录 `/internal/v1/egress/auth` 结果（200 `{ok:false}` 或 `{ok:true}`）。不要开启请求体调试
   日志。
3. 检查 token 文件模式/路径，确认 `egress-proxy` 不挂载 token 文件；检查 `stats-auth.json`（`0640`
   `10003:ownmesh-egress`）以及回环统计监听 `127.0.0.1:21090`/`21091` 由 UID 10002 绑定。
4. 只通过 egress-ctl 的允许列表测试其到控制面的可达性；不要用代理去访问控制/回环/私有/元数据目的
   地来"测试"。

**修复**

- 视情况刷新客户端订阅或重新签发 reauth bundle/轮换凭据；幂等重跑注册；修复 token 文件权限/所有权或
  轮换 token（设计中的 `meshctl egress rotate-token` 未实现；写入只发往控制面验证副本与 `egress-ctl`
  副本——绝不发往 `egress-proxy`）；修复 UID 10003 的防火墙允许列表与 UDS 运行时目录。绝不放宽
  `egress-proxy` 矩阵。参考：`services/egress-agent/README.md` §4.1/§4.2、控制面 `egress.py` 测试、
  G3-04、设计 10 §5.6。

## TLS 固定失败（HY2 或指标）

**可能原因**

- 出口 TLS 轮换后客户端配置过期：新 HY2 固定值已暂存，但客户端尚未刷新订阅（传播等待至少
  `profiles.refresh_interval`，默认 1 小时，或运维者明确确认；随后 `egress-ctl` 原子替换证书/密钥、
  经 `control.sock` 通知 `egress-proxy` 重载并退役旧固定值）。未刷新的旧客户端失败即关闭；没有"仍然
  信任"。
- 暂存/传播/替换/重载期间失败：`egress-ctl` 恢复旧密钥对、重新下发旧密钥对重载并补偿新固定值；旧
  固定值保持活动。退役失败会把旧固定值留在 `state.tls.pending_retire`，并在之后的时间点/重启时重试。
- 指标固定值不匹配：指标密钥对被重新生成（密钥轮换会改变 SPKI 固定值）而控制面仍记录旧固定值；
  同密钥证书续期保持固定值，但新的指标密钥需要新加入 token 重新认证注册。
- `egress-tls/hy2` 密钥对 `egress-proxy` 不可读（需要 `0440`、组 `ownmesh-egress`），导致重载/握手
  失败；或安装的证书/密钥与渲染固定值不匹配/已过期。
- 真实二进制/`control.sock`/gRPC-UDS 集成尚未运行时验证；若日志在 `control.sock` 上显示重载失败，
  检查目录所有权与对端 UID 检查。

**安全诊断**

- 比较当前渲染出口配置/首次引导 `pins.json` 与控制面暂存固定值，以及客户端订阅配置中的固定值。用
  `meshctl doctor --config ... --state-root ...` 检查出口固定值到期；检查代理日志中的 TLS 管理器事件
  与重载错误；验证 `egress-tls/hy2` 与 `metrics` 模式/所有权及 `ownmesh-egress` 组成员关系。
- 检查时钟/NTP，并确认客户端 VPN 引擎按渲染实现 SPKI 固定；不要绕过固定校验。

**修复**

- 客户端：刷新订阅（立即刷新/下次同步）或重连；在当前骨架中 `meshctl keys rotate egress-tls` 只写
  计划（退出码 4），不要期望 CLI 轮换会完成；实际续期/密钥轮换由 `egress-ctl` 负责
  （pinned-self-signed、365 天证书、到期前续期；出口模块未实现 ACME）。只有生成新指标密钥时才需要
  用新加入 token 重新注册。
- 运维者：修复 `ownmesh-egress` 组 / `hy2` 密钥模式；确保只有 `egress-ctl` 写入 `egress-tls`；绝不
  绕过固定校验或安装不匹配的密钥对。参考：`services/egress-agent/README.md` §4.4、UX-09、G2-09、
  设计 10 §4.3。

## 防火墙拦截或私有/控制目标失败（预期）/ 代理无法访问互联网

**预期行为：** 按 UID 的规则是强制性的。`egress-proxy`（UID 10002）只可访问公网目的地，拒绝回环、
RFC1918、链路本地、CGNAT/覆盖网络、组播、元数据（`169.254.169.254`、`169.254.0.0/16`）、主机本地
目的地以及 SMTP `25/465/587`。它没有回环出站例外（只通过 UDS 访问 `egress-ctl`，回环统计监听是入站
的）。`egress-ctl`（UID 10003）只可访问配置的 DNS 解析器 :53、回环 `127.0.0.1:21090`/`21091`，以及
单主机回环 `127.0.0.1:8002`/`[::1]:8002` 或分离模式覆盖网络 `internal.<domain>` TCP 443，外加本地
UDS。

**真实故障的可能原因**

- 生成的规则从未安装/执行：两个服务无法检查宿主机规则集，也不会在规则缺失时拒绝启动（已知 M0.5
  缺口）。`meshctl bootstrap`/升级必须安装并记录它们；请手动验证。
- `ownmesh-egress` 组缺失/错误，`hy2/` 密钥模式不是 `0440`，或 `/run/ownmesh/egress/proxy` 不是由
  首次引导创建的（`0750` `10002:ownmesh-egress`）。
- `egress-ctl` 无法解析/到达控制面：UID 10003 缺少 DNS 53 规则，或使用了被校验拒绝的解析器
  （宿主机 stub/私有解析器被拒绝；回环指标绑定仅允许测试标志），或分离模式缺少覆盖 443 规则。
- `egress-proxy` 没有 GOST 原生目的地 ACL；按 UID 防火墙是 SOCKS/中继目的地的执行层，因此缺少防火墙
  时代理行为不安全且不确定，而非"正常工作"。
- HY2 ACL 规则与宿主机防火墙都拒绝私有/非公网目标；公网互联网失败通常意味着 DNS/出口网卡/UDP 被拦截，
  而不是目标 ACL 的错误。

**安全诊断与修复**

- 检查渲染的 `egress/firewall.nft`/`firewall-matrix.json` 并与已安装规则比较；运行
  `egress-ctl --print-firewall-plan nft|iptables` 仅供审阅（不会安装）。检查 `ss -lunpt`、进程 UID
  与目录/套接字模式。确认 `egress-ctl` 配置：`overlay_ipv4` 在 `overlay_prefixes` 内，`metrics_bind`
  等于已采纳覆盖 IP（绝不 wildcard/RFC1918/公网），`control.base_url` 单主机为回环 http 或分离为
  `https://internal.<domain>` 且与 `egress.profile` 一致，`egress.transport`（`both|hy2|socks5`，
  默认 `both`）。
- 安装/修复规则与所有权。绝不添加回环/私有/覆盖网络/元数据例外，绝不设置 `allow_private_targets=true`
  （也会被拒绝），绝不放宽 `egress-ctl` 的窄允许列表。参考：`services/egress-agent/README.md`
  §4.7/§7、G3-04、设计 10 §4.5。

## 指标、健康或流量错误 / 出口 `degraded`

- `egress-ctl` 在 `https://<已采纳覆盖地址>:<metrics_port>` 上提供 `/healthz`（无 token，存活）、
  `/metrics`（Prometheus 文本，Bearer `egress.metrics_token`，常量时间比较，`no-store`）与
  `/traffic`（同一 bearer；JSON 采样文档 `{at, generation, clock, cycle, counters, earlier[]}`；
  首个完整周期前返回 `503 {"error":"no_samples_yet"}`）。其他路径 404；非 GET/HEAD 405。TLS 使用
  指标 P-256 密钥对（固定值来自注册）；默认不启用 pprof。
- **采集器缺口：** 控制面尚未轮询 `/traffic`。除非带外写入 `traffic_latest` 行，流量历史/实时速率与
  `/usage` 返回 `503 traffic_unavailable`；当前 M0.5 控制面没有自动的 `active → degraded` 转换
  （存储状态接受 degraded）。
- **健康/指标错误的可能原因：** 监听绑定到错误地址（必须是已采纳覆盖 IP，绝不 `0.0.0.0`/公网）、
  指标固定值过期/不匹配、指标 bearer token 错误/缺失、采集器滞后，或统计轮询出现缺口。
- **统计管线：** `egress-proxy` 以独立随机密钥绑定 HY2 trafficStats `127.0.0.1:21090` 与 GOST
  API/metrics `127.0.0.1:21091`；`egress-ctl` 每 `stats.sample_interval_ms`（默认 2 秒，对齐）轮询两者；
  只有两者都响应才记录样本（失败留下缺口，不补零）。`stats-auth.json` 由 ctl 生成（`0640`
  `10003:ownmesh-egress`），端口匹配时复用；proxy 等待它（`stats_auth_wait_s`）并拒绝不匹配的监听。
  `proxy-stats.sock` 是可选辅助 NDJSON 推送通道，不是唯一统计来源。
- **诊断：** `ss -lunpt` 所有权/绑定，日志中的绑定错误或统计轮询失败，按摘要比较 token 文件内容（绝不
  打印 token），比较固定值，检查时钟与重启/重新生成后的 generation 重置。控制面 `/metrics` 只在回环
  `127.0.0.1:8003`，绝不经 Caddy 暴露。
- **修复：** 绑定已采纳覆盖地址，修复指标 token/固定值，指标密钥重新生成后重启/重新注册。缺口就是
  缺口；绝不补零或编造样本。参考：`services/egress-agent/README.md` §4.5/§4.6、`internal/stats`、
  设计 03 §5、设计 10 §5.6。

## 分离出口无法访问 `internal.<domain>` / UDP 443 冲突

- **分离可达性：** 分离模式下 `egress-ctl` 使用 `control.base_url = https://internal.<domain>`，
  可选 `ca_file`/`server_name`；覆盖解析器必须是允许 UID 10003 访问的已配置公网解析器（端口 53）；
  Caddy 仅覆盖网络的 `internal.<domain>` vhost 只能把 `/internal/v1/egress/{auth,register,tls}` 与
  `/internal/v1/host-policy` 代理到 `app.sock`；internal 名称**不得**有公网 DNS 记录。伪控制面与 mock
  出口测试未覆盖真实 Caddy/覆盖网络；真实分离运行属于 M0.5 门禁。
- **UDP 443 冲突：** Caddy 只拥有 TCP 443（`protocols h1 h2`、`admin off`、无 HTTP/3/QUIC、无
  UDP 443）。`egress-proxy` 拥有公网 UDP 443（默认 `0.0.0.0:443/udp`）。冲突意味着其他进程或 Caddy
  h3/UDP 监听占用了 UDP 443；用 `ss -lunp` 和 Caddy 配置自检检查，移除其他监听，绝不启用 HTTP/3 或
  Caddy UDP 443。
- **单主机与分离不匹配：** 回环 `egress_auth_url` 在分离配置档案中会被拒绝（`CFG034`）；
  `egress.profile` 必须与控制面源风格一致（`single-host` ↔ 回环 http，`split` ↔ https）。参考：设计 10
  §1.4、§4.1、§4.5，G3-06、G2-07。
