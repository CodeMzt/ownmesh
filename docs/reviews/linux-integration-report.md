# Linux 集成验证报告（ma-work / ma-moushen）

> **后续 R13 更新：** 本报告为 2026-12-15 的历史运行记录，以下结果/边界保持当时
> 语气。后续 [R13 单机公网 ACME 证据](r13-public-acme-evidence.md) 记录单机公网
> ACME DNS-01（RFC 2136）真实 Let's Encrypt 通配符证书、默认系统信任公网 TLS、
> 公网 VPS 重启 fail-closed/persistent 与外部 HY2 public TLS，因此本报告中
> “ACME 未验证/ACME 沙箱未跑”等表述仅代表该历史轮次；R13 边界仍为 single-host、
> R9 未签名本地镜像经一次性回环 registry（非 signed release）、仅一次 production
> 签发/未测自动续期、DNS 与服务同机（无 secondary NS）、外部 HY2 仅 Linux
> hysteria 2.x；split 公网 ACME、split 生产 host-network/systemd、split external
> HY2/SOCKS、ACME 续期、DNS 冗余/独立故障域与 signed release 仍 open。

- 执行日期（远程时间）：2026-12-15 +08:00
- 执行人：`dev-integration-linux`（只读本地仓库，仅新增本报告文件）
- 目标：在 Linux 工位机 `ma-work` 上做真实、可复现的集成/发布前验证；失败与阻塞如实记录。

## 1. 结论摘要

本轮真实完成了仓库同步、Python/Go/Node 测试、Docker 基础镜像拉取、Compose 语法校验、
`meshctl` 合成 `example.test` 配置的 validate/render/bootstrap、控制面/egress 骨架镜像构建尝试、
pinned Headscale v0.27.0 真实容器 `/health` 与 API 验证，以及 Caddy 配置校验尝试。

**不是全部通过，当前不能宣称 M0.5 真实 Compose 栈已验证通过。** 主要阻塞：

1. 发布镜像摘要仍是 synthetic 占位符（`deploy/images.lock.example.toml`：
   `status = "synthetic-example-unresolved"`, `resolved = false`）；控制面与 egress Dockerfile
   的默认 pin 摘要也被 Docker 报 `not found`。
2. 控制面与 egress 镜像都是骨架：即使改用可拉取的基础镜像构建成功，容器启动时仍以退出码
   `70` 明确报 STUB（控制面 app 未 COPY/安装，egress 未 vendored Hysteria 2/GOST）。
3. Caddy 集成有两处真实问题：上游 `caddy:2.10.2` 不含 `dns.providers.rfc2136` 模块；
   并且 `deploy/compose` / Dockerfile 中的 `--adapter json` 被 pinned Caddy v2.10.2 拒绝
   （`unrecognized config adapter: json`，只注册了 caddyfile adapter）。
4. 测试暴露真实失败/不稳定：host-agent 有 1 个 Linux-only 路径测试失败；egress-agent 有
   20 个测试以非 root 运行因 `chown ... operation not permitted` 失败；控制面 1 个测试因随机
   kid 排序断言呈 flaky；meshctl 1 个测试直接写 `0400` 密钥文件在 Linux 上 PermissionError。
5. Headscale 真实容器本体验证成功（`/health` 200、无认证 API 401、带 API key API 200），
   但这是用高位端口 + 本地合成 DERP map 的独立配置验证；生成的 Compose `.env` 仍引用合成
   Headscale 镜像摘要，且 Headscale v0.27.0 启动要求 DERP map 非空。

## 2. 仓库快照与环境

### 2.1 本地快照

| 项 | 值 |
|---|---|
| 本地目录 | `D:\Project\ownmesh`（只读，仅新增本报告） |
| 快照时间（本地） | `2026-12-14T11:30:02.0602772-06:00` |
| 版本 | `VERSION = 1.0.0` |
| commit | **无法记录**：快照时 `git rev-parse HEAD` / `status` 报非 git 仓库；`.git` 目录创建时间为本地 `11:36:31`（在快照之后，不是本任务创建）。以 VERSION + 时间 + 归档 SHA-256 标识 |
| 归档 | `ownmesh-ci-snapshot-20261214-113015.tar.gz`，8,667,737 bytes |
| 归档 SHA-256 | `FB12306B54E16BDAC5235ED5A5218CA9F3AE84A356AA4EAAF28ED13C93679548` |
| 排除项 | `.git` `node_modules` `.venv` `.cache` `target` `build` `.gradle` `oh_modules` `__pycache__` `.pytest_cache` `screenshots` |
| 远程解压 | `/home/ma/ownmesh-ci/repo`，`2026-12-15T01:32:26+08:00`，1449 个文件，29M |
| 快照日志 | `~/ownmesh-ci/logs/00-snapshot.txt`（远程 SHA-256 与本地一致） |

已确认 `docs/contracts/tools/deploy/services/packages/apps/design/security` 均存在，排除目录检查为空。
远程快照后因 `npm ci` / `npm run build` 在 `repo/apps/web` 下生成了 `node_modules` 与 `dist`；
源文件未做任何人工修改。

### 2.2 远程工位机

- 主机：`ma-moushen`（Ubuntu 22.04，内核 `6.8.0-149-generic`，x86_64，32 CPU，62.56 GiB）
- 用户：`ma`（uid 1000，docker 组）；无免密 sudo（`sudo -n true` 需密码，未尝试提权）
- Python：系统 `3.10.12`，无 3.11/3.12/3.13；**未安装任何系统包**
- 初始缺失：go / node / npm / rustc / cargo / docker compose 插件
- Docker：Client/Server `29.1.3`，API 1.52，overlayfs，cgroup v2（systemd 驱动），Docker Root `/var/lib/docker`
- 已有容器（全程未触碰、未删除）：`aspire-libero-ma-moushen`、`pi05-bread-prepare-dev-default-01`
- 已有镜像 17 个（基线见 `logs/03-docker-baseline.txt`）；本轮未删除任何已有镜像/容器
- 网络：Docker Hub 可达；go.dev / GitHub release 下载很慢（~20–100 KB/s），改用
  `mirrors.nju.edu.cn`（Go）、Huawei/npmmirror（Node）、Aliyun（Compose deb、PyPI、部分 Go 备用）
- 环境记录：`logs/90-env.txt`

### 2.3 远程工具准备（均在 `~/ownmesh-ci/` 内，用户态）

- Go `1.24.5 linux/amd64`：`mirrors.nju.edu.cn`，SHA-256 校验通过
  `10ad9e86233e74c0f6590fe5426895de6bf388964210eac34a6d83f38918ecdc`，位于 `~/ownmesh-ci/go/go/bin/go`
- Compose：系统无 `docker compose` 插件；从 Aliyun docker-ce jammy 仓库下载
  `docker-compose-plugin_5.8.1-1~ubuntu.22.04~jammy_amd64.deb`（sha256 `a6cfe036...`），
  `dpkg-deb -x` 解压到 `~/ownmesh-ci/tools/compose-plugin`，复制为 `~/ownmesh-ci/bin/docker-compose`
  （`Docker Compose version v5.8.1`）。没有安装系统包，没有改 Docker daemon / `/etc/docker`。
- Node：`v22.24.0 linux-x64`（官方 SHASUMS256 校验通过
  `d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2`），`~/ownmesh-ci/node`
  指向 `tools/node-v22.24.0-linux-x64`。曾下载 v22.20.0 但 npm ci 出现 jsdom engine 警告
  （`^22.22.2 || ^24.15.0 || >=26.0.0`），测试/构建改用 v22.24.0。
- Python 3.12：系统 3.10 不满足项目 `requires-python >=3.12` 且 meshctl 直接 `import tomllib`；
  未安装系统 Python。使用已拉取的官方 `python:3.12-slim` 容器（Python `3.12.16`），
  在 `~/ownmesh-ci/venv-control`、`~/ownmesh-ci/venv-meshctl` 创建两个 venv（pip 从 Aliyun 镜像安装）。
  测试时 repo 只读挂载，state 仅写 `~/ownmesh-ci/state`。
- Rust：远程无 `rustc/cargo`，跳过（本地 78 tests 由主流程报告）。

## 3. 测试结果

| 项目 | 运行时 | 结果 | 关键证据 |
|---|---|---|---|
| Python 控制面 pytest | Python 3.12.16（容器），repo 只读 | 第一轮 `113 passed`，exit 0；第二轮 `1 failed, 112 passed`（17.65s），exit 1 | `logs/20-python-control-runner.log`、`logs/20-python-control-pytest.log` |
| 控制面单测重复 6 次 | 同上 | 3 pass / 3 fail | `logs/22-python-control-flaky-check.log` |
| meshctl pytest | Python 3.12.16（容器），repo 只读 | `127 passed, 1 failed`（19.68s） | `logs/21-python-meshctl-pytest.log` |
| Go host-agent | Go 1.24.5，Linux | `go test` exit 1：PASS 行 171 / FAIL 行 1；`go vet` exit 0 | `logs/10-go-host-agent-test.log`、`-vet.log` |
| Go egress-agent | Go 1.24.5，Linux | `go test` exit 1：PASS 行 138 / FAIL 行 20 / SKIP 行 1；`go vet` exit 0 | `logs/10-go-egress-agent-test.log`、`-vet.log` |
| Go remote-go | Go 1.24.5，Linux | `go test` exit 0：PASS 行 358 / FAIL 0；`go vet` exit 0 | `logs/10-go-remote-go-test.log`、`-vet.log` |
| Web 单测 | Node v22.24.0 / npm 10.9.9 | `13` 个文件、`123 passed`，exit 0 | `logs/51-node-test.log` |
| Web 构建 | Node v22.24.0 / npm 10.9.9 | prebuild + `tsc -b` + vite build + `check-bundle` PASS，exit 0 | `logs/52-node-build.log` |
| 契约检查 | Python 3.12.16 | `check_contracts: OK (5922 checks)` | `logs/25-repo-checks.log` |
| 仓库合规扫描（附带） | Python 3.12.16 | `check_repo.py` 报 50 failures / 17192 checks（日志仅截前 20 行，可见失败均为既有 binary/visual asset 位置规则，如 Android/Harmony 资源；与 Linux 无关，未修复） | `logs/25-repo-checks.log` |

### 3.1 Python 控制面

- 第一轮完整通过日志：`logs/20-python-control-runner.log`（含 113 条 `PASSED`，`pytest_exit=0`）。
- 第二轮日志：`logs/20-python-control-pytest.log`，失败为
  `tests/test_hostpolicy.py::test_host_policy_dual_sign_overlap_and_old_host_learns_new_keys`：

  ```text
  assert res["announced_host_policy_keys"] == sorted(["hp_a1", new_hp])
  AssertionError: assert ['hp_e29f42c9', 'hp_a1'] == ['hp_a1', 'hp_e29f42c9']
  ```

- 根因：`app/services/keys.py` 的 `host_policy_key_objects` 按 `(status, kid)` 排序（active 在前、
  retiring 在后），而测试期望字母序 `sorted(["hp_a1", new_hp])`；`add_host_key` 生成随机 hex kid，
  kid 落在 `hp_a1` 字母序之后时测试失败。重复 6 次得到 3 fail / 3 pass
  （`logs/22-python-control-flaky-check.log`）。这是测试/排序契约不稳定，不是环境缺包。
- 控制面依赖安装在 `~/ownmesh-ci/venv-control`（fastapi 0.168.0、SQLAlchemy 2.1.10、pytest 9.2.0 等，
  由 requirements-dev.txt 未锁版本解析，见 `logs/02-python-setup.log`）。

### 3.2 meshctl pytest

- `127 passed, 1 failed`（19.68s）。失败：
  `tests/test_keys.py::test_status_detects_corrupt_key_missing_master_manifest_mismatch_and_mode`
  在 `hp_path.write_bytes(b"short")` 处 `PermissionError`：bootstrap 生成的主机密钥文件为
  `0400`，测试想直接损坏它但未先 chmod。权限模型在 Linux 上正常生效，失败是测试未适配 POSIX
  写保护（Windows 上 0400 等价语义不同）。
- 其余测试覆盖 POSIX 模式断言、bootstrap、backup/restore、quarantine、compose 不变量等均通过。
  `logs/21-python-meshctl-pytest.log`。

### 3.3 Go 1.24.5（重点 Linux-only 行为）

- 命令：各模块下 `go test ./... -count=1 -v` 与 `go vet ./...`；`GOPATH/GOCACHE/GOMODCACHE`
  均在 `~/ownmesh-ci/`，`GOPROXY=https://goproxy.cn,https://mirrors.aliyun.com/goproxy/,direct`。
- **host-agent**：`internal/agent` 的 `TestFileOpExec` 失败：
  `exec ownmesh-fileop-v1 returned error: {"error":{"code":"path_invalid","message":"internal host-agent names are rejected"}}`。
  失败发生在 trash 操作（`execops/fileop.go:403` `HostRenameNoReplace`）。代码阅读定位：
  `pathsafe/trusted_rename_linux.go` 的 `renameTrustedLinux` 先 `validateHostRel` 允许
  `.ownmesh-trash`，随后对目标父目录调用客户端语义的 `OpenDir`/`ValidateRel`，拒绝内部目录
  `.ownmesh-trash`；Windows 走 `trusted_rename_windows.go` 不触发，故为 **Linux-only 真实路径 bug**
  （Windows 轮次未暴露）。其余包通过，`go vet` 0 错误。
- **egress-agent**：20 个失败全部是 Linux 非 root 下 `fsutil: chown ... (-1:0): operation not permitted`
  （`internal/fsutil/fsutil.go` `applyOwnership` 在 Linux 无条件 chown；测试在 `internal/ctlapp`、
  `internal/proxy`、`internal/tlsmgr` 触发）。运行用户 `ma` 不在 root，且不能免密 sudo，未提权。
  `internal/uds` 的 `SO_PEERCRED`、unix socket、chmod/rename 等测试通过。
- **remote-go**：全部 PASS（含 files/rename、rfb、sshclient、transfer、trust、vnc 等）。
- 汇总日志：`logs/10-go-summary.txt`。

### 3.4 Node / Web

- `npm ci`（`npm_config_registry=https://registry.npmmirror.com`，缓存限定
  `~/ownmesh-ci/cache/npm`）安装 444 个包；首次在 v22.20.0 下出现 jsdom/w3c-xmlserializer 的
  EBADENGINE 警告，随后切换 v22.24.0 执行测试与构建（日志 `logs/50-node-install.log`、
  `logs/50b-node-version.log`）。
- `npm test`：`Test Files 13 passed (13)`、`Tests 123 passed (123)`。
- `npm run build`：`[check-bundle] PASS`；first-load JS `107.53 KiB gzip`（预算 110 KiB），
  CSS `7.95 KiB gzip`（预算 16 KiB）。

## 4. Docker / Compose 验证

### 4.1 基础镜像

日志：`logs/03-docker-pull.log`、`logs/03b-docker-pull-node22-retry.log`。

| 镜像 | 结果 | 备注 |
|---|---|---|
| `python:3.12-slim` | 成功 | digest `sha256:5b5fe805...`，179MB |
| `alpine:latest` | 成功 | 13.1MB |
| `caddy:2.10.2` | 成功（约 2m25s） | digest `sha256:c3d7ee5d...` |
| `caddy:2.10.2-builder` | 成功（约 68s） | digest `sha256:01668408...`，391MB |
| `headscale/headscale:0.27.0` | 成功（约 2m10s） | digest `sha256:7df60091...`，116MB |
| `debian:bookworm-slim` | 成功（约 66s） | digest `sha256:e67eeead...` |
| `node:22-alpine` | 首次 180s 超时 exit 124；重试成功 | 重试 digest `sha256:2dcba0c1...`，240MB |

说明：Docker Hub 可访问，但大层下载慢；`node:22-alpine` 首轮是真实超时失败，重试复用已下载层后成功。

### 4.2 Compose 校验

- `docker compose` 系统插件不存在；使用用户态 `~/ownmesh-ci/bin/docker-compose`（v5.8.1）。
- 仓库内置 `deploy/compose/compose.{single-host,split-control,split-egress}.yml` +
  `deploy/env.example`：`config -q` 全部 exit 0（`logs/07-compose-checked-in.log`）。
- meshctl render 生成的 `state/config/compose/*.yml` + `state/config/.env`：
  single-host 默认、`--profile egress`、split-control、split-egress `config -q` 全部 exit 0；
  解析出的 bind volume 设备均位于 `/home/ma/ownmesh-ci/state/...`（`logs/32-compose-rendered.log`）。
- 注意：`config -q` 只校验语法/插值，不解析/拉取镜像；`.env` 中镜像仍为 synthetic 摘要，不能据此认为可 `up`。

### 4.3 meshctl 合成单机配置、严格校验、bootstrap

在 `~/ownmesh-ci/state/` 内工作（非 root 测试模式，未触碰系统目录/防火墙/组）：

- 从 `deploy/deployment.example.toml` 复制并仅将 `/srv/ownmesh` 替换为
  `/home/ma/ownmesh-ci/state`；域名/主机名保持 `example.test`，无真实域名/密钥。
- `config validate --strict --no-compose --config state/deployment.toml`：
  **valid，exit 0，3 warnings**（`CFG092` synthetic image lock；`CFG091` 默认 GID 21001/21002）。
  `logs/30-meshctl-validate-render.log`。
- `config render --out-dir state/render`：生成 15 个非秘密文件（`control.toml`、`caddy/caddy.json`、
  `headscale/{config.yaml,allowlist.json}`、`egress/*`、`overlay/join.template.json`、`.env`、
  `deployment.lock.json`、`render-report.json`、3 个 Compose 副本），lock
  `sha256:0776a6e19355c7affbb29202f5eb1ec053aa8640fa2f11599396e67c816f504d`。
- `bootstrap --apply --state-root /home/ma/ownmesh-ci/state --backup-key-dir .../state/host-keys
  --runtime-root .../state/run --egress-tls-dir .../state/egress-tls --with-egress --no-manage-groups
  --admin-password-env MESHCTL_ADMIN_PASSWORD --json`（密码为合成测试值，未记录）：
  exit 0，mode `applied`，created 38，existing 0。
  - 生成 secrets（目录 700、密钥/令牌文件 400）、`admin.verifier`（400，无 TOTP）、
    egress P-256 TLS 对（hy2 key 440）、pins.json（600）、join token 计划等；
  - `limitations` 明确记录非 root 模式：不 chown、不创建系统组，相关所有权/GID 仅记录为 root 执行计划；
  - `state/host-keys` 不在 secrets 下。
  - 日志：`logs/31-meshctl-bootstrap.log`、`state/bootstrap-report.json`。

### 4.4 镜像构建尝试（真实结果）

- **控制面（默认 Dockerfile）**：`docker build -f repo/deploy/images/control-plane/Dockerfile ...`
  失败。默认 pin 的 `python:3.12-slim-bookworm@sha256:ddf08b...` 被 Docker Hub 返回
  `not found`（exit 1，`logs/08-docker-build-control.log`）。
- **控制面（变体，仅替换可用基础镜像）**：`--build-arg PYTHON_IMAGE=python:3.12-slim`
  构建成功（镜像 `ownmesh-ci/control-plane:skeleton-unpinned`，UID 10001），但运行 entrypoint
  输出 `STUB image: control-plane app not built into /app` 并 exit 70
  （Dockerfile 中 pip/COPY 行仍是注释，不是真实应用镜像）。`logs/09-docker-build-control-variant.log`。
- **egress（默认 Dockerfile）**：默认 pin 的 `debian:bookworm-slim@sha256:8acfbd...` 同样
  `not found`（exit 1，`logs/09b-docker-build-egress-default.log`）。
- **egress（变体 `EGRESS_BASE_IMAGE=debian:bookworm-slim`）**：构建成功
  （`ownmesh-ci/egress:stub-unpinned`，UID 10003），但运行 ctl/proxy 两个 entrypoint 均输出
  STUB 并 exit 70；**这是 stub 镜像，不是可用 egress 运行时**。`logs/09c-docker-build-egress-variant.log`。
- Caddy/overlay-client 镜像未实际构建：Caddy 需要 `DNS_MODULE_VERSION`（仓库未锁定具体版本/摘要），
  且 builder 构建需拉取 Go 模块；overlay 需要 GHCR 镜像与真实 join 流程。按任务要求不假称通过。

### 4.5 真实 pinned Headscale v0.27.0 容器

- 镜像：`headscale/headscale:0.27.0`（实际 `version`/`--help` 输出 v0.27.0 commit `450a7b15...`，
  digest `headscale/headscale@sha256:7df600913703...`）。容器内无 shell（distroless，entrypoint
  `/ko-app/headscale`）。
- **首次启动失败（真实发现）**：最小配置（`derp.server.enabled=false`、`urls: []`、`paths: []`）
  `configtest` 通过，但 `serve` 启动即 fatal：
  `initial DERPMap is empty, Headscale requires at least one entry`（首次失败输出未单独落盘，
  以下为当时的真实报错；最终成功重跑记录在 `logs/40-headscale-test.log`）。
  说明：**Headscale 0.27.0 服务启动必须有非空 DERP map**，仅关掉 embedded DERP 不够。
- 调整：保留 `derp.server.enabled=false`，增加本地合成 `headscale/derp.yaml`（region 900，
  hostname `127.0.0.1`，无真实 relay）通过 `derp.paths` 装载；`config.yaml` 使用高位端口
  `127.0.0.1:18080`（API/HTTP）、`19090`（metrics/debug）、`19091`（gRPC），未占用
  80/443/8080/50443/3478。
- 启动与结果（`logs/40-headscale-test.log`、`logs/40c-headscale-apikey-debug.log`）：
  - `configtest` exit 0；
  - 容器 `Up`；`GET http://127.0.0.1:18080/health` -> `200 {"status":"pass"}`；
  - 无认证 `GET /api/v1/node` -> `401 Unauthorized`；
  - 通过容器内 CLI 创建一次性 API key（合成测试 key，不写入报告），带
    `Authorization: Bearer ...` 调 `GET /api/v1/node` -> `200 {"nodes":[]}`；
  - `GET http://127.0.0.1:19090/metrics` -> `200`，16687 bytes；
  - `ss` 确认监听仅 `127.0.0.1:18080`、`127.0.0.1:19090`；
  - 测试容器 `ownmesh-ci-headscale-test` 已清理，无残留。
- 另外用真实 v0.27.0 `configtest` 检查了 **meshctl 生成的**
  `state/config/headscale/config.yaml`：exit 0（会自动创建 noise/derp key 与 SQLite 表，日志
  `logs/33-headscale-rendered-configtest.log`）。未直接用该生成配置 `serve`，因为其默认端口
  8080/9090/50443/3478 不在本次保守端口限制内，且 embedded DERP 需要 https/TLS 环境；
  服务行为用上述高位端口等价配置验证。

### 4.6 Caddy 校验（真实问题）

- 上游 `caddy:2.10.2` 对 meshctl 生成的 `state/config/caddy/caddy.json`：
  - 带 Compose/Dockerfile 同样的 `--adapter json` 参数：
    `caddy validate --config /etc/caddy/caddy.json --adapter json` ->
    **`Error: unrecognized config adapter: json`，exit 1**。Caddy 2.10.2 的 adapter 列表只包含
    `caddy.adapters.caddyfile`；JSON 是原生配置，不需要也不接受 `--adapter json`。
  - 去掉 `--adapter json` 后，能加载 JSON，但因上游镜像未编译 rfc2136 模块失败：
    `loading module 'rfc2136': unknown module: dns.providers.rfc2136`，exit 1。
  - 生成的 `caddy.json` 还引用 `{env.ACME_DNS_NAMESERVER}`、`{env.ACME_DNS_TSIG_ALGORITHM}`、
    `{env.ACME_DNS_TSIG_KEY}`、`{env.ACME_DNS_TSIG_KEY_NAME}` 占位符（未验证真实 ACME）。
- 影响：`deploy/compose/compose.single-host.yml`（以及 split 副本/`meshctl.compose_render`）
  的 Caddy 启动命令都带 `--adapter json`；`deploy/images/caddy/Dockerfile` 的 CMD 也带该参数。
  即使补上自定义 Caddy 镜像与真实 digest，这行命令在 pinned Caddy v2.10.2 上也需修正。
- 日志：`logs/34-caddy-validate.log`、`logs/34b-caddy-validate-investigation.log`。
  未启动 Caddy 容器，以免占用 80/443。

## 5. 阻塞项与后续需要

### 阻塞项（按发布影响排序）

1. **镜像 lock 与 Dockerfile pin 不可解析**：`deploy/images.lock.example.toml` 明确是 synthetic
   unresolved；生成的 `.env` 有五类合成 digest；控制面/egress Dockerfile 默认 pin 摘要被
   Docker Hub 判 `not found`。需要生成真实构建产物与签名 release manifest，替换全部 lock 与
   ARG 默认摘要（不得使用可变 tag）。
2. **控制面镜像未包含应用**：Dockerfile 把 COPY/pip 安装注释掉了，stub 运行 exit 70；需要
   control-plane workstream 提供实际 Dockerfile/依赖 lockfile 并构建后用真实 `/healthz` 验证。
3. **egress 镜像是 stub**：Hysteria 2 app/v2.14.0 与 GOST v3.3.3 未 vendored，entrypoint 故意
   exit 70；需要按 `deploy/images/egress/README.md` 引入校验过的二进制并跑真实 egress 测试。
4. **Caddy 运行链未闭合**：`--adapter json` 不兼容 pinned v2.10.2；上游镜像缺 rfc2136 模块，
   且 DNS_MODULE_VERSION 未锁定；ACME env 占位符未验证。需修正 Compose/Dockerfile 命令、
   固定 rfc2136 commit/tag 并实际构建 caddy 镜像做 `caddy validate`/ACME 演练。
5. **Headscale 部署配置**：0.27.0 serve 需要非空 DERP map；meshctl 生成的配置开启了 embedded DERP
   并要求 `server_url` 为 https，需要提供真实证书/DERP 方案并在非默认端口或隔离主机上做真实 serve。
6. **真实 Linux-only Go 失败**：host-agent `TestFileOpExec`（`.ownmesh-trash` 在 Linux rename
   路径被客户端校验拒绝）需要开发者修复；egress-agent 的 root-only chown 测试需要改为非 root
   可跑（如可注入 ownership）或在受控 root 测试环境运行——本轮无免密 sudo，未提权验证。
7. **测试稳定性**：控制面 `test_host_policy_dual_sign_overlap_and_old_host_learns_new_keys` 随机
   kid 字母序导致 ~50% flaky；meshctl `test_status_detects_corrupt_key...` 需先 chmod 0400 密钥
   再写（或使用 shared overwrite helper）。

### 环境限制 / 未验证

- 未在裸机 Python 3.12 上运行，而是官方 `python:3.12-slim` 容器（真实 Linux 内核、真实文件系统
  与 SQLite；repo 只读挂载）。系统 Python 3.10 不满足 `requires-python >=3.12` 与 `tomllib`。
- 系统无 Compose 插件，使用用户态独立 Compose `v5.8.1`（高于合同 `v2.29+`，非同一主版本；
  需确认 CI 目标 Compose 版本；未安装系统插件）。
- 未运行真实 `docker compose up`：synthetic 镜像摘要、骨架镜像、默认 80/443/8080/50443 端口限制
  以及会触碰 `/run/ownmesh` / 真实网络/防火墙等因素；未调用 `host-prep.sh`、未应用 `firewall.nft`、
  未触碰系统目录或组配置。
- 未验证真实 Tailscale/sing-box join、DERP 数据面、Hysteria 2/GOST 代理、ACME DNS-01、
  Caddy 监听、overlay 镜像、Android/Harmony/Desktop 构建（本轮范围外）。后续
  [R13](r13-public-acme-evidence.md) 已记录单机公网 ACME DNS-01、公网 VPS 重启与
  外部 HY2 public TLS；单机/R9 未签名本地镜像/一次签发未测续期/DNS 同机边界仍保留。
- Rust 未在远程验证（无工具链；本地 78 tests 由主流程记录）。
- `tools/check_repo.py` 附带报 50 个失败（可见失败为既有资产位置规则），与本轮 Linux 集成无关，未修改。

### 建议下一步

1. 由发布/构建负责人生成真实镜像并填写 `images.lock`、Dockerfile ARG 摘要；加入 CI 校验
   `docker compose config -q` + 真实 pull/resolve 检查。
2. 修复 Caddy `--adapter json` 命令（或改用 Caddyfile），锁定 rfc2136 版本，构建自定义镜像并
   跑 `caddy validate` 与 ACME 沙箱。
3. 完成控制面/egress 真实镜像与运行时验证；在具备受控 root 的 CI 上重跑 egress-agent 全部测试，
   并修复 host-agent Linux 路径 bug 与控制面/meshctl 测试问题。
4. 在干净的 Docker-capable Linux 主机上，用高位端口/隔离网络做 Headscale 真实配置 serve
   与 Compose 全栈冒烟，之后再考虑 M0.5 gate。

## 6. 远程证据与清理

- 所有远程日志保留在 `ma-work:~/ownmesh-ci/logs/`（关键列表见 `logs/99-cleanup-verify.txt`，
  环境见 `logs/90-env.txt`）。
- 合成部署状态在 `~/ownmesh-ci/state/`；Headscale 测试配置在 `~/ownmesh-ci/headscale/`。
- 临时下载归档（`src/*`）、未使用的 Node v22.20.0 目录与 `/tmp/ownmesh-ci-hs-*` 已清理；
  本轮创建的 `ownmesh-ci-*` 临时容器全部删除，确认无残留；原有 2 个用户容器未被触碰；
  本轮拉取/构建的基础镜像与骨架镜像保留（未删除已有镜像/容器）。
- 本地仅新增本文件：`docs/reviews/linux-integration-report.md`。
