# Linux 集成验证报告 2（ma-work / ma-moushen）

> **后续 R13 更新：** 本报告为 2026-12-15 的历史运行记录，以下结果/边界（包括
> “真实 ACME/TSIG 未重跑”“Caddy 自定义镜像/ACME 未验证”等）保持当时语气。后续
> [R13 单机公网 ACME 证据](r13-public-acme-evidence.md) 记录单机公网 ACME DNS-01
> （RFC 2136）真实 Let's Encrypt 通配符证书、同机 Knot DNS 3.3.4/TSIG、公网 VPS
> 重启 fail-closed/persistent 与外部 HY2 public TLS；边界为 single-host、R9
> 未签名本地镜像经一次性回环 registry（非 signed release）、一次 production
> 签发/未测自动续期、DNS 同机（无 secondary NS）；split 公网 ACME、ACME 续期、
> DNS 冗余/独立故障域与 signed release 仍 open。

- 执行日期（远程时间）：2026-12-15 01:51–02:21 +08:00
- 执行人：`integration-linux-2`
- 目标：在 Linux 工位机 `ma-work` 上同步最新仓库快照到 `~/ownmesh-ci/repo2`，只读复验 lead 修复项 1–6；仅写远程日志 `~/ownmesh-ci/logs2/` 与本地本报告文件，未修改仓库其他文件。
- 上一轮报告：`docs/reviews/linux-integration-report.md`；远程基线日志：`~/ownmesh-ci/logs/`。

## 1. 结论摘要

本轮真实完成最新快照同步、Python/Go 测试、`serve --listener all` 真实启动、meshctl validate/render + Compose 校验、control-plane/egress 镜像真实构建与入口/运行探测、Caddy 预检与两次镜像构建尝试（均未完成，见 §5.3）。

已确认修复（有真实通过证据）：

1. **控制面 `serve --listener all`**：CLI 帮助列出 `all`；用临时配置在 Python 3.12 容器中真实启动，同一进程同时提供 UDS、`127.0.0.1:18002`（egress）、`127.0.0.1:18003`（ops），ops `/healthz`、`/readyz`、`/metrics` 均 200；构建出的 control-plane 镜像也用默认 entrypoint 在 read-only rootfs + `cap_drop: ALL` 下通过。
2. **控制面 flaky 测试**：完整 pytest 连续 2 次均 `113 passed`（0 failed）；line 254 目标测试单独重复 10 次 `10 passed / 0 failed`。line 254 已是 `set(...)` 断言。
3. **host-agent `.ownmesh-trash` 重命名**：Linux `go test ./... -count=1` exit 0；`--- PASS:` 行 **172 / FAIL 0 / SKIP 0**（上一轮 171 PASS / 1 FAIL）；`TestFileOpExec` PASS；`go vet ./...` exit 0。
4. **egress-agent 非 root chown**：Linux `go test ./... -count=1` exit 0；`--- PASS:` 行 **158 / FAIL 0 / SKIP 1**（`TestEgressProxyFakeChild`）；`tlsmgr` 的 `TestRenewMetricsSameKey`、`TestDueDetection` 均 PASS；`go vet ./...` exit 0。另用 host 构建的真实 `egress-ctl` 以 UID 1000、`egress_gid=0` 启动成功（`/healthz` 200、`/metrics` 无 token 401 / 带 token 200、SIGTERM exit 0）。
5. **meshctl `test_keys.py` 权限修复**：`tests/test_keys.py` 单独运行 `11 passed`；完整 pytest 中该文件无失败。`config validate --strict --no-compose` exit 0（3 warnings），`config render` exit 0（15 文件）；渲染的 Compose 中 Caddy 命令为 `run --config /etc/caddy/caddy.json`（无 `--adapter`）且 `cap_add: [NET_BIND_SERVICE]`，3 个渲染 Compose 及 single-host `--profile egress` `config -q` 均 exit 0。
6. **control-plane 镜像**：`docker build -f deploy/images/control-plane/Dockerfile -t ownmesh-ci/control-plane:test .` **成功**（280 MB，UID 10001，依赖可导入，`/app/app/app.py` 已拷贝）；容器最小合成配置真实启动 `serve --listener all` 成功。
7. **egress 镜像**：`docker build -f deploy/images/egress/Dockerfile -t ownmesh-ci/egress:test .` **成功**（149 MB，Go 1.24.5 多阶段构建，`/usr/local/libexec/ownmesh/{egress-ctl,egress-proxy}`，两个 entrypoint `--version` 均输出 1.0.0）。Hysteria 2 / GOST 二进制仍未 vendored。运行探测发现一个真实镜像权限缺陷（见 §5.2）。

未通过 / 新发现阻塞：

1. **meshctl 渲染的 egress 配置与真实 Go `egress-agent` 配置 schema 不兼容**：真实二进制读取 `verify2/state/render/egress/egress-ctl.toml` / `egress-proxy.toml` 直接以 `config: unknown keys ...` exit 1（§5.4）。即使 egress 镜像构建成功，Compose 挂载 meshctl 渲染配置也无法启动 egress 服务。
2. **meshctl pytest 不是 128 全通过**：`126 passed, 2 failed`。失败为 `test_dockerfiles_skeletons_and_no_latest_or_secrets`（仍断言旧 Dockerfile 的 `read-only` / `STUB` 字样，新 Dockerfile 已无）和 `test_checked_in_deploy_files_match_renderer`（checked-in Compose 与 renderer 漂移）。同时 **checked-in `deploy/compose/compose.single-host.yml` 与 `compose.split-control.yml` 因 Caddy 服务重复 `cap_add` 键被 Compose 解析失败**（§4）。
3. **egress 镜像 TLS 目录权限缺陷**：镜像内 `/var/lib/ownmesh/egress-tls/hy2`、`/metrics` 子目录仍是 root:root（Dockerfile 只 chown 顶层 `egress-tls`）；用 image-initialized named volume 时 ctl 以 UID 10003 启动报 `chmod .../egress-tls/hy2: operation not permitted`。预修正 volume owner 后 ctl 容器健康检查通过（§5.2）。
4. **Caddy 镜像未构建成功**：第一次 660s 超时（exit 124），第二次重试（`timeout 1500`，实际运行约 14.5 分钟）仍停在 `xcaddy` 的 `go get` 模块下载阶段，按 lead 收尾要求在 02:20:48 停止（exit 143）；未生成 `ownmesh-ci/caddy:test`。已单独确认上游 `caddy:2.10.2` 无 `--adapter json` 语法问题、去 adapter 后仅缺 `dns.providers.rfc2136`，`github.com/caddy-dns/rfc2136` 存在 `v1.0.0`，但自定义镜像内 DNS 模块编译未验证（§5.3）。
5. **发布 pin 仍未闭合**：`deploy/images.lock.example.toml` 仍为 `synthetic-example-unresolved`；Dockerfile 默认基础镜像是可变 tag（`python:3.12-slim-bookworm`、`golang:1.24.5-bookworm`、`caddy:2.10.2*`），依赖 `requirements.txt` 为范围约束（实际安装 fastapi 0.168.0、uvicorn 0.57.0、pydantic 2.14.4 等未锁定版本）；Hysteria 2/GOST 未 vendored；真实 `docker compose up` 未运行。
6. **文档漂移**：`deploy/images/egress/README.md` 仍写“stub / no Docker build was executed”，与当前 Dockerfile（已构建出可用 Go 二进制）不一致；按任务要求未修改文档。

## 2. 仓库快照与远程环境

### 2.1 本地快照与同步

| 项 | 值 |
|---|---|
| 本地仓库 | `D:\Project\ownmesh`（只读；仅新增本报告文件） |
| 快照时间（本地） | `2026-12-14T11:50:19.2698385-06:00` |
| 归档 | `D:\Project\.cache\ownmesh-ci-snapshot2.tar.gz`，8,889,856 bytes |
| 归档 SHA-256 | `ec2470105e9129647fdc9aebd4c6255c66b17d1e6c6070471d1d10d14aca55af` |
| 远程归档 | `/home/ma/ownmesh-ci/src/ownmesh-ci-snapshot2.tar.gz`（SHA-256 与本地一致） |
| 排除项 | `.git` `.venv` `.cache` `node_modules` `target` `build` `.gradle` `oh_modules` `screenshots` `dist` `__pycache__` `.pytest_cache` `.ruff_cache` `.mypy_cache` `*.pyc` |
| 远程解压 | `/home/ma/ownmesh-ci/repo2`，解压时间 `2026-12-15T01:51:03+08:00`，1,436 个文件 / 339 目录 / 30M |
| 校验 | 各排除目录在 repo2 中计数均为 0；`__pycache__`/`.pytest_cache`/`*.pyc` 均为 0；`VERSION=1.0.0` |
| 证据 | `logs2/00-snapshot.txt`；测试全程以 `:ro` 挂载 repo2，最终 `find repo2 -newermt '2026-12-15 01:51:05' -type f` 为空（未被测试写入） |

`repo2` 已包含 lead 所列修复标记（`logs2/00-snapshot.txt`）：`cli.py:171` `args.listener == "all"`、`test_hostpolicy.py:254` set 断言、`trusted.go:81` `OpenDirHost`、`trusted_rename_linux.go:56/61` 使用它、`tlsmgr.go:226` `egressGID = -1`、`test_keys.py:58/60` chmod 0600→0400、Caddy Dockerfile `DNS_MODULE_VERSION=v1.0.0` 与 `xcaddy`、`compose_render.py` `cap_add`。

### 2.2 远程环境（复用上一轮工具，未安装系统包、未用 sudo）

- 主机 `ma-moushen`，Ubuntu 22.04，内核 6.8.0-149-generic，x86_64；用户 `ma`（uid 1000，docker 组），仍无免密 sudo。
- Docker Client/Server 29.1.3；**无 buildx**，`docker build` 为 legacy builder（不支持 `--progress`，第一次带 `--progress=plain` 的调用报 `unknown flag: --progress` exit 125，属调用参数问题，去掉后重试成功）。
- Python：系统 3.10.12；继续使用 `python:3.12-slim`（容器内 Python 3.12.16）与已有只读 venv：`~/ownmesh-ci/venv-control`（fastapi 0.168.0、uvicorn 0.56.0、pytest 9.2.0 等）、`~/ownmesh-ci/venv-meshctl`。
- Go：`~/ownmesh-ci/go/go/bin/go`（go1.24.5 linux/amd64）；`GOPATH/GOCACHE/GOMODCACHE` 均在 `~/ownmesh-ci/`，`GOPROXY=https://goproxy.cn,https://mirrors.aliyun.com/goproxy/,direct`。
- Compose：用户态 `~/ownmesh-ci/bin/docker-compose` `v5.8.1`。
- 已有用户容器 2 个（`aspire-libero-ma-moushen`、`pi05-bread-prepare-dev-default-01`）全程未触碰；已有镜像未删除。

## 3. 测试结果

| 项目 | 运行时 / 命令要点 | 结果 | 证据 |
|---|---|---|---|
| 控制面 pytest run 1 | `python:3.12-slim` + `venv-control`，repo2 `:ro`，`pytest -q -o addopts= -p no:cacheprovider` | **113 passed, 2 warnings in 17.77s**，exit 0 | `logs2/10-python-control-run1.log` |
| 控制面 pytest run 2 | 同上 | **113 passed, 2 warnings in 18.17s**，exit 0 | `logs2/10-python-control-run2.log` |
| 控制面 flaky 目标测试 | `tests/test_hostpolicy.py -k test_host_policy_dual_sign_overlap_and_old_host_learns_new_keys` 重复 10 次 | **10 passed / 0 failed** | `logs2/12-python-control-flaky-check.log` |
| meshctl pytest | `python:3.12-slim` + `venv-meshctl`，`-w /repo/tools/meshctl` | **126 passed, 2 failed in 19.50s**，exit 1 | `logs2/11-python-meshctl-pytest.log` |
| meshctl `test_keys.py` | 仅该文件 | **11 passed in 1.72s**，exit 0 | `logs2/13-python-meshctl-test-keys.log` |
| Go host-agent | `go test ./... -count=1 -v` | exit 0；`--- PASS:` **172** / `--- FAIL:` 0 / `--- SKIP:` 0；`go vet` exit 0 | `logs2/21-go-host-agent-test.log`、`logs2/22-go-host-agent-vet.log`、`logs2/20-go-summary.txt` |
| Go egress-agent | `go test ./... -count=1 -v` | exit 0；`--- PASS:` **158** / `--- FAIL:` 0 / `--- SKIP:` 1（`TestEgressProxyFakeChild`）；`go vet` exit 0 | `logs2/21-go-egress-agent-test.log`、`logs2/22-go-egress-agent-vet.log`、`logs2/20-go-summary.txt` |
| CLI `serve --listener all` | 临时配置 + 临时 UDS + 高位端口 18002/18003 | 通过（见 §4） | `logs2/42-cli-serve-all.log` |
| meshctl validate/render | `config validate --strict --no-compose`；`config render` | 均 exit 0；validate 3 warnings；render 15 文件，lock `sha256:4f7d22c0...` | `logs2/40-meshctl-validate-render.log` |
| Compose 校验 | 渲染 3 份 + single-host `--profile egress`；checked-in 3 份 | 渲染全部 exit 0；checked-in split-egress exit 0，**single-host / split-control 解析失败** | `logs2/41-compose-check.log` |

说明：`--- PASS:` 计数包含缩进子测试行（与上一轮报告口径一致）。host-agent 包级 `ok` 8 个包全部通过；egress-agent 16 个包全部 `ok`。host-agent 单个失败测试 `TestFileOpExec` 现为 `--- PASS: TestFileOpExec (0.03s)`；egress 的 `TestRenewMetricsSameKey`、`TestDueDetection` 及 `internal/tlsmgr` 包均 PASS（`logs2/21-go-*-test.log`）。

### 3.1 meshctl 两个失败的真实原因（未修改仓库）

`logs2/11-python-meshctl-pytest.log`：

1. `tests/test_compose_deploy.py::test_dockerfiles_skeletons_and_no_latest_or_secrets`
   - `tests/test_compose_deploy.py:247` 断言 `assert "read-only" in cp or "read_only" in cp` 失败：新 `deploy/images/control-plane/Dockerfile` 已无这两个词。
   - 同一测试后续还断言 `assert "STUB" in egress`（Dockerfile），新 `deploy/images/egress/Dockerfile` 也已无 `STUB` 字样；测试未随 Dockerfile 更新（本地检索两个新 Dockerfile 均无 `read-only|read_only|STUB`）。
2. `tests/test_config_render.py::test_checked_in_deploy_files_match_renderer`
   - `deploy/compose/compose.single-host.yml drifted from meshctl.compose_render; regenerate`；diff 显示 checked-in Caddy 服务多出一段 `cap_add: [NET_BIND_SERVICE]`（与 §4 的重复键一致）。
   - 另注意 `tools/meshctl/meshctl/compose_render.py` 的 `_caddy_service()` 字典内仍有重复的 `"cap_add": ["NET_BIND_SERVICE"]` 字面键（约 175/193 行，Python 会静默取同一值，渲染结果只输出一个键），建议清理但非当前失败直接原因。

### 3.2 CLI `serve --listener all` 真实启动（§4）

见 §4 详细记录。

## 4. CLI / Compose / meshctl 渲染

### 4.1 `serve --listener all`

命令要点（`logs2/42-cli-serve-all.log`）：

- `python -m app.cli --help` 与 `serve --help` 均 exit 0；`serve --listener {uds,egress,ops,all}`。
- 从 `verify2/state/render/control.toml` 派生临时配置 `verify2/control-all.toml`：仅改
  `socket_path=/home/ma/ownmesh-ci/verify2/allrun/control/app.sock`、`egress_auth_bind=127.0.0.1:18002`、
  `ops_bind=127.0.0.1:18003`、`secrets.dir=/home/ma/ownmesh-ci/verify2/allrun/secrets`、
  `secrets.state_dir=.../allrun/auth-secrets`、`db.path=.../allrun/control.db`、`backup_dir=.../allrun/backups`。
- `python -m app.cli --config <cfg> db upgrade` → `{"ok": true, ..., "revision": "0001_initial"}`；`init --no-admin` → `{"ok": true, ...}`。
- `python -m app.cli --config <cfg> serve --listener all`（`--network host`，容器 `python:3.12-slim`，UID 1000）真实启动：
  - docker logs：三个 `Uvicorn running on unix socket ...app.sock` / `http://127.0.0.1:18002` / `http://127.0.0.1:18003`；
  - `GET http://127.0.0.1:18003/healthz` → **200** `{"service":"ownmesh-control","status":"ok","version":"1.0.0"}`；
  - `GET /readyz` → **200**（`schema_version=0001_initial`, `dependencies.database=ok`, `signing=ok`, `egress={"phase":"pending"}`）；
  - `GET /metrics` → **200**；ops 上 `/internal/v1/egress/auth` GET → 404（方法不匹配为 405 on egress）；
  - egress 监听 `GET /healthz` → **404**，`GET /internal/v1/egress/auth` → **405**（路由存在但仅 POST）；UDS 上 `/healthz` → **404**（监听隔离生效）；`ss -ltn` 仅 `127.0.0.1:18002`、`127.0.0.1:18003`；
  - `docker stop -t 10` 后日志显示三路 `Shutting down` / `Finished server process [1]`，监听全部释放。
- 该 `all` 路径也在构建出的 control-plane 镜像中验证通过（§5.1）。未在 Windows 测试（按任务说明）。

### 4.2 meshctl validate / render

`logs2/40-meshctl-validate-render.log`：

- 合成配置：复制 `repo2/deploy/deployment.example.toml` 到 `verify2/deployment.toml`，仅将 `/srv/ownmesh` 替换为 `/home/ma/ownmesh-ci/verify2/state`。
- `config validate --strict --no-compose --config verify2/deployment.toml` → exit 0，`valid with 3 warning(s)`（`CFG092` synthetic image lock；`CFG091` 默认 HTTP/EGRESS GID 21001/21002）。
- `config render --config verify2/deployment.toml --out-dir verify2/state/render` → exit 0，15 个文件，lock `sha256:4f7d22c02fee8a67a91d89a5b4fc38a6ad410ed88053e188cd1047de4541fc8c`。

### 4.3 Compose 渲染与 checked-in 漂移

`logs2/41-compose-check.log`：

- 渲染输出（`verify2/state/render/compose/*.yml`）：`grep -n adapter` 无命中；Caddy 服务命令为 `["run","--config","/etc/caddy/caddy.json"]`，`cap_add: ["NET_BIND_SERVICE"]`、`cap_drop: ["ALL"]`；解析后的 JSON 显示：
  - control-plane：`cap_add=None`，`cap_drop=['ALL']`，user `10001:10001`；
  - caddy：`command=['run','--config','/etc/caddy/caddy.json']`，`cap_add=['NET_BIND_SERVICE']`，user `20001:20001`；
  - headscale：`cap_add=['NET_BIND_SERVICE']`；overlay-client：`cap_add=['NET_ADMIN']`；egress-ctl：`cap_add=None`；egress-proxy：`cap_add=['NET_BIND_SERVICE']`。
  - `compose.single-host.yml`、`compose.split-control.yml`、`compose.split-egress.yml` 及 single-host `--profile egress` `docker-compose --env-file verify2/state/render/.env -f ... config -q` 全部 exit 0。
- 源码层 `grep -rn adapter deploy/compose deploy/images/caddy/Dockerfile tools/meshctl/meshctl/compose_render.py` 无命中。
- **checked-in Compose 真实失败**：
  - `deploy/compose/compose.single-host.yml` 与 `compose.split-control.yml` 的 `caddy` 服务在第 138 行与第 158 行各有一段 `cap_add: - NET_BIND_SERVICE`（重复 YAML 键）。
  - `docker-compose --env-file deploy/env.example -f ... config -q` 报：
    `failed to parse .../compose.single-host.yml: yaml: construct errors: line 13: line 158: mapping key "cap_add" already defined at line 138`（exit 1）；
    `compose.split-control.yml` 同样报错；`compose.split-egress.yml`（无 caddy 服务）exit 0。
  - 这与 meshctl 测试失败 `test_checked_in_deploy_files_match_renderer` 同源；需要重新生成/同步 checked-in Compose 并去掉 renderer 中重复字面键。

## 5. Docker 构建与运行探测

### 5.1 control-plane 镜像（成功）

`logs2/30-docker-build-control.log`：

- 命令：`docker build -f deploy/images/control-plane/Dockerfile -t ownmesh-ci/control-plane:test .`（上下文 `repo2`；legacy builder，第一次带 `--progress=plain` 报 unknown flag 后去掉重试）。
- 基础镜像：`python:3.12-slim-bookworm` 从 Docker Hub 拉取成功（188MB，digest `sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64`）；`pip install -r requirements.txt` 从 PyPI 安装成功（耗时较长，约 01:51:48 开始到 02:00:5x，约 9 分钟）；COPY app + bin 脚本。
- 结果：`build_exit=0`；`ownmesh-ci/control-plane:test` id `1624a266c968`，**280 MB**；`user=10001:10001`，`entrypoint=["/usr/local/bin/ownmesh-control-plane"]`，`cmd=["--config","/etc/ownmesh/control.toml"]`，`exposed={"8003/tcp":{}}`。
- 镜像内探测：`id` → `uid=10001(ownmesh)`；`/app/app/app.py` 存在；`python -c "import fastapi,uvicorn,pydantic,sqlalchemy,alembic,argon2,cryptography,httpx"` 输出 `deps_ok`；`python -m app.cli --help` 正常。
- 运行验证（`logs2/46-control-image-runtime.log`）：合成配置仅改端口为 `127.0.0.1:18012/18013`、把 secrets dir 指向 `/var/lib/ownmesh/secrets`，并挂载临时 data/run/etc；使用镜像默认 entrypoint/CMD，加 `--network host --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true`：
  - `docker run ... --entrypoint /usr/local/bin/ownmesh-migrate ... --config ...` → exit 0，revision `0001_initial`；
  - `init --no-admin`（经镜像内 `python -m app.cli`，UID 10001）→ exit 0；
  - 默认 entrypoint 启动（`docker top` 显示 UID 10001，命令 `python -m app.cli --config /etc/ownmesh/control.toml serve --listener all`）；
  - ops 18013 `/healthz` 200、`/readyz` 200、`/metrics` 200、egress 路由 404；egress 18012 `/healthz` 404、`/internal/v1/egress/auth` GET 405；UDS `/healthz` 404；`ss` 仅监听 18012/18013；`docker stop -t 10` 正常，容器自动清理，无残留容器/监听。

### 5.2 egress 镜像（构建成功；运行发现 TLS 子目录 owner 缺陷，修正 volume owner 后 ctl 运行通过）

`logs2/31-docker-build-egress.log`、`47`–`51` 日志：

- 命令：`docker build -f deploy/images/egress/Dockerfile -t ownmesh-ci/egress:test .`。
- 基础镜像：`golang:1.24.5-bookworm` 拉取成功（`debian:bookworm-slim` 已在缓存）；`go mod download` 与 `CGO_ENABLED=0 go build` 成功（01:52:44 开始，02:01:06 完成）。
- 结果：`build_exit=0`；`ownmesh-ci/egress:test` id `958f469635d2`，**149 MB**；`user=10003:10003`，entrypoint `["/usr/local/bin/ownmesh-egress-ctl"]`，CMD `["--config","/etc/ownmesh/egress/egress-ctl.toml"]`。
- 镜像内：`id` → `uid=10003(egress-ctl)`；`/usr/local/libexec/ownmesh/egress-ctl`（13,164,728 bytes）、`egress-proxy`（12,312,760 bytes）；经 wrapper entrypoint `ownmesh-egress-ctl -version` → `egress-ctl 1.0.0`，`ownmesh-egress-proxy -version` → `egress-proxy 1.0.0`；proxy wrapper 入口 `--version` 也输出 `egress-proxy 1.0.0`。
- 说明：Dockerfile 未包含 Hysteria 2/GOST 二进制，proxy 真实数据面未验证（仍为既有阻塞）；`egress-ctl` 内部依赖控制的 auth/registration 在本次合成配置中因没有控制面监听而周期性 warn，但进程/HTTPS metrics 正常。
- **真实镜像权限缺陷（`logs2/50-egress-image-probe2.log`）**：
  - 使用由镜像初始化的临时 named volumes（`/run/ownmesh/egress`、`/var/lib/ownmesh/egress-tls`、`/var/lib/ownmesh/egress-state`）并按镜像默认 entrypoint 启动 ctl 时立即失败：
    `{"error":"ctlapp: tls init: fsutil: chmod dir /var/lib/ownmesh/egress-tls/hy2: chmod /var/lib/ownmesh/egress-tls/hy2: operation not permitted", ...}`，容器退出。
  - 根因：Dockerfile 的 `RUN ... mkdir -p ... /var/lib/ownmesh/egress-tls/hy2 /var/lib/ownmesh/egress-tls/metrics ...` 只 `chown 10003:10004 /var/lib/ownmesh/egress-tls`，两个子目录仍是 `root:root`；fresh named volume 继承该所有者，UID 10003 无法 chmod/写入。Compose 生产路径虽使用 host-prep 创建的 bind 目录，但镜像自身目录所有权仍应修正（`chown -R` 或显式 chown `hy2` 10003:10004、`metrics` 10003:10003）。
  - 另外，`logs2/48-egress-image-probe.log` 记录了一次直接用 ma-owned（uid 1000）bind dir 运行的失败 `chmod .../state: operation not permitted`，这是合成 bind mount 所有者与 UID 10003 不一致的测试设置伪影，不是镜像缺陷。
- 修正 volume owner 后验证（`logs2/51-egress-image-runtime-fixed-owner.log`）：用一次性 `--user 0` 容器仅对本次 named volumes 执行 `chown -R 10003:10003`，再以镜像默认 entrypoint/CMD、`--network host --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true` 启动：
  - `docker top`：UID 10003，`/usr/local/libexec/ownmesh/egress-ctl --config /etc/ownmesh/egress/egress-ctl.toml`；
  - 临时配置 `metrics_bind=127.0.0.1`、`metrics_port=19101`、`allow_loopback_metrics_for_tests=true`、`egress_gid=0`、overlay `100.64.0.5`；
  - `https://127.0.0.1:19101/healthz` → **200** `{"service":"egress-ctl","status":"ok","version":"1.0.0"}`；`/metrics` 无 token **401**、带 metrics token **200**（含 `ownmesh_` 指标）；监听仅 `127.0.0.1:19101`；`docker stop` 后容器与临时 volumes 清理，无残留（日志 `logs2/47`、`logs2/49` 为权属修正前的失败记录）。

### 5.3 Caddy 预检与镜像构建尝试（未完成）

`logs2/32-caddy-preflight.log`、`logs2/33-docker-build-caddy.log`、`logs2/33b-docker-build-caddy-retry.log`：

- 预检（真实运行缓存镜像）：
  - `docker run --rm --entrypoint caddy caddy:2.10.2 version` → `v2.10.2 h1:g/gTYjGMD0dec+UgMw8SnfmJ3I9+M2TdvoRL/Ovu6U8=`；
  - `caddy:2.10.2-builder` 内 `go version` → `go1.26.0`，`xcaddy version` → `v0.4.5`；
  - `proxy.golang.org` 上 `github.com/caddy-dns/rfc2136` 版本列表包含 `v0.1.0, v0.1.1, v0.1.2, v0.2.0, v1.0.0`（Dockerfile 默认 `v1.0.0` 存在）；
  - 用 `caddy:2.10.2` 校验 `verify2/state/render/caddy/caddy.json`：
    - 不带 adapter：加载 JSON 后报 `loading module 'rfc2136': unknown module: dns.providers.rfc2136`（exit 1）——上游镜像无 DNS 模块，但不再有 adapter 错误；
    - 带 `--adapter json`：`Error: unrecognized config adapter: json`（exit 1）——确认 Dockerfile/Compose 去除 `--adapter json` 是必要且正确的。
- 镜像构建尝试 1：`timeout 660 docker build -f deploy/images/caddy/Dockerfile -t ownmesh-ci/caddy:test .`（约 01:55:15 开始）在 `xcaddy build v2.10.2 --with github.com/caddy-dns/rfc2136@v1.0.0` 的 `go get` 模块下载阶段持续约 11 分钟未完成，触发 **exit 124（超时）**，未进入编译，未生成镜像。
- 重试（`timeout 1500`，约 02:06:20 开始）：`go get` 已成功解析并加入 `github.com/caddy-dns/rfc2136 v1.0.0` / `github.com/libdns/rfc2136 v1.0.0`，但仍在下载大量 Caddy/otel/smallstep 依赖；到 02:20:48 仍未完成（未进入编译阶段），按 lead 收尾指示终止本次构建（**exit 143**），并确认仅本次 build 进程与 legacy builder 中间容器被清理；`ownmesh-ci/caddy:test` 镜像不存在。
- 因此：**Caddy 自定义镜像（含 rfc2136 编译）构建尚未验证**；已验证的是上游 caddy 二进制的 JSON 配置无 adapter 行为、去除 adapter 的必要性、rfc2136 v1.0.0 版本可取。Compose 渲染/checked-in 模板中 Caddy 已无 adapter 且 `cap_add: [NET_BIND_SERVICE]`（§4.3）。

### 5.4 egress 渲染配置与真实 Go 二进制 schema 不兼容（真实阻塞）

`logs2/44-egress-binary-config.log`：

- host 构建的 `egress-ctl`（`go build ./cmd/egress-ctl`，1.0.0）读取 meshctl 渲染的 `verify2/state/render/egress/egress-ctl.toml`（`--print-firewall-plan nft`）：

  ```text
  exit=1
  egress-ctl: config: unknown keys in verify2/state/render/egress/egress-ctl.toml: service, service.name, service.uid, service.gid, service.supplementary_groups, service.rootfs, runtime, runtime.dir, runtime.dir_mode, runtime.dir_owner, runtime.auth_socket, runtime.gost_auth_socket, runtime.proxy_stats_socket, runtime.proxy_stats_optional, runtime.socket_mode, runtime.accepted_proxy_peer_uid, runtime.proxy_control_socket, runtime.proxy_control_peer_uid, runtime.stats_secret_file, auth, auth.control_url, auth.service_token_file, auth.metrics_token_file, auth.timeout_s, auth.fail_closed, auth.cache_positive_authorizations, stats.hy2_stats_url, stats.gost_stats_url, stats.secret_file, metrics, ... registration, traffic, outbound_allowlist ...
  ```

- `egress-proxy` 读取渲染的 `egress-proxy.toml`：同样 `config: unknown keys ... firewall_plan, service, hy2, socks5, control_socket, policy, traffic ...`，exit 1。
- Go 侧真实 schema（`services/egress-agent/internal/config/config.go` / `proxy.go`）使用 `[identity]`、`[paths]`、`[secrets]`、`[control]`、`[egress]`、`[tls]`、`[stats]`、`[debug]`（proxy 另有 `[binaries]`、`[listeners]`、`[reload]`），而 meshctl 渲染的是 `[service]`/`[runtime]`/`[auth]`/`[stats]`/`[metrics]`/`[tls_dir]`/`[registration]`/`[traffic]`/`[outbound_allowlist]` 等，且渲染文件中含 `${OWNMESH_ADOPTED_OVERLAY_ADDRESS}` 占位符；两者不能直接互操作。`services/egress-agent/deploy/{egress-ctl,egress-proxy}.example.toml` 反而使用 Go 侧 schema（注释声称由 meshctl 渲染，与实际不符）。
- 对照验证（`logs2/45-egress-ctl-runtime.log`）：host 构建的 `egress-ctl` 使用 Go 原生 example 配置（仅将路径改到 `verify2/egress-run`、token 文件、`egress_gid=0`、`overlay_ipv4=100.64.0.5`、`metrics_bind=127.0.0.1` + `allow_loopback_metrics_for_tests=true`、`metrics_port=19100`）以 UID 1000 启动成功：
  - `/healthz` 200；`/metrics` 无 token 401、带 token 200；`/traffic` 503（暂无采样，符合预期）；监听仅 `127.0.0.1:19100`；TLS 文件生成成功（`hy2/key.pem` 0440、`metrics/key.pem` 0400、`state.json` 0600），验证 `tlsmgr.DefaultPaths` 对 `egress_gid=0` 归一为 -1 的非 root 修复在真实运行中有效；SIGTERM 后 exit 0。
- 结论：egress 镜像 Go 二进制与 entrypoint 本身工作，但 **meshctl 渲染出的 egress 配置文件必须与 Go schema 对齐（或 renderer/loader 双方统一），否则真实 Compose 栈的 egress-ctl/egress-proxy 在 `--config` 加载阶段即失败**。

## 6. 阻塞项与后续

### 阻塞项（按发布影响）

1. **meshctl egress 配置 schema 与 Go egress-agent 不兼容**（§5.4）：需统一 renderer 输出与 `LoadCtlConfig`/`LoadProxyConfig` 的 strict schema（字段名/分组/镜像内路径与 token 文件名；`${OWNMESH_ADOPTED_OVERLAY_ADDRESS}` 占位符处理），并补集成测试（用真实二进制加载 meshctl 渲染配置）。
2. **checked-in compose 重复 `cap_add` 键**：`deploy/compose/compose.single-host.yml`、`compose.split-control.yml` Caddy 服务第 138/158 行重复，Compose 解析失败；`meshctl` 两个测试因 checked-in 漂移和旧 Dockerfile 断言失败（126 passed / 2 failed）。需重新生成 checked-in Compose、清理 `compose_render.py` 重复 dict key、更新 `test_dockerfiles_skeletons_and_no_latest_or_secrets` 对 `read-only` / `STUB` 的旧断言。
3. **egress 镜像 TLS 子目录所有者**（§5.2）：`/var/lib/ownmesh/egress-tls/{hy2,metrics}` 在 Dockerfile 中未被 chown，镜像初始化 volume 时 ctl 以 10003 启动失败；应修正 Dockerfile 所有者/模式并重跑容器启动测试。
4. **Caddy 自定义镜像未构建成功**（§5.3）：xcaddy 下载模块耗时超时/被收尾中止；rfc2136 模块是否能与 Caddy v2.10.2 成功编译进镜像仍待验证。后续建议在有 Go 模块缓存/更快网络或可配置 `GOPROXY`/预取模块的构建环境完成，并固定 rfc2136 版本与基础镜像 digest。上游 Caddy 二进制本身无 `--adapter json` 的问题已由本轮/上轮确认，命令已修正。
5. **Hysteria 2 / GOST 未 vendored**：egress proxy 真实数据面（UDP 443、SOCKS5/relay）未验证；`deploy/images/egress/README.md` 仍称 stub 且“未执行 Docker 构建”，需更新（本轮按要求未改文档）。
6. **发布 pin 未闭合**：image lock 仍为 synthetic；Dockerfile 默认 tag 可解析但非不可变 digest；`requirements.txt` 未锁定（控制面镜像 pip 实际安装最新兼容版本，构建不可复现）；真实 `docker compose up`、host-prep/防火墙、真实 Tailscale/Headscale compose 栈仍未验证。
7. **Headscale / 其他**：本轮未重复 Headscale 容器验证，沿用上一轮结论（`headscale/headscale:0.27.0` 真实容器 `/health` 200、无认证 API 401、带 API key 200；但 compose `.env` 中 Headscale 仍引用 synthetic digest，且 0.27.0 serve 需要非空 DERP map）。上一轮其他范围（真实 ACME/TSIG、overlay-client、Rust、Node/Web 本轮未重跑）沿用上轮记录。

### 建议下一步

1. 先修复 §5.4 的 egress 配置 schema 对齐和 §4.3 的 checked-in Compose/测试更新，再在干净 Docker Linux 主机上跑真实 Compose 冒烟（高位端口/隔离网络）。
2. 修复 egress Dockerfile TLS 子目录所有权，vendored Hysteria/GOST 并做真实 egress-proxy 转发测试。
3. 用可用 Go 模块代理/缓存完成 Caddy 镜像构建并验证 `caddy list-modules` 含 `dns.providers.rfc2136`、`caddy validate` 对渲染 `caddy.json` 通过。
4. 生成真实镜像 digest 与 release manifest，替换 synthetic image lock / Dockerfile tag，加入 CI 可复现构建与 `docker compose config -q` 门禁；更新过期文档/测试。

## 7. 远程证据与清理

- 远程日志全部在 `ma-work:~/ownmesh-ci/logs2/`（30 个文件，约 196K，无 CR 重名文件）：
  - 快照：`00-snapshot.txt`
  - Python：`10-python-tests-summary.txt`、`10-python-control-run{1,2}.log`、`11-python-meshctl-pytest.log`、`12-python-control-flaky-check.log`、`13-python-meshctl-test-keys.log`
  - Go：`20-go-summary.txt`、`21-go-{host,egress}-agent-test.log`、`22-go-{host,egress}-agent-vet.log`、`23-go-egress-build.log`
  - 控制面/CLI：`42-cli-serve-all.log`、`43-cli-serve-all-runtime.log`
  - meshctl/Compose：`40-meshctl-validate-render.log`、`41-compose-check.log`
  - 镜像：`30-docker-build-control.log`、`31-docker-build-egress.log`、`32-caddy-preflight.log`、`33-docker-build-caddy.log`、`33b-docker-build-caddy-retry.log`、`44-egress-binary-config.log`、`45-egress-ctl-runtime.log`、`46-control-image-runtime.log`、`47`–`51`（egress 镜像运行探测与权属修正前后）
  - 清理：`90-cleanup-status.txt`
- 快照归档：本地 `D:\Project\.cache\ownmesh-ci-snapshot2.tar.gz` 与远程 `~/ownmesh-ci/src/ownmesh-ci-snapshot2.tar.gz` 保留作证据；远程合成渲染产物保留在 `~/ownmesh-ci/verify2/`（`deployment.toml`、`state/render/`、`resolved-single-host-egress.json`，无 secrets）。
- 清理结果（`logs2/90-cleanup-status.txt` 最终块，2026-12-15T02:20:57+08:00）：
  - 无 `ownmesh-ci2-*` 容器、无 `ownmesh-ci2-*` volume；测试临时容器已全部删除/自动清理；
  - 无残留监听 `18002/18003/18012/18013/19100/19101`；无本次 caddy build 进程或中间容器；
  - 原有 2 个用户容器保持原状：`pi05-bread-prepare-dev-default-01`（Exited），`aspire-libero-ma-moushen`（Exited）；
  - 临时目录 `verify2/{allrun,ctr,ectr,egress-run,bin}` 与 `/tmp/egress-ctl-plan.*` 已清理；
  - 新增镜像保留：`ownmesh-ci/control-plane:test`（280MB）、`ownmesh-ci/egress:test`（149MB）；`ownmesh-ci/caddy:test` 未生成；未删除任何既有镜像/容器；未安装系统包、未使用 sudo、未修改 Docker daemon 配置；repo2 测试后无新增/修改文件。
- 本地仅新增本报告文件 `docs/reviews/linux-integration-report-2.md`，未修改仓库其他文件。
