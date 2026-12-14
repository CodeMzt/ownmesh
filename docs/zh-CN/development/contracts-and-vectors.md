# Contracts 与向量

[English](../../development/contracts-and-vectors.md) · 简体中文

`contracts/` 是控制面、客户端、主机代理、`meshctl`、测试与 CI 共享的线格式、schema、令牌与术语
的实现侧事实来源。设计归属与不变量位于 `docs/design/` 与 ADR-0011。请先读
[contracts/README.md](../../../contracts/README.md)。

## 布局

| 路径 | 内容 |
|---|---|
| `contracts/version.json` | 产品/API/协议/schema 版本、设计令牌版本、上游固定版本、工具链。`version` 与仓库 `VERSION`（`1.0.0`）一致，撰写时 `status` 为 `m0-contracts` |
| `contracts/bootstrap/` | 引导 bundle JSON Schema、locator 解析 schema 与语法（`locator.md`）、合成示例（`enroll-workstation`、`reauth-proxy-only`） |
| `contracts/protocol/` | `limits.json`、`errors.json`（API 错误码、每码唯一 HTTP 状态、客户端码）、`actions.json`（Fresh 与 Write 操作类别）、`state-machines.md`、`transfer-framing.md`、`transfer-journal.schema.json`，以及 `protocol/vectors/` 下冻结的 Ed25519 向量 |
| `contracts/config/` | `deployment.schema.json`、`control.schema.json`、`guard-policy.schema.json` 及示例与渲染/校验规则；运行时配置文档 |
| `contracts/design/` | `tokens.json`（明/暗颜色、排版、间距、圆角、阴影、玻璃、动效、断点、平台映射） |
| `contracts/i18n/` | `glossary.json`（设计 05 §4）、`en.json` / `zh-CN.json` 目录、复数与占位符一致性规则 |
| `contracts/api/` | 预留给 FastAPI 导出的 `openapi.json` 与生成的客户端契约；**仍是文档化占位**——FastAPI 应用已存在，但 OpenAPI 导出尚未落地 |

## 共享规则

- **规范 JSON（`rfc8785-style-v1`）：** UTF-8、对象键按 Unicode 码点排序、无不必要空白、最小转义、
  仅整数（拒绝浮点）且在 `±(2^53−1)` 内。传输日志 schema（int64 `source_mtime_ns`）是文档化的
  例外，只用于未签名本地记录与传输控制帧。
- **签名前缀：** 清单（`OwnMesh inventory v1\n`）、目标证书
  （`OwnMesh target-certificate v1\n`）、主机策略（`OwnMesh host policy v1\n`）与桌面密码票据
  （`OwnMesh desktop password v1\n`）使用 `ASCII(prefix) || canonical_json(payload)` 上的
  Ed25519 签名。引导 bundle 对 `canonical_json(bundle without signature)` 签名且**无前缀**；指纹为
  `SHA-256(UTF8("OwnMesh bootstrap v1\n") || canonical_json(包含 signature 的完整已签名 bundle))`。
  签名列表只是见证列表，绝不扩展信任。
- **信封：** `{payload, signatures:[{kid, signature}]}`，严格字段、拒绝重复 kid、无填充规范
  base64url；票据使用 `{ticket:{payload, signatures}, expires_at}`。
- **版本管理：** 破坏性线格式/schema 变更要提升相应版本并更新向量；仅当所属设计章节允许时才可添加
  可选字段。
- **仅测试材料：** `tools/vectors/build_vectors.py` 与
  `contracts/protocol/vectors/test-keys.json` 中的固定公开种子**不是密钥**，绝不能在部署或期望
  真实信任的夹具中出现。实例密钥按主机生成。

## 工具与命令

用 Python 3.12 创建仓库根虚拟环境并安装固定依赖（`cryptography==46.0.3`、`jsonschema==4.25.1`、
`PyYAML==6.0.3`）：

```sh
python -m venv .venv
# Windows: .venv\Scripts\python.exe -m pip install -r tools\requirements.txt
# Linux/macOS: .venv/bin/python -m pip install -r tools\requirements.txt
```

然后在仓库根运行：

```sh
# 1. 向量新鲜度（漂移即失败；在内存中重新生成）
python tools/vectors/build_vectors.py --check

# 2. 校验所有契约、示例、schema、向量、i18n 一致性、设计令牌与配置语义
python tools/check_contracts.py

# 3. 仓库卫生：旧品牌、个人路径、密钥标记、围栏/表格/链接、YAML
python tools/check_repo.py
```

三条命令都只在成功时退出码 0，并打印一行摘要。Windows 用 `.venv\Scripts\python.exe`，Linux/
macOS 用 `.venv/bin/python`。本次文档更新期间 `build_vectors.py --check` 报告
`vectors up to date (8 files)`，`check_contracts.py` 报告 `check_contracts: OK (5922 checks)`；
`check_repo.py` 未在当前工作树上运行完成（它扫描整棵树，含本地缓存），由 CI 运行。

### 重新生成向量与示例

```sh
python tools/vectors/build_vectors.py --write
python tools/check_contracts.py
```

`--write` 会确定性地重写 8 个文件：

- `contracts/protocol/vectors/{test-keys,target-certificate,inventory,host-policy,desktop-password,bootstrap}.json`
- `contracts/bootstrap/examples/{enroll-workstation,reauth-proxy-only}.json`

Ed25519 签名是确定性的，因此重复运行产生完全相同的字节、签名、`content_digest` 值与指纹。
`--check` 在内存中重新生成，任何差异都会失败。**绝不手工编辑生成的向量或示例。** 生成器变化时
评审者必须检查差异，并在同一 PR 中更新同步的消费方。

### `check_contracts.py` 校验的内容

- 每个 JSON 文件在拒绝重复键的前提下解析；每个 JSON Schema 可加载为 draft 2020-12；必需文件存在。
- 版本台账与 `VERSION`（`1.0.0`）、API `v1`、协议版本、特性前缀、设计令牌版本、上游固定版本
  （无 `latest`）及工具链一致。
- 引导示例符合 schema 与语义（已签名 ≤ 8192 字节、locator ≤ 512 字节、源互异且规范、token 绑定、
  有效期 ≤ 900 秒、签名者状态、签名、指纹、DNS 规则）；schema 正反例；严格 locator 解析器覆盖 3 个
  有效与 22 个无效向量。
- 配置示例符合 schema 与语义规则（CIDR 包含、对齐、规范文本、主机名、时区、TTL 关系、绑定分离、
  出口/TLS 约束、已移除键）以及 deployment → control 渲染映射；guard-policy schema/示例含 UID/套接字
  所有权矩阵。
- i18n 术语表结构/必需概念、目录命名空间、非空值、复数规则、逻辑键与占位符一致、禁用词缺失、必需
  覆盖键。
- 协议常量、操作/认证类别、唯一维护错误码（`maintenance_in_progress`；`maintenance_freeze` 绝不是
  API 错误码）、传输日志 schema 样例。
- 所有向量签名、摘要、指纹、信任裁决与转换（清单追赶/重叠/墓碑/见证情形、主机策略与票据规则、
  引导 bundle、locator）；令牌设计值；发布密钥元数据（M0 时 `keys` 为空、无私钥材料）。

`check_repo.py` 做文本卫生（旧品牌、个人绝对路径、密钥标记，评审历史除外）、二进制/资源限制、
Markdown 围栏平衡、表格一致性、M0 编写的 Markdown 相对链接检查、YAML 解析、生成向量新鲜度与必需
文件检查。请保持 Markdown 表格列数一致、围栏平衡、链接有效，文件为 UTF-8/LF。

## 变更 contracts 或向量

1. 引用适用的设计条款或新增/更新 ADR；影响协议的变更需要协议所有者规则下的评审
   （[contracts/README.md](../../../contracts/README.md)）。
2. 更新 schema/常量；当已签名字节或裁决变化时，用 `build_vectors.py --write` 更新向量。
3. 尽量在同一 PR 更新所有消费方：Python 控制面与 `meshctl`、Rust 桌面 crate、Go 主机代理/出口/
   remote-go、Kotlin Android、ArkTS HarmonyOS 以及 TypeScript Web。各组件 README 列出了其测试读取
   的向量文件（`apps/desktop/README.md`、`packages/remote-go/README.md`、
   `services/host-agent/README.md`、`services/control-plane/README.md`）。
4. 运行 `build_vectors.py --check`、`check_contracts.py`、`check_repo.py` 与受影响的组件套件，并记录
   结果。
5. 组件工作流不得未经 WS0/协议所有者评审修改 `contracts/`；生成的产物（OpenAPI、客户端桩、令牌
   输出、i18n 清单）必须由脚本生成，绝不手工编辑。

## 当前缺口

- `contracts/api/openapi.json` 仍是占位；从 FastAPI 应用导出 OpenAPI 快照与生成 TypeScript 类型待
  完成。
- 最新向量用例的跨语言精确字节运行器尚未全部接入 CI；Go、Rust、Kotlin、ArkTS 与 TS 消费方在各自
  测试套件中读取向量，但 CI 工作流目前只运行 Python contract 检查。
- `contracts/version.json` 保持 `status: "m0-contracts"`；首个已签名发布清单出现时发布工具需要
  更新它。
