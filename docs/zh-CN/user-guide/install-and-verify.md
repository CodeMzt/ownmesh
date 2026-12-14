# 安装与验证

[English](../../user-guide/install-and-verify.md) · 简体中文

OwnMesh 是自托管的：没有中心化的 OwnMesh 账户、应用商店条目或下载服务器。你使用的是自己（或
你信任的运维者）托管的实例，首次连接信息由该实例以引导 bundle 的形式交给你（见
[首次使用](first-run.md)）。

## 发布状态（截至本次文档更新）

- **尚无发布产物。** `VERSION` 保存的是 `1.0.0` 设计基线，`CHANGELOG.md` 中 `1.0.0` 仍为
  TBD，发布密钥登记表 [`security/release-keys.json`](../../../security/release-keys.json)
  尚无任何密钥。公开发布密钥（`security/release-key.pub`）尚未公布
  （[security/README.md](../../../security/README.md)）。
- **这里有意不提供下载链接。** 目前没有签名的安装包、APK、HAP、容器镜像或 `meshctl` 发布件。
  首个候选版本出现时，其产物、校验和、签名与发布说明会一同发布并固定在发布清单中。
- **从源码构建属于开发者路径，不是受支持的终端用户安装方式。** Web 控制台源码可用 Vite
  构建，但桌面应用（Tauri 2 外壳源码已存在，但尚未打包或验证）、Android 原生引擎与 HarmonyOS HAP
  尚未打包；今天究竟能构建什么、不能构建什么，见[构建](../development/building.md)。除非本地构建
  产物带有经过验证的平台签名，否则一律视为**未签名版本**。

## 未签名版本

OwnMesh 发布策略（[ADR-0010](../adr/0010-release-signing-custody.md)、
[设计 10 §5.1](../design/10-deployment-and-operations.md)）将构建与签名分离：

- CI 构建作业产出未签名产物及其哈希、SBOM 与溯源信息；离线签名环境负责签署发布清单与平台包。
- 官方构建是已签名构建。未签名构建仅在发布说明、产物名称或元数据以及应用"关于/版本信息"中
  明确标注 **unsigned / 未签名版本** 时才被允许。
- 客户端"关于/版本信息"会在适用时显示"未签名版本"。如果某个构建没有说明其签名状态，或声称是
  官方构建却拿不出可验证的清单签名与平台签名，请按未签名版本对待，不要用它登录或导入已有注册。

## 将来如何验证发布件

验证流程见 [security/README.md](../../../security/README.md) 与
[设计 10 §2.4](../design/10-deployment-and-operations.md)。这里列出它是为了让你能辨认真正的
验证步骤；由于发布密钥与产物尚未公布，今天无法实际执行。

1. **从发布页面获取。** 一次发布包含 `meshctl.pyz`、`SHA256SUMS`、`SHA256SUMS.sig`、
   `release-key.pub`、已签名发布清单以及各平台包。
2. **通过独立渠道核对发布密钥指纹。** 计算 `sha256sum release-key.pub`，与项目站点或发布公告
   中公布的指纹比对，而不是与同一下载包里的副本比对。
3. **运行任何内容前先验证校验和签名。** 使用 `minisign`：
   `minisign -Vm SHA256SUMS -p release-key.pub`；使用 PEM 形式的 Ed25519 密钥与 OpenSSL：
   `openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig`。
4. **验证产物哈希。** `sha256sum -c --ignore-missing SHA256SUMS`。
5. **验证发布清单与镜像摘要。** 清单用摘要固定每个镜像并列出哈希；`meshctl upgrade`（规划中，
   当前 CLI 骨架尚未实现）会在应用前验证清单签名与产物哈希。
6. **验证平台包签名（若存在）**（Windows Authenticode、APK 签名、HAP 签名）。平台签名与发布标签
   HAP 构建属于发布门禁，不在普通 CI 中执行；缺少证据会阻塞发布，而不是被豁免。
7. **任何一项不匹配都不要继续。** 指纹、发布密钥、TLS 固定或主机密钥都没有"仍然信任"的选项。
   如果检查失败，请停下并向运维者索取新签发的 bundle 或产物。

引导 bundle 的指纹校验是另一套密钥与流程，见[首次使用](first-run.md)。

## 当前各平台可用性

| 平台 | 今天可以安装吗？ | 说明 |
|---|---|---|
| Web 控制台 | 无打包发布件 | 源码位于 `apps/web`；目标部署中由 Caddy 提供在仅覆盖网络的 `admin.<domain>` 源上。浏览器所在主机必须已加入覆盖网络并使用签名 DNS 规则 |
| 桌面端（Windows、Linux） | 尚无经过验证的安装包 | Rust 核心 crate、修补版 noVNC 与 Tauri 2 外壳源码/测试已存在于 `apps/desktop`；OS 密钥库真实后端失败即关闭，打包与端到端尚未验证 |
| Android | 尚无发布版 | 按 [README](../../../apps/android/README.md)，JVM 单元测试与未签名 debug APK 可从源码构建；未打包原生 VPN/远程库，因此这些路径失败即关闭 |
| HarmonyOS | 不可以 | ArkTS 应用外壳与测试已存在（[README](../../../apps/harmony/README.md)）；原生引擎与 VPN 内核尚未链接；HAP 尚未构建 |
| 受管主机代理 | 无签名包 | 开发者可构建并测试 Go 二进制；尚无安装器/服务集成 |
| 服务器 | 不可以 | Compose 文件与 `meshctl` 首次引导工具作为 M0.5 骨架存在；镜像尚未构建 |

在发布件出现之前，请按[开发指南](../development/README.md)构建和测试各组件。开发构建使用合成
配置（`example.test`、`100.64.0.x`）与仅测试用密钥；切勿在真实部署中复用。

## 获取构建的安全规则

- 只从官方发布页面获取产物，或从本仓库自行构建。不要使用第三方镜像或重新打包的安装器。
- 绝不要通过聊天、邮件或粘贴服务发送引导 locator、QR 码、bundle JSON、订阅 URL、管理密码或
  验证码。bundle 或 locator 本身就是凭据。
- 不要为了"让它能用"而关闭证书校验、SPKI 固定、主机密钥固定或指纹确认。这些检查就是产品的
  信任模型。
- 如怀疑存在漏洞，请通过 [`SECURITY.md`](../../../SECURITY.md) 中的私密渠道报告，不要在公开
  issue 中披露。
