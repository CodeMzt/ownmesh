# 安装与验证

[English](../../user-guide/install-and-verify.md) · 简体中文

OwnMesh 是自托管的：没有中心化的 OwnMesh 账户、应用商店条目或下载服务器。你使用的是自己（或
你信任的运维者）托管的实例，首次连接信息由该实例以引导 bundle 的形式交给你（见
[首次使用](first-run.md)）。

## 当前可用性

`VERSION` 表示开发目标。目前只有测试构建，正式发布密钥尚未公布。查看[试用范围与上线前待办](../development/milestones-and-evidence.md)。保留现有网络，使用独立的测试身份。未签名的软件包必须标明状态。

## 将来如何验证发布件

1. 通过可信渠道取得发布公钥的 SPKI SHA-256 指纹。直接对 PEM 文本做文件哈希会得到不同的值。
2. 按[验证说明](../../../security/README.md)准备完整发布目录，包含 `release-manifest.v1.json`、`release-manifest.v1.json.sig`、`SHA256SUMS` 和清单中的所有文件。公钥放在目录外。
3. 使用可信检出中的 `tools/release/verify_release.py` 同时核对指纹、清单签名和文件摘要。核对目标版本及平台签名状态。任何不匹配都应停止安装。
4. 入网时另行[核对引导包](first-run.md)。

## 获取构建的安全规则

- 只从官方发布页面获取产物，或从本仓库自行构建。不要使用第三方镜像或重新打包的安装器。
- 绝不要通过聊天、邮件或粘贴服务发送引导 locator、QR 码、bundle JSON、订阅 URL、管理密码或
  验证码。bundle 或 locator 本身就是凭据。
- 不要为了"让它能用"而关闭证书校验、SPKI 固定、主机密钥固定或指纹确认。这些检查就是产品的
  信任模型。
- 如怀疑存在漏洞，请通过 [`SECURITY.md`](../../../SECURITY.md) 中的私密渠道报告，不要在公开
  issue 中披露。
