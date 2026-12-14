# ADR-0006 · 原生移动端 UI 与共享 Go 远程引擎

状态：已采纳（2026-12）

## 背景

HarmonyOS 已使用 ArkTS + `remote-go` + sing-box。Android 没有原生应用，所有者希望拥有一个。
远程协议（SSH/SFTP/RFB/剪贴板/目标验证/密码派生）对安全敏感，目前在 Rust、Go、TypeScript
和脚本之间重复实现。

## 决策

- 构建原生 Android 客户端（Kotlin、Jetpack Compose、由固定源码标签构建的 sing-box
  `libbox` 和 `VpnService`），并保留原生 HarmonyOS 客户端（ArkTS/ArkUI、HUKS、
  singbox_harmony）。
- 将 Go 引擎抽取为 **`packages/remote-go`**，拆分为内部包（protocol、ssh、rfb、files、
  clipboard、rotate、transport），为 HarmonyOS 暴露狭窄的 C ABI，为 Android 提供 JNI 门面。
  两个移动应用使用相同的模块和黄金向量。
- 桌面端保持 Tauri + Rust 核心；跨语言一致性通过契约/黄金向量强制，而非用 Go 重写桌面端。
- 两个移动引擎和桌面核心通过白名单 SSH 通道（SFTP、`ownmesh-rfb` 守卫中继、
  `ownmesh-transfer` 主机自有文件传输，以及固定文件/剪贴板/轮换 exec）与受管主机上的共享
  Go **主机代理**（`services/host-agent`，Overlay `:22380`）通信；客户端绝不提供内部临时/
  回收站路径，不存在通用转发或原始 VNC 访问。主机侧 RFB 策略（包括固定的 SetPixelFormat
  允许范围）和单调策略租约归代理所有。
- 共享引擎借用调用方的文件描述符并在内部复制；调用方（包括 Android JNI shim）在成功和
  失败时始终关闭自己的 fd。
- 移动端专用平台能力（VPN 生命周期、Keystore/HUKS、SAF/Share、后台任务、UI）在各应用中
  保持原生实现。
- 当自研 VncAuth 握手和共享向量通过互操作测试后，移除仅处理 VNC 握手的第三方分叉。

## 后果

- 新 Android 应用与 HarmonyOS 共享协议代码和测试夹具。
- 构建流水线必须可复现地发布/生成原生库（arm64 发布、x86_64 调试）并附带许可声明。
- JNI/C ABI 边界需要所有权、线程和生命周期测试。
