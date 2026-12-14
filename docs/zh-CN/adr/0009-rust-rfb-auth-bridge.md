# ADR-0009 · Rust 终结 RFB 认证；固定版本窄补丁 noVNC 通过回环 WebSocket 桥连接且永不见凭证

状态：已采纳（2026-12）· 1.0 必需

## 背景

旧桌面流程在 WebView JavaScript 中派生 VncAuth 凭证，并通过 Tauri IPC 返回它。这会将桌面
密码/凭证暴露给渲染器代码、日志或 IPC 检查，并使 noVNC 依赖认证状态。威胁模型（04 §4.7、
D-08）要求 WebView 既不接收口令，也不接收 8 字节 VNC 凭证。noVNC 需要承载 RFB 的
WebSocket，它必须与 Tauri CSP 及仅回环网络边界共存。桌面端进程内 SSH 传输直接到达受管
host-agent 的 `ownmesh-rfb` 子系统；`127.0.0.1:5900` 上的原始 VNC 绝不暴露给客户端，主机
代理在中继上执行已签名策略。

上游原版 noVNC（v1.7.0 和 v1.6.0）与冻结的最小权限 RFB 契约不兼容：其 `SetPixelFormat`
发出 RGB 移位 0/8/16 而非规范的 16/8/0，其 `SetEncodings` 提供守卫禁止的编码和伪编码，
包括 Continuous Updates（-313），且当服务端声明时可启用 Continuous Updates。转发这些提供
项并拒绝它们会破坏正常的首帧，因此桌面端拥有精确的 noVNC 集成，而不是削弱守卫。

## 决策

- **固定上游版本并附第一方窄补丁（G3-05）：** 桌面端在
  `apps/desktop/third_party/novnc/` 下打包固定版本的上游 noVNC 发行版（精确版本和源码
  完整性见 `contracts/version.json`；当前为上游 v1.7.0），附 MPL-2.0 许可/声明、补丁文件、
  确定性构建脚本，并在仓库和发行源码包中提供修补源码。打包的桌面应用必须只使用该修补版
  noVNC 构建；未经修改的上游 noVNC 绝不发布。补丁范围窄且由 OwnMesh 维护（无无关行为分叉），
  仅涉及 RFB 像素格式/颜色处理、编码提供项、Continuous Updates 抑制以及请求节奏，并通过
  测试对固定标签重新校验：获取/检出带标签的上游源码、确定性地应用/比对补丁，并重新构建
  打包 bundle。
- **补丁范围（最小化，G3-05）：**
  1. `SetPixelFormat` 发出守卫允许的精确规范格式：类型 0、精确 20 字节并零填充、32
     bits-per-pixel、depth 24、little-endian（big-endian 标志 0）、true-colour 1、红/绿/蓝
     最大值 255、**红移位 16、绿 8、蓝 0**、alpha 忽略/为零。相应调整颜色解码/转换（红蓝
     不得互换），并针对测试图案和真实 TightVNC/TigerVNC 服务器验证。
  2. `SetEncodings` 仅提供守卫允许的编码/伪编码：Raw（0）、CopyRect（1）、Hextile（5）、
     Tight（7）且 Tight 过滤器类型仅 0–4、DesktopSize（-223）、ExtendedDesktopSize
     （-308）、Fence（-312），以及仅当会话授予剪贴板时的文本/剪贴板扩展。它绝不可提供
     Continuous Updates（-313）、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、
     ZRLE/TRLE 或任何其他未知编码；不支持的服务端提供项按协议忽略或关闭。
  3. 绝不发送 `EnableContinuousUpdates`；即使服务端声明也绝不请求或启用 Continuous
     Updates。更新仍通过增量 `FramebufferUpdateRequest` 基于请求进行；Smooth/Balanced/Low
     带宽分别以 60/30/15 次/秒的节奏请求，实际 FPS 单独报告，绝不作保证。
  4. 在 Rust 中保留 VncAuth 处理：受信任核心在将已认证流交给桥/noVNC 之前终结 VncAuth；
     任何口令、派生凭证或认证消息都不跨越 IPC 或交给 noVNC，noVNC 仅在
     `SecurityResult == 0` 之后通过回环 WebSocket 以 `None` 安全级别连接。
- Rust 受信任核心拥有原生密码提示、口令处理（内存清零）、PBKDF2 派生、操作系统 vault
  访问、与真实服务器的 RFB 3.8/VncAuth（类型 2）握手以及策略执行。它在验证已签名目标证书
  （`revision`/`certificate_id`）和 `ssh_host_fingerprint` 后，通过到主机 Overlay `:22380`
  的进程内 `russh` 传输打开 host-agent `ownmesh-rfb` 子系统；不使用系统 OpenSSH、临时
  密钥文件或通用转发。
- **固定客户端像素格式与无损范围：** 桌面修补版 noVNC 客户端（经由 Rust 桥）和移动端原生
  解码器始终请求上述规范 RFB 格式，在 `SetEncodings` 和首个 `FramebufferUpdateRequest`
  之前发送 `SetPixelFormat`（类型 0，精确长度 20，零填充），参数为 32 bits-per-pixel、
  depth 24、little-endian（big-endian 标志 0）、true-colour 1、红/绿/蓝最大值 255、移位
  16/8/0、alpha 忽略/为零；任何其他像素格式都被拒绝/关闭。这是固定的协议基线，而非用户
  质量控制：1.x 保持仅无损，仅提供上述白名单编码，Auto/Smooth/Balanced/Low 带宽预设仅调节
  增量更新请求和指针合并的节奏（无 Continuous Updates，无分辨率/编码质量控制）。
- 在 `SecurityResult == 0` 后，Rust 向打包的修补版 noVNC 暴露临时、仅回环
  （`127.0.0.1:<ephemeral port>`）、每会话的 **WebSocket** RFB 桥，使用 `None` 安全级别。
  该桥：
  - 仅在临时端口的 `127.0.0.1` 上绑定，并要求随机单次使用 256 位令牌，兑换窗口 30 秒，
    由 noVNC 作为 URL 查询参数接受，原子消费并以常量时间比较；令牌绝不记录日志，并在日志、
    错误、崩溃报告和诊断中脱敏；
  - 严格校验 `Host`（`127.0.0.1:<port>`），并依据针对目标 WebView 精确编译的 Tauri 应用源
    白名单校验 `Origin`（绝不使用 `*`，不放宽 CORS），拒绝缺失或外来的头；
  - 仅接受一个客户端，并在客户端断开、WebView 导航、策略变化、授权/撤销、目标证书替换、
    授权租约过期或会话结束时立即关闭；
  - 双向执行现有 RFB 策略（帧格式、编码白名单、边界、更新预算/节奏）。1.x 绝不协商、请求
    或启用 Continuous Updates；预设调节增量 `FramebufferUpdateRequest` 消息的节奏；
    host-agent RFB 策略守卫针对已认证 SSH 主体和当前已签名策略租约独立执行查看/控制/剪贴板
    权限。守卫对每个客户端（桌面修补版 noVNC 和移动端原生解码器）保持严格：它允许并校验
    查看和控制下的 `SetPixelFormat`（0），精确长度 20、零填充，且仅限上述固定规范格式；
    `SetEncodings` 提供项必须仅为上述白名单编码/伪编码；其消息白名单还覆盖
    `FramebufferUpdateRequest`、`Fence` 以及受门控的 `KeyEvent`/`PointerEvent`/
    `ClientCutText`；`EnableContinuousUpdates` 以及任何不支持或畸形的消息、像素格式或编码
    提供项均被拒绝/关闭并记录审计。
- 生产 CSP 仅允许回环 WebSocket 作为网络连接：
  `connect-src 'self' ipc: http://ipc.localhost ws://127.0.0.1:*`（无其他网络源）。WebView
  仅接收临时桥 URL 及其单次使用令牌，绝不接收口令、8 字节 VNC 凭证或任何可恢复凭证的值；
  桥令牌对任何远程服务均无效。Tauri 命令和事件绝不可返回凭证——不存在经过 IPC 的凭证。
  测试断言 IPC 模式没有凭证回读、日志既不包含凭证也不包含桥令牌，并且派生/握手后执行清零。
- 这是 1.0/M3 的硬性交付项（见 `14-delivery-roadmap.md`）；不是可选的未来优化。

## 后果

- noVNC 通过回环 WebSocket 以 `None` 安全级别连接（VncAuth 已在 Rust 中终结，永不到达
  noVNC）；桥通过凭证捕获断言以及针对 host-agent 策略守卫的测试进行验证。仅打包固定版本
  修补构建；未经修改的上游 noVNC 绝不发布。
- 窄补丁是 MPL-2.0 下的第三方代码：其许可/声明、补丁文件、构建脚本和修补源码随桌面包/
  发行源码包发布并列入 `THIRD_PARTY_NOTICES.md`；更新固定上游需要重新基于补丁并重新运行
  确定性补丁检查和 RFB 跟踪测试。
- Windows（WebView2）和 Linux（WebKitGTK）上的发布版 Tauri WebView 使用生产 CSP 进行
  测试：**实际打包的修补版 noVNC 通过 Rust 回环 WebSocket 桥和真实 host-agent 守卫，针对
  真实 TightVNC 和 TigerVNC 服务器**，断言精确的 `SetPixelFormat` 字节（移位 16/8/0）、
  精确的 `SetEncodings` 列表（Raw/CopyRect/Hextile/Tight 过滤器 0–4、DesktopSize -223、
  ExtendedDesktopSize -308、Fence -312、仅授予剪贴板时的文本扩展）、不存在任何 Continuous
  Updates 提供项/`EnableContinuousUpdates`、红/绿/蓝正确着色首帧、各质量预设下的请求节奏
  （60/30/15）、剪贴板门控、错误来源/错误 Host 握手、错误/过期/重放令牌、第二个客户端、
  导航离开，以及策略变化/撤销/租约过期时桥关闭；令牌和 VNC 凭证必须不出现在 IPC 回读、
  日志和诊断中。移动端原生解码器编译相同的允许编码/格式，并进行跨语言测试。RFB 黄金向量
  包括固定修补版 noVNC 针对真实服务器的完整握手 → `SetPixelFormat` → `SetEncodings` →
  首帧跟踪，以及针对 Rust 客户端和 host-agent 守卫的恶意消息/非规范像素格式测试。缺少
  运行器证据即为 BLOCKED，不予豁免（`12-quality-testing-release.md`）。
- 桌面密码输入保持原生（Tauri/Rust），与移动端原生提示一致。
- `03-network-tunnels-traffic.md` §6.7、`04-security-trust-model.md` §4.7、
  `06-design-system.md` §8.9、`07-ux-and-interaction.md` §3.6 和
  `08-web-and-desktop-architecture.md` §9.3/§9.4/§9.5 描述了协议、质量标签和实现边界。
