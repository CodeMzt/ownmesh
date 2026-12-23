# 08 · Web 与桌面端架构

状态：评审草案 · 依赖：`01-system-architecture.md`、`05-brand-identity-and-voice.md`、`06-design-system.md`、`07-ux-and-interaction.md`

本文档规定浏览器控制台与内嵌桌面应用共用的 React 应用（`apps/web`），以及 Tauri 2 + Rust
桌面应用（`apps/desktop`）及其受管主机服务。移动端应用见 `09-mobile-harmony-android.md`。

## 1. 范围与边界

| 界面形态 | 运行时 | 包含的能力 | 构建时排除 |
|---|---|---|---|
| Web 控制台 | 现代浏览器（Chromium、Firefox、Safari/WebKit），由控制面/Caddy 提供 | 登录、可信设备密钥（WebCrypto）、概览/设备/流量/安全、诊断 | 远程桌面、文件工作区、本地网络/VPN 管理、`@tauri-apps/api` |
| 桌面应用 | Tauri 2（Windows 10/11 x64、Ubuntu 22.04/24.04 x86_64），WebView2 / WebKitGTK | Web 的全部能力 + 桌面专用路由（远程、文件、网络状态）+ 原生凭证/vault/输入/托盘/更新 | 仅浏览器假设（window.fetch Cookie、URL 路径路由） |

- **一套代码库，两个构建目标。** `VITE_TARGET=web`（默认）和 `VITE_TARGET=desktop`
  生成不同的路由注册表和 chunk。Web 绝不可注册远程/文件路由，绝不可在其入口依赖图中导入
  Tauri 模块，且若打开此类深链必须返回仅桌面可用的说明。CI 断言 `dist-web` 中零个
  `@tauri-apps` 字符串、零个远程/文件 chunk，并校验
  `11-performance-engineering.md` 中的预算。
- 桌面专用代码位于 `src/features/remote/`、`src/features/files/` 和
  `src/features/network/` 下，仅由桌面路由注册表通过动态导入加载。共享基础组件（对话框、
  选择器、按钮、图表、格式化）留在共享模块中，且绝不可导入桌面功能模块。
- Tauri Rust 核心是桌面端的安全边界：WebView 在路径、权限、帧大小、凭证和 URL 方面均
  被视为不受信任。每个原生命令都会依据已验证的签名清单重新校验输入和授权。

## 2. 前端仓库布局

```text
apps/web/
  index.html
  package.json / package-lock.json
  vite.config.ts                 # 目标标志、chunk 规则、mock 插件（仅开发）
  tsconfig*.json
  eslint.config.js / stylelint.config.js
  src/
    main.tsx                     # 主题预绘制、i18n 引导、渲染
    app/
      App.tsx                    # 提供者、错误边界、能力引导
      router.tsx                 # 路由树工厂（Web 与桌面）
      routes/                    # 路由组件（薄层：组合页面/功能）
      providers/                 # QueryClient、Theme、Locale、Auth、Toast
      ErrorBoundary.tsx
    pages/
      LoginPage.tsx
      OverviewPage.tsx
      DevicesPage.tsx
      TrafficPage.tsx
      SecurityPage.tsx
      NotFoundPage.tsx
      DesktopOnlyPage.tsx
    features/
      island/                    # 轨道舞台、布局算法（纯函数）、几何引擎
      devices/                   # 列表、行、改名、设置出口、撤销、enroll/disable/enable、
                                 # rotate-token/rotate-credential、添加设备引导包
      traffic/                   # 实时 store hooks、历史查询、RatePlot、用量、周期
      security/                  # 会话、可信设备、权限编辑器、step-up 对话框
      remote/                    # 仅桌面：会话、视口、节奏、剪贴板、所有权
      files/                     # 仅桌面：双栏、队列、提示、速率限制、根目录
      network/                   # 仅桌面：本地服务/VPN/配置阶段状态
      onboarding/                # 引导包确认/导入 UI、join→final 进度（Web 说明）
    components/
      ui/                        # Button、IconButton、Segmented、Field、SearchField、Picker、
                                 # Switch、Slider、Card、GroupedList、Row、StatusPill、Notice、
                                 # Toast、Dialog、Sheet、Popover、Menu、Tooltip、Tabs、
                                 # CommandPalette、Skeleton、EmptyState、Progress、Meter
      charts/                    # RatePlot、Sparkline、ChartTable、共享刻度
      layout/                    # AppShell、TopNav、MobileTabBar、PageHeader、InspectorLayout
    platform/
      types.ts                   # PlatformAdapter + ApiClient 接口
      web.ts                     # 基于 fetch 的客户端、浏览器能力、无 Tauri 导入
      tauri.ts                   # 动态导入 @tauri-apps/api；IPC 客户端 + 原生调用
      index.ts                   # 编译期目标选择（可被 tree-shake）
    api/
      generated.ts               # 由 contracts/api/openapi.json 生成（已提交）
      client.ts                  # 请求包装、problem-details 解析、CSRF 处理
      queries.ts                 # TanStack Query 键/函数（devices、inventory、traffic...）
      auth.ts                    # 会话、登录、step-up、配对挑战/证明、可信设备
    stores/
      auth.ts                    # 会话/新鲜度状态、待执行 step-up 操作、Web 内存中的 CSRF、
                                 # 端点+错误码分派（step-up 错误内联显示，
                                 # 仅 401 session_invalid 使会话过期）
      liveTraffic.ts             # 外部 store + 选择器、SSE/轮询生命周期
      theme.ts / locale.ts       # 持久化的用户偏好（非机密）
      toasts.ts
    i18n/
      index.ts                   # i18next 配置、Intl 辅助、语言检测器
      catalogs/en.json, zh-CN.json
      format.ts                  # 字节、速率、日期、相对时间、时长
    styles/
      tokens.css                 # 由 contracts/design/tokens.json 生成（已提交）
      base.css                   # reset、排版、焦点、减弱动效/透明度
      utilities.css              # 极简工具集：sr-only、tabular、truncate
      *.module.css               # 组件/功能样式
    tests/
      unit/                      # Vitest（纯逻辑、组件）
      fixtures/                  # 与 e2e 共享的合成 API 夹具
      e2e/                       # Playwright 离线 + 开发栈套件
```

目录规则：

- `pages/` 组合功能组件；它们负责路由级布局和查询编排，而非复杂算法。纯算法（island 几何、
  序列构建、质量节奏滞回、校验）位于带单元测试的纯 `.ts` 模块中。
- 功能模块从 `index.ts` 导出其公共组件/hooks；跨功能导入必须经过这些入口。共享 UI 不可
  导入功能模块。
- 绝对导入使用映射到 `src/` 的 `@/` 别名；ESLint 强制依赖方向
  （`pages → features → components/platform/api/stores`；共享功能/页面不可导入桌面专用
  功能模块）。

## 3. 路由与应用外壳

- **TanStack Router** 使用构建时生成的基于文件或类型化路由树；两个路由注册表（Web 和
  桌面）由同一份定义构建。Web 使用浏览器 history；Tauri 使用 hash history（`#/devices`），
  因为打包资源通过应用协议提供。未知路由渲染 `NotFoundPage`；Web 上的桌面专用路径渲染
  `DesktopOnlyPage`，且不导入桌面 chunk。
- 根路由提供各项提供者和布局；受保护路由等待认证 store 引导（`GET /session`），并将未
  登录用户重定向到 `/login?returnTo=...`（仅校验同源内部路径）。只有
  `401 session_invalid` 触发全局会话过期：清除认证状态、取消流/查询、清除桌面端 Rust
  会话，并携带通知跳转到 `/login`。`POST /api/v1/session/step-up` 的 step-up 凭证拒绝
  （`403 step_up_failed`）和限流（`429 rate_limited`）绝不会使会话过期（§4.1、§4.4；
  07 §2.6）。
- 路由级代码分割：每个页面是一个懒加载路由 chunk，remote/files 是额外的懒加载 chunk。
  对主导航的指针悬停/焦点意图预加载路由 chunk，使标签切换感觉即时；绝不在 Web 上预取
  桌面专用 chunk。
- 滚动恢复：路由器按历史条目记住滚动位置；Web 上覆盖层路由（`/device/:id`）会压入一个
  历史条目，以便"后退"关闭覆盖层；通过 Esc/按钮关闭也会触发相同的 history 导航，保持
  后退/前进一致。
- 错误边界包裹整个应用和每个路由；渲染错误显示可恢复卡片，提供重新加载 + 复制诊断信息
  （绝不显示空白页）。异步错误留在功能状态中。

## 4. 数据层与状态管理

### 4.1 平台与 API 适配器

`PlatformAdapter` 暴露能力标志和工厂；UI 绝不直接调用 `fetch` 或 Tauri。

```ts
interface ApiClient {
  request<T>(method: string, path: string, options?: {
    body?: unknown; query?: Record<string, string | undefined>;
    signal?: AbortSignal; etag?: string; headers?: Record<string, string>;
  }): Promise<ApiResult<T>>; // { status, data?, etag?, notModified?, problem? }
}
interface PlatformAdapter {
  target: "web" | "desktop";
  capabilities: { remote: boolean; files: boolean; localNetwork: boolean };
  api: ApiClient;                    // web: fetch; desktop: Tauri IPC proxy with Rust-held cookie/CSRF
  auth: AuthHelpers;                 // device-key proof, login, step-up, bundle import (desktop)
  traffic: TrafficTransport;         // web: SSE + fetch fallback; desktop: IPC live feed or poll
  remote?: RemoteNativeApi; files?: FilesNativeApi; network?: LocalNetworkApi;
  theme: ThemeAdapter; diagnostics(): Promise<Diagnostics>;
}
```

- **Web API 客户端：** 使用 `fetch`，带 `credentials: "include"`；写操作使用
  `Content-Type: application/json`；非安全方法从内存认证 store 读取 `X-CSRF-Token`；
  取消使用 `signal`；并且**每个控制/引导/订阅请求都使用 `redirect: "error"`**（绝不跟随
  重定向或转发凭证；R2-13）。它维护以 `(path, query, session)` 为键的内存 ETag 映射，
  并发送 `If-None-Match`；`304` 时在 Query 中复用缓存表示。
- **桌面 API 客户端：** `platform/tauri.ts` 通过 Tauri IPC 调用狭窄的 Rust 命令面
  （`api.request`，带路由/方法白名单和请求体大小上限）。Rust 持有到固定 `origin` 的
  HTTP 客户端、Cookie 罐、CSRF 令牌、超时、拒绝重定向、绕过代理和响应大小限制；WebView
  绝看不到 Cookie 或 CSRF 密钥。IPC 契约镜像 OpenAPI 请求/响应信封以及 problem-details；
  Rust 仅返回白名单路径（不支持通用的任意 URL 获取）。白名单包含
  `POST /api/v1/session/step-up`；Rust 持有会话的 `fresh_until`/认证方式，并通过
  `session.state` 暴露 `fresh`（仅可信设备的会话永远不是 `fresh`）。Rust 原样返回
  `403 fresh_login_required` 作为 problem-details 响应；step-up 的
  `403 step_up_failed`/`429 rate_limited`/`503 verifier_upgrade_failed` 同样原样返回，
  同时 Rust 保留 Cookie 罐、CSRF 令牌、`fresh_until` 和待处理 WebView 草稿；只有
  `401 session_invalid` 清除 Rust 会话/Cookie/CSRF/新鲜度状态。任何已存储密钥绝不通过
  IPC 返回：Cookie、CSRF 令牌、管理员密码/TOTP 验证器、订阅令牌、SSH 私钥、VNC 口令
  以及派生的 VNC 凭证都留在 Rust/vault 中；在共享 UI 中为登录或 step-up 输入的密码/TOTP
  是一次性用户输入，转发到固定 `origin`，绝不回显、保留在 WebView 状态中或记录日志。
- **问题处理：** 非 2xx 响应解析 RFC 9457 `application/problem+json`
  （`code`、`status`、`title`、`detail`、`errors?`、`request_id`、`retryable`、
  `retry_after_s`）。客户端按**端点 + 稳定问题码**分派，绝不采用"任何 401 都清除会话"：
  - 只有 `401 session_invalid`（来自任何端点，包括查询、变更、SSE 和
    `POST /api/v1/session/step-up`）触发全局过期（`auth.expire`）——清除 Query 缓存、
    取消 SSE、丢弃敏感 UI 状态、清除桌面 Rust 会话 Cookie/CSRF/新鲜度状态，并携带通知
    跳转到 `/login`。其他 401 代码（例如 `POST /api/v1/session` 上的
    `invalid_credentials`）由其所属表单处理，绝不让现有会话过期；
  - 来自 step-up 端点的 `403 step_up_failed`（通用错误：密码/TOTP 错误或 TOTP 重放，
    不泄露判定信息）和 `429 rate_limited` 留在 step-up 对话框内：保留会话、Cookie、CSRF
    依据、待执行操作和草稿；凭证错误仅清空密码字段并将焦点返回该字段，`429` 显示重试倒计时
    并在重试时间前禁用验证按钮；
  - `403 fresh_login_required` 绝不以通用错误形式展示——它打开 step-up 对话框、保留草稿，
    并在成功后重试原操作一次（Web 和 Tauri API 代理均如此）；
  - `409 bootstrap_consumed` 映射为"引导包已被使用——运维人员必须签发新引导包"；
    `409 device_state_invalid` 刷新设备状态、保留对话框/草稿，当存在
    `recovery:"reset-enrollment"` 时提供**重置注册**（Fresh）而非不可能执行的注册操作，
    并为重置确认保留刚刚完成的 Fresh step-up 状态；对已禁用设备绝不提供注册；
  - `503 verifier_upgrade_failed` 在表单/对话框内以具体的可恢复消息阻止登录/step-up
    （不回退到旧验证器）；对已注册设备的 `/sub/*` `404` 映射为设备已禁用的指引，而公开
    引导查询 `404` 是统一的引导包不可用指引（"引导包不可用——可能已过期、已被使用或已被
    替换。请向运维人员索取新引导包。"），绝不透露设备状态或情况；
    `503 maintenance_in_progress` 显示唯一本地化的维护提示（"OwnMesh 正在短暂维护，请稍后
    重试。"）并带重试按钮，绝不显示通用错误；校验 `errors` 附加到字段；未知错误码映射为
    通用本地化消息，并在详情中显示错误码。
- **Fresh 操作包装（Web 与桌面）：** API 契约中的操作级 Fresh 表是唯一事实来源；生成的
  路由/操作元数据标记敏感操作（device create/enroll/disable/enable/revoke/reset-enrollment/
  rotate-token/rotate-credential/enroll-target/rotate-host-key、访问规则写入、可信密钥
  注册/撤销、签名/密钥管理 API，包括 `issue-certificate`）。共享变更包装器发送操作；遇到
  `403 fresh_login_required`（或在会话报告 `fresh:false` 时预先）时，它保存待执行操作和
  当前草稿，打开唯一的 step-up 对话框（密码 + 配置时的 TOTP），通过相同的 Cookie/CSRF
  路径调用 `POST /api/v1/session/step-up`，成功后恰好重试原操作一次。遇到
  `403 step_up_failed`/`429 rate_limited`/`503 verifier_upgrade_failed` 时，对话框保持
  打开并内联显示错误，待执行操作 + 草稿保持冻结；只有 `401 session_invalid` 才会话过期。
  取消仅丢弃待重试，绝不丢弃草稿；普通操作（复查、改名、偏好设置、会话撤销）绝不弹出
  提示。敏感设备操作还包括 `reset-enrollment`，它从已禁用的 Overlay 设备进入——该设备
  启用时返回 `409 device_state_invalid` 及 `recovery:"reset-enrollment"`（07 §3.5）。

### 4.2 服务端状态（TanStack Query）

| 查询键 | 端点 | 新鲜度 / 刷新 | 备注 |
|---|---|---|---|
| `["session"]` | `GET /api/v1/session` | 启动时；窗口聚焦时重新获取（节流 30 秒） | 驱动认证 store；包含认证方式、`fresh_until`、`fresh`；`no-store` |
| `["overview"]` | `GET /api/v1/overview` | `staleTime` 15 秒；仅在可见且位于概览/安全页时每 30 秒重新获取 | ETag 条件请求；隐藏时暂停 |
| `["devices"]` | `GET /api/v1/devices` | `staleTime` 15 秒；可见时每 30 秒；由操作/SSE `invalidate` 失效 | 展示模型；发送 `If-None-Match` |
| `["inventory"]` | `GET /api/v1/inventory` | 新鲜至 `expires - 30 s`；SSE `invalidate` 时或可见时每 15 秒重新获取 | 按主体签名信封（`revision`、`sequence`、`ETag "rev-<revision>-seq-<sequence>"`）；桌面 Rust 负责验证，Web 仅将未签名投影用于 UI 提示 |
| `["traffic","history",range,source,device]` | `GET /api/v1/traffic?...` | 范围查询 `staleTime` 30 秒；范围/过滤变化时重新获取；可见时每 30 秒 | 实时范围由 `liveTraffic` store 提供，而非此查询 |
| `["access"]` | `GET /api/v1/access` | `staleTime` 30 秒；保存后失效 | 权限编辑器矩阵 |
| `["sessions"]` | `GET /api/v1/sessions` | 安全页可见时每 30 秒；手动刷新 | 行级变更状态，而非禁用整张卡片 |
| `["trusted-devices"]` | `GET /api/v1/trusted-devices` | 可见时每 30 秒 | 撤销变更同时使 sessions 失效 |
| `["capabilities"]` | `GET /api/v1/capabilities` | 启动时 + 清单变化时 | 功能可用性与限制 |

- 查询默认值：幂等 GET 使用指数退避重试 2 次（4xx 不重试）；除 session 和允许的页面外
  `refetchOnWindowFocus` 为 false；`refetchIntervalInBackground` 为 false；
  `structuralSharing` 为 true。轮询在 `document.hidden`（Web）或窗口失焦/最小化（桌面）
  时暂停，恢复时执行一次重新获取。
- 变更是显式的并被等待；成功后失效/合并最小受影响查询（例如改名更新 devices +
  inventory/overview 的 ETag；撤销使所有设备/清单/访问/会话相关键失效）。绝不在每次操作
  后笼统地"重新获取全部"。错误映射到表单/内联/toast 上下文；草稿会保留，包括跨越
  `fresh_login_required` step-up 的情况：表单 reducer 持有草稿，step-up 对话框是独立层，
  成功后以保留的请求体重试同一变更一次。取消 step-up 会使草稿保持未保存状态，且不发送
  任何内容。
- 只有来自任何查询/变更的 `401 session_invalid` 才调用 `auth.expire(reason)`，它会清除
  缓存、取消 SSE 并携带通知跳转到登录。来自 step-up 调用的 `403 step_up_failed` 和
  `429 rate_limited` 由 step-up 对话框/变更状态处理；它们不调用 `auth.expire`，也不清除
  Query 数据、Cookie 或 CSRF。登出时取消所有查询、关闭 SSE、清空实时 store 并丢弃敏感
  UI 状态。
- 遇到 `409 bootstrap_consumed` 或 `409 device_state_invalid` 时，仅刷新受影响的设备/
  引导状态并显示服务端原因；绝不盲目重试。对于带 `recovery:"reset-enrollment"` 的
  `device_state_invalid`，将受影响的设备/对话框切换到**重置注册**恢复操作（Fresh），
  绝不到注册；重置使设备回到 `pending` 后，正常的注册操作签发新的一次性引导包
  （07 §3.5）。引导流程遇到 `404`（设备已禁用）时停止订阅轮询并显示禁用指引；客户端不得
  继续带退避轮询。定位符查询返回统一 `404` 时，停止并显示中性的引导包不可用指引，不透露
  设备状态；任何重试都必须是新的显式确认，绝不是自动循环。
- 当会话/引导状态报告 `quarantine`（已恢复实例）时，认证 store 暴露 `quarantined:true`，
  所有数据面/授权/签名/设备生命周期变更包装器都被禁用，并显示持久横幅说明原因（服务端仍
  强制执行相同的拒绝）。只读视图和诊断保持可用；该标志仅在运维人员在服务端完成核对并刷新
  会话后清除（07 §3.9）。

### 4.3 实时流量 store（外部 store）

- `stores/liveTraffic.ts` 是为每个已认证会话创建的框架无关 store：状态
  `{current, points5m, failed, paused, reconnectAttempt, stale, lastEventAt}`；方法
  `start(transport)`、`stop()`、`setVisible(bool)`、`onEvent(e)`；订阅者通过带选择器的
  `useSyncExternalStore` 使用（`useLiveRate(deviceId)`），因此 2 秒 tick 只重新渲染速率/
  流量组件，绝不渲染应用外壳、导航、列表或对话框。
- **Web 传输（R2-26）：** 一个小型基于 `fetch` 的 SSE 解析器（ReadableStream + TextDecoder）
  读取 `/api/v1/traffic/stream`，使用 `credentials: "include"`、`redirect: "error"` 和
  `AbortController`——不使用原生 `EventSource`，因为自定义重连需要发送
  `Last-Event-ID` 并控制退避。它解析 `retry:`、`id:` 以及 `traffic`、`invalidate`、
  `reset` 事件和错误负载，将每个完整事件分派给 store。出错/关闭时以退避
  1 秒 → 2 秒 → 5 秒 → 15 秒 → 30 秒加抖动重连，并发送最后事件 ID；当该 ID 早于缓冲区时
  服务端返回 `reset`（随后重新获取历史和实时状态）。重连期间回退到针对 `range=live` 的
  2 秒轮询循环，并显示"实时更新已暂停"指示。隐藏标签页会中止流；可见时带
  `Last-Event-ID` 重连，或若已过期则重新获取历史。会话过期（`401 session_invalid`）会
  中止流并跳转到登录；step-up 的 `403 step_up_failed`/`429` 绝不影响流。浏览器 E2E 覆盖
  服务端缓冲期内的重连以及过期后的 `reset`。
- **桌面传输：** Rust 核心通过 Tauri 事件/通道暴露实时快照，或在可见时每 2 秒轮询
  `api_request`（WebView 中不做 SSE 解析）；store 接口相同。优先使用 Rust 侧轮询器，
  复用单一连接并将紧凑快照推送给 JS；窗口隐藏/最小化时停止。
- **新鲜度：** 服务端 `stale=true`，或在超过 2 个预期 tick 内没有新样本（会话内实时 tick
  为 4 秒，范围快照为 12 秒）时，将本地状态标记为过期，停止 island 流动（CSS/JS 读取
  `stale`），并将最后一次的值保持弱化显示。缺失点会在序列中产生 `null` 速率；图表断开
  线段；绝不合成零值。
- **清单/实时集成：** 改变内容的 `invalidate` 事件会递增 `devices`、`overview`、
  `inventory`、`access` 的 Query 失效（去重），并立即将已验证快照标记为过期。没有相关
  内容变化的按主体签发不会使其他主体失效，也不会发出策略变更事件。桌面 Rust 推送
  `trust-invalidated` 及相关差异（授权、目标、密钥、撤销），仅当该主体的相关授权/目标/
  密钥内容变化时才结束活动会话；无关设备的刷新绝不会中断远程或文件工作。

### 4.4 认证状态与设备密钥（Web）

- 会话 Cookie 为 HttpOnly，JS 绝不读取；CSRF 令牌仅存于内存。
- **新鲜度：** `Fresh` 指通过密码+TOTP 建立的会话且 `fresh_until > now`（默认 300 秒，
  可配置 60–900 秒）；仅凭可信设备的会话永远不是 Fresh。`fresh_until` 是服务端时间，
  仅用于驱动 UI 提示——服务端在每个敏感端点强制执行 Fresh 并返回
  `403 fresh_login_required`。`POST /api/v1/session/step-up`（已有会话，配置时使用密码 +
  TOTP，与登录同样限流）保留会话 id/Cookie 并延长 `fresh_until`；认证 store 根据响应/
  会话事件更新并关闭对话框。step-up 失败绝不登出用户，也绝不清除 Rust 会话/Cookie/CSRF
  依据：在会话有效时，密码/TOTP 错误或 TOTP 重放返回 `403 step_up_failed`，限流返回
  `429 rate_limited`，两者都在对话框内联显示，草稿和待执行操作保持完整（Web 与 Tauri
  适配器/Query/变更均如此）；只有 `401 session_invalid` 使会话过期并跳转到登录。
- 可信设备密钥：使用 `extractable: false` 生成 WebCrypto ECDSA P-256 密钥对；私有
  `CryptoKey` 对象存储在 IndexedDB（按来源隔离）中，设备 id/公钥点元数据存储于
  localStorage（非机密）。签名使用 `04` §3.3 中的规范挑战字节；不使用自定义加密，也不
  声称使用 passkey/WebAuthn。
- 登录流程支持密码 + 可选 TOTP 以及设备密钥证明；配对注册只能在全新的密码会话内进行；
  若注册失败则移除草稿密钥。设备密钥登录创建非 Fresh 会话：浏览可用，敏感操作会打开
  step-up 对话框，文案解释仅凭可信设备验证并不足够。
- 登出清除 Query 缓存、实时 store、内存 CSRF 并关闭流；除非用户撤销 WebCrypto 密钥，
  否则该密钥保留（与产品语义一致）。

### 4.5 已验证清单与信任状态

Rust 核心与 Web 数据层使用相同的已签名文档契约（`04` §3.3、ADR-0011）；Web 绝不基于
未签名的 `/devices` 或 `/access` 响应做出安全决策。线上模式与精确签名字节由
`02` §4.6/`04` §3.3 定义；`contracts/protocol/vectors/` 中的共享黄金向量冻结了以下场景的
精确 JSON+签名字节：初始签发、仅过期刷新、重叠（所有 active 和 retiring 授权密钥都必须
签名）、提升、退役、错过公告的追赶（仅知 K0 的客户端在 K1 为 active 且 K0 为 retiring
时返回，接受 K1 及其重签发证书；仅由见证/不受信任负载引入或缺少预先存在合格签名者的 K1
被拒绝；已见过的 `verify_only`/`retired` kid 不可复活）、见证签名攻击、主机策略双签/多签
及见证/畸形/重复 kid 拒绝、票据和引导包，Python/Rust/Go/Kotlin/ArkTS/TS 运行器使用相同
向量。

- **信封与签名字节：** `GET /api/v1/inventory` 返回统一的 JSON 对象信封
  `{payload:<object>, signatures:[{kid, signature}, ...]}`；`payload` 绝不是 base64url
  字符串。负载对象携带 `v:1`、`revision`（授权/内容修订号）、`sequence`（按主体签发
  计数器，每次签发/过期刷新时更新）、`issued_at`、`expires`、`subject_device_id`、目标/
  证书、授权、`revoked_targets`、`authority_keys`、`host_policy_keys` 和
  `password_ticket_keys`；`ETag "rev-<revision>-seq-<sequence>"`。每个签名均为 Ed25519，
  签名对象为 `ASCII("OwnMesh inventory v1\n") || RFC8785(payload_object)`，无尾随换行。
  拒绝未知字段和重复 `kid`，签名顺序不具语义意义，`kid` 为小写 `[a-z0-9_-]{1,32}`，
  密钥/签名为无填充 base64url。`authority_keys` 条目是已签名的带状态密钥对象
  `{kid, purpose:"target-authority", public_key, not_before, not_after, status}`，其中
  `status ∈ {active, next, retiring, verify_only, retired}`；主机策略、密码票据和备份
  密钥对象保持 `{kid, purpose, public_key, not_before, not_after}`，不含签名者状态字段。
  `retired` 条目可作为已签名墓碑保留；客户端还在持久化信任状态中记住已退役的 `kid`
  （及其不可变密钥绑定），绝不再接受它们。在目标授权重叠期内，**每个** `active` 和
  **每个** `retiring` 授权密钥都必须签署清单信封（强制双签/多签，而非 SHOULD；重叠期内
  的新签发始终多签）；只有已验证负载中状态为 `active`/`retiring` 的密钥才可签署清单，
  签名列表成员身份绝不增加信任。
- **按主体清单：** 服务端在缓存的不可变字节未过期且 `revision == inventory_rev` 时复用
  它；为一个设备签发绝不会使另一个设备的文档失效。`inventory_rev` 仅在内容变化（目标/
  授权/证书/撤销/可用性/密钥集合）时递增并触发 SSE `invalidate`；纯粹的过期刷新使用新的
  `sequence`，保持相同 revision 和内容摘要。
- **信任初始化与持久化状态：** 引导包的 `authority_keys` 使用相同的带状态模式；初始信任
  可播种 `active`/`retiring`（以及 `next`），引导包签名必须在已包含的 `active`/`retiring`
  密钥下验证通过。`/api/v1/well-known/mesh` 为发现目的暴露相同的已签名/密钥元数据（绝不
  改变信任；绝不在引导包确认之前查阅）。按 `kid` 持久化：`public_key`（学习后不可变）、
  `status`/资格、`added_revision` 以及密钥状态单调性记录；拒绝任何公钥、用途或有效期变更，
  拒绝为已有 `kid` 重新绑定，拒绝复用已墓碑化的 `kid`。
- **清单验证算法（G2-01/G2-03/G3-02）：** 信封 `signatures` **仅是见证载体**，绝不可用于
  推导或扩展信任——绝不将信任集合设置为 `signatures[].kid` 集合。
  1. 拒绝重复 `kid`、未知字段、畸形密钥/签名编码，以及密钥绑定同时不存在于持久化信任状态
     和已验证负载中的任何签名。
  2. 要求至少一个有效签名来自**客户端预先存在的信任状态中**有资格签署清单的密钥：
     `active` 或 `retiring`。来自未知、未授权、`next`（尚未激活）、`verify_only` 或
     `retired` 密钥的额外签名，无论有效或无效都忽略，绝不增加资格；附加的已退役/
     `verify_only` 签名同样被忽略，而剥离合法签名后若不再有预先存在已授权有效签名则按
     fail closed 处理。重叠期内，仅固定旧 `retiring` 密钥的客户端可以验证并从已验证负载中
     学习新 `active` 密钥，因为每个 active 和 retiring 密钥都必须已签名。
  3. 依据 `02` §4.6 验证负载及其 `revision`/`sequence`；只有验证通过后才应用来自已验证
     负载的密钥状态转换。**经认证的追赶：** 由预先存在的合格签名者（持久化信任状态中的
     `active` 或 `retiring`）认证的负载，可以直接引入此前**未见过**的 `kid` 为 `active`、
     `retiring`、`verify_only` 或 `next`（或记录未见过的 `retired` 墓碑）；客户端从已验证
     负载中存储该密钥绑定和状态。这可以恢复曾离线并错过 `next` 公告/提升的客户端；信任仅
     来自预先存在的合格签名者，绝不来自信封见证或不受信任的负载。对于任何已见过的
     `kid`，仅允许向前转换：`next → active`、`active → retiring`、
     `active|retiring → verify_only`、任意 → `retired`；
     `verify_only|retired → active|next|retiring` 永远拒绝，`retired`/`verify_only` 永久
     保留为墓碑，包括其公钥绑定。新 `kid` 不得复用已墓碑化的 `kid`，也不得更改既有密钥的
     材料、用途或有效期；拒绝任何此类尝试、非单调状态，或在没有已签名转换的情况下移除仍
     有效的 active 签名者，并按 fail closed 报告自相矛盾（equivocation）。仅由见证验证或
     缺少预先存在合格签名者的负载中列为 `active`/`retiring` 的未知 kid 被拒绝。
  4. `next` 密钥在激活前不能签署清单；`verify_only` 密钥仅可用于目标证书验证，直到其签署
     的证书过期。新学到的绑定/状态在用于任何授权之前持久化。
- **主体、回滚与内容摘要：** 先验证 `subject_device_id` 等于已注册设备；拒绝 20 分钟校验
  窗口之外的过期/未生效文档，要求整型 `revision ≥ 0` 且 `sequence ≥ 1`。内容摘要采用
  `02` §4.6/`04` §3.3 公式：
  `content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`。
  它覆盖 `v`、`revision`、`subject_device_id`、`targets`、`revoked_targets`、
  `authority_keys`（包括已签名 `status`）、`host_policy_keys` 和
  `password_ticket_keys`；排除 `sequence`、时间戳和签名，绝不是签名字节或信封字节的哈希。
  同 revision 的过期刷新保持摘要不变，绝不中断会话。按主体持久化已接受的最高 `sequence`、
  `revision` 和内容摘要；拒绝更低的 sequence/revision、相同 sequence 但规范化负载字节
  不同、相同 revision 但内容摘要不同，以及更高 revision 但 sequence 未更高；仅当内容摘要
  匹配时才接受相同 revision 下更高的 sequence，并复用缓存内容，不重复应用 UI/会话副作用。
  仅当相关内容发生变化（授权、目标、地址、证书、撤销或授权信任密钥元数据）时才更新会话/
  远程状态；无关的按主体签发绝不中断。失败/未知密钥、未授权转换、自相矛盾（equivocation）
  或回滚响应属于信任失败：停止接受清单、关闭活动远程/文件会话、保留高水位标记，并显示
  fail closed 指引（见下方恢复隔离），绝不回退到未签名数据。完全相同的重放是幂等的，
  `304` 使用 `If-None-Match`。
- **目标证书：** 使用 active、retiring 或保留的 `verify_only` 授权密钥（未过期）验证规范
  负载 `{v:1, target_id, addresses, transport, ssh_host_fingerprint, not_before, not_after,
  revision:<positive integer ≤2^53−1>, certificate_id:"<32 lowercase hex>"}`，签名对象为
  `OwnMesh target-certificate v1\n || RFC8785(payload_object)`；`next`、`retired` 和未知
  密钥绝不验证证书。检查 `target_id` 与目标匹配且连接地址位于 `addresses` 内。仅当证书的
  `revision` 严格高于该目标上次接受的 revision（或它是同一已签名文档的精确重放）时才接受；
  绝不对随机 `certificate_id` 排序或比较，也绝不比较显示名称。撤销、替换、过期或相关授权
  变化会在重新验证后结束活动会话；证书失败按 fail closed 处理。
- **引导/注册文档：** 引导包校验（在 `bundle.inspect` 和共享确认视图中）检查 `purpose`
  （`enroll` 与 `reauth`）、注册 Overlay 节点时的 `headscale_url`、带状态的规范
  `authority_keys`（签名须在已包含的 `active`/`retiring` 密钥下验证通过）、`bootstrap_id`
  恰好 32 位小写十六进制（128 位）、有效期、设备 id/kind、条件性 `membership_key` 规则；
  对于定位符，还检查绑定 `portal_origin == s`、`bootstrap_id == b` 以及重算的完整指纹
  `f = SHA-256(UTF8("OwnMesh bootstrap v1\n") || RFC8785(complete signed bundle object including signature))`
  （针对完整签名字节的完整 64 位小写十六进制摘要，绝不是截断哈希或仅负载哈希）。定位符
  获取是在显式"获取引导包"确认后，通过受保护的物理网络套接字执行的非消费式
  `GET <s>/api/v1/bootstrap/<b>`，不带 Cookie/令牌/请求体/重定向/代理，响应 ≤8 KiB，
  统一 `404` 显示为不可用/已过期/已被使用/已被替换，不区分设备状态；服务端将已签发的
  规范签名字节密封并不可变地存储在 `bootstrap_bundles` 中，并原样返回这些精确字节（绝不
  重新生成；02 §7.2/04 §4.1），因此跨控制台关闭、服务重启或授权密钥轮换的重复查询会返回
  相同字节和指纹。查询 `404`/网络/429/超限失败使用稳定的 `bootstrap_fetch_failed` 且不
  存储任何信任；任何重试都必须是新的显式确认，绝不是自动循环。客户端在应用/首次 `/sub`
  时消费引导包一次，仅保留其应用后的信任状态/令牌；引导包 JSON 本身不在客户端持久化，
  服务端存储仅为密封的不可变记录。待注册设备的首次配置获取会原子消费引导包，重放返回
  `409 bootstrap_consumed`；`reauth` 引导包不含 `membership_key`，为已注册设备执行令牌
  替换而无需重新注册。`rotate-credential` 仅返回元数据，绝不返回引导包或令牌；设备使用
  现有令牌刷新其配置。
- **恢复隔离：** 如果恢复/核对后的控制面给出未知授权密钥、未授权的状态转换、更低的
  `revision`/`sequence`，或 `quarantine`/引导状态，客户端按 fail closed 处理：停止接受
  文档、清除已验证快照和活动会话、保留本地信任/高水位状态用于诊断，并要求新引导包/重新
  注册。它绝不静默采纳新密钥、绝不重置高水位标记，也绝不用未签名数据恢复运行。运维人员
  核对后重新导入引导是唯一的恢复路径。

### 4.6 本地 UI 状态

- 小型 UI 状态（过滤器、选中设备、打开的 sheet、权限规则草稿、改名草稿）保存在 URL 搜索
  参数或组件状态中；多字段流程（权限编辑器、传输队列 UI）使用 `useReducer`。除 Query 和
  上述显式 store 之外不使用全局状态库。持久化的非机密偏好：主题、语言、布局位置（按布局
  分桶做字段归一化）、文件限速选择、面板宽度。

## 5. 国际化与格式化

- `i18next` + `react-i18next`，资源从 `src/i18n/catalogs/en.json` 与 `zh-CN.json` 同步导入
  （不按命名空间发起网络获取，不出现未翻译内容闪烁）。`supportedLngs = ["en", "zh-CN"]`；
  解析顺序：已存储偏好 → `navigator.languages`（zh 变体映射到 `zh-CN`）→ `en`。
- 键是基于上下文的逻辑消息键（`devices.revoke.dialog.title`、`devices.count`）；目录为
  扁平或嵌套 JSON，键已排序；插值使用 `{{name}}`。复数资源需符合语言区域：英语使用
  i18next `_one`/`_other`（零/多次落入 `_other`，由 `Intl.PluralRules` 决定），中文仅使用
  `_other`；复数后缀不属于逻辑键。因此同一逻辑键的计数消息可能在 `en.json` 中有两个条目，
  而在 `zh-CN.json` 中只有一个。富文本避免 `dangerouslySetInnerHTML`；仅对行内强调使用
  `<Trans>` 组件。
- `format.ts` 使用当前语言区域包装 `Intl.NumberFormat`、`Intl.DateTimeFormat`、
  `Intl.RelativeTimeFormat`；字节/速率格式化对字节使用二进制单位（KB/MB/GB）并显式标注
  `/s`；所有时间戳以用户本地时间渲染，日志/安全事件使用 24 小时制；服务端时间戳为
  ISO-8601 UTC 并严格解析。
- `<html lang>` 和 `dir="ltr"` 随语言更新；主题 + 语言由 `index.html` 中的内联引导脚本
  在首次绘制前应用（仅读取 localStorage，不含机密）。
- API 负载的数字/日期解析绝不接受本地化输入（始终为 ISO/数值格式）。
- **目录一致性契约（G1-24）：** 在规范化逻辑键 + 占位符层面检查一致性。CI 从两个目录中
  剥离复数后缀，要求相同的逻辑键集合以及每个逻辑键相同的占位符集合，拒绝空值以及重复/
  未知的复数类别，并依据 `Intl.PluralRules(locale).resolvedOptions().pluralCategories`
  校验复数类别（`en`：one、other；`zh-CN`：other）。不要求具体键完全相同。夹具覆盖 EN
  与 zh-CN 中的零/一/多计数（例如设备、文件、会话、天数），并断言在密集行、选择器、对话框
  和远程 HUD 标签中的渲染宽度/换行。
- CI 还强制要求：JSX/TSX 中无硬编码用户可见字符串（ESLint 规则 + 评审），中文目录由中文
  流利的贡献者评审，并在 `11-performance-engineering.md`/`07-ux-and-interaction.md` 所列
  宽度下（UX-10）对密集界面做双语截图测试。

## 6. 样式与组件实现

- **CSS Modules + 全局生成令牌。** `tokens.css` 由 `contracts/design/tokens.json` 生成；
  base.css 定义 reset、focus-visible、选区、滚动条（细微、令牌化）、减弱动效/透明度媒体
  查询。功能样式位于 `*.module.css`；除计算出的几何变量（island 变换、图表位置）和 CSS
  自定义属性桥接（例如 `--x`、`--y`）外，不使用内联样式。
- **不使用 Tailwind/运行时 CSS-in-JS。** 保持 bundle 精简、CSP 简单（`style-src 'self'`，
  内联 style 属性仅用于计算出的 transform；按 Tauri/React 需要，CSP 仅对 style 属性允许
  `'unsafe-inline'`，并有文档说明；带循环 WebSocket `connect-src` 白名单的完整桌面 CSP
  见 §9.4），并与令牌优先的体系一致。Stylelint 禁止在功能文件中使用原始十六进制颜色/px
  字号，将 z-index 限制为令牌变量，并强制减弱动效块之外的顺序。
- **无头基础组件：** 在 OwnMesh 样式组件之下使用 Radix UI 基础组件（`@radix-ui/react-dialog`、
  `-popover`、`-tooltip`、`-switch`、`-toggle-group`、`-dropdown-menu`，适用时 `-tabs`）
  以获得焦点管理/ARIA 正确性；Picker/combobox 使用带 typeahead 的 ARIA 1.2 combobox
  模式，日后可迁移到 React Aria 而不更改调用点。UI 套件拥有标记/类名；功能模块绝不直接
  导入 Radix。
- **图标：** `lucide-react` 具名导入（可 tree-shake；不使用动态图标映射）加自定义 SVG 设备
  字形组件。图标继承 `currentColor`，默认描边 1.5–1.75；装饰性图标设置 `aria-hidden`，
  仅图标按钮必须有标签。
- **玻璃效果预算执行：** lint 规则将 `backdrop-filter` 声明限制为 `glass` 表面使用的令牌
  mixin；运行时在媒体查询匹配时设置 `data-reduced-transparency="true"`，CSS 回退到纯色
  表面。性能测试断言数据表/卡片内没有 backdrop-filter，并统计可见模糊表面的数量。
- **主题：** `<html>` 上设置 `data-theme="light|dark"`；令牌值通过 CSS 变量切换；图表/
  SVG 从 CSS 变量读取颜色；主题切换更新本地偏好 + 存储（包裹在 try/catch 中），并通过
  `storage` 事件在浏览器标签页间同步，在 Tauri 窗口间同步（1.x 为单窗口）。偏好为
  `system` 时应用系统变化。

## 7. 性能实现

- **入口依赖图：** 入口 chunk 包含首屏所需的 React、router、Query、i18n 核心、认证、外壳
  和 UI 套件基础组件。页面是懒加载路由 chunk；安全/权限、图表、命令面板、桌面专用功能
  各自为独立 chunk。Web 构建排除 `@tauri-apps/api` 和所有桌面功能；CI 检查 Rollup/Vite
  manifest，并在出现禁止导入时失败。
- **预算与门禁：** 所有数值预算、工作负载和门禁阈值（Web 首屏 JS/CSS、LCP/CLS、实时 tick
  的路由外壳提交次数、稳态几何写入、模糊表面数量、桌面启动、远程节奏）由
  `11-performance-engineering.md` 维护；本文档仅定义实现机制，不重复数值。CI 从 `11` 读取
  数值。
- **Island 几何引擎：** 纯函数（`layout.ts`、`space.ts`）根据归一化的保存位置 + 断点分桶
  计算节点位姿；渲染器仅在过渡/拖拽/调整大小期间于 rAF 循环中通过 ref 写入 `transform`、
  `opacity`、`--extent`、路径 `d`。流量 tick 通过专用订阅者更新描边/不透明度属性，而非
  React 状态。仅使用 GPU 开销低的变换；`will-change` 在动画期间应用、结束后移除；拖拽
  指针事件经 rAF 合并；适用处使用被动滚动监听。
- **图表：** 记忆化刻度/路径；指针 tooltip 状态隔离在图表组件内；序列使用
  `11-performance-engineering.md` 中各范围工作负载定义的点数上限和预聚合服务端分桶；仅当
  在低端设备上实测 SVG 路径渲染超出预算时才评估 Canvas 回退（以实测为准，不靠假设）。图表
  tooltip 仅通过小型子组件的直接状态重渲染 tooltip 层。
- **列表：** 设备列表很小（数十个）；文件列表超过 300 行时窗口化/虚拟化；活动日志分页。
  避免为未变化的行重新创建对象：Query 结构共享 + 以稳定 ID 和 revision 为键的行记忆化；
  `Inventory` 和 `devices` 负载在替换前比较 ETag。
- **CSS/渲染：** 避免在可滚动行上使用大 box-shadow，不使用动画模糊，不造成布局抖动；
  骨架屏仅使用基于 transform 的微光（减弱动效时禁用）；对首屏下方长区域考虑
  `content-visibility: auto`；图像仅使用 SVG/矢量（应用界面中不使用栅格主视觉图）。
- **启动：** 内联引导脚本设置主题/语言；并行化 `/session` 及其后的 `/devices`、`/overview`
  和 `/inventory`（认证后），而非严格串行瀑布；在登录页悬停/空闲时预加载概览 chunk；
  立即显示骨架外壳以避免白屏。
- **工具链：** `npm run build` 执行 `tsc --noEmit`、`vite build` 和 bundle manifest 断言；
  `npm run analyze` 执行 size-limit/可视化；`npm run bench:web` 针对离线夹具执行 Playwright
  性能跟踪并写出 JSON 结果。涉及 UI 的 PR 须包含前后截图 + 体积影响。

## 8. Mock API 与测试

- **Mock 模式**（`vite --mode mock` 或 `VITE_MOCK_API=1`）安装一个 Vite 中间件插件，实现
  UI 使用的**整个** v1 API 面：session/login/设备证明、step-up、overview、devices/操作
  （包括 disable/enable/reset-enrollment、rotate-token、rotate-credential、引导包状态）、
  按主体已签名清单信封（`{payload, signatures}`，带 `revision`、`sequence`、`ETag
  "rev-<revision>-seq-<sequence>"`）、流量历史 + 实时 SSE 流（定时器驱动）、access、
  sessions、trusted devices、pairing、capabilities、隔离引导状态、带
  `egress_available:false` 的出口 `pending` 配置，以及主机传输失败；另支持
  `fresh_login_required`、`step_up_failed`、`session_invalid`（仅此 401 使会话过期）、
  `rate_limited`、`bootstrap_consumed`、`verifier_upgrade_failed`、
  `device_state_invalid`（包括 `recovery:"reset-enrollment"`）、
  `maintenance_in_progress`，并可通过查询头/mode 标志注入延迟/错误/锁定/过期。夹具为
  合成的（`example.test`、`100.64.0.x`、演示设备名）并与 Playwright 共享；生产构建绝不
  包含 mock 插件或夹具（构建断言）。
- **单元/组件测试：** Vitest + Testing Library + Vitest axe 测试纯函数和组件（island 几何、
  序列/缺口处理、格式化、校验、节奏计量、剪贴板状态机、权限编辑器 reducer、双角色选择器、
  step-up 草稿保留/重试一次 reducer、端点+错误码分派——在 `step_up_failed`/`429` 时保留
  Cookie/CSRF/草稿且仅在 `session_invalid` 时过期、引导包重放处理、reset-enrollment 恢复
  状态、按阶段配置校验、主机传输过期/不匹配状态、日志 `needs_reselect` 展示、复数目录
  规范化、查询键/变更）。使用 mock 平台适配器；无真实网络。Rust/TS 运行器执行共享的
  `contracts/protocol/vectors/`（清单签发、过期刷新、所有 active/retiring 签名重叠、
  `next` 提升、`verify_only` 退役、仅知 K0 的客户端接受 K1 及其重签发证书的经认证错过
  公告追赶、退役后拒绝仅 K0 清单、拒绝已见 `verify_only`/`retired` kid 复活、拒绝仅由
  见证/不受信任负载引入的 K1、附加的已退役有效与无效见证签名被忽略、剥离签名、拒绝
  `verify_only → active`、引导包、主机策略双签/多签及见证/畸形/重复 kid 拒绝、主机 pin
  持久化/重启向量、票据、RFB 跟踪）。
- **离线 E2E：** Playwright 使用共享夹具拦截 API 路由（无需服务器），在 320/345/390/768/
  840/1240/1440 宽度下以明/暗主题和 EN/ZH 进行视觉/状态/a11y/性能检查；仅键盘流程；
  减弱动效/透明度；对稳定界面做截图快照（带阈值）。
- **全栈 E2E：** 针对开发 Compose 部署配置运行（真实控制面 + 伪 Headscale/出口），覆盖
  带 TOTP 的登录、配对、设备操作、流量 SSE/缺口、权限保存/冲突、每个 Fresh 操作上的
  step-up（错误密码、错误/重放 TOTP、限流，随后成功重试，Web 和 Tauri 均保留 Cookie/
  CSRF/草稿）、引导包消费/重放、disable/enable（proxy-only 和带 reauth 引导包的有效
  overlay）以及无效节点 `409 device_state_invalid` → 重置注册 → pending → 新注册引导包、
  出口 pending 的最终配置（`egress_available:false`）随后刷新为 active、双角色主机的
  注册、`session_invalid` 过期；主机传输 begin/resume/commit/abort 以及恶意的跨主体/
  临时文件尝试、日志重新选择，以及恢复隔离——这些针对桌面夹具/沙箱运行（UX-11–UX-15）。
  针对预发布实例的发布冒烟测试由运维人员执行，绝不依赖个人基础设施。
- **构建门禁：** size-limit、禁止导入断言（Web bundle 中的 `@tauri-apps`、Web manifest 中
  不得出现桌面功能）、i18n 逻辑键/占位符一致性及复数类别校验、令牌使用 lint、关键页面的
  a11y axe 检查、确定性固定版本 noVNC 补丁检查以及仅发布修补版 noVNC 构建的打包断言
  （§9.5），以及 `12-quality-testing-release.md` 中定义的 Playwright 套件。使用生产 CSP
  的发布版 Tauri WebView 测试定义在 §9.4 和 `12`。

## 9. 桌面端架构（Tauri 2 + Rust）

**最小实现顺序。** 首次启动直接提供“导入引导包”，先做本地文件入口，后补其他入口。通过原生选择器将文件交给 Rust，复用已实现的验签与指纹确认。区分“已保存信任”“等待入网”“已联网”和“远程访问可用”。中断后从已确认阶段继续，不重复消费一次性凭据。已完成配置的用户直接进入工作台。

优先复用系统网络服务和凭据库。一次安装完成需要提权的服务配置，日常界面以普通用户运行。网络服务只接收已验证的配置和固定操作。设备登录与 SSH 分别持有密钥，注册 SSH 公钥后用签名清单核对目标。第一次访问才用原生窗口收取桌面密码，按目标与主机指纹绑定，允许记住或忘记。Linux 作被控机无需安装桌面控制端。

### 9.1 Crate 与依赖方向

```text
apps/desktop/
  Cargo.toml (workspace)
  crates/
    mesh-core/          # 不依赖 Tauri/OS-UI：信任文档、授权、凭证、RFB、传输
      inventory.rs      # 带状态的授权密钥信任状态 + 面向来自预先存在合格签名者的未见 kid 的
                        # 经认证追赶、对已见 kid 的仅向前转换/墓碑、见证签名清单验证、
                        # 目标证书验证、按主体 sequence/revision/content_digest（02 §4.6/04 §3.3）
      credentials.rs    # PBKDF2 600k dkLen 6 派生、zeroize、vault trait、按绑定模型
      rfb/              # 3.8 帧格式、规范 SetPixelFormat 与 SetEncodings 严格策略、
                        # 服务端消息解析器/策略、VncAuth 握手、回环 WebSocket 桥、
                        # 请求节奏控制（60/30/15），绝不协商/启用 Continuous Updates
      transfer/         # ownmesh-transfer 客户端（begin/resume/write/commit/abort/status）、队列、
                        # 主机 transfer_id + 加密日志定位符、本地根注册表
      authz.rs          # 已验证快照、启动检查、相关差异失效、fail closed 状态
    mesh-platform/      # OS trait + Windows/Linux 实现：vault、剪贴板、输入捕获、
                        # CNG/Secret Service 签名器、本地根、服务管理器、托盘信息、
                        # 路径、单实例防护
    mesh-ssh/           # 基于 russh + Signer trait 的进程内 SSH（G1-15）：Windows CNG/OS vault
                        # 不可导出 P-256 句柄；Linux Secret Service 密钥仅加载到清零内存中
                        # 用于签名；主机密钥由已签名目标证书固定；仅白名单子系统/固定 exec，
                        # 不使用系统 OpenSSH
    ownmesh-desktop/    # Tauri 二进制：命令、通道、窗口/托盘、更新器、日志
      src/main.rs, commands/*.rs, state.rs, tray.rs, updater.rs
  third_party/novnc/    # 固定版本上游 v1.7.0 + 第一方窄补丁（G3-05）：
                        # MPL-2.0 LICENSE/NOTICE、补丁文件、确定性构建脚本、
                        # 供 remote 功能使用的修补后 bundle（§9.5）
  tauri.conf.json
  build.rs              # 仅 Tauri 上下文；不编译任何对端列表/域名/信任锚
  package-windows.ps1 / build-linux.sh / finish-deb.sh
```

依赖规则：`ownmesh-desktop → mesh-core / mesh-ssh / mesh-platform`；`mesh-core` 仅依赖纯
crate（serde、ed25519-dalek、sha2、zeroize 等），绝不依赖 Tauri 或平台 UI。平台专用代码
放在 trait 之后，使核心协议/传输/授权逻辑可在任意操作系统上测试。`mesh-ssh` 绝不调用
系统 `ssh` 二进制、绝不将密钥或信任文件写入磁盘、绝不将私钥导出到磁盘或 IPC：它直接在
进程内传输上打开主机代理通道。桌面端既是来源（客户端）也是受管主机；主机注册使用相同的
设备身份，主机代理直接接受这些 P-256 密钥。`cargo test --locked` 无需初始化 Tauri UI 即可
运行。桌面远程功能仅加载由 `third_party/novnc/` 生成的固定版本修补后的 noVNC 构建；未经
修改的上游 noVNC 绝不打包或导入（G3-05，§9.5）。

`mesh-ssh` 在 `Signer` trait 之后使用 `russh` 实现进程内 SSH 客户端：在 Windows 上，
P-256 私钥是不可导出的 CNG/OS-vault 句柄；在 Linux 上，由 Secret Service 持有的密钥仅
加载到清零内存中用于签名，绝不导出或写入磁盘。签名仅在 Rust 内部可用；WebView 没有任何
签名器或密钥 API。桌面应用注册一个设备身份，可同时作为来源和受管主机（主机注册将同一
P-256 密钥与主机代理配对，后者直接接受它）。

### 9.2 运行时配置与信任

- **不编译部署身份信息。** 二进制中不包含管理域名、Overlay CIDR、对端列表或目标授权
  密钥。产品发布公钥（用于更新验证）可以作为产品信任锚编译进去；部署信任锚仅通过引导包
  到达。
- **引导包校验与生命周期：** 桌面端通过深链/文件/粘贴导入引导包；`bundle.inspect` 校验
  模式/未知字段、`v=1`、规范的 HTTPS `origin` 和 `subscription_url`
  （`/sub/{43-char token}`）、`purpose`（`enroll|reauth`）、Overlay 节点的条件性
  `headscale_url`（`https://hs.<domain>`）、带状态的规范 `authority_keys`（`{kid,
  purpose:"target-authority", public_key, not_before, not_after, status}`；引导包签名必须
  在已包含的 `active`/`retiring` 密钥下验证通过）、`bootstrap_id` 恰好 32 位小写十六进制
  （128 位）、设备/kind 规则、有效期，以及按 04 §4/ADR-0011 的签名。对于定位符，`inspect`
  还检查 `portal_origin == s`、`bootstrap_id == b` 以及针对完整签名字节重算的完整指纹
  `f = SHA-256(UTF8("OwnMesh bootstrap v1\n") || RFC8785(complete signed bundle object including signature))`。
  定位符获取仅在显式"获取引导包"确认后，通过受保护的物理网络套接字执行非消费式
  `GET <s>/api/v1/bootstrap/<b>`（无 Cookie/令牌/请求体/重定向/代理；响应 ≤8 KiB；统一
  `404` 显示为不可用/已过期/已被使用/已被替换，不区分设备状态）。服务端将精确的已签发
  规范签名字节密封并一次性存储在 `bootstrap_bundles` 中，并在每次有效查询时原样返回（绝不
  重新生成或消费；02 §7.2/04 §4.1），因此跨控制台关闭、服务重启或授权密钥轮换的重复查询
  产生相同字节和指纹。查询 `404`/网络/429/超限失败使用稳定的 `bootstrap_fetch_failed` 且
  不存储信任；任何重试都是新的显式确认，绝不是自动循环。客户端在应用/首次 `/sub` 时消费
  引导包一次，仅保留应用后的信任状态/令牌；引导包 JSON 本身不在客户端持久化。
  `purpose=enroll` 为 Overlay 节点携带一次性 `membership_key`；`purpose=reauth` 不含
  `membership_key`，面向已注册设备，执行令牌替换而无需重新注册。待注册设备的首次配置要求
  `X-OwnMesh-Bootstrap: <bootstrap_id>` 并原子消费引导包；重放返回 `409 bootstrap_consumed`
  （显示"引导包已被使用——请向运维人员索取新引导包"），过期/未使用的引导包校验失败，消费
  后的阶段刷新仅凭持久化令牌授权。`rotate-credential` 仅返回元数据
  （`{credential_epoch, subscription_rev}`），绝不返回引导包/令牌；设备使用现有令牌刷新。
  `disable` 使 `/sub` 返回 `404`（客户端停止轮询）。`enable` 对没有任何 Headscale 节点的
  `proxy_only` 设备以及现有 Headscale 节点/地址仍然有效的 Overlay 设备允许使用，使其恢复
  `active`；两种情况下客户端仍需要运维人员新签发的 `reauth` 引导包（`rotate-token`），
  因为它在收到 `404` 后已停止轮询。对于节点/地址缺失或无效的已禁用 Overlay 设备，
  `enable` 返回 `409 device_state_invalid` 及 `recovery:"reset-enrollment"`；UI 提供
  **重置注册**（Fresh），绝不对已禁用设备提供不可能执行的注册。`reset-enrollment`
  （Fresh；仅允许从节点无效/缺失的 `disabled` Overlay 设备执行，绝不允许 `proxy_only`，
  也不允许从 `revoked` 执行）撤销令牌/凭证/密钥/证书/授权/会话、排队节点清理/踢出/主机
  撤销、清除已固定地址、仅返回元数据，并将相同设备 id/名称置为 `pending`；随后运维人员/UI
  从 `pending` 调用 `enroll` 获取新的一次性引导包（API 语义为重置 → pending → enroll，
  即使 CLI 将它们合并）。`revoked` 是终态；重新注册会创建新的设备 id。对已注册设备重新
  导入需要破坏性确认，且失败时保留旧状态。
- **两阶段 join → final 配置：** 对于新的 Overlay 节点，Rust 通过其受保护的物理网络套接字
  （尚无 VPN/隧道，拒绝重定向，令牌和引导头仅在 Rust 中）从公开门户（`subscription_url`）
  获取 `phase=join` 配置。加入配置是最小的 sing-box 配置，包含一个 `tailscale` 端点，其
  `control_url` 等于 `bundle.headscale_url`（依据 `headscale_url` 校验，**绝不**依据
  `origin`）、一次性 `auth_key`、持久化 `state_directory`，以及一个无路由的引导 TUN 入站，
  其仅链路地址来自 `169.254.0.0/16`，不带全局/Overlay/局域网/默认路由；校验会拒绝任何与
  Overlay/受管/出口/局域网网段重叠的加入地址/路由（其显式仅链路地址除外），并拒绝默认
  路由。Rust 启动本地网络服务，等待 Headscale 注册，然后使用持久化令牌带 ETag/
  If-None-Match 和退避轮询 `subscription_url` 直到 `phase=final`（目标 ≤60 秒），并仅在
  按阶段校验通过后原子切换配置：
  - **最终配置：** 必须在 Overlay/TUN 接口上使用 Headscale 采纳的 IPv4/IPv6 地址，位于
    已配置的受支持 Overlay 前缀内，并与清单/状态中报告的采纳地址一致；最终地址要求位于
    Overlay 前缀内，不会因与 Overlay 重叠而被拒绝。IPv4 前缀必须包含于 `100.64.0.0/10`
    （默认 `100.64.0.0/16`，允许该范围内的 /16–/24）；IPv6 `overlay.ipv6_cidr` 必须是
    `fd7a:115c:a1e0::/48` 内的 /48–/64（`fd00:64::/48` 等任意 ULA 前缀被拒绝）。它携带
    完整的 Overlay/出口路由、TLS pin、已签名 `dns_rules`，以及相同的持久化
    `state_directory`，不使用新的 `membership_key`，也不使用新的节点身份。
  - **出口 pending：** 启用了出口的全新控制面启动可能在出口为 `pending` 时提供最终配置；
    该配置携带 `egress_available:false`，省略出口出站/SOCKS 端点，不含占位端点（仅 Overlay
    运行，ETag 稳定）。`egress-ctl` 向控制面注册（`POST /internal/v1/egress/register`）后，
    控制面设置出口阶段为 `active`、递增 `subscription_rev` 并使已渲染配置失效；Rust 使用
    持久化令牌刷新配置，验证 `egress_available:true` 及出口出站，并原子切换，无需重新
    加入或更改状态目录。配置获取与切换由订阅令牌/ETag 控制，不受任何主机策略租约约束
    （主机策略租约仅适用于 host-agent SSH 通道）。
  只有完成这些之后，它才登录仅 Overlay 的 `origin`。仅代理设备一次性收到最终订阅；已注册
  节点直接获取最终配置。配置、引导包或客户端中不存在预分配的 Overlay/控制/出口地址：
  基础设施和端点地址来自已验证的最终配置。
- **存储与 vault 边界：** **应用数据存储仅保存非机密信任元数据**——`origin`、`headscale_url`、
  带状态的授权密钥对象及按 `kid` 持久化的信任状态（`public_key` 不可变、`status`/资格、
  `added_revision`、单调性记录；未见过的后继/墓碑仅从经认证追赶学习）、引导包/清单中携带的
  主机策略/密码票据公钥元数据、设备 id/kind、DNS 规则、引导包指纹、按主体最高
  `sequence`/`revision`/内容摘要、按目标已接受证书的 `revision`/`certificate_id`，以及
  本地根注册表（不透明 `local_root_id` → 用户选择的文件夹路径）。**机密材料**——订阅令牌、
  成员/认证密钥、配对/设备密钥、SSH P-256 签名器句柄/密钥、VNC 凭证、日志定位符 AEAD 密钥，
  以及加密日志中的主机 `transfer_id`/续传能力——仅存在于操作系统 vault/CNG/Secret Service
  中；管理会话 Cookie/CSRF 令牌仅存在于进程内存中。如果操作系统 vault 不可用，持久化会被
  拒绝，引导按 fail closed 处理；令牌绝不回退到应用数据文件（R2-12）。日志定位符字段仅
  使用 vault 持有的 AEAD 密钥加密存储；任何明文文件路径/文件名或主机内部临时文件名都不会
  进入日志元数据、日志或诊断。当桌面应用运行受管主机的 host-agent 时，主机代理的权威
  主机策略/密码票据 pin 仅持久化在其受保护的 `policy-keys.json` 状态中（§10.1/§10.2），
  而不在桌面应用数据中。
- **管理 API 与 Fresh：** Rust 拥有到固定 `origin` 的 HTTP 客户端，使用固定 scheme/host、
  禁止重定向、不读取环境变量代理、系统 TLS 验证、响应大小上限、请求超时、内存 Cookie 罐
  + CSRF 令牌，以及镜像 v1 API 的白名单路由表（包括 `POST /api/v1/session/step-up`）。
  不接受来自 WebView 的管理 URL。Rust 持有 `fresh_until`/认证方式；`session.state` 报告
  `fresh`/`fresh_until`，设备密钥登录永远不是 Fresh。`api.request` 原样返回
  `403 fresh_login_required`，使共享 UI 打开 step-up 对话框、保留草稿、调用 `auth.step_up`
  并重试操作一次；密码/TOTP 作为一次性输入转发，绝不返回/记录。在会话有效时，step-up
  的错误密码/TOTP/重放 TOTP（`403 step_up_failed`）和限流（`429 rate_limited`）原样返回
  并留在对话框内：Rust 保留 Cookie、CSRF 令牌、会话、`fresh_until` 和待处理草稿，不发出
  认证状态过期事件。只有 `401 session_invalid` 清除 Rust 会话/Cookie/CSRF/新鲜度状态并
  发出认证状态过期事件；API 分派按端点 + 问题码进行，绝不是"所有 401"。step-up 成功保留
  会话 id/Cookie/CSRF 并更新 `fresh_until`。设备密钥登录在 Rust 中实现（操作系统 vault/
  CNG 中的不可导出密钥），并作为配对的一部分注册 SSH P-256 密钥；主机代理直接接受该
  P-256 密钥。
- **DNS / Overlay：** 桌面端根据已验证的加入/最终配置配置本地 mesh 网络服务
  （sing-box/系统服务），并仅通过 Overlay 解析 `admin.<domain>`/`internal`。Headscale 是
  节点寻址的权威；网络服务在加入和最终配置之间保持一个持久的 Tailscale 状态目录。
  WebView 无需直接访问控制面。本地网络状态命令报告服务状态、配置阶段（`join`/`final`）、
  `egress_available`（pending 与 active）以及实际采纳地址（事件驱动；轮询回退 ≥30 秒）；
  `network.refresh` 仅在已验证配置的配置哈希变化时重启。`egress_available:false` 的最终
  配置以仅 Overlay 方式运行，不提供虚假出口；在带 `egress_available:true` 的订阅配置通过
  验证并应用后，状态刷新为显示出口可用。

### 9.3 Tauri 命令面（规范性分类）

所有命令在 Rust 中校验参数类型/边界，返回类型化错误（`code`、`message`、`retryable`、
可选 `details`），绝不对畸形输入 panic，绝不记录机密。

| 分组 | 命令（概念性） | 备注 |
|---|---|---|
| 信任/引导 | `bundle.inspect`、`bundle.fetch`、`bundle.apply`、`profile.state`、`onboarding.retry_final`、`trust.status`、`trust.reset` | `inspect` 校验模式/签名/有效期/用途/`headscale_url`/带状态的授权密钥对象/`bootstrap_id`（32 位小写十六进制）/定位符绑定以及针对完整已签名引导包字节的完整指纹 `f`，并返回指纹摘要而不持久化；`fetch` 仅在显式确认后通过受保护的物理套接字执行非消费式定位符查询（无 Cookie/令牌/请求体/重定向，≤8 KiB，统一 404 不区分设备状态，无自动重试循环）；`apply` 要求显式确认标志，消费待注册引导包一次（首次 `/sub`），并驱动 join→final；`profile.state` 报告阶段/订阅元数据和 `egress_available`；`trust.status` 报告 fail closed/隔离指引 |
| 会话/管理 API | `api.request`（白名单方法+路径 id）、`auth.login`、`auth.login_device_key`、`auth.step_up`、`auth.logout`、`auth.register_device_key`、`session.state` | Rust 注入 Cookie/CSRF 并持有 `fresh_until`；WebView 仅接收响应体/状态/问题（包括 `403 fresh_login_required`）；step-up 保留会话 id/Cookie/CSRF，并让 `403 step_up_failed`/`429 rate_limited` 留在对话框内；只有 `401 session_invalid` 清除 Rust 会话；无任意 URL 方法，无凭证回读 |
| 清单 | `inventory.get_verified`、`inventory.subscribe_updates`（事件） | Rust 使用持久化的带状态授权信任状态验证 `{payload:<object>, signatures}` 信封，仅允许来自预先存在合格签名者的未见 kid 经认证追赶，以及对已见 kid 的仅向前转换/墓碑（见证签名绝不增加信任），校验主体、`revision`/`sequence`/`content_digest`、有效期以及目标证书 `revision`/`certificate_id`（仅 active/retiring/verify_only 验证密钥）；返回已验证摘要 + 相关差异；拒绝回滚/未知密钥/自相矛盾（equivocation）并发出 fail closed 状态 |
| 网络 | `network.status`、`network.refresh` | 报告服务状态、配置阶段（`join`/`final`）、`egress_available`（pending 与 active）、实际 Headscale 分配的地址；`refresh` 仅在配置哈希变化时重启；订阅获取使用受保护的物理套接字；无固定控制/出口端点，pending 时无虚假出口端点 |
| 远程桌面 | `remote.prepare`、`remote.connect`、`remote.disconnect`、`remote.set_capture`、`remote.set_cadence`、`remote.send_clipboard`、`remote.read_clipboard`、`remote.reset_password`、`remote.forget_password` | `remote.prepare`/`remote.connect` 验证清单/目标证书，并打开到 host-agent `:22380` 的进程内 `russh` 通道；凭证/派生/vault/VncAuth 全部在 Rust 中（ADR-0009）；WebView 仅接收视口和临时回环 WebSocket 桥 URL + 单次使用令牌，并在 Rust 完成 VncAuth 后仅以 `None` 安全级别加载打包的修补版 noVNC 构建；无 `direct-tcpip`，凭证不经过 IPC |
| 文件 | `files.connect`、`files.list`、`files.enqueue`、`files.control`、`files.manage`、`files.set_rate_limit`、`files.pick_local_folder`、`files.reselect_root`、`files.disconnect` | 传输使用主机 `ownmesh-transfer` 子系统（begin/resume/write/commit/abort/status），加路径受限的 `sftp` 和固定 `file-op`；主机分配 `transfer_id`/临时文件名，客户端绝不发送临时路径；通过 Tauri Channel 节流报告进度；原生选择器返回不透明 `local_root_id`；加密日志定位符，包括加密的主机 `transfer_id`/续传能力；`reselect_root` 重新绑定缺失的根并在续传前验证绑定/前缀；主机传输过期 → 重新开始，不匹配/恶意 → 通用 fail closed；所有路径/授权在 Rust 中重新检查 |
| 偏好/诊断 | `prefs.get/set`、`diagnostics.copy`、`app.version`、`updater.check` | 仅非机密；诊断信息脱敏 |

远程桌面数据流（ADR-0009）：

1. WebView 调用 `remote.prepare(deviceId, mode)` → Rust 验证已签名清单信封（
   `{payload:<object>, signatures}` 对象，带状态的授权密钥、预先存在的受信任 active/retiring
   签名者、被忽略的见证签名、来自预先存在合格签名者的未见 kid 经认证追赶及对已见 kid 的
   仅向前转换/墓碑、主体、有效期、`sequence`/`revision`/`content_digest`）、授权、在线
   状态以及目标证书（`revision` 严格高于该目标上次接受的值或精确重放；`certificate_id`
   为 32 位十六进制标识符，绝不排序）。它使用操作系统 vault/CNG 中不可导出的 P-256
   `Signer`，向证书中 host-agent 的 Overlay 地址 `:22380` 打开进程内 `russh` SSH 连接；
   主机密钥必须匹配已签名证书的 `ssh_host_fingerprint`（无 TOFU 信任库、磁盘上无密钥文件、
   无外部 SSH 二进制、无临时密钥文件）。它直接请求 `ownmesh-rfb` 子系统并返回
   `session_id` + 已接受模式（`view|control`）。Host-agent 接受 P-256 密钥，并在每个通道上
   执行自己的策略守卫和授权租约。
2. Rust 通过**原生**提示（而非 WebView）询问 VNC 口令，或从操作系统 vault 读取精确绑定的
   口令；派生 8 字节 VncAuth 凭证（`PBKDF2-HMAC-SHA256`，600,000 次迭代，salt
   `ownmesh/desktop/v1/{peer_id}`，dkLen 6，base64url-nopad；旧式 8 个可打印 ASCII 原样
   使用），派生后清零口令，并通过该 `ownmesh-rfb` 通道与真实目标执行 RFB 3.8/VncAuth。
   主机代理将 VncAuth 端到端中继到仅回环的 VNC 监听器，且绝不暴露直接套接字；不存在到原始
   VNC 的通用转发路径。客户端无法访问原始 VNC。VncAuth 在 Rust 中终结后才将任何流交给桥/
   noVNC；口令和派生凭证绝不跨越 IPC 或到达 noVNC。
3. 当 `SecurityResult == 0` 时，Rust 启动绑定到 `127.0.0.1:<ephemeral port>` 的临时仅回环
   **WebSocket** RFB 桥，并要求随机单次使用 256 位令牌（30 秒兑换窗口；由打包的修补版
   noVNC 作为 URL 查询参数接受；常量时间比较，使用后失效，绝不记录日志，并在诊断/错误中
   脱敏）。桥校验 `Host`（`127.0.0.1:<port>`）和 `Origin` 是否匹配编译时确定的 Tauri
   应用源白名单，仅接受一个客户端，并在客户端断开、会话结束、WebView 导航、策略变化、授权/
   撤销或租约过期时立即关闭。Rust 仅向 WebView 返回桥 URL + 令牌；WebView 绝不接收口令或
   派生的 VNC 凭证，且仅加载固定的第一方修补版 noVNC 构建（§9.5）。noVNC 以 `None` 安全
   级别通过 WebSocket 连接（VncAuth 已在 Rust 中终结）；Rust 强制执行认证后 RFB 帧格式/
   边界/编码/更新节奏策略。修补版 noVNC 和移动端原生解码器使用固定的规范像素格式和编码
   白名单（G3-05）：在 `SetEncodings` 和首个 `FramebufferUpdateRequest` 之前，客户端发送
   `SetPixelFormat`（类型 0，20 字节，零填充），参数为 32 bits-per-pixel、depth 24、
   little-endian（big-endian 标志 0）、true-colour 1、红/绿/蓝最大值 255、移位 16/8/0、
   alpha 忽略/为零，并相应解码 RGB（不交换红/蓝）；任何其他格式都被拒绝/关闭。
   `SetEncodings` 仅提供 Raw（0）、CopyRect（1）、Hextile（5）、Tight（7）且仅过滤器类型
   0–4、DesktopSize（-223）、ExtendedDesktopSize（-308）、Fence（-312），以及仅当会话
   授予剪贴板时的文本/剪贴板扩展；Continuous Updates（-313）、Tight JPEG/PNG 子编码、
   QualityLevel/CompressLevel、ZRLE/TRLE 和未知编码绝不提供。补丁改变固定上游版本在线上
   边界发出的内容/提供的项目（替换上游的 RGB 移位 0/8/16 并移除禁止的编码），且绝不发送
   `EnableContinuousUpdates`。
   host-agent RFB 守卫对每个客户端保持严格：`SetPixelFormat` 仅在查看和控制下允许为精确的
   20 字节规范消息（零填充，移位 16/8/0）；`SetEncodings` 提供项必须为上述白名单形式；
   `FramebufferUpdateRequest`、`Fence` 以及受门控的
   `KeyEvent`/`PointerEvent`/`ClientCutText` 在白名单中；`EnableContinuousUpdates` 和不支持/
   畸形消息、像素格式或编码提供项均被拒绝/关闭并记录审计；守卫独立依据已认证主体和已签名
   策略强制查看/控制/剪贴板权限。
4. 输入所有权由 Rust 捕获/焦点钩子加 WebView 所有权状态机控制；打包的修补版 noVNC 通过
   回环 WebSocket 发送 RFB 指针/键盘事件，Rust 在其中按帧合并指针移动，绝不丢弃/合并键盘
   事件，并拒绝仅查看会话的输入。失焦/最小化/隐藏时释放捕获并发送按键/按钮释放。
5. 剪贴板（控制 + 已授予）：仅显式复制/粘贴操作；Rust 通过平台适配器读写本地剪贴板；
   RFB 文本扩展帧格式在 Rust 中校验；修补版 noVNC 仅在授予剪贴板时提供文本扩展，host-agent
   守卫仅在 `remote=control && clipboard=true` 时接受 `ClientCutText`/`ServerCutText`；
   ≤64 KiB UTF-8；无后台剪贴板访问。
6. **节奏（G1-23、G3-05）：** 1.x 绝不协商、请求或启用 RFB Continuous Updates：修补版
   noVNC 绝不发送 `EnableContinuousUpdates`，即使服务端声明（-313）也忽略/绝不启用；Rust
   仅为安全目的解析服务端消息。Smooth/Balanced/Low 带宽分别以 60/30/15 次请求/秒的节奏
   发送增量 `FramebufferUpdateRequest`；实际 FPS 可能更低，HUD 将请求节奏与实际 FPS 分开
   标注。该路径仅支持无损（仅允许的编码）；不存在分辨率/压缩质量控制，固定的规范
   `SetPixelFormat` 是协议基线而非用户质量设置。
7. 在发生**相关**变化（授权/目标/密钥内容、撤销、证书替换、主机策略变化或授权租约过期）
   时，Rust 重新验证并立即结束会话：关闭 WebSocket 桥/noVNC 连接、关闭 SSH 通道、清零状态，
   并发出类型化停止原因；WebView 显示"权限已更改——会话已结束"并返回设备详情。具有相同
   相关内容的无关按主体清单刷新不会中断会话。
8. 重连：仅在前台且有已存储凭证时针对意外传输中断进行；Rust 重新验证清单并打开新的
   host-agent 通道 + 租约，随后 WebView 要求显式"继续控制"。认证拒绝返回类型化原因；UI
   将原生/可信提示保持在流程内。

文件传输数据流：

- **传输与子系统：** Rust（`mesh-core::transfer`）或共享 Go 引擎在到 host-agent `:22380`
  的进程内 SSH 连接上打开通道（或复用通道），验证授权（`files=read|write`）、目标证书
  修订号、主机密钥以及通道所有权/租约。传输使用主机代理白名单中的 `ownmesh-transfer`
  子系统（二进制/帧式 RPC：`begin`、`resume`、`write`、`commit`、`abort`、`status`）。
  路径受限的 `sftp` 仅用于常规文件的浏览/列表/stat/读取，固定 `file-op` 用于 mkdir、无
  替换 rename/move、单文件复制以及按 03 §7.1 的 trash/restore；原始 SFTP 和固定 `file-op`
  拒绝隐藏/临时/内部名称，且无法读取、重命名或删除另一传输的临时/回收站元数据。客户端
  绝不发送 `.ownmesh-part-*` 或 `.ownmesh-trash*` 路径。不存在 shell、任意 exec 或
  `direct-tcpip`。
- **上传协议：** `begin(principal, dest_rel_dir, dest_name, size, source_mtime_ns,
  chunk_size)` 绑定到已认证 SSH 主体、当前文件授权、目标根、目的地（存在/不可覆盖）和
  源元数据。主机分配不透明的 128 位 `transfer_id` 及目标目录中的随机临时文件名
  `.ownmesh-part-<uuid>`（0600/独占），并返回 `transfer_id` 及服务端限制。主机在 host-agent
  的受保护状态中持久化最小传输记录（transfer_id、主体/设备 id、账号、目标根哈希、适当
  保护/哈希的目的地路径、临时文件名、源大小/mtime、过期时间、状态）；记录按策略过期/
  清理。`resume(transfer_id/binding capability, source metadata)` 仅接受来自同一已认证
  主体/设备绑定及相同目的地/根的请求，并返回服务端观测到的已提交字节数和前缀摘要能力；
  其他主体或临时 id 按 fail closed 拒绝且不产生提示信息。`write(transfer_id, offset,
  bytes)` 流式写入有界分块；`commit` 关闭、刷新/fsync、回读并在主机侧校验 SHA-256，然后
  以原子无替换方式重命名到用户可见目的地；`abort` 删除临时文件；`status` 返回进度/前缀
  摘要。主机验证回读带宽会被记录（客户端限速仍仅调节有效载荷）。
- **下载协议：** 远程侧仅通过 SFTP/file-op 读取常规文件；客户端在用户选择的根（或平台缓存）
  中写入客户端本地临时文件，并使用加密定位符注册表，验证本地回读 SHA-256 及远程大小/
  mtime，然后原子发布（桌面端无替换重命名；移动端经验证复制到所选文档）。客户端不提供
  任何主机临时路径。
- **队列：** 每个工作区最多同时一个活动上传和一个活动下载（活动总数 ≤2），后续文件进入
  有界 FIFO 队列（深度 32）；64 KiB 分块（支持时最大 256 KiB），令牌桶限速预设
  （Unlimited、256 KiB/s、1 MiB/s、4 MiB/s、10 MiB/s）仅调节有效载荷流式传输。验证回读/
  哈希以原生速度运行且不受限速；上传回读使用额外线上带宽，并在诊断中报告（R2-10）。暂停
  在分块之间生效并保留主机传输会话；取消向主机发出 `abort(transfer_id)`（主机删除其临时
  文件）；进度事件 ≤8 次/秒（125 毫秒），字节/速度/ETA 在 Rust/Go 中计算。
- **本地根与日志（G1-17、G2-11）：** 原生文件夹选择器在应用数据本地根注册表中注册不透明
  `local_root_id`（文件夹路径以根 id 为键；远程根使用 `remote_root_id`）。应用数据
  `transfers-v1/<journal_id>.json` 下符合 `contracts/protocol/transfer-journal.schema.json`
  的单一日志模式存储 `local_root_id`、加密的本地/远程相对定位符、`binding_hash`、
  `source_mtime_ns`、`source_size`、`chunk_ranges`、`prefix_sha256`、上传用的加密主机
  `transfer_id`/续传能力，以及按 03 §7.3 的状态。路径和主机传输 id 使用保存在操作系统
  vault 中的应用本地 AEAD 密钥加密；日志元数据、日志或诊断中不存储任何明文路径、文件名或
  主机临时文件名。主机自有的临时文件名绝不离开主机状态。
- **续传、过期与重新选择：** 重启/续传时，Rust 解析根注册表、解密定位符并验证
  `binding_hash`、大小/mtime 和 `prefix_sha256`。对于上传，它使用加密的 `transfer_id`
  在同一已认证主体/设备绑定及目的地/根下调用主机 `status`/`resume`；如果主机传输记录已
  过期或缺失、服务端观测到的前缀/大小/mtime 不匹配，或主机因主体/绑定不匹配按 fail closed
  处理，则该项无法续传，从头重新开始，并显示通用的"传输会话已过期——重新开始"提示（绝不
  透露另一传输或临时路径）。如果本地根或权限授权缺失/过期，日志状态首先变为
  `needs_reselect`，UI 提示用户重新选择文件夹/文件；仅当重新计算的绑定哈希和前缀摘要匹配
  时才继续，否则从头重新开始并给出提示。在用户选择根之前，仅凭日志元数据绝不透露加密
  路径。下载续传在继续前验证本地加密暂存定位符、前缀哈希和远程大小/mtime；不匹配则从头
  重新开始。
- **有界孤儿清理：** 主机传输记录/临时文件按主机策略过期并清理；客户端启动清理仅扫描日志
  中引用的本地暂存定位符（绝不任意递归扫描，绝不扫描主机临时路径），若定位符不可用，则
  该日志/孤儿被标记为稍后清理并展示给用户（绝不静默删除引擎暂存命名空间之外的用户数据）。
- **测试：** 真实上传/回读/续传/提交/中止；恶意对端无法通过 `ownmesh-transfer`、原始 SFTP
  或 `file-op` 访问另一主体的 `transfer_id`/临时文件；过期/清理；客户端崩溃/续传；提交时
  冲突保持目的完整。Android/HarmonyOS 通过共享 Go 引擎实现相同状态机和 `ownmesh-transfer`
  客户端（按 G1-18 的借用并复制 fd ABI），并拥有各自的持久化根注册表（SAF 树 URI /
  文档选择器授权）和相同的 `needs_reselect` 用户体验。

### 9.4 安全加固与可靠性

文件浏览使用独立 SSH 连接，要求当前有效签名库存授予 `files=read` 或 `files=write`。桌面端仅通过 SFTP 浏览目录。`remote_root_id` 只在对应会话内有效，不能用于选择本机根目录。客户端在每次列目录前后检查目标和权限，遇撤权、过期、注销或重置即丢弃结果。每次列目录最多返回 4096 项，超时为 12 秒。路径沿用主机代理的可移植相对名称规则。

本机目录注册从原生目录选择器开始。一次性 `selection_id` 在 120 秒后过期，绑定到新增根目录或重新选择指定的已有 `root_id` 操作。渲染端提交该凭据后获取持久化的不透明本机根目录标识。渲染端传入的绝对路径不能授权访问。


- Tauri 能力为空/最小权限；除显式命令外，不向 WebView 暴露 shell、HTTP、FS、对话框插件。
  生产 CSP 仅允许 self、data/blob 图像、IPC 以及回环 WebSocket RFB 桥。CSP：
  `connect-src 'self' ipc: http://ipc.localhost ws://127.0.0.1:*`（无其他网络源，无通配
  主机）；`script-src 'self'`；`style-src` 按 §6。导航白名单防止 WebView 导航离开；
  `on_navigation` 拒绝外部 URL；外部链接仅能通过显式命令在系统浏览器中打开。
- **回环 WebSocket 桥加固（G1-16）：** 仅在 `127.0.0.1` 的临时端口绑定；要求 30 秒内的
  单次使用 256 位令牌（打包的修补版 noVNC 接受 URL 查询参数），原子消费，常量时间比较，
  并在日志、崩溃报告和复制诊断输出中脱敏；依据精确编译的 Tauri 应用源白名单校验 `Host`
  （`127.0.0.1:<port>`）和 `Origin`，不放宽通配/CORS；仅接受一个客户端；在断开、导航、
  策略变化、撤销、授权租约过期或会话结束时立即关闭。**G3-05 集成测试**在 **Windows 和
  Linux 上带生产 CSP 的发布版 Tauri WebView** 中，通过 Rust 回环 WebSocket 桥和真实的
  host-agent 守卫，针对真实的 TightVNC 和 TigerVNC 服务器运行**实际打包的修补版 noVNC**：
  断言精确的 `SetPixelFormat` 字节（20 字节消息、零填充；32 bpp、depth 24、little-endian、
  true-colour 1、最大值 255、移位 16/8/0）、精确的 `SetEncodings` 列表（Raw/CopyRect/
  Hextile/Tight 过滤器 0–4、DesktopSize -223、ExtendedDesktopSize -308、Fence -312、
  仅授予剪贴板时的文本扩展）、不存在任何 Continuous Updates 提供项（-313）及
  `EnableContinuousUpdates`、首帧颜色正确且红/绿/蓝数值正确、Smooth/Balanced/Low 下的请求
  节奏（60/30/15）以及双向剪贴板门控。它们还断言错误来源和错误令牌握手被拒绝、拒绝第二个
  客户端、非规范 `SetPixelFormat` 及恶意/不支持消息关闭会话、导航离开关闭桥、策略变化关闭
  活动会话，并且令牌和 VNC 凭证均不出现在 IPC 回读、日志或诊断中。固定上游版本获取 +
  确定性补丁应用/构建检查在 CI 中运行，并在校验和/补丁漂移时失败（§9.5）。
- **凭证不经过 IPC：** 密码/口令、TOTP 密钥、派生的 VNC 凭证、Cookie、CSRF 令牌、订阅
  令牌和私钥绝不返回给 WebView。唯一跨越 IPC 的桥能力是临时回环 URL + 单次使用桥令牌
  （对任何远程服务均无效）；原生密码提示和 Rust vault/派生/VncAuth 路径是强制性的
  （ADR-0009）。
- 单实例插件；第二次启动聚焦窗口。通过 `tracing` 记录到平台应用数据日志文件（按大小滚动，
  含脱敏层）；崩溃/panic 钩子记录脱敏报告；脱敏层从日志、错误和诊断中移除凭证、认证头、
  Cookie/CSRF、桥 URL 查询令牌、剪贴板文本、文件名/路径和本地根路径。将命令路径中的
  `Mutex::lock().unwrap()` 替换为可容忍 poison 的错误处理。
- 错误分类采用类型化错误码（例如 `TRUST_ANCHOR_MISMATCH`、`INVENTORY_EXPIRED`、
  `GRANT_DENIED`、`TRUST_ROLLBACK`、`TRUST_KEY_UNKNOWN`、`TRUST_EQUIVOCATION`、
  `CERT_REVISION_STALE`、`HOST_KEY_MISMATCH`、`AUTH_REJECTED`、`SESSION_INVALID`、
  `STEP_UP_FAILED`、`FRESH_LOGIN_REQUIRED`、`BUNDLE_CONSUMED`、`BUNDLE_INVALID`、
  `DEVICE_STATE_INVALID`、`VERIFIER_UPGRADE_FAILED`、`TRANSPORT_LOST`、
  `TRANSFER_EXPIRED`、`TRANSFER_FORBIDDEN`、`JOURNAL_RESELECT_REQUIRED`、
  `PATH_REJECTED`、`RATE_LIMITED`、`RESTORE_QUARANTINE`、`MAINTENANCE_IN_PROGRESS`），
  映射到 WebView 中本地化的 UI 文案；`details` 绝不包含机密、内部临时/回收站路径或另一
  传输的标识符。
- **恢复/信任 fail closed：** 如果已验证清单呈现未知授权密钥（且不是通过来自预先存在合格
  签名者的经认证追赶负载引入）、反向/未授权的密钥状态转换、自相矛盾（equivocation）、
  低于已持久化的 `revision`/`sequence`，或控制面报告隔离/引导状态，Rust 停止接受文档、
  清除已验证快照、结束活动会话、保留本地状态用于诊断，并显示"服务器信任已变更或实例已被
  恢复——请导入新引导包"。它绝不在首次使用信任（TOFU）时采纳新密钥、绝不从见证签名推导
  信任、绝不复活已墓碑化密钥、绝不重置高水位标记，也绝不用未签名数据恢复运行；恢复路径是
  运维人员核对后重新注册/重新引导。在支持的 overlap/catch-up 窗口内的常规轮换是透明的，
  绝不显示此状态；离线超过支持窗口则需要新引导包。
- 发布构建配置：`opt-level = 3`、`lto = "thin"`、`codegen-units = 1`、
  `strip = "symbols"`；启动/RSS 测量和门禁由 `11-performance-engineering.md` 维护；无
  遥测。
- 更新器：官方构建使用依据产品发布密钥验证的已签名更新清单；未签名/社区构建显式显示
  "未签名版本——需手动更新"状态，且绝不静默自更新。在平台提供事件时，托盘状态为事件驱动，
  否则 ≥30 秒轮询；托盘菜单（打开、网络状态、退出）保持精简。
- 远程桌面密码重置使用控制面的密码票据流程，采用独立密钥、原生确认对话框、host-agent
  固定的 `rotate-password` exec 请求，且仅在目标支持时执行。授权响应为统一票据信封
  `{ticket:{payload:{v:1, source_id, target_id, challenge, expires, issued_at},
  signatures:[{kid,signature},...]}, expires_at}`，由 active 以及重叠期内**每个** retiring
  密码票据密钥（MUST；负载对象不含 `kid`；kid 位于信封签名中）对
  `OwnMesh desktop password v1\n || RFC8785(payload_object)` 签名。主机使用与主机策略相同
  的接受规则验证——至少一个有效签名来自持久化、预先存在的固定密码票据密钥；未知/未固定
  的见证签名被忽略；畸形/重复 kid/未知字段/无效密钥对象信封及负载/pin 不匹配按 fail
  closed 处理——并在轮换 VNC 凭证前检查不可变的 `target_id`/`source_id`、有效期、单次
  使用以及活动控制授权。它绝不通过 IPC 返回 VNC 密码，也绝不更改操作系统账号密码。

### 9.5 固定版本 noVNC 补丁、许可与构建（G3-05）

- **固定上游：** `contracts/version.json` 固定精确的上游 noVNC 发行版（当前为 v1.7.0）和
  源码完整性哈希。第一方文件位于 `apps/desktop/third_party/novnc/`：`UPSTREAM_VERSION`、
  上游 MPL-2.0 `LICENSE`/`NOTICE` 及修改声明、窄范围补丁文件、确定性构建脚本，以及供桌面
  远程功能使用的生成修补后 bundle。修补源码在仓库和发行源码包中提供。打包的桌面应用必须
  只使用该修补构建；未经修改的上游 noVNC 绝不导入、打包或发布。CI 检查固定标签/源码哈希、
  确定性地应用并比对补丁、从头构建，并在打包的远程 chunk 引用任何其他 noVNC 源码时失败。
- **补丁范围（最小化，无无关分叉）：**
  1. `SetPixelFormat` 发出精确的规范格式：类型 0、20 字节、零填充、32 bpp、depth 24、
     little-endian（big-endian 标志 0）、true-colour 1、最大值 255、红移位 16、绿 8、
     蓝 0、alpha 忽略/为零，并调整解码/颜色转换以将红解释为移位 16、蓝解释为移位 0
     （对测试图案和真实 TightVNC/TigerVNC 服务器均色彩正确；绝不使用上游的移位 0/8/16）。
  2. `SetEncodings` 仅提供 Raw（0）、CopyRect（1）、Hextile（5）、Tight（7）且 Tight
     过滤器类型仅 0–4、DesktopSize（-223）、ExtendedDesktopSize（-308）、Fence（-312），
     以及仅当会话授予剪贴板时的文本/剪贴板扩展。它绝不可提供 Continuous Updates（-313）、
     Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 或未知编码；不支持的
     服务端提供项按协议忽略/关闭。
  3. 绝不发送 `EnableContinuousUpdates`，即使服务端声明也绝不请求或启用 Continuous
     Updates；更新使用增量 `FramebufferUpdateRequest`，Smooth/Balanced/Low 分别按
     60/30/15 的节奏发送（实际 FPS 单独报告且不作保证）。
  4. VncAuth 完全留给 Rust：Rust 核心在认证后的流到达桥/noVNC 之前终结 VncAuth；任何凭证
     或认证消息都不跨越 IPC 或到达 noVNC，noVNC 以 `None` 安全级别连接。
- **许可与发布：** MPL-2.0 声明、上游源码引用/提供以及 OwnMesh 补丁文件随桌面包和发行
  源码包一同发布，并列入 `THIRD_PARTY_NOTICES.md`（`13-open-source-governance.md`）；
  保留文件级修改声明。更新固定版本需要重新基于窄补丁、重新运行确定性补丁检查，并重新运行
  §9.4 中的真实服务器 WebView 测试。
- **测试：** 实际打包的修补版 noVNC（由固定标签 + 补丁构建）通过 Rust 回环桥和真实
  host-agent 守卫，针对真实的 TightVNC 和 TigerVNC 服务器运行：精确的 `SetPixelFormat`
  字节（移位 16/8/0）、精确的 `SetEncodings` 列表、无 Continuous Updates 提供项/
  `EnableContinuousUpdates`、首帧红/绿/蓝正确、各质量预设下的请求节奏、剪贴板门控，以及
  在 Windows/Linux 上带生产 CSP 的发布版 WebView 运行。移动端原生解码器编译相同的允许
  编码/格式，跨语言测试使用共享 RFB 向量（`12-quality-testing-release.md`）。

## 10. 受管主机服务

### 10.1 共享主机代理（`services/host-agent`）

- 原 Windows 和 Linux 主机实现被一个带平台适配器的 Go 代码库取代。它仅在主机由 Headscale
  分配的 Overlay 地址 `:22380` 上运行**进程内 SSH 服务器**（`x/crypto/ssh`）（mesh 防火墙/
  ACL 仅允许 Overlay 客户端）；仅使用公钥认证，接受桌面/移动客户端签发的 P-256 设备密钥。
  不安装或管理独立的 SSH 守护进程、密钥文件授权存储或强制命令门控。
- **仅白名单通道：** SFTP 会话子系统 `sftp`（以目标根为限制，采用 os.Root 风格约束，仅
  浏览/列表/stat/读取常规文件，不可覆盖，拒绝 ADS/reparse/隐藏/保留名称，包括隐藏/临时/
  内部名称，带配额/限制）；主机自有的 `ownmesh-transfer` 子系统（二进制/帧式 RPC：
  `begin`、`resume`、`write`、`commit`、`abort`、`status`；主机分配不透明 128 位
  `transfer_id` 及目标目录中的随机 `.ownmesh-part-<uuid>` 文件名，持久化最小的主体/根/
  目的地/源/过期记录，仅接受来自同一已认证主体/设备绑定及根的续传，返回服务端观测到的
  已提交字节/前缀摘要，通过主机侧回读验证 SHA-256，并以原子无替换重命名提交，中止/过期时
  删除临时文件）；RFB 中继子系统 `ownmesh-rfb`；以及固定的 `file-op`、剪贴板和密码轮换
  exec 请求（mkdir、无替换 rename/move、单文件复制、主机管理的隐藏回收站下的 trash/
  restore）。原始 SFTP 和固定 `file-op` 拒绝隐藏/临时/内部名称，且无法读取、重命名或删除
  另一传输的临时或回收站元数据；客户端绝不发送临时路径。通用 `direct-tcpip`、`shell`、
  任意 exec、代理/X11 转发以及远程/Unix 转发均不实现并被拒绝。连接数限制（8）、握手超时
  10 秒、空闲 3 分钟、生命周期 8 小时，所有这些均受下方授权租约约束。
- **通道所有权与原始 VNC 隔离：** 每个通道/exec 请求都归已认证的 SSH 主体所有并由代理
  跟踪。原始 VNC（Windows 上为 UltraVNC，Linux 上为 X0tigervnc）保持仅回环于
  `127.0.0.1:5900`（Unix 套接字或仅限 host-agent 服务 UID/组的回环 TCP），主机防火墙
  阻止来自 Overlay/局域网的 5900。任何客户端都无法访问原始 VNC；原始 VNC 没有客户端可达
  的网络监听器。
- **RFB 策略守卫：** `ownmesh-rfb` 在主机代理内部终结。VncAuth 端到端转发到本地 VNC
  服务器（桌面端 Rust 作为客户端仍终结/验证 VncAuth）；认证后代理解析 RFB 3.8 客户端消息，
  并为该主体执行当前已签名策略。它明确允许并校验查看和控制下的 `SetPixelFormat`（类型 0）：
  精确长度 20、零填充，且仅限客户端契约规定的固定 32-bpp 真彩色格式（32 bits-per-pixel、
  depth 24、big-endian 标志 0、true-colour 1、红/绿/蓝最大值 255、移位 16/8/0、alpha
  忽略/为零）；任何其他像素格式都被拒绝/关闭。它对每个客户端（桌面修补版 noVNC 和移动端
  原生解码器）保持严格，并依据白名单校验 `SetEncodings` 提供项：Raw（0）、CopyRect（1）、
  Hextile（5）、Tight（7）且仅过滤器类型 0–4、DesktopSize（-223）、ExtendedDesktopSize
  （-308）、Fence（-312），以及仅当会话授予剪贴板时的文本/剪贴板扩展；Continuous Updates
  （-313）、Tight JPEG/PNG 子编码、QualityLevel/CompressLevel、ZRLE/TRLE 及未知编码提供项
  会拒绝/关闭中继并记录审计。其白名单还覆盖 `FramebufferUpdateRequest`、`Fence` 以及受
  门控的 `KeyEvent`/`PointerEvent`/`ClientCutText`；`EnableContinuousUpdates` 和不支持或
  畸形的消息被拒绝/关闭。仅查看授权在出现任何 `KeyEvent`、`PointerEvent` 或
  `ClientCutText` 时拒绝并关闭；控制授权允许输入；`ClientCutText`/`ServerCutText` 仅在
  `remote=control && clipboard=true` 时启用；畸形/不支持的消息关闭中继并记录策略违规
  审计。RFB 中继策略、通道所有权和会话生命周期均绑定到已验证的策略租约。
- **策略租约、验证与密钥轮换（G3-03）：** 代理在目标认证下（来源 Overlay 地址映射到活动
  `targets` 行；无会话 Cookie，也无按目标令牌）每 15 秒（最长 30 秒）轮询
  `GET https://internal.<domain>/internal/v1/host-policy?nonce=`。请求携带新的 32 位小写
  十六进制 nonce；响应是统一 JSON 对象信封
  `{payload:<object>, signatures:[{kid,signature},...]}`，其中负载为 `02` §7.5/`04` §3.3
  的规范对象（负载内不含 `kid` 字段；kid 位于信封签名中），每个签名覆盖
  `OwnMesh host policy v1\n || RFC8785(payload_object)`。服务端签发不变量是 active 主机
  策略密钥必须签署每个响应，重叠期内 active 密钥和**每个** retiring 密钥都必须签名（双签/
  多签）；主机策略密钥对象不含签名者状态字段，主机也不在本地尝试区分 active 与旧密钥。
  单一主机接受规则：代理依据其**持久化、预先存在的固定**主机策略密钥集合（密钥绑定已
  固定，验证时处于当前/未退役状态）验证至少一个有效签名；来自未知/未固定 kid 的见证签名
  被忽略（既不接受也不视为畸形）；签名编码畸形、重复 kid、未知的信封/负载字段、无效密钥
  对象、固定 kid 下签名不验证通过、未知 kid 但签名可解析却不验证通过，或负载/pin 不匹配
  均按 fail closed 处理。它从已验证负载中提取已签名的 `host_policy_keys`/
  `password_ticket_keys` 公告数组（不含签名者状态的规范密钥对象），并在应用新授权**之前**
  原子持久化更新后的 pin。`policy_revision` 仅覆盖授权；密钥集合变化不递增它。
  **持久化主机密钥固定（G3-03）：** 持久化在受保护的主机状态中：Linux
  `/var/lib/ownmesh/host-agent/policy-keys.json`（属主 root/服务 UID，`0600`，目录
  `0700`），或 Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json`（ACL 仅限
  host-agent 服务身份/SYSTEM 和管理员）。内容：模式版本、不可变的已固定主机策略和密码
  票据密钥绑定（`kid`、`purpose`、`public_key`、`not_before`、`not_after`）、状态/退役/
  墓碑记录（已移除/退役的 kid 保留为墓碑），以及最后验证的 `policy_revision`（仅展示）。
  该文件是受操作系统 ACL 保护的本地状态，并非私钥材料；写入采用临时文件 + fsync + 原子
  重命名 + 目录 fsync。安装配置仅在不存在持久化状态时提供初始 pin；启动时代理加载持久化
  状态（首次启动时文件缺失使用初始 pin；损坏按 fail closed 处理并要求重新注册），一旦
  存在持久化状态，重启绝不回退到陈旧的安装 pin。持久化 pin 在代理升级后保留；主机密钥
  指纹/目标固定相互独立且保持不变。授权、对端列表和租约截止时间仅存于内存；每次重启后，
  代理使用持久化 pin 获取携带新 nonce 的主机策略响应，并在新租约验证通过前拒绝所有 SSH
  （不复用陈旧授权）。备份辅助程序将主机 pin 状态视为节点本地配置（服务器备份不需要；
  若丢失可重新注册）。**单调授权租约（G2-04、G3-07）：** 每次获取在发送请求前，在包含
  挂起时间的单调时钟上记录 `fetch_start = monotonic_elapsed_clock()`（Linux
  `CLOCK_BOOTTIME`；Windows `GetTickCount64`，包含睡眠/休眠；不含睡眠的平台 API 不足以
  满足要求，必须使用恢复关闭/重试前刷新回退），验证
  `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` 及 nonce 匹配，并设置
  **租约截止时间 = fetch_start + (expires_at - issued_at)**（已签名时长）。它绝不使用
  `now_at_receipt + full TTL`，也绝不依据墙上时钟 `expires_at` 推导截止时间；本地时钟偏差
  或响应延迟不能延长授权（最长 ≤300 秒，获取开始后默认 120 秒）。刷新仅在新的携带 nonce
  的请求成功后开始新的截止时间。墙上时钟跳变对租约生命周期无影响；检测到时钟跳变、从挂起
  恢复或刷新失败时，代理立即评估单调截止时间，若已过期则在任何后续 I/O 之前关闭所有
  OwnMesh SSH 通道/中继。没有包含挂起时间的单调时钟的平台在恢复时关闭所有通道，并要求
  成功刷新后才接受 I/O（包括不含睡眠的平台时钟）。每个验证通过的响应都会续期租约，而不
  改写状态或假装授权变化。如果获取/验证失败，最后有效租约仅在其单调截止时间前保持权威；
  到期时所有 OwnMesh SSH 会话、通道和中继关闭，新的认证被拒绝（fail closed）。
  `policy_revision` 变化会立即触发通道授权检查（被移除/降级的授权在 30 秒内关闭受影响
  通道）；仅续期租约不会。被禁用/撤销的目标在可达期间的有界排空窗口内会收到已签名的空
  授权策略，否则租约自然过期。测试覆盖：仅持有旧密钥的主机在重叠期内恢复并学习新密钥；
  旧签名密钥停止后，在持久化 pin 下进行完整进程/操作系统重启，获得新租约、无需新引导包且
  无陈旧授权；状态文件缺失但安装 pin 陈旧时按 fail closed 处理；状态损坏按 fail closed
  处理；未知见证签名被忽略；畸形/重复 kid 被拒绝；退役后仍固定于旧密钥的负载被拒绝；
  Windows 和 Linux 路径/ACL/原子写入测试；使用 `GetTickCount64` 语义、在通道保持打开时
  真实挂起超过过期时间；以及针对不含睡眠的时钟的恢复关闭/刷新回退。
- **密码票据与配置（G3-03）：** 密码票据验证使用与主机策略相同的接受规则。它检查统一票据
  信封 `{ticket:{payload:{v:1, source_id, target_id, challenge, expires, issued_at},
  signatures:[{kid,signature},...]}, expires_at}`（负载对象不含 `kid`；由 active 以及
  重叠期内**每个** retiring 密码票据密钥对 `OwnMesh desktop password v1\n ||
  RFC8785(payload_object)` 签名 MUST），要求至少一个有效签名来自持久化、预先存在的固定
  密码票据密钥；未知/未固定的见证签名被忽略；签名编码畸形、重复 kid、未知字段、无效密钥
  对象、固定 kid 下签名不验证通过、未知 kid 但签名可解析却不验证通过，或负载/pin 不匹配
  均按 fail closed 处理。它在轮换 VNC 凭证之前检查不可变的 `target_id` 与已注册目标一致、
  `source_id` 位于已签名对端集合中、使用独立密码票据密钥、有效期（默认 45 秒，最长 120 秒）、
  单次使用以及活动控制授权（03 §7.1，04 §3.3/§5.7）。由 `meshctl`/安装器生成的配置提供
  设备/目标 id、Overlay 绑定地址、共享文件夹、VNC 端口、控制面内部 URL，以及初始固定的
  主机策略/密码票据密钥对象（仅当不存在持久化 `policy-keys.json` 时使用）；无个人默认值。
  不接受任何 shell、任意路径、任意转发或明文凭证。

### 10.2 平台适配器与主机注册

- **Windows 适配器：** `services/host-agent` 作为 Windows 服务运行；密码主机辅助程序通过
  带 ACL 的命名管道以 SYSTEM 运行，仅回环的 UltraVNC 监听 `127.0.0.1:5900`。持久化的主机
  策略/票据 pin 位于 `%ProgramData%\OwnMesh\host-agent\policy-keys.json`，ACL 仅限
  host-agent 服务身份/SYSTEM 和管理员，以临时文件 + fsync + 原子重命名写入（支持时加
  目录 fsync），在服务启动时、任何策略获取/SSH 授权之前加载，损坏时按 fail closed 处理；
  升级保留该文件，卸载时移除（主机 pin 状态是节点本地配置，不属于服务器备份）。参数化的
  UltraVNC 安装/管理脚本验证固定上游哈希/签名，保留 `.mesh-backup` 风格备份，并记录回滚。
- **Linux 适配器：** 同一主机代理作为用户/系统 systemd 服务运行，X0tigervnc 作为用户服务
  监听回环 `127.0.0.1:5900`；持久化的主机策略/票据 pin 位于
  `/var/lib/ownmesh/host-agent/policy-keys.json`（属主 root/服务 UID，`0600`，目录
  `0700`），以临时文件 + fsync + 原子重命名 + 目录 fsync 写入，在启动时、任何策略获取/
  SSH 授权之前加载，损坏时按 fail closed 处理，并在升级后保留。剪贴板辅助程序在图形用户
  会话中通过 `systemd-run --user` 运行，使用配置中的固定命令/路径，绝不接受任意渲染器
  输入。安装脚本是参数化的（Ubuntu 目标、配置环境变量覆盖）；1.x 明确不支持 Wayland 上的
  远程桌面，X11 seat 处理有文档说明。两个操作系统都不安装或管理独立的 SSH 守护进程或密钥
  文件授权块。
- **双角色主机注册：** `enroll-target`/`rotate-host-key` 对处于活动状态且
  `kind ∈ {client,target}` 的设备允许使用（桌面端可同时作为来源和受管主机）；控制台收集
  主机平台/传输方式以及带外验证的 SSH 主机密钥指纹，要求 Fresh（step-up），固定该指纹，
  并返回带单调 `revision` 和 `certificate_id`（32 位十六进制）的已签名目标证书。轮换签发
  更高的证书修订号，并在租约界限内关闭受影响的会话；主机代理绝不向控制台索取其 SSH 私钥
  或 VNC 密码。

### 10.3 打包与发布

- Windows：基于未签名 CI 输出构建的 NSIS 安装程序 + 便携 ZIP，离线签名（可用时使用
  Authenticode，否则标注为未签名）；固定产品名"OwnMesh"，标识符来自构建配置；开始菜单/
  托盘；卸载时保留用户数据，除非用户选择删除。
- Linux：按架构的 `.deb` + 用户级安装器（`install-user.sh`），使用已签名清单、原子版本
  符号链接、回滚、桌面入口；无个人哈希/路径；按需为 host agent/VNC 提供 systemd 用户服务。
- 构建脚本从环境变量/配置读取工具链路径并提供文档化的默认值；不提交机器专用的绝对工具链
  路径；提交锁文件；版本通过 `tools/sync_version` 同步。
- 桌面构建仅打包固定的第一方修补版 noVNC 构建，附 MPL-2.0 声明、发行源码包中的源码/补丁/
  构建脚本，以及 `THIRD_PARTY_NOTICES.md` 条目（§9.5）；绝不发布未经修改的上游 noVNC。

## 11. 迁移映射与验收

| 旧区域 | 目标 |
|---|---|
| `dashboard/web/src` 单一 App 状态、全局 CSS、静态 Tauri 导入 | 路由化/分层应用、Query + 实时 store、CSS Modules + 令牌、平台适配器、i18n |
| `desktop/src/*.rs` 单体（ssh/rfb/files/vault/input）及编译进去的对端 | 工作区 crate（`mesh-core`、`mesh-ssh`、`mesh-platform`、`ownmesh-desktop`）、运行时信任、加固的命令 |
| 旧的外部 SSH 适配器，手动固定主机密钥并使用密钥文件 | 基于操作系统 vault/CNG P-256 的进程内 `russh` + `Signer` trait；主机密钥来自已签名目标证书；`:22380` 上的白名单 host-agent 通道 |
| 旧的 Windows 主机服务，固定用户/路径/域名 | `services/host-agent` Windows 适配器：进程内 SSH、`ownmesh-rfb` 守卫、策略租约、回环 VNC |
| 旧的 Linux 主机脚本/门控及独立 SSH 守护进程 | `services/host-agent` Linux 适配器：白名单通道、策略租约、unit；无密钥文件授权块 |
| 旧的到原始 VNC 的通用转发 | 由 host-agent 策略守卫终结的 `ownmesh-rfb` 子系统；原始 VNC 仅回环 |
| 旧的在 JS 中派生并经 IPC 返回的 VNC 凭证 | Rust 拥有的提示/派生/VncAuth、带单次使用令牌的回环 WebSocket 桥、具有规范格式/编码和请求节奏的固定窄补丁 noVNC（ADR-0009，§9.5） |
| 旧的由客户端创建的 SFTP 临时路径 / 无定位符的日志哈希 | 主机 `ownmesh-transfer` 子系统（主机分配 `transfer_id`/临时文件、回读+提交）、加密日志定位符、本地根注册表、`needs_reselect`、有界清理 |
| 旧的全局序列清单 / 有序随机目标序列号 / 未签名签名者列表 | 按主体签名信封（`revision`/`sequence`/`content_digest`）、带状态授权密钥 + 见证签名拒绝 + 经认证追赶/仅向前转换、目标证书 `revision` + `certificate_id` |
| 旧的直接配置 blob / 固定出口端点假设 | 按阶段的 join→final 校验、`egress_available:false` 的 pending 状态及后续 `subscription_rev` 刷新、受支持前缀内的采纳 IPv4/IPv6 |

验收：`07-ux-and-interaction.md` 中的 UX 场景 UX-01–UX-15（包括 step-up 局部错误处理、
引导包重放、带 reauth 的 proxy-only/overlay 启用以及无效节点重置注册、出口 pending 配置、
双角色注册、主机传输续传/重新选择，以及恢复隔离）；`11-performance-engineering.md` 中的
性能预算和门禁；`12-quality-testing-release.md`、`04-security-trust-model.md` 中的发布
门禁和安全测试，以及 §9.4 中的发布版 WebView 桥测试和 §9.5 中的修补版 noVNC 测试。
