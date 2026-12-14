# 05 · 品牌身份、产品形象与语调

状态：评审草案 · 品牌：**OwnMesh**（自有组网） · 依赖：`00-product-scope.md`

本文定义 OwnMesh 在第一个组件定型之前的观感、听感与触感：名称及其由来、徽标与图标系统、产品形象、语调、双语术语，以及每个重复出现的 UI 时刻的文案模式。视觉令牌与组件见 `06-design-system.md`；交互流程见 `07-ux-and-interaction.md`。

## 1. 名称与定位

### 1.1 品牌

| 项目 | 决策 |
|---|---|
| 产品名 | **OwnMesh**（一个词，大写 O 和 M；始终写作 `OwnMesh`，正文中绝不写作 `Own Mesh`、`ownmesh` 或 `Ownmesh`） |
| 中文称谓 | **自有组网** — 用作副标题或中文行文中，例如 `OwnMesh 自有组网`；不替代品牌名 |
| 读音 | 英文 /oʊnˈmɛʃ/（"own mesh"）；中文用户可按字母自然读作 "Own-Mesh" |
| 仓库 / 包标识 | `ownmesh`（小写，无分隔符） |
| 标语（EN） | **Own your mesh.** |
| 标语（ZH） | **自己的网络，自己掌握。**（备选短句：你的设备，你的网络。） |
| 一句话简介（EN） | OwnMesh connects your computers, phones, and servers into one private network you host yourself, with quiet, native tools to reach and work on them. |
| 一句话简介（ZH） | OwnMesh 把你的电脑、手机和服务器连成一张自己托管的私有网络，并用安静、原生的工具让你随时访问和工作。 |
| 我们不是什么 | 不是 VPN 订阅，不是公有云，不是多租户团队套件，不是远程访问 SaaS。避免暗示匿名或绕过合法管控的比较。 |

### 1.2 品牌故事

你已经拥有这些设备。OwnMesh 让它们感觉像**一个**整体：一张属于你的私有组网，托管在你控制的服务器上，由你制定的规则治理，通过不碍事的软件访问。

名称让这一承诺成为字面事实 — **Own** + **Mesh** — 视觉系统用一个轨道标志表达它：一枚安静的圆环托着一个节点，正如你的设备置于一张属于你的网络之中。我们不售卖"无限自由"或"企业级能力"；我们承诺平静的掌控、清晰的状态和没有意外。

### 1.3 品牌支柱

| 支柱 | 在产品中的含义 | 在语言中的含义 | 在视觉中的含义 |
|---|---|---|---|
| **自有（Owned）** | 自托管控制面、本地数据、显式信任锚、无遥测 | 用"你的网络""你的设备""你来决定"；绝不暗示由我们的服务器中转 | 单一而自信的标志；安静的表面；没有第三方徽标堆砌 |
| **安静（Calm）** | 每屏一个清晰的下一步；状态与恢复始终可见；动效只在解释状态时出现 | 短句、直接动词，没有紧迫感戏码，没有感叹号 | 暖白 / 深曜石色、发丝边框、充裕留白 |
| **精确（Precise）** | 精确数字、精确状态、诚实呈现缺口与限制 | 说明发生了什么、接下来会发生什么；绝不用四舍五入掩盖不确定性 | 等宽数字、利落的 1 px 分隔线、克制的 2 px 焦点环 |
| **原生（Native）** | 在 Web、桌面、HarmonyOS、Android 上遵循平台惯例并做真实 OS 集成 | 使用平台词汇；技术术语留在文档中，不进入主界面 | 系统字体、平台原生面板/侧栏、触控安全尺寸，移动端不呈现网页感 |
| **开放（Open）** | GPL-3.0-or-later、公开文档、可复现构建、无锁定 | 平实地解释安装；致谢上游；避免"魔法" | 徽标之后没有隐藏功能；无障碍对比度与动效选择 |

### 1.4 性格刻度

把语调想象成一位碰巧在运维基础设施的、沉稳能干的朋友：

- **温暖，不卖萌。** 安静、有人情味的语气；没有吉祥物，不在错误里开玩笑，产品界面中不用 emoji。
- **自信，不自夸。** 说明什么可用、什么不可用。"已连接"意味着经过测量且确实连接。
- **精确，不冷漠。** 数字和理由准确；措辞仍像人写的。
- **有帮助，不纠缠。** 给出下一步操作；绝不用连续天数、追加销售或"给我们评分"来催促。

## 2. 产品形象与视觉识别

### 2.1 徽标系统

标志是 **OwnMesh Orbit**：一枚完整但略微开口的圆环（你所拥有的组网），圆环右上方有一个实心节点（一台设备，也是"你"），以及一个更小的轨道缺口让形状得以呼吸。它直接演化自评审演示中的轨道标志。

| 资产 | 用途 | 位置 |
|---|---|---|
| `design/brand/ownmesh-mark.svg` | 仅标志 | Favicon、应用图标核心、紧凑页眉、头像方块 |
| `design/brand/ownmesh-wordmark.svg` | 标志 + "OwnMesh" 字标 | 导航、登录、文档页眉、README |
| `design/brand/ownmesh-app-icon.svg` | 圆角方形应用图标（浅色 + 深色） | Windows、Linux、HarmonyOS、Android、PWA/OG |
| `design/brand/ownmesh-social.svg` | 1200×630 社交预览卡 | GitHub/GitHub Release 链接、文档首页 |
| `design/brand/brand-sheet.html` + `.png` | 单页品牌板（标志、字体、色彩、语调、用法） | 设计评审产物和贡献者参考 |

规则：

- **留白：** 四周至少留出圆环内孔高度的间距。
- **最小尺寸：** 标志 16 px（favicon）、应用页眉中 24 px、应用图标中 32 px；字标最小宽度 96 px；低于 96 px 时仅使用标志。
- **色彩：** 浅色下标志使用 `--brand-ink`（近黑 `#141413`），深色下使用 `--brand-ink-dark`（`#F4F3EF`），强调节点为 `#0066CC` / `#4DA3FF`。应用图标在暖白或深曜石色圆角方块上放置标志。标志内部不使用渐变、斜面、阴影或额外颜色。
- **动效：** 唯一的徽标动画是启动/首次进入时 600 ms 的轨道绘制（减少动效时：静态）。绝不为装饰循环播放徽标。
- **禁止：** 拉伸、旋转、增加第二个圆环、把标志放进另一个圆内、使用红/绿/彩虹变体、把字标放在繁杂照片上，或在没有书面许可的情况下与第三方徽标组合。
- **商标说明：** 公开发布前，维护者会对 "OwnMesh" 进行商标/域名/包名可用性检查。仓库可以在 GPL-3.0-or-later 下携带品牌资产，同时在 `TRADEMARK.md` 中保留项目名称使用指引。

### 2.2 排版

- **UI 与正文：** 系统无衬线字体栈（Apple 平台用 SF Pro，Windows 用 Segoe UI Variable / Microsoft YaHei UI，Android 用 Roboto/Noto Sans CJK，HarmonyOS 用 HarmonyOS Sans，Linux 用 Noto Sans）。不下载 Web 字体；字体加载零延迟。
- **字标：** 几何人文主义字形，SemiBold（600），字距 -0.02em，绘制为自包含的描边 SVG 路径以跨平台一致。描边基于 Inter SemiBold（SIL Open Font License 1.1，在 `design/brand/README.md` 中署名）；"O" 为原创的完美圆形重绘，O–w、n–M、M–e、s–h 的间距为手工字距调整。"Own" 与 "Mesh" 共用同一字重。
- **数据与代码：** 系统等宽字体（`ui-monospace`、`SF Mono`、`Cascadia Mono`、`Roboto Mono`），所有速率、字节数、时间戳和端口使用等宽数字。
- **字体中的语调：** 标题使用紧字距（-0.02em）和较粗字重（650–700）；正文桌面端 14–15 px / 移动端 15–16 px，行高 1.55；标签 12–13 px 中等字重，长短语绝不使用全大写。

### 2.3 色彩与材质（品牌摘要）

| 角色 | 浅色 | 深色 | 说明 |
|---|---|---|---|
| 画布 | `#FAF9F6` 暖白 | `#0F0F10` 深曜石 | 实心、安静；内容后方无渐变 |
| 表面 | `#FFFFFF` | `#18181A` | 卡片与分组列表 |
| 次级表面 | `#F2F0EB` | `#242428` | 内嵌区、表头、选中行 |
| 主墨色 | `#141413` | `#F4F3EF` | 正文与标题 |
| 次墨色 | `#575651` | `#A3A29D` | 辅助文本 |
| 强调色 | `#0066CC` | `#4DA3FF` | 选中、链接、焦点；绝不用于装饰性大面积填充 |
| 正向 | `#167647` | `#44D082` | 已连接/正常；始终与文本/图标配对 |
| 警告 | `#B45309` | `#F5B041` | 数据过期/服务受限；绝不只靠颜色 |
| 危险 | `#D92D20` | `#FF6961` | 破坏性/错误；确认操作使用墨色 CTA，而非红色填充 |

玻璃（半透明 + 模糊）仅用于浮动导航、弹出层、面板和移动标签栏，在模糊不可用或透明度被降低时使用实心回退。内容、表格、图表、表单和卡片始终实心。完整令牌见 `06-design-system.md` 和 `contracts/design/tokens.json`。

### 2.4 摄影、插画与截图

- 产品中不使用图库照片、3D 渲染或装饰性插画。岛屿和列表中的设备字形是自定义 1.5 px 线条 SVG 图标，采用克制的配色；空状态使用单个图标和一句话。
- 营销和文档使用暖白/曜石背景上的**真实产品截图**，设备名用中性演示名（Home PC、Workstation、Phone），地址用文档地址（`100.64.0.x`）。绝不包含真实订阅、令牌、域名或个人设备。
- 产品图像同时展示浅色与深色；特定语言的截图使用对应 UI 语言。除最小窗口边框外，不伪造浏览器 chrome。

### 2.5 产品命名架构

| 层级 | 命名规则 | 示例 |
|---|---|---|
| 产品 | OwnMesh | OwnMesh、OwnMesh 自有组网 |
| 组件 | 小写技术标识符，描述性 | `control-plane`、`egress`、`meshctl`、`ownmesh-desktop` |
| 应用标识符 | 默认 `app.ownmesh.*`；允许构建时覆盖 | `app.ownmesh.desktop`、`app.ownmesh.harmony`、`app.ownmesh.android` |
| 协议 / 文档 | 前缀 `OwnMesh ... v1`；仅在显式迁移时升级版本 | `OwnMesh inventory v1`、`OwnMesh host policy v1` |
| Magic DNS 后缀默认值 | 独立的 `.internal` 特殊用途名称，默认 `mesh.internal`；绝不在运维者的公共域名之下，也绝不包含产品名 | `mesh.internal` |
| 发布名称 | 安静、功能性，1.x 中不使用代号 | `OwnMesh 1.0.0`、`1.0.0-rc.1` |

CLI 说明：`meshctl` 仍是运维 CLI 名称（简短、易发现）；桌面端二进制为 `ownmesh`，容器为 `ownmesh/control-plane` 和 `ownmesh/egress`。

## 3. 语调与口吻

### 3.1 原则

1. **先给结果，再给条件。** 用 "Connected through Home VPS" 而非 "VPS connection established successfully."
2. **告诉用户接下来能做什么。** 错误和空状态以一个具体操作收尾（重试、检查网络、复制诊断信息、打开设置），而不是死胡同。
3. **对不确定性保持精确。** 使用 "Stale · last update 2 min ago" 而不是假装数据实时；采样缺失时用 "Not measured" 而不是 "0 B/s"。
4. **尊重注意力。** 不用感叹号，不写 "Oops!"，不写恐吓文案，不制造虚假紧迫感，不出现软件拟人化的"我"。确认文案具体说明后果。
5. **两种语言都保持人味。** 中文以母语方式书写，不逐词照译英文；英文避免企业套话。当更短的标签会丢失含义时，清晰优先于简短，但删除多余的副标题和辅助文本。

### 3.2 执行机制

- **英文：** 标题、标签、按钮和菜单项使用句首大写（sentence case）。按钮为动词 + 宾语（"Save changes""Revoke device""Copy address"）。按钮和短标签不加句末标点；句子使用句号。文档使用牛津逗号，紧凑 UI 中不必。除非是在长说明中请求帮忙，否则不用 "Please"。
- **中文：** 使用规范简体中文标点（句子中使用全角 `，。：；`；按钮/标签中不加标点）。除中文与拉丁/数字记号之间外，避免中文词周围出现英文式空格（例如 `2 分钟前`、`OwnMesh 自有组网`）。不要每句都用"请"；一个清晰的动词即可。不翻译品牌名或协议名。
- **数字与单位：** 使用区域化格式（`Intl.NumberFormat`/平台格式化器），单位保持可读（`KB/s`、`MB`、`GB`），两种语言中日志和安全事件均使用 24 小时制；近时用相对时间，并在工具提示或详情行中给出绝对时间戳。
- **功能名的大小写：** 功能名是普通名词（remote desktop、file workspace、trusted devices、device key）；仅品牌和专有名词大写。
- **主界面中不使用缩写：** 写全 "authentication" 或 "two-factor code"，而不是 "2FA"，除非空间受限且已在前文介绍；验证码字段标签上可接受 "two-step verification code"。

### 3.3 要 / 不要

| 不要 | 要 |
|---|---|
| "Oops! Something went wrong 😅"（哎呀！出错了 😅） | "Couldn't reach the control plane. Check your connection and try again."（无法连接控制面。请检查网络连接后重试。） |
| "Seamlessly unlock enterprise-grade remote access"（无缝解锁企业级远程访问） | "Reach your computers from your phone or laptop."（从手机或笔记本访问你的电脑。） |
| "登录已过期，请重新登录" 作为唯一提示 | "登录已过期。请重新登录后继续。"，并附登录操作 |
| 用"通行密钥"指代设备密钥 | "设备密钥" / "Use this device"（它不是 FIDO passkey） |
| 处处使用"暂无数据" | 具体的空状态："No traffic recorded yet"（还没有流量记录）、"No trusted devices yet"（还没有可信设备） |
| "操作成功" | 说明结果："Device renamed to Workstation"（设备已改名为 Workstation）、"Permission saved"（权限已保存） |
| "确定要执行此危险操作吗？" | "Revoke Workstation? It will lose network access and all permissions immediately."（撤销 Workstation？它将立即失去网络访问和所有权限。） |
| "Invalid input"（输入无效） | "Enter a device identifier: 2–32 lowercase letters, digits, or hyphens."（创建）/ "Display name must be 1–48 characters."（改名） |

## 4. 双语术语（权威术语表）

`contracts/i18n/glossary.json` 是机器可读来源；本表是人工参考。新的面向用户字符串必须（MUST）复用这些术语。"不要使用"列出了应避免的常见误导性替代说法。

| 概念 | 英文（en） | 简体中文（zh-CN） | 不要使用 / 备注 |
|---|---|---|---|
| Brand | OwnMesh | OwnMesh | 绝不翻译品牌；关于/营销中使用中文称谓自有组网 |
| Overview | Overview | 概览 | 页面名称不用 总览/首页 |
| Devices | Devices | 设备 | |
| Traffic | Traffic | 流量 | 用于该栏目；"rate" 为 速率 |
| Security | Security | 安全 | 导航中不用 安全设置；页面标题为 "Security" |
| Remote desktop | Remote desktop | 远程桌面 | 动词：Connect / 连接 |
| Files | Files | 文件 | 页面/操作 "Files" |
| Device key sign-in | Sign in with this device / Device key | 设备密钥登录 / 用本机密钥登录 | 绝不用 通行密钥 / passkey |
| Trusted devices | Trusted devices | 可信设备 | |
| Sign in / Sign out | Sign in / Sign out | 登录 / 退出登录 | 按钮：Sign in / 登录 |
| Password | Admin password | 管理密码 | 避免 管理员口令，除非引用旧文档 |
| Two-step code | Verification code | 验证码 | 主界面不用 动态口令，除非上下文是 TOTP 设置 |
| Sessions | Active sessions | 登录会话 | "Sign out this session" / 下线此会话 |
| Egress | Egress | 出口 | 不用旧品牌个人名或泛称 代理节点 作为产品术语 |
| Egress node / Control node | Egress node / Control node | 出口节点 / 控制节点 | 仅作可配置显示名 |
| Managed host | Managed host | 受管主机 | 能力来自有效的 `targets` 行，而不只取决于 `kind` |
| Proxy-only | Proxy only | 仅代理 | |
| Device status | Online / Offline / Stale | 在线 / 离线 / 数据已过期 | Stale 也可用 "Not current"；数据已过期绝不用 "offline" |
| Grant / Permission | Permission | 权限 | "Save permissions" / 保存权限 |
| Remote access | Remote desktop | 远程桌面 | view only / can control = 仅查看 / 可控制 |
| Clipboard sharing | Clipboard sharing | 剪贴板共享 | 仅在拥有控制权限时可用 |
| File access | File access | 文件权限 | Read only / Read and write = 只读 / 读写 |
| Revoke | Revoke | 撤销 | 在对话框中说明破坏性后果 |
| Rename | Rename | 改名 | |
| Copy address | Copy address | 复制地址 | |
| Refresh | Refresh | 刷新 | |
| Retry | Try again / Retry | 重试 | 正文优先用 "Try again"；紧凑按钮用 "Retry" |
| Service status | Service status | 服务状态 | All systems normal = 服务正常 |
| Degraded | Degraded | 服务受限 | 除非确实失败，否则不用 "error" |
| Rate | Download / Upload | 下载 / 上传 | 单位：KB/s、MB/s |
| Usage | Usage | 用量 | |
| Quota cycle | Quota cycle | 配额周期 | 不用 "Billing cycle/套餐周期"（1.x 没有计费）；标签可配置，绝不硬编码日期 |
| Resume / Pause / Cancel | Resume / Pause / Cancel | 继续 / 暂停 / 取消 | |
| Unsigned build | Unsigned build | 未签名版本 | 适用时在关于/发布信息中显示 |

## 5. 文案模式与示例

每个面向用户的字符串都存在于 i18n 目录中，键名描述上下文（例如 `devices.revoke.dialog.title`）。服务端错误携带稳定的机器码；客户端拥有面向人的文案，并把机器码映射到本地化消息，可附非敏感详情。

### 5.1 导航与页眉

- 标签：Overview / 概览、Devices / 设备、Traffic / 流量、Security / 安全。
- 页眉：简短标题加最多一句辅助说明。不要在副标题中重复标题。示例："Traffic" + "Live rates and usage for this network."（流量 · "这张网络的实时速率与用量。"）
- 每个页眉只有一个主操作；次要操作放在溢出菜单或行内。

### 5.2 按钮与标签

- 主按钮：动词 + 宾语，目标 2–3 个词（"Connect"、"Save changes"、"Sign in"）。
- 禁用操作在行/详情说明或 `title`/工具提示中给出原因（例如 "Offline — can't connect"，离线——无法连接）。
- 除简单的信息确认外，避免使用 "OK"；使用具体动词（"Keep editing"、"Discard changes"）。

### 5.3 空、加载与过期状态

| 场景 | 英文 | 中文 |
|---|---|---|
| 首次加载骨架 | （无文字，形状骨架 ≤ 3 s；更久则显示 "Loading your network…"） | 正在加载你的网络… |
| 没有设备 | "No devices yet. Add your first device to see it here." | 还没有设备。添加第一台设备后，它会显示在这里。 |
| 无搜索结果 | "No devices match “{query}”." + Clear search | 没有与“{query}”匹配的设备。+ 清除搜索 |
| 无流量采样 | "No traffic recorded yet. Rates appear after the first samples arrive." | 还没有流量记录。采样到达后会显示速率。 |
| 数据过期 | "Data is stale · last update {time}" + Retry | 数据已过期 · 上次更新于 {time} + 重试 |
| 设备离线 | "Offline · last seen {time}" | 离线 · 上次在线 {time} |
| 传输暂停 | "Paused at {percent}%" | 已暂停，完成 {percent}% |

### 5.4 错误文案公式

1. **什么失败了**（平实的结果，不是异常文本）："Couldn't sign in."（无法登录。）
2. **原因**（如果已知且可安全分享）："The verification code is no longer valid."（验证码已失效。）
3. **下一步**："Enter the current code from your authenticator app and try again."（请从验证器应用输入当前验证码，然后重试。）
4. **支持元数据**：机器码和请求 ID 只放在可展开的详情/复制诊断信息中。绝不显示原始堆栈、令牌、订阅 URL 或剪贴板内容。

示例：

- 网络不可达："Can't reach the control plane. Check that the VPN is connected, then try again." / 无法连接控制面。请确认组网已连接，然后重试。
- 密码错误："That password didn't work. Try again." / 密码不正确，请重试。
- TOTP 无效："That code didn't work. Check the time on this device and try the newest code." / 验证码不正确。请核对本机时间，并输入最新的验证码。
- 权限冲突："Permissions changed on another device. Review the latest rules before saving." / 权限已在其他设备上更改。请核对最新规则后再保存。
- 主机密钥不匹配："This computer's identity doesn't match the verified record. The connection was stopped." / 这台电脑的身份与已核验记录不一致，连接已停止。
- 配额/过期："Usage data is stale. The last valid sample was at {time}." / 用量数据已过期。最后一次有效采样在 {time}。

### 5.5 破坏性确认

使用具体的标题（操作 + 对象）、一句简短的后果说明，以及明确命名该操作的确认按钮。撤销设备时要求输入设备名称；退出登录会话时，只要不破坏数据，一次点击即可。避免红色填充的主按钮；危险通过明确措辞和克制的破坏性文本样式表达。

示例（en）：**Revoke “Workstation”?** It immediately loses network access, remote desktop, and file permissions. Type the device name to confirm. [Cancel] [Revoke device]
示例（zh）：**撤销“工位电脑”？** 它将立即失去组网访问、远程桌面和文件权限。输入设备名称以确认。[取消] [撤销设备]

### 5.6 引导与权限提示

- 引导步骤使用结果式标题："Scan this code on your device"（在你的设备上扫描此码）、"Compare this code with the console"（将此码与控制台比对）、"Choose a network name"（选择网络名称）。
- 权限说明文案指名能力与范围，绝不用泛泛的 "allow access"："OwnMesh needs to add a VPN profile to connect this device to your private mesh. It does not route traffic through our servers."（OwnMesh 需要添加 VPN 配置，将此设备连接到你的私有组网。它不会通过我们的服务器中转流量。）（Android/HarmonyOS）。不使用恐吓式文案。
- 指纹确认："Compare this code with the one shown in the console. If it doesn't match, cancel."（将此码与控制台中显示的码比对。如果不一致，请取消。）绝不提供 "trust anyway"。
- 首次 VPN 连接：指明网络及其作用；连接后显示 "Connected"（已连接）以及实际出口或覆盖网络地址，绝不使用虚假的进度循环。

### 5.7 通知与系统文案

- 应用内 toast：不超过 8 个词（中文可省略主语），已完成操作用过去时（"Permission saved"、"Address copied"）。
- 推送/前台通知（VPN）："OwnMesh is running · {network} connected"（OwnMesh 正在运行 · {network} 已连接），仅带一个 "Disconnect" 操作。没有推广通知；没有角标计数。
- OS 权限拒绝：解释设置路径，并在平台允许用户手势触发时提供 "Open settings"。

### 5.8 文档与发行说明的语调

- README 开头：是什么、面向谁、三句话说明做什么，然后是截图和快速开始。不用最高级形容词（"blazingly fast"、"revolutionary"）。
- 安全警告直接且可操作，给出确切的命令或设置。
- 发行说明先写用户影响：Added / Changed / Fixed / Security；链接 PR 和迁移说明；有测量结果时说明性能变化，绝不编造。
- 变更日志和错误文档为双语；英文为准，中文镜像在翻译窗口内完成（见 `13-open-source-governance.md`）。

## 6. 品牌治理与资产

- `design/brand/` 包含可编辑的 SVG 源文件、品牌板（HTML + PNG）以及导出说明（图标尺寸：16、32、48、64、128、256、512、1024 px；Windows `.ico`；不支持 macOS；HarmonyOS/Android 自适应前景/背景层）。
- 项目名称和标志用于指代未修改的项目。分叉必须遵循 `TRADEMARK.md`：可以声明 "based on OwnMesh"，但不得暗示背书，也不得将修改后的构建呈现为官方发布。
- 新界面或营销页面须对照本文评审：一个清晰理念、真实产品截图、双语文案、不含禁用炒作词（"seamless"、"revolutionary"、"unlimited"、"military-grade"、"零配置"、"永久免费"、"全能"、"秒连"）。
- 品牌资产与仓库一同以 GPL-3.0-or-later 授权；项目名称的商标权在 `TRADEMARK.md` 中另行处理。
