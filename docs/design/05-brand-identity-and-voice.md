# 05 · Brand Identity, Product Image, and Voice

Status: Draft for review · Brand: **OwnMesh** (自有组网) · Depends on: `00-product-scope.md`

This document defines what OwnMesh looks, sounds, and feels like before a single component
is styled: the name and its story, logo and icon system, product image, tone of voice,
bilingual terminology, and copy patterns for every recurring UI moment. Visual tokens and
components live in `06-design-system.md`; interaction flows live in `07-ux-and-interaction.md`.

## 1. Name and positioning

### 1.1 Brand

| Item | Decision |
|---|---|
| Product name | **OwnMesh** (one word, capital O and M; always written `OwnMesh`, never `Own Mesh`, `ownmesh` in prose or `Ownmesh`) |
| Chinese descriptor | **自有组网** — used as a subtitle or in running Chinese text, e.g. `OwnMesh 自有组网`; not a replacement for the brand name |
| Pronunciation | English /oʊnˈmɛʃ/ ("own mesh"); Chinese users may read the letters naturally as "Own-Mesh" |
| Repository / package slug | `ownmesh` (lowercase, no separator) |
| Tagline (EN) | **Own your mesh.** |
| Tagline (ZH) | **自己的网络，自己掌握。** (alternate short line: 你的设备，你的网络。) |
| One-liner (EN) | OwnMesh connects your computers, phones, and servers into one private network you host yourself, with quiet, native tools to reach and work on them. |
| One-liner (ZH) | OwnMesh 把你的电脑、手机和服务器连成一张自己托管的私有网络，并用安静、原生的工具让你随时访问和工作。 |
| What we are not | Not a VPN subscription, not a public cloud, not a multi-tenant team suite, not a remote-access SaaS. Avoid comparisons that imply anonymity or bypassing lawful controls. |

### 1.2 Brand story

You already own the devices. OwnMesh makes them feel like **one** thing: a private mesh
that belongs to you, hosted on a server you control, governed by rules you write, and
reached through software that stays out of the way.

The name makes the promise literal — **Own** + **Mesh** — and the visual system expresses
it with a single orbital mark: a quiet ring holding a node, the way your devices sit inside
a network that is yours. We do not sell "unlimited freedom" or "enterprise-grade power";
we promise calm control, clear states, and no surprises.

### 1.3 Brand pillars

| Pillar | Meaning in product | Meaning in words | Meaning in visuals |
|---|---|---|---|
| **Owned** | Self-hosted control plane, local data, explicit trust anchors, no telemetry | Speak in "your network", "your devices", "you decide"; never imply our servers mediate | Single confident mark; calm surfaces; no third-party badge clutter |
| **Calm** | One clear next step per screen; status and recovery always visible; motion only when it explains | Short sentences, direct verbs, no urgency theater, no exclamation marks | Warm alabaster / deep obsidian, hairline borders, generous whitespace |
| **Precise** | Exact numbers, exact states, honest gaps and limits | Say what happened and what happens next; never round away uncertainty | Tabular numerals, crisp 1 px dividers, restrained 2 px focus rings |
| **Native** | Platform conventions and real OS integration on Web, desktop, HarmonyOS, Android | Use platform vocabulary; keep technical jargon for docs, not primary screens | System fonts, platform sheets/sidebars, touch-safe sizes, no web-looking mobile |
| **Open** | GPL-3.0-or-later, public docs, reproducible builds, no lock-in | Explain setup plainly; credit upstreams; avoid "magic" | No hidden features behind logos; accessible contrast and motion choices |

### 1.4 Personality dial

Think of the voice as a calm, competent friend who happens to run infrastructure:

- **Warm, not cute.** A quiet, human tone; no mascots, jokes in errors, or emoji in
  product chrome.
- **Confident, not boastful.** State what works and what does not. "Connected" means
  measured and connected.
- **Precise, not clinical.** Numbers and reasons are exact; phrasing still reads like a
  person wrote it.
- **Helpful, not needy.** Offer the next action; never nudge with streak counts, upsells,
  or "rate us" prompts.

## 2. Product image and visual identity

### 2.1 Logo system

The mark is the **OwnMesh Orbit**: a complete, slightly open ring (the mesh you own) with
one solid node at the upper-right of the ring (a device, and "you"), and a smaller orbit
gap that lets the shape breathe. It is a direct evolution of the review demo's orbit mark.

| Asset | Purpose | Placement |
|---|---|---|
| `design/brand/ownmesh-mark.svg` | Mark only | Favicon, app icon core, compact headers, avatar tile |
| `design/brand/ownmesh-wordmark.svg` | Mark + "OwnMesh" wordmark | Navigation, login, documentation header, README |
| `design/brand/ownmesh-app-icon.svg` | Rounded-square app icon (light + dark) | Windows, Linux, HarmonyOS, Android, PWA/OG |
| `design/brand/ownmesh-social.svg` | 1200×630 social preview card | GitHub/GitHub Release links, docs landing |
| `design/brand/brand-sheet.html` + `.png` | One-page brand board (mark, type, color, voice, usage) | Design review artifact and contributor reference |

Rules:

- **Clear space:** at least the height of the ring's inner hole on all sides.
- **Minimum size:** mark 16 px (favicon), 24 px in app headers, 32 px in app icons; wordmark
  96 px wide minimum; below 96 px use the mark only.
- **Color:** mark uses `--brand-ink` on light (near-black `#141413`) or `--brand-ink-dark`
  on dark (`#F4F3EF`), with the accent node in `#0066CC` / `#4DA3FF`. App icon uses a
  warm alabaster or deep obsidian rounded square with the mark. No gradients, bevels,
  shadows, or additional colors inside the mark.
- **Motion:** the only logo animation is a 600 ms orbit draw-in on splash/first launch
  (reduced motion: static). Never loop the logo for decoration.
- **Do not:** stretch, rotate, add a second ring, put the mark inside another circle, use
  red/green/rainbow variants, place the wordmark over busy photography, or lock it up
  with third-party logos without written permission.
- **Trademark note:** Before public launch, the maintainer performs a trademark/domain/
  package availability check for "OwnMesh". The repository can carry the brand assets
  under GPL-3.0-or-later while reserving project-name usage guidance in `TRADEMARK.md`.

### 2.2 Typography

- **UI and body:** system sans stack (SF Pro on Apple platforms, Segoe UI Variable /
  Microsoft YaHei UI on Windows, Roboto/Noto Sans CJK on Android, HarmonyOS Sans on
  HarmonyOS, Noto Sans on Linux). No web-font downloads; zero font-loading latency.
- **Wordmark:** geometric humanist letterforms in SemiBold (600), letter spacing -0.02em,
  drawn as self-contained outlined SVG paths for consistency across platforms. The
  outlines are based on Inter SemiBold (SIL Open Font License 1.1, attributed in
  `design/brand/README.md`); the "O" is an original perfect-circle redraw and the spacing
  of O–w, n–M, M–e, s–h is hand-kerned. "Own" and "Mesh" share one weight.
- **Data and code:** system monospace (`ui-monospace`, `SF Mono`, `Cascadia Mono`,
  `Roboto Mono`), tabular numerals for all rates, byte counts, timestamps, and ports.
- **Voice in type:** headlines use tight tracking (-0.02em) and strong weight (650–700);
  body sits at 14–15 px desktop / 15–16 px mobile with 1.55 line-height; labels are 12–13 px
  medium weight, never all-caps for long phrases.

### 2.3 Color and material (brand summary)

| Role | Light | Dark | Notes |
|---|---|---|---|
| Canvas | `#FAF9F6` warm alabaster | `#0F0F10` deep obsidian | Solid, quiet; no gradients behind content |
| Surface | `#FFFFFF` | `#18181A` | Cards and grouped lists |
| Subtle surface | `#F2F0EB` | `#242428` | Insets, table headers, selected rows |
| Primary ink | `#141413` | `#F4F3EF` | Body and headlines |
| Secondary ink | `#575651` | `#A3A29D` | Supporting text |
| Accent | `#0066CC` | `#4DA3FF` | Selection, links, focus; never decorative floods |
| Positive | `#167647` | `#44D082` | Connected/ok; always paired with text/icon |
| Warning | `#B45309` | `#F5B041` | Stale/degraded; never color-only |
| Danger | `#D92D20` | `#FF6961` | Destructive/error; confirmation uses ink CTA, not filled red |

Glass (translucent + blur) is reserved for floating navigation, popovers, sheets, and
mobile tab bars, with solid fallbacks when blur is unavailable or transparency is reduced.
Content, tables, charts, forms, and cards are always solid. Full tokens are in
`06-design-system.md` and `contracts/design/tokens.json`.

### 2.4 Photography, illustration, and screenshots

- We do not use stock photos, 3D renders, or decorative illustration in the product. The
  device glyphs in the island and lists are custom 1.5 px-line SVG icons in a restrained
  palette; empty states use a single icon and one sentence.
- Marketing and docs use **real product screenshots** on alabaster/obsidian backgrounds,
  with neutral demo device names (Home PC, Workstation, Phone) and documentation addresses
  (`100.64.0.x`). Never include real subscriptions, tokens, domains, or personal devices.
- Product imagery shows both light and dark; language-specific screenshots use the matching
  UI language. No fake browser chrome beyond a minimal window frame.

### 2.5 Product naming architecture

| Layer | Naming rule | Examples |
|---|---|---|
| Product | OwnMesh | OwnMesh, OwnMesh 自有组网 |
| Components | Lowercase technical identifiers, descriptive | `control-plane`, `egress`, `meshctl`, `ownmesh-desktop` |
| App identifiers | Default `app.ownmesh.*`; build-time override allowed | `app.ownmesh.desktop`, `app.ownmesh.harmony`, `app.ownmesh.android` |
| Protocols/documents | Prefix `OwnMesh ... v1`; version bump only with explicit migration | `OwnMesh inventory v1`, `OwnMesh host policy v1` |
| Magic DNS suffix default | Independent `.internal` special-use name, default `mesh.internal`; never under the operator's public domain and never containing the product name | `mesh.internal` |
| Release names | Calm, functional, no codenames in 1.x | `OwnMesh 1.0.0`, `1.0.0-rc.1` |

CLI note: `meshctl` remains the operator CLI name (short, discoverable); the desktop
binary is `ownmesh`, containers are `ownmesh/control-plane` and `ownmesh/egress`.

## 3. Voice and tone

### 3.1 Principles

1. **Lead with the outcome, then the condition.** "Connected through Home VPS" not "VPS
   connection established successfully."
2. **Say what the user can do next.** Errors and empty states end with one concrete action
   (retry, check network, copy diagnostics, open settings), not a dead end.
3. **Be exact about uncertainty.** Use "Stale · last update 2 min ago" rather than
   pretending data is live; "Not measured" instead of "0 B/s" when a sample is missing.
4. **Respect attention.** No exclamation marks, no "Oops!", no scare copy, no fake urgency,
   no anthropomorphized "I" from the software. Confirmations are specific about
   consequences.
5. **Stay human in both languages.** Chinese is written natively, not translated word for
   word from English; English avoids corporate filler. When a shorter label loses meaning,
   choose clarity over brevity, but remove redundant subtitles and helper text.

### 3.2 Mechanics

- **English:** sentence case for headings, labels, buttons, and menu items. Buttons are
  verb + object ("Save changes", "Revoke device", "Copy address"). Avoid ending punctuation
  in buttons and short labels; use periods in sentences. Serial comma in docs, not
  necessarily in tight UI. No "Please" unless asking for a favor in a long instruction.
- **Chinese:** use standard Simplified Chinese punctuation (full-width `，。：；` in
  sentences; no punctuation in buttons/labels). Avoid English-style spaces around Chinese
  words except between Chinese and Latin/number tokens (e.g., `2 分钟前`, `OwnMesh
  自有组网`). No "请" in every sentence; one clear verb is enough. Do not translate brand
  or protocol names.
- **Numbers and units:** use locale formatting (`Intl.NumberFormat`/platform formatters),
  keep units readable (`KB/s`, `MB`, `GB`), use 24-hour time in both languages for logs
  and security events; relative times for recency with absolute timestamp in tooltip or
  detail row.
- **Capitalization of feature names:** features are common nouns (remote desktop, file
  workspace, trusted devices, device key); only the brand and proper names are
  capitalized.
- **No abbreviations in primary UI:** spell out "authentication" or "two-factor code"
  rather than "2FA" unless space-constrained and already introduced; "two-step
  verification code" is acceptable on the code field label.

### 3.3 Do / Don't

| Don't | Do |
|---|---|
| "Oops! Something went wrong 😅" | "Couldn't reach the control plane. Check your connection and try again." |
| "Seamlessly unlock enterprise-grade remote access" | "Reach your computers from your phone or laptop." |
| "登录已过期，请重新登录" as the only message | "登录已过期。请重新登录后继续。" with sign-in action |
| "通行密钥" for the device key | "设备密钥" / "Use this device" (it is not a FIDO passkey) |
| "暂无数据" everywhere | Specific empty states: "No traffic recorded yet", "No trusted devices yet" |
| "操作成功" | State the result: "Device renamed to Workstation", "Permission saved" |
| "确定要执行此危险操作吗？" | "Revoke Workstation? It will lose network access and all permissions immediately." |
| "Invalid input" | "Enter a device identifier: 2–32 lowercase letters, digits, or hyphens." (Creation) / "Display name must be 1–48 characters." (Rename) |

## 4. Bilingual terminology (authoritative glossary)

`contracts/i18n/glossary.json` is the machine-readable source; this table is the human
reference. New user-facing strings MUST reuse these terms. "Do not use" lists common
misleading alternatives to avoid.

| Concept | English (en) | Simplified Chinese (zh-CN) | Do not use / notes |
|---|---|---|---|
| Brand | OwnMesh | OwnMesh | Never translate brand; Chinese descriptor 自有组网 in about/marketing |
| Overview | Overview | 概览 | Not 总览/首页 for the page name |
| Devices | Devices | 设备 | |
| Traffic | Traffic | 流量 | For the section; "rate" is 速率 |
| Security | Security | 安全 | Not 安全设置 in nav; "Security" as page title |
| Remote desktop | Remote desktop | 远程桌面 | Verb: Connect / 连接 |
| Files | Files | 文件 | Page/action "Files" |
| Device key sign-in | Sign in with this device / Device key | 设备密钥登录 / 用本机密钥登录 | Never 通行密钥 / passkey |
| Trusted devices | Trusted devices | 可信设备 | |
| Sign in / Sign out | Sign in / Sign out | 登录 / 退出登录 | Button: Sign in / 登录 |
| Password | Admin password | 管理密码 | Avoid 管理员口令 unless quoting legacy docs |
| Two-step code | Verification code | 验证码 | Not 动态口令 in primary UI unless context is TOTP setup |
| Sessions | Active sessions | 登录会话 | "Sign out this session" / 下线此会话 |
| Egress | Egress | 出口 | Not legacy personal names or generic 代理节点 as product terms |
| Egress node / Control node | Egress node / Control node | 出口节点 / 控制节点 | Configurable display names only |
| Managed host | Managed host | 受管主机 | Capability comes from an active `targets` row, not from `kind` alone |
| Proxy-only | Proxy only | 仅代理 | |
| Device status | Online / Offline / Stale | 在线 / 离线 / 数据已过期 | Stale also "Not current"; never "offline" for stale |
| Grant / Permission | Permission | 权限 | "Save permissions" / 保存权限 |
| Remote access | Remote desktop | 远程桌面 | view only / can control = 仅查看 / 可控制 |
| Clipboard sharing | Clipboard sharing | 剪贴板共享 | Only available with control permission |
| File access | File access | 文件权限 | Read only / Read and write = 只读 / 读写 |
| Revoke | Revoke | 撤销 | Destructive result explained in dialog |
| Rename | Rename | 改名 | |
| Copy address | Copy address | 复制地址 | |
| Refresh | Refresh | 刷新 | |
| Retry | Try again / Retry | 重试 | Prefer "Try again" in prose; "Retry" on compact buttons |
| Service status | Service status | 服务状态 | All systems normal = 服务正常 |
| Degraded | Degraded | 服务受限 | Not "error" unless actually failing |
| Rate | Download / Upload | 下载 / 上传 | Units: KB/s, MB/s |
| Usage | Usage | 用量 | |
| Quota cycle | Quota cycle | 配额周期 | Do not use "Billing cycle/套餐周期" (1.x has no billing); configurable label, never hard-coded dates |
| Resume / Pause / Cancel | Resume / Pause / Cancel | 继续 / 暂停 / 取消 | |
| Unsigned build | Unsigned build | 未签名版本 | Shown in About/release info when applicable |

## 5. Copy patterns and examples

Every user-facing string lives in the i18n catalog with a key describing context (for
example `devices.revoke.dialog.title`). Server errors carry stable machine codes; clients
own the human copy and map codes to localized messages with optional non-sensitive detail.

### 5.1 Navigation and page headers

- Labels: Overview / 概览, Devices / 设备, Traffic / 流量, Security / 安全.
- Page header: a short title and at most one supporting sentence. Do not repeat the title
  in the subtitle. Example: "Traffic" + "Live rates and usage for this network." (流量 ·
  "这张网络的实时速率与用量。")
- One primary action per header; secondary actions live in overflow menus or inline rows.

### 5.2 Buttons and labels

- Primary: verb + object, 2–3 words target ("Connect", "Save changes", "Sign in").
- Disabled actions show a reason in the row/detail explanation or `title`/tooltip (e.g.,
  "Offline — can't connect").
- Avoid "OK" except in simple informational acknowledgment; use specific verbs ("Keep
  editing", "Discard changes").

### 5.3 Empty, loading, and stale states

| Context | English | Chinese |
|---|---|---|
| First load skeleton | (no text, shape skeleton ≤ 3 s; if longer, "Loading your network…") | 正在加载你的网络… |
| No devices | "No devices yet. Add your first device to see it here." | 还没有设备。添加第一台设备后，它会显示在这里。 |
| No search results | "No devices match “{query}”." + Clear search | 没有与“{query}”匹配的设备。+ 清除搜索 |
| No traffic samples | "No traffic recorded yet. Rates appear after the first samples arrive." | 还没有流量记录。采样到达后会显示速率。 |
| Stale data | "Data is stale · last update {time}" + Retry | 数据已过期 · 上次更新于 {time} + 重试 |
| Offline device | "Offline · last seen {time}" | 离线 · 上次在线 {time} |
| Transfer paused | "Paused at {percent}%" | 已暂停，完成 {percent}% |

### 5.4 Error copy formula

1. **What failed** (plain outcome, not exception text): "Couldn't sign in."
2. **Why** if known and safe to share: "The verification code is no longer valid."
3. **Next step**: "Enter the current code from your authenticator app and try again."
4. **Support metadata**: machine code and request ID only in expandable details / copy
   diagnostics. Never display raw stack traces, tokens, subscription URLs, or clipboard
   contents.

Examples:

- Network unreachable: "Can't reach the control plane. Check that the VPN is connected,
  then try again." / 无法连接控制面。请确认组网已连接，然后重试。
- Wrong password: "That password didn't work. Try again." / 密码不正确，请重试。
- TOTP invalid: "That code didn't work. Check the time on this device and try the newest
  code." / 验证码不正确。请核对本机时间，并输入最新的验证码。
- Permission conflict: "Permissions changed on another device. Review the latest rules
  before saving." / 权限已在其他设备上更改。请核对最新规则后再保存。
- Host key mismatch: "This computer's identity doesn't match the verified record. The
  connection was stopped." / 这台电脑的身份与已核验记录不一致，连接已停止。
- Quota/stale: "Usage data is stale. The last valid sample was at {time}." / 用量数据已过期。最后一次有效采样在 {time}。

### 5.5 Destructive confirmations

Use a specific title (action + object), a short consequence sentence, and a clear confirm
button naming the action. For device revocation, require typing the device name; for
session sign-out, one click is enough when non-destructive to data. Avoid red filled
primary buttons; danger is expressed by explicit wording and a restrained destructive text
style.

Example (en): **Revoke “Workstation”?** It immediately loses network access, remote
desktop, and file permissions. Type the device name to confirm. [Cancel] [Revoke device]
Example (zh): **撤销“工位电脑”？** 它将立即失去组网访问、远程桌面和文件权限。输入设备名称以确认。[取消] [撤销设备]

### 5.6 Onboarding and permission prompts

- Onboarding steps use outcome titles: "Scan this code on your device", "Compare this code
  with the console", "Choose a network name".
- Permission rationale copy names the capability and scope, never generic "allow access":
  "OwnMesh needs to add a VPN profile to connect this device to your private mesh. It does
  not route traffic through our servers." (Android/HarmonyOS). Do not use fear-based copy.
- Fingerprint confirmation: "Compare this code with the one shown in the console. If it
  doesn't match, cancel." Never offer "trust anyway".
- First VPN connect: name the network and what it does; after connection, show "Connected"
  plus the actual exit or overlay address, never a fake progress loop.

### 5.7 Notifications and system copy

- In-app toasts: ≤ 8 words, past tense for completed actions ("Permission saved",
  "Address copied"). Chinese can omit subjects.
- Push/foreground notification (VPN): "OwnMesh is running · {network} connected", with a
  single "Disconnect" action. No promotional notifications; no badge counts.
- OS permission denials: explain the setting path and offer "Open settings" when the
  platform allows it on a user gesture.

### 5.8 Documentation and release notes voice

- README opening: what it is, who it is for, what it does in three sentences, then a
  screenshot and quickstart. No superlatives ("blazingly fast", "revolutionary").
- Security warnings are direct and actionable, with the exact command or setting.
- Release notes lead with user impact: Added / Changed / Fixed / Security; link the PR and
  migration note; state performance deltas when measured, never invented.
- Changelog and error docs are bilingual; English canonical, Chinese mirror within the
  translation window (see `13-open-source-governance.md`).

## 6. Brand governance and assets

- `design/brand/` contains editable SVG sources, the brand sheet (HTML + PNG), and export
  notes (icon sizes: 16, 32, 48, 64, 128, 256, 512, 1024 px; Windows `.ico`; macOS not
  supported; HarmonyOS/Android adaptive foreground/background layers).
- The project name and marks are used to refer to the unmodified project. Forks must
  follow `TRADEMARK.md`: they may state "based on OwnMesh" but must not imply endorsement
  or present modified builds as official releases.
- New screens or marketing pages are reviewed against this document: one clear idea,
  real product screenshots, bilingual copy, no banned hype terms ("seamless",
  "revolutionary", "unlimited", "military-grade", "零配置", "永久免费", "全能", "秒连").
- Brand assets are licensed with the repository under GPL-3.0-or-later; trademark rights
  in the project name are addressed separately in `TRADEMARK.md`.
