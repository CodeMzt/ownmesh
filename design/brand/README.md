# OwnMesh 品牌资产 · Brand Assets

**OwnMesh（自有组网）** 的 Orbit 标识系统与可落地品牌资产。所有 SVG 均为自包含矢量：**不嵌入外部字体、位图或网络资源，不含任何 `<text>` 元素**（文字全部转为路径）；可在浏览器、Figma、Illustrator、Inkscape、Android/HarmonyOS 资源管线中独立打开。颜色与语气遵循 `docs/design/05-brand-identity-and-voice.md` 与 `docs/design/06-design-system.md`。

- 画布 / Canvas：暖白 `#FAF9F6` · 深色 `#0F0F10`
- 墨色 / Ink：`#141413` · `#F4F3EF`
- 强调 / Accent（仅节点、选中、链接、焦点）：`#0066CC` · `#4DA3FF`
- 标签语：**Own your mesh.** / 自有组网 · 自己的网络，自己掌握。

---

## 1. 资产清单

### 核心交付

| 文件 | 尺寸 / viewBox | 用途 | 颜色 |
|---|---|---|---|
| `ownmesh-mark.svg` | `32×32` | 主图形标（透明底）：页头、头像、图标核心 | 环 `#141413` · 节点 `#0066CC` |
| `ownmesh-mark-dark.svg` | `32×32` | 深色底图形标 | 环 `#F4F3EF` · 节点 `#4DA3FF` |
| `ownmesh-wordmark.svg` | `660.31×120` | 横向锁排：图形标 + 轮廓字标 | `#141413` / `#0066CC` |
| `ownmesh-wordmark-dark.svg` | `660.31×120` | 深色横向锁排 | `#F4F3EF` / `#4DA3FF` |
| `ownmesh-app-icon.svg` | `1024×1024` | 浅色圆角应用图标源（暖白底） | 底 `#FAF9F6` |
| `ownmesh-app-icon-dark.svg` | `1024×1024` | 深色圆角应用图标源（黑曜底） | 底 `#0F0F10` |
| `ownmesh-favicon.svg` | `32×32` | 简化小尺寸 favicon（16 px 优化；随 `prefers-color-scheme` 自动切换浅/深色） | 浅 `#141413/#0066CC` · 深 `#F4F3EF/#4DA3FF` |
| `ownmesh-social.svg` | `1200×630` | GitHub / 文档社交预览卡（深色主视觉） | 底 `#0F0F10`，字 `#F4F3EF`，节点 `#4DA3FF` |
| `brand-sheet.html` + `brand-sheet.png` | 1440 × 9977 | 一页品牌板：定位、标识、色彩、字体、语气、术语、组件、应用示例；HTML 可打印（`@page` + `print-color-adjust: exact`） | 浅色为主，含深色章节 |
| `preview.html` | 1440×900 | 资产预览 / QA 页，`?theme=light` 或 `?theme=dark` | 自动切换两套资产 |
| `render.mjs` | — | 用本机 Edge + `playwright-core` 渲染全部截图、导出 PNG 并校验 SVG | — |

### 附加源文件（同一设计系统，便于平台落地）

| 文件 | 尺寸 | 用途 |
|---|---|---|
| `ownmesh-wordmark-only.svg` / `-dark.svg` | `534.31×110` | 仅字标（不含图形标），用于「OwnMesh ｜ 自有组网」双语锁排 |
| `ownmesh-icon-foreground.svg` / `-dark.svg` | `1024×1024` | HarmonyOS / Android 自适应图标前景层（透明；图形 ⌀ 580 px = 56.6 %，位于 66 % 安全区内） |
| `ownmesh-icon-background.svg` / `-dark.svg` | `1024×1024` | 自适应图标背景层（满幅无透明；`#FAF9F6` / `#0F0F10` + 极轻纵深） |
| `ownmesh-icon-monochrome.svg` | `1024×1024` | Android 13+ 主题图标单色层（白色剪影，系统负责着色） |

### 截图与导出（`shots/`）

| 文件 | 尺寸 | 说明 |
|---|---|---|
| `shots/brand-sheet.png` | 1440×9977 | 品牌板整页截图（与根目录 `brand-sheet.png` 相同） |
| `shots/preview-light.png` | 1440×900 | 浅色资产预览（导航场景 + 锁排 + 应用图标 + 图形标/favicon + 组件 + 社交卡） |
| `shots/preview-dark.png` | 1440×900 | 深色资产预览（同为中文界面示例） |
| `shots/social-preview.png` | 1200×630 | `ownmesh-social.svg` 原尺寸渲染，用于社交预览 |
| `shots/social-preview-1280x640.png` | 1280×640 | GitHub 推荐尺寸：由同一张 SVG 居中裁切上下各 16 px，无内容损失 |
| `shots/app-icon-light-1024.png` / `-dark-1024.png` | 1024×1024 | 透明圆角 PNG，供生成 `.ico` / `.icns` / PWA 图标 |
| `shots/adaptive-foreground.png` / `-dark.png` | 1024×1024 | 自适应前景层 PNG（透明） |
| `shots/adaptive-background.png` / `-dark.png` | 1024×1024 | 自适应背景层 PNG（满幅） |
| `shots/adaptive-monochrome.png` | 1024×1024 | 单色主题图标层 PNG（透明） |

---

## 2. 设计说明

- **OwnMesh Orbit 图形标**：32 单位网格，圆心 (16, 16)；环半径 9.1、描边 2.8、圆头端点，289° 长弧；右上 −44° 处留 71° 开口；实心节点 r 3.0，坐落于环线上，两侧留白各 1.15 单位。可见外接框 21×21（5.5 → 26.5），几何居中。
- **favicon 小尺寸几何**：环半径 9.3、描边 3.3、节点 r 3.7、开口 84°——在 16 px 下仍能读出「环 + 开口 + 节点」。
- **字标**：`Own` 与 `Mesh` 同一 SemiBold 字重；字形轮廓取自 Inter SemiBold（SIL OFL 1.1）并转为路径，字母 **O 重绘为正圆**（外半径 765、内半径 515，2048 UPM），呼应轨道环；对 O–w、n–M、M–e、s–h 做了视觉字偶修正，整体字距约 −0.02em。
- **横向锁排**：图形标可见直径 96 px，大写字高 80 px（基线 y=100），间距 34 px；画布 660.31×120。可编辑源文件不依赖任何字体。
- **应用图标**：圆角方形半径 230（22.5 %），图形标 ⌀ 610 px（占画面 59.6 %），光学中心偏移 (−4, +4)；仅使用顶部高光、底部微暗与发丝内描边，克制的材质感。
- **社交卡**：深色黑曜底 + 细点阵 + 低饱和蓝色光晕；标签语、锁排、中文副标题全部为路径；右侧大轨道标 + 三枚设备节点（显示器 / 手机 / 家庭服务器）落在虚线轨道上。
- **品牌板**：九个章节（封面、定位、标识、色彩、字体、语气、术语、组件、应用示例），中英双语，纯系统字体，无网络请求。

---

## 3. 颜色

| 角色 | 浅色 Light | 深色 Dark | 说明 |
|---|---|---|---|
| Canvas 画布 | `#FAF9F6` | `#0F0F10` | 暖白 / 黑曜，纯色，无渐变底 |
| Surface 卡片 | `#FFFFFF` | `#18181A` | 卡片、分组列表、弹层 |
| Subtle 次表面 | `#F2F0EB` | `#242428` | 内嵌区、表头、选中行 |
| Ink 主墨色 | `#141413` | `#F4F3EF` | 正文、标题、轨道环 |
| Ink secondary | `#575651` | `#A3A29D` | 辅助文案、元信息 |
| Accent 强调 | `#0066CC` | `#4DA3FF` | 选中、链接、焦点、**节点**；不做大面积按钮填充 |
| Positive | `#167647`（点 `#28A745`） | `#44D082`（点 `#34C759`） | 已连接 / 正常 |
| Warning | `#B45309` | `#F5B041` | 数据已过期 / 受限 |
| Danger | `#D92D20` | `#FF6961` | 错误、破坏性文字操作 |

规则：正文与 UI 文字对比度 ≥ 4.5:1，图标与状态 ≥ 3:1；状态永不只靠颜色表达；主按钮为反相墨色（浅色底黑胶囊、深色底暖白胶囊）。

---

## 4. 字体

- **界面与正文**：系统无衬线栈，无 Web 字体下载、零加载延迟：
  `-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable", "Segoe UI", "PingFang SC", "Microsoft YaHei UI", "Noto Sans SC", "Noto Sans CJK SC", "Noto Sans", sans-serif`
- **数据与代码**：系统等宽 `ui-monospace, "SF Mono", "Cascadia Mono", "Roboto Mono", Consolas, monospace`，速率 / 字节 / 端口 / 时间使用等宽数字（tabular-nums）。
- **字标**：仅轮廓路径。字形来源 Inter SemiBold（SIL OFL 1.1，The Inter Project Authors），O 为原创正圆；社交卡中文「自有组网」轮廓来自 Noto Sans SC Medium（SIL OFL 1.1，Google LLC / Adobe）。**未嵌入字体文件**，仅将少量字形转为路径；O、字偶间距、锁排比例与图形标为原创设计。
- `brand-sheet.html` / `preview.html` 中的界面文字实时使用系统字体（不下载、不嵌入）；在 Windows 上中文优先使用已安装的 Noto Sans SC，其次 Microsoft YaHei UI。

---

## 5. 最小尺寸、安全区与使用规则

- **图形标最小尺寸**：16 px（favicon / 标签页），24 px（应用页头），32 px（应用图标核心）。16 px 以下使用 `ownmesh-favicon.svg` 的简化几何。
- **字标最小尺寸**：锁排宽度 ≥ 96 px（此时大写字高约 11.6 px）；更小时只用图形标。字标单独使用时宽度 ≥ 96 px。
- **安全区（Clear space）**：四周至少留出「环内孔直径」：`1× = 15.4` 单位（32 网格）= 可见环外径的约 0.73 倍。横向锁排按整组外缘计算安全区。
- **应用图标安全区**：图形标直径 610 px（59.6 %），位于 66 %（676 px）居中圆形安全区内；自适应前景层 580 px（56.6 %），小于 Android 66/108 dp（61.1 %）安全线，可安全用于圆形、圆角方形、水滴形等遮罩。
- **可用颜色**：环 = Ink，节点 = Accent（浅色 `#141413/#0066CC`，深色 `#F4F3EF/#4DA3FF`）。允许单色全 Ink 版本（如印刷、压印）；禁止其他配色。
- **禁止**：拉伸、旋转、重绘节点位置、增加第二环、在图形标外加圆圈、在标内加渐变/斜角/投影、红绿彩虹变体、在杂乱照片上使用、与第三方标识组合。
- **动效**：仅允许启动页 / 首次启动的 600 ms 轨道描边入场；`prefers-reduced-motion` 下静态；禁止循环动画。
- **内联使用**：`mark` / `wordmark` 中环与节点带 `class="om-ring"` / `"om-node"`，内联到 HTML 时可用 CSS 覆盖颜色（如 `.om-ring{stroke:currentColor}`）。

---

## 6. 如何导出各平台图标

`render.mjs` 已把 1024 px 源 PNG 导出到 `shots/`（透明圆角应用图标、自适应前/背景层、单色层）。以下命令以 ImageMagick 7（`magick`）为例，在 `design/brand/` 目录下执行；若本机没有 ImageMagick，可用任意图像工具按同等尺寸缩放。

### Windows `.ico`

```bash
magick shots/app-icon-light-1024.png -define icon:auto-resize=256,128,64,48,32,24,16 ownmesh.ico
```

`icon:auto-resize` 会内嵌 16 / 24 / 32 / 48 / 64 / 128 / 256 px 七档，透明圆角保持不变。深色场景（如深色任务栏 / 文档站）可用 `shots/app-icon-dark-1024.png` 生成 `ownmesh-dark.ico`。

### macOS `.icns`（仅文档 / 官网展示；产品本身不支持 macOS）

```bash
mkdir -p ownmesh.iconset
for s in 16 32 128 256 512; do
  magick shots/app-icon-light-1024.png -resize ${s}x${s} ownmesh.iconset/icon_${s}x${s}.png
  magick shots/app-icon-light-1024.png -resize $((s*2))x$((s*2)) ownmesh.iconset/icon_${s}x${s}@2x.png
done
iconutil -c icns ownmesh.iconset -o ownmesh.icns
```

图标自带圆角方形（r 230）与透明角；如需严格贴合 Apple 图标网格（824 px 主体 + 投影），在 1024 画布中用透明边距包一层 824 px 的 `ownmesh-app-icon` 即可。

### HarmonyOS 分层图标

将以下文件放入模块资源目录（如 `AppScope/resources/base/media/` 或 `entry/src/main/resources/base/media/`）：

| 资源 | 浅色 `base` | 深色 `dark` |
|---|---|---|
| `foreground.png` | `shots/adaptive-foreground.png` | `shots/adaptive-foreground-dark.png` |
| `background.png` | `shots/adaptive-background.png` | `shots/adaptive-background-dark.png` |

- 两层均为 1024×1024；前景透明、主体 56.6 %，兼容分层与遮罩裁切。
- 在 `module.json5` 的 `icon` 指向 layered image 资源（例如 `$media:layered_image`），其 JSON 引用 `foreground` 与 `background`；具体字段名以所用 DevEco Studio / HarmonyOS SDK 模板为准。
- 若只需单层 PNG，可直接把 `ownmesh-app-icon.svg` / `-dark.svg` 渲染为 1024×1024。

### Android 自适应图标（API 26+）

```bash
# 自适应层：108dp 画布，mdpi 108 / hdpi 162 / xhdpi 216 / xxhdpi 324 / xxxhdpi 432
for pair in mdpi:108 hdpi:162 xhdpi:216 xxhdpi:324 xxxhdpi:432; do
  d=${pair%%:*}; px=${pair##*:}
  magick shots/adaptive-foreground.png -resize ${px}x${px} app/src/main/res/mipmap-${d}/ic_launcher_foreground.png
  magick shots/adaptive-background.png -resize ${px}x${px} app/src/main/res/mipmap-${d}/ic_launcher_background.png
  magick shots/adaptive-monochrome.png -resize ${px}x${px} app/src/main/res/mipmap-${d}/ic_launcher_monochrome.png
done

# 旧式 / 回退启动图标：48 / 72 / 96 / 144 / 192
for pair in mdpi:48 hdpi:72 xhdpi:96 xxhdpi:144 xxxhdpi:192; do
  d=${pair%%:*}; px=${pair##*:}
  magick shots/app-icon-light-1024.png -resize ${px}x${px} app/src/main/res/mipmap-${d}/ic_launcher.png
done
```

`res/mipmap-anydpi-v26/ic_launcher.xml`：

```xml
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
  <background android:drawable="@mipmap/ic_launcher_background"/>
  <foreground android:drawable="@mipmap/ic_launcher_foreground"/>
  <monochrome android:drawable="@mipmap/ic_launcher_monochrome"/>
</adaptive-icon>
```

深色主题可将 `adaptive-foreground-dark.png` / `adaptive-background-dark.png` 放入 `mipmap-night-*`（或 `drawable-night`）资源目录。

### favicon

```html
<link rel="icon" href="/ownmesh-favicon.svg" type="image/svg+xml">
<link rel="alternate icon" href="/favicon.ico" sizes="32x32">
```

```bash
magick -background none ownmesh-favicon.svg -define icon:auto-resize=48,32,16 favicon.ico
```

- `ownmesh-favicon.svg` 内置 `prefers-color-scheme: dark` 样式，现代浏览器标签页会随系统切换浅/深色；不支持的旧浏览器回退到 `favicon.ico`（或 `shots/app-icon-light-1024.png` 生成的 ICO）。
- 若本机 ImageMagick 的 SVG 渲染代理输出异常，可先用 Edge 单独渲染 `ownmesh-favicon.svg` 为 16/32/48 PNG 再合并为 ICO。

### PWA / Web App Manifest

```bash
magick shots/app-icon-light-1024.png -resize 192x192 icon-192.png
magick shots/app-icon-light-1024.png -resize 512x512 icon-512.png
# maskable：用不透明的背景层 + 前景层合成，避免圆角外透明被填黑
magick shots/adaptive-background.png shots/adaptive-foreground.png -composite -resize 512x512 maskable-512.png
```

```json
{ "icons": [
  { "src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any" },
  { "src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any" },
  { "src": "/maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable" }
] }
```

### GitHub Social Preview

1. 仓库 **Settings → General → Social preview → Edit**。
2. 上传 `shots/social-preview-1280x640.png`（推荐 1280×640，无裁切风险）；也可直接上传 `shots/social-preview.png`（源尺寸 1200×630，GitHub 显示时会等比适配）。
3. 源文件为 `ownmesh-social.svg`（1200×630）；1280×640 版本由 `render.mjs` 居中裁切上下各 16 px 得到，画面内容完整保留。

### 重新渲染与校验

```powershell
# 在仓库根目录执行；需可用的 playwright-core（通过 NODE_PATH 或本地 npm 安装）与本机 Edge
node design\brand\render.mjs

# 可选：覆盖路径
$env:EDGE_PATH = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$env:PLAYWRIGHT_CORE = '<path-to-node_modules>/playwright-core'
node design\brand\render.mjs
```

脚本会：校验全部 `ownmesh-*.svg` 为自包含矢量（无外部 URL / 位图 / 字体 / `<text>`）→ 渲染 `brand-sheet.png`（写入根目录与 `shots/`）→ 渲染 `preview-light.png`、`preview-dark.png`、`social-preview.png`、`social-preview-1280x640.png` → 导出应用图标与自适应层 PNG → 检查无控制台错误、无破图、无横向溢出。任一失败以非零退出码结束。

直接查看：双击打开 `brand-sheet.html`、`preview.html?theme=light`、`preview.html?theme=dark`，或任意 `ownmesh-*.svg`（均可独立在 Edge / Chrome / Firefox 中打开）。

---

## 7. 商标与域名可用性提示

> 以下为发布前检查清单，不构成法律意见。

- **商标**：`OwnMesh` 尚未做正式检索。公开发布前，请在中国（CNIPA）、美国（USPTO）、欧盟（EUIPO）及 WIPO Global Brand Database 检索第 9 类（软件）与第 42 类（SaaS / 网络服务）的相同或近似标；同时检索中文「自有组网」是否被在先使用。
- **域名与账号**：核查 `ownmesh` 相关域名（`.com` / `.org` / `.dev` / `.io` / `.cn` 等）、GitHub 组织、npm / PyPI / crates.io / Docker Hub 包名与社交账号；确认后再写入 README 徽章、文档链接与容器镜像路径。
- **应用标识**：`app.ownmesh.*`（`app.ownmesh.desktop` / `app.ownmesh.harmony` / `app.ownmesh.android`）目前是默认方案，上架 AppGallery / Google Play / Microsoft Store 前需确认包名与签名主体一致，并检查是否与在先应用冲突。
- **治理**：品牌资产随仓库以 GPL-3.0-or-later 授权；项目名称与标识的使用规范由根目录 `TRADEMARK.md` 约定（fork 可声明 "based on OwnMesh"，但不得暗示官方背书）。检索结果与决定建议记录到 `TRADEMARK.md` / 发布清单。

---

## 8. 已知限制

1. **字标来源**：字母轮廓基于 OFL 授权的 Inter SemiBold 转曲（O 为原创正圆，字偶与锁排为手工调整），并非从零手绘每一笔；README 已按要求署名。若未来需要完全脱离任何字体来源的商标注册版本，可在现有字标基础上继续重绘 `w/n/M/e/s/h` 骨架。
2. **favicon 自动深色**：依赖浏览器对 SVG favicon 中 `prefers-color-scheme` 的支持（Chrome / Edge / Firefox 等现代浏览器支持；部分 Safari 版本或旧浏览器会回退为 ICO，或按浅色版本显示）。
3. **品牌板与预览页的界面文字**使用系统字体渲染：本机 Windows 截图为 Segoe UI Variable + Noto Sans SC；在 macOS / Linux 上打开 HTML 时界面文字会随系统字体略有差异，所有 SVG 资产则完全一致。
4. **`.ico` / `.icns` 未随包生成**：需要本机 ImageMagick / `iconutil` 按第 6 节命令导出；仓库仅提供 1024 px 透明 PNG 源与 SVG 源。
5. **GitHub 1280×640 版本**由 1200×630 上下居中裁切 16 px 得到（设计时已保证四边安全边距），并非独立 1280×640 源文件。
6. **深色自适应层命名**：Android / HarmonyOS 的主题资源目录命名随项目结构与 SDK 版本不同，README 给出的是通用做法，落地时以项目资源规范为准。
7. **品牌板长度**：`brand-sheet.png` 为 1440×9977 的长图；打印时建议按 1440 px 页面宽度缩放（`@page size: 1440px auto`），或直接使用 HTML 版本另存 PDF。
