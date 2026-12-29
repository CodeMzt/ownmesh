# 06 · Design System: Visual Language, Tokens, and Components

Status: Draft for review · Direction: ADR-0008 (A base + B native layers + C signal density) · Depends on: `05-brand-identity-and-voice.md`

This document is the implementation contract for every OwnMesh interface: Web console,
Windows/Linux desktop, HarmonyOS, and Android. It defines shared tokens, materials,
typography, layout, components, accessibility, and cross-platform mapping. Brand naming and
copy rules are in `05-brand-identity-and-voice.md`; flows and states are in `07-ux-and-interaction.md`.

## 1. Direction in one page

**Lines and Focus share the same devices, permissions and actions.** Lines uses
space, type weight and blue brackets to mark the selected device. Focus connects it
to its actions with a warm bundle of lines. Keep the stored values `system`, `light`
(Lines) and `dark` (Focus). Use the [design tokens](../../contracts/design/tokens.json)
for colors and the [interaction study](../../design/product/README.md) for behavior.

- **Overview** starts with device selection. Place actions alongside the list on wide
  screens or below it on narrow screens. Hide the connector first when space is tight.
  The web console also offers a network map. Selection never grants access or opens
  a remote session. Show availability and permissions independently.
- **Devices, Traffic, Security** are structured and scannable: inset grouped lists and
  compact tables/cards, inline sparklines, status pills, and keyboard-friendly actions.
- **Mobile** follows platform-native structure (large title, bottom tab bar, grouped lists,
  sheets, navigation rail on tablets) while using OwnMesh tokens.
- **Glass is punctuation, not wallpaper.** Blur appears only on floating navigation,
  mobile tab bars, popovers, sheets, and the device detail overlay; content surfaces are
  solid. Budget: at most six concurrently visible blurred surfaces on desktop, three on
  mobile; zero on data tables/cards (design limit; measured gates/workloads are owned by
  `11-performance-engineering.md`).
- **Motion explains state.** Move the connector when the selection changes, then
  stop. With `prefers-reduced-motion`, jump to the new position.
- **Copy is part of the component.** Every component spec includes i18n width behavior and
  strings from the glossary; no hard-coded text.

## 2. Token architecture

Three layers, one source:

```text
contracts/design/tokens.json  (primitive → semantic → component; light + dark values)
        │
        ├─ web:    build script → apps/web/src/styles/tokens.css (CSS custom properties)
        ├─ harmony: build script → entry/src/main/resources/{base,dark}/element/color.json
        │             + generated Dimension/Typography constants
        └─ android: build script → core/designsystem/.../OwnMeshTokens.kt (Compose + ColorScheme)
```

Rules:

- Feature code MUST use semantic or component tokens. Raw color hex, pixel font sizes,
  and z-index literals are forbidden in feature CSS/UIs; Stylelint/Detekt/custom ArkTS lint
  fail the build. Geometry constants (spacing multiples) use spacing tokens.
- Primitive layer holds the raw ramps; semantic layer names intent (`surface.canvas`,
  `ink.secondary`, `border.subtle`, `accent`, `status.danger`, `glass.nav`, `shadow.float`);
  component layer only for stable component-specific decisions (`button.primary.bg`).
- Token names are camelCase in JSON/TS/Kotlin and kebab CSS custom properties:
  `color.surface.canvas` → `--om-surface-canvas` / `--surface-canvas` (web uses `--om-*`
  prefix to avoid collisions with third-party CSS; docs below show short names in tables).
- Dark values are not an automatic inversion: surfaces lift toward `#18181A/#242428`,
  ink softens to `#F4F3EF/#A3A29D`, accent brightens to `#4DA3FF`, shadows deepen, and
  glass opacity increases.
- Theme selection: `system` (default) → explicit light/dark persisted per app; switching is
  instantaneous with no flash (theme class applied before first paint on web; WindowInsets/
  Compose and ArkUI theme state initialized from stored preference).

## 3. Color tokens

### 3.1 Neutral surfaces and ink

| Semantic token | Light | Dark | Use |
|---|---|---|---|
| `surface.canvas` | `#FAFBF9` | `#141515` | App background, orbital canvas, page canvas |
| `surface.card` | `#FFFFFF` | `#202121` | Cards, grouped lists, sheets, popovers |
| `surface.elevated` | `#FFFFFF` | `#282928` | Hovered/active cards, inspector, command palette |
| `surface.subtle` | `#EFF2F6` | `#292A29` | Insets, table header, selected row, fields |
| `surface.hover` | `#F2F5FA` | `#2C2D2B` | Row hover, ghost button hover |
| `surface.inverse` | `#1B222C` | `#F8F5EB` | Primary CTA background |
| `ink.inverse` | `#FFFFFF` | `#141515` | Text on inverse surface |
| `ink.onAccent` | `#FFFFFF` | `#1F140E` | Text and icons on accent fills |
| `ink.primary` | `#1B222C` | `#F8F5EB` | Headlines, body, primary labels |
| `ink.secondary` | `#505C68` | `#BEBFB9` | Supporting copy, metadata |
| `ink.tertiary` | `#606C77` | `#AEAFAA` | Placeholders, timestamps (meets 4.5:1 on canvas/card) |
| `ink.disabled` | `#9DA6B1` | `#777A77` | Disabled text (with non-color affordance) |
| `border.subtle` | `rgba(27,34,44,.12)` | `rgba(248,245,235,.14)` | Hairlines, card borders, dividers |
| `border.strong` | `rgba(27,34,44,.28)` | `rgba(248,245,235,.29)` | Hover/focus-ready borders, field outlines |
| `scrim` | `rgba(21,27,37,.34)` | `rgba(0,0,0,.58)` | Modal/sheet backdrop |
| `skeleton.base` | `#E4E8EE` | `#262727` | Loading shapes |
| `skeleton.highlight` | `#DADFE7` | `#333430` | Shimmer/highlight (disabled under reduced motion) |

### 3.2 Accent, data, and status

| Semantic token | Light | Dark | Use |
|---|---|---|---|
| `accent` | `#193FB7` | `#FF7955` | Selection, links, focus, active nav icon |
| `accent.hover` | `#102D94` | `#FF987B` | Hover on accent text/icons |
| `accent.soft` | `#E9EFFE` | `#39251F` | Selected row background, icon chip |
| `focus.ring` | `#193FB7` | `#FF987B` | 4 px soft focus halo; 2 px solid outline uses `accent` |
| `data.download` | `#193FB7` | `#FF7955` | Download rates/lines, primary series |
| `data.upload` | `#086E64` | `#84D2B7` | Upload rates/lines, secondary series |
| `data.neutral` | `#626D79` | `#A1ABA9` | Idle/no-data line, sparkline baseline |
| `status.ok` | `#086E64` | `#84D2B7` | Connected/healthy text & icon |
| `status.ok.dot` | `#08796C` | `#84D2B7` | Status dot (never the only signal) |
| `status.ok.soft` | `#E6F7F3` | `#17302A` | Healthy badge background |
| `status.warn` | `#935106` | `#F7CB7C` | Stale/degraded/warning text |
| `status.warn.soft` | `#FFF6E6` | `#372C1A` | Warning badge/notice background |
| `status.danger` | `#AA333F` | `#FFA58F` | Errors, destructive labels/icons |
| `status.danger.soft` | `#FFF0F2` | `#3D2026` | Error notice background |
| `status.info` | `#193FB7` | `#FF916F` | Informational notices |
| `status.info.soft` | `#E9EFFE` | `#39251F` | Info notice background |

Pair status colors with text or an icon. Charts and legends use `data.download`
and `data.upload` with arrowheads, dash patterns and labels for direction.

### 3.3 Glass and elevation

| Token | Light | Dark | Use |
|---|---|---|---|
| `glass.nav` | `rgba(255,255,255,.78)` + blur 20px saturate 180% | `rgba(26,26,29,.76)` + blur 20px saturate 160% | Top capsule nav, mobile tab bar |
| `glass.float` | `rgba(255,255,255,.88)` + blur 24px | `rgba(32,32,36,.88)` + blur 24px | Popover, sheet, detail card overlay, command palette |
| `glass.edge` | `rgba(255,255,255,.86)` inset top 1px | `rgba(255,255,255,.11)` inset top 1px | Subtle glass rim highlight |
| `shadow.card` | `0 1px 3px rgba(20,20,19,.04), 0 8px 24px rgba(20,20,19,.03)` | `0 1px 2px rgba(0,0,0,.36), 0 8px 24px rgba(0,0,0,.22)` | Device cards, grouped sections |
| `shadow.float` | `0 12px 36px rgba(20,20,19,.10), 0 2px 8px rgba(20,20,19,.05)` | `0 16px 48px rgba(0,0,0,.54), 0 2px 10px rgba(0,0,0,.30)` | Sheets, popovers, floating panels |
| `shadow.hover` | `0 10px 28px rgba(20,20,19,.09)` | `0 12px 32px rgba(0,0,0,.44)` | Hovered device/node cards |

Fallbacks: if `prefers-reduced-transparency: reduce` (web), platform transparency setting,
or blur support is unavailable, glass tokens become solid `surface.card`/`surface.elevated`
with the same border. CSS uses `@supports (backdrop-filter: blur(1px))`.

### 3.4 Component palette commitments

- Pair inverse surfaces with inverse ink. On an accent fill use `ink.onAccent`.
- Destructive actions in menus/dialogs use `status.danger` text/icon on neutral surface;
  filled red is limited to critical inline error toasts where unavoidable.
- Device glyphs: neutral fills (`surface.subtle` / `border.strong`), accent only for the
  active/selected device; offline devices use 55% opacity + grayscale glyph and "Offline".

## 4. Typography and numerals

| Style | Desktop (Web/Tauri) | Mobile (HarmonyOS/Android) | Weight | Line height | Tracking | Use |
|---|---|---|---|---|---|---|
| `display` | 34 px | 30–34 px (large title) | 700 | 1.15 | -0.025em | Mobile large title, onboarding hero |
| `title1` | 28 px | 26 px | 700 | 1.2 | -0.02em | Page titles (desktop) |
| `title2` | 22 px | 22 px | 650 | 1.25 | -0.02em | Section titles, dialog titles, device inspector name |
| `title3` | 18 px | 18–20 px | 600 | 1.3 | -0.015em | Card group titles, sheet titles |
| `headline` | 15 px | 16–17 px | 600 | 1.35 | -0.01em | Row titles, navigation active label |
| `body` | 14 px | 15–16 px | 400 | 1.55 | 0 | Default copy |
| `callout` | 13 px | 14 px | 400 | 1.5 | 0 | Secondary copy, metadata |
| `subhead` | 12.5 px | 13 px | 500 | 1.4 | 0 | Field labels, table headers (sentence case) |
| `caption` | 12 px | 12 px | 400 | 1.35 | 0 | Helper text, timestamps |
| `micro` | 11 px | 11 px | 500 | 1.3 | 0.01em | Badges, overline labels (sparingly) |
| `metric` | 28–32 px tabular | 26–30 px tabular | 650 | 1.1 | -0.02em | Rate/usage headline values |
| `mono` | 12.5 px | 13 px | 400 | 1.45 | 0 | Addresses, codes, logs, file sizes in tables |

- Font stack: `-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI Variable", "Segoe UI", "PingFang SC", "Microsoft YaHei UI", "Noto Sans CJK SC", "Noto Sans", sans-serif` (platform-native equivalents on Android `Roboto`/`Noto Sans CJK`, HarmonyOS `HarmonyOS Sans`). No webfont downloads.
- Numerals in rates, byte counts, percentages, ports, and timestamps use tabular figures
  (`font-variant-numeric: tabular-nums`; Compose `FontFeatureSetting("tnum")`; ArkUI
  monospace/tabular font feature or monospaced metric font).
- Text never scales below 11 px; mobile supports OS font scaling up to 200% with layouts
  reflowing rather than truncating primary actions; desktop browser zoom to 200% is a test
  matrix requirement.
- Max line length for prose is 72ch; data labels never truncate critical units (rate shows
  value+unit together or wraps).

## 5. Spacing, shape, and layout

### 5.1 Spacing scale (4 px base, plus 2 px hairline)

`space.0=0`, `space.1=2`, `space.2=4`, `space.3=8`, `space.4=12`, `space.5=16`,
`space.6=20`, `space.7=24`, `space.8=32`, `space.9=40`, `space.10=48`, `space.11=64`.

- Card padding: 16 px mobile, 20–24 px desktop; compact data rows 10–12 px vertical.
- Stack gaps: 8 px inside controls, 12–16 px between related fields, 24 px between groups,
  32–48 px between page sections.
- Use 4/8/12/16/24/32 as the visible rhythm; 2/20 exist for optical alignment only.

### 5.2 Radii

| Token | Value | Use |
|---|---|---|
| `radius.xs` | 6 px | Badges, inline code, tiny chips |
| `radius.sm` | 10 px | Inputs, small buttons, menu items |
| `radius.md` | 14 px | Cards, grouped lists, table containers |
| `radius.lg` | 18 px | Sheets, dialogs, popovers, large cards |
| `radius.xl` | 24–26 px | Device island cards, hero surfaces, mobile sheets top corners |
| `radius.pill` | 999 px | Capsule nav, primary buttons, segmented controls, status pills |

### 5.3 Controls and touch targets

- Desktop pointer controls: 32 px compact (table inline icon buttons, 28–32 px visual with
  44 px hit area where feasible), 36 px standard tool/round buttons, 40–42 px form fields
  and primary buttons. Minimum pointer target 28 px, recommended 36 px.
- Touch (all mobile, and coarse-pointer web): minimum 44×44 px hit area; primary buttons
  48–52 px tall; list rows minimum 52 px; bottom tab items 49–56 px plus safe area.
- Segmented control: container height 32 px desktop / 36–40 px mobile; selected thumb
  translates with 220 ms spring-like cubic-bezier; each segment label 12.5–13 px medium.
- Focus ring: 2 px solid `accent` with 2 px offset plus optional 4 px soft halo; visible on
  every interactive element and on cards/device nodes via their inner card; never
  `outline: none` without replacement. Minimum target/focus contrast 3:1 against adjacent
  colors.

### 5.4 Breakpoints and responsive rules

| Name | Width | Navigation | Overview | Data pages |
|---|---|---|---|---|
| `compact` | < 600 px | Bottom tab bar (floating capsule on Web, native bar on mobile), large title | List above actions | Inset grouped cards; 1 column; horizontal scroll only inside tables if unavoidable |
| `medium` | 600–839 px | Bottom tab bar or compact top nav | Use two columns when both fit | 2-column card grid; compact tables |
| `expanded` | ≥ 840 px | Top centered capsule nav (Web/Desktop) or navigation rail (tablet native) | List beside actions with a selection connector | Grouped list + detail/inspector; dense tables with inline actions |
| `wide` | ≥ 1240 px | Same as expanded | Stage max-width 1240 px, centered, generous margins | Content max-width 1280 px; 12-column grid, gutters 24 px |

- Desktop minimum window 840×580 (Tauri); web supports 320 px width as a hard floor with
  no horizontal page overflow at 320/345/390 px tests. Use `env(safe-area-inset-*)` on
  mobile web with `viewport-fit=cover`.
- Tablet 760 vp (HarmonyOS) switches traffic/security to two columns; Android uses
  `WindowSizeClass` (`compact`/`medium`/`expanded`) with navigation rail at expanded.
- Sticky/fixed elements: top nav 56–64 px desktop, large title collapses into a compact
  header on scroll mobile; content padded 16 px compact / 24–32 px desktop.
- Safe areas: modals/sheets respect keyboard insets, gesture bars, display cutouts; no
  content hidden behind bottom tab bar (add scroll padding).

## 6. Motion

| Token | Duration | Easing | Use |
|---|---|---|---|
| `motion.instant` | 0–80 ms | linear | Pressed/hover feedback |
| `motion.fast` | 120–160 ms | `cubic-bezier(0.2, 0.8, 0.2, 1)` | Hover, small fades, tooltips |
| `motion.base` | 200–220 ms | `cubic-bezier(0.22, 0.8, 0.28, 1)` | Nav pill thumb, segmented thumb, sheet enter, page transition |
| `motion.slow` | 260–320 ms | `cubic-bezier(0.22, 1, 0.36, 1)` | Device focus zoom, inspector reveal, large sheet |
| `motion.orbit` | 1.2–1.6 s loop | linear | Flow particles on paths (only with measured positive rate) |

Rules:

- The selection connector can interpolate its path locally. Prefer `transform`, `opacity`, and (sparingly) `filter`; never animate layout
  properties, widths, box-shadow, or background-position in hot paths.
- Page transitions are 4–6 px cross-fade/slide + opacity ≤ 220 ms; content does not replay
  entrance animations on live data refresh (counts update in place, no re-mount).
- Live traffic updates NEVER animate the whole page: only digits, line dash offset/opacity,
  and chart paths update. Charts redraw at sample cadence (2 s) or pointer events, not
  continuous 60 fps.
- Glass surfaces stay static; blur is never animated. A sheet slides with its content while
  blur is pre-applied.
- `prefers-reduced-motion: reduce` (web), OS reduce-motion settings (Windows/Linux, Android, HarmonyOS):
  transitions become ≤ 80 ms opacity fades; flow particles and orbit zoom are disabled
  (static connectors); drag still moves directly; skeletons stop shimmering.
- Haptics (native mobile): light selection tick for tab/segment change, medium impact for
  drag pickup/drop and destructive confirm; none for data ticks. Respect OS haptics off.
- Reduced transparency: glass tokens switch to solid as above.

### Everyday tasks and administration

- Lead with what people can do on this computer and where to request access. Group rename, disable and revoke under device management. Keep protocols, addresses and key rotation in advanced settings. Show loss of access or an actionable failure next to the affected task.
- Move the selection marker to the new destination as content enters. Anchor expansions to their triggers and return focus on dismissal. Use light and depth to distinguish pressed, raised and selected states. Rapid input should settle on the latest choice.
- Prefer hover and keyboard focus on desktop, press feedback and reachable controls on phones. Keep the remote image, input release, screen clearing and sensitive data removal immediate. Animate the surrounding controls.

## 7. Iconography and imagery

- **System icons:** 24×24 grid, 1.5 px stroke, round caps/joins, currentColor; use the
  curated Lucide subset where it meets the grid (tree-shaken per icon; no icon fonts, no
  runtime network). Custom device glyphs (desktop, laptop, tower, phone, tablet, server,
  node, orbit hub) share the same stroke and corner language.
- **Sizes:** inline 14–16 px, buttons 16–18 px, navigation 18–20 px, empty states 36–48 px
  in a soft chip. Icons are never the only label for primary navigation on expanded
  screens (icon + text); icon-only buttons require accessible labels + tooltips.
- **Status dots:** 6–8 px dot inside status pills; pulse animation only while connecting
  (≤ 1.2 s, disabled reduced motion); offline dot is hollow/muted.
- **No emoji** in product chrome, notifications, or docs headings. No custom illustration
  per empty state beyond one relevant line icon.
- **Flag/locale icon:** none; language switch uses text ("中文 / EN").

## 8. Component specification

Each component is implemented once per platform using shared tokens and behavior rules.
The Web/Tauri UI kit lives in `apps/web/src/components/ui/`; Harmony/Android implement
native equivalents with the same anatomy and state names.

### 8.1 Buttons and icon buttons

- Variants: `primary` (inverse surface, 40/48 px height, radius pill for standalone CTA,
  radius `sm` inside forms), `secondary` (surface + border + ink), `ghost` (transparent,
  hover `surface.hover`), `accent-soft` (accent text on accent-soft for inline selection
  actions), `destructive` (secondary/ghost styling with danger text; filled danger only
  inside error dialogs when explicitly justified).
- States: default, hover, pressed (scale .985 or surface shift), focus-visible, loading
  (spinner replaces leading icon, label remains or becomes `Working…` after 400 ms),
  disabled (50% content opacity/no pointer; reason exposed via helper text/tooltip).
- Loading buttons lock width to avoid layout shift. Icon buttons expose `aria-label`/tooltip.
- Minimum widths: 72 px desktop, 96 px primary mobile; text never clipped at 200% font scale.

### 8.2 Segmented control

- Used for time ranges (5 min / 24 h / 7 d / 30 d), view/control modes, filters (All /
  Online / Proxy only / Offline), and light/dark/system where compact.
- A single thumb moves behind the selected segment; click/arrow-key/Home/End changes
  selection; accessible `radiogroup` semantics or native segmented controls; label and
  values from i18n (widths vary EN/ZH).
- On narrow widths with 4+ segments, allow horizontal scroll with fade affordance or wrap
  into a full-width 2×2 grid; never compress labels below 11 px.

### 8.3 Fields, search, and forms

- Field: label above control (12.5 px medium), control 42 px desktop / 48–52 px mobile,
  radius `sm`, border `border.subtle` → `border.strong` on hover → 2 px accent focus;
  helper/error text below in `caption` with icon for error. Error state does not rely on
  red border alone; error text uses `role=alert`/`aria-describedby`.
- Search: leading search icon, clear button appears when non-empty, `type="search"`,
  Esc clears then dismisses; debounce 120 ms; results announce count via live region.
- Password/verification code fields: show/hide password button on password fields; numeric
  keypad for codes on mobile; autocomplete attributes (`current-password`, `one-time-code`);
  never autofill or log desktop passwords on remote hosts.
- Picker/combobox: custom trigger + popover listbox with typeahead, Home/End/arrow
  navigation, Enter select, Esc close, selected checkmark, optional grouping; mobile uses
  native wheel/list sheet for large option sets. Popover flips above/below to fit viewport
  with 8 px margin.
- Switch: 44×26 px track, 20 px thumb, 180 ms spring; label on the left, state text or
  helper if needed; never use for destructive immediate actions; accessible `switch` role
  with checked state.
- Slider (rate limit, quotas): 4 px track, 18 px thumb, 44 px touch target, keyboard
  arrows ± step, Home/End min/max, value readout with unit; editable numeric small chip
  optional.

### 8.4 Cards, inset grouped lists, and rows

- **Grouped card:** solid `surface.card`, 1 px `border.subtle`, radius `md`, optional
  section header 13 px secondary above (outside card, 8 px inset). Rows inside are 52–60 px
  (desktop 48–56) separated by hairlines inset to the text column (not full-bleed when
  leading icons exist); first/last row corners inherit card radius.
- **Data table:** compact header 12 px sentence case,
  secondary, 32–36 px tall; rows 44–48 px desktop, stacked cards on compact; numeric
  columns right-aligned tabular; row hover `surface.hover`; actions inline 28–32 px icon
  buttons revealed on hover/focus but always reachable via keyboard/context menu; sticky
  header within page scroll container; optional virtualization > 100 rows.
- **Device row:** glyph chip 36–40 px, name (headline) + subline (model/platform · address),
  live rate (download + upload compact), status pill, trailing chevron/action menu.
  Disabled remote/file actions show a concise reason in detail, not as repeated disabled
  buttons in every row.
- **Inset grouped list (mobile):** card background `surface.card` or grouped background
  `surface.canvas` with 16 px horizontal insets, 10–12 px between groups, 44–52 px rows,
  chevron/disclosure, destructive items danger text.

### 8.5 Device selection and network map

- In Lines, actions sit by the computer name and a short rule marks the press.
  In Focus, a connector runs from the selected name to its available actions.
  A preview cannot execute actions for a new target. Releasing outside cancels it.
- With reduced motion, brackets, type weight and labels carry the selection.
  Preserve name, status and touch targets on narrow screens. Give the session
  the full viewport and restore its device on return.
- The web console routes to device details or permissions. The following orbit
  guidance applies only to its optional network map.

- Stage: solid warm canvas with a very subtle dot grid (opacity ≤ 6%) only in the island
  stage; two dashed orbit rings centered on the hub at 0.27×/0.42× of the min viewport
  dimension; max width 1240 px, min height 440 px desktop; compact mobile uses one ring
  and reduced radii so 6–7 nodes fit without label collisions.
- Hub node: 112–196 px responsive circle, glass-strong or solid white/dark with layered
  concentric ring + orbit mark; label pill "Egress"/出口 or "Control"/控制 depending on
  role; subtle pulse ring only while connecting, static while stable.
- Peripheral node: rounded-square card (78% of node extent), device glyph, name pill below
  with status dot; offline node at 55% opacity/grayscale with `Offline` label; proxy-only
  uses a distinct dashed-ring glyph and `Proxy only` label.
- Connections: thin 1.2 px Bézier path hub→node, neutral at rest; two dashed overlay
  strokes animate only when measured rates for that device and the shared egress/total are
  both > 0: download accent (`data.download`) and upload green (`data.upload`), direction
  encoded by dash pattern + arrowhead/particle direction, speed/intensity log-scaled and
  capped. Zero/no/stale sample → static line; never fabricate motion.
- Drag: pointer/touch drag moves nodes within clamped bounds; drop snaps to slots and
  persists layout per breakpoint; keyboard alternative: focus node → arrow keys nudge,
  Enter selects, "Reset layout" restores defaults (persisted layout keyed by layout bucket
  and device set; changes reset gracefully when devices change).
- Focus behavior: selecting a device pauses orbit flow, zooms/offsets the stage, and opens
  the detail card (desktop side/floating card; compact bottom sheet). Clicking blank or Esc
  returns to overview and restores focus to the originating node. Only measured flows are
  drawn; stale/offline states freeze flow and show the stale pill.
- Performance: React renders static structure only; geometry updates are direct DOM/SVG
  writes in rAF during transition/drag; steady traffic ticks update stroke attributes
  without layout writes (automated assertion). Device glyphs use a shared `<defs>`/sprite,
  not per-node gradients. Pause all flow animations when hidden or `[inert]`.

### 8.6 Status, badges, notices, and toasts

- **Status pill:** 24 px tall, dot 6 px + label (12 px); tones ok/warn/danger/neutral;
  offline uses hollow dot; stale uses warn tone + clock icon; "Proxy only" is informational
  neutral/accent-soft, not a warning.
- **Notice/banner:** inline block above content or section; 12 px radius, icon + text +
  optional action; info/warn/danger variants use soft backgrounds; never dismiss security
  warnings automatically. A server maintenance response (`503 maintenance_in_progress`)
  uses the single shared maintenance notice "OwnMesh is briefly paused for maintenance.
  Try again in a moment." with Retry, keeps the draft, never logs out, and is never
  rendered as a generic error.
- **Inline alert (form/dialog):** compact soft-surface Notice variant (danger for failed
  verification, warn for rate limiting, info for pending states) placed above the fields
  or action row inside the form/dialog, never a toast; icon + one-sentence message +
  optional Retry/countdown action; `role=alert`; field-level errors use
  `aria-describedby`/`aria-invalid`; focus stays in the dialog and the user's input/draft
  is preserved.
- **Toast:** bottom-center desktop (above bottom edge 24 px) / above tab bar mobile;
  max-width 420 px; auto-dismiss 4 s for success, persistent with close for errors when
  action is required; `role=status` (polite) for success, `role=alert` for errors. One
  toast at a time, new replaces old.
- **Dialog:** modal centered 420–480 px desktop; title `title2`, body `body`, actions
  right-aligned cancel then confirm (mobile stacked full-width, confirm at bottom); focus
  trap, initial focus on least destructive control for destructive dialogs, Esc closes
  unless busy, background inert + scroll locked, return focus to trigger; backdrop scrim
  + optional blur only for sheets/dialogs (budget counts).
- **Step-up verification dialog:** reuses Dialog + §8.3 password/verification-code fields;
  title "Verify it's you", body explains the sensitive action and adds the trusted-device
  note when applicable; primary Verify, secondary Cancel, no "remember this device"
  option. Busy locks fields/buttons and Esc; errors render inline in the dialog using the
  compact Inline alert: generic `step_up_failed` ("That password or verification code
  didn't work" — no oracle; password cleared, focus returns to it), `429 rate_limited`
  with retry countdown and Verify disabled until the retry time, network Retry, and
  `503 verifier_upgrade_failed` recovery copy. Wrong password/TOTP/replayed TOTP and rate
  limiting never close the dialog, clear the session/cookie/CSRF basis, trigger a global
  logout, or reset the draft; only `401 session_invalid` closes the dialog and routes to
  sign-in with a notice. Cancel applies nothing and returns focus to the still-dirty form
  behind the scrim.
- **Restore quarantine banner:** persistent, non-dismissible top banner (Notice warn/danger
  soft surface, icon + text) on every admin page while the server is in bootstrap
  quarantine; it cannot be closed and accompanies disabled data-plane/grant/signing
  actions with reasons (07 §3.9).
- **Sheet (mobile):** native UISheet/dialog-style bottom sheet with grabber, detents
  (medium/large), drag-to-dismiss disabled while a form is dirty; safe-area bottom padding;
  keyboard avoidance; scrim tap closes when not busy. Web compact uses a CSS sheet with the
  same focus/scroll behavior.
- **Popover/menu/tooltip:** anchored with 8 px flip margin, 10–14 px radius, `shadow.float`,
  solid or glass.float (budget), menu items 36–44 px, destructive item separated by divider
  with danger text; tooltips only for icon-only controls/short hints, not for essential
  help text; 300 ms delay, hover/focus triggered, Esc dismisses.

### 8.7 Navigation and command palette

- **Desktop top capsule (Web/Tauri expanded):** centered pill `glass.nav`, height 48–52 px,
  four items (icon 16 px + label), selected thumb slides 220 ms; brand mark + name left,
  status/health popover, refresh, theme, sign out right; sticky top with 12–16 px offset,
  content starts below with 20–24 px clear space.
- **Mobile bottom tab bar:** native bar (HarmonyOS/Android) or floating glass capsule on
  Web compact; 4 tabs with 22–24 px icons and 11–12 px labels; selected state accent icon +
  full-opacity label; safe-area padding; hide on immersive remote desktop/file fullscreen.
- **Page header:** title + optional one-line subtitle + primary action; compact uses large
  title (34 px) that collapses to 17 px header on scroll; back button in stacked pages.
- **Command palette (Web/Desktop expanded only; 1.x progressive enhancement, not a 1.0 release gate):** `Ctrl/Cmd+K` opens a
  centered 560–640 px glass/solid panel with search input, grouped commands (Go to, Device
  actions, Appearance, Account), arrow/Enter/Esc, shortcut hints right-aligned; available
  on pointer devices too via a search button; commands mirror real actions and respect
  permissions (disabled with reason). Mobile does not require a command palette.
- **Keyboard shortcuts:** `1–4` switch primary pages on expanded Web/Desktop (ignored while
  typing), `?` opens shortcut help, `/` focuses search on Devices, `Esc` closes top layer,
  `R` refreshes when no modal open. Never override browser/OS reserved combos except within
  an explicitly captured remote desktop surface.

### 8.8 Data visualization

- **Rate chart:** SVG/Canvas area+line; download solid `data.download` line with 14% gradient fill,
  upload solid green line with 8% fill; 1 px grid lines `border.subtle`; y-axis max rounded
  to 1/2/5×10ⁿ of units (or 1024 multiples for bytes/s, documented); x-axis 4–5 labels
  in locale time (24h), values `KB/s`, `MB/s`; gaps render as breaks in the line, never
  zero; hover/pointer crosshair + tooltip (time, download, upload, gap label), keyboard
  slider on chart with arrow navigation (role=slider or described data table fallback
  toggle "Show data table").
- **Sparkline (device rows):** 56–72×20–24 px, single series (total or download), no axes,
  uses `data.download` at 70% opacity; gap breaks; no animation on tick; hidden if no data.
- **Meter/usage bar:** 6 px track rounded, fill accent, accessible progressbar with
  value text; quota bar switches to warning/danger only when over threshold, with text
  "82% of quota".
- **Metric card:** label 12.5 px secondary, value `metric` tabular + unit 13 px, delta or
  sublabel optional, mini sparkline aligned right, state pill if stale; four cards in 4-col
  desktop / 2×2 mobile; no card taller than 132 px.
- **Charts re-render only on data/range/size changes**; path generation is memoized and
  measured; point caps and decimation thresholds follow the workloads in
  `11-performance-engineering.md`; range switching shows skeleton/shimmer within the
  chart area, never "No data" flash.

### 8.9 Remote desktop and file workspace chrome (Desktop + mobile)

- **Remote viewport:** black (`#0B0B0C`) canvas behind the framebuffer, no warm chrome
  bleed; compact top HUD bar with connection status pill, latency/achieved-FPS/bitrate
  metrics (secondary, tabular), view/control segmented toggle, **update cadence** menu
  (Auto / Smooth / Balanced / Low bandwidth), fullscreen, more menu; auto-hide HUD after
  3 s idle in fullscreen, reveal on pointer/top-edge. The cadence menu names the requested
  cadence (Smooth 60, Balanced 30, Low bandwidth 15 requested incremental update
  requests/s) and achieved FPS is shown separately because it may be lower; the pinned
  patched noVNC build (08 §9.5) never offers Continuous Updates or lossy encodings;
  1.x does not negotiate or enable RFB Continuous Updates, and there are no
  resolution/encoding-quality controls
  (lossless only; 07 §3.6). Clients always send the fixed canonical RFB pixel format
  (32-bpp, depth 24, little-endian, true-colour, RGB shifts 16/8/0, maxima 255) as a
  protocol baseline; it is not a user quality control and does not change the lossless
  cadence presets. Connecting/first-frame copy follows 07 §3.6 ("Connecting to
  {name}…", "Waiting for the desktop…"). Input-capture state always visible: "View only"
  vs "Controlling · press Right Ctrl to release" (desktop) / "Tap to control" (mobile).
  Disconnection overlay explains reason + Retry / Back; never overlay a spinner forever.
  Cadence labels must fit or wrap in EN/ZH at compact widths (no clipped primary HUD
  actions at 200% text/zoom).
- **Mobile remote controls:** bottom toolbar (trackpad/direct mode switch, keyboard, mouse
  buttons, clipboard/shortcuts menu, overflow); buttons 44×44 px with icons + labels where
  space allows; floating top-left back chip; orientation/resize handled gracefully.
- **File workspace:** dual-pane desktop (local left / remote right, 1 px divider, 48/52
  split adjustable 30–70%), single-pane stacked navigation mobile with path bar and
  breadcrumb; transfer tray bottom collapsible panel listing queued/active/completed items
  with progress bar, speed, ETA, pause/resume/cancel, per-item error; rate limit selector
  in tray header; file rows compact 36–44 px with icon, name (truncate middle preserving
  extension), size/date columns, selection checkbox on hover/selection mode; drag-and-drop
  highlight target pane; context menu + overflow menu with identical items; truncation of
  long paths in the middle. A `Needs reselect` item uses the same row with an inline
  Reselect action and a Notice explaining that the folder/file permission was lost; no
  stored journal path is displayed as a location before re-selection.
- **Host-owned transfers:** file transfers use the host `ownmesh-transfer` subsystem; the
  host issues an opaque `transfer_id`/resume capability and owns the temp basename. The
  tray, rows, errors, logs, and diagnostics never display or request internal temp/
  partial/trash paths or the raw host transfer id. Cancel sends host `abort`; readback/
  commit is host-side verification + atomic no-replace rename. An expired/mismatched host
  transfer switches the item to a restart prompt ("Transfer session expired — Restart")
  or generic fail-closed notice for malicious/cross-principal responses; `Needs reselect`
  remains the local root/permission state.
- Both surfaces use a high-contrast dark-friendly variant of tokens (same semantic names,
  `remote.canvas=#0B0B0C`) and respect reduced motion (no animated spinner loops beyond a
  standard progress indicator).

### 8.10 Empty, loading, error, and skeleton states

- **Skeleton:** shapes mirror final layout (not generic gray boxes that jump); max 3 s
  before showing progress text; shimmer disabled under reduced motion; use `aria-busy`
  and hidden loading label.
- **Empty state:** centered 48 px icon in soft chip, `headline` title, one-sentence body,
  single action; no large illustrations. First-run empty states may include a 2-step hint
  (add device / install host).
- **Inline error:** dot/icon + text + Retry; preserves previous valid data on screen with
  a stale indicator rather than blanking content.
- **Full-page error:** boot/login unreachable screen with brand mark, one sentence, Retry,
  and "Copy diagnostics" (redacted); no raw stack trace.

### 8.11 Lifecycle actions, enrollment, and recovery components

- **Device lifecycle action set:** render only actions valid for the current device state
  and server recovery metadata (07 §3.5): pending → **Enroll** (Fresh) / Revoke; active →
  Disable / Rotate token / Rotate credential / Revoke; disabled `proxy_only` or valid
  overlay node → **Enable** (Fresh) / Revoke, then after success **Create reauthorization
  bundle** (Fresh Rotate token) → one-time reauth bundle; disabled overlay device with
  invalid/missing node (never `proxy_only`, never revoked) → **Reset enrollment** (Fresh) /
  Revoke and never Enroll; revoked →
  no lifecycle actions, only an explanation and "Add device". Never render a disabled or
  ghost Enroll CTA on a disabled/revoked device.
- **Enable outcome and 409 recovery:** after Enable succeeds, show a success Notice whose
  next step is "Issue a re-authorization bundle" and open the one-time bundle panel; if
  Enable returns `409 device_state_invalid` with `recovery:"reset-enrollment"`, switch the
  dialog/device detail to a warning Notice explaining the network identity is no longer
  valid, with primary action **Reset enrollment** (Fresh). If a Fresh step-up just
  succeeded, keep that Fresh state for the Reset confirmation; otherwise open the §8.6
  step-up dialog over the preserved confirmation/draft.
- **Reset enrollment confirmation:** destructive Dialog states that tokens, credentials,
  keys, certificates, grants, and sessions are revoked, pinned addresses are cleared, and
  the same device id/name returns to pending; primary **Reset enrollment**, secondary
  Cancel; Fresh is enforced through step-up, and step-up errors/cancel preserve the
  confirmation and never logout. On success switch to the pending device view where
  **Enroll** is primary; Enroll requires Fresh and produces a new one-time enroll bundle.
- **One-time bundle panel:** Dialog/page with QR (enrollment only), Copy bundle, Show QR,
  Done, expiry countdown, single-use warning, bundle fingerprint (8 groups of 4 uppercase
  hex), and a close confirmation stating the bundle will not be shown again; it never
  renders the subscription token in device rows/logs/diagnostics. Expired/consumed states
  show "Bundle already used — ask the operator to issue a new bundle" (or expiry copy) and
  never retry the consumed bundle. A locator lookup failure uses the uniform neutral copy
  "Bundle unavailable — it may have expired, been used, or been replaced. Ask the
  operator for a new bundle." without revealing device state; transient failures offer
  explicit Retry only after re-confirmation.
- **Re-enrollment import:** importing a new bundle after Reset enrollment uses destructive
  confirmation and keeps old local trust state until the new bundle validates; success
  enters the normal onboarding progress (validation → join → final → connected).
- **Status and copy:** disabled uses a neutral status pill plus a one-line reason; a
  disabled overlay device with an invalid node shows a warn Notice with Reset enrollment
  (not a red error unless an action failed); revoked is terminal with no recovery
  actions; all actions are i18n-keyed, touch targets ≥44 px, and focus returns to the
  triggering action or next valid row after removal.

## 9. Accessibility requirements (WCAG 2.2 AA baseline)

- Contrast: body/UI text ≥ 4.5:1, large text ≥ 3:1, icons/graphics/borders indicating
  state ≥ 3:1. Tertiary ink values in §3.1 are tested on both canvas and card; token
  changes require contrast tests in CI.
- Keyboard: all functionality operable without pointer; visible focus everywhere; logical
  tab order; roving tabindex in segmented/radio/listbox; focus traps only in modal layers
  with Esc and trigger-focus restoration; skip-to-content link on Web.
- Touch: 44×44 px minimum targets (24 px exception only for inline text links in dense
  prose); spacing between adjacent targets ≥ 8 px; drag interactions on the island have
  keyboard and "Reset layout" alternatives; no path-based gestures required.
- Screen readers: landmarks (`header/nav/main`), one `h1` per page, proper dialog
  (`role=dialog`, `aria-modal`), live regions for async results/errors, descriptive labels
  for icon buttons and charts (`aria-label` summary + data table toggle), status changes
  announced politely, errors associated via `aria-describedby`/`aria-invalid`.
- Motion: honor reduced-motion, reduced-transparency, forced-colors/high-contrast on Web;
  flash-free theme; no autoplay media; no content flashing > 3 Hz.
- Text scaling: Web 200% zoom and OS font scale 200% on Android/HarmonyOS must not lose
  content or actions (scroll is allowed; no two-axis scroll for primary forms). Test at
  compact width with longest English and Chinese strings.
- Language: root `lang` set per locale; `zh-CN`/`en` catalogs are checked at the logical
  message-key + placeholder level with locale-valid plural forms (`en`: `_one`/`_other`;
  `zh-CN`: `_other`), zero/one/many fixtures rendered and width-tested; numbers/dates
  localized; no untranslated fallback in release builds.

## 10. Platform mapping

| Concept | Web / Tauri (React) | HarmonyOS (ArkUI) | Android (Compose) |
|---|---|---|---|
| Tokens | CSS custom properties from generated file | `color.json` (base/dark) + generated dimensions/typography | Compose `OwnMeshTheme` + `ColorScheme` + typography/dimensions objects |
| Typography | System stack CSS + tabular-nums | System fonts + `fontFeature` tabular numerals | `FontFamily.Default` + `FontFeatureSetting("tnum")` |
| Navigation | Top capsule (expanded) + bottom capsule (compact) | Tabs + native bottom tab, rail on tablet | NavigationBar / NavigationRail + large title TopAppBar |
| Sheet/Dialog | Custom accessible dialog/sheet | Native `bindSheet`/CustomDialog equivalents | Material3 `ModalBottomSheet`/`AlertDialog` with OwnMesh styling |
| Toggle/Segmented | Custom UI kit components | `Toggle`, segmented buttons styled with tokens | Custom segmented control / `Switch` with tokens |
| Icons | Lucide subset + custom device SVG | SVG resources or custom Path drawing matching grid | Vector drawables generated from same SVG sources |
| Haptics | n/a | `vibrator` light/medium on selection/drop | `HapticFeedback` / `View.performHapticFeedback` |
| Reduce motion | CSS media query + JS matchMedia | System accessibility + app setting | `Settings.Global.ANIMATOR_DURATION_SCALE`/system + app setting |
| Large title collapse | CSS/scroll listener | List scroll offset animation | `LazyColumn` scroll behavior + `TopAppBar` collapse |

Platform deviations are allowed only to follow native conventions (e.g., date pickers,
share sheets, permission dialogs); the information hierarchy, copy, and color semantics
must match.

## 11. Design QA checklist

Before a UI PR merges, verify:

- [ ] Only semantic/component tokens used; no raw hex, arbitrary font sizes, or z-index.
- [ ] Light and dark screenshots match the chosen direction; glass budget respected.
- [ ] 320/345/390/768/840/1240/1440 widths have no page-level horizontal overflow.
- [ ] Longest EN and ZH strings in the changed screen fit or wrap without clipping,
      including zero/one/many plural forms in EN (and the single `_other` form in ZH).
- [ ] Loading (skeleton), empty, error, offline, stale, and reduced-motion states are
      implemented and keyboard reachable where applicable.
- [ ] Step-up dialog (draft preserved, busy, inline `step_up_failed`/`429`/verifier errors
      without global logout except `session_invalid`, cancel applies nothing) and restore
      quarantine banner/disabled-action reasons are implemented where applicable.
- [ ] Lifecycle actions match 07 §3.5: no Enroll on disabled/revoked devices, Enable
      success leads to the reauth-bundle action, invalid-node 409 offers Reset enrollment
      (Fresh step-up preserved) then pending → Enroll → one-time bundle panel.
- [ ] Locator lookup failures use the neutral bundle-unavailable copy without device state
      (transient Retry only after re-confirmation); `maintenance_in_progress` uses the
      shared maintenance notice with Retry and preserves the draft.
- [ ] File transfer tray never displays internal temp/trash paths or host transfer ids and
      handles host-transfer expiry/restart and `Needs reselect`; remote HUD cadence presets
      and the fixed canonical SetPixelFormat are consistent with no user quality controls.
- [ ] Focus visible on every control; modal focus trap/restore; live regions announce
      async results and errors.
- [ ] Touch targets ≥ 44 px on compact/touch layouts.
- [ ] No live-data tick triggers route-level re-render or layout writes; chart/Island
      performance assertions pass.
- [ ] Screenshots/demos contain only synthetic names, `example.test`, `100.64.0.x`.
- [ ] Copy follows `05-brand-identity-and-voice.md`; both catalogs are updated with valid
      locale plural categories and pass logical-key/placeholder parity.
