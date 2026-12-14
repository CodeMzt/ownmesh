# Design tokens contract

[`tokens.json`](tokens.json) is the single machine-readable source of OwnMesh design tokens,
extracted from `docs/design/06-design-system.md` (sections 2–6 and 9–10) and ADR-0008. Its
`version` matches `design_tokens_version` in `contracts/version.json`.

## Contents

- `color.semantic`: every light/dark semantic color from 06 §3.1–§3.3 (surfaces, ink,
  borders, scrim, skeleton, accent, focus, data, status). Component palette decisions and
  reference bindings are in `color.component` and `color.paletteCommitments`.
- `glass` and `shadow`: glass opacity/blur/saturation/edge values and elevation shadows.
- `typography`: platform font stacks, all 12 text styles (desktop/mobile sizes, weight,
  line height, tracking), tabular numerals, and text-scaling rules.
- `spacing`, `radius`, `sizing`: spacing scale, radii, control/touch/focus/navigation sizes.
- `breakpoints`: compact / medium / expanded / wide ranges plus layout floors and test
  widths.
- `motion`: duration/easing tokens, reduced-motion and haptic rules.
- `components`: stable component-level values (status pill, notice radius, device island
  geometry, switch/search timing).
- `platformMapping` and `accessibility`: Web/Tauri, HarmonyOS, and Android mappings and the
  WCAG 2.2 AA baseline.

Values are copied from 06 without inventing a separate primitive ramp: 06 defines semantic
values and component commitments rather than raw primitive ramps. Dark values are explicit,
not computed inversions.

## Naming and use

- JSON keys keep the dotted 06 names (`surface.canvas`, `radius.md`, `motion.base`); code
  generators derive camelCase (TS/Kotlin) or CSS custom properties with the `--om-` prefix
  (`color.surface.canvas` → `--om-surface-canvas`).
- Feature code must use semantic or component tokens. Raw hex colors, literal pixel font
  sizes, and z-index literals are forbidden in feature CSS/UIs; theme switching is
  flash-free and persisted per app with `system` as the default.
- Generated outputs (Web `tokens.css`, Harmony `color.json` + Dimension/Typography
  constants, Android `OwnMeshTokens.kt`) are produced by build scripts and validated in CI
  against this file. Update `tokens.json` first, then regenerate; never edit generated
  files by hand.

`tools/check_contracts.py` verifies that the token file parses, that its version matches
`contracts/version.json`, and that required token groups are present for light and dark
themes.
