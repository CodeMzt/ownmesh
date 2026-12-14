# OwnMesh web console — visual self-check screenshots

These 36 PNGs were captured by `node scripts/visual-check.mjs` (`npm run check:visual`) after
`npm run build`. The script:

1. serves the production `dist/` bundle from a local Node HTTP server;
2. answers the `GET /api/v1/*` requests the console makes with **synthetic fixtures** and a
   live SSE stream (`/api/v1/traffic/stream`) — this is a visual mock, **not** the real control
   plane and not an end-to-end proof;
3. drives headless Microsoft Edge through `playwright-core`, resolved from
   `PLAYWRIGHT_CORE_PATH` or normal Node module resolution (install it locally or point
   the variable at an existing installation; browser override `EDGE_PATH`);
4. writes `visual-report.json` (screenshots, console/page errors, horizontal-overflow checks).

Last run result: 36 screenshots, **0 console/page errors, 0 horizontal overflow** at 390×844
and 360×800 compact widths. The fixtures use `example.test`, `100.64.0.x` and demo device
names only.

## Matrix

| Set | Viewport | Theme / locale | Screens |
|---|---|---|---|
| `desktop-light-*` | 1440×940 | light, EN | login, overview (node selected), devices, device detail drawer, permissions, traffic, security (sessions), security-trusted, security-account, settings-instance, settings-about, onboarding |
| `desktop-dark-*` | 1440×940 | dark, EN | login, overview, devices, permissions, traffic, security, onboarding, settings |
| `desktop-zh-*` | 1440×940 | light, zh-CN | login, overview, devices, traffic |
| `compact-light-*` | 390×844 (DPR 2, touch) | light, EN | login, overview, devices, device detail sheet, permissions, traffic, security, onboarding, settings |
| `compact-dark-*` | 360×800 (DPR 2, touch) | dark, EN | login, overview, traffic |

The screenshots show English and Simplified Chinese UI copy from the catalog, both themes,
the orbital Overview stage, the dense device table, the grouped compact device list, the
SVG traffic chart with a real gap (not plotted as zero), and the responsive layouts at
320–390 px class widths without horizontal scrolling.

This is a visual QA aid only; real control-plane integration and full browser E2E flows are
left to the lead's integration pass.
