# OwnMesh Web Console (`apps/web`)

The OwnMesh web admin console: React 19 + Vite 7 + TypeScript 5.9, built as a real,
buildable, runnable single-page app backed by the control-plane API v1 (`/api/v1`).
Design sources: `docs/design/05`, `06`, `07`, `08`, `11`, `12`, `contracts/design/tokens.json`
and `contracts/i18n`. Nothing outside `apps/web/` is modified.

## Quick start

```powershell
cd apps/web
npm install                 # dependencies are already installed in this workspace
npm run dev                 # http://localhost:5173, proxies /api → OWNMESH_API_TARGET (default http://127.0.0.1:8000)
npm run build               # prebuild (tokens + i18n merge) → tsc -b → vite build → bundle gate
npm run preview             # serves dist/ on http://localhost:4173
npm test                    # Vitest: unit + component + integration (synthetic mock backend)
npm run lint                # ESLint (TS/React/a11y) + Stylelint (token-only CSS rules)
npm run typecheck
npm run verify:contracts    # tokens.css / brand copies / i18n catalogs / version stay in sync
npm run check:visual        # headless Edge + playwright-core screenshots → screenshots/
```

Node ≥ 22. At runtime the console expects the control-plane admin API on the same origin at
`/api/v1` (admin vhost, `docs/design/02` §4.1). No external fonts, images, CDNs or trackers
are loaded; icons are inline SVG and the only images are the bundled OwnMesh brand SVGs.

## Pages and routes

| Route | Page | Notes |
|---|---|---|
| `/login` | Sign-in | Password + optional verification code, device-key sign-in when a browser key exists (WebCrypto P-256), 429 countdown, inline errors, session-expiry / signed-out notice, HTTPS warning, quarantine block. Preserves safe `returnTo` (same-origin internal paths only). |
| `/overview` | Overview | Summary metrics (devices, egress, live rates), orbital network stage with device nodes, live traffic card, service status (Headscale / egress / traffic collector / database) + egress phase explanation, selected-device card, quick links. Supports `?device=` deep links into the devices drawer. |
| `/devices` | Devices | Search (debounced 120 ms, `/` shortcut), status filter with counts, dense table + grouped list views (table hidden on compact), row menu (copy address, rename, egress preference, revoke), detail drawer/bottom sheet with lifecycle + managed-host sections, Add device → one-time bundle panel. URL state: `?q=`, `?status=`, `?device=`, `?add=1`. |
| `/permissions` | Permissions | Directional source → target grant editor (remote deny/view/control, files deny/read/write, clipboard switch forced off unless remote=control), default-deny, pickers lock while dirty, discards on pair switch only after confirmation, one `PUT`/`DELETE` per save, Fresh via step-up, saved rules list with edit/remove. Dual-role devices appear in both pickers, never as their own target; infrastructure/proxy-only excluded. |
| `/traffic` | Traffic | Live rates + range totals, 5m/24h/7d/30d segmented control, SVG area/line chart (download blue, upload green, gaps broken and never zero), crosshair tooltip, keyboard slider, data-table toggle, partial-range note, device usage meters, source/device filters with graceful server-side degradation, SSE primary + 2 s polling fallback, hidden-tab pausing. |
| `/security` | Security | Tabs (hash-linked): Active sessions (sign out one/others without Fresh), Trusted devices (revoke key via Fresh + step-up; register this browser with a P-256 WebCrypto key), Admin & audit (honest "not available" for password/TOTP changes, TOTP/HTTPS status, audit summary from the overview activity feed or an explicit unavailable state — never fake logs). |
| `/settings` | Settings | Instance discovery (`instance_id`, version, origins, headscale URL, authority keys), egress phase/availability explanation, service summary, theme + language, about/license/diagnostics (redacted copy, recent error codes without identifiers). |
| `/onboarding` | Setup guide | Create first device → one-time bundle, 7-step join flow, lookup of a saved setup link (local locator validation → explicit confirm → non-consuming fetch → 404 neutral copy / fingerprint mismatch stop / success), troubleshooting states for expired, consumed, unavailable and fingerprint mismatch. |
| `/remote/*`, `/files/*` | Desktop-only | Explanatory page; desktop chunks are never built or imported by the web target. |
| anything else | Not found | 404 card with link back to Overview. |

Lifecycle actions follow the state table in `docs/design/07` §3.5: pending → Enroll/Revoke;
active → Disable / Rotate token / Rotate credential / Revoke (+ Enroll managed host /
Rotate host key); disabled → Enable / Reset enrollment / Revoke (never Enroll); revoked →
terminal. Enable `409 device_state_invalid` with `recovery: "reset-enrollment"` switches to
the Reset enrollment confirmation while keeping Fresh; Reset returns the device to pending,
then Enroll issues a new bundle. Rotate token opens the reauth bundle panel (locator/JSON, no
QR); Rotate credential and Enable success lead to a reauth-bundle prompt without ever
displaying a subscription token.

## Design implementation

- **Tokens pipeline**: `scripts/generate-tokens.mjs` reads `contracts/design/tokens.json` and
  writes `src/styles/tokens.css` (light/dark semantic, glass, shadow, typography, spacing,
  radius, sizing, motion, z-index tokens) and copies brand SVGs from `design/brand/` into
  `src/assets/brand/` + `public/brand/`. Generated files are committed and checked by
  `verify:contracts`.
- **CSS**: native CSS split into `base.css` (reset, focus-visible, skip link, reduced motion,
  forced colors), `components.css` (UI kit), `shell.css` (top capsule, compact floating tab
  bar, page header), plus route-lazy CSS imported only by each page/chart chunk. Stylelint
  custom plugins enforce: no raw hex/rgb/hsl colors, no literal `px` font sizes, no literal
  `z-index`, no motion declarations inside `prefers-reduced-motion` blocks, plus
  `color-no-hex`. `tokens.css` is the only place raw colors live.
- **Warm-white Track A + native-mobile-like Track B + dense data Track C**: warm alabaster
  canvas (`#FAF9F6`) / obsidian dark (`#0F0F10`), inverse-ink pill CTAs, accent reserved for
  selection/focus/links/glyphs; compact widths switch to a floating glass bottom tab bar,
  grouped cards, bottom sheets and 44 px touch targets; expanded widths use the centered glass
  capsule nav, dense table, inspector drawer and 1/2/5×10ⁿ SVG chart scaling.
- **Brand**: Orbit mark rendered inline with `currentColor` + accent token; wordmark uses the
  canonical outlined SVGs (`ownmesh-wordmark-only*.svg`) switched by theme. Login hero has a
  quiet orbital illustration built from inline SVG/CSS (no raster images).
- **Accessibility**: landmarks, skip-to-content, one `h1` per page (focused after route
  changes), focus-trapped modal Dialog/Drawer with background `inert`, Esc handling for the
  topmost layer only, trigger-focus restoration, roving-tabindex radiogroup/tabs, switch
  `role=switch`, chart `role=slider` + data table, live regions for errors/toasts, labelled
  icon buttons, visible focus rings, reduced motion/transparency/forced-colors support.
- **Themes**: `system` (default) / light / dark persisted in `localStorage` and applied
  pre-paint by the same-origin `/assets/preferences.js` script; cross-tab sync via `storage` events.
- **i18n**: `scripts/merge-i18n.mjs` merges `contracts/i18n/{en,zh-CN}.json` with web-only
  extensions (`src/i18n/web/{en,zh-CN}.json`) into `src/i18n/catalogs/*.json` and enforces
  logical-key parity, placeholder parity, locale-valid plural categories (`en`: `_one`/`_other`,
  `zh-CN`: `_other` only), non-empty values, no HTML, and forbidden glossary terms.
  `src/i18n/parity.ts` mirrors the rules in tests. Runtime is a small in-house provider
  (`useI18n`/`useT`) with `Intl.PluralRules` and `{placeholder}` interpolation. English ships
  in the entry chunk; Simplified Chinese is a lazy catalog chunk loaded before first paint
  for zh-CN users and on switch otherwise.

## API client and state

- **Transport** (`src/api/client.ts`): same-origin `/api/v1`, `credentials: "same-origin"`
  (portal bootstrap lookup uses `omit` + `redirect: "error"` + `referrerPolicy: "no-referrer"`),
  `redirect: "error"`, in-memory CSRF token (`X-CSRF-Token` on unsafe requests, never persisted),
  `Idempotency-Key` for `POST /devices`, device actions and delete, `AbortController` timeout +
  caller cancellation, RFC 9457 `application/problem+json` parsing into `ApiError`
  (`status`, `code`, `retryAfterS`, `recovery`, `requestId`, field errors).
- **Device writes** (`src/features/devices/useDeviceWrites.ts`). Each open dialog
  keeps unresolved keys in memory by admin device, target and draft. A Fresh
  challenge, lost connection or `409 idempotency_in_progress` preserves the
  key for the same operation. `409 idempotency_conflict` ends that attempt and
  refreshes device state. A 404 also ends the attempt. Leaving the page,
  changing the target, closing the dialog, switching accounts or signing
  out clears unresolved keys. A delayed step-up cannot then resend the
  operation, and a late response cannot reopen the bundle panel or affect
  another session's intent. Repeated identical clicks share one in-flight
  request instead of sending a second POST.
  On an Enroll or Rotate token replay, `Idempotent-Replayed: true` or
  `replay_secret_omitted: true` suppresses the bundle panel. The user must
  explicitly request a replacement. It invalidates the previous bundle.
- **Error dispatch** (`src/api/errors.ts`, `src/stores/auth.ts`): any `401` except the login
  call dispatches `onSessionInvalid` → session cleared, query cache cleared, SSE stopped,
  step-up dialog aborted, redirect to `/login` with a notice. `POST /session` `401
  invalid_credentials` stays inline. `403 fresh_login_required` opens the global step-up
  dialog. Step-up `403 step_up_failed` / `429 rate_limited` / `503 verifier_upgrade_failed` /
  network errors stay inline in the dialog; session, CSRF, draft and pending action are kept.
  Every `404` is neutralized to `not_found` with server detail stripped and mapped to the
  uniform "resource isn't available" copy.
- **Step-up** (`src/stores/stepUp.ts`, `src/components/ui/StepUpDialog.tsx`): a single
  `StepUpManager` prompt shared by concurrent callers; `createStepUpRunner` retries the same
  action closure (same body, idempotency key and draft) exactly once after success, throws
  `StepUpCancelledError` on cancel without sending anything, and never loops on repeated
  `fresh_login_required`. Dialog supports password show/hide, optional verification code
  (`totp_required`), trusted-device note, 429 countdown (Verify disabled until retry time),
  password cleared + focus restored on `step_up_failed`.
- **Server state** (`src/api/queryClient.ts`, `src/api/queries.ts`): `@tanstack/react-query`
  was removed and replaced by an in-house ~300-line store with the same semantics used by the
  pages (keyed cache, request dedupe/abort, retry only for network/timeout/5xx/retryable 409,
  staleTime, polling intervals, `keepPreviousData` placeholders, targeted invalidation,
  per-key `useSyncExternalStore` subscriptions, `clear()` on logout/expiry). This keeps the
  first-load bundle under budget.
- **Live traffic** (`src/stores/liveTraffic.ts`, `src/api/sse.ts`): fetch-based SSE parser
  (ReadableStream + TextDecoder, no native EventSource) with `Last-Event-ID`, backoff
  1/2/5/15/30 s plus jitter, server retry hints, and a 2 s single-flight polling fallback.
  The store pauses on hidden tabs. Repeated timestamps age out even when polling succeeds.
  A `session_invalid` frame clears the session and cached queries. A `reset` frame refetches
  history and the live snapshot. The first sample after an outage also refreshes history
  and overview. The chart and device list do not subscribe to rate ticks. Source and device
  filters scope history, while the live cards show network-wide rates in bytes per second.
- **Endpoints used** (`src/api/endpoints.ts`, `normalize.ts`, `types.ts`):
  `GET/POST/DELETE /session`, `POST /session/step-up`, `GET /restore/status`, `GET /overview`,
  `GET/POST /devices`, `POST /devices/{id}/actions` (enroll, disable, enable, revoke,
  reset-enrollment, rotate-token, rotate-credential, enroll-target, rotate-host-key, rename,
  set-egress), `GET /access`, `PUT/DELETE /access/rules/{source}/{target}`, `GET /traffic`,
  `GET /traffic/stream`, `GET /sessions`, `DELETE /sessions/{id}`, `GET /trusted-devices`,
  `DELETE /trusted-devices/{id}`, `GET /well-known/mesh`, `GET /bootstrap/{id}` (portal lookup),
  `POST /pairing/challenge`, `POST /pairing` (login proof / register).
  The [admin OpenAPI contract](../../contracts/api/README.md) supplies the login,
  device action, device patch and access request types and the overview and traffic
  response types. Run `npm run generate:api` after an API export and `npm run check:api`
  to verify `src/api/generated.ts`. Run `npm run check:api-wire` with the control-plane
  dev environment to type-check live ASGI samples in memory. These imports are
  type-only. Response normalizers map wire names and defensive aliases into view models.

## Bundle budgets (measured, not estimated)

`npm run build` runs `scripts/check-bundle.mjs`, which reads the Vite manifest and fails on
budget or web-only violations. Latest run (`dist/bundle-report.json`):

| Metric | Measured (gzip) | Raw | Budget |
|---|---|---|---|
| First-load JS (`index` + `vendor`, React 19 + react-dom + entry app/shell/en catalog) | **108.38 KiB** | 347.79 KiB | ≤ 110 KiB |
| First-load CSS (`index-*.css`: tokens, base, shared components, shell) | **7.95 KiB** | 44.04 KiB | ≤ 16 KiB |
| Lazy zh-CN catalog chunk (loaded before first paint for zh-CN users) | 12.63 KiB | — | — |
| Lazy route chunks (gzip) | Devices 7.96, Overview 5.89, Traffic 5.79, Permissions 3.94, Security 3.87, Settings 2.89, Login 2.69, Onboarding 2.65, BundlePanel 4.58 KiB | — | — |

The gate also asserts zero `@tauri-apps` strings, zero remote/files/novnc chunks, no
`@font-face` or external CSS/HTML asset URLs, and no external font/CDN references.
The 110 KiB gate counts the entry graph with the English catalog inlined. A zh-CN user
fetches the 12.63 KiB catalog before first render (≈121 KiB gzip JS total).

## Tests

`npm test` runs 143 tests by default. The optional control-plane test brings the total to 144.

- **Unit**: QR encoder round-trip through jsQR (versions 1–10 incl. locator), locator grammar
  vectors, fingerprint/canonical JSON/SHA-256, i18n parity + fixtures + lazy locale switch,
  formatters + orbit math, SSE parser (byte-split chunks, multibyte UTF-8, comments, retry/id),
  normalizers (gaps stay null, cert revision extraction, bundle fingerprint/locator), API
  client 401/step-up dispatch + CSRF/idempotency/timeout/404 neutralization, step-up runner
  retry-once/cancel/no-loop, device-write single-flight/key lifecycle/session isolation,
  permission combo + clipboard linkage + eligibility + directional
  rule lookup, query store (dedupe, retry, invalidation, keepPreviousData, clear), theme/toast/
  diagnostics/auth stores, live traffic store (SSE, polling fallback, reconnect, stale, hidden
  pause/resume).
- **Component**: SegmentedControl roving tabindex/arrow keys, Switch, Dialog focus trap +
  inert + Esc + focus restore, ErrorState 404 neutral copy, RateChart gaps + keyboard slider +
  data table.
- **Integration** (`src/tests/integration/app.test.tsx`, 20 tests against
  `src/tests/fixtures/mockBackend.ts` — a synthetic in-memory control plane with real Fresh/
  CSRF/state-machine semantics): sign-in + returnTo + orbit overview + zh-CN, step-up
  `step_up_failed` draft/focus/retry-once, `429` countdown, `401` expiry notice, disabled
  overlay enable → 409 recovery → reset → enroll bundle panel (QR, fingerprint, copy JSON,
  close confirm), proxy-only enable → reauth bundle without QR, typed revoke confirmation,
  permissions clipboard linkage + locked pickers + save via step-up, traffic gaps/table/
  total/filter fallback/range switch, security sessions/trusted/admin-audit/audit-unavailable,
  settings instance/theme/language/about/diagnostics, onboarding steps/lookup error states,
  404, desktop-only, quarantine, boot-error retry.

### Control-plane traffic and device integration

From `apps/web`, point `OWNMESH_CONTROL_PYTHON` to a Python environment with the
control-plane test dependencies installed. Run the test in PowerShell with

```powershell
$env:OWNMESH_CONTROL_PYTHON = (Resolve-Path ../../services/control-plane/.venv/Scripts/python.exe).Path
npm test -- src/tests/integration/traffic-control.test.tsx
```

On Linux, use `OWNMESH_CONTROL_PYTHON=/path/to/venv/bin/python npm test` to include it.
The test starts Uvicorn on a temporary loopback port, migrates a temporary SQLite DB,
logs in, then checks device creation, enrollment, rotation, deletion,
replays and conflicts over HTTP. It renders the traffic page in jsdom
and checks the initial 503 and empty
history, a real SSE update, upload/download rates and byte totals, device and source
filters, overview, and session revocation on an open stream. The fixture supplies a
test admin vhost and overlay address, fake Headscale membership and synthetic counter
readings through the production ingestion path. It does not contact a deployed instance.

## Visual self-check

`node scripts/visual-check.mjs` (or `npm run check:visual`) serves `dist/` with a synthetic
in-process API + SSE mock, drives headless Edge via `playwright-core`, and writes 36
screenshots + `screenshots/visual-report.json`. Latest run: **36 screenshots, 0 console/page
errors, 0 horizontal overflow** at 1440×940 (light/dark/en/zh-CN), 390×844 and 360×800. See
`screenshots/README.md` for the matrix and method.

## Known limitations / not done here

- **API typing.** The Web client consumes the admin snapshot. The public portal has a
  separate contract. Normalizers still handle partial and older responses.
- **`/api/v1/settings/instance` does not exist in the design contract**: instance info is read
  from the documented public discovery endpoint `GET /api/v1/well-known/mesh`; egress comes
  from `/overview`; TOTP/HTTPS flags from `/sessions`. There is no settings write API in v1.
- **Admin password / TOTP change has no API** in `docs/design/02`: the UI states this
  explicitly and offers no fake form.
- **Audit log endpoint is not specified**: Security → Admin & audit shows real
  `overview.activity` items when the server returns them, otherwise an explicit unavailable
  state; nothing is fabricated.
- **Bootstrap locator re-fetch from the admin origin**: the design serves the lookup only on
  the public portal host (`no CORS headers`), so a browser on `admin.<domain>` may get a
  network/CORS failure for cross-origin lookup. The UI validates the locator locally,
  requires explicit confirmation, maps 404 to neutral copy, stops on fingerprint mismatch, and
  maps network failures to "couldn't fetch the bundle"; same-origin portal hosting works.
- **Device-key sign-in / registration** (WebCrypto P-256 + IndexedDB, private key
  non-extractable) is implemented; base64url helpers are unit-tested, but the full browser
  key ceremony is not covered by automated tests (jsdom lacks IndexedDB/WebCrypto parity).
- **Deviations/simplifications**: device detail is a `?device=` query-param drawer (Back
  closes it) instead of a `/device/:id` route; the island is a fixed-slot orbital layout
  without drag/persist/Reset layout; activity "Load more" pagination is not implemented;
  quota-cycle data is not in the documented traffic response and is shown as not reported;
  command palette, network page, service-worker/PWA are out of 1.0 web scope here.
- **react-hooks v7 compiler-only lint rules** (`refs`, `set-state-in-effect`,
  `immutability`, `purity`, …) and `jsx-a11y/no-autofocus` are relaxed in `eslint.config.js`
  because the stores/modal layers intentionally use render-time ref bookkeeping and spec-
  mandated password autofocus; `rules-of-hooks`, `exhaustive-deps` and all jsx-a11y rules stay
  on. Stylelint token rules remain fully enforced.
- **Browser + proxy verification** remains open. The loopback SSE test runs in jsdom
  and bypasses Caddy, browser TLS and the external egress metrics transport.
- Bundle headroom is small (108.38 / 110 KiB gzip); new entry-level dependencies or large
  English strings will trip `scripts/check-bundle.mjs` unless placed behind a lazy route.

## Directory map

```text
apps/web/
  index.html, vite.config.ts, tsconfig*.json, eslint.config.js, stylelint.config.mjs
  scripts/            generate-tokens, merge-i18n, check-bundle, verify-sync, visual-check, stylelint plugins
  public/brand/       generated brand SVG copies (favicon, marks, app icon)
  screenshots/        36 Edge screenshots + visual-report.json + README
  src/
    main.tsx, app/    App (lazy routes, guards, error boundary), router, layout (shell, header, toggles), providers (runtime, theme)
    pages/            Login, Overview, Devices, Permissions, Traffic, Security, Settings, Onboarding, NotFound, DesktopOnly (+ lazy CSS)
    features/         devices/AddDeviceDialog, permissions/logic
    components/       icons, Brand, DeviceGlyph, BundlePanel, charts/(RateChart, Sparkline), ui/(Button, Field, Dialog, Drawer, ConfirmDialog, StepUpDialog, ToastHost, Menu, SegmentedControl, Tabs, QRCode, CopyButton, Alert, Badge, Skeleton, States, Table)
    api/              client, errors, endpoints, normalize, types, sse, queryClient, queries
    stores/           auth, stepUp, liveTraffic, theme, toasts, diagnostics
    i18n/             index.tsx, parity.ts, format.ts, catalogs/(generated), web/(extension sources)
    platform/         deviceKey (WebCrypto P-256 + IndexedDB)
    lib/              qr (encoder), locator (grammar + fingerprint), orbit (layout math), useMediaQuery
    styles/           tokens.css (generated), base.css, components.css, shell.css
    tests/            setup, fixtures/mockBackend, unit/, component/, integration/
```
