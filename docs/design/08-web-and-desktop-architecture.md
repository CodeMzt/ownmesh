# 08 · Web and Desktop Architecture

Status: Draft for review · Depends on: `01-system-architecture.md`, `05-brand-identity-and-voice.md`, `06-design-system.md`, `07-ux-and-interaction.md`

This document specifies the shared React application (`apps/web`) used by the browser console
and embedded desktop app, and the Tauri 2 + Rust desktop application (`apps/desktop`) with
its managed-host services. Mobile applications are specified in `09-mobile-harmony-android.md`.

## 1. Scope and boundaries

| Surface | Runtime | Included capabilities | Excluded at build time |
|---|---|---|---|
| Web console | Modern browsers (Chromium, Firefox, Safari/WebKit), served by control plane/Caddy | Sign-in, trusted-device keys (WebCrypto), Overview/Devices/Traffic/Security, diagnostics | Remote desktop, file workspace, local network/VPN management, `@tauri-apps/api` |
| Desktop app | Tauri 2 (Windows 10/11 x64, Ubuntu 22.04/24.04 x86_64), WebView2 / WebKitGTK | Everything in Web + desktop-only routes (Remote, Files, Network status) + native credential/vault/input/tray/update | Browser-only assumptions (window.fetch cookies, URL path routing) |

- **One codebase, two build targets.** `VITE_TARGET=web` (default) and `VITE_TARGET=desktop`
  produce different route registries and chunks. Web MUST NOT register remote/files routes,
  MUST NOT import Tauri modules in its entry graph, and MUST return a desktop-only
  explanation if such a deep link is opened. CI asserts zero `@tauri-apps` strings and zero
  remote/files chunks in `dist-web`, and validates the budgets in
  `11-performance-engineering.md`.
- Desktop-only code lives under `src/features/remote/`, `src/features/files/`, and
  `src/features/network/`, loaded only by dynamic imports from the desktop route registry.
  Shared primitives (dialogs, pickers, buttons, charts, formatting) stay in shared modules
  and must never import desktop features.
- The Tauri Rust core is the security boundary for desktop: WebView is treated as untrusted
  for paths, permissions, frame sizes, credentials, and URLs. Every native command
  re-validates inputs and authorization against verified signed inventory.

## 2. Frontend repository layout

```text
apps/web/
  index.html
  package.json / package-lock.json
  vite.config.ts                 # target flag, chunk rules, mock plugin (dev only)
  tsconfig*.json
  eslint.config.js / stylelint.config.js
  src/
    main.tsx                     # theme pre-paint, i18n bootstrap, render
    app/
      App.tsx                    # providers, error boundary, capability bootstrap
      router.tsx                 # route tree factory (web vs desktop)
      routes/                    # route components (thin: compose pages/features)
      providers/                 # QueryClient, Theme, Locale, Auth, Toast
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
      island/                    # orbital stage, layout algorithms (pure), geometry engine
      devices/                   # list, rows, rename, set-egress, revoke, enroll/disable/enable,
                                 # rotate-token/rotate-credential, add-device bundle
      traffic/                   # live store hooks, history queries, RatePlot, usage, cycle
      security/                  # sessions, trusted devices, permissions editor, step-up dialog
      remote/                    # desktop-only: session, viewport, cadence, clipboard, ownership
      files/                     # desktop-only: dual pane, queue, prompts, rate limits, roots
      network/                   # desktop-only: local service/VPN/profile phase status
      onboarding/                # bundle confirmation/import UI, join→final progress (Web instructions)
    components/
      ui/                        # Button, IconButton, Segmented, Field, SearchField, Picker,
                                 # Switch, Slider, Card, GroupedList, Row, StatusPill, Notice,
                                 # Toast, Dialog, Sheet, Popover, Menu, Tooltip, Tabs,
                                 # CommandPalette, Skeleton, EmptyState, Progress, Meter
      charts/                    # RatePlot, Sparkline, ChartTable, shared scales
      layout/                    # AppShell, TopNav, MobileTabBar, PageHeader, InspectorLayout
    platform/
      types.ts                   # PlatformAdapter + ApiClient interfaces
      web.ts                     # fetch-based client, browser capabilities, no Tauri imports
      tauri.ts                   # dynamic import @tauri-apps/api; IPC client + native calls
      index.ts                   # compile-time target selection (tree-shaken)
    api/
      generated.ts               # generated from contracts/api/openapi.json (committed)
      client.ts                  # request wrapper, problem-details parsing, CSRF handling
      queries.ts                 # TanStack Query keys/functions (devices, inventory, traffic...)
      auth.ts                    # session, login, step-up, pairing challenge/proof, trusted devices
    stores/
      auth.ts                    # session/freshness state, pending step-up action, CSRF in Web
                                 # memory, endpoint+code dispatch (step-up errors inline,
                                 # only 401 session_invalid expires the session)
      liveTraffic.ts             # external store + selectors, SSE/poll lifecycle
      theme.ts / locale.ts       # persisted user preferences (non-secret)
      toasts.ts
    i18n/
      index.ts                   # i18next config, Intl helpers, language detector
      catalogs/en.json, zh-CN.json
      format.ts                  # bytes, rates, dates, relative time, duration
    styles/
      tokens.css                 # generated from contracts/design/tokens.json (committed)
      base.css                   # reset, typography, focus, reduced motion/transparency
      utilities.css              # tiny set: sr-only, tabular, truncate
      *.module.css               # component/feature styles
    tests/
      unit/                      # Vitest (pure logic, components)
      fixtures/                  # synthetic API fixtures shared with e2e
      e2e/                       # Playwright offline + dev-stack suites
```

Folder rules:

- `pages/` compose feature components; they own route-level layout and query orchestration,
  not complex algorithms. Pure algorithms (island geometry, series building, quality
  cadence hysteresis, validation) live in plain `.ts` modules with unit tests.
- A feature exports its public components/hooks from `index.ts`; cross-feature imports go
  through those entry points. Shared UI cannot import features.
- Absolute imports use `@/` alias mapped to `src/`; ESLint enforces dependency direction
  (`pages → features → components/platform/api/stores`; desktop-only features cannot be
  imported by shared features/pages).

## 3. Routing and application shell

- **TanStack Router** with file-based or typed route tree generated at build time; two
  route registries (web and desktop) built from the same definitions. Web uses browser
  history; Tauri uses hash history (`#/devices`) because packaged assets are served from the
  app protocol. Unknown routes render `NotFoundPage`; desktop-only paths on Web render
  `DesktopOnlyPage` without importing desktop chunks.
- A root route provides providers and a layout; protected routes wait for the auth store
  bootstrap (`GET /session`) and redirect unauthenticated users to `/login?returnTo=...`
  (validated same-origin internal path only). Only `401 session_invalid` triggers global
  session expiry: it clears auth state, cancels streams/queries, clears the Rust session on
  desktop, and navigates to `/login` with a notice. Step-up credential rejection
  (`403 step_up_failed`) and rate limiting (`429 rate_limited`) from
  `POST /api/v1/session/step-up` never expire the session (§4.1, §4.4; 07 §2.6).
- Route-level code splitting: each page is a lazy route chunk, remote/files are additional
  lazy chunks. Preload a route chunk on pointer hover/focus intent for primary nav so tab
  switches feel immediate; never prefetch desktop-only chunks on Web.
- Scroll restoration: router remembers scroll per history entry; overlay routes
  (`/device/:id`) push a history entry on Web so Back closes the overlay; closing via
  Esc/button triggers the same history navigation to keep Back/Forward consistent.
- Error boundaries wrap the app and each route; a render error shows a recoverable card
  with Reload + Copy diagnostics (never a blank page). Async errors stay in feature state.

## 4. Data layer and state management

### 4.1 Platform and API adapters

`PlatformAdapter` exposes capability flags and factories; the UI never calls `fetch` or
Tauri directly.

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

- **Web API client:** `fetch` with `credentials: "include"`, `Content-Type: application/json`
  for writes, `X-CSRF-Token` from the in-memory auth store on unsafe methods, `signal` for
  cancellation, and **`redirect: "error"` on every control/bootstrap/subscription request**
  (never follow redirects or forward credentials; R2-13). It keeps an in-memory ETag map
  keyed by `(path, query, session)` and sends `If-None-Match`; a `304` reuses the cached
  representation in Query.
- **Desktop API client:** `platform/tauri.ts` calls a narrow Rust command surface
  (`api.request` with a route/method allowlist, body size caps) over Tauri IPC. Rust owns
  the HTTP client to the pinned `origin`, cookie jar, CSRF token, timeouts, redirect
  refusal, proxy bypass, and response size limits; the WebView never sees cookies or the
  CSRF secret. The IPC contract mirrors the OpenAPI request/response envelope plus
  problem-details; Rust returns only allowlisted paths (no generic arbitrary URL fetch).
  The allowlist includes `POST /api/v1/session/step-up`; Rust holds the session
  `fresh_until`/auth method and exposes `fresh` via `session.state` (a trusted-device-only
  session is never `fresh`). Rust returns `403 fresh_login_required` unchanged as a
  problem-details response; step-up `403 step_up_failed`/`429 rate_limited`/`503
  verifier_upgrade_failed` likewise return unchanged while Rust preserves the cookie jar,
  CSRF token, `fresh_until`, and the pending WebView draft; only `401 session_invalid`
  clears the Rust session/cookie/CSRF/fresh state. No stored secret is ever returned over
  IPC: cookies, CSRF
  tokens, admin password/TOTP verifiers, subscription tokens, SSH private keys, VNC
  passphrases, and derived VNC credentials stay in Rust/vault; a password/TOTP entered in
  the shared UI for login or step-up is a one-shot user input forwarded to the pinned
  origin, never echoed, retained in WebView state, or logged.
- **Problem handling:** non-2xx responses parse RFC 9457 `application/problem+json`
  (`code`, `status`, `title`, `detail`, `errors?`, `request_id`, `retryable`,
  `retry_after_s`). Clients dispatch by **endpoint + stable problem code**, never by "any
  401 clears the session":
  - only `401 session_invalid` (from any endpoint, including queries, mutations, SSE, and
    `POST /api/v1/session/step-up`) triggers global expiry (`auth.expire`) — clear Query
    caches, cancel SSE, drop sensitive UI state, clear the desktop Rust session cookie/CSRF/
    freshness state, and route to `/login` with a notice. Other 401 codes (for example
    `invalid_credentials` on `POST /api/v1/session`) are handled by their own form and
    never expire an existing session;
  - from the step-up endpoint, `403 step_up_failed` (generic wrong password/TOTP or
    replayed TOTP, no oracle) and `429 rate_limited` stay inside the step-up dialog: the
    session, cookie, CSRF basis, pending action, and draft are preserved; wrong
    credentials clear only the password field and return focus to it, and `429` shows the
    retry countdown with Verify disabled until the retry time;
  - `403 fresh_login_required` never surfaces as a generic error — it opens the step-up
    dialog, preserves the draft, and retries the original action once after success (both
    Web and the Tauri API proxy);
  - `409 bootstrap_consumed` maps to "bundle already used — operator must issue a new
    bundle"; `409 device_state_invalid` refreshes device state, preserves the dialog/
    draft, and when `recovery:"reset-enrollment"` is present offers **Reset enrollment**
    (Fresh) instead of an impossible Enroll, retaining any just-completed Fresh step-up
    state for the reset confirmation; it never offers Enroll on a disabled device;
  - `503 verifier_upgrade_failed` blocks sign-in/step-up with a specific recoverable
    message inside the form/dialog (no fallback to a legacy verifier); `404` on `/sub/*`
    for an enrolled device maps to the disabled-device guidance, while a public bootstrap
    lookup `404` is uniform bundle-unavailable guidance ("Bundle unavailable — it may
    have expired, been used, or been replaced. Ask the operator for a new bundle.") that
    never reveals device status or state; `503 maintenance_in_progress` shows the single
    localized maintenance notice ("OwnMesh is briefly paused for maintenance. Try again
    in a moment.") with Retry, never a generic error; validation `errors` attach to
    fields; unknown codes map to a generic localized message with the code shown in
    details.
- **Fresh-action wrapper (Web and desktop):** the operation-level Fresh table in the API
  contract is the single source; generated route/action metadata marks sensitive actions
  (device create/enroll/disable/enable/revoke/reset-enrollment/rotate-token/rotate-credential/enroll-target/
  rotate-host-key, access-rule writes, trusted-key register/revoke, signing/key-management
  APIs including `issue-certificate`). The
  shared mutation wrapper sends the action; on `403 fresh_login_required` (or preemptively
  when the session reports `fresh:false`) it stores the pending action and current draft,
  opens the one step-up dialog (password + TOTP when configured), calls
  `POST /api/v1/session/step-up` through the same cookie/CSRF path, and on success retries
  the original action exactly once. On `403 step_up_failed`/`429 rate_limited`/`503
  verifier_upgrade_failed` the dialog stays open with the inline error and the pending
  action + draft remain frozen; only `401 session_invalid` expires the session. Cancel
  drops only the pending retry, never the draft; ordinary actions (recheck, rename,
  preferences, session revoke) never prompt. Sensitive devices actions additionally
  include `reset-enrollment`, which is reached from a disabled overlay device whose enable
  returns `409 device_state_invalid` with `recovery:"reset-enrollment"` (07 §3.5).

### 4.2 Server state (TanStack Query)

| Query key | Endpoint | Freshness / refresh | Notes |
|---|---|---|---|
| `["session"]` | `GET /api/v1/session` | On boot; refetch on window focus (throttled 30 s) | Drives auth store; includes auth method, `fresh_until`, `fresh`; `no-store` |
| `["overview"]` | `GET /api/v1/overview` | `staleTime` 15 s; refetch interval 30 s only while visible and on Overview/Security | ETag conditional; pauses when hidden |
| `["devices"]` | `GET /api/v1/devices` | `staleTime` 15 s; interval 30 s visible; invalidated by actions/SSE `invalidate` | Display model; pass `If-None-Match` |
| `["inventory"]` | `GET /api/v1/inventory` | Fresh until `expires - 30 s`; refetch on SSE `invalidate` or every 15 s while visible | Per-subject signed envelope (`revision`, `sequence`, `ETag "rev-<revision>-seq-<sequence>"`); desktop Rust verifies, Web uses unsigned projection only for UI hints |
| `["traffic","history",range,source,device]` | `GET /api/v1/traffic?...` | `staleTime` 30 s for ranges; refetch on range/filter change; 30 s while visible | Live range fed by `liveTraffic` store, not this query |
| `["access"]` | `GET /api/v1/access` | `staleTime` 30 s; invalidated after save | Permissions editor matrix |
| `["sessions"]` | `GET /api/v1/sessions` | 30 s while Security visible; manual refresh | Row-level mutation state, not disabling whole card |
| `["trusted-devices"]` | `GET /api/v1/trusted-devices` | 30 s while visible | Revoke mutation invalidates sessions too |
| `["capabilities"]` | `GET /api/v1/capabilities` | Boot + on inventory change | Feature availability + limits |

- Query defaults: `retry` 2 with exponential backoff for idempotent GETs (not 4xx),
  `refetchOnWindowFocus` false except session/allowed pages, `refetchIntervalInBackground`
  false, `structuralSharing` true. Polling pauses on `document.hidden` (Web) or window
  blur/minimize (desktop) and resumes with one fresh fetch.
- Mutations are explicit and awaited; on success invalidate/merge the minimal affected
  queries (e.g., rename updates devices + inventory/overview ETags; revoke invalidates all
  device/inventory/access/session-related keys). No blanket "refetch everything" after every
  action. Errors map to form/inline/toast context; drafts are preserved, including across a
  `fresh_login_required` step-up: the form reducer holds the draft, the step-up dialog is a
  separate layer, and after success the same mutation is retried once with the preserved
  body. A cancelled step-up leaves the draft dirty and sends nothing.
- Only `401 session_invalid` from any query/mutation calls `auth.expire(reason)`, which
  clears caches, cancels SSE, and routes to login with notice. `403 step_up_failed` and
  `429 rate_limited` from the step-up call are handled by the step-up dialog/mutation
  state; they do not call `auth.expire` and do not clear Query data, cookies, or CSRF.
  On logout, cancel all queries, close SSE, clear live store, and drop sensitive UI state.
- On `409 bootstrap_consumed` or `409 device_state_invalid`, refresh only the affected
  device/onboarding state and show the server's reason; never retry blindly. For
  `device_state_invalid` with `recovery:"reset-enrollment"`, switch the affected
  device/dialog to the **Reset enrollment** recovery action (Fresh), never to Enroll; after
  reset returns the device to `pending`, the normal Enroll action issues a new one-time
  bundle (07 §3.5). On onboarding `404` (disabled device) stop subscription polling and
  show the disabled guidance; the client must not keep polling with backoff.
  On a locator lookup uniform `404`, stop and show the neutral bundle-unavailable
  guidance without revealing device state; any retry is an explicit new confirmation,
  never an automatic loop.
- When the session/bootstrap state reports `quarantine` (restored instance), the auth store
  exposes `quarantined:true` and every data-plane/grant/signing/device-lifecycle mutation
  wrapper is disabled with the persistent banner reason (the server still enforces the
  same denial). Read-only views and diagnostics remain usable; the flag clears only after
  the operator reconciles on the server and the session is refreshed (07 §3.9).

### 4.3 Live traffic store (external store)

- `stores/liveTraffic.ts` is a framework-agnostic store created per authenticated session:
  state `{current, points5m, failed, paused, reconnectAttempt, stale, lastEventAt}`; methods
  `start(transport)`, `stop()`, `setVisible(bool)`, `onEvent(e)`; subscribers use
  `useSyncExternalStore` with selectors (`useLiveRate(deviceId)`), so a 2 s tick re-renders
  only rate/flow components, never the app shell, nav, lists, or dialogs.
- **Web transport (R2-26):** a small `fetch`-based SSE parser (ReadableStream + TextDecoder)
  reads `/api/v1/traffic/stream` with `credentials: "include"`, `redirect: "error"`, and
  an `AbortController` — no native `EventSource`, because custom reconnects need to send
  `Last-Event-ID` and control backoff. It parses `retry:`, `id:`, and events `traffic`,
  `invalidate`, `reset`, and error payloads, dispatching each complete event to the store.
  Reconnect on error/close with backoff 1 s → 2 s → 5 s → 15 s → 30 s plus jitter,
  sending the last event id; the server answers `reset` when that id predates the buffer
  (then refetch history and live state). While reconnecting, fall back to a 2 s polling
  loop for `range=live` with a visible "Live updates paused" indicator. Hidden tab aborts
  the stream; on visible, reconnect with `Last-Event-ID` or refetch history if expired.
  Session expiry (`401 session_invalid`) aborts the stream and routes to sign-in; a step-up
  `403 step_up_failed`/`429` never affects the stream. Browser E2E covers reconnect within
  the server buffer and `reset` after expiry.
- **Desktop transport:** Rust core exposes live snapshots via Tauri events/channel or
  polling `api_request` every 2 s when visible (no SSE parsing in WebView); same store
  interface. Prefer a Rust-side poller that reuses one connection and pushes compact
  snapshots to JS; stop when window hidden/minimized.
- **Freshness:** server `stale=true` or no fresh sample for > 2 expected ticks (4 s for live
  ticks in-session, 12 s for ranged snapshots) marks local state stale, stops island flow
  (CSS/JS reads `stale`), and keeps last values muted. Missing points produce `null` rates
  in series; charts break lines; never synthesize zero.
- **Inventory/live integration:** content-changing `invalidate` events bump Query
  invalidations for `devices`, `overview`, `inventory`, `access` (deduplicated) and mark
  the verified snapshot stale immediately. A per-subject issuance without a relevant
  content change does not invalidate other subjects and does not emit a policy-change
  event. Desktop Rust pushes `trust-invalidated` with the relevant diff (grants, targets,
  keys, revocations) and ends active sessions only when that subject's relevant
  grant/target/key content changes; an unrelated device refresh never interrupts remote or
  file work.

### 4.4 Auth state and device keys (Web)

- Session cookie is HttpOnly and never read by JS; CSRF token lives only in memory.
- **Freshness:** `Fresh` means a password+TOTP-minted session with `fresh_until > now`
  (default 300 s, configured 60–900 s); a trusted-device-only session is never Fresh.
  `fresh_until` is server time and drives only UI affordances — the server enforces Fresh
  on every sensitive endpoint and returns `403 fresh_login_required`.
  `POST /api/v1/session/step-up` (existing session, password + TOTP when configured, rate
  limited like login) preserves the session id/cookie and extends `fresh_until`; the auth
  store updates from the response/session event and closes the dialog. Step-up failure
  never logs the user out and never clears the Rust session/cookie/CSRF basis: with a valid
  session, wrong password/TOTP or TOTP replay returns `403 step_up_failed` and rate limiting
  returns `429 rate_limited`, both rendered inline in the dialog with the draft and pending
  action intact (Web and Tauri adapter/Query/mutation); only `401 session_invalid` expires
  the session and routes to sign-in.
- Trusted-device keys: WebCrypto ECDSA P-256 key pair generated with `extractable: false`;
  private `CryptoKey` object stored in IndexedDB (origin-scoped) with device id/public point
  metadata in localStorage (non-secret). Signing uses the canonical challenge bytes from
  `04` §3.3; no custom crypto, no passkey/WebAuthn claims.
- Login flow supports password + optional TOTP and device-key proof; pairing registration
  only inside a fresh password session; draft keys are removed if registration fails.
  Device-key sign-in creates a non-Fresh session: browsing works, sensitive actions open
  the step-up dialog with copy explaining that trusted-device verification alone is not
  sufficient.
- Logout clears Query cache, live store, in-memory CSRF, and closes streams; WebCrypto key
  stays unless the user revokes it (matching product semantics).

### 4.5 Verified inventory and trust state

The Rust core and the Web data layer consume the same signed-document contract
(`04` §3.3, ADR-0011); the Web never makes a security decision from unsigned `/devices` or
`/access` responses. Wire schemas and exact signed bytes are owned by `02` §4.6/`04` §3.3;
shared golden vectors in `contracts/protocol/vectors/` freeze exact JSON+signature bytes
for initial issuance, expiry-only refresh, overlap (all active and retiring authority keys
MUST sign), promotion, retirement, missed-announcement catch-up (a K0-only client returns
while K1 is active and K0 retiring, accepts K1 and its reissued certificates; K1
introduced by a witness-only/untrusted payload or lacking a pre-existing eligible signer
is rejected; a seen `verify_only`/`retired` kid cannot be resurrected), witness-signature
attacks, host-policy dual/multi-sign and witness/malformed/duplicate-kid rejection,
ticket, and bundle, and Python/Rust/Go/Kotlin/ArkTS/TS runners consume the same vectors.

- **Envelope and signed bytes:** `GET /api/v1/inventory` returns the unified JSON object
  envelope `{payload:<object>, signatures:[{kid, signature}, ...]}`; `payload` is never a
  base64url string. The payload object carries `v:1`, `revision` (authorization/content
  revision), `sequence` (per-subject issuance counter, new on every issuance/expiry
  refresh), `issued_at`, `expires`, `subject_device_id`, targets/certificates, grants,
  `revoked_targets`, `authority_keys`, `host_policy_keys`, and `password_ticket_keys`;
  `ETag "rev-<revision>-seq-<sequence>"`. Each signature is Ed25519 over
  `ASCII("OwnMesh inventory v1\n") || RFC8785(payload_object)` with no trailing newline.
  Unknown fields and duplicate `kid`s are rejected, signature order is not semantically
  significant, `kid`s are lowercase `[a-z0-9_-]{1,32}`, and keys/signatures are unpadded
  base64url. `authority_keys` entries are signed status-bearing key objects
  `{kid, purpose:"target-authority", public_key, not_before, not_after, status}` with
  `status ∈ {active, next, retiring, verify_only, retired}`; host-policy, password-ticket,
  and backup key objects keep `{kid, purpose, public_key, not_before, not_after}` without a
  signer-status field. `retired` entries may remain as signed tombstones; clients also
  remember retired `kid`s (and their immutable key bindings) in persisted trust state and
  never accept them again. During target-authority overlap **every** `active` and **every**
  `retiring` authority key MUST sign the inventory envelope (mandatory dual/multi-signing,
  not SHOULD; new issuance during overlap is always multi-signed); only verified-payload
  status `active`/`retiring` may sign inventory, and signature-list membership never adds
  trust.
- **Per-subject inventory:** the server reuses cached immutable bytes while unexpired and
  `revision == inventory_rev`; issuance for one device never invalidates another device's
  document. `inventory_rev` increments only on content changes (targets/grants/
  certificates/revocations/availability/key sets) and triggers SSE `invalidate`; a pure
  expiry refresh uses a new `sequence` with the same revision and content digest.
- **Trust initialization and persisted state:** bundle `authority_keys` use the same
  status-bearing schema; initial trust may seed `active`/`retiring` (and `next`), and the
  bundle signature MUST verify under an included `active`/`retiring` key.
  `/api/v1/well-known/mesh` exposes the same signed/key metadata for discovery only
  (never trust-changing; it is never consulted before bundle confirmation). Persist per
  `kid`: `public_key` (immutable once learned), `status`/eligibility, `added_revision`, and
  a key-state monotonicity record; reject any public-key, purpose, or validity change,
  re-binding for an existing `kid`, or reuse of a tombstoned `kid`.
- **Inventory verification algorithm (G2-01/G2-03/G3-02):** envelope `signatures` are
  **witness carriers only** and MUST NOT be used to derive or expand trust — never set a
  trust set to the `signatures[].kid` set.
  1. Reject duplicate `kid`s, unknown fields, malformed key/signature encodings, and any
     signature whose key binding is absent from both the persisted trust state and the
     verified payload.
  2. Require at least one valid signature under a key authorized to sign inventory **in the
     client's pre-existing trust state**: `active` or `retiring`. Extra signatures from
     unknown, unauthorized, `next` (not yet activated), `verify_only`, or `retired` keys
     are ignored for authentication whether valid or invalid, and can never add
     eligibility; appended retired/`verify_only` signatures are likewise ignored, and a
     stripped legitimate signature fails closed when no pre-existing authorized valid
     signature remains. During overlap, a client pinning only the old `retiring` key can
     verify and learn the new `active` key from the verified payload because every active
     and retiring key MUST have signed.
  3. Verify the payload and its `revision`/`sequence` against `02` §4.6; only then apply
     key transitions from the verified payload. **Authenticated catch-up:** a payload
     authenticated by a pre-existing eligible signer (`active` or `retiring` in persisted
     trust state) may introduce a previously **unseen** `kid` directly as `active`,
     `retiring`, `verify_only`, or `next` (or record an unseen `retired` tombstone); the
     client stores that key binding and status from the verified payload. This recovers a
     client that was offline and missed a `next` announcement/promotion; trust comes only
     from the pre-existing eligible signer, never from envelope witnesses or an untrusted
     payload. For any `kid` already seen, only forward transitions are allowed:
     `next → active`, `active → retiring`, `active|retiring → verify_only`, any →
     `retired`; `verify_only|retired → active|next|retiring` is always rejected, and
     `retired`/`verify_only` stay permanent tombstones forever including their public-key
     binding. A new `kid` cannot reuse a tombstoned `kid` or change an established key's
     material, purpose, or validity; reject any such attempt, a non-monotonic status, or
     removal of a still-valid active signer without a signed transition, and fail closed
     reporting equivocation. An unknown kid listed as `active`/`retiring` in a payload
     verified only by witnesses or lacking a pre-existing eligible signer is rejected.
  4. `next` keys cannot sign inventory until activated; `verify_only` keys remain usable
     solely for target-certificate verification until the certificates they signed expire.
     Newly learned bindings/statuses are persisted before they are used to authorize
     anything.
- **Subject, rollback, and content digest:** verify `subject_device_id` equals the enrolled
  device before anything else; reject expired/not-yet-valid documents outside the 20 min
  validation window, require integer `revision ≥ 0` and `sequence ≥ 1`. The content digest
  is the `02` §4.6/`04` §3.3 formula:
  `content_digest = SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`.
  It covers `v`, `revision`, `subject_device_id`, `targets`, `revoked_targets`,
  `authority_keys` (including signed `status`), `host_policy_keys`, and
  `password_ticket_keys`; it excludes
  `sequence`, timestamps, and signatures, and is never a hash of signed bytes or envelope
  bytes. A same-revision expiry refresh keeps the digest unchanged and never interrupts
  sessions. Persist per subject the highest accepted `sequence`, `revision`, and content
  digest; reject lower sequence/revision, equal sequence with different canonical payload
  bytes, equal revision with a different content digest, and a higher revision with a
  non-higher sequence; accept a higher sequence with the same revision only when the
  content digest matches, and reuse cached content without re-applying UI/session side
  effects. Apply updates to sessions/remote state only when relevant content changed
  (grants, targets, addresses, certificates, revocations, or authorization trust-key
  metadata); an unrelated per-subject issuance never interrupts. A failed/unknown-key,
  unauthorized-transition, equivocation, or rollback response is a trust failure: stop
  accepting inventory, close active remote/file sessions, keep high-water marks, and show
  fail-closed guidance (see restore quarantine below), never falling back to unsigned
  data. Identical replay is idempotent and `304` uses `If-None-Match`.
- **Target certificates:** verify the canonical payload `{v:1, target_id, addresses,
  transport, ssh_host_fingerprint, not_before, not_after, revision:<positive integer
  ≤2^53−1>, certificate_id:"<32 lowercase hex>"}` under
  `OwnMesh target-certificate v1\n || RFC8785(payload_object)` with the active, retiring,
  or retained `verify_only` authority key (unexpired); `next`, `retired`, and unknown keys
  never verify certificates. Check `target_id` matches the target and the connection
  address is inside `addresses`. Accept a certificate only when its `revision` is strictly
  higher than the last accepted revision for that target (or it is an exact replay of the
  same signed document); never order or compare random `certificate_id` values, and never
  compare display names. Revocation, replacement, expiry, or a relevant grant change ends
  active sessions after re-verification; certificate failures fail closed.
- **Bootstrap/onboarding documents:** bundle validation (in `bundle.inspect` and the
  shared confirmation view) checks `purpose` (`enroll` vs `reauth`), `headscale_url` when
  an overlay node is enrolled, status-bearing canonical `authority_keys` (signature under
  an included `active`/`retiring` key), `bootstrap_id` exactly 32 lowercase hex
  (128 bits), expiry, device id/kind, conditional `membership_key` rules, and for a
  locator the binding `portal_origin == s`, `bootstrap_id == b`, and the recomputed full
  fingerprint `f = SHA-256(UTF8("OwnMesh bootstrap v1\n") || RFC8785(complete signed
  bundle object including signature))` (the full 64-lowercase-hex digest over the
  complete signed bytes, never a truncated or payload-only hash). Locator retrieval is a
  non-consuming `GET <s>/api/v1/bootstrap/<b>` over the protected physical-network socket
  after explicit "Fetch bundle" confirmation, with no cookie/token/body/redirects/proxy,
  ≤8 KiB response, and a uniform `404` shown as unavailable/expired/already used/
  superseded without distinguishing device state; the server stores the issued canonical
  signed bytes sealed and immutable in `bootstrap_bundles` and returns those exact bytes
  verbatim (never regenerates; 02 §7.2/04 §4.1), so repeated lookup across console close,
  service restart, or authority-key rotation returns identical bytes and fingerprint.
  Lookup `404`/network/429/oversize failures use stable `bootstrap_fetch_failed` and
  store no trust; any retry is an explicit new confirmation, never an automatic loop.
  Clients consume the bundle once during apply/first `/sub` and retain only their applied
  trust state/token; the bundle JSON itself is not persisted client-side, and server-side
  storage is the sealed immutable record only. Pending
  first-profile retrieval consumes the bundle atomically and returns `409
  bootstrap_consumed` on replay; `reauth` bundles carry no `membership_key` and perform
  token replacement for an already-enrolled device without re-enrollment.
  `rotate-credential` returns metadata only and never a bundle or token; the device
  refreshes its profile with its existing token.
- **Restore quarantine:** if a restored/reconciled control plane presents unknown authority
  keys, an unauthorized status transition, a lower `revision`/`sequence`, or a
  `quarantine`/bootstrap state, the client fails closed: it stops accepting documents,
  clears its verified snapshot and active sessions, keeps its local trust/high-water state
  for diagnostics, and asks for a new bundle/re-enrollment. It never silently adopts new
  keys, never resets high-water marks, and never resumes with unsigned data. Onboarding
  re-import after operator reconciliation is the only recovery path.

### 4.6 Local UI state

- Small UI state (filters, selected device, sheet open, draft permission rule, draft
  rename) stays in URL search params or component state; `useReducer` for multi-field flows
  (permissions editor, transfer queue UI). No global state library beyond Query + the
  explicit stores above. Persisted non-secret preferences: theme, locale, layout positions
  (field-normalized per layout bucket), file rate-limit choice, panel widths.

## 5. Internationalization and formatting

- `i18next` + `react-i18next`, resources imported synchronously from
  `src/i18n/catalogs/en.json` and `zh-CN.json` (no network namespace fetch, no flash of
  untranslated content). `supportedLngs = ["en", "zh-CN"]`; resolution order: stored
  preference → `navigator.languages` (zh variants map to `zh-CN`) → `en`.
- Keys are context-based logical message keys (`devices.revoke.dialog.title`,
  `devices.count`); catalogs are flat or nested JSON with sorted keys; interpolation
  `{{name}}`. Plural resources are locale-valid: English uses i18next `_one`/`_other`
  (zero/many fall into `_other` with `Intl.PluralRules`), Chinese uses only `_other`;
  plural suffixes are not part of the logical key. A count message may therefore have two
  entries in `en.json` and one in `zh-CN.json` for the same logical key. Rich text avoids
  `dangerouslySetInnerHTML`; use `<Trans>` components only for inline emphasis.
- `format.ts` wraps `Intl.NumberFormat`, `Intl.DateTimeFormat`, `Intl.RelativeTimeFormat`
  with the active locale; byte/rate formatting uses binary units for bytes (KB/MB/GB) with
  explicit `/s`; all timestamps rendered in the user's local time with 24-hour time for
  logs/security events; server timestamps are ISO-8601 UTC and parsed strictly.
- `<html lang>` and `dir="ltr"` update with locale; theme + locale are applied before first
  paint by an inline bootstrap in `index.html` (only reading localStorage, no secrets).
- Number/date parsing never accepts localized input for API payloads (always ISO/numeric).
- **Catalog parity contract (G1-24):** parity is checked at the normalized logical key +
  placeholder level. CI strips plural suffixes from both catalogs, requires the same
  logical key set and the same placeholder set per logical key, rejects empty values and
  duplicate/unknown plural categories, and validates plural categories against
  `Intl.PluralRules(locale).resolvedOptions().pluralCategories` (`en`: one, other;
  `zh-CN`: other). It does not require identical concrete keys. Fixtures exercise
  zero/one/many counts in EN and zh-CN (for example devices, files, sessions, days) and
  assert rendered width/wrapping in dense rows, pickers, dialogs, and remote HUD labels.
- CI also enforces: no hard-coded user-visible strings in JSX/TSX (ESLint rule + review),
  Chinese catalog review by a fluent contributor, and screenshot tests in both languages
  for dense screens at the widths listed in `11-performance-engineering.md`/
  `07-ux-and-interaction.md` (UX-10).

## 6. Styling and component implementation

- **CSS Modules + global generated tokens.** `tokens.css` is generated from
  `contracts/design/tokens.json`; base.css defines resets, focus-visible, selection, scroll
 bars (subtle, tokenized), reduced-motion/transparency media queries. Feature styles live in
  `*.module.css`; no inline style except computed geometry variables (island transforms,
  chart positions) and CSS custom property bridges (e.g., `--x`, `--y`).
- **No Tailwind/runtime CSS-in-JS.** Keeps bundle small, CSP simple (`style-src 'self'`
  with inline style attributes only for computed transforms; CSP allows `'unsafe-inline'`
  only for style attributes as required by Tauri/React, documented; the full desktop CSP
  with the loopback-WebSocket `connect-src` allowlist is in §9.4), and matches the
  token-first system. Stylelint forbids raw hex colors/px font sizes in feature files,
  limits z-index to token variables, and enforces order outside reduced-motion blocks.
- **Headless primitives:** Radix UI primitives (`@radix-ui/react-dialog`, `-popover`,
  `-tooltip`, `-switch`, `-toggle-group`, `-dropdown-menu`, `-tabs` where applicable) under
  OwnMesh-styled components for focus management/ARIA correctness; Picker/combobox uses an
  ARIA 1.2 combobox pattern with typeahead and can migrate to React Aria later without
  changing call sites. UI kit owns markup/class names; features never import Radix directly.
- **Icons:** `lucide-react` named imports (tree-shaken; no dynamic icon maps) plus custom
  SVG device glyph components. Icons inherit `currentColor` and default 1.5–1.75 stroke;
  decorative icons `aria-hidden`, icon-only buttons have labels.
- **Glass budget enforcement:** a lint rule limits `backdrop-filter` declarations to token
  mixins used by `glass` surfaces; the runtime sets `data-reduced-transparency="true"` when
  the media query matches, and CSS falls back to solid surfaces. Performance tests assert
  no backdrop-filter inside data tables/cards and count of visible blurred surfaces.
- **Theming:** `data-theme="light|dark"` on `<html>`; token values switch via CSS variables;
  charts/SVG read CSS variables for colors; theme toggle updates local preference + storage
  (wrapped in try/catch) and synchronizes across browser tabs via `storage` event and across
  Tauri windows (single window in 1.x). System changes apply when preference is `system`.

## 7. Performance implementation

- **Entry graph:** entry chunk contains React, router, Query, i18n core, auth, shell, UI
  kit primitives needed above the fold. Pages are lazy route chunks; security/permissions,
  charts, command palette, desktop-only features are separate chunks. The Web build excludes
  `@tauri-apps/api` and all desktop features; CI inspects the Rollup/Vite manifest and fails
  on forbidden imports.
- **Budgets and gates:** all numeric budgets, workloads, and gate thresholds (Web
  first-load JS/CSS, LCP/CLS, live-tick route-shell commits, steady-state geometry writes,
  blurred-surface counts, desktop startup, remote cadence) are owned by
  `11-performance-engineering.md`; this document defines only the implementation
  mechanisms and does not duplicate values. CI consumes the values from `11`.
- **Island geometry engine:** pure functions (`layout.ts`, `space.ts`) compute node poses
  from normalized saved positions + breakpoint buckets; renderer writes `transform`,
  `opacity`, `--extent`, path `d` via refs in a rAF loop only during transitions/drag/
  resize. Traffic ticks update stroke/opacity attributes via a dedicated subscriber, not
  React state. GPU-cheap transforms only; `will-change` applied during animation and removed
  after; pointer events coalesced via rAF for drag; passive listeners for scroll where
  applicable.
- **Charts:** memoized scales/paths; pointer tooltip state isolated to the chart component;
  series use the point caps and pre-aggregated server buckets defined by the range
  workloads in `11-performance-engineering.md`; Canvas fallback evaluated only if SVG path
  rendering exceeds budget on low-end devices (measured, not assumed). Chart tooltip
  re-renders only the tooltip layer via direct state in a small child component.
- **Lists:** device lists are small (tens); file lists window/virtualize beyond 300 rows;
  activity log paginated. Avoid re-creating objects for unchanged rows: Query structural
  sharing + row memoization keyed by stable IDs and revision; `Inventory` and `devices`
  payloads compare ETag before replacing.
- **CSS/rendering:** avoid large box-shadows on scrollable rows, no animated blur, no
  layout thrash; skeletons use transform-based shimmer only (disabled reduced motion);
  `content-visibility: auto` considered for long below-fold sections; images are SVG/vector
  only (no raster hero images in app chrome).
- **Startup:** inline boot script sets theme/locale; parallelize `/session` followed by
  `/devices`, `/overview`, and `/inventory` (after auth) instead of strict waterfall;
  preload the Overview chunk on login page hover/idle; show skeleton shell immediately to
  avoid blank screen.
- **Tooling:** `npm run build` runs `tsc --noEmit`, `vite build`, bundle manifest assertion;
  `npm run analyze` runs size-limit/visualizer; `npm run bench:web` runs Playwright
  performance traces against the offline fixture and writes JSON results. PRs touching UI
  include before/after screenshots + size impact.

## 8. Mock API and testing

- **Mock mode** (`vite --mode mock` or `VITE_MOCK_API=1`) installs a Vite middleware plugin
  implementing the **entire** v1 API surface used by the UI: session/login/device proof,
  step-up, overview, devices/actions (including disable/enable/reset-enrollment,
  rotate-token, rotate-credential, bundle states), per-subject signed inventory envelope
  (`{payload, signatures}` with `revision`, `sequence`, `ETag
  "rev-<revision>-seq-<sequence>"`), traffic history + live SSE stream (timer-driven),
  access, sessions, trusted devices, pairing, capabilities, quarantine bootstrap state,
  egress `pending` profiles with `egress_available:false`, and host-transfer failures;
  plus `fresh_login_required`, `step_up_failed`, `session_invalid` (only this 401 expires
  the session), `rate_limited`, `bootstrap_consumed`, `verifier_upgrade_failed`,
  `device_state_invalid` (including `recovery:"reset-enrollment"`),
  `maintenance_in_progress`, latency/error/lockout/
  stale injection via query headers/mode flags. Fixtures are synthetic (`example.test`,
  `100.64.0.x`, demo device names) and shared with Playwright; production builds never
  include the mock plugin or fixtures (build assertion).
- **Unit/component tests:** Vitest + Testing Library + Vitest axe for pure functions and
  components (island geometry, series/gap handling, formatting, validation, cadence meter,
  clipboard state machine, permissions editor reducer, dual-role pickers, step-up draft
  preservation/retry-once reducer, endpoint+code error dispatch keeping cookie/CSRF/draft
  on `step_up_failed`/`429` and expiring only on `session_invalid`, bundle replay handling,
  reset-enrollment recovery state, phase-specific profile validation, host-transfer
  expired/mismatch states, journal `needs_reselect` presentation, plural catalog
  normalization, query keys/mutations). Mock platform adapters; no real network. Rust/TS
  runners execute the shared `contracts/protocol/vectors/` (inventory issuance, expiry
  refresh, overlap with all active/retiring signatures, `next` promotion, `verify_only`
  retirement, authenticated missed-announcement catch-up by a K0-only client accepting K1
  and its reissued certificates, K0-only inventory rejected after retirement, seen
  `verify_only`/`retired` kid resurrection rejected, K1 introduced by witness-only/untrusted
  payload rejected, appended retired/valid and invalid witness signatures ignored,
  stripped signature, `verify_only → active` rejected, bundle, host-policy dual/multi-sign
  and witness/malformed/duplicate-kid rejection, host-pin persistence/restart vectors,
  ticket, RFB trace).
- **E2E offline:** Playwright intercepts API routes with shared fixtures (no server needed)
  for visual/state/a11y/performance checks at 320/345/390/768/840/1240/1440 widths in light/dark
  and EN/ZH; keyboard-only flows; reduced-motion/transparency; screenshot snapshots
  (thresholded) where stable.
- **E2E full-stack:** runs against the dev Compose profile (real control plane + fake
  Headscale/egress) covering login with TOTP, pairing, device actions, traffic SSE/gaps,
  permissions save/conflict, step-up on every Fresh action with wrong password, wrong/
  replayed TOTP, rate limiting, then successful retry (cookie/CSRF/draft preserved on Web
  and Tauri), bundle consume/replay, disable/enable (proxy-only and valid overlay with a
  reauth bundle) and invalid-node `409 device_state_invalid` → Reset enrollment → pending →
  new enroll bundle, egress-pending final profile (`egress_available:false`) then refresh
  to active, dual-role host enrollment, `session_invalid` expiry; host transfer
  begin/resume/commit/abort plus malicious cross-principal/temp attempts, journal reselect,
  and restore quarantine run against the desktop fixture/sandbox (UX-11–UX-15). Release
  smoke tests against a staging instance are operator-run and never depend on personal
  infrastructure.
- **Build gates:** size-limit, forbidden-import assertions (`@tauri-apps` in Web bundle,
  desktop features absent from Web manifest), i18n logical-key/placeholder parity with
  plural-category validation, token usage lint, a11y axe checks on key pages, the
  deterministic pinned-noVNC patch check and packaging assertion that only the patched
  noVNC build is shipped (§9.5), and the Playwright suite as defined in
  `12-quality-testing-release.md`. Release Tauri WebView tests with the production CSP
  are defined in §9.4 and `12`.

## 9. Desktop architecture (Tauri 2 + Rust)

**Minimum implementation order.** A fresh launch offers **Import bundle**. Start with
a native file picker feeding Rust and reuse signature and fingerprint confirmation.
Distinguish trust saved, joining, online and remote access ready. Resume at the last
confirmed step without consuming a one-time credential twice. Configured users go straight
to the workspace.

Reuse the OS network service and vault. Elevate service installation once where needed.
Run the UI as the user and accept only validated profiles and fixed service operations.
Keep login and SSH keys distinct, register the SSH public key and verify the target
against signed inventory. Prompt natively for the desktop password on first use with
remember and forget bound to the target and fingerprint. A Linux target can run without
the desktop controller.

### 9.1 Crates and dependency direction

```text
apps/desktop/
  Cargo.toml (workspace)
  crates/
    mesh-core/          # no Tauri/OS-UI deps: trust docs, authz, credentials, RFB, transfer
      inventory.rs      # status-bearing authority-key trust state + authenticated catch-up
                        # for unseen kids from pre-existing eligible signers, forward-only
                        # transitions/tombstones for seen kids, witness-signature inventory
                        # verification, target-cert verification, per-subject
                        # sequence/revision/content_digest (02 §4.6/04 §3.3)
      credentials.rs    # PBKDF2 600k dkLen 6 derivation, zeroize, vault trait, per-binding model
      rfb/              # 3.8 framing, canonical SetPixelFormat and SetEncodings strict policy,
                        # server message parser/policy, VncAuth handshake, loopback WebSocket
                        # bridge, request-cadence pacing (60/30/15), never negotiates/enables
                        # Continuous Updates
      transfer/         # ownmesh-transfer client (begin/resume/write/commit/abort/status), queue,
                        # host transfer_id + encrypted journal locators, local root registry
      authz.rs          # verified snapshot, launch checks, relevant-diff invalidation, fail-closed state
    mesh-platform/      # OS traits + Windows/Linux implementations: vault, clipboard, input
                        # capture, CNG/Secret Service signer, local roots, service manager, tray
                        # info, paths, single-instance guards
    mesh-ssh/           # in-process SSH via russh + Signer trait (G1-15): Windows CNG/OS vault
                        # non-exportable P-256 handle; Linux Secret Service key loaded only into
                        # zeroized memory for signing; host key pinned from signed target cert;
                        # only allowlisted subsystems/fixed exec, no system OpenSSH
    ownmesh-desktop/    # Tauri binary: commands, channels, window/tray, updater, logging
      src/main.rs, commands/*.rs, state.rs, tray.rs, updater.rs
  third_party/novnc/    # pinned upstream v1.7.0 + first-party narrow patch (G3-05):
                        # MPL-2.0 LICENSE/NOTICE, patch file, deterministic build script,
                        # patched bundle consumed by the remote feature (§9.5)
  tauri.conf.json
  build.rs              # Tauri context only; NO compiled peer lists/domains/anchors
  package-windows.ps1 / build-linux.sh / finish-deb.sh
```

Dependency rule: `ownmesh-desktop → mesh-core / mesh-ssh / mesh-platform`; `mesh-core`
depends only on pure crates (serde, ed25519-dalek, sha2, zeroize, etc.), never on Tauri or
platform UI. Platform-specific code stays behind traits so core protocol/transfer/authz logic
is testable on any OS. `mesh-ssh` never invokes a system `ssh` binary, never writes key or
trust files to disk, and never exports a private key to disk or IPC: it opens host-agent
channels itself over the in-process transport. Desktop is both
a source (client) and a managed host; host enrollment uses the same device identity and
the host agent accepts these P-256 keys directly. `cargo test --locked` runs without Tauri
UI initialized. The desktop remote feature loads only the pinned patched noVNC build
produced from `third_party/novnc/`; unmodified upstream noVNC is never packaged or
imported (G3-05, §9.5).

`mesh-ssh` implements the SSH client in-process with `russh` behind a `Signer` trait: on
Windows the P-256 private key is a non-exportable CNG/OS-vault handle; on Linux the
Secret Service-held key is loaded only into zeroized memory for signing and never
exported or written to disk. Signing is available only inside Rust; the WebView has no
signer or key API. The desktop app registers one device identity and can act as both a
source and a managed host (host enrollment pairs the same P-256 key with the host agent,
which accepts it directly).

### 9.2 Configuration and trust at runtime

- **No compiled deployment identity.** The binary contains no admin domain, overlay CIDR, peer
  list, or target-authority key. Product release public keys (for update verification) MAY be
  compiled as product anchors; deployment anchors arrive only through the bootstrap bundle.
- **Bundle validation and lifecycle:** desktop imports a bundle via deep link/file/paste;
  `bundle.inspect` validates schema/unknown fields, `v=1`, canonical HTTPS `origin` and
  `subscription_url` (`/sub/{43-char token}`), `purpose` (`enroll|reauth`), conditional
  `headscale_url` (`https://hs.<domain>`) for overlay nodes, status-bearing canonical
  `authority_keys` (`{kid, purpose:"target-authority", public_key, not_before, not_after,
  status}`; the bundle signature MUST verify under an included `active`/`retiring` key),
  `bootstrap_id` exactly 32 lowercase hex (128 bits), device/kind rules, expiry, and the
  signature per 04 §4/ADR-0011. For a locator, `inspect` also checks `portal_origin == s`,
  `bootstrap_id == b`, and the recomputed full fingerprint `f = SHA-256(UTF8("OwnMesh
  bootstrap v1\n") || RFC8785(complete signed bundle object including signature))` over
  the complete signed bytes. Locator retrieval is a non-consuming `GET
  <s>/api/v1/bootstrap/<b>` over the protected physical-network socket only after explicit
  "Fetch bundle" confirmation (no cookie/token/body/redirects/proxy; ≤8 KiB response;
  uniform `404` shown as unavailable/expired/already used/superseded with no device-state
  distinction). The server seals and stores the exact issued canonical signed bytes once
  in `bootstrap_bundles` and returns them verbatim on every valid lookup (never
  regenerates or consumes; 02 §7.2/04 §4.1), so repeated lookup across console close,
  service restart, or authority-key rotation yields identical bytes and fingerprint.
  Lookup `404`/network/429/oversize failures use stable `bootstrap_fetch_failed` and
  store no trust; any retry is an explicit new confirmation, never an automatic loop.
  Clients consume the bundle once during apply/first `/sub` and retain only the applied
  trust state/token; the bundle JSON itself is not persisted client-side.
  `purpose=enroll` carries the one-time `membership_key` for
  overlay nodes; `purpose=reauth` carries no `membership_key`, targets an already-enrolled
  device, and performs token replacement without re-enrollment. A pending device's first
  profile requires `X-OwnMesh-Bootstrap: <bootstrap_id>` and atomically consumes the bundle;
  replay returns `409 bootstrap_consumed` (show "bundle already used — ask the operator for
  a new bundle"), expired/unused bundles fail validation, and after consumption phase
  refresh is authorized by the durable token alone. `rotate-credential` returns metadata
  only (`{credential_epoch, subscription_rev}`) and never a bundle/token; the device
  refreshes with its existing token. `disable` makes `/sub` return `404` (client stops
  polling). `enable` is allowed for `proxy_only` devices without any Headscale node and for
  overlay devices whose existing Headscale node/addresses remain valid, returning them to
  `active`; in both cases the client still needs a new operator-issued `reauth` bundle
  (`rotate-token`) because it stopped polling on `404`. For a disabled overlay device
  whose node/addresses are missing or invalid, `enable` returns `409 device_state_invalid`
  with `recovery:"reset-enrollment"`; the UI offers **Reset enrollment** (Fresh), never an
  impossible Enroll on a disabled device. `reset-enrollment` (Fresh; allowed only from
  `disabled` overlay devices with an invalid/missing node, never `proxy_only` and not
  from `revoked`) revokes
  tokens/credentials/keys/certificates/grants/sessions, enqueues node cleanup/kick/host
  revoke, clears pinned addresses, returns metadata only, and sets the same device id/name
  to `pending`; the operator/UI then calls `enroll` from `pending` to obtain a new
  one-time bundle (API semantics reset → pending → enroll, even when the CLI combines
  them). `revoked` is terminal; re-enrollment creates a new device id. Re-import on an
  enrolled device requires destructive confirmation and preserves old state on failure.
- **Two-phase join → final profile:** for a new overlay node, Rust fetches the `phase=join`
  profile from the public portal (`subscription_url`) through its protected
  physical-network socket (no VPN/tunnel yet, redirects refused, token and bootstrap header
  only in Rust). The join profile is a minimal sing-box config with a `tailscale` endpoint
  whose `control_url` equals `bundle.headscale_url` (validated against `headscale_url`,
  **never** against `origin`), the one-time `auth_key`, a persistent `state_directory`,
  and a route-less bootstrap TUN inbound carrying link-only addresses from
  `169.254.0.0/16` with no global/overlay/LAN/default routes; validation rejects any
  join address/route overlapping overlay/managed/egress/LAN ranges except its explicit
  link-only address, and rejects default routes. Rust starts the local network service,
  waits for Headscale registration, then polls `subscription_url` with ETag/If-None-Match
  and backoff using the durable token until `phase=final` (≤60 s target), and atomically
  swaps profiles only after phase-specific validation:
  - **Final profile:** MUST use the Headscale-adopted IPv4/IPv6 addresses for the
    overlay/TUN interface, inside the configured supported overlay prefixes and matching
    the adopted addresses reported by inventory/status; final addresses are required to be
    inside the overlay prefix and are not rejected as overlapping overlay. IPv4 prefix
    must be contained in `100.64.0.0/10` (default `100.64.0.0/16`, allowed /16–/24 within
    that range); IPv6 `overlay.ipv6_cidr` must be /48–/64 contained in
    `fd7a:115c:a1e0::/48` (arbitrary ULA prefixes such as `fd00:64::/48` are rejected).
    It carries the full overlay/egress routes, TLS pins, signed `dns_rules`, and the same
    persistent `state_directory` with no new `membership_key` and no new node identity.
  - **Egress pending:** a clean control start with egress enabled may serve the final
    profile while egress is `pending`; the profile carries `egress_available:false`, omits
    the egress outbound/SOCKS endpoint, and has no placeholder endpoint (overlay-only
    operation with stable ETag). After `egress-ctl` registers with control
    (`POST /internal/v1/egress/register`), control sets egress phase `active`, bumps
    `subscription_rev`, and invalidates rendered profiles; Rust refreshes the profile with
    the durable token, validates `egress_available:true` plus the egress outbound, and
    atomically swaps it without rejoining or changing state directory. Profile fetch and
    switching are governed by the subscription token/ETag, not by any host-policy lease
    (host-policy leases apply only to host-agent SSH channels).
  Only then does it log in to the overlay-only `origin`. Proxy-only devices receive the
  final subscription in one phase; already-enrolled nodes fetch the final profile
  directly. There are no preallocated overlay/control/egress addresses in config, bundle,
  or client: infrastructure and endpoint addresses come from the verified final profile.
- **Storage and vault boundary:** **app-data storage holds only non-secret trust
  metadata** — `origin`, `headscale_url`, status-bearing authority key objects and the
  persisted per-`kid` trust state (`public_key` immutable, `status`/eligibility,
  `added_revision`, monotonicity record; unseen successors/tombstones learned only from
  authenticated catch-up), host-policy/password-ticket public-key metadata carried in
  bundles/inventory, device
  id/kind, DNS rules, bundle fingerprint, per-subject highest `sequence`/`revision`/content
  digest, per-target accepted certificate `revision`/`certificate_id`, and the local root
  registry (opaque `local_root_id` → user-selected folder path). **Secret material** —
  subscription token, membership/auth key, pairing/device key, SSH P-256 signer
  handle/key, VNC credentials, the journal locator AEAD key, and the encrypted journal
  host `transfer_id`/resume capability — lives only in the OS vault/CNG/Secret Service;
  the admin session cookie/CSRF token live only in process memory. If the OS vault is
  unavailable, persistence is refused and onboarding fails closed; tokens never fall back
  to app-data files (R2-12). Journal locator fields are stored only encrypted with that
  vault-held AEAD key; no plaintext file paths/filenames or host-internal temp basenames
  enter journal metadata, logs, or diagnostics. When the desktop app runs the managed-host
  host-agent, the host agent's authoritative host-policy/password-ticket pins are
  persisted only in its protected `policy-keys.json` state (§10.1/§10.2), not in desktop
  app-data.
- **Admin API and Fresh:** Rust owns the HTTP client to the pinned `origin` with fixed
  scheme/host, no redirects, no env proxy, system TLS verification, response size cap,
  request timeout, in-memory cookie jar + CSRF token, and an allowlisted route table
  mirroring the v1 API (including `POST /api/v1/session/step-up`). No admin URL is
  accepted from WebView. Rust holds `fresh_until`/auth method; `session.state` reports
  `fresh`/`fresh_until`, and a device-key login is never Fresh. `api.request` returns
  `403 fresh_login_required` unchanged so the shared UI opens the step-up dialog, keeps
  the draft, calls `auth.step_up`, and retries the action once; passwords/TOTP are
  forwarded as one-shot inputs and never returned/logged. With a valid session, step-up
  wrong password/TOTP/replayed TOTP (`403 step_up_failed`) and rate limiting (`429
  rate_limited`) are returned unchanged and stay dialog-local: Rust preserves the cookie,
  CSRF token, session, `fresh_until`, and pending draft and emits no auth-state expiry.
  Only `401 session_invalid` clears the Rust session/cookie/CSRF/fresh state and emits an
  auth-state expiry event; API dispatch is by endpoint + problem code, never "all 401".
  Step-up success preserves session id/cookie/CSRF and updates `fresh_until`. Device-key
  login is implemented in Rust (non-exportable key in OS vault/CNG) and registers the SSH
  P-256 key as part of pairing; the host agent accepts this P-256 key directly.
- **DNS / overlay:** desktop configures its local mesh network service from the validated
  join/final profile (sing-box/system service) and resolves `admin.<domain>`/`internal`
  only through the overlay. Headscale is authoritative for node addressing; the network
  service keeps one persistent Tailscale state directory across join and final profiles.
  The WebView never needs to reach the control plane directly. Local network status
  command reports service state, profile phase (`join`/`final`), `egress_available`
  (pending vs active), and actual adopted addresses (event-driven; polling fallback
  ≥ 30 s); `network.refresh` restarts only when the validated profile config hash changes.
  An `egress_available:false` final profile operates overlay-only with no fake exit; the
  status refreshes to show egress available after the subscription profile with
  `egress_available:true` is validated and applied.

### 9.3 Tauri command surface (normative categories)

All commands validate argument types/bounds in Rust, return typed errors (`code`, `message`,
`retryable`, optional `details`), never panic on malformed input, and never log secrets.

| Group | Commands (conceptual) | Notes |
|---|---|---|
| Trust/onboarding | `bundle.inspect`, `bundle.fetch`, `bundle.apply`, `profile.state`, `onboarding.retry_final`, `trust.status`, `trust.reset` | `inspect` validates schema/signature/expiry/purpose/`headscale_url`/status-bearing authority key objects/`bootstrap_id` (32 lowercase hex)/locator binding and full fingerprint `f` over the complete signed bundle bytes and returns a fingerprint summary without persisting; `fetch` performs the non-consuming locator lookup only after explicit confirmation over the protected physical socket (no cookie/token/body/redirects, ≤8 KiB, uniform 404 without device-state distinction, no automatic retry loop); `apply` requires an explicit confirm flag, consumes a pending bootstrap once (first `/sub`), and drives join→final; `profile.state` reports phase/subscription metadata and `egress_available`; `trust.status` reports fail-closed/quarantine guidance |
| Session/admin API | `api.request` (allowlisted method+path id), `auth.login`, `auth.login_device_key`, `auth.step_up`, `auth.logout`, `auth.register_device_key`, `session.state` | Rust injects cookie/CSRF and holds `fresh_until`; WebView receives response body/status/problem only (including `403 fresh_login_required`); step-up preserves session id/cookie/CSRF and keeps `403 step_up_failed`/`429 rate_limited` dialog-local; only `401 session_invalid` clears Rust session; no arbitrary URL method and no credential read-back |
| Inventory | `inventory.get_verified`, `inventory.subscribe_updates` (event) | Rust verifies the `{payload:<object>, signatures}` envelope using persisted status-bearing authority trust state, authenticated catch-up of unseen kids only from a pre-existing eligible signer, and forward-only transitions/tombstones for seen kids (witness signatures never add trust), subject, `revision`/`sequence`/`content_digest`, expiry, and target-cert `revision`/`certificate_id` (active/retiring/verify_only verify keys only); returns verified summary + relevant diff; rejects rollback/unknown-key/equivocation and emits fail-closed state |
| Network | `network.status`, `network.refresh` | Reports service state, profile phase (`join`/`final`), `egress_available` (pending vs active), actual Headscale-assigned addresses; `refresh` restarts only when config hash changes; subscription fetch uses the protected physical socket; no fixed control/egress endpoints and no fake egress endpoint while pending |
| Remote desktop | `remote.prepare`, `remote.connect`, `remote.disconnect`, `remote.set_capture`, `remote.set_cadence`, `remote.send_clipboard`, `remote.read_clipboard`, `remote.reset_password`, `remote.forget_password` | `remote.prepare`/`remote.connect` verify inventory/target cert and open in-process `russh` channels to host-agent `:22380`; credentials/derivation/vault/VncAuth all in Rust (ADR-0009); WebView receives only the viewport and ephemeral loopback WebSocket bridge URL + single-use token, and loads only the packaged patched noVNC build with `None` security after Rust VncAuth; no `direct-tcpip`, no credentials over IPC |
| Files | `files.connect`, `files.list`, `files.enqueue`, `files.control`, `files.manage`, `files.set_rate_limit`, `files.pick_local_folder`, `files.reselect_root`, `files.disconnect` | Host `ownmesh-transfer` subsystem (begin/resume/write/commit/abort/status) for transfers plus path-confined `sftp` and fixed `file-op`; host allocates `transfer_id`/temp basename, client never sends temp paths; progress via Tauri Channel with throttling; native picker returns an opaque `local_root_id`; encrypted journal locators including encrypted host `transfer_id`/resume capability; `reselect_root` re-binds a missing root and verifies binding/prefix before resume; expired host transfer → restart, mismatch/malicious → generic fail-closed; all path/authz re-checked in Rust |
| Preferences/diagnostics | `prefs.get/set`, `diagnostics.copy`, `app.version`, `updater.check` | Non-secret only; diagnostics redacted |

Remote desktop data flow (ADR-0009):

1. WebView calls `remote.prepare(deviceId, mode)` → Rust verifies the signed inventory
   envelope (`{payload:<object>, signatures}` object with status-bearing authority keys,
   pre-existing trusted active/retiring signer, ignored witness signatures, authenticated
   catch-up for unseen kids from a pre-existing eligible signer and forward-only
   transitions/tombstones for seen kids, subject, expiry,
   `sequence`/`revision`/`content_digest`), the grant,
   online state, and the target certificate (`revision` strictly higher than the last
   accepted for that target or exact replay; `certificate_id` is a 32-hex identifier,
   never ordered). It opens an in-process `russh` SSH connection to the certificate's
   host-agent overlay address on `:22380` using the OS-vault/CNG non-exportable P-256
   `Signer`; the host key must match the signed certificate's `ssh_host_fingerprint` (no
   TOFU trust store, no key files on disk, no external SSH binary, no temporary key
   files). It requests the `ownmesh-rfb` subsystem directly and returns `session_id` +
   accepted mode (`view|control`). Host-agent accepts P-256 keys and enforces its own
   policy guard and authorization lease on every channel.
2. Rust asks for the VNC passphrase through a **native** prompt (not WebView) or reads the
   OS vault for the exact binding; derives the 8-byte VncAuth credential
   (`PBKDF2-HMAC-SHA256`, 600,000 iterations, salt `ownmesh/desktop/v1/{peer_id}`, dkLen
   6, base64url-nopad; legacy 8 printable ASCII used unchanged), zeroizes the passphrase
   after derivation, and performs RFB 3.8/VncAuth with the real target over that
   `ownmesh-rfb` channel. The host agent relays VncAuth end-to-end to the loopback-only
   VNC listener and never exposes a direct socket; there is no generic-forwarding path to
   raw VNC. Raw VNC is unreachable by clients. VncAuth is terminated in Rust before any
   stream is handed to the bridge/noVNC; the passphrase and derived credential never cross
   IPC or reach noVNC.
3. On `SecurityResult == 0`, Rust starts an ephemeral loopback-only **WebSocket** RFB
   bridge bound to `127.0.0.1:<ephemeral port>` and requires a random single-use 256-bit
   token (30 s redemption window; accepted by the packaged patched noVNC as a URL query
   parameter; compared in constant time, invalidated on use, never logged and redacted
   from diagnostics/errors).
   The bridge validates `Host` (`127.0.0.1:<port>`) and `Origin` against the compiled
   Tauri app-origin allowlist, accepts exactly one client, and closes immediately on
   client disconnect, session end, WebView navigation, policy change, grant/revocation, or
   lease expiry. Rust returns only the bridge URL + token to the WebView; WebView never
   receives the passphrase or derived VNC credential and loads only the pinned
   first-party patched noVNC build (§9.5). noVNC connects with `None` security over
   WebSocket (VncAuth is already terminated in Rust); Rust enforces post-auth RFB
   framing/bounds/encoding/update-cadence policy. The patched noVNC and the mobile native
   decoders use the fixed canonical pixel format and encoding allowlist (G3-05): before
   `SetEncodings` and the first `FramebufferUpdateRequest` the client sends
   `SetPixelFormat` (type 0, 20 bytes, zero padding) with 32 bits-per-pixel, depth 24,
   little-endian (big-endian flag 0), true-colour 1, red/green/blue max 255, shifts
   16/8/0, alpha ignored/zero, and decodes RGB accordingly (no red/blue swap); any other
   format is rejected/closed. `SetEncodings` offers only Raw (0), CopyRect (1), Hextile
   (5), Tight (7) with filter types 0–4 only, DesktopSize (-223), ExtendedDesktopSize
   (-308), Fence (-312), and the text/clipboard extension only when clipboard is granted
   for the session; Continuous Updates (-313), Tight JPEG/PNG subencodings,
   QualityLevel/CompressLevel, ZRLE/TRLE, and unknown encodings are never offered. The
   patch changes what the pinned upstream emits/offers at the wire boundary (replacing
   upstream's RGB shifts 0/8/16 and removing forbidden encodings) and never sends
   `EnableContinuousUpdates`.
   The host-agent RFB guard stays strict for every client: `SetPixelFormat` is allowed
   for view and control only as the exact 20-byte canonical message (zero padding, shifts
   16/8/0); `SetEncodings` offers must be the allowlisted form above;
   `FramebufferUpdateRequest`, `Fence`, and gated
   `KeyEvent`/`PointerEvent`/`ClientCutText` are allowlisted; `EnableContinuousUpdates`
   and unsupported/malformed messages, pixel formats, or encoding offers are rejected/
   closed with audit; the guard independently enforces view/control/clipboard against the
   authenticated principal and signed policy.
4. Input ownership is controlled by Rust capture/focus hooks plus the WebView ownership
   state machine; the packaged patched noVNC sends RFB pointer/key events through the
   loopback WebSocket, where Rust coalesces pointer moves per frame, never drops/coalesces
   key events, and rejects input on view-only sessions. Focus loss/minimize/hidden
   releases capture and sends key/button releases.
5. Clipboard (control + granted): explicit copy/paste actions only; Rust reads/writes the
   local clipboard through the platform adapter; RFB text-extension framing validated in
   Rust; the patched noVNC offers the text extension only when clipboard is granted and
   the host-agent guard accepts `ClientCutText`/`ServerCutText` only when
   `remote=control && clipboard=true`; ≤64 KiB UTF-8; no background clipboard access.
6. **Cadence (G1-23, G3-05):** 1.x never negotiates, requests, or enables RFB Continuous
   Updates: the patched noVNC never sends `EnableContinuousUpdates` and ignores/never
   enables it even if the server advertises (-313); Rust parses server messages for
   safety only. Smooth/Balanced/Low bandwidth pace incremental
   `FramebufferUpdateRequest`s at 60/30/15 requests per second; achieved FPS may be lower
   and the HUD labels requested cadence separately from achieved FPS. The path is
   lossless-only (allowed encodings only); there is no resolution/compression quality
   control, and the fixed canonical `SetPixelFormat` is a protocol baseline rather than a
   user quality setting.
7. On a **relevant** change (grant/target/key content, revocation, certificate
   replacement, host-policy change, or authorization-lease expiry), Rust re-verifies and
   ends the session immediately: closes the WebSocket bridge/noVNC connection, closes the
   SSH channel, zeros state, and emits a typed stop reason; WebView shows "Permissions
   changed — session ended" and returns to device detail. An unrelated per-subject
   inventory refresh with identical relevant content does not interrupt the session.
8. Reconnect: only for unexpected transport drop while foreground with a stored credential;
   Rust re-verifies inventory and opens a new host-agent channel + lease, then WebView
   requires explicit "Continue control". Auth rejection returns a typed reason; UI keeps
   the native/trusted prompt in-flow.

File transfer data flow:

- **Transport and subsystems:** Rust (`mesh-core::transfer`) or the shared Go engine opens
  channels on the in-process SSH connection to the host-agent `:22380` (or multiplexes
  channels), verifying grant (`files=read|write`), target certificate revision, host key,
  and channel ownership/lease. Transfers use the host agent's allowlisted
  `ownmesh-transfer` subsystem (binary/framed RPC: `begin`, `resume`, `write`, `commit`,
  `abort`, `status`). Path-confined `sftp` is used only for browse/list/stat/read of
  regular files, and fixed `file-op` for mkdir, no-replace rename/move, single-file copy,
  and trash/restore per 03 §7.1; raw SFTP and fixed `file-op` reject hidden/temp/internal
  names and cannot read, rename, or delete another transfer's temp/trash metadata.
  Clients never send `.ownmesh-part-*` or `.ownmesh-trash*` paths. There is no shell,
  arbitrary exec, or `direct-tcpip`.
- **Upload protocol:** `begin(principal, dest_rel_dir, dest_name, size, source_mtime_ns,
  chunk_size)` binds to the authenticated SSH principal, current files grant, target
  root, destination (exists/no-overwrite), and source metadata. The host allocates an
  opaque 128-bit `transfer_id` and random temp basename `.ownmesh-part-<uuid>` in the
  destination directory (0600/exclusive) and returns `transfer_id` plus server limits.
  The host persists a minimal transfer record (transfer_id, principal/device id, account,
  target root hash, destination path protected/hashed as appropriate, temp basename,
  source size/mtime, expiry, state) in the host agent's protected state; records
  expire/cleanup by policy. `resume(transfer_id/binding capability, source metadata)` is
  accepted only from the same authenticated principal/device binding and same destination/
  root and returns the server-observed committed byte count and prefix-digest capability;
  other principals or temp ids fail closed without oracle. `write(transfer_id, offset,
  bytes)` streams bounded chunks; `commit` closes, flushes/fsyncs, reads back and verifies
  SHA-256 host-side, and atomically no-replace renames to the user-visible destination;
  `abort` removes the temp; `status` returns progress/prefix digest. Host verification
  readback bandwidth is recorded (client rate limit still paces payload only).
- **Download protocol:** the remote side reads only regular files via SFTP/file-op; the
  client writes a client-local temp in the user-selected root (or platform cache) with
  an encrypted locator registry, verifies local readback SHA-256 and remote size/mtime,
  then publishes atomically (desktop no-replace rename; mobile verified copy to the
  selected document). No host temp path is supplied by clients.
- **Queue:** per workspace, at most one active upload and one active download concurrently
  (total active ≤ 2), further files in a bounded FIFO queue (depth 32); 64 KiB chunks
  (256 KiB max where supported), token-bucket rate limit presets (Unlimited, 256 KiB/s,
  1 MiB/s, 4 MiB/s, 10 MiB/s) pacing payload streaming only. Verification readback/hash
  runs at native speed and is not throttled; upload readback uses extra wire bandwidth
  and is reported in diagnostics (R2-10). Pause acts between chunks and retains the host
  transfer session; cancel issues host `abort(transfer_id)` (host removes its temp);
  progress events ≤ 8/s (125 ms) with bytes/speed/ETA computed in Rust/Go.
- **Local roots and journal (G1-17, G2-11):** native folder pickers register an opaque
  `local_root_id` in the app-data local root registry (folder path keyed by root id;
  remote roots use `remote_root_id`). The single journal schema in
  `contracts/protocol/transfer-journal.schema.json` under app data
  `transfers-v1/<journal_id>.json` stores `local_root_id`, encrypted local/remote
  relative locators, `binding_hash`, `source_mtime_ns`, `source_size`, `chunk_ranges`,
  `prefix_sha256`, encrypted host `transfer_id`/resume capability for uploads, and state
  per 03 §7.3. Paths and host transfer ids are encrypted with an app-local AEAD key held
  in the OS vault; no plaintext paths, filenames, or host temp basenames are stored in
  journal metadata, logs, or diagnostics. The host-owned temp basename never leaves host
  state.
- **Resume, expiry, and re-select:** on restart/resume Rust resolves the root registry,
  decrypts locators, and verifies `binding_hash`, size/mtime, and `prefix_sha256`. For
  uploads it calls host `status`/`resume` with the encrypted `transfer_id` under the same
  authenticated principal/device binding and destination/root; if the host transfer
  record expired or is missing, if the server-observed prefix/size/mtime does not match,
  or if the host fails closed on principal/binding mismatch, the item cannot resume and
  restarts from zero with a generic "Transfer session expired — Restart" notice (never
  revealing another transfer or temp path). If a local root or permission grant is
  missing/expired, the journal state becomes `needs_reselect` first and the UI prompts the
  user to re-select the folder/file; resume proceeds only when the recomputed binding
  hash and prefix digest match, otherwise it restarts from zero with a notice. Journal
  metadata alone never reveals encrypted paths before the user selects the root.
  Download resume verifies the local encrypted staging locator, prefix hash, and remote
  size/mtime before continuing; mismatch restarts from zero.
- **Bounded orphan cleanup:** host transfer records/temp files expire and are cleaned by
  host policy; client startup cleanup scans only locally referenced staging locators from
  journals (never arbitrary recursive scans, never host temp paths), and if a locator is
  unavailable the journal/orphan is marked for later cleanup and shown to the user (no
  silent deletion of user data outside the engine staging namespace).
- **Tests:** real upload/readback/resume/commit/abort; malicious peer cannot address
  another principal's `transfer_id`/temp via `ownmesh-transfer`, raw SFTP, or `file-op`;
  expiry/cleanup; client crash/resume; conflict at commit leaves the destination intact.
  Android/HarmonyOS implement the same state machine and `ownmesh-transfer` client via
  the shared Go engine (borrow-and-duplicate fd ABI per G1-18) with their own persistent
  root registries (SAF tree URIs / document picker grants) and the same `needs_reselect`
  UX.

### 9.4 Security hardening and reliability

File browsing has its own SSH connection and requires a current signed inventory with `files=read` or `files=write`. The desktop only opens SFTP for browsing. A `remote_root_id` is scoped to that session and cannot select local roots. The client checks the target and permission before and after each listing and discards results on withdrawal, expiry, logout or reset. A listing is limited to 4,096 entries and 12 seconds. Paths use the host agent's portable relative-name rules.

Local folder registration starts in the native directory picker. Its one-use `selection_id` expires after 120 seconds and binds either a new root or a specific existing `root_id` for reselection. The renderer submits the receipt to obtain the persistent opaque local root identifier. No renderer-supplied absolute path authorizes access.


- Tauri capabilities are empty/least-privilege; no shell, HTTP, FS, dialog plugins exposed to
  WebView beyond explicit commands. The production CSP allows only self, data/blob images,
  IPC, and the loopback WebSocket RFB bridge. CSP:
  `connect-src 'self' ipc: http://ipc.localhost ws://127.0.0.1:*` (no other network
  origins, no wildcard host); `script-src 'self'`; `style-src` per §6. Navigation
  allowlist prevents WebView from
  navigating away; `on_navigation` denies external URLs; external links open in the system
  browser only via explicit command.
- **Loopback WebSocket bridge hardening (G1-16):** bind only `127.0.0.1` on an ephemeral
  port; require the single-use 256-bit token within 30 s (URL query accepted by the
  packaged patched noVNC),
  consume it atomically, compare in constant time, and redact it from logs, crash reports,
  and copy-diagnostics output; validate `Host` (`127.0.0.1:<port>`) and `Origin` against
  the exact compiled Tauri app-origin allowlist with no wildcard/CORS relaxation; accept a
  single client; close immediately on disconnect, navigation, policy change, revocation,
  authorization-lease expiry, or session end. **G3-05 integration tests** run the
  **actual packaged patched noVNC** through the Rust loopback WebSocket bridge and the
  real host-agent guard against real TightVNC and TigerVNC servers, in **release Tauri
  WebViews on Windows and Linux with the production CSP**: assert the exact
  `SetPixelFormat` bytes (20-byte message, zero padding; 32 bpp, depth 24, little-endian,
  true-colour 1, maxima 255, shifts 16/8/0), the exact `SetEncodings` list
  (Raw/CopyRect/Hextile/Tight filters 0–4, DesktopSize -223, ExtendedDesktopSize -308,
  Fence -312, text extension only when clipboard is granted), absence of any Continuous
  Updates offer (-313) and of `EnableContinuousUpdates`, a colored first frame with
  correct red/green/blue values, request pacing under Smooth/Balanced/Low (60/30/15), and
  clipboard gating in both directions. They also assert that wrong-origin and
  wrong-token handshakes are rejected, a second client is refused, non-canonical
  `SetPixelFormat` and hostile/unsupported messages close the session, navigation away
  closes the bridge, a policy change closes an active session, and neither the token nor
  VNC credentials appear in IPC read-backs, logs, or diagnostics. The pinned-upstream
  fetch + deterministic patch-apply/build check runs in CI and fails on checksum/patch
  drift (§9.5).
- **No credentials over IPC:** passwords/passphrases, TOTP secrets, derived VNC
  credentials, cookies, CSRF tokens, subscription tokens, and private keys are never
  returned to the WebView. The only bridge capability crossing IPC is the ephemeral
  loopback URL + single-use bridge token (not valid for any remote service); the native
  password prompt and Rust vault/derivation/VncAuth path are mandatory (ADR-0009).
- Single-instance plugin; second launch focuses the window. Logging via `tracing` to
  platform app-data log files (size-rotated, redaction layer); crash/panic hooks log a
  sanitized report; the redaction layer strips credentials, auth headers, cookies/CSRF,
  bridge URL query tokens, clipboard text, file names/paths, and local root paths from
  logs, errors, and diagnostics. Replace `Mutex::lock().unwrap()` in command paths with
  poison-tolerant error handling.
- Error taxonomy typed (e.g., `TRUST_ANCHOR_MISMATCH`, `INVENTORY_EXPIRED`, `GRANT_DENIED`,
  `TRUST_ROLLBACK`, `TRUST_KEY_UNKNOWN`, `TRUST_EQUIVOCATION`, `CERT_REVISION_STALE`,
  `HOST_KEY_MISMATCH`, `AUTH_REJECTED`, `SESSION_INVALID`, `STEP_UP_FAILED`,
  `FRESH_LOGIN_REQUIRED`, `BUNDLE_CONSUMED`, `BUNDLE_INVALID`, `DEVICE_STATE_INVALID`,
  `VERIFIER_UPGRADE_FAILED`, `TRANSPORT_LOST`, `TRANSFER_EXPIRED`,
  `TRANSFER_FORBIDDEN`, `JOURNAL_RESELECT_REQUIRED`, `PATH_REJECTED`, `RATE_LIMITED`,
  `RESTORE_QUARANTINE`, `MAINTENANCE_IN_PROGRESS`) mapped to localized UI copy in the
  WebView; `details` never
  contain secrets, internal temp/trash paths, or another transfer's identifiers.
- **Restore/trust fail-closed:** if verified inventory presents unknown authority keys
  introduced without an authenticated catch-up payload from a pre-existing eligible
  signer, a reverse/unauthorized key status transition, equivocation, a lower
  `revision`/`sequence` than persisted, or the control plane reports a
  quarantine/bootstrap state, Rust stops
  accepting documents, clears the verified snapshot, ends active sessions, preserves local
  state for diagnostics, and shows "Server trust changed or instance was restored — import
  a new bundle". It never adopts new keys on trust-on-first-use, never derives trust from
  witness signatures, never resurrects tombstoned keys, never resets high-water marks,
  and never resumes from unsigned data; recovery is operator reconciliation then
  re-enrollment/re-bootstrap. Routine rotation within the supported overlap/catch-up
  window is transparent and never shows this state; offline past the support window
  requires a new bundle.
- Release build profile: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`,
  `strip = "symbols"`; startup/RSS measurements and gates are owned by
  `11-performance-engineering.md`; no telemetry.
- Updater: official builds use signed update manifests verified against product release keys;
  unsigned/community builds show an explicit "Unsigned build — updates are manual" state and
  never silently self-update. Tray status is event-driven where the platform exposes events,
  otherwise ≥ 30 s polling; tray menu (Open, Network status, Quit) is minimal.
- Password reset (remote desktop) uses the control-plane password-ticket flow with a
  distinct key, native confirmation dialogs, the host-agent fixed `rotate-password` exec
  request, and only when the target supports it. The authorize response is the unified
  ticket envelope `{ticket:{payload:{v:1, source_id, target_id, challenge, expires,
  issued_at}, signatures:[{kid,signature},...]}, expires_at}` signed over
  `OwnMesh desktop password v1\n || RFC8785(payload_object)` by the active and, during
  overlap, **every** retiring password-ticket key (MUST; payload object has no `kid`; kid
  lives in envelope signatures). The host verifies with the same acceptance rule as host
  policy — at least one valid signature under a persisted, pre-existing pinned
  password-ticket key; unknown/unpinned witness signatures ignored; malformed/duplicate-
  kid/unknown-field/invalid-key-object envelopes and payload/pin mismatches fail closed —
  and checks the immutable `target_id`/`source_id`, expiry, single use, and an active
  control grant
  before rotating the VNC credential. It never returns the VNC password over IPC and never
  changes OS account passwords.

### 9.5 Pinned noVNC patch, licensing, and build (G3-05)

- **Pinned upstream:** `contracts/version.json` pins the exact upstream noVNC release
  (currently v1.7.0) and source integrity hash. First-party files live under
  `apps/desktop/third_party/novnc/`: `UPSTREAM_VERSION`, the upstream MPL-2.0
  `LICENSE`/`NOTICE` and modification notices, the narrow patch file(s), a deterministic
  build script, and the generated patched bundle consumed by the desktop remote feature.
  Patched source is available in the repository and release source bundle. The packaged
  desktop app MUST use only this patched build; unmodified upstream noVNC is never
  imported, bundled, or released. CI checks the pinned tag/source hash, applies and
  compares the patch deterministically, builds from scratch, and fails if the packaged
  remote chunk references any other noVNC source.
- **Patch scope (minimal, no unrelated fork):**
  1. `SetPixelFormat` emits the exact canonical format: type 0, 20 bytes, zero padding,
     32 bpp, depth 24, little-endian (big-endian flag 0), true-colour 1, maxima 255, red
     shift 16, green 8, blue 0, alpha ignored/zero, with decode/color-conversion adjusted
     to interpret red at shift 16 and blue at shift 0 (RGB-correct against a test pattern
     and real TightVNC/TigerVNC servers; never upstream's shifts 0/8/16).
  2. `SetEncodings` offers only Raw (0), CopyRect (1), Hextile (5), Tight (7) with Tight
     filter types 0–4 only, DesktopSize (-223), ExtendedDesktopSize (-308), Fence (-312),
     and the text/clipboard extension only when clipboard is granted for the session. It
     MUST NOT offer Continuous Updates (-313), Tight JPEG/PNG subencodings,
     QualityLevel/CompressLevel, ZRLE/TRLE, or unknown encodings; unsupported server
     offers are ignored/closed per protocol.
  3. Never sends `EnableContinuousUpdates` and never requests or enables Continuous
     Updates even when the server advertises it; updates use incremental
     `FramebufferUpdateRequest` pacing at 60/30/15 for Smooth/Balanced/Low (achieved FPS
     reported separately and not guaranteed).
  4. Leaves VncAuth entirely to Rust: the Rust core terminates VncAuth before the
     authenticated stream reaches the bridge/noVNC; no credentials or auth messages
     cross IPC or reach noVNC, and noVNC connects with `None` security.
- **Licensing and release:** MPL-2.0 notices, the upstream source reference/offer, and
  the OwnMesh patch file are shipped with the desktop package and release source bundle
  and listed in `THIRD_PARTY_NOTICES.md` (`13-open-source-governance.md`); file-level
  modification notices are preserved. Updating the pinned version requires rebasing the
  narrow patch, rerunning the deterministic patch check, and re-running the real-server
  WebView tests in §9.4.
- **Tests:** the actual packaged patched noVNC (built from the pinned tag + patch) is run
  through the Rust loopback bridge and real host-agent guard against real TightVNC and
  TigerVNC servers: exact `SetPixelFormat` bytes (shifts 16/8/0), exact `SetEncodings`
  list, no Continuous Updates offer/`EnableContinuousUpdates`, correct red/green/blue
  first frame, request pacing under each quality preset, clipboard gating, plus release
  WebView runs on Windows/Linux with the production CSP. Mobile native decoders compile
  the same allowed encodings/format and cross-language tests consume the shared RFB
  vectors (`12-quality-testing-release.md`).

## 10. Managed-host services

### 10.1 Shared host agent (`services/host-agent`)

- The former Windows and Linux host implementations are replaced by one Go
  codebase with platform adapters. It runs an **in-process SSH server** (`x/crypto/ssh`)
  on the host's Headscale-assigned overlay address `:22380` only (mesh firewall/ACL allows
  overlay clients only); publickey authentication only, accepting the P-256 device keys
  issued by desktop/mobile clients. No separate SSH daemon, key-file authorization store,
  or forced-command gate is installed or managed.
- **Allowlisted channels only:** SFTP session subsystem `sftp` (path-confined to the
  target root with os.Root-style confinement, browse/list/stat/read of regular files
  only, no overwrite, ADS/reparse/hidden/reserved-name rejection including
  hidden/temp/internal names, quotas/limits); the host-owned `ownmesh-transfer` subsystem
  (binary/framed RPC: `begin`, `resume`, `write`, `commit`, `abort`, `status`; host
  allocates opaque 128-bit `transfer_id` and random `.ownmesh-part-<uuid>` basename in
  the destination directory, persists a minimal principal/root/destination/source/expiry
  record, accepts resume only from the same authenticated principal/device binding and
  root, returns server-observed committed bytes/prefix digest, verifies SHA-256 by
  host-side readback and commits via atomic no-replace rename, and removes temp on
  abort/expiry); RFB relay subsystem `ownmesh-rfb`; and fixed `file-op`, clipboard, and
  password-rotation exec requests (mkdir, no-replace rename/move, single-file copy,
  trash/restore under host-managed hidden trash). Raw SFTP and fixed `file-op` reject
  hidden/temp/internal names and cannot read, rename, or delete another transfer's temp
  or trash metadata; clients never send temp paths. Generic `direct-tcpip`, `shell`,
  arbitrary exec, agent/X11 forwarding, and remote/Unix forwarding are not implemented
  and are rejected. Connection limits (8), handshake timeout 10 s, idle 3 min, and
  lifetime 8 h apply, all bounded by the authorization lease below.
- **Channel ownership and raw VNC isolation:** every channel/exec request is owned by the
  authenticated SSH principal and tracked by the agent. Raw VNC (UltraVNC on Windows,
  X0tigervnc on Linux) stays loopback-only at `127.0.0.1:5900` (Unix socket or loopback
  TCP restricted to the host-agent's service UID/group), and the host firewall blocks
  5900 from overlay/LAN. No client can reach raw VNC; raw VNC has no client-reachable
  network listener.
- **RFB policy guard:** `ownmesh-rfb` is terminated inside the host agent. VncAuth is
  forwarded end-to-end to the local VNC server (desktop Rust still terminates/verifies
  VncAuth as the client); after authentication the agent parses RFB 3.8 client messages
  and enforces the current signed policy for that principal. It explicitly permits and
  validates `SetPixelFormat` (type 0) for view and control: exact length 20, zero
  padding, and only the client-contract fixed 32-bpp true-colour format (32
  bits-per-pixel, depth 24, big-endian flag 0, true-colour 1, red/green/blue max 255,
  shifts 16/8/0, alpha ignored/zero); any other pixel format is rejected/closed. It stays
  strict for every client (desktop patched noVNC and mobile native decoders) and
  validates `SetEncodings` offers against the allowlist: Raw (0), CopyRect (1), Hextile
  (5), Tight (7) with filter types 0–4 only, DesktopSize (-223), ExtendedDesktopSize
  (-308), Fence (-312), and the text/clipboard extension only when clipboard is granted
  for the session; Continuous Updates (-313), Tight JPEG/PNG subencodings,
  QualityLevel/CompressLevel, ZRLE/TRLE, and unknown encoding offers reject/close the
  relay with audit. Its allowlist also covers `FramebufferUpdateRequest`, `Fence`, and
  gated `KeyEvent`/`PointerEvent`/`ClientCutText`; `EnableContinuousUpdates` and
  unsupported or malformed messages are rejected/closed. View-only grants reject and close on any `KeyEvent`,
  `PointerEvent`, or `ClientCutText`; control grants allow input;
  `ClientCutText`/`ServerCutText` are enabled only when `remote=control &&
  clipboard=true`; malformed/unsupported messages close the relay with a
  policy-violation audit. RFB relay policy, channel ownership, and session lifecycle are
  bound to the verified policy lease.
- **Policy lease, verification, and key rotation (G3-03):** the agent polls
  `GET https://internal.<domain>/internal/v1/host-policy?nonce=` every 15 s (max 30 s)
  under Target auth (source overlay address maps to an active `targets` row; no session
  cookie and no per-target token). Requests carry a fresh 32-lowercase-hex nonce; the
  response is the unified JSON object envelope `{payload:<object>,
  signatures:[{kid,signature},...]}` where the payload is the canonical object of `02`
  §7.5/`04` §3.3 (no `kid` field inside payload; kid lives in envelope signatures) and
  each signature covers `OwnMesh host policy v1\n || RFC8785(payload_object)`. The server
  issuance invariant is that the active host-policy key MUST sign every response, and
  during overlap the active key and **every** retiring key MUST sign (dual/multi-sign);
  host-policy key objects carry no signer-status field, and the host never tries to
  classify active vs. previous locally. One host acceptance rule: the agent verifies at
  least one valid signature under a key in its **persisted, pre-existing pinned**
  host-policy key set (pinned key binding, current/not retired at verification time);
  witness signatures from unknown/unpinned kids are ignored (neither accepted nor treated
  as malformed); malformed signature encoding, duplicate kids, unknown envelope/payload
  fields, invalid key objects, a signature under a pinned kid that does not verify, an
  unknown kid with a known but non-verifying signature, or payload/pin mismatches fail
  closed. From the verified payload it extracts the signed
  `host_policy_keys`/`password_ticket_keys` announcement arrays (canonical key objects
  without signer-status) and persists updated pins atomically **before** applying new
  authorization. `policy_revision` covers grants only; key-set changes do not bump it.
  **Durable host key pins (G3-03):** persisted in protected host state at Linux
  `/var/lib/ownmesh/host-agent/policy-keys.json` (owner root/service UID, `0600`,
  directory `0700`) or Windows `%ProgramData%\OwnMesh\host-agent\policy-keys.json` (ACL
  restricted to the host-agent service identity/SYSTEM and administrators only).
  Contents: schema version, immutable pinned host-policy and password-ticket key bindings
  (`kid`, `purpose`, `public_key`, `not_before`, `not_after`), status/retirement/tombstone
  records (removed/retired kids retained as tombstones), and last verified
  `policy_revision` (display only). The file is local state protected by OS ACLs, not
  secret key material; writes use temp + fsync + atomic rename + directory fsync. Install
  config supplies initial pins only when no persisted state exists; at startup the agent
  loads persisted state (a missing file on first boot uses initial pins; corruption fails
  closed and requires re-enrollment), and once persisted state exists a restart never
  falls back to stale installation pins. Persisted pins survive agent upgrades; host-key
  fingerprint/target pinning is separate and unchanged. Grants, peer lists, and lease
  deadlines remain memory-only; after every restart the agent fetches a fresh
  nonce-bearing host-policy response using persisted pins and denies all SSH until a
  fresh lease verifies (no stale grant reuse). The backup helper treats host pin state as
  node-local config (not required for server backup; re-enrollment is possible if lost).
  **Monotonic authorization lease (G2-04, G3-07):** each fetch records
  `fetch_start = monotonic_elapsed_clock()` on a suspend-inclusive monotonic clock
  (Linux `CLOCK_BOOTTIME`; Windows `GetTickCount64`, which includes sleep/hibernation; a
  platform API that excludes sleep is insufficient and MUST use the resume-close /
  refresh-before-I/O fallback) before sending the request, verifies
  `0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s` and
  nonce match, and sets the **lease deadline = fetch_start + (expires_at - issued_at)**
  (the signed duration). It never uses `now_at_receipt + full TTL` and never derives the
  deadline from wall-clock `expires_at`; local clock skew or a delayed response cannot
  extend the authorization (maximum ≤300 s, default 120 s after fetch start). A refresh
  starts a new deadline only after a fresh nonce-bearing request succeeds. Wall-clock
  steps are ignored for lease lifetime; on clock-step detection, resume from suspend, or
  failed refresh the agent immediately evaluates the monotonic deadline, and if expired
  closes all OwnMesh SSH channels/relays before further I/O. Platforms without a
  suspend-inclusive monotonic clock close all channels on resume and require a successful
  refresh before accepting I/O (including a platform clock that excludes sleep). Every
  verified response renews the lease without
  rewriting state or pretending grants changed. If fetching/verification fails, the last
  valid lease remains authoritative only until its monotonic deadline; at expiry all
  OwnMesh SSH sessions, channels, and relays close and new authentications are denied
  (fail closed). A `policy_revision` change triggers immediate channel-grant checks
  (removed/downgraded grants close affected channels within 30 s); lease renewal alone
  does not. A disabled/revoked target receives a signed empty-grant policy while Target
  auth remains possible during a bounded drain window, otherwise the lease simply
  expires. Tests cover old-only hosts returning during overlap and learning new keys; a
  complete process/OS restart after the old signer stops with persisted pins, a fresh
  lease, no new bundle, and no stale grants; a missing state file with stale install pins
  failing closed; corrupt state failing closed; unknown witness signatures ignored;
  malformed/duplicate-kid rejection; a payload pinned to the old key after retirement
  rejected; Windows and Linux path/ACL/atomic-write tests; real suspend-past-expiry with
  an open channel using `GetTickCount64` semantics; and resume-close/refresh fallback for
  clocks that exclude sleep.
- **Password tickets and config (G3-03):** password-ticket verification uses the same
  acceptance rule as host policy. It checks the unified
  ticket envelope `{ticket:{payload:{v:1, source_id, target_id, challenge, expires,
  issued_at}, signatures:[{kid,signature},...]}, expires_at}` (payload object has no
  `kid`; signature over `OwnMesh desktop password v1\n || RFC8785(payload_object)` by the
  active and, during overlap, **every** retiring password-ticket key MUST sign), requires
  at least one valid signature under a persisted, pre-existing pinned password-ticket
  key; unknown/unpinned witness signatures are ignored; malformed signature encoding,
  duplicate kids, unknown fields, invalid key objects, a signature under a pinned kid
  that does not verify, an unknown kid with a known but non-verifying signature, or
  payload/pin mismatches fail closed. It checks the immutable `target_id`
  against the registered
  target, `source_id` in the signed peer set, distinct password-ticket key, expiry (45 s
  default, 120 s max), single use, and an active control grant before rotating the VNC
  credential (03 §7.1, 04 §3.3/§5.7). The configuration generated by `meshctl`/installer
  supplies device/target id, overlay bind address, shared folder, VNC port, control
  internal URL, and initial pinned host-policy/password-ticket key objects (used only
  when no persisted `policy-keys.json` exists); no personal defaults. No
  shell, arbitrary path, arbitrary forwarding, or plaintext credential is accepted.

### 10.2 Platform adapters and host enrollment

- **Windows adapter:** `services/host-agent` runs as a Windows service; the password-host
  helper runs as SYSTEM over a named pipe with ACLs and loopback-only UltraVNC listens on
  `127.0.0.1:5900`. Persistent host policy/ticket pins live at
  `%ProgramData%\OwnMesh\host-agent\policy-keys.json` with an ACL restricted to the
  host-agent service identity/SYSTEM and administrators only, written temp + fsync +
  atomic rename (directory fsync where supported), loaded at service startup before any
  policy fetch/SSH authorization, and fail-closed on corruption; upgrades preserve the
  file while uninstall removes it (host pin state is node-local config, not part of
  server backups).
  Parameterized UltraVNC install/management scripts verify the pinned
  upstream hash/signature, keep `.mesh-backup`-style backups, and document rollback.
- **Linux adapter:** the same host agent runs as a user/system systemd service with
  X0tigervnc as a user service on loopback `127.0.0.1:5900`; persistent host
  policy/ticket pins live at `/var/lib/ownmesh/host-agent/policy-keys.json` (owner
  root/service UID, `0600`, directory `0700`), written temp + fsync + atomic rename +
  directory fsync, loaded at startup before any policy fetch/SSH authorization,
  fail-closed on corruption, and preserved across upgrades. Clipboard helpers run in the
  graphical user session under `systemd-run --user` with fixed commands/paths from
  config, never arbitrary renderer input. Installer scripts are parameterized (Ubuntu
  target, configuration env overlay); Wayland is explicitly unsupported for remote
  desktop in 1.x and X11 seat handling is documented. Neither OS installs or manages a
  separate SSH daemon or key-file authorization block.
- **Dual-role host enrollment:** `enroll-target`/`rotate-host-key` are allowed for active
  devices with `kind ∈ {client,target}` (a desktop may be source and managed host); the
  console collects the host platform/transport and the SSH host-key fingerprint verified
  out of band, requires Fresh (step-up), pins the fingerprint, and returns the signed
  target certificate with monotonic `revision` and `certificate_id` (32 hex). Rotation
  issues a higher certificate revision and closes affected sessions within the lease
  bound; the host agent never asks the console for its SSH private key or VNC password.

### 10.3 Packaging and release

- Windows: NSIS installer + portable ZIP built from unsigned CI output, offline-signed
  (Authenticode if available, labeled unsigned otherwise); fixed product name "OwnMesh",
  identifier from build config; start menu/tray; uninstall preserves user data unless chosen.
- Linux: `.deb` per architecture + user-level installer (`install-user.sh`) using signed
  manifest, atomic version symlink, rollback, desktop entry; no personal hashes/paths;
  systemd user services for host agent/VNC where selected.
- Build scripts read toolchain paths from env/config with documented defaults; no
  machine-specific absolute toolchain paths are committed; lockfiles are committed;
  versions are synced via `tools/sync_version`.
- Desktop builds package only the pinned first-party-patched noVNC build with MPL-2.0
  notices, source/patch/build script in the release source bundle, and the
  `THIRD_PARTY_NOTICES.md` entry (§9.5); unmodified upstream noVNC is never shipped.

## 11. Migration mapping and acceptance

| Legacy area | Target |
|---|---|
| `dashboard/web/src` single App state, global CSS, static Tauri import | Routed/layered app, Query + live store, CSS Modules + tokens, platform adapter, i18n |
| `desktop/src/*.rs` monolith (ssh/rfb/files/vault/input) with compiled peers | Workspace crates (`mesh-core`, `mesh-ssh`, `mesh-platform`, `ownmesh-desktop`), runtime trust, hardened commands |
| Legacy external SSH adapter with manual host-key pinning and key files | In-process `russh` + `Signer` trait over OS vault/CNG P-256; host key from signed target certificate; allowlisted host-agent channels on `:22380` |
| Legacy Windows host service with fixed user/paths/domain | `services/host-agent` Windows adapter: in-process SSH, `ownmesh-rfb` guard, policy lease, loopback VNC |
| Legacy Linux host scripts/gate with a separate SSH daemon | `services/host-agent` Linux adapter: allowlisted channels, policy lease, units; no key-file authorization block |
| Legacy generic forwarding to raw VNC | `ownmesh-rfb` subsystem terminated by host-agent policy guard; raw VNC loopback-only |
| Legacy VNC credential derived in JS and returned over IPC | Rust-owned prompt/derivation/VncAuth, loopback WebSocket bridge with single-use token, pinned narrow-patched noVNC with canonical format/encodings and request pacing (ADR-0009, §9.5) |
| Legacy client-created SFTP temp paths / journal hashes without locators | Host `ownmesh-transfer` subsystem (host-allocated `transfer_id`/temp, readback+commit), encrypted journal locators, local root registry, `needs_reselect`, bounded cleanup |
| Legacy global-sequence inventory / ordered random target serial / unsigned signer list | Per-subject signed envelope (`revision`/`sequence`/`content_digest`), status-bearing authority keys + witness-signature rejection + authenticated catch-up/forward-only transitions, target-cert `revision` + `certificate_id` |
| Legacy direct profile blob / fixed egress endpoint assumptions | Phase-specific join→final validation, `egress_available:false` pending state with later `subscription_rev` refresh, adopted IPv4/IPv6 within supported prefixes |

Acceptance: UX scenarios UX-01–UX-15 in `07-ux-and-interaction.md` (including step-up
local-error handling, bundle replay, proxy-only/overlay enable with reauth and invalid-node
Reset enrollment, egress-pending profiles, dual-role enrollment, host-transfer resume/
reselect, and restore quarantine); performance budgets and gates in
`11-performance-engineering.md`; release gates and security tests in
`12-quality-testing-release.md`, `04-security-trust-model.md`, and the release-WebView
bridge tests in §9.4 and patched-noVNC tests in §9.5.
