# 07 · UX Architecture, Flows, and Interaction Rules

Status: Draft for review · Direction: ADR-0008 · Depends on: `05-brand-identity-and-voice.md`, `06-design-system.md`

This document defines how OwnMesh flows work end to end, what the user sees in every state,
and how keyboard, touch, and system navigation behave on Web, desktop, HarmonyOS, and Android.

## 1. Navigation model

### 1.1 Primary structure

OwnMesh has four primary pages on every platform: **Overview (概览)**, **Devices (设备)**,
**Traffic (流量)**, **Security (安全)**.

| Platform | Primary navigation | Secondary destinations |
|---|---|---|
| Web console (expanded) | Top centered capsule navigator, brand left, actions right | Remote desktop/files are **not** available in a browser |
| Desktop app (Windows/Linux) | Same top capsule; window min 840×580 | Device detail → Remote desktop / Files workspaces (full-window pushed surfaces) |
| HarmonyOS / Android | Native bottom tab bar (4 tabs); large title per tab; navigation rail + two-pane at tablet width | Network/VPN screen and onboarding pushed from a header connection pill / first-run flow; device detail sheet; remote/files full-screen pushed surfaces |
| Mobile Web (compact) | Floating bottom capsule, 4 tabs | No remote/files; device detail bottom sheet |

- The **Network/VPN** screen is not a fifth tab. A connection pill in the Overview header
  (and Security header when disconnected) shows `VPN · Connected / Connecting / Offline` and
  opens the Network screen. This keeps four calm top-level destinations while keeping VPN
  state one tap away.
- Desktop-only features are hidden from the Web build at build time (no routes, no code
  chunks); deep links to `/remote/*` or `/files/*` on Web open the NotFound/“Available in
  the desktop app” explanatory state without loading remote code.
- Device detail is a contextual layer: side/floating card on expanded screens, bottom sheet
  on compact screens, inspector on Android/Harmony tablets. It never becomes a fifth page.
- Remote desktop and file workspace are immersive pushed surfaces with their own toolbar and
  explicit Back; they hide primary navigation while active (mobile) or cover the workspace
  area (desktop).

### 1.2 URLs, history, and deep links

| Route | Screen | Notes |
|---|---|---|
| `/` → `/overview` | Overview | Default after sign-in |
| `/devices` | Devices | Optional `?q=` search, `?status=online\|proxy\|offline` |
| `/traffic` | Traffic | Optional `?range=5m\|24h\|7d\|30d&source=all\|hy2\|socks` |
| `/security` | Security | Section anchor `#sessions`, `#trusted`, `#permissions` |
| `/device/:id` | Device detail layer | Opens over the current page; Back closes layer |
| `/remote/:id` / `/files/:id` | Desktop-only workspaces | Web build returns NotAvailable without loading chunks |
| `/login` | Sign-in | Preserves intended deep link after sign-in where safe |
| `/network` (native) | VPN/profile screen | Pushed from connection pill; Back returns to previous tab |

- Web uses history routes; Tauri uses hash routes (`#/devices`) so packaged assets resolve
  from the app protocol; native uses platform navigation stacks, not URLs.
- Back/Forward on Web restores page + query state (filters, range). Opening an overlay
  (device detail, dialog) pushes a history entry on Web so browser Back closes the top
  layer first; Esc/close calls `history.back()` for the same entry to avoid skipping pages.
- After sign-in, only same-origin internal paths are honored as `returnTo`; external URLs
  and login-loop targets are ignored.
- Refreshing a deep link requires a session; unauthenticated users go to `/login` and return
  after success. 404 token pages never reveal whether a device exists.
- App bootstrap locator deep links use only `ownmesh://join/v1?s=<percent-encoded canonical
  portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex fingerprint>` (04 §4.2); the
  query accepts only `s`, `b`, `f` in fixed order with canonical percent-encoding, URL
  ≤512 bytes. Locators, QR codes, bundle JSON, and tokens are never stored in web/page
  history, URLs, clipboard by default, or logs; a locator is never fetched automatically
  and never auto-replaces trust state.

### 1.3 Global shell and shortcuts (expanded Web/Desktop)

- Top bar: brand mark/name (click → Overview), nav capsule, service status pill (opens
  health popover: control, Headscale, egress, traffic collector, database), refresh, theme,
  account menu (email/device name, Trusted devices, Sign out). The command-palette button
  appears only when that 1.x enhancement is enabled (not a 1.0 release gate).
- 1.0 shortcuts: `1–4` switch tabs (ignored in inputs, textareas, contenteditable, or
  during remote capture); `/` focuses Devices search; `?` shortcut sheet; `Esc` closes the
  topmost layer; `R` refreshes current page when no modal is open. The 1.x enhancement
  adds `Ctrl/Cmd+K` command palette; no 1.0 acceptance scenario requires it.
- Destructive shortcuts are never single-key. Command palette lists only actions currently
  allowed with a reason when disabled, and never exposes secret values.

## 2. Identity and onboarding journeys

### 2.1 First-run owner (server + console)

1. Operator runs `meshctl bootstrap` per `10-deployment-and-operations.md`; it prints the
   `admin.<domain>` URL, key fingerprints, and writes the first device bundle JSON file (≤8 KiB, 0600).
2. The first device imports the bundle (2.2), connects, and opens the admin origin.
3. **Sign in:** password field, optional verification-code field when TOTP is required.
   "Trust this device" is available only after a fresh password+TOTP sign-in and explains
   that anyone with access to this browser/device profile can use the device key; a
   trusted-device-only session is never Fresh for sensitive actions (§2.6).
4. Fresh session registers a P-256 device key (WebCrypto non-extractable, IndexedDB);
   subsequent visits offer "Sign in with this device" as the primary action, falling back
   to password when the key is missing/revoked or on a new browser profile.
5. Overview opens with one device online and a single next step: "Add a device" or
   "Enroll a managed host".

### 2.2 Client onboarding (bundle import)

Supported on native clients (desktop, HarmonyOS, Android) and shown as instructions on Web
(Web relies on the host OS overlay and cannot install profiles).

**Delivery formats.** The console presents a compact locator
`ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<bootstrap_id>&f=<full 64-lowercase-hex fingerprint>`
(04 §4.2) via QR/deep link and the full bundle JSON via copy/file export. The locator
contains only `s`, `b`, `f` in fixed order, path `/v1`, canonical percent-encoding, `b`
32 lowercase hex, and `f` the full 64-lowercase-hex `OwnMesh bootstrap v1` fingerprint
over the complete signed bundle including `signature`; it is ASCII ≤512 bytes and never
contains the bundle, subscription token, membership key, or other credential. QR codes
are generated only for `purpose=enroll`, use error-correction level Q or H, and must fit
the locator in a single symbol. Manual fallback is paste or file import of the full
bundle JSON, ≤8 KiB (8192 bytes), with no locator and no fetch. Legacy bundle-embedded
links (`ownmesh://join/v1?b=<base64url...>`) are rejected as `bootstrap_invalid` and
never fetched. Bundles are single-use and short-lived (≤15 min); the subscription token
is never shown outside the console's one-time bundle screen, and locator/QR/bundle data
never enters page history, URLs, clipboard by default, or logs.

1. **Entry and local validation:** scan/open the locator or use the manual paste/file
   fallback. For a locator, validate locally before any network request: scheme `ownmesh`,
   host `join`, path exactly `/v1`, query exactly `s`, `b`, `f` in that order with no
   duplicate/unknown/missing/reordered parameters, ASCII URL ≤512 bytes, canonical
   percent-encoding (decoded once and required to re-encode identically), canonical
   HTTPS `s` (only the existing development `insecure_http` loopback exception), `b`
   exactly 32 lowercase hex, `f` exactly 64 lowercase hex; reject fragments, ports,
   userinfo, extra paths, non-canonical escapes, oversized or legacy locators with
   `bootstrap_invalid` and fetch nothing. For manual fallback, reject pasted/imported input over 8 KiB before parsing
   with `bootstrap_invalid`; manual JSON never fetches.
2. **Locator review and explicit fetch:** show the target portal host (from `s`) and the
   fingerprint summary (first 16 bytes of `f` as 8 groups of 4 uppercase hex; full `f`
   copyable) with "Compare this code with the administration console before fetching."
   Primary **Fetch bundle** ("获取 bundle"); secondary **Cancel**. No request occurs
   before this explicit confirmation and no URL other than `<s>/api/v1/bootstrap/<b>` is
   contacted. On an already-enrolled device the review and final confirmation include the
   destructive re-bootstrap warning and require the current app unlock/PIN; old trust is
   kept until the new state is fully stored. After confirmation, fetch only
   `GET <s>/api/v1/bootstrap/<b>` over the protected physical-network socket (never the
   candidate/current tunnel), with redirects and proxies disabled, TLS verified with the
   system trust store (or, on re-bootstrap of the already-trusted instance, its
   pre-existing pinned CA), and no cookie, Authorization header, token, or request body;
   reject non-200, redirects, `429`, invalid content type, and bodies >8 KiB. The lookup
   is non-consuming and returns the same issued signed bytes/fingerprint on every retry
   until the bundle reaches a terminal state. A uniform 404 shows one neutral message,
   "Bundle unavailable — it may have expired, been used, or been replaced. Ask the
   operator for a new bundle.", never distinguishing expired/consumed/superseded/revoked/
   disabled or any device state; network/TLS/redirect/404/429/invalid-response/oversize
   failures use `bootstrap_fetch_failed` and store no trust. Retry after a transient
   failure is an explicit action that re-runs the confirmed fetch (never an automatic
   retry loop); after a uniform 404 the primary action is Back / ask the operator for a
   new bundle.
3. **Bundle validation and confirmation screen:** after fetch or manual paste/file, apply
   the validation order: strict JSON/schema/unknown fields and ≤8 KiB cap → `v=1` →
   locator binding (`bundle.portal_origin == s`, `bundle.bootstrap_id == b`, recomputed
   full fingerprint over the complete signed bundle including `signature` == `f`; manual
   fallback computes the full fingerprint without locator binding) → canonical HTTPS
   `origin` (no path) and `subscription_url` (`/sub/{43-char token}`) → `purpose`
   (`enroll`|`reauth`) and conditional `headscale_url` (`https://hs.<domain>`, required
   for overlay nodes and never equal to the overlay-only `origin`) → status-bearing
   canonical authority key objects (`authority_keys` with `status ∈ {active,next,retiring,
   verify_only,retired}`, plus status-less `host_policy_keys`/`password_ticket_keys` when
   `kind=target`) → `bootstrap_id` exactly 32 lowercase hex → expiry window → Ed25519
   signature under an included `active`/`retiring` `authority_keys` entry → device/kind
   rules. `enroll` carries the one-time `membership_key` for overlay nodes; `reauth`
   carries no `membership_key`, must match this already-enrolled device, and replaces its
   subscription token without re-enrollment. Failures show one actionable message with a
   stable code (`bootstrap_invalid`; fingerprint mismatch shows "Fingerprint mismatch —
   do not continue" and never "trust anyway") and store no partial trust. A replay
   returns `409 bootstrap_consumed`: show "Bundle already used — ask the operator to
   issue a new bundle"; an expired/unused bundle or lookup-unavailable bundle fails
   validation with the same new-bundle next step and stores no trust. The confirmation
   screen displays the full bundle fingerprint (plus summary),
   target portal host, origin host, device name/ID, expiry, purpose (`New device` /
   `Re-authorize this device`), the Headscale host (`hs.<domain>`) when joining the
   overlay, authority key fingerprint (8 groups of 4 uppercase hex), and trust anchors.
   Copy: "Compare this code with the one shown in the console before continuing."
   Primary button **Continue**; secondary **Cancel**. No auto-connect, no "trust anyway".
   On an already-enrolled device (including `reauth` imports) the screen states that the
   existing credential is replaced, not re-enrolled.
4. **Apply (two-phase join → final):** after explicit confirmation store
   anchors/token/keys in platform secure storage (old trust is replaced only now). A
   `reauth` bundle performs no join: Rust replaces the stored token, refreshes the
   existing final profile with it, and resumes normal sync. An `enroll` bundle fetches
   the `phase=join` profile from the public portal over the protected
   physical-network socket (no VPN yet, redirects refused) sending
   `X-OwnMesh-Bootstrap: <bootstrap_id>`; this first `/sub` request atomically consumes the
   bundle (the earlier lookup never consumed it). Validate `tailscale.control_url == headscale_url` (never against `origin`),
   TLS/SPKI pins, no insecure options, persistent `state_directory`, sing-box config, and
   a route-less bootstrap TUN inbound carrying link-only addresses from
   `169.254.0.0/16` with no global/overlay/LAN/default routes (join validation rejects
   any address/route overlapping overlay/managed/egress/LAN ranges except its explicit
   link-only address, and rejects default routes); start the local network service and
   register the node with the one-time `membership_key` if present; install signed
   `dns_rules`; poll the subscription endpoint with the durable token and ETag/
   `If-None-Match` (backoff, up to 60 s) until `phase=final`; validate the phase-specific
   final profile and atomically switch (same state directory, no new membership key or
   node identity). The final profile MUST carry the Headscale-adopted IPv4/IPv6 addresses
   inside the configured supported overlay prefix and allowed range, full overlay/egress
   routes, TLS pins, and same state directory; valid IPv4 and IPv6 adopted profiles are
   both accepted, while mismatched/out-of-range/conflicting addresses fail closed and
   keep the previous profile. If the final profile has `egress_available:false`, it is
   applied overlay-only with no egress outbound and no invented endpoint; profile refresh
   after egress becomes available validates the new egress outbound and swaps atomically.
   Error copy names the failing step with Retry/Details and never exposes raw prefix
   terminology in the UI. Then register the device key and sign in on the overlay-only
   admin origin. Proxy-only devices receive the final profile in one phase.
5. **Success / pending:** show "Connected" with overlay address and device name; land on
   Overview. If the final profile is not ready yet (device still `pending`), show "Waiting
   for the network to pick up this device" with Retry and a shortcut to the Network
   screen. Retry continues polling with the durable token and never re-imports or
   re-consumes the bundle; there is no separate manual admin-approval step (02 §7.1 has no
   approval state). When the final profile is overlay-only (`egress_available:false`),
   show "Connected · Overlay only" with a quiet note that the exit is still being
   prepared (no fake exit); Network shows the exit once the refreshed profile carries
   `egress_available:true`. A subscription `404` means the device was disabled: stop
   polling and show "This device is disabled — ask the operator to enable it and issue a
   re-authorization bundle." Enabling a `proxy_only` device, or an overlay device whose
   node/addresses remain valid, returns it to active and still requires a new `reauth`
   bundle. If enabling returns `409 device_state_invalid` with
   `recovery:"reset-enrollment"` (missing/invalid overlay node), the UI explains that the
   operator must use **Reset enrollment** (Fresh) → pending → new `enroll` bundle; it
   never tells the user to Enroll a disabled device.
   The onboarding header shows a compact progress state (locator review → fetch → full
   confirmation → join → final → connected); automatic steps after confirmation never
   pause for confirmation, and the flow pauses for locator review, explicit fetch, and
   full-bundle confirmation, `bootstrap_consumed`, expiry, disabled `404`, a failed check,
   or reset/re-enrollment. Locator `bootstrap_invalid` (including fingerprint mismatch and
   oversized manual input) and `bootstrap_fetch_failed` (network/TLS/429/invalid-response/
   oversize, and the uniform lookup 404) states never store trust and keep any existing
   enrollment intact; transient network/TLS/429 failures offer Retry (an explicit fetch,
   re-confirmed, never automatic), while a uniform lookup 404 shows only the neutral
   bundle-unavailable/new-bundle guidance with Back/Details (no device state, no retry
   loop).

On an already-enrolled device, opening a locator or importing a new bundle requires
destructive re-bootstrap confirmation (and current app unlock/PIN) and keeps old trust
state until the new state is fully stored after the full confirmation screen; any
locator-validation, fetch, bundle-validation, or confirmation failure preserves the old
state. A locator never auto-replaces state. A lost or already-consumed bundle is replaced
only by an operator-issued bundle: `rotate-token` revokes the old token and returns a
`reauth` bundle (delivered by locator/deep link or full JSON file/paste, without QR),
while `enroll` is available only while the device is still pending; QR codes are shown
only for enrollment.
`reset-enrollment` is available only from a disabled overlay device whose Headscale node/
addresses are invalid or removed: it returns the same device id/name to pending, revokes
its credentials/keys/certificates/grants/sessions, clears pinned addresses, and returns
metadata only; a subsequent Enroll issues a new one-time `enroll` bundle that is imported
as a fresh enrollment (destructive confirmation removes the old local trust state only
after the new state is fully stored).
`rotate-credential` returns metadata only — no bundle, QR, or token — and the device
refreshes its profile with its existing token on the next sync.

### 2.3 Sign-in (Web/Desktop UI)

- Password field autofocus when not paired; verification-code field appears when the server
  requires it (after password entry or on first focus if server advertises TOTP); device-key
  button is primary when a key exists.
- Error states: wrong credentials (inline alert, no field clearing except password on
  repeated failures); rate limited (show retry time, disable submit); network unreachable
  (offer retry + diagnostics); revoked device key (explain key was removed, offer password
  sign-in); verifier upgrade write failure (`503 verifier_upgrade_failed`: inline "Couldn't
  update sign-in security on the server. Try again; if this persists, ask the operator to
  check the server secrets volume." — never fall back to a legacy verifier); session
  expired mid-use (return to login with a notice and preserve the intended page if safe).
- Device-key sign-in is a trusted-device session: it is never Fresh. Browsing works
  normally; the first sensitive action opens the step-up dialog (§2.6) instead of failing
  the page.
- While signing in, button shows spinner + "Signing in…" and inputs lock. Success moves to
  the intended page with focus on `<h1>`; no celebratory animation.

### 2.4 Trusted devices

- Security → Trusted devices lists active keys (device name, kind, label, created, last
  used). Actions: revoke key (Fresh required; confirmation explains sessions authorized by
  the key end; step-up dialog preserves the confirmation).
- Registering a new key or revoking an existing key happens only in a Fresh session or
  after step-up (§2.6); the UI guides the user on another device without exposing QR
  secrets in URLs/history.
- Failed pairing registration rolls back the local key and shows specific error codes
  (limit reached, duplicate, expired session).

### 2.5 Mobile Network/VPN screen

Sections: **Network profile** (name or instance, profile phase `Join`/`Final`, subscription
last refreshed, exit/egress availability `Available`/`Pending`, Refresh now),
**Connection** (large status: Connected/Connecting/Disconnected/Interrupted; primary
Connect/Disconnect; overlay address when connected; current exit), **Background status**
(honest note: "System may pause long low-traffic background tasks; reconnect if
interrupted" — no fake keep-alive), **Diagnostics** (latency, last sample, VPN engine
version, copy diagnostics).

- Connect: request OS VPN permission if needed; show Connecting with elapsed step labels
  for the two-phase join: "Preparing profile" (join profile fetched from the public portal
  over the protected physical-network socket), "Starting tunnel" (VPN starts and registers
  with Headscale), "Waiting for final profile" (poll with the durable token, backoff up to
  60 s), "Applying profile" (validate phase-specific actual Headscale-assigned IPv4/IPv6
  addresses/routes and swap atomically), "Checking connection". Timeout at 30 s per step
  (the final-profile poll uses its 60 s budget) offers Retry/Details.
  Retry after the join profile is consumed continues polling with the durable token and
  never asks the user to import the bundle again; if a fresh import is attempted with an
  already-consumed bundle, show "Bundle already used — ask the operator for a new
  bundle" (`409 bootstrap_consumed`). Disconnect is immediate with confirmation only if an
  active remote/file session is using the network.
- **Egress pending / overlay-only:** a final profile may carry
  `egress_available:false` while exit setup is still completing (normal on a clean start,
  not an error). Connection shows "Connected · Overlay only" with no exit and no fake
  endpoint/placeholder; Traffic/usage exit-dependent values show unavailable rather than
  zeros. The screen keeps polling/refreshes the profile (ETag-aware; refresh after
  `subscription_rev` changes or on Refresh now), validates the updated final profile with
  `egress_available:true` and egress outbound, applies it atomically, and then shows the
  exit as available — no reconnect prompt or second node identity is required. If setup
  stays pending, show the honest pending status and keep Retry/Refresh available; never
  claim exit is connected.
- Disabled device: if the subscription returns `404`, show "This device is disabled" and
  stop automatic reconnect/polling. After the operator enables it, the client must import
  a new `reauth` bundle to resume (the device stopped polling while disabled; this
  applies to enabled `proxy_only` and valid overlay devices alike). If enabling reports
  `409 device_state_invalid` with `recovery:"reset-enrollment"`, the network node/
  addresses are no longer valid: show that the operator must use **Reset enrollment**
  (Fresh) in the console followed by a new `enroll` bundle, and that the old bundle/
  reauth cannot recover it; never offer an impossible Enroll while disabled. No token is
  ever displayed.
- If VPN permission dialog is denied: explanation + "Open settings" where supported.
- If system reclaims the VPN process: on next open show "Connection interrupted" with
  Reconnect; do not silently auto-restart in a loop (max 3 auto attempts / 5 min only when
  user has previously enabled automatic reconnect, with jitter).
- Network switch: show a subtle "Reconnecting…" status; preserve remote/file state up to
  5 s; after reconnect, require "Continue control" before injecting input.

### 2.6 Fresh session and step-up verification

- **Fresh** means a password+TOTP-minted session whose `fresh_until` is in the future
  (default 300 s; deployment config 60–900 s). A trusted-device-only session is never
  Fresh. Ordinary actions — browsing, rename, preferences, session revoke, recheck — never
  prompt. Sensitive actions require Fresh: create/enroll, disable/enable, revoke,
  reset-enrollment, rotate-token, rotate-credential, enroll-target, rotate-host-key,
  issue-certificate, access-rule saves, trusted-key register/revoke, and signing/key-
  management actions.
- **Trigger:** the action is submitted; if the session is not Fresh the server returns
  `403 fresh_login_required` (the UI may also ask preemptively when the session reports
  `fresh:false`, e.g., after a trusted-device-only sign-in). The form draft — typed
  confirmation, edited permission rule, picker selections, dialog state — is preserved
  and frozen behind the dialog; nothing is discarded or partially applied.
- **Step-up dialog:** title "Verify it's you"; body explains "This action changes access.
  Enter your admin password and verification code (if configured) to continue." For a
  trusted-device-only session it adds "You're signed in with a trusted device. This action
  needs your password and verification code." Fields: admin password (autofocus, show/hide) and
  verification code (shown only when the server requires TOTP; numeric keypad on mobile,
  `one-time-code` autocomplete). Primary **Verify**, secondary **Cancel**; no "trust this
  device" or "remember" option.
- **Submit:** busy locks fields/buttons and shows "Verifying…"; success closes the dialog,
  updates `fresh_until` (session id/cookie preserved, no navigation or page reload), and
  retries the original action exactly once with its preserved payload. If the retry fails,
  the normal action error appears in the underlying form and the draft remains. Invalid
  credentials or a replayed TOTP return `403 step_up_failed` and show a generic inline
  alert inside the dialog ("That password or verification code didn't work") with the
  password cleared and focus returning to it; rate limiting returns `429 rate_limited`,
  shows the retry countdown, and disables Verify until the retry time; network failure
  offers Retry; `503 verifier_upgrade_failed` shows the operator-action message inline and
  never falls back to a weak verifier. None of those errors clears the session/cookie/
  CSRF basis, closes the dialog, navigates away, or loses the draft or pending action;
  only `401 session_invalid` (an actually invalid/expired session) closes the dialog,
  expires the session, and returns to sign-in with a notice. Cancel/Esc (when not busy)
  closes the dialog, sends nothing, applies nothing, and leaves the draft unchanged. Only
  one step-up dialog can be open; focus is trapped and restored, and Enter submits when
  valid. Native mobile clients use the same copy and fields, not an OS credential sheet.

## 3. Page-level interaction

### 3.1 Overview (device island)

**Mobile home.** Lead with recent computers, their status and Remote and Files
actions. While disconnected retain the computer name and offer Connect to mesh.
For an empty list, offer Add computer or explain how to get access. Keep exit routing
separate. Open the topology on demand. The graphical layout below applies to that view.

- First visit: devices arranged by server `presentation.order` and layout bucket; hub is the
  egress or control node; default slots avoid label collision. "Reset layout" appears after
  a drag and restores default placement (with toast + Undo for 5 s).
- Hover/focus: node card lifts 2 px / shows focus ring; tooltip not required; name pill
  always visible. Click/tap/Enter selects: stage zooms 1.0→1.18 and offsets the hub toward
  the open inspector side; wires fade except the selected path; flow particles pause.
- Selected detail card/sheet: status pill, device name (display title), model/OS + overlay
  address (copy button), live rates, connection info (direct/relay/last seen), permissions
  summary for this source, actions: **Remote desktop**, **Files**, **Copy address**, and
  overflow (Rename on devices page, Set egress). Actions are disabled with a one-line
  reason when offline, proxy-only, unauthorized, or stale.
- Pagination: when peers exceed capacity (default 6 + hub on desktop, 4–5 + hub on mobile),
  page arrows + dots appear near the stage bottom; page persists while the panel is open;
  adding/removing devices resets to a valid page and clamps focus.
- Stale/offline: live pill switches to "Data stale"; wires stop flowing; offline nodes use
  muted style + Offline label; errors from polling preserve the last layout and show a
  banner with Retry.
- Blank click / Esc / Back: returns to overview, closes detail layer, restores focus to the
  originating node. In remote/file overlays Esc behavior is owned by the overlay.
- Performance and reduced motion as specified in 06 §8.5.

### 3.2 Devices

- Header: search field (name, title, address, platform), status filter segmented control
  (All / Online / Proxy only / Offline; counts), primary action "Add device" (expanded) or
  icon button (compact).
- List grouped by nothing unless criteria divide it; rows show glyph, title/name, platform ·
  address, rate, status, overflow menu. Sorting follows server display order then name.
- Row click opens the same device detail layer as Overview. Inline row actions (desktop
  hover/focus): detail chevron; overflow menu with Copy address, Rename, Set egress
  (when manageable), Revoke device.
- **Search:** filters client-side across loaded inventory instantly (debounced 120 ms);
  matches localized display title, device name, addresses, platform; empty result state
  includes Clear search; search text preserved when opening/closing detail; deep link
  `?q=` restores it.
- **Rename:** inline dialog edits the display title (1–48 printable Unicode characters
  after trimming; the immutable device identifier `name` is 2–32 lowercase slug characters
  and is set only at creation), forbids control chars; save shows busy state; server
  conflict refreshes list and keeps draft for correction; success toast + updated title
  everywhere without full-page reload.
- **Set egress:** menu with Hysteria 2 / Mesh SOCKS5 (only when server says
  `can_change_egress`); immediate save with optimistic indicator then server confirmation;
  disabled while offline or without permission with explanation.
- **Revoke:** confirmation dialog states immediate loss of network, remote, files, sessions,
  and trusted keys; requires typing the exact device name (case-sensitive), confirm button
  disabled until match; Fresh is required, so a non-Fresh session opens the step-up dialog
  without clearing the typed name. Server busy locks dialog; success closes dialog, removes
  device from list/island, restores focus to next row or Add button, shows toast. Errors
  keep dialog open with inline explanation.
- **Activity:** compact recent device events section (rename, egress, revoke, enroll) below
  list on desktop and at list bottom on mobile; hidden when empty; pagination via "Load
  more"; no infinite scroll traps.
- **Add device:** sheet/dialog with fields Name, Kind (Phone/Tablet/Computer/Server/Proxy
  only), Display title, Platform; after creation shows the one-time bundle screen with the
  compact locator (copyable deep link), an enrollment-only QR encoding only that locator
  (never the bundle/token/membership key), copy/save full bundle JSON (≤8 KiB), and expiry
  countdown; options "Copy locator", "Copy bundle JSON", "Show QR" (enroll only), "Done".
  The console never shows the bundle again after closing; a saved locator may re-fetch the
  same issued bundle bytes/fingerprint until consumed/expired/superseded/erased, while
  consumption is still single-use on the first `/sub` and a lookup never consumes or
  extends it; after a terminal state (or any non-serviceable state) the lookup shows the
  same neutral "Bundle unavailable — it may have expired, been used, or been replaced.
  Ask the operator for a new bundle." guidance without revealing which state or any
  device status. A warning explains locator/QR/bundle are credentials and should be
  transferred locally.
- Load states: 5-row skeleton on first load; refresh shows only a small spinner in the
  header button, never flashing rows; stale banner when inventory exceeds freshness limit.

### 3.3 Traffic

- Header: title "Traffic"; live metric row (Download, Upload, latency if available, device
  count/online) as four metric cards; range segmented control (5 min / 24 h / 7 d / 30 d)
  aligned to chart header; source filter (All / HY2 / SOCKS5) as subtle menu when egress
  enabled.
- Live state: values update in place at 2 s cadence using tabular numerals; when stale show
  warn pill "Data stale · last update {time}" and keep last values muted; when SSE
  reconnects show non-blocking "Reconnecting live updates…" chip; after failure fall back to
  polling with visible "Live updates paused · retrying" (not silent).
- Chart: area/line per 06 §8.8; pointer/touch hover shows crosshair tooltip with exact
  time, download, upload, and "No sample" for gaps; keyboard users can tab to chart and
  use arrow keys; "Show data table" toggle exposes an accessible table of sampled points.
  Range changes show a skeleton overlay inside the chart while history loads (keep current
  range visible until new data arrives, then swap; never flash "No traffic").
- Below chart: two-column expanded / stacked compact sections:
  - **Device usage:** rows with device glyph/name, totals (upload/download), share meter;
    click opens device detail; empty state when no samples.
  - **Quota cycle** (when configured): usage/quota progress with source interface label
    ("Interface counters · {cycle start}") and stale indicator; label configurable, never
    hard-coded dates/quotas. The UI does not use "billing" terminology (1.x has no billing).
- Gaps: broken line segments, table rows "No sample", tooltip gap label; never plotted as
  zero. Range summaries show totals only for observed data with covered window note when
  incomplete.
- Polling/SSE pause when tab/app hidden or when route is not mounted; resume with a fresh
  fetch and Last-Event-ID; changing route cancels in-flight requests.

### 3.4 Security

Sub-sections as three grouped cards on desktop (anchor links from header) and a scrollable
segmented sub-nav or stacked sections on compact:

1. **Active sessions:** list of sessions (this device highlighted; device name, source
   address, auth method, created, last used). Actions: "Sign out" per other session, "Sign
   out other sessions"; current session sign-out lives in the account menu. Revocation
   disables only that row while in flight; success removes/marks row and announces via live
   region; errors keep row with inline retry.
2. **Trusted devices:** list of keys with label, kind, created, last used; Revoke key opens
   confirmation explaining sessions signed by that key end immediately. Empty state
   explains how to add one from another sign-in.
3. **Permissions:** source picker lists every active device with `kind ∈ {client,target}`
   (including a managed computer); target picker lists every active device with a
   `targets` row and `kind ∈ {client,target}`. A dual-role computer appears in both
   lists, but a device is never offered as its own target (no self-pair), and
   `infrastructure`/`proxy_only` devices never appear in either picker. Rule editor with
   three controls: Remote desktop (Disabled / View only / Can control), File access
   (Disabled / Read only / Read and write), Clipboard sharing (switch; enabled only when
   remote = Can control, forced false otherwise with helper text). Draft state is local:
   changing source/target/tier sets `dirty`; pickers lock while dirty to prevent accidental
   cross-target saves; **Save permissions** enabled only when dirty and CSRF/session valid;
   **Discard** restores saved rule. Save requires Fresh: on `403 fresh_login_required` the
   step-up dialog opens over the untouched draft and retries the save once after success.
   Save returns fresh matrix; if `policy_revision` conflicts (409), show conflict banner,
   reload matrix, keep draft, ask user to review and save again. Clipboard switch is not a
   fourth independent grant when remote is disabled/view.
   - **Personal device shortcut.** After choosing a source and target, offer “Let me use
     this computer” to fill control, text clipboard and read/write in the existing draft.
     Show direction, target and all three settings before saving. Allow view, read-only
     and off independently subject to the clipboard rule. Use one save and the existing
     Fresh window. No new role, per-file approval or host confirmation on each connection.
     Reverse access uses its own rule. OS consent, lock and root restrictions still apply.
   - Keyboard: pickers are full comboboxes with typeahead; radio groups use arrow keys;
     switch toggles with Space; Save/Discard reachable in order; focus moves to saved
     confirmation only after server success.
   - Optimistic UI is not used for permission changes; explicit save/confirm is required.

### 3.5 Device management (add, enroll, host)

- Add device dialog fields validated live; server errors mapped inline (name taken,
  Headscale unavailable, `409 device_state_invalid` for an action that no longer matches
  state). A device can be created as a source (`client`), a managed host (`target`), or a
  dual-role computer; add-device, enroll and all lifecycle actions require Fresh and go
  through the step-up dialog (§2.6) with the draft preserved. On success, a one-time bundle
  screen appears with the enrollment-only QR (locator only; never bundle/token/membership
  key), copyable locator, copy/save bundle JSON, single-use warning, and expiry countdown;
  closing it requires confirming "You won't see this bundle again". The console does not
  show it again later; a saved locator can re-fetch the same issued bundle until consumed
  or expired (never consuming it; lookup returns identical bytes/fingerprint and uniform
  404 neutral guidance after terminal states), and the token is never shown in logs,
  diagnostics, or device rows.
- **Bundle lifecycle UX:** the first profile fetch consumes a pending bundle automatically;
  a prior locator lookup fetch never consumes or activates it and is retried only by an
  explicit fetch after re-confirmation. If the server answers
  `409 bootstrap_consumed`, the onboarding/bundle screen shows "Bundle already used — ask
  the operator to issue a new bundle" and stops; an expired or unused bundle fails
  validation with the same next step, and a public lookup 404 shows "Bundle unavailable —
  it may have expired, been used, or been replaced. Ask the operator for a new bundle."
  without distinguishing state; a lookup failure never clears or changes existing
  enrollment. The console's device actions are:
  - **Enroll** (Fresh; `pending` only; issues a one-time `enroll` bundle with enrollment QR
    encoding the compact locator or locator/full JSON copy and enters the normal
    join→final onboarding flow);
  - **Rotate token** (Fresh; active devices; revokes the old token immediately and returns
    one-time `reauth` bundle delivered by locator/deep link or full JSON copy (no QR);
    while disabled the bundle cannot be consumed until enable, so
    the UI leads with Enable/Reset enrollment and offers "Create reauthorization bundle"
    after a successful enable);
  - **Rotate credential** (Fresh; active devices; returns metadata only — no bundle, QR, or
    token; the device refreshes its profile with its existing token on next sync and the
    console shows "Credential rotated — device will refresh on next sync");
  - **Disable** (Fresh; confirmation explains immediate loss of network, remote, files, and
    sessions; the device's subscription returns `404`, so it stops polling; Headscale
    node/tokens/keys are kept);
  - **Enable** (Fresh; allowed for a disabled `proxy_only` device with no Headscale node,
    and for a disabled overlay device whose Headscale node and adopted addresses are still
    valid; both return to `active`, but because clients stopped polling on `404` the
    console shows a success notice with **Create reauthorization bundle** (Fresh
    `rotate-token`) that produces the client's required one-time `reauth` bundle). For a
    disabled overlay device whose node/addresses are missing or invalid, the server
    returns `409 device_state_invalid` with `recovery:"reset-enrollment"`; the dialog/
    banner shows **Reset enrollment** (Fresh) and never offers an impossible Enroll;
  - **Reset enrollment** (Fresh; allowed only from `disabled` overlay devices with
    invalid/missing Headscale node/addresses, never `proxy_only`, never from `revoked`; destructive
    confirmation explains it revokes tokens/credentials/keys/certificates/grants/sessions,
    clears pinned addresses, and returns the same device id/name to `pending`; returns
    metadata only, no bundle). After success the device is `pending` and the normal
    **Enroll** action (Fresh) issues a new one-time `enroll` bundle; the client imports it
    with destructive confirmation and runs normal onboarding (the old credential or bundle
    can never recover a reset device);
  - **Revoke** (Fresh, typed-name confirmation, §3.2; `revoked` is terminal — no Enable/
    Enroll/Reset enrollment is offered; only creating a new device is possible).
  No action ever displays the subscription token. If a Fresh step-up was completed for
  Enable and the response is `409 device_state_invalid` with
  `recovery:"reset-enrollment"`, the dialog keeps the Fresh state and switches to the
  Reset enrollment confirmation without losing the step-up; if the session is not Fresh
  when Reset enrollment is chosen, the §2.6 step-up dialog opens over the Reset
  confirmation and preserves it. Step-up failures stay inline in that dialog (§2.6); the
  Reset enrollment flow continues only after the step-up succeeds, and the reset is never
  silently substituted for an impossible Enroll.

  | Device state | Lifecycle actions offered | Notes |
  |---|---|---|
  | `pending` | Enroll (Fresh), Revoke | Enroll returns one-time bundle; existing bundle is superseded on re-enroll |
  | `active` | Disable, Rotate token, Rotate credential, Revoke | No Enable/Reset enrollment; host actions listed below are separate |
  | `disabled` (`proxy_only` or valid overlay node) | Enable (Fresh), Revoke | After Enable: Create reauthorization bundle (Fresh Rotate token) → one-time reauth bundle; never Enroll |
  | `disabled` (overlay node/address missing or invalid) | Reset enrollment (Fresh), Revoke; Enable may be attempted and returns `409 device_state_invalid` recovery | Never show Enroll while disabled; Reset → pending same id/name → Enroll → new enroll bundle |
  | `revoked` | none | Terminal; create a new device for a new identity |
- Host enrollment uses the shared host-agent on the managed host (Windows or Linux,
  overlay `:22380`; raw VNC stays loopback-only) and the console action "Enroll managed
  host", available on active devices with `kind ∈ {client,target}` (a dual-role desktop
  can both control others and be a host). The dialog collects the host
  platform/transport and the SSH host-key fingerprint (`SHA256:...`) that the operator
  verified out of band, displays it for confirmation, and calls `enroll-target` (02 §7.2)
  — Fresh required. The server pins the fingerprint and returns the signed target
  certificate with a monotonic integer `revision` and a 32-hex `certificate_id`; the UI
  displays the certificate revision (and ID as an identifier only, never as an ordering
  value). Rotating a host key uses the analogous `rotate-host-key` action with destructive
  confirmation; it issues a higher certificate revision, revokes the old certificate, and
  closes affected sessions within the policy-lease bound. Password-ticket/host-policy keys
  for hosts are delivered via the onboarding bundle, signed inventory, and host-policy
  key-announcement arrays; the UI never asks for the host's SSH private key or VNC
  password.

### 3.6 Remote desktop (Desktop, HarmonyOS, Android)

**Mobile interaction required for launch.** Open the selected computer directly from
recents or device details. Hide the tab bar and target picker. Keep the desktop in one
fixed viewport. The user must be able to see the target throughout each operation.

| Intent | Phone interaction |
|---|---|
| Check progress | Start in view mode with device name, mode and End visible. Pinch to zoom, pan locally while zoomed, or fit to screen. Rotation retains the session. |
| Hit a small target | Take control explicitly. Treat the entire surface, including the lower margin, as a relative trackpad. On first takeover, place the pointer at the center of the visible desktop. Tap to click at the pointer, double tap to open, hold to right click, double tap and hold to drag. Release the button on lift or gesture cancellation. |
| Scroll or inspect detail | In control mode a two-finger pan scrolls the remote computer. Drag the scroll handle along the edge for one-handed use. Pinch zooms locally. Lock the gesture once recognized. Pan with pointer movement at the edges. Keep the pinch anchor fixed. If zooming hides the pointer, the first tap, right click, drag or scroll only brings it to the center of the visible desktop. Send the next action normally. |
| Type or use shortcuts | A thumb-accessible control opens the system keyboard. Follow the pointer as the keyboard opens. Allow manual panning if the remote caret is unknown. Send committed text only. Offer Esc, Tab, Ctrl, Alt and arrows above the keyboard. Clear one-shot modifiers after use. |
| Pause or leave | Release control to keep watching. Back dismisses the keyboard or panel, then releases control, then leaves the viewer. Keep End accessible. On blur, background or disconnect release all keys and buttons. Require a new explicit takeover on return. Revocation clears the display and blocks input. |

On a landscape tablet fill the available view and support an attached pointer and
keyboard directly. Offer cadence, display selection and diagnostics in More. Show
measured statistics only. Offer manual clipboard actions only with an active grant
in control mode. A first-use gesture hint can be dismissed and reopened from Help.

**Visual hierarchy.** Prioritize recent computers and their actions. Use a compact
name, icon and status in lists. Keep the main action within reach. Give each failure
one useful next step. Move protocol names, tutorials and diagnostic detail off the
working surface. Retain host identity, permission and irreversible-action prompts.

Entry and permission checks:

1. Launch from recents or device details. The client checks the signed inventory grant (`remote ∈ view,
   control`), online status, target certificate (revision strictly newer than the last
   accepted for that target; `certificate_id` is an identifier, not a sort key), and the
   SSH host key carried by that certificate before any connection UI. On desktop the Rust
   core opens the host-agent `ownmesh-rfb` channel on the target's overlay `:22380` with
   in-process SSH and Rust-terminated VncAuth; this transport change does not change the
   user-facing flow below. If invalid/expired, route to refreshed inventory or explain why
   disabled.
2. Session opens in **view-only** mode; ownership must be taken explicitly. On desktop,
   clicking the viewport captures input. On mobile, tap "Control" to take control.
   A persistent chip shows "View only" or "Controlling".
3. Password/credential prompt is native/trusted-core: if a saved credential exists for the
   exact binding (device, account, host key, client key) and the user opted in, auto-try;
   on authentication failure, show inline "That desktop password didn't work" and keep the
   form (never bounce out of the session); on save, store only after successful auth.
4. Connection progress: full-viewport neutral canvas with step copy ("Connecting to
   {name}…", then "Waiting for the desktop…" until the first frame), Cancel available;
   the first frame marks connected and reveals the HUD. These connecting/first-frame labels
   are the only visible change from the host-agent channel/VNC path; timeouts/errors show
   a centered card with reason and Retry / Back; Retry resumes with the same grant check
   (re-fetching inventory if stale).

In-session interaction:

- **Input ownership:** Desktop captures keyboard/mouse only while connected, window
  focused, page visible, and capture held. Right Ctrl releases capture; clicking viewport
  retakes; switching away, minimizing, or opening another app releases and releases stuck
  keys/buttons. Mobile gestures and Back follow the table above. For event ordering
  and batching see [mobile architecture §3.5](09-mobile-harmony-android.md).
- **Toolbar/HUD:** connection chip (direct/relay, latency, and achieved FPS when available),
  view/control toggle (disabled during reconnect and while grant is view-only), **update
  cadence** menu (Auto / Smooth / Balanced / Low bandwidth). 1.x does not negotiate or
  enable RFB Continuous Updates with any supported server, so these presets pace
  incremental `FramebufferUpdateRequest` messages and pointer coalescing: Smooth requests
  60 updates/s, Balanced 30/s, Low bandwidth 15/s (requested cadence); Auto switches
  between presets with latency/queue hysteresis and shows the tier. Labels state the
  **requested cadence** and show **achieved FPS** separately (for example "Smooth · 60/s requested ·
  42 fps achieved"); achieved FPS may be lower and is never guaranteed. The RFB path is
  lossless only (no Tight quality/compression or JPEG/PNG sub-encoding); resolution and
  encoding-quality controls are explicitly post-1.0. The client always uses the fixed
  canonical RFB pixel format (32-bpp, 24-bit depth, little-endian, true-colour, RGB
  shifts 16/8/0, max 255) as a protocol baseline, not a user quality control; the
  cadence presets above remain the only quality-like control and never change resolution,
  depth, or encoding fidelity. Also: display selector for
  multi-monitor, fullscreen, clipboard menu (when granted/control), "End session". HUD
  auto-hides in fullscreen and stays accessible via top-edge/pointer or menu.
- **Clipboard:** Only when `remote=control` and `clipboard=true`. Copy from remote: explicit
  "Copy from remote" action or keyboard shortcut; show toast "Copied from remote" when
  local clipboard updated; if local clipboard changed since request started, keep local
  value and inform. Paste to remote: explicit toolbar action or shortcut; size limit 64 KiB
  UTF-8; over-limit shows inline error and does not truncate silently. Never read clipboard
  in background or on view-only sessions. Both the Rust bridge and the host-agent RFB
  guard enforce the control+clipboard requirement server-side; clipboard semantics are
  unchanged from the previous client.
- **Reconnect:** On unexpected transport drop while foreground and previously connected
  with a stored credential, try reconnect once (up to 2 s after transport restoration);
  re-fetch inventory, open a fresh host-agent channel and policy lease, and pause input
  ("Continue control" required). If a relevant grant changed/was revoked or the lease
  expired, end with explanation; an unrelated inventory refresh does not end the session.
  Explicit auth rejection clears only the matching stored credential when the user
  confirms/chooses.
- **Ending:** End session disconnects immediately (keys released, clipboard stops, channel
  and loopback WebSocket bridge closed). Leaving remote surface while a file transfer or
  reconnect is pending asks for confirmation. Leaving the viewer returns focus to the
  launching button. No background pixel streaming when the surface is hidden.

### 3.7 File workspace (Desktop, HarmonyOS, Android)

**Phone file tasks.** Files opens the selected computer's directory. Keep its name,
parent navigation and current folder visible. Select a file and a save location.
Show the saved name and Open or Show location where available. With write access,
Upload here opens the system picker. Show compact progress and Cancel. Expand the
queue on demand. On conflict offer Rename or Cancel and preserve the original.

- **Layout:** desktop two panes (Local | Remote, divider adjustable 30–70% default 48/52);
  compact single pane with stacked navigation and a segmented Local/Remote switch; Android
  SAF folder pickers, HarmonyOS document picker.
- **First use:** local pane shows "Choose a folder" (no implicit access to home); the
  native picker creates an opaque local root (`local_root_id`) in the root registry rather
  than exposing a path to the WebView/journal. Remote pane starts at the target's
  home/Shared root after connecting through the host-agent SFTP channel. If files
  permission is missing, workspace shows read-only explanation and does not connect write
  operations.
- **Browsing:** path breadcrumb/editable path; back/up navigation; hidden files rejected by
  policy with explanation if attempted; sort by name/size/modified with directories first;
  long lists virtualized/windowed; loading skeleton rows; empty folder state; error inline
  with Retry; permission denied shows exact operation.
- **Selection:** single click/tap selects; Ctrl/Cmd click toggles; Shift click range;
  long-press/Ctrl+A selects all; selection bar on mobile shows count + actions. Directories
  are not multi-selected with files beyond single selection; drag between panes (desktop)
  or "Upload/Download" buttons transfer only files (folders not recursively copied in 1.x;
  explain on attempt).
- **Transfer queue:** bottom collapsible tray on desktop, pushed sheet/tab on mobile. Each
  item: file name, direction, progress bar and percent, transferred/total, speed, ETA,
  state (Queued / Transferring / Paused / Verifying / Completed / Failed / Canceled /
  Needs reselect), and actions Pause/Resume/Cancel/Retry, Remove completed. Header shows
  overall rate limit
  selector (Unlimited / 256 KiB/s / 1 MiB/s / 4 MiB/s / 10 MiB/s), Pause all/Resume all.
  At most one active upload and one active download run concurrently; additional files
  wait in the FIFO queue (bounded depth 32). The rate limit applies only to payload
  streaming; verification readback/hash is not throttled. A failed item does not block
  queue controls. Uploads are driven through the host `ownmesh-transfer` subsystem
  (`begin`/`resume`/`write`/`commit`/`abort`/`status`): the host allocates the opaque
  `transfer_id` and keeps the temp basename in its own protected state; the UI never
  displays or asks for any partial/temp/trash path. Cancel asks confirmation if bytes > 0
  and sends host `abort(transfer_id)` so the host removes its temp; local download
  staging is removed through its encrypted locator. `Verifying` reflects host-side
  readback/SHA-256 and atomic no-replace commit (or client local verification for
  downloads); it never jumps percent backward.
- **Conflicts:** same-name destination always refuses overwrite: prompt Rename / Skip /
  Cancel; Rename validates illegal characters and length; server-side no-overwrite remains
  authoritative (never trust client check alone). If the destination appears before
  commit, the host commit fails without overwriting and the item stays in the queue with
  the Rename / Skip / Cancel conflict prompt.
- **Resume, host expiry, and root re-selection:** interrupted transfers restart only after
  the client resolves the local root registry, decrypts journal locators, and verifies
  `binding_hash`, source size/mtime, and prefix digest. Journal metadata never shows a
  stored path or filename as a location. For uploads, resume uses the encrypted host
  `transfer_id`/resume capability only through host `status`/`resume` under the same
  authenticated principal/device binding and destination/root; the host-observed
  committed prefix/size must match. If the host transfer record expired or is missing, or
  the prefix/size/mtime no longer matches, show "Transfer session expired — Restart" with
  **Restart** and **Cancel** and restart from zero; a malicious or mismatched host
  response fails closed with a generic "This transfer can't be resumed" error and never
  reveals another transfer's identifiers or temp paths. If the local folder/URI
  permission is missing or expired (or the folder/file was moved), the item enters
  **Needs reselect** and shows "Choose the folder again" / "Choose the file again" with
  **Reselect** and **Cancel**; encrypted paths from journal metadata are never displayed
  before the user selects the root. After selection, resume proceeds only if the
  recomputed binding hash and prefix digest match and the host accepts the same-principal
  transfer; a wrong or mismatched selection restarts from zero with a notice (no silent
  wrong-file resume). Cancelling keeps the item paused in `needs_reselect`; removing it
  discards the journal. On success the UI labels "Resumed from {percent}%" once;
  verification shows "Verifying…" without backward percent jumps.
- **Orphan cleanup:** the host expires and cleans host transfer records/temp files by
  policy; client startup/cleanup inspects only local staging locators referenced by
  journals and never probes host temp paths. If a locator cannot be resolved (missing
  root/permission), the orphan is marked for later cleanup and a non-blocking notice says
  some partial files could not be cleaned automatically. No arbitrary recursive folder
  scan and no silent deletion of user data outside the engine staging namespace.
- **File operations:** New folder, Rename (F2/double-click inline or prompt), Move, Copy
  (files only), Trash (moves into the host-managed hidden trash per 03 §7.1) and Restore;
  prompt rules from 06/05; errors per item summarized (max 3 shown + "and N more"); active
  remote edits disabled while a transfer is running, local pane remains usable. Remote
  mutations use the host-agent's fixed `file-op` operations under the current grant and
  policy lease; raw SFTP and fixed `file-op` reject hidden/temp/internal names and cannot
  access another transfer's temp or trash metadata; no-overwrite is enforced server-side;
  internal temp/trash paths are never shown to the user.
- **Background/lifecycle:** on Android/HarmonyOS, leaving the app pauses after the current
  chunk and keeps queue state; returning shows "Transfer paused while away" and Resume.
  Desktop continuous in background while session open. Disconnecting network pauses active
  items, surfaces reconnect state, resumes only after session re-established, grant
  verified, and the host accepts the same-principal `status`/`resume` binding; an expired
  host transfer switches the item to the Restart prompt above.

### 3.8 Notifications, confirmations, and recovery

- Global toasts for completed actions; persistent inline notices for degraded states
  (stale, live updates paused, reconnect required, unsigned build, insecure dev mode).
- Confirmation dialogs only for destructive or hard-to-reverse actions (revoke device/key/
  session, discard dirty permissions, cancel active transfer, end session with pending
  work, re-bootstrap). Wording follows 05 §5.5.
- Errors are recoverable in place: keep user input, focus the first invalid field, expose
  Retry when transient, never dump raw exception/JSON payloads, never auto-logout except
  on `401 session_invalid` (then preserve safe return path).
- Error-code handling used across Web and native surfaces:
  `fresh_login_required` opens the step-up dialog (§2.6), never a generic toast;
  step-up `step_up_failed` (403) and `rate_limited` (429) stay inline in that dialog and
  never sign the user out or discard the draft; `session_invalid` (401, from any endpoint)
  is the only global expiry path;
  `bootstrap_consumed` shows "Bundle already used — ask the operator to issue a new
  bundle"; locator/parse/legacy/bundle schema/signature/expiry/binding failures
  (`bootstrap_invalid`, including "Fingerprint mismatch — do not continue") and fetch
  network/TLS/429/invalid-response/oversize failures plus the uniform lookup 404
  (`bootstrap_fetch_failed`) stop onboarding, store no trust, and keep any old enrollment
  intact; transient fetch failures offer Retry (explicit fetch only after
  re-confirmation) / Back, while a uniform lookup 404 shows the neutral "Bundle
  unavailable — it may have expired, been used, or been replaced. Ask the operator for a
  new bundle." guidance with Back and no device state or automatic retry; a manual
  paste/file over 8 KiB is rejected before parsing with
  `bootstrap_invalid` and never triggers a fetch; `verifier_upgrade_failed` shows the
  sign-in/step-up recovery message and never falls back to a legacy verifier;
  `maintenance_in_progress` (503) shows the single localized maintenance notice "OwnMesh
  is briefly paused for maintenance. Try again in a moment." with Retry, preserves the
  draft, never logs out, and is never rendered as a generic error;
  `restore_quarantined` (503) shows the restore quarantine notice, keeps onboarding/device
  state, and stores no trust;
  `device_state_invalid` refreshes the device/onboarding
  state, and when `recovery:"reset-enrollment"` is present shows **Reset enrollment**
  (Fresh) for disabled overlay devices — never Enroll on a disabled device; after reset
  reaches pending, Enroll issues the new bundle. Unknown codes use the localized generic
  message with the code only in details.
- Copy diagnostics action available on boot/login errors, Network, and About: includes app
  version, platform, control origin host, last sync time, VPN state, and recent redacted
  error codes. It MUST exclude tokens, cookies, clipboard contents, device/overlay
  addresses, device names, remote desktop credentials, personal file paths, internal
  temp/trash paths, host transfer ids, bootstrap locators/QR/bundle JSON/bootstrap IDs, and
  local root paths; users can read addresses and
  names separately in the app if they choose to share them.

### 3.9 Restore quarantine and trust-change states

- **Admin console quarantine banner:** when the control plane is in restore quarantine
  (bootstrap state), every console page shows a persistent, non-dismissible banner at the
  top: "Restored instance in quarantine — devices, hosts, and access changes are blocked
  until the operator finishes server reconciliation." Data-plane, grant/permission,
  trusted-key, device lifecycle, egress, and signing/key-management actions are disabled
  with a one-line reason (sign-in, read-only views, and diagnostics remain available).
  The UI never offers to lift quarantine or retries blocked mutations; the operator runs
  `meshctl restore --quarantine` on the server. After reconciliation and refresh the banner
  clears; all devices and hosts require new bundles/re-authorization, sessions are
  revoked, and the console guides re-enrollment.
- **Client/host fail-closed state:** if a client verifies inventory with unknown authority
  keys introduced without an authenticated catch-up payload from a pre-existing eligible
  signer, an unauthorized key-status transition/equivocation, a lower `revision`/`sequence`
  than persisted, or a quarantine/bootstrap state from the server, it fails closed: no
  remote/file launch, no use of unsigned `/devices`, active sessions end, and the app
  shows "Server trust changed or the instance was restored — import a new bundle." The
  only action is bundle import/re-bootstrap; there is no "trust anyway", no automatic
  adoption of new keys, no trust derived from witness signatures, and no reset of local
  high-water marks. Routine authority-key rotation within the supported overlap/catch-up
  window is transparent and never prompts; the fail-closed/new-bundle state applies only
  when trust cannot be recovered within the support window (offline past the overlap or
  retirement window, equivocation, rollback, or restore quarantine). Host-policy and
  password-ticket pin persistence/rotation stays internal to the host agent and never
  prompts the user.

## 4. State coverage matrix

| Surface | Loading | Empty | Error | Stale/offline | Partial/conflict |
|---|---|---|---|---|---|
| Boot/session | Branded shell | n/a | Unreachable card + Retry + diagnostics | n/a | Only `401 session_invalid` → login with notice; step-up `403 step_up_failed`/`429` stays in dialog |
| Login | Button spinner + locked fields | n/a | Inline alert per cause; 429 retry time | Network error distinct | Session expiry mid-flow handled per action |
| Overview | Stage skeleton (no jump) | "Add your first device" | Banner + Retry; keep old layout | Warn pill, flows frozen, offline style | Polling failure retains data; SSE reconnect chip |
| Devices | 5-row skeleton | First-run empty with action | Inline banner + Retry | Stale banner | Rename conflict refreshes; revoke partial handled server-side; disabled invalid-node recovery offers Reset enrollment |
| Traffic | Chart/card skeletons per section | No samples message with explanation | Section-level Retry; live paused chip | Warn pill + gaps in chart | Range switch keeps previous data until load, then swaps |
| Security | Row skeletons per card | Specific empty copy per card | Card-level Retry; save error inline; step-up inline error (`step_up_failed`/429) | Permissions conflict (409) reload + draft retained | Session revoke row state; dirty locks pickers; non-Fresh save opens step-up |
| Device detail | Uses list data; no extra spinner | n/a | Inline notice | Disabled actions with reasons | Actions update after server response; disabled/revoked action availability follows §3.5 |
| Network/VPN (native) | Two-phase step labels (join/final) | No profile → Import bundle | OS denial explanation + settings; disabled 404 guidance; engine error code; profile validation failure Retry/Details | Disconnected/stale profile banner; final profile not ready → Retry; egress pending → overlay-only | Interrupted → Reconnect; profile/egress availability refresh applies atomically; bundle replay → operator new bundle; invalid-node enable → Reset enrollment |
| Remote desktop | Connecting overlay with steps + Cancel | n/a | Reason card + Retry/Back | Reconnecting chip; view-only until Continue | Grant change ends session; auth failure inline |
| File workspace | Pane skeletons; connecting status | Empty folder + picker CTA | Inline error per pane/operation; host transfer expired/mismatched restart prompt | Reconnecting banner; transfers paused; orphan cleanup notice | Conflict prompt; per-item failures; verification phase; `needs_reselect` prompts re-selection before resume; expired host transfer → Restart |
| Onboarding | Locator review → Fetch bundle → full confirmation → Validating → Applying (join/final) steps | n/a | Specific failing check + Back; `bootstrap_invalid` (schema/signature/binding/fingerprint mismatch/legacy/>8 KiB) and `bootstrap_fetch_failed` (network/TLS/429/invalid-response/oversize, uniform lookup 404) without storing trust; uniform 404 shows neutral bundle-unavailable guidance with no device state; `bootstrap_consumed` guidance; disabled `/sub` 404 guidance; phase-profile validation Retry/Details; `maintenance_in_progress` uses the shared maintenance notice with Retry | Manual bundle paste/file ≤8 KiB (no fetch) available; expired/unused bundle → request new; transient fetch Retry only after explicit confirmation; no automatic retry loop | Existing enrollment/re-bootstrap requires destructive confirm + unlock, old trust preserved on failure until new state fully stored; pending final profile → Retry (no re-consume); reset-enrollment → pending → new enroll bundle |
| Trusted devices/permissions | Skeleton rows | Instructional empty states | Retry / inline save error | Disabled actions with reason | Limit reached/duplicate/409 handled inline |
| Step-up verification | Dialog validating | n/a | Inline generic `step_up_failed` / rate-limit countdown / `verifier_upgrade_failed` recovery; only `401 session_invalid` returns to sign-in | Network error with Retry | Cookie/CSRF/draft + pending action frozen; cancel applies nothing; retry original action once |
| Restore quarantine | Session/bootstrap check | n/a | Explains server restore; Retry; trust transitions/equivocation fail closed | n/a | Persistent banner; data-plane/grant/signing actions disabled until operator lifts |

Rule: wherever previous valid data exists, refreshing never blanks the screen; show progress
locally (button spinner, subtle bar) and retain content until replacement arrives.

## 5. Platform-specific behavior

### 5.1 Web console

- Scroll-position-aware sticky nav; focus moves to `<h1>` after route change (screen reader
  announcement), not on tab switches within a dialog.
- Page visibility pauses SSE/polling and resumes with revalidation; background tabs show
  correct state on return without replaying animations.
- No service worker/PWA in 1.x; offline page explains the network requirement.
- Browser zoom/200% and narrow widths preserve all actions; system theme changes apply live
  unless the user chose an explicit theme.

### 5.2 Desktop app (Windows/Linux)

- Window close behavior is fixed: if a remote desktop or file transfer is active, closing
  asks for confirmation and ends the session on confirm; otherwise the window hides to the
  tray when a tray is available (one-time notice explains how to quit), and quits
  immediately when no tray is available. Tray menu: Open OwnMesh, Network service status,
  Quit; Linux without appindicator has no tray and follows quit-immediately behavior.
- Single instance: second launch focuses the existing window instead of opening a second
  process.
- Native dialogs (file/folder picker, password prompt, confirmations for sensitive rotation)
  use OS components where specified; all other UI is the shared web UI.
- OS sleep/lock: input capture releases, active remote session shows "Paused while the
  computer was asleep" and offers reconnect; no input sent until user retakes control.
- Desktop-only routes (Remote, Files, Local network status) are present only in the Tauri
  build target; Web build must fail closed if a route is somehow requested.

### 5.3 HarmonyOS and Android (shared interaction, native execution)

- Bottom navigation preserves per-tab scroll/back stack; system back on a root tab follows
  platform convention (background app; from Overview second back exits), never traps the
  user; back inside sheets/modals closes top layer first.
- Device detail is a native bottom sheet (tablet: side inspector or split view); sheet
  content scrolls internally, primary actions remain reachable without scrolling on common
  phone sizes.
- Large title collapses on scroll; pull-to-refresh on Overview/Devices/Traffic (native
  refresh indicator) with same stale/refresh semantics.
- Network screen uses native switches/buttons with 48 px rows; connect confirmation follows
  OS VPN prompt, never a custom fake prompt. Background restrictions are explained honestly.
- Haptics as in 06; reduced motion/haptics respected through system settings.
- Rotation/resizing preserves current screen, open sheet, and scroll position; remote
  desktop orientation change triggers viewport resize without dropping the session.
- HarmonyOS desktop cards/widgets are out of scope for 1.0 product surfaces unless explicitly
  listed in platform release notes; Android home-screen widgets are not in 1.x.

## 6. Acceptance scenarios (traceable IDs)

| ID | Scenario | Platforms | Key assertions |
|---|---|---|---|
| UX-01 | Sign in with password+TOTP, trust device, reload and sign in with device key | Web/Desktop | Cookie/CSRF handling, device key non-extractable, focus + error states; device-key session is not Fresh and prompts step-up on sensitive actions |
| UX-02 | Scan/open locator (with explicit Fetch bundle confirmation) and manual paste/file import of valid/expired/tampered/consumed/re-auth bundles; compare full fingerprint; cancel and error paths; already-enrolled re-bootstrap | Desktop/Harmony/Android | Locator parses only scheme `ownmesh`, host `join`, path `/v1` with ordered `s`/`b`/`f`, canonical percent-encoding, ≤512 bytes, no bundle/token/membership key in QR; no fetch before confirmation; fetch uses no cookie/token/body, validates `portal_origin==s`, `bootstrap_id==b`, recomputed full fingerprint over complete signed bytes==`f`, ≤8 KiB; lookup is non-consuming and repeat lookup returns the same signed bytes/fingerprint; manual JSON ≤8 KiB never fetches; no trust before full confirmation; no partial state; status-bearing authority keys + 32-hex `bootstrap_id` + signature under included active/retiring key validated; fingerprint mismatch/404/expired/oversize stable errors (`bootstrap_invalid`/`bootstrap_fetch_failed`); uniform 404 shows the neutral unavailable/new-bundle message without device state; transient fetch Retry only after explicit re-confirmation; schema/signature/purpose failures specific; replay shows "already used" + new bundle; reauth has no membership key; destructive re-bootstrap wipes old trust only after new state is stored |
| UX-03 | Island select, drag, reset, paginate, keyboard nav, stale freeze, reduced motion | Web/Desktop | Geometry API zero writes on traffic tick; focus restore; layout persistence |
| UX-04 | Search/filter devices; rename conflict; revoke typed-name confirm; disabled reasons | All | Empty states, conflict draft, focus after removal, i18n length |
| UX-05 | Traffic range switch, gap rendering, stale/SSE reconnect, keyboard chart + data table | Web/Desktop/mobile web | No "No data" flash; gaps not zero; accessible tooltip/table |
| UX-06 | Permission edit dirty/cancel/conflict/save; clipboard coupling; dual-role source/target pickers | All | Pickers lock while dirty; 409 keeps draft; no optimistic save; dual-role device in both lists; self-pair never offered; Fresh save prompts step-up preserving draft |
| UX-07 | Remote view → control → release → clipboard explicit → reconnect → revoke mid-session | Desktop/Harmony/Android | View mode sends no input; auth error stays in form; packaged patched noVNC sends canonical fixed SetPixelFormat (shifts 16/8/0) and only allowlisted encodings (no Continuous Updates/EnableContinuousUpdates), decodes correct red/green/blue, request pacing 60/30/15 with requested cadence vs achieved FPS labels; clipboard gating; grant change ends session |
| UX-08 | File upload/download queue, pause/resume/cancel, conflict rename/skip, limit, resume after reconnect/restart, background pause, host transfer expiry, journal `needs_reselect` | Desktop/Harmony/Android | Host allocates `transfer_id`/temp and does readback+no-replace commit; no overwrite; per-item errors; no internal temp/trash path displayed; `abort` on cancel; expired host transfer prompts Restart; malicious/mismatched transfer fails closed; missing root prompts re-selection and only matching binding/prefix resumes |
| UX-09 | Onboarding VPN permission deny/allow, two-phase join/final retries and validation, bundle replay, disabled 404 + enable/reauth or Reset enrollment, process reclaim, network switch, profile/egress update, disconnect | Harmony/Android (desktop where applicable) | Honest states; reconnect ≤5 s; no fake background claims; join link-only/final adopted IPv4+IPv6 validated; final poll retries with token (no re-consume); egress-pending final shown overlay-only then refreshes to exit available with no fake exit; disabled needs reauth bundle or reset-enrollment→pending→new enroll bundle |
| UX-10 | 320/390/768/840/1240 px, light/dark, 200% zoom/font scale, EN/ZH longest strings | Web/Desktop/mobile | No horizontal page overflow, no clipped primary actions, focus visible |
| UX-11 | Sensitive action on non-Fresh/trusted-device session: step-up, wrong password, wrong/replayed TOTP, rate limit, then success, cancel, retry-once; ordinary action no prompt; Reset enrollment on disabled invalid node | Web/Desktop/Harmony/Android | 403 `fresh_login_required` opens dialog preserving draft; wrong credentials `403 step_up_failed` and rate limit `429` stay inline, preserve session/cookie/CSRF/draft, never log out; only `401 session_invalid` returns to sign-in; password+TOTP required; trusted-device-only copy explains verification; no partial apply; cancel sends nothing; retry once; Reset enrollment requires Fresh and keeps dialog/draft on failure |
| UX-12 | Bundle lifecycle: pending consume, public lookup non-consuming, replay 409, expired, terminal erasure, reauth import, rotate-token, rotate-credential metadata only, disable, proxy-only/valid-overlay enable → reauth bundle, invalid-node enable `409 device_state_invalid` → Reset enrollment → pending → new enroll bundle, revoked terminal | Desktop/Harmony/Android + Web console | Consumed atomically only on first `/sub` with header (lookup never consumes, never extends expiry, and returns identical signed bytes/fingerprint); "bundle already used" + new bundle; uniform lookup 404 neutral unavailable guidance after consume/expiry/supersede/revocation/erasure or non-serviceable device, with no device state; no token after one-time screen; reauth replaces token without re-enrollment; disable stops polling; enable requires reauth bundle; never offer Enroll on disabled device; Reset enrollment (disabled overlay invalid node only) clears credentials/keys/certs/grants/addresses and returns same id/name to pending, then Enroll yields new one-time bundle; revoked offers no lifecycle recovery |
| UX-16 | Compact locator and public bootstrap lookup safety: malformed/duplicate/unknown query/reordered params/legacy link/oversized URL; s/b/f mismatch; fingerprint mismatch; lookup uniform 404/expired/consumed/superseded/erased/revoked/disabled; network/TLS/429/oversize; repeat lookup across restart/authority rotation; manual JSON paste/file 8 KiB; re-bootstrap destructive flow | Desktop/Harmony/Android (parser shared in Go/TS/Kotlin) | Single Q/H QR encodes only the ≤512-byte locator; no bundle/token/membership key in QR; no network before explicit "Fetch bundle"; fetch GET no cookie/token/body/redirect/proxy over protected physical socket; repeat lookup returns identical signed bytes/full fingerprint and never consumes/extends; 404 shown with one neutral unavailable/new-bundle message and no device-state oracle; transient failure Retry only explicit after re-confirmation; any mismatch/error stores no trust and leaves existing enrollment intact; manual JSON never fetches and >8 KiB rejected; full confirmation before storage; legacy locator rejected; admin/internal/ops/egress never serve lookup |
| UX-13 | Journal re-selection after restart, permission loss, wrong folder/file, binding/prefix mismatch, host transfer expiry/mismatch, orphan cleanup | Desktop (mobile where runnable) | Paths and temp identifiers never shown from journal metadata/UI; host `resume`/`status` same-principal only; expired/mismatched host transfer shows Restart and restarts from zero; malicious response generic fail-closed; `needs_reselect` prompt; resume only on matching binding/prefix; bounded cleanup notice |
| UX-14 | Dual-role permissions and host enrollment: same computer in source+target lists, self-pair blocked, infrastructure/proxy-only excluded, enroll-target on client/target, certificate revision + `certificate_id`, rotation | Web/Desktop (host-agent on Windows/Linux) | Never self-pair; eligible dual-role device in both pickers; enrollment available on active client/target; rotation issues higher revision; ID shown as hex identifier not order |
| UX-15 | Restore quarantine banner and blocked actions; clients/hosts fail closed on unknown keys/reverse status transition/equivocation/lower revision; operator reconciliation then re-enrollment | Web console + Desktop | Banner persistent/non-dismissible; data-plane/grant/signing actions disabled with reason; clients show fail-closed and require new bundle; routine rotation within overlap/catch-up support window recovers automatically without prompting or bundle; no trust-on-first-use; witness signatures never expand trust; high-water marks not reset |

Automated mapping and CI layers are defined in `12-quality-testing-release.md`; visual
tokens/components are tested against `06-design-system.md`.
