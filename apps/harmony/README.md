# OwnMesh for HarmonyOS

Native HarmonyOS Stage-model client (ArkTS + ArkUI V2) for OwnMesh 1.0.0. The app is a
first-party client of a self-hosted OwnMesh instance: it onboards with a one-time
bootstrap bundle, runs the VPN through a VPN extension, manages devices / grants /
sessions on the overlay-only admin origin, and defines the native boundary for the shared
Go engine (`packages/remote-go`) and the sing-box kernel.

Bundle name `test.ownmesh.app` (example/test; rename to the release namespace before
publishing), vendor `OwnMesh`, version `1.0.0` read from repository `VERSION`.

## Status at a glance

| Area | State in this build | Evidence |
|---|---|---|
| Stage-model project, AppScope, entry HAP, resources, icons, licenses | Implemented | `tools/check-project.mjs` (13 checks) |
| Unsigned debug HAP compile (`assembleHap`) | **Built locally on 2026-12-14** | `BUILD SUCCESSFUL`, 2,343,458 bytes, SHA-256 `ca8e5c81246b41a3ecc31a015ddd85e8145847c18e35df2f52f2b61a740d2234` |
| ArkUI pages: onboarding, sign-in, overview, devices, security, remote, files, settings + overlays | Implemented, compiled | `entry/src/main/ets/features/*`, `components/*` |
| Pure domain logic (locator, bundle rules, fingerprint, state machines, grants, remote pacing, transfers, polling, problems) | Implemented + Node-tested against frozen contract vectors | `tests/core.test.mjs` (14 tests, 14 pass) |
| i18n (en + zh-CN, 592 logical strings, 2 plural families) and design tokens generators | Implemented; drift-checked | `tools/gen-i18n.mjs --check`, `tools/gen-tokens.mjs --check` |
| E2E against a control plane | **Not performed** (no server/session in this environment) | — |
| Go `remote-go` trust / RFB / files engines via NAPI | **Not linked** — fail-closed stubs; contract only | `services/NativeBridge.ets`, `entry/src/main/cpp/` |
| sing-box VPN kernel | **Not linked** — VPN extension is a fail-closed no-op; UI never reports connected in real mode | `services/VpnController.ets`, `ets/vpn/OwnMeshVpnAbility.ets` |
| HUKS P-256 pairing/SSH keys | **Not implemented** — device-key sign-in/registration disabled with explanation | `features/SignInView.ets` |
| Real device / emulator run, screenshots, HDC install | **Not performed** (no device/emulator used) | — |
| Release signing | **Not present by design** — official HAPs are signed offline (ADR-0010) | `signingConfigs: []` |

Nothing in this directory claims that remote desktop, file transfer, VPN, or trust
verification works end to end. Those paths are implemented to the service boundary and
fail closed until the native libraries exist.

## Open and build in DevEco Studio

1. Install DevEco Studio 26.0.1 (bundled SDK `HarmonyOS 26.0.1`, API 26) and make sure
   the HarmonyOS SDK is installed. This project was built with:
   - DevEco Studio `26.0.1.450` (`DS-261.23567.138.36.2601450`)
   - hvigor `6.26.22`, ohpm bundled with DevEco Studio
   - `compatibleSdkVersion` `6.1.1(24)`, `targetSdkVersion` `26.0.0`, `runtimeOS: HarmonyOS`
2. In DevEco Studio choose **File → Open** and open `apps/harmony` (the folder containing
   `build-profile.json5`, `AppScope/`, and `entry/`). Let DevEco sync / run
   `ohpm install --all` (the project has no external ohpm dependencies, so this is
   offline-friendly).
3. Build the unsigned HAP from the command line (PowerShell; no absolute paths are
   stored in the script):

   ```powershell
   $env:DEVECO_STUDIO_HOME = '<DevEco Studio installation>'
   pwsh -File tools/build-hap.ps1
   # optional: -OutDir <dir> copies OwnMesh-unsigned.hap; -SdkHome overrides the SDK path
   # artifact: entry/build/default/outputs/default/entry-default-unsigned.hap
   ```

   Or directly:

   ```powershell
   ohpm install --all
   hvigorw --mode module -p product=default -p module=entry@default --no-daemon assembleHap
   ```

4. Running on a device/emulator requires a debug signature (DevEco Studio automatic
   signing with your own developer certificate or a local debug profile). No signing
   material is stored in this repository, and `build-profile.json5` intentionally has
   `signingConfigs: []`. Official artifacts are signed only in the offline release
   signing environment (ADR-0010).
5. Deep links: `ownmesh://join/v1?s=...&b=...&f=...` are declared in `module.json5`
   (`ohos.want.action.viewData`). Opening one only validates the locator locally and
   shows the review screen; no request is made until the user taps **Fetch bundle**.

## What is implemented

### Pages and flows

- **Onboarding** (`features/OnboardingView.ets`, `core/bootstrapLocator.ts`,
  `core/bundleRules.ts`, `core/onboardingMachine.ts`, `services/BootstrapService.ets`,
  `services/TrustService.ets`)
  - Entry: QR scan (ScanKit, `ohos.permission.CAMERA`, in-use only), paste locator,
    manual JSON paste or file pick (≤ 8 KiB), and — only in Preview data — a clearly
    labelled simulation entry.
  - Locator review: canonical `ownmesh://join/v1?s=&b=&f=` validation before any
    network access (ASCII ≤ 512 bytes, exact `s,b,f` order, canonical percent-encoding,
    `b` 32 hex, `f` 64 hex, portal origin host, 8×4 uppercase fingerprint summary, full
    fingerprint copyable, destructive re-bootstrap warning when already enrolled).
  - Explicit **Fetch bundle**: only after confirmation, `GET <s>/api/v1/bootstrap/<b>`
    with redirects/proxies disabled, no cookies/auth/body, 8 KiB cap. Uniform 404 shows
    one neutral “Bundle unavailable” message with no retry loop.
  - Full confirmation: size/structure/binding/fingerprint/expiry/signature checks,
    purpose, device name/ID/kind, instance, admin/portal/internal origins, Headscale
    URL, expiry, authority keys with status, host-policy/ticket keys. Continue is
    disabled unless the native signature check succeeds.
  - Two-phase apply state machine: enroll overlay → join profile (`X-OwnMesh-Bootstrap`
    consumed on first `/sub` fetch) → VPN up → poll final profile (target ≤ 60 s, then
    `pending_activation` with retry, never a second node) → atomic switch → **restart
    VPN on final profile** → sign in; `proxy_only` is single phase (no join/polling);
    `reauth` refreshes the final profile without re-enrolling; `egress_available:false`
    yields “Connected · Overlay only”; 409 `bootstrap_consumed` and uniform-404
    disabled stop the attempt with neutral copy; `403/404` never store trust.
  - Real apply fails closed before storing anything while the VPN kernel is not linked
    (`vpn_not_linked`); the trust state and subscription token are written to the
    Asset Store only after signature verification and only on the linked path.
- **Sign-in** (`features/SignInView.ets`): admin password + TOTP, restore-quarantine
  banner with non-dismissible explanation, disabled device-key sign-in and key
  registration with explicit “needs native HUKS signer” copy.
- **Overview** (`features/OverviewPage.ets`): brand hero (Orbit wordmark, “Own your
  mesh.”), status summary cards (VPN, devices, exit/traffic, security, quick actions),
  and the orbital device island (hub + peripheral chips positioned on rings) with an
  accessible text/list fallback; stale data is labelled with its fetch time.
- **Devices** (`features/DevicesPage.ets`, `components/Overlays.ets`): search, grouped
  list (this device, managed hosts, sources & clients, other), adopted addresses or
  pending/quarantine text, status pills (online / stale / offline / pending / disabled),
  detail sheet with copy address, rename, enable/disable, revoke (typed immutable name
  confirmation), reset enrollment (offered only after enable returns `409
  device_state_invalid` with `recovery:"reset-enrollment"`), rotate token, rotate
  credential, enroll; one-time bundle sheet shows locator/JSON with copy buttons,
  expiry, fingerprint and memory-only warning. Fresh actions open the step-up dialog
  and keep all drafts; only `401` returns to sign-in. Create-device sheet validates the
  slug rule and sends `Idempotency-Key`.
- **Security** (`features/SecurityPage.ets`): directional grant summary and editor
  (remote deny/view/control, files deny/read/write, clipboard toggle enabled only with
  control and auto-cleared otherwise), Save (Fresh), policy revision, trusted device
  keys with revoke (Fresh), sessions list with current/Fresh pills and revoke/self
  sign-out.
- **Remote desktop** (`features/RemotePage.ets`, `core/remote.ts`): target list from
  grants, session states, stable error mapping (`password_required`, `vnc_auth_failed`,
  `policy_denied`, `lease_expired`, `unsupported_pixel_format`, `host_key_mismatch`,
  `grant_denied`, `transport_lost`, `engine_not_linked`), view-only vs controlling
  ownership, requested-cadence presets Smooth 60 / Balanced 30 / Low 15 per second with
  separate “achieved FPS — not measured” label, touchpad gestures (one-finger move,
  tap click, two-finger scroll), special keys, clipboard copy/paste gated by
  control+clipboard. The RFB surface is an explicitly labelled placeholder: **no
  frames are shown or claimed** because the Go engine is not linked.
- **Files** (`features/FilesPage.ets`, `core/transfers.ts`): target picker, local
  folder root (opaque token), remote listing placeholder, transfer queue
  (upload/download/pause/resume/cancel/retry/remove, pause-all/resume-all, rate limit
  256 KiB/s–10 MiB/s, one active upload + one active download, depth 32), no-overwrite
  conflict prompt (Rename / Skip / Cancel — validated, never overwrites),
  `needs_reselect` prompt with Reselect / Cancel, host `ownmesh-transfer` semantics
  (opaque host `transfer_id`, client never supplies or displays host temp paths, cancel
  sends host abort for uploads). Real mode moves no bytes without the engine.
- **Settings / About** (`features/SettingsPage.ets`): account and session freshness,
  sign out, theme (System / Light / Dark via `setColorMode` + generated light/dark
  color resources), language (System / English / 简体中文), Preview data toggle,
  instance origins / `headscale_url` / device / token presence (token never shown),
  clear VPN state, forget-this-network, version, license, unsigned-build notice, native
  engine status, GPL notice.

### Responsive layout

`pages/Index.ets` switches from a bottom tab bar (overview, devices, remote, files,
settings) on compact/medium widths to a navigation rail (adds security) from the
expanded breakpoint (840 vp). Content max-widths: 1280 vp data pages, 1240 vp overview.
Glass is limited to navigation (`om_glass_nav` + `backdropBlur`); all data sits on solid
surfaces.

### Services

| File | Responsibility |
|---|---|
| `services/AppStore.ets` | Single `@ObservedV2` store (`@Trace` slices) and all UI actions; `@ObservedV2` helper states in `OnboardingUi.ets` |
| `services/HttpTransport.ets` | `@kit.NetworkKit` http wrapper: redirects/proxies disabled, size cap, timeouts, cookie capture, machine error codes |
| `services/ApiClient.ets` | `ControlApi` + `HttpControlApi`: session/step-up/logout, devices/actions (Idempotency-Key), access rules, trusted devices, sessions, overview, inventory; in-memory `SessionMemory` (cookie + CSRF, never persisted) |
| `services/BootstrapService.ets` | Portal-only bootstrap lookup and `/sub/{token}` profile fetch with `X-OwnMesh-Bootstrap`, ETag and uniform 404 handling |
| `services/TrustService.ets` | Trust state from confirmed bundle; Asset Store persistence; native trust verification (fail-closed) |
| `services/SecureStore.ets` | Asset Store secrets (`DEVICE_FIRST_UNLOCKED`, `SYNC_TYPE.NEVER`, no plaintext fallback) + Preferences for non-secret UI prefs |
| `services/VpnController.ets` | VPN boundary (`UnlinkedVpnController` fails closed; `PreviewVpnController` is preview-only) |
| `services/NativeBridge.ets` | remote-go NAPI contract and `NotLinkedNativeBridge` |
| `services/Platform.ets` | Clipboard, document picker (8 KiB read cap), folder picker, ScanKit QR |
| `services/I18n.ets`, `services/ThemeService.ets` | Runtime catalog lookup/plurals; theme application |
| `services/Models.ets`, `services/Json.ets` | API v1 view models and defensive parsers (server prose never rendered) |
| `services/PreviewApi.ets`, `services/Fixtures.ets` | Synthetic in-memory `ControlApi` for Preview data only |
| `core/*.ts` | Platform-free logic: SHA-256, canonical JSON, locator, bundle rules, onboarding reducer, problem dispatch, grants, devices, remote pacing/encodings/errors, transfer queue, polling coordinator, formatters |

`contracts/api/openapi.json` is still a placeholder (`contracts/api/README.md`), so API
model parsing follows `docs/design/02` §4.2 field names and ignores unknown fields; it
must be re-verified against the exported OpenAPI document when the control plane lands.

### Design system and i18n generation

- `contracts/design/tokens.json` is the only token source. `tools/gen-tokens.mjs` emits
  `resources/base/element/color.json`, `resources/dark/element/color.json` (36 roles
  each, including glass fallbacks) and `ets/theme/Tokens.ts` (spacing, radii, type
  scale, touch sizes, motion, breakpoints). `--check` fails on drift.
- `contracts/i18n/{en,zh-CN}.json` plus `i18n/extra-{en,zh-CN}.json` feed
  `tools/gen-i18n.mjs`, which enforces key/placeholder/plural parity and emits
  `resources/{base,en_US,zh_CN}/element/string.json`, `plural.json` (English
  `one`/`other`, Chinese `other`) and `ets/i18n/catalog.ts` for runtime lookups. 592
  logical strings, 2 plural families. Server messages are never rendered; problem codes
  map through `core/problem.ts`.
- Brand assets are copied byte-for-byte from `design/brand` (Orbit mark, wordmark,
  adaptive light/dark icon layers); the small 24-px navigation glyphs are generated
  plain stroke icons (`tools/gen-icons.mjs`) and are not brand marks.

## Security and trust boundaries

- **No compiled identity**: origins, `headscale_url`, DNS rules, authority keys, and
  tokens come only from a validated bootstrap bundle at runtime.
- **Onboarding order**: strict size/JSON/schema/unknown-field check → `v=1` → locator
  binding (`portal_origin`, `bootstrap_id`, full fingerprint over the complete signed
  bundle including `signature`) → canonical distinct origins and subscription URL
  binding → status-bearing authority keys (signer must be `active`/`retiring`) →
  expiry/clock skew → **native Ed25519 verification** → full confirmation → apply.
  Any failure stores nothing and keeps existing enrollment.
- **Fail closed**: `NotLinkedNativeBridge` returns `native_not_linked`;
  `UnlinkedVpnController` returns `vpn_kernel_not_linked`; there is no “trust anyway”
  control or bypass method.
- **Storage**: secrets (trust state, subscription token) and future profile pointers /
  journal keys belong in the Asset Store with device-first-unlock, no sync, no backup;
  UI preferences only in Preferences; session cookie/CSRF and pending onboarding
  locator/bundle live in memory only. One-time bundles and locators are cleared from
  memory when their sheet/flow closes and are never logged.
- **Step-up**: `403 fresh_login_required` opens the shared dialog with the action name
  and keeps drafts; `POST /api/v1/session/step-up` is retried once on success;
  `403 step_up_failed` and `429 rate_limited` stay inline with the session intact; only
  `401 session_invalid` expires the session and clears protected UI state.
- **Grants**: `remote=control` is required for input and clipboard; view-only sessions
  cannot send pointer/key/clipboard; clipboard is explicit, NUL-free, ≤ 64 KiB UTF-8.
  RPC input gating is enforced in `core/grants.ts` and again expected in the Go engine.
- **Remote semantics**: canonical 20-byte `SetPixelFormat` (32 bpp, depth 24,
  little-endian, true-colour, shifts 16/8/0), allowlisted encodings `[0,1,5,7,-223,
  -308,-312]`, rejection of Continuous Updates `-313`, Tight JPEG/PNG subencodings
  (`0x09/0x0A`), ZRLE/TRLE and unknown encodings, request pacing 60/30/15, achieved FPS
  measured separately. These rules are unit-tested; the RFB transport is not linked.
- **Files**: no-overwrite is authoritative on the host; client conflicts prompt
  Rename/Skip/Cancel; upload cancel returns the host `transfer_id` for `abort`;
  `needs_reselect` clears the host transfer id when the binding does not match; host
  `.ownmesh-part-*`/`.ownmesh-trash*` names are rejected in display names and ids.

## Native bridge and Go engine contract

The full contract is in `entry/src/main/cpp/README.md` with the NAPI surface in
`entry/src/main/cpp/types/libownmeshremote/Index.d.ts`. Summary:

- `packages/remote-go` (Go, ADR-0006, docs/design/09 §2.2) builds `libownmeshremote.so`
  via `-buildmode=c-shared`; a thin C++ NAPI shim exposes JSON-envelope control calls
  and binary hot paths. Session handles carry generations; callbacks are registered
  once, run outside engine locks, and are rejected after close; panics become error
  codes; file descriptors are borrowed and duplicated by the engine while the caller
  always closes its own fd.
- ArkTS consumes it only through `NativeBridge` (`trust()`, `remote()`, `files()`),
  which currently returns `native_not_linked` for every call. `setNativeBridge()` is
  the single composition point for a future NAPI-backed implementation.
- Trust verification (`trustVerifyBundle`, `trustVerifyInventory`,
  `trustSignPairingChallenge`) is mandatory for onboarding and inventory-based
  security decisions; the ArkTS structural validator is a pre-check, never a substitute.
- The sing-box kernel runs only in the VPN extension process (`OwnMeshVpnAbility`,
  `type: "vpn"`, not exported) through a Want + transaction generation and an atomic
  snapshot/lock contract; the UI process never loads the kernel library.
- HUKS P-256 pairing and SSH sign-only keys are not implemented; the sign-in buttons
  that depend on them are disabled with explicit copy.

## Preview data mode (design review only)

Preview data is an opt-in toggle in Settings (persisted in Preferences) that shows
synthetic devices, traffic, grants, trusted keys, and sessions using
`*.ownmesh.preview.test` origins and documentation-style `100.64.x` addresses. Every
screen shows a “Preview data” pill/banner, and:

- no control-plane request, VPN connection, remote session, or file transfer happens;
- the synthetic `ControlApi` accepts any non-empty password/code for sign-in and
  step-up locally (stated in the dialog), simulates Fresh gating and device lifecycle
  including `409 recovery=reset-enrollment`, and produces synthetic preview bundles
  whose signature is a fixed placeholder (never accepted outside preview);
- onboarding in Preview data is simulated locally (`PreviewTrustVerifier` +
  `PreviewVpnController`, steps advance on a timer, clearly labelled) and writes
  nothing to the Asset Store;
- remote desktop and files remain not linked even in Preview; file queue states
  (progress, conflict, needs_reselect) are simulated in local data.

Turning Preview data off reloads the real stored trust state and returns to the
sign-in or onboarding gate. Preview mode is not a substitute for the native engines.

## Build and verification evidence

Environment: Windows, DevEco Studio `26.0.1.450` with its bundled SDK `HarmonyOS 26.0.1`
(API 26), hvigor `6.26.22`, JDK from DevEco `jbr` (25.0.2), system Node `v24.22.3`. Point
`DEVECO_STUDIO_HOME` at your own DevEco Studio installation; no absolute tool path is stored
in this repository.

Commands and results (run from `apps/harmony` unless noted):

| Command | Result |
|---|---|
| `node --import ./tests/register.mjs --test tests/core.test.mjs` | **14 tests, 14 pass, 0 fail** |
| `node tests/check-project.mjs` | **project check ok: 13 checks passed** |
| `node tools/gen-i18n.mjs --check` | **ok: 592 logical strings, 2 plural families, 7 files current** |
| `node tools/gen-tokens.mjs --check` | **token check ok** |
| `ohpm install --all` | exit 0 (no external dependencies) |
| `hvigorw.bat --mode module -p product=default -p module=entry@default --no-daemon assembleHap` | **BUILD SUCCESSFUL** (CompileArkTS, CompileResource, PackageHap, SignHap skipped: unsigned) |
| `pwsh -File tools/build-hap.ps1` with `DEVECO_STUDIO_HOME` set | exit 0, `Unsigned HAP: entry/build/default/outputs/default/entry-default-unsigned.hap`, size **2,343,458 bytes**, SHA-256 `ca8e5c81246b41a3ecc31a015ddd85e8145847c18e35df2f52f2b61a740d2234` |

Artifact inspection (`tar -tf` on the unsigned HAP): 30 entries including `module.json`,
`resources.index`, `ets/modules.abc`, base/dark media (brand SVGs, PNG app icon layers,
navigation icons), `resources/rawfile/licenses/LICENSE`, and **no `.so` files**. The
only build warnings are `No signingConfig found for product default` (expected for the
unsigned build), `READ_PASTEBOARD` advisory for the explicit clipboard read path, and an
unused-exception-handling advisory in `HttpTransport.ets`.

Not run: real device or emulator install (`hdc` exists in the SDK, but no device/emulator
was started), Previewer UI smoke, E2E network tests, native NAPI boundary tests. The
compiled HAP is proof of compilation and packaging only, not of runtime behavior.

## Tests and checks

```powershell
# Pure logic tests (Node 22.15+/24; uses a test-only ESM resolve hook for extensionless .ts imports)
node --import ./tests/register.mjs --test tests/core.test.mjs

# Static project consistency (version, bundle id, manifest, resources, i18n keys/parity,
# design tokens, brand asset provenance, no linked native libs, SPDX headers, no secrets)
node tests/check-project.mjs

# Generated-file drift checks
node tools/gen-i18n.mjs --check
node tools/gen-tokens.mjs --check
```

`tests/core.test.mjs` covers: SHA-256 vectors, canonical JSON, **all frozen locator
vectors (valid and invalid)**, **all frozen bundle vectors** (fingerprint, signing
input, canonical bytes, locator binding, manual mode), negative bundle cases (tamper,
unknown fields, expiry, oversize, missing/extra conditional fields, duplicate kids,
no signing authority, subscription binding, signature format), onboarding state machine
(two-phase, overlay-only, proxy_only single phase, reauth, 409 consumed stop, uniform
404 disabled, pending activation at 60 s with retry, missing native trust blocked,
preview ticks), problem dispatch (step-up inline 403/429 vs 401 expiry), grants and
input gating, clipboard limits, device actions/Fresh classes/enable recovery, RFB
pixel format/encodings/cadence/auto hysteresis, transfer queue conflicts/reselect/
concurrency/host-temp rules, polling backoff/Retry-After/staleness/one-in-flight, and
formatters. HarmonyOS device unit tests (Hypium) are not added or run because they
require a device/emulator and the `@ohos/hypium` dependency was deliberately not fetched.

## Not done / not verified (honest gaps)

- No real control-plane or portal requests were exercised: API parsing, step-up, device
  actions, access saves, and bootstrap/portal fetches are compile-checked and logic-
  tested only.
- Trust signature verification, signed-inventory verification, and pairing-key signing
  are not available (Go trust module not linked); real onboarding stops at
  `vpn_not_linked`/`native_not_linked` with nothing stored.
- VPN start/stop Wants, profile validation in the extension, snapshot/lock contract,
  and network rebind are not implemented beyond the fail-closed extension stub.
- Remote desktop pixels/input/clipboard and file transfers are not functional without
  `libownmeshremote.so`; RFB SetPixelFormat/SetEncodings are only sent on the linked
  path and are not exercised on wire here.
- HUKS keys, Asset-Store-backed profile pointers, journal locator AEAD registry,
  desktop-password binding, and background dataTransfer continuous task are not
  implemented.
- `contracts/api/openapi.json` does not exist yet; models follow `docs/design/02` and
  need regeneration/validation once the API lands.
- App-level English/Chinese switching uses the in-app catalog; system resource strings
  for module/ability labels follow the device locale only. `READ_PASTEBOARD` permission
  is not requested (clipboard read fails gracefully with an inline message).
- No UI instrumentation, screenshot, accessibility audit at 200% font scale, or
  performance measurement was run.
- Multi-module HAR split (`libs/core-domain`, `libs/i18n`, ... from docs/design/09 §3.1)
  is not done; pure domain logic lives in `entry/src/main/ets/core/*.ts` so Node tests
  run without platform mocks (H0 of the migration table), while features/pages remain
  in `entry`.

## Release gate and licensing

- **Mandatory release gate (ADR-0010, docs/design/13 §6, docs/design/09 §3.6, §8.3):**
  every release tag MUST run the **unsigned HAP build** on the protected self-hosted
  Windows runner/build machine, producing the unsigned HAP with SHA-256 hashes,
  CycloneDX SBOM/provenance, third-party notices, and corresponding-source manifests.
  Missing tag-build evidence is **BLOCKED**, never a pass or waiver. PR checks are
  static only; optional nightly smoke builds are a separate non-gating lane.
- Official HAP signing happens only in the offline/air-gapped release-signing
  environment or organization HSM/hardware token. At launch the single maintainer signs
  with an offline hardware token; this process must not claim two-person or dual
  control while only one maintainer exists. Two-person custody becomes mandatory once a
  second maintainer is appointed. Signing material never enters CI, PR runners, or the
  repository; the publish job only verifies and publishes.
- **License:** GPL-3.0-or-later. Every source file carries an SPDX identifier; the
  repository `LICENSE` is bundled at `entry/src/main/resources/rawfile/licenses/LICENSE`
  (byte-identical, checked). Brand assets are copied verbatim from `design/brand`; no
  third-party libraries are bundled in this HAP yet. When `libownmeshremote.so` and the
  sing-box kernel are added, their complete third-party notices, SBOM entries, and
  checksummed license rawfiles become mandatory before release.
