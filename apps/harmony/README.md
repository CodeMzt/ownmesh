# OwnMesh for HarmonyOS

The HarmonyOS Stage-model client uses ArkTS and ArkUI V2. It includes the onboarding
and management flows for a self-hosted OwnMesh instance. The standard unsigned HAP
links only the narrow offline bootstrap verifier (`libmeshremote.so` +
`libownmeshremote.so` for `arm64-v8a` and `x86_64`), keeping remote desktop, files,
and the sing-box VPN kernel disabled (`ENGINE_STATUS = 'bootstrap_verifier_only'`).
The separate `arm64-v8a` tablet VPN trial registered two distinct HUKS P-256
keys and used the login key to open an authenticated session on real hardware.
Remote SSH authentication with the second key still needs the native engine.

Bundle name `test.ownmesh.app` (example/test; rename to the release namespace before
publishing), vendor `OwnMesh`, version `1.0.0` read from repository `VERSION`.

## Status at a glance

| Area | State in this build | Evidence |
|---|---|---|
| Stage-model project, AppScope, entry HAP, resources, icons, licenses | Implemented | `tests/check-project.mjs` (14 checks) |
| Unsigned HAP build (`assembleHap` / `tools/build-hap.ps1`) | **Passed (unsigned only, not release signing)** | Real unsigned HAP build passes on the DevEco toolchain; earlier optional verifier/checker HAP artifacts remain separate |
| ArkUI pages: onboarding, sign-in, overview, devices, security, remote, files, settings + overlays | Implemented, compiled | `entry/src/main/ets/features/*`, `components/*` |
| Pure domain logic, including profile validation, materialization, signed-inventory, host-policy and ticket golden vectors and RFB session/event lifecycle | Node/TS tests with frozen contract vectors and synthetic profiles | `tests/*.test.mjs` (`node --import ./tests/register.mjs --test "tests/*.test.mjs"`; latest local result: **64 tests passed**) |
| i18n (en + zh-CN, 596 logical strings, 2 plural families) and design tokens generators | Implemented; drift-checked | `tools/gen-i18n.mjs --check`, `tools/gen-tokens.mjs --check` |
| E2E against a control plane | **Not performed** (no server/session in this environment) | — |
| Go trust / RFB / files via NAPI | Standard HAP links only the narrow bootstrap verifier (`engineVersion` + `trustVerifyBundle`, typed by `entry/src/main/cpp/types/libownmeshremote-verifier`). RFB/files/inventory/signing remain unlinked (`NotLinkedNativeBridge`); 8.5b RFB NAPI/presenter stays isolated to the disposable fixture HAP | `services/BootstrapVerifier.ets`, `services/NativeBridge.ets`, `pages/RemoteSurface.ets`, `entry/src/main/cpp/` |
| Native verifier | `GOOS=openharmony` arm64-v8a and x86_64 ELF checks passed, including packaged library hashes. The separate Linux link probe remains available | [Pins, builds and runtime limits](entry/src/main/cpp/README.md) |
| Configuration-only libbox diagnostic | Windows host validation and two OpenHarmony ELF checks passed. An isolated check-only HAP packages its own NAPI bridge | [Sources and tests](entry/src/main/cpp/README.md#offline-configuration-diagnostic) |
| sing-box VPN kernel | **Not linked in standard HAP** — extension is a fail-closed stub (`UnlinkedVpnController`); the separate `arm64-v8a` debug trial enrolled, reconnected and routed traffic on a physical tablet | `services/VpnController.ets`, `ets/vpn/OwnMeshVpnAbility.ets`, `tools/stage-vpn-tablet.py` |
| HUKS P-256 pairing/SSH keys | Registered `admin_login` + `ssh_access` and verified device-key sign-in on a tablet | `services/HuksPairing.ets`, `services/AppStore.ets`, `features/SignInView.ets`, `features/SecurityPage.ets` |
| Real device / emulator run, screenshots, HDC install | HarmonyOS 6.1.1 (API 24) x86_64 emulator: fixture HAP install/launch, Raw/Tight first frame, close/reopen x4 and XComponent destroy/rebuild passed; raw logs/screenshots/wire traces under `$OWNMESH_EVIDENCE_BASE/harmony/<UTC>/SHA256SUMS`. A debug-signed arm64 tablet also ran the separate VPN trial | `tools/emulator-rfb-test.py` |
| Release signing | **Not present by design** — official HAPs are signed offline (ADR-0010) | `signingConfigs: []` |

The tablet trial covers networking. Remote desktop and file transfer still need
the production engine, host identity binding and hardware tests.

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
   $env:OWNMESH_HARMONY_TOOLS = '<tools directory containing ohos-go>'
   # or set $env:OWNMESH_OHOS_GO directly; builds & audits arm64-v8a + x86_64 verifier
   powershell -NoProfile -File tools/build-hap.ps1
   # optional: -OutDir <dir> copies OwnMesh-unsigned.hap + metadata + SHA256SUMS
   # artifact: entry/build/default/outputs/default/entry-default-unsigned.hap
   ```

   `tools/build-hap.ps1` calls `tools/build-standard-hap.py`, which rebuilds and audits
   `libmeshremote.so` and `libownmeshremote.so` via `tools/check-native-abi.py`, stages a
   clean temporary copy with Go/module notices, runs `ohpm`/`hvigorw` with `-Staged`, and
   verifies dual-ABI ELF metadata, digests, notices, manifest permissions/deep link/VPN
   extension, `ets/modules.abc` bindings, and absence of fixture markers or signing files.
   Tracked `entry/libs` stays absent and `entry/src/main/resources/rawfile/licenses/LICENSE`
   stays clean. Manual JSON/file import (`Platform.pickTextFile`) routes through the
   main onboarding validator and requires a manually entered independent 64-hex
   fingerprint (`onboardingManualFingerprint`), failing closed with
   `independent_fingerprint_required` when absent or invalid. The optional diagnostic
   builders (`tools/build-verifier-hap.py`, `tools/build-rfb-fixture-hap.py`) remain
   isolated and pass `-Staged` with the sync verifier disabled in `kernel-check` and
   `rfb-fixture`.

4. For local debug auto-signing in DevEco Studio, export a standalone unsigned
   project outside the repository (reusing audited prebuilt `arm64-v8a`/`x86_64`
   libraries and notices without touching `build-hap.ps1` or copying signing config):

   ```powershell
   python -B tools/build-standard-hap.py --ohos-go "$env:OWNMESH_HARMONY_TOOLS\ohos-go" --export-dir <export-dir-outside-repo>
   ```

   The target path must not already exist and must sit outside this repository. Open
   that exported folder in DevEco Studio, let it sync, and enable automatic debug
   signing locally under **File → Project Structure → Signing Configs** (do not copy
   signing material back into the repository).

   **Optional `arm64-v8a` tablet VPN trial staging (NOT part of the standard HAP):**
   The standalone trial flow keeps the standard bootstrap verifier, strips `x86_64`,
   links `libownmeshvpn.so` + `libownmeshvpn_napi.so`, registers local types/notices,
   copies `tools/vpn-napi/{VpnPlatform,OwnMeshVpnAbility}.ets`, and flips
   `VPN_RUNTIME_LINKED` to `true` only inside the fresh out-of-repo staged copy
   (rejecting `.sign`/key files and non-empty `signingConfigs`). Shortest full build
   sequence (from `apps/harmony`; run Go builds serially with `GOMAXPROCS=2` and `-p=1`):

   ```powershell
   python -B tools/build-vpn-runtime.py --ohos-go <ohos-go> --reference <singbox_harmony> --sdk <deveco-sdk> --gopath <gopath>
   python -B tools/vpn-napi/build.py --sdk <deveco-sdk> --vpn-lib-dir build/vpn-runtime --out build/vpn-runtime --abi arm64-v8a
   python -B tools/build-standard-hap.py --ohos-go <ohos-go> --export-dir <standard-export-dir>
   python -B tools/stage-vpn-tablet.py --project <standard-export-dir> --out-dir <tablet-trial-dir> --sdk <deveco-sdk>
   # After building the unsigned HAP in DevEco/Hvigor:
   python -B tools/stage-vpn-tablet.py --verify <unsigned-hap> --manifest <tablet-trial-dir>\stage-manifest.json --sdk <deveco-sdk>
   ```

   Use a local DevEco debug signature on the staged project. Verify the resulting
   signed HAP against the same manifest before installation. On a physical tablet
   the first enrollment entered mesh-only mode. Disconnect to change modes.
   **Connect to mesh** keeps default routes on the physical link and strips exit
   credentials and tunnel DNS from the running configuration. **Connect with exit
   routing** opts into the advertised exit. A reconnect fetches a fresh final
   subscription using stored trust and never replays the enrollment key.

   The VPN extension resolves infrastructure on the physical link and binds its
   own sockets there. When the exit and portal share a host, the exit may be unable
   to call back to itself. The portal's direct TCP exception requires a matching
   physical IP, port and TLS name. Check the anonymous overlay session read, portal
   discovery and a separate public HTTPS read alongside per-device exit counters.
   Verify login separately. Disconnect before changing physical networks and
   reconnect after the switch. Automatic handover, remote desktop and file transfer
   remain unverified.

5. Running on a device/emulator requires a debug signature (DevEco Studio automatic
   signing with your own developer certificate or a local debug profile). No signing
   material is stored in this repository, and `build-profile.json5` intentionally has
   `signingConfigs: []`. Official artifacts are signed only in the offline release
   signing environment (ADR-0010).
6. Deep links: `ownmesh://join/v1?s=...&b=...&f=...` are declared in `module.json5`
   (`ohos.want.action.viewData`). Opening one only validates the locator locally and
   shows the review screen; no request is made until the user taps **Fetch bundle**.

## What is implemented

### Pages and flows

- **Onboarding** (`features/OnboardingView.ets`, `core/bootstrapLocator.ts`,
  `core/bundleRules.ts`, `core/onboardingMachine.ts`, `services/BootstrapService.ets`,
  `services/TrustService.ets`)
  - Entry: QR scan (ScanKit, `ohos.permission.CAMERA`, in-use only), paste locator,
    manual JSON paste or file pick (≤ 8 KiB) paired with a manually entered
    independent 64-hex fingerprint (`independent_fingerprint_required` if absent or
    invalid), and — only in Preview data — a clearly labelled simulation entry.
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
    VPN on final profile** → sign in. The reducer supports single-phase `proxy_only`
    in Preview. The mobile kernel boundary rejects proxy-only YAML.
    `reauth` refreshes the final profile without re-enrolling; `egress_available:false`
    yields “Connected · Overlay only”; 409 `bootstrap_consumed` and uniform-404
    disabled stop the attempt with neutral copy; `403/404` never store trust.
  - Real apply fails closed before storing anything while the VPN kernel is not linked
    (`vpn_not_linked`); the trust state and subscription token are written to the
    Asset Store only after signature verification and a successful final restart.
- **Sign-in** (`features/SignInView.ets`): admin password + TOTP, restore-quarantine
  banner with non-dismissible explanation, and HUKS P-256 device-key sign-in / key
  registration (`services/HuksPairing.ets`, distinct `admin_login` + `ssh_access`
  keys). Register under Security after a fresh password login.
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
  and keep all drafts; only `401` returns to sign-in. Device creation and actions keep
  one in-memory `Idempotency-Key` per confirmed intent across step-up, transport,
  `408`/`429`, 5xx and `409 idempotency_in_progress` retries; terminal 4xx settles the
  intent, and session/device switches, sign-out, `401` expiry and Preview toggles clear
  all pending intents. A replayed `enroll`/`rotate-token` response
  (`Idempotent-Replayed` read case-insensitively or body `replay_secret_omitted`)
  never returns or shows a bundle: any previous one-time bundle is cleared and an
  action-specific notice states that the original request succeeded, the one-time
  content was not returned again, and the device status must be verified before
  explicitly issuing a replacement. Only one device action request may be in flight;
  closing or reopening the sheet or switching devices invalidates the old response
  without allowing a concurrent same-intent retry, and logout resets the gate.
  Create-device sheet validates the slug rule before reserving a key.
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
| `services/ApiClient.ets` | `ControlApi` + `HttpControlApi`: session/step-up/logout, devices/actions with validated intent-scoped `Idempotency-Key` and replay-secret suppression, access rules, trusted devices, sessions, overview, inventory; in-memory `SessionMemory` (cookie + CSRF, never persisted) |
| `services/BootstrapService.ets` | Portal-only bootstrap lookup and `/sub/{token}` profile fetch with `X-OwnMesh-Bootstrap`, ETag and uniform 404 handling |
| `services/TrustService.ets` | Trust state from confirmed bundle; Asset Store persistence; native trust verification (fail-closed) |
| `services/SecureStore.ets` | Asset Store secrets (`DEVICE_FIRST_UNLOCKED`, `SYNC_TYPE.NEVER`, no plaintext fallback) + Preferences for non-secret UI prefs |
| `services/VpnController.ets` | The standard HAP fails closed, the trial uses `ExtensionVpnController`, and preview remains isolated |
| `services/NativeBridge.ets` | remote-go NAPI contract and `NotLinkedNativeBridge` |
| `services/Platform.ets` | Clipboard, document picker (8 KiB read cap), folder picker, ScanKit QR |
| `services/I18n.ets`, `services/ThemeService.ets` | Runtime catalog lookup/plurals; theme application |
| `services/Models.ets`, `services/Json.ets` | API v1 view models and defensive parsers (server prose never rendered) |
| `services/PreviewApi.ets`, `services/Fixtures.ets` | Synthetic in-memory `ControlApi` for Preview data only |
| `core/*.ts` | Platform-free logic: SHA-256, canonical JSON, locator, bundle rules, onboarding reducer, problem dispatch, grants, devices, device-write intent keys/replay flags, remote pacing/encodings/errors, transfer queue, polling coordinator, formatters |

The [HTTP contracts](../../contracts/api/README.md) separate the admin and portal
surfaces. HarmonyOS API views use hand-written parsers. The subscription validator
in `core/mobileProfile.ts` accepts only the mobile v1 template consumed by this client.

### Mobile profile boundary

The first profile request supplies the bootstrap ID for both enrollment and reauth.
After enrollment the client polls without it. A pending join response without an
auth key only updates the waiting state. It cannot restart the kernel. Initial join
requires the exact membership key and Headscale URL from the verified bundle.

The parser rejects duplicate keys, legacy inline metadata, extra sections and
unknown nested settings. Join and final TUNs require `stack: "gvisor"` for the
single-address IPv4 /32 and IPv6 /128 prefixes. A missing, mixed or system stack
is rejected. Final profiles must have adopted overlay addresses, the
explicit route order and the management hosts bound to signed bootstrap DNS records.
When a native snapshot supplies adopted addresses they must match the profile.
Egress requires a working selector, verified HY2 pins and SNI for Hysteria, or a
SOCKS5 detour through the overlay. No outbound proxy is allowed while egress is pending.

The native input drops the `profile` envelope and replaces the exact logical
`mesh/<device_id>` with a private `filesDir` child keyed by a hash of instance and
device IDs. Both phases reuse that directory. The module declares no backup
extension and the real apply path disables UIAbility state restoration. Actual
filesystem permissions, backup behavior and custom CA provisioning still need
verification beyond the public-CA tablet trial.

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

- **No unverified trust**: origins, `headscale_url`, DNS rules, authority keys, and
  tokens come only from a validated bootstrap bundle at runtime; manual import
  requires an independently entered fingerprint rather than trusting the file alone.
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
- **Device writes**: `POST /devices` and device actions use URL-safe 8–128 character
  keys scoped to the current authenticated session/device identity and request body;
  retries reuse the same key, while a success, terminal 4xx conflict/validation error
  or session switch discards it and late step-up responses are ignored. Replay
  responses never expose or re-issue one-time locators/bundles, and the localized
  omission notice covers both `enroll` and `rotate-token`.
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

The [native build notes](entry/src/main/cpp/README.md) cover the standalone checks
and separate unsigned verifier HAP. The complete proposed NAPI surface is in
`entry/src/main/cpp/types/libownmeshremote/Index.d.ts`.

- `packages/remote-go` builds `libmeshremote.so` with `-buildmode=c-shared`.
  The standalone `libownmeshremote.so` adapter exports only a version check and
  signature verification. The default provider is null. The optional build binds
  the native verifier to the user's original locator and requires a matching
  eligible signer. It refuses unanchored manual imports and trust replacement.
- The default HAP keeps `NotLinkedNativeBridge` (fail-closed). `NapiNativeBridge`,
  `RemoteSurface` and the 8.5b pull-model remote flow are implemented in the
  repository, while the NAPI module import is injected only in isolated native
  test builds; file descriptors, input/clipboard ops and files remain outside the
  8.5b surface.
- Trust verification (`trustVerifyBundle`, `trustVerifyInventory`,
  `trustSignPairingChallenge`) is mandatory for onboarding and inventory-based
  security decisions; the ArkTS structural validator is a pre-check, never a substitute.
- The sing-box kernel runs only in the VPN extension process (`OwnMeshVpnAbility`,
  `type: "vpn"`, not exported). A short-lived encrypted file and a one-use
  Asset Store key carry the request. The private generation marker works even
  when the OS omits Want parameters. The UI checks the lock and advancing heartbeat
  before testing network access. It never loads the VPN kernel library.
- HUKS key lookup uses `hasKeyItem` so that a missing alias allows first registration.
  In the tablet trial the server accepted registration (201) and a subsequent signed
  login (200) after explicit sign-out. A trusted-key session still needs password
  confirmation for operations requiring fresh authentication.

### 8.5b RFB NAPI adapter and presenter (W11/W12/W13)

Go target decision (probed with minimal C ABI link builds): both `GOOS=openharmony`
with the pinned `ohos-go` fork and `GOOS=linux` with the OHOS sysroot link clean
libraries for arm64-v8a and x86_64. The product NAPI build uses
**`GOOS=openharmony`** with the pinned fork (`tools/native-lock.json`), matching
the sibling project's verified target; `GOOS=linux` remains only the legacy smoke
probe in `check-native-abi.py`. Details are in
[entry/src/main/cpp/README.md](entry/src/main/cpp/README.md).

```powershell
# Build libmeshremote.so + libownmeshremote.so (+ toolchain libc++_shared.so).
# Set DEVECO_STUDIO_HOME, OWNMESH_HARMONY_TOOLS (ohos-go + ndk) and OM_SCRATCH first.
# Output stays outside app source; the default HAP remains native-free.
powershell -File tools/build-native.ps1 -Abi x86_64 -Out "$env:OM_SCRATCH/harmony/libs"
# Fixture-tagged test build requires a separate explicit output directory:
powershell -File tools/build-native.ps1 -Abi x86_64 -Tags rfbfixture -Out "$env:OM_SCRATCH/harmony/libs-fixture"
```

The NAPI shim (`entry/src/main/cpp/ownmesh_napi.cpp`) uses
`napi_async_work` for control calls and `napi_threadsafe_function` for engine
events, sends unified `open` then `rfb.open`, and maps `remoteSubmitPassword`
to `desktop_password` (`remember` ignored in 8.5b). The presenter
(`presenter.cpp`/`presenter.h`) pulls frames with `mesh_poll_frame` /
`mesh_copy_frame`, copies RGBA8888 rows by stride into an `OH_NativeWindow`
`RGBA_8888` buffer, and exposes only stats (sequence/size/CRC32/center) to
ArkTS. `Index.d.ts` documents the pull contract (old ArrayBuffer push callback
removed; RGBX comment corrected to RGBA). The Go C ABI exports 10 `mesh_*`
symbols (the nine in `cabi/main_cgo.go` plus `mesh_verify_bundle` in
`cabi/trust_cgo.go`); no other dynamic export is kept.

`tools/build-rfb-fixture-hap.py` stages a disposable HAP with the prebuilt
libraries and `tools/rfb-fixture-page.ets` (using the repo `NapiNativeBridge`,
`RemoteSurface` and isolated import). `tools/emulator-rfb-test.py` drives the
host `rfbfixture` over `hdc rport tcp:5901 tcp:5901` on the 6.1.1 (API 24)
emulator, checks the device-displayed CRC plus locally asserted canonical
`offer`/`pf` constants, samples the XComponent screenshot, verifies the
host-recorded wire trace and writes raw evidence plus `SHA256SUMS` under
`$OWNMESH_EVIDENCE_BASE` (tool/cache locations come from environment variables,
with no local absolute paths in the scripts). The authoritative
SetPixelFormat/SetEncodings byte assertion comes from the host fixture's
`wire-trace-*.json`, not from the device text line. Current 8.5b evidence
covers only the scripted loopback fixture first frame (Raw/Tight; not real
TigerVNC interop); real-target SSH connections are rejected with
`not_configured` before any native call and never send an empty
`ssh_host_fingerprint`. Session switching/close/error paths release native
handles and discard events for non-current session ids; the presenter joins
its producer on detach/close, checks `stopped` around buffer operations and
uses `OH_NativeWindow_NativeObjectReference`/`Unreference`. The default HAP
still contains no `.so` files; only the disposable fixture HAP packages x86_64
`libmeshremote.so`, `libownmeshremote.so` and `libc++_shared.so`.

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
| `node --import ./tests/register.mjs --test "tests/*.test.mjs"` | **64 tests passed** |
| Control-plane renderer piped to `tests/profile-compat.mjs` | Dual-stack and IPv4-only, 10 valid profiles, 4 tampered profiles rejected |
| `node tests/check-project.mjs` | **project check ok: 14 checks passed** |
| `node tools/gen-i18n.mjs --check` | **ok: 596 logical strings, 2 plural families, 7 files current** |
| `node tools/gen-tokens.mjs --check` | **token check ok** |
| `ohpm install --all` | exit 0 (no external dependencies) |
| `hvigorw.bat --mode module -p product=default -p module=entry@default --no-daemon assembleHap` | **BUILD SUCCESSFUL** (CompileArkTS, CompileResource, PackageHap, SignHap skipped: unsigned) |
| `tools/build-hap.ps1` with `DEVECO_STUDIO_HOME` set | exit 0, real unsigned HAP produced (`entry-default-unsigned.hap`; not release-signed) |
| `python tools/check-trust-abi.py` | Windows host C ABI passed both vectors, a newly signed bundle, invalid signatures, fingerprints, expiry, invalid arguments and concurrent calls |
| `python tools/build-verifier-hap.py --ohos-go <checkout>` | `build/openharmony-verifier/ownmesh-verifier-unsigned.hap`, **8,762,862 bytes**, SHA-256 `e9f87c7cf475752b8c595bc4579736969001fcfb05e87ce64d63bf6e73a3874a` |
| `python tools/build-verifier-hap.py --mode kernel-check --ohos-go <checkout> --reference <singbox_harmony>` | `build/openharmony-kernel/ownmesh-kernel-check-unsigned.hap`, **128,512,047 bytes**, SHA-256 `11227c9980009864df0c371bda7c54943043fffa936f5ce7380afa6ef62cd5fb` |
| `python tools/check-kernel.py --ohos-go <checkout> --reference <singbox_harmony>` | Host accepted 8 materialized profiles, rejected 8 corrupted endpoint types and 8 unstripped envelopes. Both OpenHarmony ELF targets passed static checks |
| `powershell -File tools/build-native.ps1 -Abi x86_64 -Out "$env:OM_SCRATCH/harmony/libs"` | Exit 0; 10 `mesh_*` exports (including `mesh_verify_bundle`), all output libraries marker scan 0; fixture build requires separate explicit `-Out` |
| `python apps/harmony/tools/emulator-rfb-test.py --encoding both` | Raw/Tight first frame plus close/reopen x4 and XComponent rebuild PASS; evidence under `$OWNMESH_EVIDENCE_BASE/harmony/<UTC>/` with `SHA256SUMS` |

Each optional HAP contains exactly two libraries for each of arm64-v8a and
x86_64. Their digests matched the corresponding audited inputs. The offline checker
declares no permissions. Its non-exported VPN extension checks one built-in public
example. The same ArkTS adapter passed that example to the host libbox executable.
The [native build guide](entry/src/main/cpp/README.md#optional-offline-hap) describes
the process boundary, build inputs and limitations. The default
unsigned HAP contains 30 entries including `module.json`,
`resources.index`, `ets/modules.abc`, base/dark media (brand SVGs, PNG app icon layers,
navigation icons), `resources/rawfile/licenses/LICENSE`, and **no `.so` files**. The
build warnings include the expected missing signing configuration and an automatic
switch to the embedded JDK on this host.

Not run: real hardware install, Previewer UI smoke, E2E control-plane network tests and
real TigerVNC/SSH interoperability. The emulator evidence uses the scripted loopback
fixture; the default HAP stays native-free and real-target SSH returns
`not_configured` before any native call.

## Tests and checks

```powershell
# Pure logic tests (Node 22.15+/24; uses a test-only ESM resolve hook for extensionless .ts imports)
node --import ./tests/register.mjs --test "tests/*.test.mjs"

# From apps/harmony with the control-plane [dev] Python environment active.
# The stream contains disposable fixture values. Keep it out of logs.
python ../../tools/mobile_profile_fixture.py | node --import ./tests/register.mjs ./tests/profile-compat.mjs

# Static project consistency (version, bundle id, manifest, resources, i18n keys/parity,
# design tokens, brand asset provenance, no linked native libs, SPDX headers, no secrets)
node tests/check-project.mjs

# Generated-file drift checks
node tools/gen-i18n.mjs --check
node tools/gen-tokens.mjs --check
```

The compatibility check runs the production Python renderer against disposable
control-plane state. It checks join, read-only polling, overlay-only final, HY2
and SOCKS preferences, and rejects damaged pin and DNS data. It runs offline.

`tests/*.test.mjs` covers SHA-256 vectors, canonical JSON, **all frozen locator
vectors (valid and invalid)**, **all frozen bundle vectors** (fingerprint, signing
input, canonical bytes, locator binding, manual mode), negative bundle cases (tamper,
unknown fields, expiry, oversize, missing/extra conditional fields, duplicate kids,
no signing authority, subscription binding, signature format), onboarding state machine
(two-phase, overlay-only, proxy_only single phase, reauth, 409 consumed stop, uniform
404 disabled, pending activation at 60 s with retry, missing native trust blocked,
preview ticks), problem dispatch (step-up inline 403/429 vs 401 expiry), grants and
input gating, clipboard limits, device actions/Fresh classes/enable recovery, RFB
pixel format/encodings/cadence/auto hysteresis, transfer queue conflicts/reselect/
concurrency/host-temp rules, device-write intent key contract/format, retry retention,
replay-secret suppression and session cleanup, localized replay omission notices for
enroll/rotate-token, case-insensitive replay header parsing, single-flight action
attempt invalidation across close/reopen/device switch/logout, signed-inventory
golden vectors with injected Node crypto Ed25519/SHA-256, strict object shapes,
revocation, trust-state transitions, time and tamper/mutation invariants, polling
backoff/Retry-After/staleness/one-in-flight, and formatters. HarmonyOS device unit
tests (Hypium) are not added or run because they
require a device/emulator and the `@ohos/hypium` dependency was deliberately not fetched.
The inventory runner is **Node/TS-only** evidence of the pure `core/inventoryTrust.ts`
logic using injected `node:crypto`; it is not wired into the production ArkTS runtime/trust
state, and ArkTS runtime/device execution is not yet verified.
`tests/trustEnvelopeVectors.test.mjs` adds client-role host-policy 8 and desktop-password
ticket 5 frozen exact-vector/tamper/cross-domain checks; HarmonyOS is treated as a client,
not a host, and these checks do not claim a mobile host policy/pin state machine.

## Not done / not verified (honest gaps)

- No real control-plane or portal requests were exercised: API parsing, step-up, device
  actions, Idempotency-Key retry/replay header handling, access saves, and
  bootstrap/portal fetches are compile-checked and logic-tested only.
- Signed inventory verification for remote targets is still open. The optional
  `arm64-v8a` tablet VPN trial is separate from the standard HAP. Verify network
  handover, background recovery and a phone installation before broader use.
- Remote desktop pixels/input/clipboard and file transfers are not functional without
  `libownmeshremote.so`; RFB SetPixelFormat/SetEncodings are only sent on the linked
  path and are not exercised on wire here.
- Asset-Store-backed profile pointers, journal locator AEAD registry,
  desktop-password binding, and background dataTransfer continuous task are not
  implemented.
- General API view models still need contract checks against the exported admin
  snapshot. The mobile profile test covers the renderer and parser only.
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
  (byte-identical, checked). Brand assets are copied from `design/brand`. The default
  HAP does not bundle native libraries. The optional builds include the Go license
  and linked modules' root-level notices in `resources/rawfile/licenses`, totaling
  five files for the verifier and 118 for the checker. The separate source ZIP
  adds nested notices and the two embedded JavaScript licenses. Full application
  source delivery, license review and release provenance remain open.

### Native source archive

Use a short Windows x64 checkout. First build both [optional diagnostics](entry/src/main/cpp/README.md)
with the pinned OpenHarmony Go checkout and native SDK. Keep the resulting unsigned
HAPs, ELF libraries, per-ABI `sources.json` files and isolated `build/ohos-work/mod`
cache. A verifier built before it emitted `sources.json` needs a fresh build.

The collector runs offline. Prepare these two original npm tarballs in
`build/openharmony-sources/inputs/` on the build machine. A trusted dependency
mirror can supply them. Their SHA-512 values are pinned in
[`tools/embedded-lock.json`](tools/embedded-lock.json). No npm install is needed.

- [htmx.org-2.0.4.tgz](https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.4.tgz)
- [htmx-ext-ws-2.0.2.tgz](https://registry.npmjs.org/htmx-ext-ws/-/htmx-ext-ws-2.0.2.tgz)

Run under CPython 3.12 from `apps/harmony`. Set `$Tools` to the parent of the
pinned `ohos-go` and `reference` source checkouts. The SDK path ends at `sdk`.

```powershell
python -B tests/test_native_sources.py
$inputs = @("--ohos-go", "$Tools/ohos-go", "--reference", "$Tools/reference", "--sdk", $env:DEVECO_SDK_HOME)
python -B tools/native_sources.py @inputs
if ($LASTEXITCODE) { throw "Native source archive failed" }
$zip = "build/openharmony-sources/ownmesh-harmony-native-sources.zip"
$expected = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
python -B tools/native_sources.py @inputs
if ($LASTEXITCODE -or (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant() -ne $expected) {
    throw "Source ZIP is not reproducible"
}
python -B tools/native_sources.py @inputs --verify $expected --rebuild
if ($LASTEXITCODE) { throw "Offline replay failed" }
```

The second run reconstructs the file set from the original inputs. For a received
archive use an independently trusted lowercase SHA-256 with `--verify`. The
collector checks both packaged ELF sets, the Go module and go.mod hashes, the
runtime Git tree, editable JavaScript sources and notices. It includes selected
Go and cgo files, assembler sources, embedded assets, headers, build scripts,
the original and staged module graphs, a CycloneDX 1.5 native SBOM and SHA-256
indexes. The ZIP, SBOM and checksum file remain under ignored
`build/openharmony-sources/`. Inputs are limited to 12,000 selected files,
12 MiB each and 96 MiB total. The output excludes SDK binaries and headers,
Git history, personal machine configuration, signed packages, module cache
archives and test credentials.

The optional replay reconstructs the native libraries using the matching
external compiler and SDK. Go vendor mode omits dependency sums in the rebuilt
ELFs. Compare the actual byte-match count separately from the source ZIP digest.
See [the archive instructions](tools/native-source.md) for the original Tailscale
gzip streams and the corresponding htmx sources. These checks cover two local
diagnostics. They leave the tag-build gate, distribution audit and device tests open.

#### Local evidence, 2026-12-14

Two independent selections on Windows x64 with CPython 3.12.10 and zlib 1.3.1
produced the same 6,155-member ZIP. These values describe only those local
inputs. Changing the unsigned HAPs, SDK, source, collector or notices can
change the archive digest.

| Output | Size or scope | SHA-256 |
|---|---|---|
| Source ZIP | 15,761,483 bytes | `44e15bb2e370889503340b01ef95806b31087daf638f9f94e7982141b117ad19` |
| Native SBOM | 115 components, including 103 Go module versions and two embedded JavaScript packages | `50ccf14ed2a1cdce8ebbf928c7b3964904a4e0c371888032b44779c934f95be2` |

The archive tests passed all eight cases, including changed and missing
inputs, path collisions, symlink entries and mismatched upstream checksums.
An isolated replay of the initial archive passed eight ELF audits on two ABIs.
Four ELF files were byte-identical to the HAP inputs. The final archive adds
the htmx sources, licenses, generator and integrity checks. A comparison
confirmed all 5,898 original native input files were unchanged. No installation
or execution on a HarmonyOS device took place.
