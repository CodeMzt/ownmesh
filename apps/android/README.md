# OwnMesh for Android

Native Android client for OwnMesh (Kotlin, Jetpack Compose, Material 3 as behavior scaffolding
only). Package `test.ownmesh.app` (example application id; changeable for release builds).
GPL-3.0-or-later.

The client is a first-party client of one self-hosted instance. Management traffic uses the
control-plane API v1 over HTTPS at the overlay-only admin origin; public bootstrap lookup and
subscription profiles use the public portal origin (no cookies/tokens for the lookup, redirects
refused, strict body caps). Desktop pixels, input, clipboard text and file bytes are intended to
travel only through the shared Go engine (`packages/remote-go`) over the host-agent's allowlisted
SSH channels; the control plane never proxies pixels or file bytes.

> **Honest status.** This snapshot is built and unit-tested, but **the real VPN kernel
> (`libbox` AAR) and the native remote engine (`libmeshremote.so` + Android platform adapter) are
> not built or linked**. The app never fakes a connection, transfer, frame or clipboard action:
> those paths fail closed with explicit states (`VPN_ENGINE_UNAVAILABLE`,
> `errors.remoteNativeUnavailable`, transfer `NATIVE_UNAVAILABLE`) while all surrounding
> plumbing, state machines and UI are real. No device/emulator was available, so no on-device or
> VPN acceptance was performed. See [Not done / unverified](#not-done--unverified).

## Build & test

Requirements: JDK 17+ (JDK 21 used here), Android SDK Platform 36 and Build-Tools 36.0.0,
network access for the first Gradle/dependency download.

```powershell
# Windows / PowerShell:
$env:JAVA_HOME = "<JDK-21-home>"
$env:ANDROID_HOME = "<Android-SDK-root>"      # platforms/android-36 + build-tools/36.0.0
cd apps\android
.\gradlew.bat --no-daemon testDebugUnitTest assembleDebug
.\gradlew.bat --no-daemon assembleRelease     # R8 + resource shrinking, unsigned APK
```

```bash
# Linux / macOS:
export JAVA_HOME="<JDK-21-home>"
export ANDROID_HOME="<Android-SDK-root>"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
cd apps/android
chmod +x gradlew
./gradlew --no-daemon testDebugUnitTest assembleDebug
```

- Gradle wrapper: `gradle-8.14.3-bin.zip`, distribution SHA-256 pinned in
  `gradle/wrapper/gradle-wrapper.properties` (`bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531`).
- AGP 8.13.2, Kotlin 2.2.21, Compose BOM 2025.10.01, compileSdk/targetSdk 36, minSdk 26.
- The build uses Build-Tools 36.0.0 (`buildToolsVersion = "36.0.0"`), so AGP does not need to
  download its default 35.0.0 toolchain.
- Version catalog: `gradle/libs.versions.toml` is the only place versions are declared.
- Dependencies are deliberately lean: Compose (ui/foundation/material3), Navigation Compose,
  Lifecycle/ViewModel, DataStore Preferences, Security Crypto (EncryptedSharedPreferences +
  Keystore master key), OkHttp 4, kotlinx.serialization JSON, coroutines, JUnit. No Hilt, no
  image/font libraries, no WebView, no third-party UI kit.
- Environment hints: (1) the JDK must ship a populated `cacerts` truststore, otherwise the
  wrapper fails with `trustAnchors parameter must be non-empty`; (2) if egress to
  `services.gradle.org` / Google Maven is slow, pre-seed the Gradle distribution (verify the
  pinned SHA-256) and use a local, out-of-repo Gradle `--init-script` with faster mirrors. The
  repository itself always resolves the official repositories; no mirror configuration is
  committed.

### Test results (this snapshot)

Actually executed with Gradle 8.14.3, Temurin JDK 21, Android SDK Platform 36 / Build-Tools
36.0.0, both on a Windows development host and on a separate Linux build workstation with the
commands above. Both runs finished with `BUILD SUCCESSFUL` (the Linux run executed all 46 tasks
from a clean tree: `testDebugUnitTest` + `assembleDebug`).

- `:app:testDebugUnitTest` — **98 tests, 0 failed, 0 skipped** across 12 JVM test classes:
  - `LocatorTest` (8): 3 valid + 22 invalid frozen locator vectors, canonical rebuild, host
    display, fingerprint summary, confirm-before-fetch form state, loopback exception.
  - `BundleTest` (10): both bundle vectors (canonical bytes, signature input SHA-256, bundle
    SHA-256, fingerprint/display), conditional fields, locator binding mismatches, tamper
    rejection, next-key/unknown verification fails closed, verifier-unavailable fails closed,
    injected-clock expiry/lifetime, 8 KiB cap, strict JSON/canonical JSON.
  - `CryptoPrimitivesTest` (3): strict base64url, JCA Ed25519 over the contract vector, ECDSA
    DER→P1363 conversion.
  - `ProfileValidatorTest` (11): join link-local 169.254/16 route-less, overlay/global route
    rejection, auth key/resolver/egress rules, final adopted IPv4/IPv6 inside
    100.64.0.0/10 and fd7a:115c:a1e0::/48, mismatch/out-of-prefix rejection, egress pending vs
    active, DNS/TLS/state-directory/auth-key rules, proxy_only single-phase, DNS rules, IP math.
  - `BundleLifecycleTest` (11): join→final, 60 s pending activation, overlay-only egress
    pending acceptance, egress activation refresh/reconnect, proxy_only single phase, 409
    consumed, 404 purge/stop, invalid final + retry with durable token, engine unavailable,
    transient backoff, cancel/reauth.
  - `AuthStepUpTest` (10): 403 fresh_login_required → prompt, step-up 403 inline keep/draft/
    password clear, 429 inline + retry-after, only 401 session_invalid expires, success retries
    once, verifier-upgrade/transient inline, cancel semantics, login invalid_credentials
    inline, Fresh vs ordinary-write classification, freshness clock.
  - `PermissionPolicyTest` (7): clipboard only with control, edit linkage, default deny/save
    normalization, 64 KiB/NUL/empty send gates, connection gates, relevant-change
    disconnect rules, dual-role eligibility.
  - `DeviceActionsTest` (7): Fresh auth classes checked against `contracts/protocol/actions.json`,
    allowed-from table, proxy_only enable / overlay-only reset-enrollment, revoked terminal,
    409 enable recovery never offering enroll, rotate-token vs rotate-credential metadata, idem
    keys.
  - `InventoryTrustTest` (7): real Ed25519 keys — initial issuance, pre-existing signer rule,
    subject/clock/window rules, expiry-only refresh, revision/sequence rules, authenticated
    catch-up + mandatory dual signing + overlap retirement, verify_only certificate use,
    tombstone non-resurrection / immutable bindings, retired-key certificate rejection, revoked
    targets, grant validity.
  - `RemoteDesktopTest` (9): canonical SetPixelFormat bytes, allowlisted encodings (no
    Continuous Updates, text extension only when clipboard granted), 60/30/15 presets + achieved
    FPS, explicit take-control, background release + reconfirm, clipboard gating, grant refresh
    disconnect/downgrade, error-code mapping, reconnect.
  - `TransferQueueTest` (9): 32-item bound, per-direction concurrency, monotonic progress, no
    commit after cancel, host abort requirement, no-overwrite conflicts + rename validation,
    retryable vs non-retryable, background pause, needs_reselect/reselect outcomes, rate presets.
  - `ErrorsFormattersTest` (6): problem+json mapping, error catalog, transport errors,
    freshness/future-dated/clock skew, locale-aware byte/rate formatting and gaps, relative
    time, semver gate, overview traffic staleness.
- `:app:assembleDebug` — builds `app/build/outputs/apk/debug/app-debug.apk`, arm64-v8a +
  x86_64 (only AndroidX transitive native libs are present — no OwnMesh native libraries yet):
  - Linux build workstation: **14,762,554 bytes (14.08 MiB)**, SHA-256
    `d7b2be9bb1ac38fe7fc5c681d130f2122b9c6fff5948422e737ffca7359478a8`.
  - Windows host: **14,983,016 bytes (14.29 MiB)**, SHA-256
    `06f1a8b179426da17bbbae5bb4fca5f7427dc4cb2b47bcec938412d8e08168c9`.
  - Debug APK hashes differ between hosts because debug packaging is not byte-reproducible
    (build paths/timestamps in debug metadata); both are unsigned debug-signed artifacts.
- `:app:assembleRelease` — R8 minify + resource shrinking, **unsigned** APK
  `app/build/outputs/apk/release/app-release-unsigned.apk`, **2,091,182 bytes (1.99 MiB)**,
  SHA-256 `602ed29605a5b39a557ab340145fbb5d1705a986b767d10cb5f00bd5b12b9170`, arm64-v8a only
  (built on the Windows host; verified with `aapt2 dump badging` / `dump xmltree`:
  `test.ownmesh.app`, minSdk 26, targetSdk/compileSdk 36, permissions INTERNET /
  ACCESS_NETWORK_STATE / FOREGROUND_SERVICE / FOREGROUND_SERVICE_SPECIAL_USE /
  POST_NOTIFICATIONS; `allowBackup=false`, `usesCleartextTraffic=false`, `:vpn` service with
  `foregroundServiceType=0x40000000` specialUse and `BIND_VPN_SERVICE`). Size is far below the
  65 MiB / 50 MiB budget because libbox/libmeshremote are not bundled; re-measure after adding
  native artifacts.
- Not run / not verified: Android Lint, Robolectric/Compose UI tests, instrumentation tests,
  device or emulator install/launch, signing with a release key, release R8 output on a device,
  any real VPN/remote/files acceptance.

### Test vectors provenance

`app/src/test/resources/vectors/bootstrap.json` and `actions.json` are verbatim copies of
`contracts/protocol/vectors/bootstrap.json` and `contracts/protocol/actions.json` so the JVM
tests consume the frozen vectors in place (locators, bundle canonical bytes/signatures/
fingerprints, action auth classes). If those contracts change, re-copy them. No synthetic
contract files were invented.

## Module / package layout

Single Gradle module `app` with strict package layering (the design's `core:*`/`feature:*`
split is represented by packages to keep the build lean; see "Deviations"):

| Package | Responsibility |
|---|---|
| `test.ownmesh.app` | `OwnMeshApplication`, `MainActivity`, manual DI `AppContainer` |
| `.domain` | Pure Kotlin, no Android imports: locator grammar, canonical JSON + strict parser, bootstrap bundle verification, two-phase onboarding reducer, phase-specific profile validator, permissions/clipboard linkage, Fresh/step-up dispatch, device action policy, inventory trust state machine, transfer queue, remote desktop policy + RFB guard constants, errors/problem+json, formatters |
| `.data.api` | `OwnMeshApiClient` (OkHttp, in-memory cookie jar + CSRF, problem+json, redirects refused, base URL from verified origin/overlay or dev override), tolerant normalizers, `PortalFetcher` (bootstrap lookup ≤8 KiB, subscription fetches, no cookies/credentials, no proxy, optional protected socket factory), `TlsPins` (pinned control CA) |
| `.data.secure` | `AndroidSecretStore` (EncryptedSharedPreferences), `AndroidKeystoreFileCipher` + `EncryptedFileStore` (AES-256-GCM, atomic replace), `AndroidKeystoreSigner` (EC P-256 sign-only, DER→P1363, pairing challenge messages) |
| `.data.store` | `AppPreferences` (DataStore: theme, language, auto-reconnect, dev API base), `OnboardingRecord` + encrypted `ProfileRepository` (join/candidate/previous/confirmed slots), raw snapshot store |
| `.vpn` | `OwnMeshVpnService` (separate `:vpn` process, AIDL), `VpnController`/`ServiceVpnController`, `VpnEngine` boundary + `LibboxVpnEngine` (unavailable, not faked), `FakeVpnEngine` (tests only), `VpnSnapshot` |
| `.nativebridge` + `dev.ownmesh.remote` | JNI facade matching `packages/remote-go/jni/ownmesh_jni.c` and `include/ownmesh.h` (`OwnMeshNative.kt`, lazy load, fd detach + finally close, callbacks), `RemoteEngine` interface, `JniRemoteEngine`, `UnavailableRemoteEngine`, `FakeRemoteEngine`, `RemoteProtocol` op envelopes |
| `.ui` | `AppViewModel` (StateFlow coordinator), `OwnMeshApp` (adaptive shell: bottom bar <600 dp, rail ≥600 dp), `ui/theme` (`OwnMeshTokens` mapped from `contracts/design/tokens.json`, `OwnMeshTheme`), `ui/components` (cards, glass nav bar with solid fallback, status pills, notices, segmented controls, step-up/confirm dialogs, own vector icons, orbit brand mark), `ui/screens` (onboarding, login, overview, devices, permissions, remote desktop, files, security & settings) |
| `res/` | `values/strings.xml` (en) + `values-zh-rCN/strings.xml` (zh-CN), 600 keys + 4 plurals with verified key/placeholder parity; adaptive icon; network security config (cleartext off except loopback dev exception); data extraction rules (no backup/transfer) |

### Design mapping

| Design source | Implementation |
|---|---|
| 09 §1.1–1.3 shared boundary, secure storage, permissions | Package layering above; secrets in Keystore-backed encrypted prefs/files; session cookie/CSRF in memory only; OnboardingForm/bundle single-use in memory; permission model in `domain/Permissions.kt` |
| 09 §2.1–2.3 trust, bootstrap, profiles | `Locator`, `StrictJson`/`CanonicalJson`, `BundleVerifier`, `ProfileValidator` (phase-specific), `InventoryTrust` (pre-existing eligible signer only, mandatory active+retiring signatures, authenticated catch-up, forward-only key transitions, permanent tombstones, sequence/revision/digest rules, target certificate verification, revoked targets), `PortalFetcher`, `TlsPins` |
| 09 §2.4 Fresh / step-up | `StepUpDispatcher`, `StepUpReducer`, `StepUpDialog` (draft kept, 403 step_up_failed / 429 inline with countdown, only 401 session_invalid expires), server-enforced Fresh with one retry after success |
| 09 §4 Android architecture, process topology | Single Activity + Compose; `:vpn` service via AIDL bound controller + persisted snapshot; tokens never logged; UI state survives binding loss with honest "unknown" after 10 s |
| 09 §5 VPN/libbox/VpnService/FGS | Real `VpnService` skeleton: Builder populated only from a validated profile, `establish()` result checked, `onRevoke`/`onTaskRemoved`, `specialUse` foreground service in `:vpn`, `vpn_status`/`vpn_alerts` channels, protected physical-network subscription fetch via `VpnService.protect`; kernel boundary `VpnEngine` with libbox NOT linked (fails honestly) |
| 09 §5.5 state machine | `BundleLifecycle` reducer (join→final, proxy_only, 409 consumed, 404 purge, pending activation after 60 s, egress_available false overlay-only + refresh/reconnect, invalid final, retry semantics) |
| 09 §6.1–6.4 remote/files/keys/clipboard | `RemoteDesktopPolicy`, `RfbGuard` (canonical 32-bpp bytes, allowlisted encodings, no Continuous Updates), `TransferQueue` (32-item cap, per-direction concurrency, no-overwrite conflicts, cancel-before-commit, needs_reselect rules, settings mapping), `RemoteProtocol`/fd ownership in JNI facade |
| 03 §3.3 mobile envelope, §3.5 validation | `ProfileParser` accepts envelope nested under `profile` or inline; validates schema version, phase, egress_available, TUN/envelope consistency, join link-local 169.254/16 route-less, final adopted overlay addresses (100.64.0.0/10, fd7a:115c:a1e0::/48), default routes, control_url == headscale_url, state directory reuse, no auth_key in final, no egress when unavailable, egress selector when available, DNS rules, TLS material |
| 04 / ADR-0011 envelopes | `InventoryTrust` Ed25519 over `OwnMesh inventory v1\n` + canonical payload, `OwnMesh target-certificate v1\n`; bundle fingerprint over `OwnMesh bootstrap v1\n` + canonical complete bundle; bundle signature over canonical JSON without `signature` |
| 06/07 visual & UX | Warm alabaster/obsidian tokens, blue accent, no Material purple, dynamic color off, 44 dp minimum touch targets, glass only on floating bars/sheets with solid fallback under reduced transparency, dark remote viewport, reduced-motion-friendly (no looping decorative animations), adaptive layouts, bilingual copy |
| 05 brand | OwnMesh wordmark text + natively drawn OwnMesh Orbit mark (open ring + accent node), own vector icons, no external images/fonts |
| ADR-0006 | Shared Go engine consumed through C ABI/JNI facade; fd borrow/dup contract implemented in Kotlin facade (`detachFd` → call → `finally` close detached fd); callbacks on engine threads; no protocol reimplementation for RFB/VNC in Kotlin |

## Not done / unverified

These are deliberately called out and are **not** claimed to work:

1. **Real VPN tunnel (libbox / sing-box).** The `libbox` AAR is not built from pinned sing-box
   v1.14.3 (`gomobile`/NDK r28, arm64 release + x86_64 debug, 16 KiB alignment, checksums/SBOM).
   `LibboxVpnEngine` reports unavailable; `OwnMeshVpnService` closes the TUN and reports
   `FAILED(libbox_not_linked)` instead of connecting. No join→final switch, egress recovery,
   always-on restart, Wi-Fi↔cellular switch or 30-min screen-off test could be run.
2. **Native remote engine (`libmeshremote.so`).** `OwnMeshNative.kt` mirrors
   `packages/remote-go/jni/` and is not compiled against a built `.so` or C shim. The JNI shim's
   callback context ownership (release via `nativeReleaseCallback`) is a known upstream gap.
   Remote desktop, file browsing and transfers therefore stay disconnected/failed with
   `native_unavailable`; no frames, input, clipboard or file bytes are exchanged. The
   `RemoteProtocol` adapter ops (`rfb.*`, `files.*`) are Android-side envelopes that still need
   matching platform-adapter ops registered in `packages/remote-go` (only `ping`, `version`,
   `fd.hash`, `notify` exist there today). The frame surface is a viewport placeholder; no
   SurfaceView/Bitmap blit exists yet.
3. **Android platform adapter / libbox / device acceptance:** no emulator or device available;
   `VpnService.prepare` consent flow, foreground notifications, AIDL binding, Keystore crypto,
   EncryptedSharedPreferences, SAF pickers and the Compose UI were compiled but not executed on
   Android. Robolectric/Compose UI tests and instrumentation tests are not present. `adb`-level
   checks and manual acceptance (09 §7) remain open.
4. **Camera QR scanning.** Not implemented (no ML Kit/CameraX dependency). The manifest
   intentionally declares no `CAMERA` permission because no shipped feature uses it. Paste and
   the `ownmesh://join/v1` deep link are supported and unit-tested; a QR code carries the same
   locator string.
5. **Trust signature verification provider.** `BundleVerifier`/`InventoryTrust` take an
   `Ed25519Verify`; JVM tests use JCA Ed25519. On Android the default `JcaEd25519Verify` uses the
   platform `Signature.getInstance("Ed25519")`, which is not available on every API 26–32 device;
   where unavailable the code fails closed (`signature_verifier_unavailable` /
   `inventory_no_pretrusted_signature`). Routing verification through the native remote-go engine
   is required for release on older devices.
6. **Pairing-key login proof encoding.** `signInWithDeviceKey` signs the exact challenge message
   (`OwnMesh v1\n{origin}\nlogin\n{device_id}\n{nonce}`) with the Keystore P-256 key and submits
   `{purpose, nonce, public, signature}` (base64url, DER). The proof encoding and the registration
   cryptography should be confirmed against the exported OpenAPI/golden vectors once the
   control-plane API lands (`contracts/api/openapi.json` is still a placeholder).
7. **Inventory/API schema drift.** `contracts/api/openapi.json` does not exist yet; DTO
   normalizers are tolerant and follow `docs/design/02` §4.2/§7.2. Inventory trust state is kept
   in memory per session and seeded from the bundle authority keys; per-subject trust state and
   target revisions are not yet persisted across process death.
8. **Two-phase final profile validation before sign-in.** Onboarding accepts `phase=final`
   addresses inside the supported overlay prefixes (100.64.0.0/10, fd7a:115c:a1e0::/48) and
   records them as adopted; exact matching against server-reported adopted addresses applies on
   reauth/refresh and must be cross-checked with signed inventory after sign-in. `ProfileParser`
   assumes the envelope fields (`profile.schema_version/phase/vpn/egress_available/...`) as
   documented in 03 §3.3, with or without the `profile` wrapper; unknown sing-box body fields are
   tolerated. Full sing-box schema / `sing-box check` validation is libbox/CI work.
9. **libbox AAR packaging, signed release, APK size budget (≤65 MiB, target 50).**
   R8 release build with resource shrinking was executed and produced an unsigned
   arm64-v8a-only APK of 1.99 MiB (see [Test results](#test-results-this-snapshot)); ABI filters
   (arm64-v8a release, arm64-v8a + x86_64 debug) are configured. The release APK is unsigned
   (no signing material exists here), has not been installed or run on a device, and is small
   only because libbox and libmeshremote are not bundled — size, R8 keep rules and JNI/native
   packaging must be re-verified after the native artifacts and libbox AAR are added.
10. **Transfer UX details.** `needs_reselect` is modeled and unit-tested, but on a real device
    without the native engine every queued transfer fails with `native_unavailable` before a
    grant can be lost; Reselect currently reports that honestly. Host `ownmesh-transfer` RPCs,
    SAF persistable tree grants, encrypted journals/root registry, share-intent intake and rate
    limiting of payload streaming are not wired beyond the queue model and SAF open picker.
    Encrypted journal storage/root registry is not implemented.
11. **Signed calendar/activity text.** Activity rows show action codes, actor/device names and
    relative time; server prose is never rendered. Traffic history chart/range history and SSE
    streaming are not implemented; Overview shows the cached traffic snapshot from
    `GET /overview` with stale labeling.
12. **`enroll-target`, `issue-certificate`, `rotate-host-key` UI.** Classified and covered by
    `DeviceActionPolicy`/tests, but no buttons are rendered on the device card yet.
13. **Auto-reconnect.** Preference exists and is persisted, but the bounded auto-reconnect loop
    (≤3 jittered attempts / 5 min) is not implemented in `VpnController`/ViewModel; the
    onboarding retry is manual. Background/foreground plumbing pauses polling and transfers and
    releases remote input.

## Known deviations from the design text

- **Single Gradle module** with package layering instead of `core:*`/`feature:*` modules and
  Hilt (manual `AppContainer`, single `AppViewModel`) — leaner build, same boundaries.
- **Cross-process profile fetch:** subscription polling is orchestrated by the UI-process
  coordinator; when a tunnel is active the actual HTTP fetch runs inside `:vpn` via AIDL
  `fetchSubscription` using `VpnService.protect` on every socket (returns profile JSON only).
  The subscription URL/token therefore crosses the app's own AIDL boundary once; it is never
  logged. Cross-process state snapshots carry no tokens/credentials.
- **TLS pinning** applies a bundle-supplied internal CA (`control_ca`) per admin origin when
  present; system trust is used otherwise. Pin state is rebuilt from the verified record.
- **Deep link** only handles `ownmesh://join/v1?...`; the strict grammar/validation lives in
  `Locator` and rejects everything else locally without network access.
- **Step-up password** lives only in the dialog composable and is cleared after use/cancel; the
  ViewModel never stores passwords. `StepUpDialogState` carries only logical action keys.
- **Chinese strings** are authored in-repo (not generated from `contracts/i18n`, whose web
  catalog covers Web console keys only); 600 keys and 4 plurals were validated for parity.

## Permissions & manifest

Declared: `INTERNET`, `ACCESS_NETWORK_STATE`, `FOREGROUND_SERVICE`,
`FOREGROUND_SERVICE_SPECIAL_USE`, `POST_NOTIFICATIONS`. The VPN service is non-exported, guarded
by `android.permission.BIND_VPN_SERVICE`, runs in `:vpn`, declares
`foregroundServiceType="specialUse"` with the `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` property, and
is the only foreground service. `allowBackup=false`, data-extraction rules exclude everything,
cleartext traffic is disabled except the documented dev loopback exception. No location,
storage, camera, contacts, or battery-exemption permissions are requested.

## License

GPL-3.0-or-later. OwnMesh brand and design tokens follow the repository's `TRADEMARK.md` and
`contracts/design/tokens.json` (v1.0.0).
