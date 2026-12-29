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

> **Native integration.** The self-hosted `full` APK includes the pinned libbox VPN
> engine and uses a dedicated Android Keystore key for SSH desktop, SFTP and file
> transfers. The VPN service validates a bound profile before opening a TUN. A fresh
> service callback confirms local startup only. Reaching a peer still requires a
> working network. The existing scripted RFB fixture covers Raw and Tight first
> frames. Routed VPN, physical-device SSH/RFB and end-to-end transfers remain unverified.

## Build & test

For distribution, use the [full self-hosted APK](#full-self-hosted-apk). The
commands below check the Kotlin application with the default `none` mode, which
omits both native engines. They require JDK 17+ (JDK 21 used here), Android SDK
Platform 36 and Build Tools 36.0.0. The first dependency download needs network access.

```powershell
# Windows / PowerShell:
$env:JAVA_HOME = "<JDK-21-home>"
$env:ANDROID_HOME = "<Android-SDK-root>"      # platforms/android-36 + build-tools/36.0.0
cd apps\android
.\gradlew.bat --no-daemon testDebugUnitTest assembleDebug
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

### Native builds and verification

Run the following from `apps/android` after a clean checkout. Use Python 3.10+, Go 1.24.5,
the SDK above and NDK `28.0.13004108`. The scripts accept tool locations through the
environment. The [toolchain lock](tools/native.lock.json) records archive digests and
module checksums. Install the NDK through the Android SDK manager. Check externally
downloaded Go archives against the lock before extraction.

```sh
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.0.13004108"
export OWNMESH_CONTROL_PYTHON="/absolute/path/to/control-plane/.venv/bin/python"
python3 tools/native.py remote
./gradlew -PownmeshNative=remote testDebugUnitTest assembleDebug assembleDebugAndroidTest assembleRelease
python3 tools/native.py check app/build/outputs/apk/debug/app-debug.apk
python3 tools/native.py check --release app/build/outputs/apk/release/app-release-unsigned.apk
"$ANDROID_HOME/build-tools/36.0.0/zipalign" -c -P 16 4 app/build/outputs/apk/debug/app-debug.apk
```

The control-plane Python path enables an offline test using
[`mobile_profile_fixture.py`](../../tools/mobile_profile_fixture.py). The test consumes
temporary values in memory. Avoid logging the generator output. Without this variable
the cross-language test is skipped. The default Gradle mode `none` ignores native outputs.
The `remote` mode requires both JNI ABIs, checks their hashes against the build manifest,
then filters to arm64-v8a for release. Rebuild after a clean or a native source change.
The local manifest detects accidental drift. Release authentication requires a signature.
An isolated `build/native-fixture/remote.json` with the `rfbfixture` tag selects the
loopback TCP transport for debug builds only. Use a fresh build directory for normal
SSH debugging after running the emulator fixture.

For an isolated, fresh development emulator, run the instrumentation with the selected
emulator serial. The optional disposable-device flag enables a separate-process service
test that requires empty app storage. The test suite requires no VPN consent.

```sh
adb -s "$TEST_EMULATOR_SERIAL" install -r app/build/outputs/apk/debug/app-debug.apk
adb -s "$TEST_EMULATOR_SERIAL" install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$TEST_EMULATOR_SERIAL" shell am instrument -w -e ownmeshDisposable true \
  test.ownmesh.app.debug.test/androidx.test.runner.AndroidJUnitRunner
```

The libbox build uses Git, OpenJDK 17, Go 1.26.12 and the same NDK. Run
`python3 tools/libbox.py` to build the pinned
[sing-box v1.14.3](https://github.com/SagerNet/sing-box/tree/v1.14.3) module with the
[pinned gomobile tools](https://github.com/SagerNet/sing-box/blob/v1.14.3/Makefile).
The build verifies the upstream module, applies the [control HTTP patch](../../third_party/patches/sing-box/control-http.patch)
only to a temporary copy, then verifies the patched endpoint against `tools/native.lock.json`.
The initial control key fetch has a 10-second TLS handshake limit and a 15-second total
limit so the existing login loop can retry. Established Noise sessions are unaffected.
After a lock change, rebuild both the AAR and the JNI engine before packaging.
The [upstream build parameters](https://github.com/SagerNet/sing-box/blob/v1.14.3/cmd/internal/build_libbox/main.go)
are narrowed to the required transports and 64-bit targets. This build omits the
legacy SHA-1 TLS compatibility setting. Its AAR, manifest and JNI libraries stay in
`build/native/`. Use `-PownmeshNative=full` to require both artifacts during Gradle
packaging and `tools/native.py check --full` for APK verification.

### Full self-hosted APK

Keep the pinned libbox AAR and manifest in `build/native/`. Select Go 1.24.5,
JDK 21 and the pinned NDK, then build with `OWNMESH_REMOTE_TAGS` unset.

```sh
python3 tools/native.py remote
./gradlew -PownmeshNative=full :app:testDebugUnitTest :app:lintDebug :app:assembleRelease
apk=app/build/outputs/apk/release/app-release-unsigned.apk
python3 tools/native.py check --full --release "$apk"
"$ANDROID_HOME/build-tools/36.0.0/zipalign" -c -P 16 4 "$apk"
```

This produces an **unsigned** arm64-v8a APK with the standard application ID
`test.ownmesh.app`. Debug also supports x86_64. The full APK compresses its native
libraries with DEFLATE and sets `android:extractNativeLibs=true`. Android stores
these libraries separately on installation, so allow about **65 MiB in addition
to the APK** for arm64, plus room for ART and app data. The verifier checks
the packaged manifest, compression, SSH binding, 65 MiB APK limit and each
ELF `PT_LOAD` segment for 16 KiB page alignment. The `remote` build uses
uncompressed libraries aligned to 16 KiB inside the ZIP.

### Remote desktop and files

1. Enroll the device, verify access to the overlay and sign in. In Settings,
   register the device key. This registers a distinct SSH P-256 public key alongside
   the login key. The SSH callback can only use an existing alias. It receives
   a SHA-256 digest and returns a P1363 signature through JNI.
2. Grant this device access to a host-agent target. Refresh the signed inventory,
   select the target and enter its desktop password. The pinned SSH endpoint uses port 22380.
   **Remember password on this device** is off by default. Opting in stores the password
   after successful authentication in a Keystore-encrypted file outside backups.
   Each connection verifies the signed target and establishes a pinned SSH channel
   before reading the saved password. A rejection clears it and prompts for input.
   If a visible desktop disconnects in the foreground, a saved password allows one
   automatic reconnection to the same verified computer within the original lease.
   The session resumes in view-only mode. Tap **Continue control** to send input again.
   The app never resends a manually entered password or retries a rejected password.
   Use **More → Forget saved password** to remove it without ending the session.
3. In Files, choose a permitted directory and select a local document to upload
   or create a new empty document for a download. Use a provider with regular,
   seekable file descriptors. The app uses 64 KiB chunks, transient picker
   grants and an in-memory queue. Downloads stage in an unlinked private file
   and verify size and SHA-256 before copying to the picker result. The provider
   may leave an empty document after cancellation. Allow free space for staging.
   Transfers pause when the app backgrounds and can be resumed in the same process.

### Full build emulator fixtures

After building both native components, select JDK 21 for Gradle. With the Python path
set as above, enable mobile fixtures only on an isolated disposable emulator with
empty app storage and **no VPN consent**. The flag places temporary synthetic credentials
in the test APK under `app/build/`. Keep these local. Do not publish the test APK.

```sh
./gradlew -PownmeshNative=full -PownmeshMobileFixtures=true \
  testDebugUnitTest assembleDebug assembleDebugAndroidTest assembleRelease
python3 tools/native.py check --full app/build/outputs/apk/debug/app-debug.apk
python3 tools/native.py check --full --release app/build/outputs/apk/release/app-release-unsigned.apk
adb -s "$TEST_EMULATOR_SERIAL" install -r app/build/outputs/apk/debug/app-debug.apk
adb -s "$TEST_EMULATOR_SERIAL" install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s "$TEST_EMULATOR_SERIAL" shell am instrument -w -e ownmeshDisposable true \
  -e ownmeshMobileFixtures true -e notClass test.ownmesh.app.vpn.LibboxLifecycleTest \
  test.ownmesh.app.debug.test/androidx.test.runner.AndroidJUnitRunner
adb -s "$TEST_EMULATOR_SERIAL" shell am instrument -w -e ownmeshDisposable true \
  -e ownmeshMobileFixtures true \
  -e class 'test.ownmesh.app.vpn.LibboxLifecycleTest#checkBothModesWithoutOpeningTun' \
  test.ownmesh.app.debug.test/androidx.test.runner.AndroidJUnitRunner
```

The `full` build compiles the typed `src/libbox/` adapter. The other modes compile
`src/noLibbox/` and reject VPN startup. In `:vpn`, the service revalidates the encrypted
profile, removes the mobile envelope, and resolves the endpoint state directory under
`noBackupFilesDir` using a digest of the instance and device identifiers. Only an
overlay profile can start this adapter. The encrypted profile retains its original
exit capability and credentials. The service derives the active mode in memory.

- **Connect mesh** installs only validated mesh routes for the assigned address
  families. IPv4-only meshes leave IPv6 on the physical network. The native config
  drops exit outbounds, credentials and tunnel DNS. The signed management names
  still resolve through `overlay-hosts`. Other queries use the physical network
  selected for each lookup, with the validated bootstrap resolver used when no
  physical DNS is available at startup.
- **Enable exit** requires an explicit tap on an active, confirmed final profile.
  The service installs the validated default routes and uses the supplied exit
  and tunnel DNS. An unassigned IPv6 family stays blocked in this mode.
  **Disable exit** rebuilds a mesh-only tunnel. A failed enable may retry
  mesh-only once. A failed disable never restarts the old exit.
- Home **Refresh** checks the subscription on a live, confirmed mesh, including
  after an app restart. An HTTP 304 or equivalent JSON keeps the live mode.
  Inventory retries and routine device updates do not fetch the subscription.
  A late success cannot bring back a disconnected tunnel.
- A new profile, manual reconnect, system restart or rollback starts mesh-only.
  The signed-out screen can reconnect a saved mesh and turn off an active exit.
  VPN consent remains mandatory. A declined prompt leaves the encrypted
  candidate available for retry without reusing the enrollment link.

The fixture tests cover strict validation, native configuration checks in both
modes and the service boundary up to system consent. Never grant VPN permission
to a build with `ownmeshMobileFixtures`. Use the separate offline probe below.

The server must set `stack: "gvisor"` for the single-address TUN. The pinned
[default mixed stack](https://github.com/SagerNet/sing-tun/blob/bca4bf029237/stack_mixed.go#L28-L36)
uses a [system stack requiring an adjacent address](https://github.com/SagerNet/sing-tun/blob/bca4bf029237/stack_system.go#L97-L109).
With a /32 or /128, validating the JSON alone can succeed before startup fails.
The service serializes native startup and shutdown. It uses
[`startOrReloadService`](https://github.com/SagerNet/sing-box/blob/v1.14.3/experimental/libbox/command_server.go)
without starting a gRPC listener. The platform adapter exposes the service-owned TUN
descriptor for [libbox to duplicate](https://github.com/SagerNet/sing-box/blob/v1.14.3/experimental/libbox/service.go),
filters physical networks and requires `VpnService.protect` for outbound sockets.
Shell, SSH agent, bridge and system-proxy operations are unavailable.
Release provenance, dependency verification, SBOM, notices and device acceptance remain open.

### Protected subscription handoff

The UI process alone replaces the encrypted onboarding record, including its
candidate and confirmed slots. Every replacement gets a new unpredictable positive
revision. The VPN process alone writes a fixed, private staging file with a separate
Android Keystore AES-GCM key. A request names a purpose, the expected revision and
a one-use random request number. The service checks the caller UID, reads the
matching record and derives the portal, bootstrap header and ETag locally.
Binder carries a numeric request and result, with an 11-long state frame for
callbacks. The UI checks the issuing record and subject, claims the live request
once within 30 seconds, validates the profile again, and replaces the candidate
only if the encrypted record is still current. The UI cannot supply a destination,
path, profile, auth material or conditional header through Binder.

Only a valid final profile can enter the staging file. A pending join keeps the
current session. A conditional 304 keeps the confirmed profile. A 404 records an
encrypted marker bound to the instance, device and token digest. This also covers
a local revision change with the same token. The service stops the VPN and the
UI purges the main record, including on restart after a missed 404. A replacement
token stays independent. If a marker write fails the service still blocks that
subject in memory and requests a purge. Losing both writes to a storage fault
requires revalidation before relying on a restart.

A stale response, concurrent fetch, lost binding, changed revision, interrupted
write or unauthenticated file cannot authorize a replacement. A staged body left
after process death has no live acknowledgement. The service removes stale
ciphertext at startup, on subsequent requests or when a lease expires. Always-on
can only restore a confirmed final. A failed candidate check or kernel start can
retry the previous confirmed final once. Permission loss stops activation. Only a
fresh, matching live callback for the active candidate can promote it. A successful
rollback keeps the old confirmed record and shows the candidate error.

### Disposable offline VPN probe

The normal test runner never grants VPN permission. A separate debug-only
build can exercise the OS dialog, TUN descriptor and revocation on an isolated
emulator. The `test.ownmesh.app.tunprobe` manifest removes `INTERNET`, the launcher,
the regular VPN service and notification permission. By default the synthetic
configuration has one link-local /32 address and no routes or DNS. Add
`-e ownmeshMeshProbe true` to the consent test to exercise the production
Builder settings with a fixed offline /24 and a synthetic mesh DNS address.
Neither probe has a default route, peers, exit credentials or IP socket permission.
Use a new disposable emulator with Wi-Fi and mobile networks disabled, no default
network, no personal accounts, and no ADB forwarding. Check the exact serial first.
Run the two tests separately, with the unprivileged test first.

```sh
./gradlew -PownmeshNative=full -PownmeshOfflineTun=true assembleDebug assembleDebugAndroidTest
adb -s "$TEST_EMULATOR_SERIAL" install app/build/outputs/apk/debug/app-debug.apk
adb -s "$TEST_EMULATOR_SERIAL" install app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
runner=test.ownmesh.app.tunprobe.test/androidx.test.runner.AndroidJUnitRunner
adb -s "$TEST_EMULATOR_SERIAL" shell am instrument -w -e ownmeshDisposable true \
  -e class test.ownmesh.app.vpn.LibboxLifecycleTest "$runner"
adb -s "$TEST_EMULATOR_SERIAL" shell am instrument -w -e ownmeshConsentProbe true \
  -e class test.ownmesh.app.vpn.OfflineTunTest "$runner"
```

The second test requires explicit consent in Android. Use system VPN settings to
forget the probe once the VPN is connected. The test checks the original and duplicated
TUN descriptors, the revocation callback, service destruction and loss of consent.
Use a new disposable emulator for a fresh run. If a startup failure released the
descriptors while consent is still valid, an explicit diagnostic rerun with
`-e ownmeshResumeConsent true` requires the previous probe record and that same
grant. It cannot open a new consent dialog.

On the isolated API 35 emulator, the unprivileged command server lifecycle and
invalid pipe descriptor rollback test passed. The first authorized /32 run with
the default stack established the TUN but failed at native startup and released
the descriptor. With the existing grant and explicit gVisor, the probe established
`tun0` at `169.254.20.1/32`, verified nonblocking mode and started libbox.
Android reported the VPN as connected. Forgetting it in Settings delivered
`onRevoke`, released the descriptors, destroyed the service and removed the interface.
A fresh API 35 run with `ownmeshMeshProbe` used the same Builder settings as a
mesh-only connection. Android installed `100.64.42.2/32` on `tun0`, the
`100.64.42.0/24` route and `100.64.42.1` DNS, with no VPN default route.
Forgetting the VPN removed the interface and its routes. The emulator had no
physical default network, SIM, Wi-Fi or forwarded ports. Live enrollment, DNS
resolution, physical IPv6 traffic, exit routing and network changes still need
verification against a routed deployment.

### Test results (this snapshot)

Local checks used Windows, JDK 21, SDK 36, Gradle 8.14.3 and
`-PownmeshNative=full`, with `OWNMESH_CONTROL_PYTHON` set for offline fixtures.

- `:app:testDebugUnitTest` covers
  the offline control-plane renderer, both address families in the profile handoff,
  bundle and inventory trust, device actions, remote and file operations using
  recording engines, unavailable native libraries and stale VPN snapshots.
- `:app:lintDebug` fails on errors.
- `python -m unittest discover -s apps/android/tools -p "test_*.py"` passed **10 tests**.
- Earlier disposable x86_64 API 35 emulator runs covered real JNI/Go native handle and input
  bounds, callback reentry/replacement, shutdown and file-descriptor ownership, full libbox
  1.14.3 gVisor configuration checks, and TUN establishment/revocation/removal; those are
  device-specific evidence, not general device/routing acceptance.
- `:app:mergeDebugNativeLibs` included both arm64-v8a and x86_64. The R8 release APK
  includes arm64-v8a only. The local unsigned APK was about **22.6 MiB**, or
  **87.4 MiB** including extracted libraries before ART and app data. The APK passed
  `tools/native.py check --full --release` and `zipalign -c -P 16 4`. Its packaged
  JNI and libbox files matched the native build and pinned AAR byte for byte.
  The checks exclude signing, installation, a 16 KiB kernel and real peers.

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
| `.data.secure` | `AndroidSecretStore` (EncryptedSharedPreferences), `AndroidKeystoreFileCipher` + `EncryptedFileStore` (AES-256-GCM, atomic replace), `AndroidKeystoreSigner` (EC P-256 sign-only, DER→P1363, pairing challenge messages), `AndroidKeystoreSshKey` (separate P-256 SSH key) |
| `.data.store` | `AppPreferences` (DataStore: theme, language, auto-reconnect, dev API base), `OnboardingRecord` + encrypted `ProfileRepository` (join/candidate/previous/confirmed slots), `ProtectedProfileExchange` and `ProfileMailbox`, raw snapshot store, `SafTransferFile` for temporary picker grants and staged downloads |
| `.vpn` | `OwnMeshVpnService` (separate `:vpn` process, AIDL), `VpnController`/`ServiceVpnController`, `VpnEngine` boundary + `LibboxVpnEngine` (full builds), `FakeVpnEngine` (tests only), `VpnSnapshot` |
| `.nativebridge` + `dev.ownmesh.remote` | JNI facade matching `packages/remote-go/jni/ownmesh_jni.c` and `include/ownmesh.h` (`OwnMeshNative.kt`, lazy load, fd detach + finally close, callbacks), `RemoteEngine` interface, `JniRemoteEngine`, `UnavailableRemoteEngine`, `FakeRemoteEngine`, `RemoteProtocol` op envelopes |
| `.ui` | `AppViewModel` (StateFlow coordinator), `OwnMeshApp` (adaptive shell: bottom bar <600 dp, rail ≥600 dp), `ui/theme` (`OwnMeshTokens` mapped from `contracts/design/tokens.json`, `OwnMeshTheme`), `ui/components` (cards, glass nav bar with solid fallback, status pills, notices, segmented controls, step-up/confirm dialogs, own vector icons, orbit brand mark), `ui/screens` (onboarding, login, overview, devices, permissions, remote desktop, files, security & settings) |
| `res/` | `values/strings.xml` (en) + `values-zh-rCN/strings.xml` (zh-CN), matching keys and placeholders; adaptive icon; network security config (cleartext off except loopback dev exception); data extraction rules (no backup/transfer) |

### Design mapping

| Design source | Implementation |
|---|---|
| 09 §1.1–1.3 shared boundary, secure storage, permissions | Package layering above; secrets in Keystore-backed encrypted prefs/files; session cookie/CSRF in memory only; OnboardingForm/bundle single-use in memory; permission model in `domain/Permissions.kt` |
| 09 §2.1–2.3 trust, bootstrap, profiles | `Locator`, `StrictJson`/`CanonicalJson`, `BundleVerifier`, `ProfileValidator` (phase-specific), `InventoryTrust` (pre-existing eligible signer only, mandatory active+retiring signatures, authenticated catch-up, forward-only key transitions, permanent tombstones, sequence/revision/digest rules, target certificate verification, revoked targets), `PortalFetcher`, `TlsPins` |
| 09 §2.4 Fresh / step-up | `StepUpDispatcher`, `StepUpReducer`, `StepUpDialog` (draft kept, 403 step_up_failed / 429 inline with countdown, only 401 session_invalid expires), server-enforced Fresh with one retry after success |
| 09 §4 Android architecture, process topology | Single Activity + Compose; `:vpn` service via AIDL bound controller + persisted snapshot; tokens never logged; UI shows "unknown" on binding loss, a future timestamp or a snapshot older than 10 s |
| 09 §5 VPN/libbox/VpnService/FGS | Builder populated only from a validated profile, `establish()` result checked, `onRevoke`/`onTaskRemoved`, `specialUse` foreground service in `:vpn`, `vpn_status`/`vpn_alerts` channels, protected physical-network subscription fetch via `VpnService.protect`, typed `VpnEngine` with libbox in full builds |
| 09 §5.5 state machine | `BundleLifecycle` reducer (join→final, proxy_only, 409 consumed, 404 purge, pending activation after 60 s, egress_available false overlay-only + refresh/reconnect, invalid final, retry semantics) |
| 09 §6.1–6.4 remote/files/keys/clipboard | `RemoteDesktopPolicy`, `RfbGuard` (canonical 32-bpp bytes, allowlisted encodings, no Continuous Updates), `TransferQueue` (32-item cap, per-direction concurrency, no-overwrite conflicts, cancel-before-commit, needs_reselect rules, settings mapping), `RemoteProtocol`/fd ownership in JNI facade |
| 03 §3.3 mobile envelope, §3.5 validation | `MobileProfileWire` requires the mobile envelope under `profile` and a matching binding from the encrypted record. `ProfileParser` validates schema version, phase, egress_available, TUN/envelope consistency, join link-local 169.254/16 route-less, final adopted overlay addresses (100.64.0.0/10, fd7a:115c:a1e0::/48), default routes, control_url == headscale_url, state directory reuse, no auth_key in final, no egress when unavailable, egress selector when available, DNS rules and canonical per-HY2 SPKI pins |
| 04 / ADR-0011 envelopes | `InventoryTrust` Ed25519 over `OwnMesh inventory v1\n` + canonical payload, `OwnMesh target-certificate v1\n`; bundle fingerprint over `OwnMesh bootstrap v1\n` + canonical complete bundle; bundle signature over canonical JSON without `signature` |
| 06/07 visual & UX | Warm alabaster/obsidian tokens, blue accent, no Material purple, dynamic color off, 44 dp minimum touch targets, glass only on floating bars/sheets with solid fallback under reduced transparency, dark remote viewport, reduced-motion-friendly (no looping decorative animations), adaptive layouts, bilingual copy |
| 05 brand | OwnMesh wordmark text + natively drawn OwnMesh Orbit mark (open ring + accent node), own vector icons, no external images/fonts |
| ADR-0006 | Shared Go engine consumed through C ABI/JNI facade; fd borrow/dup contract implemented in Kotlin facade (`detachFd` → call → `finally` close detached fd); callbacks on engine threads; no protocol reimplementation for RFB/VNC in Kotlin |

## Not done / unverified

These are deliberately called out and are **not** claimed to work:

1. **Routed VPN.** The isolated probe exercises Android's local VPN interface.
   The UI requests a fresh TUN sample every five seconds while visible. A lost
   service binding or a sample older than ten seconds gives an unknown state.
   A valid descriptor cannot confirm connectivity to a peer.
   Join → final, egress recovery, always-on restart, network changes and the 30-minute
   screen-off test still require a routed deployment. Before VPN consent, the first
   bootstrap and subscription fetches require a physical default network. They bind
   DNS and sockets to that network and fail closed if a VPN is the default. They
   have no authorized service for Android socket protection yet. Verifying that
   pre-consent path against §5.2 remains open. Poll and refresh requests require
   the VPN service to protect every socket even while the tunnel is down or rebuilding.
   The new numeric Binder protocol still needs end-to-end routed verification.
2. **Native remote operations.** Both native modes use Keystore-backed SSH. Only the
   isolated debug TCP fixture is built with `ownmesh_no_ssh`. An unloaded engine
   reports `native_unavailable`. A loaded engine without the Keystore callback
   returns `not_configured`. Verify input, clipboard, SSH/RFB and transfers against
   an authorized target on a physical device.
3. **Device acceptance.** Validate VPN consent and revocation, notifications, SAF,
   Compose navigation and real remote sessions on Android hardware.
4. **Camera QR scanning.** Not implemented (no ML Kit/CameraX dependency). The manifest
   intentionally declares no `CAMERA` permission because no shipped feature uses it. Paste and
   the `ownmesh://join/v1` deep link are supported and unit-tested; a QR code carries the same
   locator string.
5. **Trust signature verification provider.** Android `remote` and `full` select
   Go `crypto/ed25519` at build time for bootstrap and inventory. The bounded JNI
   primitive verifies only a signature. Kotlin enforces the canonical envelope, time
   window, locator binding and pretrusted signing keys. The `none` build uses JCA and
   rejects verification if either the signature algorithm or public-key import provider
   is missing. The UI distinguishes a missing verifier from a rejected signature.
   A failed signature is never retried with another provider. Device testing on
   API 26–32 is still required.
6. **Pairing-key login proof encoding.** `signInWithDeviceKey` signs the exact challenge message
   (`OwnMesh v1\n{origin}\nlogin\n{device_id}\n{nonce}`) with the Keystore P-256 key and submits
   `{purpose, nonce, public, signature}` (base64url, P1363). Check registration and login
   against a real control-plane session on a device.
7. **Inventory/API schema drift.** `contracts/api/openapi.json` does not exist yet; DTO
   normalizers are tolerant and follow `docs/design/02` §4.2/§7.2. Inventory trust state is kept
   in memory per session and seeded from the bundle authority keys; per-subject trust state and
   target revisions are not yet persisted across process death.
8. **Two-phase final profile validation before sign-in.** Onboarding accepts `phase=final`
   addresses inside the supported overlay prefixes (100.64.0.0/10, fd7a:115c:a1e0::/48) and
   records them as adopted; exact matching against server-reported adopted addresses applies on
   reauth/refresh and must be cross-checked with signed inventory after sign-in.
   The final mobile profile binds its management hosts to the verified bundle,
   validates the full-tunnel envelope before deriving mesh-only routes, and rejects
   invalid HY2 pins. The pending
   join poll never replaces a running join. The TUN data path still needs verification
   against a routed deployment.
9. **Release.** Repeat `tools/native.py check --full --release` with the signed
   APK to enforce the 65 MiB limit. No release key is present.
10. **Transfer UX details.** `AppViewModel` wires `startTransfer`, `pauseTransfer`,
    `resumeTransfer`, `cancelTransfer`, and `reselectTransfer` to the canonical
    `transfer.upload.{begin,resume,write,commit,abort,status}` and
    `transfer.download.{begin,read,close}` ops via `handle.callWithFd` (preserving
    `detachFd()` + `finally` close ownership) and maps host error codes
    (`destination_exists`, `unauthorized_binding`, `transfer_not_found`, `prefix_mismatch`,
    `source_changed`, `digest_mismatch`, `not_configured`, `native_unavailable`) to
    `TransferError`. The app uses transient single-document grants. End-to-end host
    `ownmesh-transfer` RPC acceptance, SAF persistable tree grants, encrypted journals,
    recovery after process death and share-intent intake remain pending.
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
- **TLS pinning** applies a bundle-supplied internal CA (`control_ca`) per admin origin when
  present; system trust is used otherwise. Pin state is rebuilt from the verified record.
- **Deep link** only handles `ownmesh://join/v1?...`; the strict grammar/validation lives in
  `Locator` and rejects everything else locally without network access.
- **Step-up password** lives only in the dialog composable and is cleared after use or cancel.
  `StepUpDialogState` carries only logical action keys.
- **Chinese strings** are authored in-repo (not generated from `contracts/i18n`, whose web
  catalog covers Web console keys only); 607 keys and 4 plurals were validated for parity.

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
