# Native engine boundary (remote-go + sing-box)

This directory documents the intended product interface. The default HAP keeps native
engines disabled. `entry/build-profile.json5` has no
`externalNativeOptions`, `entry/oh-package.json5` has no `libownmeshremote.so`
dependency, and `tests/check-project.mjs` asserts that no `.so` is referenced or
present. The ArkTS side talks to the engines only through
`entry/src/main/ets/services/NativeBridge.ets` (`NotLinkedNativeBridge` fails closed
with `native_not_linked`) and `services/VpnController.ets`
(`UnlinkedVpnController` fails closed with `vpn_kernel_not_linked`).

## 1. remote-go (`libownmeshremote.so`)

Source of truth: `packages/remote-go` (ADR-0006, `docs/design/09` §2.2).

### Go target decision (W11 probe)

Two minimal C ABI link probes were run with the DevEco native SDK 26.0.1.130 and
the pinned toolchain in `tools/native-lock.json`:

1. `GOOS=openharmony` with the pinned `ohos-go` fork
   (`19667c7abfc332f848b5bd1f293e4aeb0e9991a9`, `go1.26.5`) and `GOARCH` arm64/amd64.
2. `GOOS=linux` with host Go 1.24.5 and the OHOS sysroot clang
   (`-target <arch>-linux-ohos --sysroot=... -D__MUSL__`).

Both probes linked clean shared libraries for arm64-v8a and x86_64 and passed the
previous ELF checks (`check-native-abi.py` with and without `--ohos-go`). The
product NAPI build (`tools/build-native.ps1`) selects **`GOOS=openharmony`**:
the fork carries the OpenHarmony target metadata and runtime support expected by
the OHOS loader/musl, it is pinned in `tools/native-lock.json`, and the sibling
project already used it for device libraries. The Linux+sysroot path remains
only as the legacy smoke probe in `check-native-abi.py`; it is not used for the
product NAPI module. On the HarmonyOS 6.1.1 (API 24) x86_64 emulator the
`GOOS=openharmony` fixture build loaded through NAPI and presented the RFB first
frame (see the evidence notes below).

### NAPI adapter and native presenter (8.5b)

Sources in this directory:

- `ownmesh_napi.cpp`: thin NAPI adapter over `include/ownmesh.h`. Control calls
  (`remoteOpen`, `remoteSubmitPassword`, `remoteClose`, pixel-format/encodings
  assertions, input/trust calls) run on `napi_async_work` and resolve JSON
  envelopes; engine callbacks (`first_frame`, `frame`, `error`, `closed`) cross
  to ArkTS through `napi_threadsafe_function`. `remoteOpen` sends unified
  `{"op":"open"}` then `rfb.open`; a missing password keeps the session pending
  and `remoteSubmitPassword` completes `rfb.open` with `desktop_password`
  (`remember` ignored in 8.5b). `remoteSetPixelFormatCanonical` and
  `remoteOfferEncodings` only assert the canonical 20-byte format and
  `[0,1,5,7,-223,-308,-312]`; Go's `Handshake` still emits the wire bytes.
- `presenter.cpp` / `presenter.h`: single producer thread using the pull model
  (`mesh_poll_frame` then `mesh_copy_frame`), copying RGBA8888 rows by surface
  stride into `OH_NativeWindow` / `NATIVEBUFFER_PIXEL_FMT_RGBA_8888` buffers.
  `attachSurface` / `surfaceStatus` / `detachSurface` / `remoteFrameStats`
  expose only handles and frame statistics (sequence, size, CRC32, center
  pixel) to ArkTS; pixels never cross JSON or the JS heap. No C ABI export was
  added.
- `types/libownmeshremote/Index.d.ts`: contract updated to the pull-mode API
  (RGBA8888, async control calls, presenter functions). The old push-style
  frame callback is removed; `onFrame` ArrayBuffer delivery is not declared or
  implemented in 8.5b.
- `tools/build-native.ps1`: builds `libmeshremote.so` (Go c-shared with
  `-s -w -linkmode external`, `-Wl,--version-script` exporting only `mesh_*`,
  SONAME `libmeshremote.so`, 16 KiB pages, RELRO/NOW/noexecstack) and
  `libownmeshremote.so` (NDK clang++, linking `libmeshremote.so`,
  `libace_napi.z.so`, `libnative_window.so`, `libnative_buffer.so`) plus the
  toolchain `libc++_shared.so` into an output directory. It checks the pinned
  `ohos-go` commit/tree/cleanliness and NDK hashes, and rejects a production
  build containing `rfbfixture` or the fixture marker, while requiring the
  marker in `-Tags rfbfixture` builds.

The actual C ABI exports **10** `mesh_*` symbols:
`mesh_version`, `mesh_free`, `mesh_open`, `mesh_call`, `mesh_set_callback`,
`mesh_poll_frame`, `mesh_copy_frame`, `mesh_close`, `mesh_engine_destroy` (the
nine `//export` entries in `cabi/main_cgo.go`) plus `mesh_verify_bundle`
(`cabi/trust_cgo.go`), required by the existing trust bridge and
`check-native-abi.py`. The version script exports no non-`mesh_*` symbol. The
8.5b spec's "9" count predates/inadvertently omits `mesh_verify_bundle`; the
actual audited count is 10.

Build command (from the repository root, output outside the app source):

```powershell
# Set OWNMESH_HARMONY_TOOLS (ohos-go + ndk) and OM_SCRATCH (cache root) first.
powershell -File apps/harmony/tools/build-native.ps1 -Abi x86_64 `
  -Out "$env:OM_SCRATCH/harmony/libs"
# fixture test build requires a separate explicit output directory:
powershell -File apps/harmony/tools/build-native.ps1 -Abi x86_64 -Tags rfbfixture `
  -Out "$env:OM_SCRATCH/harmony/libs-fixture"
```

The default HAP still builds with no `externalNativeOptions`, no
`libownmeshremote.so` dependency and no `.so` files. `tools/build-rfb-fixture-hap.py`
stages a disposable project copy with the prebuilt x86_64 libraries, the NAPI
type dependency and `tools/rfb-fixture-page.ets`, audits the packaged library
hashes/marker, and reuses `kernel_case.notices` / `ohos_build.sha` with the
existing `tools/native-lock.json` pins. `tools/emulator-rfb-test.py` drives the
host `rfbfixture` over `hdc rport tcp:5901 tcp:5901`, checks the device line
(presenter CRC plus locally asserted canonical `offer`/`pf` constants), samples
the XComponent screenshot, verifies the host-recorded wire trace (`offer`/`pf`
bytes are attributed to `wire-trace-*.json`) and writes evidence with
`SHA256SUMS` under `$OWNMESH_EVIDENCE_BASE`. It takes DevEco/ohos-go/Go/cache
paths from environment variables (`DEVECO_STUDIO_HOME`, `OWNMESH_HARMONY_TOOLS`,
`OWNMESH_OHOS_GO`, `OWNMESH_GO`, `OWNMESH_CACHE_DIR`, `OM_SCRATCH`,
`OWNMESH_EVIDENCE_BASE`). Current 8.5b verification covers only the scripted
loopback fixture first frame (Raw/Tight), not real TigerVNC interop or
real-target SSH (AppStore rejects real targets with `not_configured` before
native open and never sends an empty `ssh_host_fingerprint`).

### Standalone Linux link probe

From `apps/harmony`, set `DEVECO_STUDIO_HOME` or `DEVECO_SDK_HOME` and put Go 1.24.5
on PATH. A Python 3 interpreter runs the check without additional packages.

```sh
python tools/check-native-abi.py
```

The optional arguments `--sdk` and `--go` accept the DevEco SDK root and the host Go
executable. The script cross-links `libmeshremote.so` from the Go C ABI and
`libownmeshremote.so` from the isolated probe in `tools/native-smoke`. Both outputs
stay under the ignored `build/ohos-abi-smoke` directory, outside default HAP inputs.
The module exports only `engineVersion()` and `trustVerifyBundle()`. The former
returns null on an unsupported version. Both methods free Go-owned C strings with
`mesh_free`. A successful check does not grant any remote or VPN capability.

The script checks both ELF machines, C exports, NAPI registration imports,
the dependency allowlist, SONAME, absence of RPATH/RUNPATH and text relocations,
non-executable stack, RELRO and 16 KiB LOAD alignment. Windows-hosted DevEco
OHOS Clang 15.0.4 and Go 1.24.5 passed for arm64-v8a and x86_64. This legacy
probe uses Linux with the OHOS sysroot; it does not exercise the OHOS loader,
libc, Go runtime TLS or signals. The product NAPI build above uses
`GOOS=openharmony`. The HAP builder never reads outputs from this probe.

### OpenHarmony target toolchain

The Windows x64 native build uses the [OpenHarmony Go fork](https://github.com/star4277/ohos-go)
and the DevEco native SDK 26.0.1.130. Use the exact commit and SDK tool hashes in
[`tools/native-lock.json`](../../../../tools/native-lock.json). Set `DEVECO_STUDIO_HOME`
to the DevEco installation and `GOROOT_BOOTSTRAP` to a compatible bootstrap Go tree.
From `apps/harmony`, point `$Tools` at a private tools directory outside this checkout.

```powershell
git clone https://github.com/star4277/ohos-go.git "$Tools/ohos-go"
git -C "$Tools/ohos-go" checkout --detach 19667c7abfc332f848b5bd1f293e4aeb0e9991a9
Push-Location "$Tools/ohos-go/src"
try { & .\make.bat } finally { Pop-Location }
python tools/check-native-abi.py --ohos-go "$Tools/ohos-go"
```

The helper checks the Git commit, tree and clean checkout, Go version and both
OpenHarmony targets. It prints the locally built compiler digest for provenance.
Use a trusted local compiler build. The source revision alone cannot authenticate
a pre-existing executable. Set `GOPROXY` to a populated file proxy for an offline
build. Temporary and module caches stay in the ignored `build/ohos-work` subtree.

The native check uses `GOOS=openharmony` with `GOARCH=arm64` and `amd64`, validates
the embedded Go build metadata, checks ARM64 dynamic TLS relocations and applies the
same ELF checks as the link probe. Only `build/openharmony-verifier` feeds the
optional HAP. The Go runtime and standard library come from the pinned fork.
Keep its BSD license and third-party notices with the corresponding build sources.

### Host verification and optional unsigned HAP

Run these commands from `apps/harmony`. Use the control plane's Python dev
environment, the same Go toolchain, a host C compiler on PATH and the configured
DevEco Studio installation. The HAP builder uses PowerShell.

```powershell
python tools/check-trust-abi.py
python tools/build-verifier-hap.py --ohos-go "$Tools/ohos-go"
```

The first command builds a host C ABI library and calls it through ctypes. It
checks both frozen bootstrap vectors and a newly signed disposable bundle,
including negative tests for tampering, wrong fingerprints, time boundaries,
invalid lengths, null pointers and concurrent calls. The second command rebuilds
and audits the OHOS libraries, stages an isolated project copy, overlays only the
bootstrap verifier provider and declarations, then checks the four packaged
libraries against the audited inputs byte for byte. It writes
`build/openharmony-verifier/ownmesh-verifier-unsigned.hap` without altering application
dependencies or installing anything on a device.

The verifier accepts a locator's independent fingerprint, an 8 KiB bounded bundle
and an explicit millisecond clock. Go verifies the signature, canonical digest,
expiry and signer status. Only the signer ID crosses back on success. ArkTS also
checks the locator origin and ID, requires the signer to be active or retiring,
and repeats verification at confirmation. Manual import without an independent
fingerprint and existing-trust replacement are disabled in this limited build.
It cannot advance inventory authority state or clear tombstones. The unlinked
VPN blocks subscription consumption and storage even after successful verification.

### Product integration status

1. Go builds `internal/{protocol,transport,trust,ssh,rfb,files,clipboard,rotate}` into
   one C ABI library per ABI with `-buildmode=c-shared`, pinned NDK clang, `-trimpath`,
   stripped symbols, 64-bit only, page-aligned with `-Wl,-z,max-page-size=16384`.
   **Done (W11)** by `tools/build-native.ps1` for arm64-v8a and x86_64 with
   `GOOS=openharmony`.
2. A thin C++ NAPI shim links that library and exports the functions declared in
   `types/libownmeshremote/Index.d.ts`. JSON envelopes for low-frequency control
   (open, clipboard, file ops, trust) and compact binary layouts for pointer/key/frame
   hot paths. **8.5b (W11)** implements the RFB open/close/assert/callback/presenter
   surface plus trust bundle verification; inventory/signing and files functions
   resolve `unsupported` until their C ABI exists, and input ops remain
   unregistered in Go.
3. C ABI rules: opaque handle + generation; Go pointers never cross the boundary;
   caller-owned buffers carry explicit length and free functions; callbacks are
   registered once, run on engine threads, never under engine locks, and are rejected
   after destroy; entry points are thread-safe and recover panics into error codes;
   message/frame sizes are bounded; shutdown is idempotent.
4. File descriptors are **borrowed** by the engine (it duplicates them internally);
   the ArkTS/native caller closes its own fd on success, failure, and cancellation.
5. Wiring status:
   - the default HAP remains native-free and keeps `NotLinkedNativeBridge`
     (fail-closed). `NapiNativeBridge`, `RemoteSurface` and the ArkTS remote
     session flow are implemented in the repo but the NAPI module import is only
     injected in the isolated fixture build;
   - the fixture HAP packages x86_64 `libmeshremote.so`, `libownmeshremote.so`
     and `libc++_shared.so`, checked byte-for-byte after packaging;
   - emulator evidence for the disposable fixture build covers the RFB first
     frame; release packaging/signing, real-device runs, input/clipboard/files
     ops and the unlinked default HAP wiring remain future work.

Trust verification for onboarding (`trustVerifyBundle`) is mandatory: the ArkTS
validator checks structure, locator binding, canonical fingerprint, lifetime, and
expiry, then requires `ok:true` from the native Go trust module before any trust state
or token is written to the Asset Store. No "trust anyway" path exists.

## 2. sing-box VPN kernel (`singbox_harmony`)

Source of truth: `docs/design/09` §3.3. The kernel runs only inside the VPN extension
process (`ets/vpn/OwnMeshVpnAbility.ets`, declared as a non-exported `vpn` extension in
`module.json5`). The UI process never loads the kernel library. The extension will:

- render and validate join/final profiles per phase (join: `control_url ==
  headscale_url`, route-less bootstrap TUN with link-only `169.254.0.0/16` addresses;
  final: Headscale-adopted IPv4/IPv6 inside `100.64.0.0/10` / `fd7a:115c:a1e0::/48`,
  `egress_available` handling, same persistent Tailscale `state_directory`/node identity);
- publish an atomic status snapshot (`state`, `profile_phase`, `profile_revision`,
  counters, `updated_at`, `generation`) with a private-storage lock lease;
- be started/stopped by the UI through a transaction generation and timeouts (30 s
  start, 8 s stop) and support physical-network updates.

Today `OwnMeshVpnAbility.onCreate` is a fail-closed no-op and `UnlinkedVpnController`
never reports connected. `PreviewVpnController` simulates states only while Preview
data is enabled and is labelled as such.

### Offline configuration diagnostic

Run from `apps/harmony` with the same SDK, OpenHarmony Go checkout, Node 22.15+
and the control-plane Python dev environment. The second checkout supplies only
the two pinned module graph files. The script checks their Git blob hashes and
copies them into a disposable build directory, changing only the module name.
It leaves both upstream checkouts untouched.

```powershell
git clone https://github.com/bigbearcool/singbox_harmony.git "$Tools/reference"
git -C "$Tools/reference" checkout --detach 415e56ba1d3987b6a1957b968c25d6d21b441ce5
python tools/check-kernel.py --ohos-go "$Tools/ohos-go" --reference "$Tools/reference"
```

Use `--target host`, `--target arm64-v8a` or `--target x86_64` for a single diagnostic.
The host runner pipes disposable control-plane profiles directly through
`prepareMobileProfile` and passes the resulting bytes to sing-box 1.14.3
`libbox.CheckConfig`. It skips the keyless join poll and runs negative checks against
bad endpoint types and unstripped envelopes. Diagnostics return status codes only.
The upstream `SBCheck` wrapper in this revision rewrites the TUN and other fields.
This diagnostic calls libbox directly to preserve the actual address, routes, DNS
and state directory sent by OwnMesh.

The separate OpenHarmony Go library exposes only
`int ownmesh_check_config(uint8_t *input, size_t length)`. A caller must pass at most
262144 UTF-8 bytes from a profile that already passed the application trust checks.
Status 0 means libbox accepted this configuration, 1 means libbox rejected it,
2 means the envelope or input was invalid, and 3 means an internal error occurred.
The library has no start, socket-protection or TUN entry point. It stays outside
the default and locator verifier HAPs. The toolchain pins `with_gvisor` because
both profile phases require gVisor for single-host prefixes. No device-side
configuration checks are claimed.

The 2026-12-14 Windows x64 check produced these local diagnostics. All linked
module checksums matched the pinned `go.sum`. Both shared libraries expose only
the check function and have 16 KiB aligned LOAD segments, RELRO and a non-executable
stack. ARM64 dynamic TLS relocations were checked separately.

| Target | Linked modules | Bytes | SHA-256 |
|---|---:|---:|---|
| Host | 96 | 57,170,432 | `9a57b7e328cb2010037317ec4804b61ca1765c09331359d9511894f21f9df549` |
| arm64-v8a | 102 | 60,922,608 | `b91ddecc94fb711dd27436dd4122c992a237aef7243ad134fe6626b43da0fb21` |
| x86_64 | 102 | 64,778,384 | `facd5a59a98261a196b432ba32c02b62a89f0f2844eaee572dcc3b2ef23f7716` |

### Optional offline HAP

```powershell
python tools/build-verifier-hap.py --mode kernel-check --ohos-go "$Tools/ohos-go" --reference "$Tools/reference"
```

This mode stages a separate project with no requested permissions or URI handlers.
Only the non-exported VPN extension imports `libownmeshcheck_napi.so` on demand.
It materializes one public, credential-free overlay example from the production
renderer in memory. It ignores Wants and never reads subscription data. The
`checkConfig` method accepts a bounded string, rejects embedded NULs and returns
one boolean. Its temporary native input buffer is cleared after use. A failed
import, invalid profile or exception yields an unconfirmed result. Diagnostics
contain only fixed messages. The extension never creates a VPN connection,
requests an OS grant or reports connectivity.

The builder checks the example against the host binary using the same ArkTS
adapter. It audits the native ABI and NAPI imports, checks the four packaged
library digests and every bundled notice, and rejects permissions or an
exported VPN entry. This HAP excludes `remote-go`. Keep these two Go runtimes
in separate processes if they are later used in one production build.

The remaining runtime work requires a signed device build, user authorization,
protection of each kernel socket, VPN descriptor lifecycle handling, private
per-device state and the join-to-final reconnect and rollback tests. A successful
host check or static package audit establishes none of those runtime properties.

### Source and distribution boundary

Build inputs include [OwnMesh's diagnostic sources](../../../../tools/kernel-check/),
the pinned [sing-box release](https://github.com/SagerNet/sing-box/tree/7054cac5124465ffdb145870d7c01885566711b1),
the [module graph](https://github.com/bigbearcool/singbox_harmony/tree/415e56ba1d3987b6a1957b968c25d6d21b441ce5/core),
the [Go fork](https://github.com/star4277/ohos-go/tree/19667c7abfc332f848b5bd1f293e4aeb0e9991a9),
and the build scripts and lock in `tools/`. Each diagnostic's
`build/openharmony-kernel/<target>/sources.json` records the linked modules,
checksums and build inputs. The diagnostic links the GPL-3.0-or-later sing-box
module directly. It does not include the fork's runtime wrappers or TUN patches.
The [offline source archive](../../../../README.md#native-source-archive) checks
the actual HAP libraries against the build reports, includes the native build
inputs and provides a separate offline replay. It excludes the complete HAP
application and proprietary SDK. Before redistribution, review the full
corresponding source, notices and exact build instructions under the project's
GPL release process. These diagnostics have no release signatures.

## 3. HUKS keys (pairing + SSH)

The pairing and SSH client keys are separate non-exportable HUKS P-256 sign-only keys
(not implemented here). `trustSignPairingChallenge` in the contract is the intended
signing entry point; device-key sign-in and key registration buttons are disabled with
an explicit explanation until the native signer exists.
