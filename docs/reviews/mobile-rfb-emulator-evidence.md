# Mobile RFB decoder and emulator acceptance evidence (8.5b / G2-12 / G3-05)

**Status: 8.5b is PARTIAL, not PASS. G2-12 remains PARTIAL. G3-05 remains PARTIAL.
#8.5 cannot close. M0.5 remains OPEN.**

This record archives the Android and HarmonyOS RFB decoder wiring, shared wire
vectors and emulator first-frame evidence merged into the current line. It does not
promote 8.5b to PASS: the authority clause still requires the first frame to be
rendered through the **real host guard**, and the evidence below uses the scripted
`rfbfixture` server and emulators only.

## 1. Sources, merge commits and post-merge fixes

- Android source branch tip: `62fc92b` (`mobile-rfb`).
- HarmonyOS source branch tip: `3e52726` (`mobile-rfb-harmony`).
- Merge commits: `b87b416` (mobile-rfb) and `e9e32b9` (mobile-rfb-harmony).
- Post-merge fixes:
  - `369f2f4`: replaced the W5 binary `.bin` RFB vectors with textual `.hex`
    files and fixed emulator script hygiene; the repository binary allowlist was
    not relaxed.
  - `a7b8d92`: remote-go `go vet` fixes, `ownmesh_no_ssh` tag separation for the
    Android production JNI build, and the Android release APK 65 MiB gate
    handling.
  - `1a774cc`: `smoke_restore` cleanup follow-up (unrelated to RFB content; part
    of the same CI repair sequence).
- The emulator runs and package/native hashes below were captured on the branch
  tips (`62fc92b` / `3e52726`) before those merge-only hygiene and build-flag
  fixes. Post-merge local checks (Go, Android JVM, Harmony Node/project) are
  listed separately in §8.
- The W5 shared Go decoder, fixture, JNI/NAPI adapters, frame sinks/presenters and
  emulator driver scripts are implemented on this line; the earlier audit stating
  "only guard constants/rules" is historical and superseded by this record.

## 2. Authority clause and status decision

The [M0.5 exit detail](m0.5-exit-detail.md#criterion-85b-mobile-rfb-decoders-and-device-acceptance)
records the authority clause unchanged from design 14 §2 M0.5:

> G3 case 5 / G2-12 mobile: Android and HarmonyOS decode RFB with shared
> format/encoding vectors and render the first frame through the real host guard;
> real Android/HarmonyOS device or emulator acceptance (client-role vector tests do
> not claim a mobile host policy/pin state machine).

Status mapping:

| Item | Status | Basis |
|---|---|---|
| M0.5 #8.5b | **PARTIAL** | Mobile decoders are wired to the shared Go decoder via Android JNI and HarmonyOS NAPI; `rfb.open`/`rfb.close` are registered; frame sink/presenter and first-frame rendering work against the scripted `rfbfixture` on both emulators; shared format/encoding vectors are present and shared by Go, Android and HarmonyOS. The clause's "render the first frame through the real host guard" remains unrecorded: there is no mobile-client trace through the real host-agent RFB guard or against real TightVNC/TigerVNC. |
| G2-12 SetPixelFormat/decoders | **PARTIAL** | Desktop packaged-noVNC real host-guard trace is PASS under 8.5a. Mobile first-frame/SetPixelFormat/SetEncodings/vector evidence is PASS against the scripted fixture on API 35 and API 24 x86_64 emulators, but the mobile client is not traced through the real host guard/real VNC server. |
| G3-05 patched noVNC/wire trace | **PARTIAL** | Desktop 8.5a PASS; mobile shared format/encoding tests and fixture/emulator first-frame evidence are present. The closure case still lacks the mobile first-frame trace through the real host guard/real TightVNC/TigerVNC and real-device acceptance. |
| M0.5 #3a | **PARTIAL** | Mobile decoder wiring is no longer an open repository gap and is cross-referenced to 8.5b. Remaining: full G2-11 crash/expiry cleanup and client-local download-temp evidence; mobile real host-guard trace; release source-bundle/installer notice/MPL packaging (M6/non-M0.5 distribution work under 8.7). |
| M0.5 #8.5 | **Cannot close** | 8.5a desktop is PASS, 8.5b mobile is PARTIAL pending the real host-guard trace. |

The desktop run (8.5a) does not satisfy this mobile clause: it validates the
packaged patched noVNC client path against the Go host-agent guard and
Xtigervnc/TigerVNC, not the Android or HarmonyOS client path.

## 3. Shared format/encoding vectors and exact wire bytes

Shared vector directory: `packages/remote-go/internal/rfb/testdata/vectors/`.
It is **not** `contracts/protocol/vectors/`; no RFB golden vector was placed under
the protocol contracts directory.

| File | Bytes | SHA-256 |
|---|---:|---|
| `expected.json` | 1,202 | `97f79712e6db8994b912aef34b7ba0251d2c840f226686cd67c509a520cf9581` |
| `first_frame_raw.hex` | 24,610 | `501d31a66154c4b6aaa724eb8e7168b73861c74477bab9319928bf9dcb769961` |
| `first_frame_tight.hex` | 1,062 | `a2501c1ccaf2caef86e8254ae7a1cca39a2d1d858d85cc634b53c27f64a206b20` |
| `set_encodings.hex` | 65 | `dad139c1c46cadc22c1cfeca3a305fe28d56919e60ce331e39d9075e3fbfe52a` |
| `set_pixel_format.hex` | 41 | `f52302a665a7307159f4e2d797dd68ac7b53179922ad5ff2f5a68e0b559e31ca` |

Exact canonical wire bytes (hex text is 40 characters for a 20-byte
`SetPixelFormat` message and 64 characters for a 32-byte `SetEncodings` message):

```text
set_pixel_format_hex = 000000002018000100ff00ff00ff100800000000
set_encodings_hex    = 0200000700000000000000010000000500000007ffffff21fffffeccfffffec8
```

`expected.json` expected values: frame `64x48`, `frame_crc32=7e97d53d`, center
`(32,24)` RGBA `[16,32,48,255]` (`102030ff`), center RGB `[16,32,48]`, corners
`(0,0)=[255,0,0]`, `(0,47)=[64,128,255]`, `(63,0)=[0,255,128]`,
`(63,47)=[200,100,50]`, encodings `[0,1,5,7,-223,-308,-312]`, forbidden message
types `[6,150]` (clipboard type 6 and Continuous Updates type 150), and fixture
endpoint `127.0.0.1:5901` (`tcp`, disposable fixture target). W5 originally stored
the raw and Tight frames as binary `.bin`; `369f2f4` converted them to `.hex` to
respect repository binary rules without relaxing `tools/check_repo.py`.

Sharing on the current line:

- Go tests and `cmd/rfbfixture` read this directory (`internal/rfb/loopback_test.go`,
  `cmd/rfbfixture/fixture_test.go`).
- Android instrumentation assets include this directory directly
  (`apps/android/app/build.gradle.kts`: `androidTest` asset `srcDir` points at
  `packages/remote-go/internal/rfb/testdata/vectors`).
- HarmonyOS `tests/check-project.mjs` and `tools/emulator-rfb-test.py` read the
  same directory for `expected.json`, `set_pixel_format.hex` and
  `set_encodings.hex`.

## 4. Implemented wiring on this line

- Shared decoder: `packages/remote-go/internal/rfb`; transport operations
  `rfb.open` and `rfb.close` are registered by
  `packages/remote-go/internal/remoteops` (only these two RFB ops; input,
  clipboard and quality ops remain unregistered/unknown). The unified `open`
  operation is used for the session, fixing the prior `ssh.open`/`open` mismatch.
- Android: JNI exports `nativePollFrame`/`nativeCopyFrame`, `RemoteEngine` unified
  open path, `RemoteFrameSink` pixel-buffer sink, `AppViewModel` frame snapshot
  collection, and remote viewport rendering; debug/instrumentation tests cover
  the JNI frame path and UI ViewModel first frame.
- HarmonyOS: NAPI adapter (`entry/src/main/cpp/ownmesh_napi.cpp`), presenter pull
  model (`presenter.cpp`/`presenter.h`, `mesh_poll_frame`/`mesh_copy_frame` into
  an `OH_NativeWindow` `RGBA_8888` buffer), `RemoteSurface`/`RemotePage` XComponent
  rendering, and `RemoteSession` event lifecycle. The default product HAP keeps
  `NotLinkedNativeBridge` fail-closed and stays native-free; the disposable
  fixture HAP injects the NAPI module and packages the fixture build.
- Fixture transport: the TCP bypass (`dial_fixture.go`) is compiled only with
  the `rfbfixture` build tag, accepts only `127.0.0.1`, and is replaced by an
  `unsupported` stub in production builds. `native.py` and the emulator scripts
  scan production `libmeshremote.so` for the `rfbfixture` marker and the
  `ownmesh-rfbfixture-transport-tcp-v1` marker and require zero occurrences in
  production and presence in the fixture build.
- The Android production JNI build adds `ownmesh_no_ssh` (see §7) and the shared
  decoder/engine are still built into the production library; only the scripted
  TCP fixture transport is compiled out.

## 5. Android emulator evidence

Evidence bundle: external repository-external read-only emulator evidence whose
`SHA256SUMS` has SHA-256
`57a11e605992f63550f5abbc6b8b989d18751215feb37ecf9ecc641f829a0246`
(2,338 bytes). It was produced by `apps/android/tools/emulator-rfb.sh` on an
isolated emulator.

| Item | Result |
|---|---|
| Emulator | Android API 35 x86_64 emulator (`ro.build.version.sdk=35`, `ro.product.cpu.abi=x86_64`) |
| Fixture | Scripted `rfbfixture`, Raw and Tight connections, 64x48 |
| Instrumentation | `RfbFirstFrameTest` + `RfbViewModelUiTest`: `OK (2 tests)`; no skipped/assumption marker accepted |
| First-frame logcat | `RFB_FIRST_FRAME_OK w=64 h=48 center=102030ff checksum=7e97d53d`, `RFB_FRAME_SINK_OK`, `RFB_VM_UI_OK w=64 h=48 center=102030ff checksum=7e97d53d` |
| Wire trace check | `set_pixel_format_hex` matches `set_pixel_format.hex` exactly; `set_encodings_hex` matches `set_encodings.hex` exactly; clipboard message type 6 count 0; Continuous Updates type 150 count 0; `fbur_ms` all positive and non-decreasing |
| APK hashes | debug APK SHA-256 `a240eb89…ee595`; androidTest APK `2e45b346…69265` (pre-merge branch evidence) |
| Fixture marker check | Production `libmeshremote.so` contains no `rfbfixture`/fixture marker; fixture library contains the marker; `FIXTURE_MARKER_CHECK_OK` |
| Native library hashes (pre-merge branch evidence) | production arm64 `73d97fcb…cdd33f`, x86_64 `bd054a27…ed5c10`; fixture arm64 `9834d907…3a56`, x86_64 `95e77133…f08` |
| Post-merge unit tests | `testDebugUnitTest` BUILD SUCCESSFUL: 23 XML suites, 162 tests, 0 failures, 1 expected skip (`MobileProfileContractTest`); `assembleDebug` passed |
| Commands | `apps/android`: `./gradlew --no-daemon testDebugUnitTest assembleDebug`; instrumented evidence script `apps/android/tools/emulator-rfb.sh` (opt-in disposable emulator; writes evidence and `SHA256SUMS`) |

The post-merge Android JVM count (162 tests) includes the new remote-engine,
frame-sink and ViewModel tests added on the merged branch; the emulator run
itself used the branch-tip APKs.

## 6. HarmonyOS emulator evidence

Evidence bundle: external repository-external read-only emulator evidence whose
`SHA256SUMS` has SHA-256
`237245047363c3c8e10d1226c099152f88560baf611036c8fa8a39cf2ec69a67`
(5,069 bytes). It was produced by `apps/harmony/tools/emulator-rfb-test.py` on an
isolated emulator.

| Item | Result |
|---|---|
| Emulator | OpenHarmony-6.1.1.125 API 24 x86_64 emulator |
| Fixture | Scripted `rfbfixture` over `hdc rport tcp:5901 tcp:5901`, Raw and Tight |
| Frame result | `64x48`, CRC `7e97d53d`, center `102030ff`, offer `[0,1,5,7,-223,-308,-312]`, `pf=000000002018000100ff00ff00ff100800000000` |
| Screenshot sampling | XComponent screenshot center and four corners exactly match expected colors (center `102030`, corners per `expected.json`) |
| Wire trace | Host-recorded trace checked against the shared vectors (`set_pixel_format_hex`/`set_encodings_hex` exact, clipboard/Continuous Updates absent, FBUR timing positive/non-decreasing) |
| Lifecycle | Close/reopen ×4 cycles plus XComponent destroy/rebuild passed (final/rebuild `seq 38`, CRC `7e97d53d`, center `102030ff`) |
| Fixture HAP | Unsigned disposable fixture HAP SHA-256 `2e3c92da1b302cf82e2833d954f1ffcdd18b9c2827129e9b4e81202c30e37abf` |
| Marker scan | Production NAPI/native libraries contain no fixture marker (clean); fixture library contains `rfbfixture`/`ownmesh-rfbfixture-transport-tcp-v1` |
| Post-merge Node/project checks | 64 Node tests passed, 0 failures; `tests/check-project.mjs` 14 checks passed; i18n/tokens checks current (596 logical strings, 2 plural families) |
| Commands | `apps/harmony`: `node --import ./tests/register.mjs --test "tests/*.test.mjs"`; `node tests/check-project.mjs`; `python tools/emulator-rfb-test.py --encoding both` (opt-in disposable emulator; writes evidence and `SHA256SUMS`) |

The default product HAP remains native-free and fail-closed
(`NotLinkedNativeBridge`); only the disposable fixture HAP packages the NAPI
RFB libraries. No signed release/HAP tag build is claimed.

## 7. Android APK 65 MiB gate handling and other build boundaries

- The 65 MiB release gate is unchanged (65 × 1024 × 1024 = 68,157,440 bytes).
- A local full release APK (with libbox and both native components) measured
  68,087,111 bytes, leaving 70,329 bytes of headroom; `tools/native.py check
  --release --full` passed.
- `a7b8d92` keeps the Android production JNI build under the gate by compiling
  with the `ownmesh_no_ssh` tag, which excludes the currently unused SSH client
  stack because Android has no platform keystore injection surface yet (real
  target SSH returns `not_configured`). It does not relax the gate or remove the
  RFB decoder/JNI stack; `native.py` also passes `-gcflags=std=-l` and strips
  symbols while preserving 16 KiB `max-page-size` ELF alignment.
- `tools/native.py check` verifies the production libraries contain no fixture
  marker. Production/fixture `.so` hashes recorded in §5 are pre-merge
  branch evidence; post-merge flag changes (`ownmesh_no_ssh`, trim flags) alter
  the production hashes and were not re-run on an emulator in this evidence set
  (local Android JVM tests and `assembleDebug` did pass after the merge).
- arm64 coverage is limited to ELF class/ABI and `PT_LOAD` 16 KiB alignment
  checks in `tools/native.py`; no arm64 device or emulator execution is claimed.

## 8. Local and post-merge verification

- `packages/remote-go`: `go vet ./...` and `go test -race ./...` passed,
  including `cmd/rfbfixture`, `internal/rfb`, `internal/remoteops`,
  `internal/transport`, `internal/sshclient`, `internal/vnc` and related
  packages; `go test -tags ownmesh_no_ssh ./internal/remoteops
  ./internal/transport` passed.
- Android: `testDebugUnitTest` BUILD SUCCESSFUL, 23 XML suites, 162 tests,
  0 failures, 1 expected skip (`MobileProfileContractTest`); `assembleDebug`
  passed.
- HarmonyOS: 64 Node tests passed; `check-project.mjs` 14 checks passed; i18n
  and tokens checks current.
- Repository checks: `tools/check_repo.py` (24,238 checks) and
  `tools/check_contracts.py` (5,973 checks) passed locally on the current tree.
- No new 11-digit CI run id is cited by this record; the merge/fix commits
  above are the provenance.

## 9. Boundaries and limits (non-claims)

1. **Emulator only, no real device:** Android API 35 x86_64 and HarmonyOS
   6.1.1 API 24 x86_64 emulators only; no hardware phone/tablet, no physical
   device acceptance.
2. **Scripted fixture, not the real host guard:** `rfbfixture` is not a real
   TightVNC/TigerVNC server and not the real host-agent RFB guard. Its TCP
   transport is tag-gated (`rfbfixture`) and restricted to `127.0.0.1`;
   production libraries are marker-scan clean.
3. **No real server/target integration:** no real control-plane/portal/overlay
   routing, no real host-agent target SSH, no real VNC server, no real-device
   session; real target SSH is not wired (UI returns `not_configured`).
4. **arm64:** only ELF/`PT_LOAD` 16 KiB alignment and ABI inspection via
   `tools/native.py check`; not executed on an arm64 device.
5. **Android SSH/binary-size boundary:** Android JNI production builds use the
   `ownmesh_no_ssh` tag to exclude the current platform-keystore-less SSH client
   stack and preserve the unchanged 65 MiB release gate (full local release APK
   68,087,111 bytes vs 68,157,440 limit, 70,329 bytes headroom; `native.py check
   --release --full` passed). This is not a real-SSH claim.
6. **Input/clipboard/quality ops:** only `rfb.open` and `rfb.close` are
   registered; input, clipboard and quality ops are not implemented/registered.
7. **CI/device automation:** no Android emulator CI job exists (local opt-in
   script only); HarmonyOS has no CI simulator/device runner evidence.
8. **Release boundaries:** no signed release APK/HAP, no signed HAP tag build,
   no release signing; default HAP remains native-free/fail-closed; fixture HAP
   is disposable and unsigned.
9. **Provenance boundary:** emulator runs used branch tips `62fc92b`/`3e52726`;
   post-merge fixes (`369f2f4`, `a7b8d92`, `1a774cc`) added hygiene/build
   pinning. Production/fixture `.so` and APK hashes quoted above are branch-tip
   evidence, not post-fix rebuild hashes.
10. **Status:** G2-12, G3-05 and 8.5b remain **PARTIAL**; #8.5 overall cannot
    close; M0.5 remains OPEN; M1 E1–E11 evidence awaits maintainer review.
    Do not claim real device, real host guard, TigerVNC, real SSH or
    input/clipboard acceptance from this evidence.

## 10. Evidence links

- [M0.5 exit checklist](m0.5-exit.md) (#3a, #8.5a, #8.5b)
- [M0.5 exit detail](m0.5-exit-detail.md#criterion-85b-mobile-rfb-decoders-and-device-acceptance)
- [M0.5 evidence index](m0.5-evidence-index.md) (§2 environment row, §3 #3a/#8.5b,
  §4 G2-12, §5 G3-05, §7 boundaries)
- [Client integration](client-integration.md)
- [Release readiness](release-readiness-m0.5.md)
- [M1 control plane](m1-control-plane.md)
- [Host-network security evidence](host-network-security-evidence.md)
- [Distribution checks](m0.5-distribution-checks.md)
- Shared vectors: `packages/remote-go/internal/rfb/testdata/vectors/`
  (`expected.json`, `first_frame_raw.hex`, `first_frame_tight.hex`,
  `set_encodings.hex`, `set_pixel_format.hex`)
- Android implementation and scripts: `apps/android/app/src/main/java/test/ownmesh/app/nativebridge/`,
  `apps/android/app/src/androidTest/java/dev/ownmesh/remote/`,
  `apps/android/tools/emulator-rfb.sh`, `apps/android/tools/native.py`
- HarmonyOS implementation and scripts: `apps/harmony/entry/src/main/cpp/`,
  `apps/harmony/entry/src/main/ets/core/remoteSession.ts`,
  `apps/harmony/tools/emulator-rfb-test.py`,
  `apps/harmony/tools/build-rfb-fixture-hap.py`
- Go implementation: `packages/remote-go/internal/rfb/`,
  `packages/remote-go/internal/remoteops/`,
  `packages/remote-go/cmd/rfbfixture/`

## 简短中文索引

- **结论：8.5b 保持 PARTIAL，不能标 PASS；G2-12、G3-05 保持 PARTIAL；#8.5 不能关闭；
  M0.5 仍 OPEN。** 权威条款（design 14 §2 M0.5 / exit-detail 8.5b）要求 Android 与
  HarmonyOS 使用共享格式/编码向量解码 RFB，并“render the first frame through the
  real host guard”；当前证据仅覆盖脚本化 `rfbfixture` 与模拟器，不含真实
  host-agent RFB guard 或真实 TightVNC/TigerVNC trace。
- **来源：** 分支 tip `62fc92b`（mobile-rfb）、`3e52726`（mobile-rfb-harmony）；合并
  `b87b416`/`e9e32b9`；修复 `369f2f4`（`.hex` 向量/脚本卫生）、`a7b8d92`
  （vet、`ownmesh_no_ssh`、Android APK 65 MiB 门禁处理）、`1a774cc`（smoke_restore
  清理）。模拟器包/库哈希取自分支 tip（合并前修复前证据）。
- **证据哈希：** Android `SHA256SUMS` SHA-256
  `57a11e605992f63550f5abbc6b8b989d18751215feb37ecf9ecc641f829a0246`（2,338 B）；
  Harmony `SHA256SUMS` SHA-256
  `237245047363c3c8e10d1226c099152f88560baf611036c8fa8a39cf2ec69a67`（5,069 B）。
  共享向量位于 `packages/remote-go/internal/rfb/testdata/vectors/`（非
  `contracts/protocol/vectors/`）：`expected.json` `97f79712…9581`（1,202 B）、
  `first_frame_raw.hex` `501d31a6…9961`（24,610 B）、`first_frame_tight.hex`
  `a2501c1c…b20`（1,062 B）、`set_encodings.hex` `dad139c1…e52a`（65 B）、
  `set_pixel_format.hex` `f52302a6…31ca`（41 B）。
- **Android 模拟器（API 35 x86_64）：** 脚本化 `rfbfixture` Raw/Tight；
  `RfbFirstFrameTest` + `RfbViewModelUiTest` `OK (2 tests)`；logcat
  `RFB_FIRST_FRAME_OK w=64 h=48 center=102030ff checksum=7e97d53d`、
  `RFB_FRAME_SINK_OK`、`RFB_VM_UI_OK w=64 h=48 center=102030ff checksum=7e97d53d`；
  trace 精确匹配共享 `set_pixel_format.hex`（`000000002018000100ff00ff00ff100800000000`）
  与 `set_encodings.hex`（`0200000700000000000000010000000500000007ffffff21fffffeccfffffec8`），
  clipboard type 6 计数 0、Continuous Updates type 150 计数 0、FBUR ms 正且非降；
  debug APK `a240eb89…ee595`、androidTest APK `2e45b346…69265`；生产库 fixture
  marker 扫描为 0、fixture 库含 marker；生产/fixture `.so` 哈希为分支证据
  （prod arm64 `73d97fcb…cdd33f`、x86_64 `bd054a27…ed5c10`；fixture arm64
  `9834d907…3a56`、x86_64 `95e77133…f08`）。合并后 `testDebugUnitTest` 23 XML
  suites / 162 tests / 0 failures / 1 expected skip。
- **HarmonyOS 模拟器（OpenHarmony 6.1.1.125 API 24 x86_64）：** Raw/Tight 64x48
  crc `7e97d53d`、center `102030ff`、offer `[0,1,5,7,-223,-308,-312]`、pf
  `000000002018000100ff00ff00ff100800000000`；截图 center/corners 精确；wire trace
  对照共享向量；close/reopen ×4 + XComponent destroy/rebuild（seq 38，crc
  `7e97d53d`）通过；fixture 未签名 HAP SHA-256
  `2e3c92da1b302cf82e2833d954f1ffcdd18b9c2827129e9b4e81202c30e37abf`；生产库
  fixture marker 扫描 clean；合并后 64 Node tests / 14 project checks 通过。
- **边界：** 仅模拟器非真机；脚本化 fixture 非真实 TigerVNC/真实 host-agent guard
  （TCP fixture 仅 `127.0.0.1` 且 tag-gated，生产库无 marker）；无真实设备/真实服务端
  集成；arm64 仅 ELF/PT_LOAD 16 KiB 对齐与 ABI 检查，未在 arm64 设备运行；真实目标
  SSH 未接入（UI 返回 `not_configured`；Android JNI 生产构建用 `ownmesh_no_ssh` 排除
  当前无平台 keystore 注入的 SSH 栈以保持 65 MiB 门禁不放宽；本地完整 release APK
  68,087,111 B，限值 68,157,440 B，余量 70,329 B，`native.py check --release --full`
  通过）；input/clipboard ops 未实现（仅注册 `rfb.open`/`rfb.close`，未注册
  input/clipboard/quality）；无 Android emulator CI job；无签名 release/HAP tag build；
  fixture 证据取自分支 tip `62fc92b`/`3e52726`（合并后新增卫生/构建修复与 no_ssh
  固定）；G2-12/G3-05/8.5b 仍 PARTIAL，#8.5 整体不能关闭。不得宣称真实设备、真实 host
  guard、TigerVNC、真实 SSH 或 input/clipboard 通过。
