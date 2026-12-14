# Native engine boundary (remote-go + sing-box)

This directory documents the **planned** native integration. Nothing here is compiled
or linked by the current build: `entry/build-profile.json5` has no
`externalNativeOptions`, `entry/oh-package.json5` has no `libownmeshremote.so`
dependency, and `tools/check-project.mjs` asserts that no `.so` is referenced or
present. The ArkTS side talks to the engines only through
`entry/src/main/ets/services/NativeBridge.ets` (`NotLinkedNativeBridge` fails closed
with `native_not_linked`) and `services/VpnController.ets`
(`UnlinkedVpnController` fails closed with `vpn_kernel_not_linked`).

## 1. remote-go (`libownmeshremote.so`)

Source of truth: `packages/remote-go` (ADR-0006, `docs/design/09` §2.2).

1. Go builds `internal/{protocol,transport,trust,ssh,rfb,files,clipboard,rotate}` into
   one C ABI library per ABI with `-buildmode=c-shared`, pinned NDK clang, `-trimpath`,
   stripped symbols, 64-bit only, page-aligned with `-Wl,-z,max-page-size=16384`.
2. A thin C++ NAPI shim links that library and exports the functions declared in
   `types/libownmeshremote/Index.d.ts`. JSON envelopes for low-frequency control
   (open, clipboard, file ops, trust) and compact binary layouts for pointer/key/frame
   hot paths.
3. C ABI rules: opaque handle + generation; Go pointers never cross the boundary;
   caller-owned buffers carry explicit length and free functions; callbacks are
   registered once, run on engine threads, never under engine locks, and are rejected
   after destroy; entry points are thread-safe and recover panics into error codes;
   message/frame sizes are bounded; shutdown is idempotent.
4. File descriptors are **borrowed** by the engine (it duplicates them internally);
   the ArkTS/native caller closes its own fd on success, failure, and cancellation.
5. Wiring checklist (not done yet):
   - drop `libownmeshremote.so` into `entry/libs/arm64-v8a/` (release) and
     `entry/libs/x86_64/` (debug);
   - add `"libownmeshremote.so": "file:./src/main/cpp/types/libownmeshremote"` to
     `entry/oh-package.json5` and a NAPI-backed `NativeBridge` implementation, then call
     `setNativeBridge(...)` from `EntryAbility`/store initialization;
   - run the NAPI boundary tests and HAP content check; until then the bridge stays
     not linked and every trust/remote/files path fails closed.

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

## 3. HUKS keys (pairing + SSH)

The pairing and SSH client keys are separate non-exportable HUKS P-256 sign-only keys
(not implemented here). `trustSignPairingChallenge` in the contract is the intended
signing entry point; device-key sign-in and key registration buttons are disabled with
an explicit explanation until the native signer exists.
