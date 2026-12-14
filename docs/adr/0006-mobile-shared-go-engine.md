# ADR-0006 · Native mobile UIs with a shared Go remote engine

Status: Accepted (2026-12)

## Context

HarmonyOS already uses ArkTS + `remote-go` + sing-box. Android has no native app; the owner
wants one. The remote protocol (SSH/SFTP/RFB/clipboard/target verification/password
derivation) is security-sensitive and duplicated today across Rust, Go, TypeScript, and
scripts.

## Decision

- Build a native Android client (Kotlin, Jetpack Compose, sing-box `libbox` built from a
  pinned source tag and `VpnService`) and keep the native HarmonyOS client (ArkTS/ArkUI,
  HUKS, singbox_harmony).
- Extract the Go engine into **`packages/remote-go`**, split into internal packages
  (protocol, ssh, rfb, files, clipboard, rotate, transport), and expose a narrow C ABI for
  HarmonyOS plus a JNI facade for Android. Both mobile apps consume the same module and
  golden vectors.
- Desktop remains Tauri with a Rust core; cross-language consistency is enforced by
  contracts/golden vectors, not by rewriting desktop on Go.
- Both mobile engines and the desktop core talk to the shared Go **host agent** on managed
  hosts (`services/host-agent`, overlay `:22380`) using the allowlisted SSH channels (SFTP,
  `ownmesh-rfb` guarded relay, `ownmesh-transfer` host-owned file transfer, and fixed
  file/clipboard/rotation exec); clients never supply internal temp/trash paths and no
  generic forwarding or raw VNC access exists. Host-side RFB policy (including the fixed
  SetPixelFormat allowance) and monotonic policy leases are owned by the agent.
- The shared engine borrows caller file descriptors and duplicates them internally; the
  caller (including the Android JNI shim) always closes its own fd on success and failure.
- Mobile-specific platforms (VPN lifecycle, Keystore/HUKS, SAF/Share, background tasks,
  UI) stay native in each app.
- Remove the third-party VNC-handshake-only fork when the in-house VncAuth handshake and
  shared vectors pass interoperability tests.

## Consequences

- New Android app shares protocol code and test fixtures with HarmonyOS.
- Build pipelines must publish/produce native libraries reproducibly (arm64 release,
  x86_64 debug) with license notices.
- JNI/C ABI boundaries require ownership, threading, and lifecycle tests.
