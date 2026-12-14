# OwnMesh user guide

English · [简体中文](../zh-CN/user-guide/README.md)

OwnMesh (自有组网) is a self-hosted personal mesh and remote workspace. One person — you or
an operator you trust — runs the server; your Windows, Linux, Android, and HarmonyOS devices
join one private overlay network, and you can open a guarded remote desktop and a file
workspace on your computers from a phone, tablet, or another computer.

> **Status: active development, no release artifacts yet.** The design set describes the
> complete target behaviour. Implementation is landing in parallel and the M0.5 integration
> gate has not passed ([design 14 §2](../design/14-delivery-roadmap.md), [development
> milestones](../development/milestones-and-evidence.md)). Where this guide describes
> behaviour that no shipped client can perform yet, the page says so. There are **no public
> downloads**: see [Install and verify](install-and-verify.md).

## Platforms

| Platform | What it is for | State in this repository |
|---|---|---|
| Web console | Administration (Overview, Devices, Permissions, Traffic, Security, Settings, Onboarding, sign-in) from an overlay-connected browser | React UI with unit/integration tests and a visual self-check against a mock backend ([README](../../apps/web/README.md)); remote desktop and files are desktop-only surfaces (the web build shows an explanatory page); no release bundle |
| Desktop (Windows, Linux) | Administration, remote desktop, file workspace, local network status | Rust trusted core, patched noVNC, and a Tauri 2 shell with tests exist ([README](../../apps/desktop/README.md), `src-tauri/`); no verified packaged installer or real host-agent/VNC E2E |
| Managed host (Windows, Linux) | The shared `host-agent` that serves remote desktop, files, and clipboard on a computer | Go agent implemented and tested on Windows; Linux runtime not yet exercised; no signed service package |
| HarmonyOS (phone/tablet) | VPN, remote desktop, files | ArkTS app and Node-tested core logic ([README](../../apps/harmony/README.md)); native Go engine and sing-box VPN kernel are not linked (fail closed); no HAP build |
| Android (phone/tablet) | VPN, remote desktop, files | Kotlin/Compose app, domain logic, and tests; an unsigned debug APK builds from source, but native `libbox`/JNI libraries are not bundled, so VPN/remote paths fail closed ([README](../../apps/android/README.md)) |
| Server (Linux containers) | Control node and optional egress node | M0.5 vertical-slice services and deployment skeleton; Compose has not been started on a Docker host |

## Guide map

| Page | What it covers |
|---|---|
| [Install and verify](install-and-verify.md) | Release status, unsigned builds, how signatures and checksums will be verified, platform availability |
| [First run](first-run.md) | Bootstrap bundle: short locator, QR, manual import, fingerprint confirmation, join → final, sign-in, TOTP, trusted devices, adding a device or managed host |
| [Devices and permissions](devices-and-access.md) | Permission model (remote desktop, files, clipboard), lifecycle actions, disable/enable/revoke/reset-enrollment/rotate-token/rotate-credential, recovery isolation |
| [Remote desktop and files](remote-desktop-and-files.md) | View vs control, update cadence tiers, clipboard rules, uploads/downloads, resume, `needs_reselect`, conflicts, trash |
| [Error codes](error-codes.md) | Common API, onboarding, host-agent, RFB, transfer, and lease errors and what to do |
| [Privacy and diagnostics](privacy-and-diagnostics.md) | What stays where, what logs contain, how to share diagnostics safely |

## Vocabulary

This guide uses the product terminology from
[design 05 §4](../design/05-brand-identity-and-voice.md) and the machine-readable glossary
[`contracts/i18n/glossary.json`](../../contracts/i18n/glossary.json): **admin password**,
**verification code** (never "passkey"), **trusted devices**, **egress**, **egress node**,
**control node**, **managed host**, **proxy only**, **online / offline / stale**,
**permissions**, **remote desktop**, **clipboard sharing**, **file access**, **revoke**, and
**unsigned build**. The Simplified Chinese mirror uses the authoritative zh-CN terms
(管理密码, 验证码, 可信设备, 出口, 受管主机, 仅代理, 权限, 远程桌面, 剪贴板共享, 文件权限,
撤销, 未签名版本).

## Where to go next

- You run the server yourself: [self-hosting guide](../self-hosting/README.md).
- You build or test OwnMesh: [development guide](../development/README.md).
- Something is broken: [troubleshooting](../troubleshooting/README.md).
