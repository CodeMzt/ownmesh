# OwnMesh user guide

English · [简体中文](../zh-CN/user-guide/README.md)

OwnMesh (自有组网) is a self-hosted personal mesh and remote workspace. One person — you or
an operator you trust — runs the server; your Windows, Linux, Android, and HarmonyOS devices
join one private overlay network, and you can open a guarded remote desktop and a file
workspace on your computers from a phone, tablet, or another computer.

> **Trial builds.** This guide describes the intended workflow. Check
> [installation](install-and-verify.md) and [tested capabilities](../development/milestones-and-evidence.md)
> for your build. Keep your existing network available.

## Platforms

| Task | Where to start |
|---|---|
| Manage devices and grants | Open the web console on a device already on the mesh. |
| Control a computer or retrieve a file | Use the desktop client or a mobile trial build with the remote engine. |
| Make a computer available | Set up the host agent, a shared directory and a local display service on the computer. Grant the access you need. |
| Host a network or set up an exit | Follow the [self-hosting guide](../self-hosting/README.md). |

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
