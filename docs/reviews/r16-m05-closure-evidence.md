<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# R16: M0.5 closure evidence pack (right-sized per ADR-0012)

**Verdict: PASS (bounded; closes remaining M0.5 gates under
[ADR-0012](../adr/0012-solo-maintainer-gates.md)).** Date: 2026-12-23 (UTC).
R16 consolidates four closure checks alongside [R15](r15-split-ghcr-kvm-evidence.md)
(three-guest isolated KVM split GHCR acceptance):

1. R14 public single-host VPS closure checks (reboot persistence + external
   Hysteria 2 + `G3-01` route matrix summary).
2. `G3-01` real-Caddy bootstrap locator, authority overlap, master key rotation,
   and restore quarantine on published R14 GHCR digests.
3. Isolated NIC-less KVM real-OS `CLOCK_REALTIME` `±1 s / ±6 s` clock-skew
   probe (`G2-04`, `G3-03`, `#3b`, `#3c`).
4. `G3-09` local unsigned HarmonyOS HAP build on the Windows 11 workstation
   with DevEco Studio via `apps/harmony/tools/build-hap.ps1`.

No real VPS IP addresses (`<VPS_IP>`), personal local paths, OS usernames,
tokens, passwords, or private keys are recorded here.

## 1. Evidence pack identity (`SHA256SUMS`, 10 files)

All **10/10** entries in the repository-external R16 evidence pack
`SHA256SUMS` were re-computed with Python SHA-256 and matched byte-for-byte
(`ok=10, fail=0`):

| File | SHA-256 |
|---|---|
| `g3-01-locator-and-quarantine.log` | `28ba05287ee4c5db93e6834850a329776144700ffdd222b3e4ba0ba83c84f333` |
| `g3-09-deveco-hap.txt` | `e4877be744e70cd78fcb1e570bb7651ee6195fa0c941dd48ce8d04b0b790c702` |
| `r14-hy2-cleanup.txt` | `4a087bb2554b55c30ecf8aa04b2176b707178371d70a90081512ca10e26baed9` |
| `r14-hy2-output-487.txt` | `5c6fa501bbcf39b2f3f898afa528bb6fa4fecb312723c3147c819ee0a25095a8` |
| `r14-hy2-output-488.txt` | `dcc0a97c127353bc3f86e986988597d8de20bc0ea98076ffb1d203f056aac658` |
| `r14-hy2-output-490.txt` | `4a381b9f13d50ea0a6378161f845f423ed216bbf3798726873da5402ecadd3fc` |
| `r14-hy2-r14hy2d.txt` | `3eeee8e81e564088da0610ba3cc6fbf694d97535db3d9caa1327f4aeb8c648db` |
| `r14-hy2d-task.log` | `46a975a7c196f32f88d5903e58facac7ecfaeae548bfbc91274fe0def3519cae` |
| `r14-vps-reboot-and-matrix.txt` | `a132e174946712f75555c8119e7d536fc16356ebde72cdd5d6b5983dc2df3655` |
| `skew_probe_clean.log` | `3766487ff66c8f2bc0d806a5eee3b013eeec8951eaebf4f38345b6b191615309` |

## 2. Public single-host VPS R14 closure checks

Following [R14](r14-ghcr-cold-start-evidence.md) (unsigned GHCR release
`release-images.yml` run `51266297476` on `359f54e02186`, **success**):

- **Reboot persistence** (`r14-vps-reboot-and-matrix.txt`):
  - Boot ID changed from `df52eac9-f892-4428-9b3e-eb71f9a44e22` to
    `0b47eef4-6fc3-49cd-b314-eb8f64a9028f`.
  - All **6/6** containers healthy at `Up 43 seconds (healthy)`.
  - `nft_table=PRESENT`, `registered active=True`,
    `registered_at=2026-12-23T06:52:09Z` (`attempts=2`).
  - `audit_count=5` before and after reboot.
  - Let's Encrypt wildcard cert serial unchanged:
    `06A4EEE8B8898D7E333BCE10B747EFD50DAC`.
  - `CollectMode=inactive-or-failed`.
- **External Hysteria 2 check (`r14hy2d`)** (`r14-hy2d-task.log`,
  `r14-hy2-cleanup.txt`):
  - Temporary `proxy_only` device `r14hy2d` (`dev_37bcc52a282d`,
    `credential_epoch=1`, `egress_available=true`, `profile_bytes=580`,
    `password_len=43`).
  - Profile advertised `egress.om.maziteng.cn:443` (resolved to
    `<VPS_IP>:443`) with `hy2_cert_der_sha256`
    `cd735707e32ae66f7772fd9baf1206d7c2d7c0e17a7c232688ab2f316e95f9b2` and
    `hy2_cert_spki_pin` `9rJUeYAdR5MqcV4sIEkQjPPdYoFOPTcFRHP9aFKkQwI`
    (`hy2_pin_matches_cert=true`).
  - Positive client run: `listener=1`, exit IP matched `<VPS_IP>`, `loc=SG`,
    `tls=TLSv1.3`.
  - Negative wrong-password run: `listener=0`,
    `FATAL failed to initialize client {"error": "auth=<redacted> error, HTTP status code: 404"}`.
  - Device revoked (`HTTP 200`, `status_after=revoked`, `cleanup_pending=true`)
    and temporary files cleaned.
- **`G3-01` host-network route matrix & external TCP probes:** recorded as
  passed in the R14 closure summary (`r14-hy2-output-490.txt`). Honest note: the
  raw per-probe route-matrix/TCP output is not separately archived inside the
  10-file R16 pack.

## 3. `G3-01` real-Caddy locator, rotation, and restore quarantine

From `g3-01-locator-and-quarantine.log` (local Ubuntu Docker/KVM host, Docker
Compose `v5.8.1`, duration `1m9s`, exit `0`, published R14 GHCR digests; 14/14
`PASS` lines verbatim):

```text
PASS control liveness, readiness, initial inventory signing and Headscale preauth
PASS mesh.example.test /api/v1/well-known/mesh 200
PASS mesh.example.test /api/v1/users 404
PASS hs.example.test /key?v=100 200
PASS hs.example.test /api/v1/node 404
PASS admin.example.test /api/v1/devices 404
PASS internal.example.test /internal/v1/host-policy 404
PASS locator issued bundle read through Caddy HTTPS with verified signature/bytes/cache
PASS locator lookup identical after control-plane restart
PASS locator lookup identical across authority overlap rotation
PASS locator overlap-issued bundle verified through Caddy HTTPS
PASS locator terminal bundle erasure and uniform 404
PASS locator master rotation erased remaining bundle and returned 404
PASS restore quarantine rejects token issuance and registration
```

## 4. Isolated NIC-less KVM `CLOCK_REALTIME` clock-skew probe

From `skew_probe_clean.log` (local Ubuntu Docker/KVM host, Linux
`6.8.0-149-generic`, `kvm-clock`, `CLOCK_BOOTTIME` with
`suspend_inclusive: true`, `syscall: unix.ClockSettime(CLOCK_REALTIME)`):

- **Boundary checks:** `boundary_all_ok: true` (**14/14** checks at
  `skew_s=0` and `skew_s=300`: `issued_at-1s`/`-301s` rejected as
  `issued_in_future`, boundaries accepted, `expires_at+1s`/`+301s` rejected as
  `expired_payload`).
- **Real OS wall-clock steps (6/6 `ok: true`):** `-1s`, `+1s`, `-6s`,
  `+6s_to_base`, `+6s_past_expires`, and `-6s_no_extend`. Every step kept
  `boot_monotonic: true`, `boot_unaffected: true`, `lease_active: true`,
  `deadline_unchanged: true`, and `closes_delta: 0`.
  `total_clock_step_detected_events: 5`.
- **Lease expiry phases (signed duration `5000 ms`):**
  - `B1_steps_and_forward_plus6` (rev 1): `elapsed_at_expiry_ms: 5000.627613`,
    `wall_after_expires_at: true`, `close_reason: lease_expired`, `ok: true`.
  - `B2_backward_minus6_no_extend` (rev 2): `elapsed_at_expiry_ms: 5000.65959`,
    `wall_before_expires_at: true`, `close_reason: lease_expired`, `ok: true`.
- **Wall clock restoration:** `wall_restored: true`,
  `restore_residual_ms: 0.003874`.
- **Result & clean exit:** `PASS: skew_probe`, `SKEW_PROBE_RC=0`, followed by
  clean ACPI Power Off (`sleep state S5`, `Power down`).
- **Honest note:** this standalone KVM probe tests real `CLOCK_REALTIME` steps
  against `CLOCK_BOOTTIME` lease enforcement; the `policy.test` vector file
  test runs in CI rather than inside this guest probe.

## 5. `G3-09` local Windows 11 DevEco Studio unsigned HAP build

From `g3-09-deveco-hap.txt` (built locally on the Windows 11 workstation via
`apps/harmony/tools/build-hap.ps1`; `.github/workflows/harmony-hap.yml` stays
in-tree as a dormant reference workflow per
[ADR-0012](../adr/0012-solo-maintainer-gates.md)):

- Result: **`BUILD SUCCESSFUL in 18 s 466 ms`** (`33 tasks in total: 19
  executed, 14 up-to-date`, exit `0`).
- Artifact: unsigned HAP (`entry-default-unsigned.hap`), size **`2534911`
  bytes**, SHA-256
  `2bf12ea13b83741b34b355d22ee7e9e11b5fb9d4a6a3410fc86b8f41fa5e482a`.
- Non-blocking warnings recorded verbatim:
  - `HttpTransport.ets:47:31`: the `'PATCH'` API is supported since SDK
    version `26.0.0`, while the current compatible SDK version is `6.1.1(24)`
    (`apiAvailable` recommended).
  - `Platform.ets:32:52`: `ohos.permission.READ_PASTEBOARD [since 12]`
    permission warning.
  - `No signingConfig found for product default` (expected for unsigned HAP).
- Honest note: `g3-09-deveco-hap.txt` captures the build output, size, and
  SHA-256, and does not itself print the DevEco Studio version string or git
  commit SHA; those should be recorded for every release-tag build under M6.

## 6. Right-sizing authority and remaining post-M0.5 roadmap

Per [ADR-0012](../adr/0012-solo-maintainer-gates.md), M0.5 closes with all
nine non-negotiable security invariants intact, while explicitly deferring
post-M0.5 items to their owning milestones:

- **M3 (`G2-11` — `PARTIAL`):** client-local download streaming pipeline
  alongside the download UI, plus one manual Windows 11 desktop↔host run (1
  Windows + 1 Linux pair suffices; simultaneous 4-machine matrix removed).
- **M4 / M5:** real target SSH wiring on mobile (`ownmesh_no_ssh` / 65 MiB APK
  cap unchanged), mobile-emulator-to-host-agent E2E trace, optional real arm64
  device runs, and a manual elevated Windows 11 test before ever enabling WFP
  by default.
- **M6 (`G2-14` — `BLOCKED`; `G2-15` — `OPEN`):** one-shot manual soak before
  the `1.0` tag (4–6 h on GitHub-hosted Linux OR 12–24 h on the local Ubuntu
  Docker/KVM host with saved metrics, logs, and `SHA256SUMS`), offline Ed25519
  release manifest + reproducible rebuild comparison + `THIRD_PARTY_NOTICES.md`
  + GPL/MPL source bundle (`G2-15`), and release-tag HAP build metadata.
  Sigstore/OIDC, SLSA provenance, full CycloneDX SBOM matrix, permanent
  self-hosted soak/Harmony runners, second VPS/secondary NS, and real
  7/30/180-day wall-clock waits are deferred/removed per ADR-0012.
