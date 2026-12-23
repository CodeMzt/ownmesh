# ADR-0012 · Right-sized release and governance gates for a solo maintainer

Status: Accepted (2026-12-23)

## Context

OwnMesh v1.0 design documents (`12-quality-testing-release.md`,
`13-open-source-governance.md`, `14-delivery-roadmap.md`) and early review closures
(`G1`/`G2`/`G3`) accumulated release, infrastructure, and governance gates sized for a
multi-maintainer team with dedicated CI fleets: permanent self-hosted soak and privileged
kernel runners, a permanent self-hosted Windows DevEco runner, a second production VPS and
secondary DNS failure domain, real 7/30/180-day wall-clock waits, rigid branch-coverage
thresholds, Sigstore/OIDC and full CycloneDX SBOM matrices, 3-year archive infrastructure,
multi-person review SLAs, and PR line caps.

The actual OwnMesh development and release environment is a **solo maintainer** operating:

- One Windows 11 workstation with DevEco Studio for desktop, HarmonyOS, and local signing
  work.
- One Ubuntu Linux host with Docker and KVM/QEMU for Linux builds, isolated split-profile
  VMs, and local endurance runs.
- One small single-host public VPS for real-world public ACME DNS-01, public TLS, and
  external Hysteria 2 acceptance.
- GitHub Actions **public hosted CI** runners (`ubuntu-24.04`, `windows-latest`, and the
  existing Android/desktop/contract jobs).

There are **no** dedicated permanent self-hosted CI runners, **no** 24 h soak VM, **no**
second production VPS, **no** secondary NS / independent DNS failure domain, and **no**
multi-maintainer team. Keeping unexecutable enterprise gates permanently `BLOCKED` stalls
delivery without improving actual product security.

## Decision

Right-size OwnMesh v1.0 (`M0.5`–`M6`) delivery, testing, and governance gates to match
the solo-maintainer environment while keeping every core cryptographic, isolation, and
honesty invariant intact. Where this ADR narrows or defers a gate described in `12`, `13`,
`14`, or `G2`/`G3` review text, this ADR is authoritative for v1.0.

### 1. Non-negotiable security invariants (preserved unchanged)

The following nine invariants are **not** relaxed or deferred by this ADR:

1. **Signed trust documents and six-language vectors:** canonical Ed25519 JSON envelopes
   (`inventory`, `target-certificate`, `bootstrap`, `host-policy`, `desktop-password`
   ticket), exact-byte golden vectors across Python, Rust, Go, Kotlin, ArkTS, and TS, and
   G3-02 authenticated catch-up plus mandatory dual/multi-signing during overlap
   (`ADR-0011`).
2. **Sealed issued-bundle store and portal boundary:** `bootstrap_bundles` AES-256-GCM
   sealing with HKDF/AAD/epoch checks, terminal erasure to uniform `404 not_found`, and the
   exact `mesh`-only public portal allowlist (`G3-01`).
3. **Monotonic suspend-inclusive lease and durable host pins:** `CLOCK_BOOTTIME` (Linux) /
   `GetTickCount64` (Windows) with resume-close fallback (no `QueryUnbiasedInterruptTime`),
   durable `policy-keys.json` state, and restricted OS ACLs/DACLs (`G2-04`, `G3-03`,
   `G3-07`).
4. **In-process SSH/RFB guard and host-owned transfer:** canonical 32-bpp `SetPixelFormat`,
   allowlisted encodings, no Continuous Updates, rejection of `shell`/`direct-tcpip`/
   forwarding, and host-owned `ownmesh-transfer` with opaque `transfer_id` and
   cross-principal isolation (`G2-11` host side, `G2-12`).
5. **Rust-owned VncAuth WebSocket bridge and patched noVNC:** ephemeral loopback
   token-bound bridge (`ADR-0009`), pinned upstream noVNC + narrow first-party patch, and
   MPL-2.0 notices/patch/build script/source-bundle compliance (`G3-05`).
6. **Service isolation, firewall, Caddy, and backup boundaries:** per-service UIDs/GIDs,
   read-only rootfs, UDS peer-UID checks, egress firewall, Caddy `admin off` with explicit
   `protocols h1 h2`, public `hs` allowlist, `ops.token` in the read-only immutable secrets
   root, sole `maintenance_in_progress` (503) API error code, backup signing key outside the
   control API process, and restore quarantine (`ADR-0004`, `G2-02`, `G2-05`, `G2-08`,
   `G2-09`, `G3-04`, `G3-08`).
7. **Fresh step-up, local errors, redaction, and verifier migration:** Fresh gating for
   sensitive operations, local `403 step_up_failed`/`429 rate_limited` (only `401
   session_invalid` expires the session), log/error redaction, and fail-closed Argon2id
   verifier migration (`503 verifier_upgrade_failed`) as UID `10001` (`G2-13`).
8. **Supply-chain hygiene and licensing:** full 40-char SHA-pinned GitHub Actions,
   digest-pinned Dockerfiles/BuildKit, zero committed secrets or personal data, and
   GPL-3.0-or-later / MPL-2.0 license compliance (`ADR-0001`).
9. **Binary evidence honesty:** missing environment or unrun checks are recorded honestly
   as `BLOCKED`, `OPEN`, `PARTIAL`, or explicitly deferred by ADR — never written as
   passed, skipped-as-pass, or silently waived.

### 2. Right-sized and removed gates (v1.0)

| Area / prior gate | Prior requirement | v1.0 solo-maintainer gate |
|---|---|---|
| Real wall-clock rotation waits (`#3b`, `#3c`, `G3-03`) | Wait 7 / 30 / 180 real calendar days; prove old private-key deletion | Automated logical-time boundary tests (7 d / 30 d / 180 d) plus a KVM `±1 s` clock-skew test; old private-key destruction is an operator checklist step |
| Second VPS, secondary NS, split public ACME, 60-day renewal wait (`#1b`, `#6`, `#8.4`, `#8.6`, `G3-04`, `G3-06`) | Second production VPS, independent secondary NS failure domain, split public ACME, 60-day Let's Encrypt renewal wait | Single-host public VPS ACME DNS-01 & GHCR cold start (`R13`, `R14`) + two-guest KVM split acceptance with the `ed03975` drop-in, `eth1` Hysteria 2, Caddy `h1 h2`, overlay SOCKS5, full split deny matrix, and reboot; renewal proven via short-TTL / internal-CA lifecycle test |
| Ceremonial guest initramfs & mobile apply in M0.5 (`#1a`) | Custom owned-guest initramfs normalization and real mobile profile-apply inside M0.5 | `FB015`/`FB016` preflight checks plus the scripted smoke actor; real mobile profile-apply stays in M4/M5 |
| Unbuilt client download streaming pipeline (`#3a`, `G2-11`) | Block M0.5 on client-local download streaming pipeline | Moves from M0.5 to M3/M4 alongside the download UI; host-agent upload/resume/abort/cross-principal/cleanup is already verified (`def308d`) |
| Mobile hardware & emulator-to-host trace in M0.5 (`#8.5b`, `G2-12`, `G3-05`) | Physical arm64 device, real target SSH, and mobile-emulator-to-host-agent E2E inside M0.5; Android emulator PR CI | `TestRealHostGuard` (`a1b7303`, shared Go engine → real `host-agent` → real `Xtigervnc 1.13.1`) plus Android/HarmonyOS `rfbfixture` emulator traces close M0.5 scope; physical arm64 hardware, real target SSH (`ownmesh_no_ssh` / 65 MiB APK cap unchanged), and mobile-emulator-to-host-agent E2E move to M4/M5; no Android emulator PR CI job |
| Permanent 24 h soak runner (`G2-14`, `soak-24h`) | Permanent `[self-hosted, linux, soak]` CI runner, weekly 24 h soak, 1620 min job | One-shot manual run once before the 1.0 tag: 4–6 h on GitHub-hosted Linux OR 12–24 h on the local Ubuntu host, with saved metrics, logs, and `SHA256SUMS` (two 1 h real-time runs already pass) |
| Permanent HarmonyOS CI runner (`G3-09`, `#8.7`, `harmony-build`) | Permanent `[self-hosted, windows, harmony]` runner and nightly HAP smoke builds | Local unsigned HAP build on the Windows 11 DevEco Studio workstation via `apps/harmony/tools/build-hap.ps1`, recording commit, DevEco version, and `SHA256SUMS` for release tags. `.github/workflows/harmony-hap.yml` stays in-tree as a dormant reference workflow so `tools/check_repo.py` checks remain green |
| M2 server images, restore cadence, key channel | Mandatory `amd64` + `arm64` server images; quarterly restore calendar mandate; dual-channel fingerprint | `amd64` required (`arm64` server images post-1.0 optional); 1 pre-1.0 restore drill (drop quarterly calendar mandate); single-channel published key fingerprint |
| M3 desktop matrix, LCP, Authenticode | Simultaneous 4-machine matrix (2 Win + 2 Linux), blocking LCP CI gate, Authenticode expected | 1 manual Win11 desktop↔host run; 1 Win + 1 Linux pair suffices (4-machine simultaneous matrix removed); LCP is a non-blocking measurement; Windows Authenticode is optional when clearly labeled `unsigned` |
| M5 privileged Windows WFP runner | Permanent privileged Windows WFP nightly self-hosted runner | Removed; guards remain disabled by default, Linux nftables namespace tests stay on hosted CI, and a manual elevated Win11 test is required before ever enabling WFP by default |
| M6 supply-chain attestations & coverage gate (`12`, `13`, `G2-15`) | Sigstore/OIDC keyless signing, SLSA provenance, full per-artifact CycloneDX SBOM matrix, ≥90%/≥80% branch-coverage CI gate | 1.0 MUST = `SHA256SUMS` + offline Ed25519 release manifest + reproducible rebuild comparison + `THIRD_PARTY_NOTICES.md` + GPL/MPL source bundle. Sigstore/OIDC, SLSA provenance, and full CycloneDX SBOM matrix defer to 1.0.x/post-1.0. Rigid ≥90%/≥80% branch-coverage CI gate is dropped |
| Governance, SLAs, archive, mirrors (`13`) | 7-day lazy consensus, multi-role approvals, 1 d/3 d/5 d review SLAs, 400-line PR cap, multi-witness key ceremonies, 90-day initial-key pre-announcement, contractual `SECURITY.md` SLAs, separate 3-year archive infra, mandatory 10-working-day design/ADR `zh-CN` block | Solo-maintainer single offline key (dormant second-maintainer dual-custody clause retained for future use); immediate founder ADR decisions; drop lazy-consensus wait, multi-role approvals, review/security SLA commitments, 400-line PR cap, multi-witness ceremonies, 90-day initial-key pre-announcement, and separate 3-year archive infra (GitHub releases/tags/repo serve as distribution source). Design/ADR `docs/zh-CN/` mirrors are updated best-effort at milestones; user-facing guides and UI catalogs remain bilingual |

### 3. M1 scope clarifications (`E10` and `E11`)

- **M1 `E10` (durability / power-loss fixture):** `services/control-plane/tests/test_power_loss.py`
  verifies committed revocation and inventory-sequence persistence across a real child-process
  `os._exit` crash and reopen under `synchronous=FULL` with uncommitted-transaction rollback.
  For v1.0 this process-crash/reopen test satisfies `E10`; physical power-cut testing is not
  required and must not be claimed.
- **M1 `E11` (overlap defaults):** server-side enforcement and tests for the ≥7-day
  host-policy/password-ticket overlap and ≥30-day target-authority overlap run under logical
  time (plus KVM `±1 s` clock-skew testing under §2); real calendar-day waiting is not
  required for M1 sign-off.

### 4. R11 Hysteria default-masquerade QUIC 404 caveat

Public acceptance (`R11`) confirmed that Hysteria v2.14.0's default masquerade responds to
external UDP-443 HTTP/3 probes with a self-signed QUIC `404 page not found`. That response
comes from Hysteria (`egress-proxy`, UID `10002`), **not** from Caddy (which explicitly sets
`protocols h1 h2` and binds no UDP 443 socket). Under the Caddy+HY2 coexistence contract
(`G3-06`), this default-masquerade QUIC 404 is accepted and is not a release blocker; do not
state or assume "zero UDP-443 QUIC responses" when evaluating coexistence.

## Consequences

- `docs/design/12-quality-testing-release.md`, `docs/design/13-open-source-governance.md`,
  and `docs/design/14-delivery-roadmap.md` carry concise top-of-document notices and updated
  gate clauses referencing this ADR. Where older paragraphs elsewhere in the design set
  still mention deferred enterprise items (Sigstore, 24 h soak runner, secondary NS, 3-year
  archive infra, real 30/180-day waits), they describe post-1.0/multi-maintainer options and
  do not block v1.0.
- `.github/workflows/harmony-hap.yml` remains on disk as a dormant reference workflow so
  existing `tools/check_repo.py` workflow assertions stay green; actual release-tag unsigned
  HAP builds are produced locally with `apps/harmony/tools/build-hap.ps1`.
- M0.5 exit rows in `docs/reviews/m0.5-exit.md` and `docs/reviews/m0.5-evidence-index.md`
  are **not** closed by this ADR itself; they transition only after live re-verification
  evidence (such as the post-`ed03975` split acceptance and KVM clock-skew checks) is
  recorded.
- M1 `E1`–`E11` may be signed off by the solo maintainer referencing this ADR for `E10` and
  `E11` scope while keeping the `E3` synthetic-fixture note explicit.
