# OwnMesh v1.0 Release Readiness Checklist (`G2-15`)

Status: **READY FOR MANUAL RELEASE STEPS** (tooling implemented under
[ADR-0012](../adr/0012-solo-maintainer-gates.md) right-sizing; no v1.0.0 tag or signed
release exists yet).

This checklist defines the single classification and custody rule per artifact/stage
([ADR-0010](../adr/0010-release-signing-custody.md),
[ADR-0012](../adr/0012-solo-maintainer-gates.md)), the automated release commands, and
the remaining manual solo-maintainer steps required before publishing `v1.0.0`.

## Single artifact classification and custody rule (v1.0)

| Artifact | Build stage | Classification / signing rule | Custody | v1.0 scope |
|---|---|---|---|---|
| Server OCI images (`amd64`: control, caddy, egress, overlay) | GitHub Actions `release-images.yml` | Reproducible digest-pinned manifest + `images.lock.toml`; covered by offline Ed25519 `release-manifest.v1.json` | Single maintainer offline Ed25519 key (no CI signing secret) | Required (`arm64` deferred post-1.0) |
| `meshctl.pyz` + `.sha256` | `tools/release/build_meshctl_pyz.py` | `unsigned` zipapp binary covered by `SHA256SUMS` + offline Ed25519 manifest | Same offline key | Required |
| Desktop installers (Win / Linux) | Hosted build / manual Win11 run | Authenticode optional; if unsigned, MUST be labeled `unsigned` in manifest, filename, and release notes | Same offline key (no Authenticode cert required) | Required (1 Win + 1 Linux pair) |
| Android APK | Hosted / local Gradle build | Unsigned build -> offline signed (`apksigner`) OR labeled `unsigned` if community build | Offline signing environment / hardware token | Required (no emulator PR CI) |
| HarmonyOS HAP | Local Win11 DevEco Studio (`apps/harmony/tools/build-hap.ps1`) | Unsigned tag build labeled `unsigned`, recording commit, DevEco version, and `SHA256SUMS` | Local Win11 workstation (no permanent self-hosted runner) | Required for tag |
| Corresponding-source bundle (`ownmesh-1.0.0-source.tar.gz`) | `tools/release/build_source_bundle.py` | `source`; includes `LICENSE`, `THIRD_PARTY_NOTICES.md`, noVNC MPL-2.0 archive/patch/build script/notices, egress patches/licenses, `SOURCE_BUNDLE_MANIFEST.json` | Covered by `SHA256SUMS` + offline Ed25519 manifest | Required |
| `release-manifest.v1.json`, `.sig`, `SHA256SUMS` | Offline signing step (`sign_manifest.py`) | `metadata`; exact canonical JSON signed with domain `OwnMesh release-manifest v1\n` | Single offline key at launch; dormant two-person clause once a second maintainer joins | Required |

Deferred post-1.0 (not release blockers per ADR-0012): Sigstore/OIDC keyless image signing,
SLSA provenance, full per-artifact CycloneDX SBOM matrix, `arm64` server images, permanent
24 h soak runner, permanent Windows DevEco runner, privileged Windows WFP runner, and
rigid ≥90%/≥80% branch-coverage CI gates.

## Automated tool commands

Run from the repository root using the tooling venv Python 3.12+ (with `cryptography`):

```powershell
# 1. Verify license files, notices, and dependency manifests
python tools/release/check_notices.py

# 2. Build reproducible meshctl.pyz zipapp + .sha256
python tools/release/build_meshctl_pyz.py --out dist/release/meshctl.pyz

# 3. Build deterministic GPL/MPL corresponding-source bundle + .sha256
python tools/release/build_source_bundle.py --ref HEAD --out-dir dist/release

# 4. Generate offline Ed25519 signing key OUTSIDE the repository (mode 0400)
python tools/release/sign_manifest.py keygen `
  --out-key /secure-offline/ownmesh-release-2026.key `
  --out-pub /secure-offline/ownmesh-release-2026.pub `
  --kid release-2026-01

# 5. Assemble SHA256SUMS + canonical release-manifest.v1.json + detached .sig
python tools/release/sign_manifest.py sign `
  --artifacts-dir dist/release `
  --key /secure-offline/ownmesh-release-2026.key `
  --version 1.0.0 `
  --commit <40-char-commit-sha> `
  --kid release-2026-01

# 6. Verify release directory (fail-closed)
python tools/release/verify_release.py `
  --artifacts-dir dist/release `
  --pub /secure-offline/ownmesh-release-2026.pub `
  --expected-fingerprint <64-char-spki-sha256>

# 7. Reproducible image rebuild comparison (against unsigned workflow manifest)
python tools/release/rebuild-compare.py --manifest <image-manifest.json> --lock <images.lock.toml>

# 8. G2-14 one-shot soak dry-run sanity check (NOT release evidence)
python tools/release/run_soak.py --duration-seconds 2 --sample-interval-seconds 0.5 --dry-run --out-dir dist/soak-dry-run
```

## Manual solo-maintainer steps before tagging `v1.0.0`

- [ ] **Offline Ed25519 key ceremony:** run `sign_manifest.py keygen` on an offline /
  non-repo location (encrypted offline media or hardware token); store encrypted offline
  backups separately. Verify no private key enters Git, CI, or build runners.
- [ ] **Anchor public key in [`security/release-keys.json`](../../security/release-keys.json):**
  publish `security/release-key.pub` (public PEM only) and append the key entry with
  `kid`, SPKI SHA-256 fingerprint, validity window, and single-maintainer custody note
  (single-channel published fingerprint per ADR-0012; never claim two-person custody while
  only one maintainer exists). Record the ceremony note under `security/ceremonies/`.
- [ ] **One-shot `G2-14` soak run:** 12-hour local Ubuntu run launched against `d825166`
  GHCR digests (43/43 iterations passing at 1 h, `errors_total=0`); archive final
  `RESULT.md`, `samples.jsonl`, and `SHA256SUMS` on completion.
- [x] **Pre-1.0 restore drill:** completed on `d825166` GHCR digests with matched
  `egress-ctl` verifier (`OWNMESH_SMOKE_DATAPLANE=1 OWNMESH_SMOKE_RESTORE=1`, **36/36
  `PASS`** lines covering TUN joins, nftables deny matrix, `meshctl doctor`, GOST/HY2
  TCP+UDP relay, Caddy admin SSE, live freeze, encrypted backup/restore, quarantine
  enforcement, and resumed key-epoch recovery; `restore.log` SHA-256
  `ffb5af2650c705222d0b2d8c5c406c96cf2033ada5d24e8f03c497dc093877cf`).
  **Upgrade lockstep note:** `egress.hy2_host` (added in `50e7c22`) is strictly rejected
  by pre-`50e7c22` `egress-ctl` binaries as an unknown key, so `meshctl` and `egress`
  must upgrade together for `v1.0.0`.
- [ ] **Win11 desktop↔host run:** run 1 manual Windows 11 desktop ↔ host-agent pair (record
  LCP as a non-blocking measurement).
- [x] **DevEco Studio HAP unsigned RC build (`d825166`):** built cleanly via
  [`apps/harmony/tools/build-hap.ps1`](../../apps/harmony/tools/build-hap.ps1)
  (`git_dirty: false`, `2,541,167` B, SHA-256
  `7f6dede93bcac0294a5bf1f01db20858d87ef3da771d3a6947a6ff213da06316`, DevEco Studio
  `26.0.1.450` / `261.23567.138.36.2601450`, zero `PATCH` warning; labeled `unsigned`).
  Re-run on the final `v1.0.0` tag commit at publish time.
- [ ] **`v1.0.0` tag publish:** collect all artifacts into an isolated staging directory,
  run `check_notices.py`, `build_meshctl_pyz.py`, `build_source_bundle.py`, offline
  `sign_manifest.py sign`, and clean-host `verify_release.py` (verifying zero hash drift
  across build -> sign -> publish), then publish the GitHub Release and release notes
  linking [`SECURITY.md`](../../SECURITY.md) and
  [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## Evidence status at preparation time

| Gate | Status | Notes |
|---|---|---|
| Full CI (`7ac2b22`, run `51341254247`) | **PASS (13/13)** | Android arm64 release APK `68,142,241` B (limit `68,157,440` B / 65 MiB, headroom `15,199` B; `libmeshremote.so` `3,201,968` B with `-gcflags=all=-l` + `!ownmesh_no_ssh` gate + excluded duplicate license/metadata entries) |
| Unsigned GHCR server images (`d825166`, run `51330826885`) | **PASS (unsigned)** | Reproducible double-build, tagged `sha-d8251663ded5`: `control` `sha256:5198224f…91592`, `egress` `sha256:53023c4b…08cde`, `caddy` `sha256:d70d3f55…cbfa`, `overlay` `sha256:b8bfb541…2517`, `headscale` `sha256:7df60091…c2ce` (includes Wave 1 `egress.hy2_host` DNS-SAN fix) |
| Unsigned desktop installers (`d825166`, run `51329236977`) | **PASS (unsigned)** | Win11 NSIS `OwnMesh_1.0.0_x64-setup.exe` (`4,538,888` B, `d915e35e…`) & MSI `OwnMesh_1.0.0_x64_en-US.msi` (`6,746,112` B, `ac41825b…`); Linux `OwnMesh_1.0.0_amd64.deb` (`6,462,916` B, `6ad81475…`) & `OwnMesh_1.0.0_amd64.AppImage` (`84,724,216` B, `0a333f8c…`) |
| HarmonyOS unsigned HAP + dual-ABI native (`d825166`) | **PASS (unsigned)** | HAP `2,541,167` B (`7f6dede9…`, `git_dirty: false`, DevEco `26.0.1.450`); `build-native.ps1 -Abi both` clean (`x86_64` `e1f9d85b…`/`89a4edb9…`, `arm64-v8a` `8862bc81…`/`edf15618…`, `rfbfixture=0 marker=0`) |
| `sign_manifest.py` + `verify_release.py` | **READY (round-trip tested)** | Round-trip on `d825166` `meshctl.pyz` + source bundle `VERIFY_RC=0` with throwaway temp key (deleted); offline release key not yet generated |
| `build_meshctl_pyz.py` | **PASS (`d825166`)** | `meshctl.pyz` (`0171f7a1…`, 23 entries); dependency install documented (`tools/meshctl/requirements.txt`) |
| `build_source_bundle.py` | **PASS (`d825166`)** | `ownmesh-1.0.0-source.tar.gz` (`2c289da2…`, 11 notices/patches); GPL/MPL notices, noVNC archive/patch, egress patch/license |
| `check_notices.py` | **PASS (`0 errors`)** | 7 notice/license files, 9 manifests, 2 unpinned-line warnings (`services/control-plane`, `packages/guards`) |
| Pre-1.0 restore drill (`d825166`) | **PASS (36/36)** | Dataplane + encrypted restore + quarantine + resumed key-epoch recovery; `restore.log` SHA-256 `ffb5af26…` |
| `run_soak.py` (`G2-14`) | **IN PROGRESS (12 h)** | Running detached on local Ubuntu host against `d825166` GHCR digests (1 h elapsed, 43/43 OK, `errors_total=0`) |
| Offline key ceremony & `release-keys.json` anchor | `OPEN` | Manual solo-maintainer step |
| Win11 desktop↔host run & final `v1.0.0` HAP tag build | `OPEN` | Manual solo-maintainer step |
| `v1.0.0` signed GitHub Release | `OPEN` | Awaits soak completion and manual steps above |
