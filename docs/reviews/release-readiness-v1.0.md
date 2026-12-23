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
- [ ] **One-shot `G2-14` soak run:** execute `tools/release/run_soak.py` once before
  tagging `v1.0.0` — either 4–6 h on GitHub-hosted Linux OR 12–24 h on the local Ubuntu
  host — and archive `RESULT.md`, `samples.jsonl`, and `SHA256SUMS`.
- [ ] **Pre-1.0 restore drill:** confirm one restore drill completes cleanly under the
  quarantine contract (no quarterly calendar mandate per ADR-0012).
- [ ] **Win11 desktop↔host run:** run 1 manual Windows 11 desktop ↔ host-agent pair (record
  LCP as a non-blocking measurement).
- [ ] **DevEco Studio HAP tag build:** run
  [`apps/harmony/tools/build-hap.ps1`](../../apps/harmony/tools/build-hap.ps1) on the
  Windows 11 workstation for the release commit; record commit SHA, DevEco Studio version,
  file size, and SHA-256; keep the artifact labeled `unsigned`.
- [ ] **`v1.0.0` tag publish:** collect all artifacts into an isolated staging directory,
  run `check_notices.py`, `build_meshctl_pyz.py`, `build_source_bundle.py`, offline
  `sign_manifest.py sign`, and clean-host `verify_release.py` (verifying zero hash drift
  across build -> sign -> publish), then publish the GitHub Release and release notes
  linking [`SECURITY.md`](../../SECURITY.md) and
  [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## Evidence status at preparation time

| Gate | Status | Notes |
|---|---|---|
| `sign_manifest.py` + `verify_release.py` | READY (unit/tamper tested) | Offline key not yet generated |
| `build_meshctl_pyz.py` | READY (reproducible + `--help` tested) | Dependency install documented (`tools/meshctl/requirements.txt`) |
| `build_source_bundle.py` | READY (reproducible + contents tested) | Verifies GPL/MPL notices, noVNC archive/patch, egress patch/license |
| `check_notices.py` | READY | Flags existing `tools/meshctl` pin drift between `pyproject.toml` and `requirements.txt` as warning |
| `run_soak.py` (`G2-14`) | READY (harness + dry-run tested) | Live 4–6 h / 12–24 h run still `OPEN` |
| Offline key ceremony & `release-keys.json` anchor | `OPEN` | Manual solo-maintainer step |
| Win11 desktop↔host run & `v1.0.0` HAP tag build | `OPEN` | Manual solo-maintainer step |
| `v1.0.0` signed GitHub Release | `OPEN` | Awaits all items above |
