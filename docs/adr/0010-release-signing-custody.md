# ADR-0010 · Build CI is unsigned; offline/HSM signing signs releases

Status: Accepted (2026-12)

## Context

The legacy release flow used a Windows-only DPAPI key and signed artifacts on the build
machine, while design drafts disagreed on whether long-lived signing keys live in CI,
protected environments, or offline hardware. Android, HarmonyOS, Windows, and server images
have different signing systems. The initial open-source launch has one human maintainer,
so custody claims must match actual staffing rather than claiming two-person control.
Separately, each deployment has its own host-side backup signing key for encrypted backup
manifests and a read-only control-plane audit-archive signing key for exported audit
archives; those per-instance keys are operator custody, not project release keys, and their
ownership must not be confused with release custody.

## Decision

1. **Build jobs** in CI produce unsigned artifacts, hashes, SBOM, and provenance from a
   tagged commit. No long-lived release, mobile, or OS code-signing private keys are stored
   in general CI repositories or plain CI secrets.
2. **Release manifest**: an Ed25519 manifest (per-artifact SHA-256, version, commit, build
   inputs) is signed in an offline, air-gapped signing environment or organization HSM/
   hardware token. At initial launch the single maintainer (founder) performs launch
   signing offline with a hardware token; the process MUST NOT claim two-person or dual
   control while only one maintainer exists. Once a second maintainer is appointed,
   two-person custody of release signing and the offline signing environment is required.
   The owner-approved custody record (named custodians, hardware-token/key fingerprint,
   ceremony date, and artifact hashes) is recorded as release evidence. The private key
   never exists on a control-plane server or general runner.
3. **Platform artifacts**:
   - Windows Authenticode: optional for unsigned community builds; official signed
     releases use an offline hardware token/HSM and label any unsigned artifact as
     `unsigned` in release notes, filenames/metadata, and updater UI.
   - Android APK/AAB: built unsigned in CI, signed with the upload/release key in the
     offline/HSM signing environment (`apksigner`), then returned to the publish job.
   - HarmonyOS HAP: built unsigned in CI or a protected self-hosted builder without
     signing material, signed in the protected signing environment, verified by the
     content checker, then returned to the publish job. The release-tag HAP build is
     mandatory on the protected self-hosted Windows runner/build machine (an unsigned HAP
     tag build is required and any missing tag-build evidence is BLOCKED); PR checks are
     static only, and optional nightly smoke builds are a distinct, non-gating signal.
4. **Publish job** downloads signed artifacts and the signed manifest, verifies every
   signature against public anchors (`security/release-keys.json`), verifies checksums and
   SBOM, compares the recorded build/sign hashes, and publishes the GitHub Release and
   release notes. It never builds or signs manifests or packages.
5. **Container images** are built by the release workflow and signed keylessly with
   Sigstore/OIDC plus SLSA-style provenance; no long-lived registry/private key is
   required. Image digests are recorded in the signed release manifest before publication,
   and keyless signatures are re-verified by the publish job.
6. **Hash records and rotation:** the release checklist records artifact, manifest, and
   image digests at build, offline-sign, and publish stages and rejects any mismatch.
   Release key rotation is announced with a ≥90-day overlap; public anchors are committed
   in `security/release-keys.json`, and `meshctl` / clients pin at least two keys.
7. **Evidence gate:** missing required runner, hardware-token, platform-build, or signing
   evidence is recorded as BLOCKED, not a pass or waiver. Signing evidence names the actual
   custodian(s); before a second maintainer is appointed no release record may describe
   two-person custody as active.
8. **Instance backup and audit-archive signing keys are not release keys.** Each deployment
   generates its own Ed25519 backup signing key during
   `meshctl bootstrap` at the host path `/etc/ownmesh/backup-signing-<kid>.key` (`0400`,
   owned by root/operator or a dedicated backup service UID with documented access). It is
   never stored in, or mounted into, the control-plane API process, never placed in
   `secrets/signing/` for the control plane, and is distinct from every project release,
   platform, and image-signing key. The host-side `meshctl backup` helper encrypts
   artifacts first, then records each encrypted
   artifact's name, byte size, and ciphertext SHA-256 plus logical metadata in the detached
   manifest and signs that manifest with this key; the matching public key is pinned
   offline in `backup-recipient`/config. Host-side verification checks the manifest
   signature and ciphertext hash/size without decryption, and the age private identity
   never exists on the server. Backup signing key rotation uses overlap and retains old
   public keys for existing archives. The helper authenticates to the loopback maintenance
   endpoints with the bearer token from the read-only immutable secrets root at
   `secrets.dir/ops.token` (`${state_root}/secrets/ops.token`, `0400`, `10001:10001`,
   readable on the host by the root/operator helper and never placed in the writable
   auth-secrets/verifier store); while frozen, mutations return the sole maintenance error
   code `503 maintenance_in_progress` (`settings.maintenance_freeze` is only a DB setting
   name, never an API error code). Backups include the sealed issued bootstrap bundle
   blobs (`control-data`) together with the master key from which their AES-256-GCM
   storage key is derived; restore enters quarantine and `meshctl restore --quarantine`
   rotates the master key (new `bundle_key_epoch`) and in the same transaction
   supersedes/erases all restored issued bundle blobs, forcing fresh enrollment bundles.
   Node-local host-agent pin state (`policy-keys.json`, public key pins/tombstones only)
   is never part of server backups; losing it requires host re-enrollment. Separately, the control plane holds a dedicated
   read-only `secrets/signing/audit-archive-<kid>.key` (purpose `audit_archive`, `0400`,
   owner `10001:10001`, mounted read-only) and uses it to sign exported audit archives and
   verify them before covered audit rows are pruned; the host-side helper only copies
   verified archives off-host and never uses the backup signing key for audit archives.
   Per-deployment backup signing follows documented
   operator host custody and does not claim two-person custody; the project release custody
   rule (single maintainer with an offline hardware token at launch, mandatory two-person
   custody once a second maintainer is appointed) is unchanged and applies only to release
   signing and platform package signing.

## Consequences

- A release is a two-stage handoff (build → offline sign → publish verify); the checklist
  records hashes at each stage and rejects any hash mismatch.
- Contributors can build and test everything without signing keys; at launch the founder
  is the release manager signing with an offline hardware token, and two-person custody
  begins when a second maintainer is appointed.
- Instance backups are signed by a per-deployment host-side key owned by the operator (or
  backup helper), so a compromised control-plane process cannot forge backup manifests and
  the project release key is never used for instance backups. Audit export archives are
  signed by the control plane's separate read-only audit-archive key and verified before
  rows are pruned. The backup helper reads only the read-only `secrets.dir/ops.token`
  (`0400` `10001:10001`, never auth-secrets), maintenance mutations return only
  `503 maintenance_in_progress` (the DB setting `settings.maintenance_freeze` is not an
  error code), and restore quarantine erases restored sealed issued bundle blobs under a
  new master-key epoch; host-agent pin state is node-local and never backed up by the
  server. The project release custody rule (single maintainer with an offline hardware
  token at launch, mandatory two-person custody once a second maintainer is appointed)
  remains unchanged.
- This supersedes owner-specific DPAPI-only release flows; legacy keys are never imported
  into the open-source release chain. Legacy backup/DPAPI keys are likewise never treated
  as project release keys.
