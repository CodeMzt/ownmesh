# Install and verify

English · [简体中文](../zh-CN/user-guide/install-and-verify.md)

OwnMesh is self-hosted: there is no central OwnMesh account, store listing, or download
server. You use an instance that you (or an operator you trust) host, and you receive the
first connection details from that instance as a bootstrap bundle (see
[First run](first-run.md)).

## Current availability

`VERSION` is a development target. Only test builds exist and the release key is
unpublished. See [known gaps and trial order](../development/milestones-and-evidence.md).
Keep your existing network and use a separate test identity. Label unsigned builds clearly.

## How a future release will be verified

1. Obtain the release key's SPKI SHA-256 fingerprint through a trusted channel. A hash
   of the PEM text gives a different value.
2. Follow the [verification instructions](../../security/README.md). Include
   `release-manifest.v1.json`, `release-manifest.v1.json.sig`, `SHA256SUMS` and all
   listed files in the release directory. Keep the public key outside it.
3. Run `tools/release/verify_release.py` from a trusted checkout to check the fingerprint,
   manifest signature and file hashes. Confirm the intended version and platform signing
   status. Stop on a mismatch.
4. Check the [bootstrap bundle](first-run.md) separately during enrollment.

## Safety rules for obtaining builds

- Get artifacts only from the official release page or by building from this repository
  yourself. Do not use third-party mirrors or repackaged installers.
- Never send a bootstrap locator, QR code, bundle JSON, subscription URL, admin password, or
  verification code through chat, email, or a paste service. A bundle or locator is a
  credential.
- Do not disable certificate validation, SPKI pin checks, host-key pinning, or the
  fingerprint confirmation to "make it work". Those checks are the product's trust model.
- Report suspected vulnerabilities through the private channels in
  [`SECURITY.md`](../../SECURITY.md), not in public issues.
