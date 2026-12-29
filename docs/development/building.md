# Building

English · [简体中文](../zh-CN/development/building.md)

Choose the artifact below. Keep build results, hashes and outstanding checks in the
[release record](../reviews/release-readiness-v1.0.md).

## Web console

In [apps/web](../../apps/web/README.md) run `npm ci` and `npm run build` to produce
`apps/web/dist`. The build generates design tokens and translations and checks bundle
size. The Caddy image builds the console from source and serves the static assets
on the overlay admin host only.

## Desktop (Windows, Linux)

In [apps/desktop](../../apps/desktop/README.md) run `npm --prefix ../web ci` and
`npm --prefix ../web run prebuild`, then `npm ci` and `npm run build` for UI assets.
See the [Tauri shell](../../apps/desktop/src-tauri/README.md) for native builds and
the [packaging workflow](../../.github/workflows/desktop-package.yml) for installers.
For isolated networking, check the installed network engine and notices.

For a host, get `ownmesh-host-unsigned-<commit>` from the same workflow run. It contains both amd64 host packages and checksums. Alternatively, with Go 1.24.5, run `python services/host-agent/tools/package_host.py --out <output-directory>` from the repository root. Follow the [host guide](../../services/host-agent/INSTALL.md) after extraction.

## Mobile

### Android

Prepare the SDK, JNI and libbox per the [Android guide](../../apps/android/README.md).
In `apps/android` run `./gradlew -PownmeshNative=full :app:assembleRelease`. Use the
arm64 package with SSH and VPN for integration. Report the download size separately
from the installed footprint.

### HarmonyOS

Follow the [HarmonyOS guide](../../apps/harmony/README.md) for DevEco. The standard
HAP loads only the bootstrap verifier. The separate arm64 trial can include VPN and
HUKS remote libraries. Keep local debug signing outside the repository.

## `meshctl` and container images

From the repository root run `python tools/release/build_meshctl_pyz.py --out dist/release/meshctl.pyz`.
See [meshctl](../../tools/meshctl/README.md) for dependencies. Match the CLI and egress
service versions. Deploy using actual image digests. The checked-in
`deploy/images.lock.example.toml` is an example.

## Unsigned GHCR image release workflow (M0.5)

The manual `.github/workflows/release-images.yml` workflow builds and publishes the four
unsigned OwnMesh images: `ghcr.io/codemzt/ownmesh-control-plane`,
`ghcr.io/codemzt/ownmesh-caddy`, `ghcr.io/codemzt/ownmesh-egress` (the dataplane image), and
`ghcr.io/codemzt/ownmesh-overlay`. Headscale is not rebuilt or mirrored; the manifest records
the upstream `docker.io/headscale/headscale` index digest
`sha256:7df600913703726b2ff43ee36daf1d52d281623983469856666f7c001802c2ce`.

- Trigger it manually only (`workflow_dispatch`; no tag trigger, because
  `harmony-hap.yml` owns `v*`). It uses only `GITHUB_TOKEN`; the top level is
  `contents: read`, and the single `release` job alone adds `packages: write`.
- It pins `docker/setup-buildx-action`, the buildx version and the BuildKit image digest,
  builds `linux/amd64` only with `SOURCE_DATE_EPOCH` from the commit time, passes
  `org.opencontainers.image.revision`/`source` labels, and uses
  `--provenance=false --sbom=false` with
  `type=image,rewrite-timestamp=true,oci-mediatypes=true` (the egress core stage is built
  twice as an internal OCI layout and passed to the dataplane build as a named `core`
  context; it is not pushed). Caddy and egress Go builds use `-buildvcs=false`, and the
  workflow verifies the resulting binaries with `go version -m`.
- Every pushed image is built twice (run 2 uses `--no-cache` on a fresh builder); the
  workflow fails if manifest or config digests differ. It then pushes by digest, checks
  registry digests with `docker buildx imagetools inspect`, and tags only `sha-<12>` (never
  a moving tag). The `release-manifest.json` artifact has `status: "unsigned-m0.5"` (not
  signed; no SBOM/provenance) and `images.lock.toml` has `status = "release-unsigned"`,
  `resolved = true`. Strict validation accepts the lock with a distinct unsigned-release
  `CFG092` warning and no error.
- Ordinary CI does not publish images. See [R14](../reviews/r14-ghcr-cold-start-evidence.md) for the recorded cold start.

### Independent rebuild comparison

On an independent Linux host with Docker and buildx, run:

```sh
python3 tools/release/rebuild-compare.py --manifest release-manifest.json --lock images.lock.toml
```

The script checks out the manifest commit in a temporary detached worktree, creates a fresh
builder using the manifest's pinned BuildKit image, rebuilds the same four images (and the
internal egress core) with the same flags, and fails unless every manifest and config digest
and the lock match. It deliberately does not compare against R9: R9 used the classic
Docker builder and its digests are not expected to match the buildx OCI output.

For an informational R9 comparison, after loading/exporting an R9 OCI tar:

```sh
python3 tools/release/r9-compare.py --kind caddy \
  --image ghcr.io/codemzt/ownmesh-caddy@sha256:<manifest-digest> --r9-tar /path/to/caddy.oci.tar
```

`--kind` accepts `control-plane`, `caddy`, `egress`, or `overlay`; the script compares the
key binaries (and control-plane site-packages tree listing) and is not run in CI. The
workflow's report/artifacts are the record of an unsigned M0.5 publication, not a signed
release manifest.

## Release artifacts and signing

Record the source revision, tool versions and checksums. Label unsigned packages per
the [artifact classification and signing requirements](../reviews/release-readiness-v1.0.md).
Sign the manifest offline and keep the private key out of source control and CI.

## Related reading

- [Design 12 · Quality, testing, and release](../design/12-quality-testing-release.md)
- [Design 13 · Open-source governance and release engineering](../design/13-open-source-governance.md)
- [ADR-0010 · Release signing custody](../adr/0010-release-signing-custody.md)
- [security/README.md](../../security/README.md)
