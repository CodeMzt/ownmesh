# Third-Party Notices

OwnMesh is licensed under GPL-3.0-or-later. This file records third-party components,
their licenses, and source references. It is maintained by hand today; the planned
`tools/check_licenses` generator / release automation will regenerate it from lockfiles and
platform dependency reports, and the release CycloneDX SBOM will be authoritative for exact
versions and transitive dependencies. Update this file whenever a dependency changes.

Pins below mirror `contracts/version.json` (`upstream`). Image digests, source commits, and
artifact SHA-256 values are recorded in the signed release manifest at release time; published
artifacts must reference digests, never mutable tags.

## Pinned upstream components

| Component | Use | License (upstream) | Source / pin | Notes |
|---|---|---|---|---|
| Headscale | Overlay coordination/DERP control | BSD-3-Clause | `0.27.0` (tag `v0.27.0`; `contracts/version.json`) | The isolated Headscale join is documented in [report 3](docs/reviews/linux-integration-report-3.md). Include upstream notices in distributions. |
| sing-box / singbox_harmony | VPN/proxy data plane and mobile core | GPL-3.0-or-later | `sing-box 1.14.3` (tag `v1.14.3`; `singbox_harmony`/`sing_box_android` pins recorded with the mobile engine work) | Android and HarmonyOS apply the [control HTTP timeout patch](third_party/patches/sing-box/control-http.patch) to pinned source copies. See the [Android build](apps/android/tools/libbox.py) and [HarmonyOS platform patches](apps/harmony/tools/build-vpn-runtime.py). Distribute corresponding source, patches and notices with bundled releases. |
| OpenHarmony Go toolchain | Optional cross-compilation of the Harmony verifier | BSD-3-Clause (Go tree) | [star4277/ohos-go](https://github.com/star4277/ohos-go/tree/19667c7abfc332f848b5bd1f293e4aeb0e9991a9), go1.26.5 | See [native build notes](apps/harmony/entry/src/main/cpp/README.md) for exact build inputs. |
| singbox_harmony | Dependency lock reference for OpenHarmony | Upstream license applies to upstream sources | [bigbearcool/singbox_harmony](https://github.com/bigbearcool/singbox_harmony/tree/415e56ba1d3987b6a1957b968c25d6d21b441ce5) | The offline check uses the pinned core module graph. It passes the original configuration to the upstream libbox parser without the reference app's TUN rewrite. |
| Hysteria 2 | Egress QUIC proxy | MIT | `2.14.0` (tag `app/v2.14.0`; `contracts/version.json`) | [Data-plane image](deploy/images/egress/README.md) verifies architecture-specific binaries and includes [the upstream license](deploy/images/egress/LICENSE.hysteria). |
| GOST | SOCKS5 proxy | MIT | `3.3.3` (tag `v3.3.3`; `contracts/version.json`) | The optional data-plane image builds tagged source and patches go-gost/x v0.28.1 for [client-side UDP accounting](services/egress-agent/patches/go-gost-x-v0.28.1-udp-metrics.patch) and [closing revoked sessions](services/egress-agent/patches/go-gost-x-v0.28.1-session-kick.patch). The image carries both MIT notices, both patches and the module inventory. |
| Caddy | TLS termination/reverse proxy | Apache-2.0 | `2.10.2` (tag `v2.10.2`; `contracts/version.json`) | DNS provider modules (e.g. `dns.providers.rfc2136`) are not in the upstream image and must be built/pinned; their licenses belong in the SBOM |
| htmx.org / htmx-ext-ws | JavaScript embedded by the SagerNet Tailscale event bus | 0BSD | `htmx.org 2.0.4` and `htmx-ext-ws 2.0.2` | The [Harmony native source collector](apps/harmony/tools/native-source.md) verifies the embedded inputs and includes the npm source files and licenses. |
| Tailscale | Client binaries for overlay join | BSD-3-Clause | `1.88.4` (tag `v1.88.4`; `contracts/version.json`) | Not bundled in this repository |
| UltraVNC | Windows VNC server (optional managed host component) | GPL-2.0-or-later | User-installed upstream release; not bundled | Separate program; users obtain it from upstream |
| TigerVNC / X0tigervnc | Linux VNC server (optional managed host component) | GPL-2.0-or-later | Distribution package; not bundled | Separate program; users install via OS packages |
| noVNC | Browser RFB client in the desktop app | MPL-2.0 (core); vendored `vendor/pako` is MIT; other upstream assets carry their own permissive licenses (`LICENSE.txt`) | Pinned **v1.7.0** (tag `v1.7.0`, commit `63107bd06d9e1f6136ff21aeda8cd62cbf0d433e`), source archive `apps/desktop/third_party/novnc/upstream/novnc-1.7.0-github.tar.gz` SHA-256 `b1003a11b6e6e8d8f7f5e5586daae7f8ca651d8aee0aa155ff9ac841c48f52c6` | Modified source, patch file (`patches/0001-ownmesh-strict-rfb.patch`), build script, patched tree, built bundle (`dist/novnc/`), `UPSTREAM_VERSION.json`, and `OWNMESH_NOTICE.txt` are available in the repository and release source bundle. Unmodified upstream parts remain MPL-2.0; the first-party narrow patch/new files are licensed MPL-2.0 as part of the modified noVNC source and are never relicensed. The pinned archive and trees are committed so `node build.mjs --check` verifies the pin offline |
| openapi-typescript | Offline web API type generation | MIT | [openapi-ts/openapi-typescript](https://github.com/openapi-ts/openapi-typescript), 7.13.0 | Development tool locked in `apps/web/package-lock.json` |
| React, React DOM, Vite, TypeScript, TanStack, Radix, i18next, lucide | Web/desktop UI | MIT / Apache-2.0 / ISC (per package) | Locked in `apps/web/package-lock.json` | Full transitive list belongs in the release SBOM |
| Tauri 2, Rust crates (`russh`, `russh-sftp`, `reqwest`, `rustls`, `ed25519-dalek`, `p256`, `aes-gcm`, `des`, `rustix`, `windows-sys`, `tauri`, etc.) | Desktop shell and core | MIT / Apache-2.0 (per crate) | Locked in `apps/desktop/Cargo.lock` | Full transitive list belongs in the release SBOM |
| `russh-sftp`, `rfd`, `gtk` (Rust bindings) | Desktop directory browsing and native folder selection | Apache-2.0, MIT, MIT respectively | `russh-sftp` 4.0.0, Windows `rfd` 0.16.0, Linux `gtk` 0.19.0 in `apps/desktop/Cargo.lock` | GTK system libraries are separate from their Rust bindings. Include applicable licenses and upstream notices with distributions. |
| Python packages (FastAPI, Uvicorn, SQLAlchemy, Alembic, Pydantic, cryptography, argon2-cffi, Paramiko, pytest, jsonschema, Typer, httpx, etc.) | Control plane, CLI, guards, tooling | MIT / BSD / Apache-2.0 / PSF (per package) | Pinned in `tools/requirements.txt`, `tools/meshctl/requirements.txt`, and component `requirements*.txt` / `pyproject.toml` | No hash-locked Python lockfile exists yet; full transitive list belongs in the release SBOM |
| Go modules (`golang.org/x/crypto`, `golang.org/x/sys`, `github.com/pkg/sftp`, etc.) | Host agent / egress agent / remote engine | BSD-3-Clause / MIT (per module) | Locked in each module's `go.mod` / `go.sum` | Full transitive list belongs in the release SBOM |
| Inter SemiBold (letterform basis for wordmark outlines) | Brand wordmark source | SIL Open Font License 1.1 | Attributed in `design/brand/README.md` | Wordmark shipped as outlined SVG paths; no font binary is redistributed |
| Gradle wrapper (`gradle-wrapper.jar`) | Android build bootstrap | Apache-2.0 | Pinned by distribution SHA-256 in `apps/android/gradle/wrapper/gradle-wrapper.properties` | Standard Gradle wrapper; no Android dependency is bundled in the repository |

## Release obligations

- Every distributed binary, container image, and mobile package must include a current copy of
  this notice, the GPL-3.0 text, and the generated SBOM. No such release artifact exists yet.
- GPL-licensed components (sing-box/singbox_harmony, GPL tools where bundled) require
  corresponding source availability; release artifacts reference the exact source tags and
  build scripts, and local modifications are published under GPL-3.0-or-later.
- MPL-2.0 files (noVNC) remain available in source form: the packaged desktop app must use the
  pinned upstream release plus the first-party narrow patch maintained under
  `apps/desktop/third_party/novnc/`. The patch file, build script, notices, upstream source
  archive, modified source, and `vendor/pako` MIT license are published with the repository and
  must be included in each release source bundle; unmodified upstream files keep their MPL-2.0
  (or per-file) terms, and neither the project nor the patch is relicensed.
- This file is not legal advice. Maintainers verify licenses before adding dependencies; see
  `docs/design/13-open-source-governance.md`.
