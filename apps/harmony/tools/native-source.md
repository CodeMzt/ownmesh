# OwnMesh HarmonyOS native diagnostic sources

This local archive covers the native libraries of the two unsigned diagnostics,
for arm64-v8a and x86_64. It contains the selected source and embedded data for
the linked Go packages, the matching runtime files, C and NAPI interfaces,
build scripts, original module graph, notices, hashes and a native CycloneDX
1.5 inventory. See `SOURCE.json` for the original HAP and ELF digests and
`apps/harmony/tools/native-lock.json` for the exact upstream versions and tags.
The reference graph's module name changes to `ownmesh/harmony-check`. OwnMesh
calls libbox directly. No upstream TUN rewrites are applied.

## Embedded JavaScript

The checker's Tailscale `util/eventbus` package embeds two HTTP debugging
assets. The pinned [generator](https://github.com/SagerNet/tailscale/blob/v1.102.1-sing-box-1.14-mod.5/util/eventbus/fetch-htmx.go)
flushes a gzip writer and then closes the underlying file, leaving the streams
without a final trailer. The original streams remain byte-identical in the
vendor tree. The collector checks the decoded payloads against both the
generator's SHA-384 values and the pinned npm package files. The editable
`embedded/htmx.org/dist/htmx.js` comes from htmx.org 2.0.4. The extension
`embedded/htmx-ext-ws/ws.js` is the original, unminified htmx-ext-ws 2.0.2 file.
Both packages include their 0BSD notices. The collector does not execute npm
scripts, reconstruct a JavaScript minifier build, or expose a debugging server.
The asset hashes are in `SOURCE.json` and `apps/harmony/tools/embedded-lock.json`.

## Offline replay

Verify the ZIP against an independently obtained SHA-256 before extracting or
running any code. Use a short empty path on Windows x64. Supply CPython 3.12,
Git, the prebuilt, pinned OpenHarmony Go fork checkout and the matching native
SDK separately. The compiler SHA-256 must match the original builder. Run this
from the extracted root, with the two paths supplied by the operator.

```powershell
python -B apps/harmony/tools/rebuild-native.py --ohos-go "$Tools/ohos-go" --sdk "$Sdk"
```

The tool checks the source index, runtime sources, compiler and SDK pins, uses
offline vendor mode and writes only to the extracted working copy. The vendor
index includes explicit requirements for Go module consistency. Only packages
needed by these two targets have source files. Changing tags or architectures
requires a fresh source selection. Vendoring changes Go build metadata, including
the absence of module sums in the binary. The replay compares dependency versions
and audits all eight ELFs. It reports actual byte matches separately.

OwnMesh sources are GPL-3.0-or-later. Keep the bundled third-party license and
notice texts with their respective source trees. The SDK and compiler binaries,
test fixtures, full HarmonyOS application, enrollment data and signing material
are excluded. This archive is a local engineering check. It does not establish
complete HAP distribution compliance, device execution, signing or provenance.
