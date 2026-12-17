# Patched noVNC for OwnMesh desktop (G3-05, ADR-0009)

This directory owns the **only** noVNC build OwnMesh ships. It is a pinned upstream noVNC
release plus a first-party narrow patch owned by OwnMesh. Unmodified upstream noVNC is
never packaged or imported by the desktop remote feature.

| Item | Value |
|---|---|
| Upstream | noVNC **v1.7.0** (tag `v1.7.0`, commit `63107bd06d9e1f6136ff21aeda8cd62cbf0d433e`) |
| License | MPL-2.0 (`LICENSE.txt` + upstream `AUTHORS`; `vendor/pako` keeps its own license) |
| Source archive | `upstream/novnc-1.7.0-github.tar.gz` — SHA-256 `b1003a11b6e6e8d8f7f5e5586daae7f8ca651d8aee0aa155ff9ac841c48f52c6` |
| Pinned source | `upstream/noVNC-1.7.0/` (pristine extraction, byte-for-byte from the archive) |
| Patch | `patches/0001-ownmesh-strict-rfb.patch` (unified diff, `git apply -p1`) |
| Patched source | `patched/noVNC-1.7.0/` (complete patched tree, committed) |
| Built bundle | `dist/novnc/` (`core/`, `vendor/`, license/notice, patch, `SHA256SUMS`) |
| Pin record | `UPSTREAM_VERSION.json` (archive/patch/upstream/patched/dist SHA-256) |

No git submodule or network access is needed to verify or build: the tarball and patch are
committed. The machine-readable source of truth for the version pin is
`contracts/version.json` (`upstream.novnc`); this package pins the same version and records
the archive and tree hashes in `UPSTREAM_VERSION.json`.

## Narrow patch scope

Only the following files differ from upstream v1.7.0 (`git apply --stat`):

* **`core/ownmesh.js` (new, first-party helper module)**
  * canonical 20-byte `SetPixelFormat` message bytes;
  * guard allowlist encoding offers (clipboard text extension only when granted);
  * canonical wire pixel helpers (`[B,G,R,X]` → RGBA for shifts 16/8/0);
  * 60/30/15 request pacing intervals; bridge-token URL redaction.
* **`core/rfb.js`**
  1. `SetPixelFormat` is now fixed to the canonical guard format: type 0, three zero
     padding bytes, **32 bpp, depth 24, little-endian (0), true-colour (1), maxima 255,
     red shift 16, green shift 8, blue shift 0**, zero trailing padding. The old
     depth-dependent builder (shifts 0/8/16, red/blue swapped) and the Intel AMT 8-bit
     low-colour path are removed. Message order at ServerInit is `SetPixelFormat` →
     `SetEncodings` → first full `FramebufferUpdateRequest`.
  2. `_sendEncodings()` offers exactly **Raw (0), CopyRect (1), Hextile (5), Tight (7),
     DesktopSize (-223), ExtendedDesktopSize (-308), Fence (-312)**, plus noVNC's extended
     clipboard text pseudo-encoding `0xc0a1e5ce` **only** when `setClipboardGranted(true)`
     (signed session `remote=control && clipboard=true`). It never offers Continuous Updates
     (-313), Tight JPEG/PNG, QualityLevel/CompressLevel, ZRLE/TRLE, H.264, RRE, Zlib, JPEG,
     cursor pseudo-encodings, or unknown encodings.
  3. Continuous Updates are disabled: `EnableContinuousUpdates` (type 150) builder and
     `_updateContinuousUpdates()` are deleted, `EndOfContinuousUpdates` from a server is
     ignored, and no code path can enable it. Updates stay request-based via incremental
     `FramebufferUpdateRequest`.
  4. Request pacing: after each `FramebufferUpdate`, the next incremental request is paced
     at **60 / 30 / 15 requested updates/s** for `smooth` / `balanced` / `low`
     (`setRequestPacing()`, `options.ownmeshPacingPreset`). At most one pacing timer is
     pending at a time; further `FramebufferUpdate` completions coalesce into it and the
     timer is the sole sender (no immediate duplicate when the clock has reached the
     next-allowed time). Changing the preset cancels the pending timer, re-anchors the
     next allowed send to last-sent + new interval, and reschedules only if a request was
     already pending while connected. Achieved FPS is a separate measurement and is never
     guaranteed.
  5. Session defaults / gating: `shared` defaults to **false** (`ClientInit shared=0` for
     the Rust bridge); `setClipboardGranted()` gates `clipboardPasteFrom()` and re-offers
     encodings; `_connect()` logs the redacted bridge URL (token never logged).
* **`core/display.js`**
  * Because the canonical format puts red at shift 16 and blue at shift 0, wire pixels are
    little-endian `[B,G,R,X]`. `Display.blitImage()` and `_setFillColor()` swap red/blue
    (and force opaque alpha) at the two rendering choke points so Raw, Hextile, Zlib and
    ZRLE decode to correct RGB. The render-queue copy now honors `byteOffset + offset`.
* **`core/decoders/tight.js`**
  * Tight TPIXEL data is RGB (`TigerVNC TightEncoder::writePixels` emits RGB 3-byte
    pixels), unlike the canonical `[B,G,R,X]` wire order. The patched decoder converts
    Tight Fill, Copy/Gradient and Palette (mono/2-colour bit-packed and 256-colour
    indexed) output to canonical `[B,G,R,X]` before calling `Display.fillRect()` /
    `Display.blitImage()`, so the global display red/blue swap produces correct RGB
    without double-swapping. Conversion happens before the call, so queued render-queue
    fill/blit actions carry the correct canonical order as well.

VncAuth is intentionally **not** handled by noVNC: the Rust core terminates VncAuth with
the real VNC server through the host-agent `ownmesh-rfb` relay and exposes the loopback
WebSocket bridge with `None` security to this patched noVNC.

The guard whitelist is unchanged: `contracts/protocol/limits.json` `rfb.allowed_encodings`
= `[0,1,5,7,-223,-308,-312]`, canonical pixel format shifts 16/8/0, Continuous Updates
forbidden. The Rust bridge (`crates/rfb`) validates the same allowlist and additionally
accepts `0xc0a1e5ce` only for a clipboard-granted session with
`allow_extended_clipboard = true`.

## Reproducing / verifying

Requirements: Node.js ≥ 22 and `git` on `PATH` (for `git apply`). No npm install is needed.

```powershell
cd apps/desktop/third_party/novnc

# 1. Verify pinned archive hash, apply the patch to a fresh extraction, verify the patched
#    tree against patched/ and rebuild dist/ in temp, comparing hashes (writes nothing).
node build.mjs --check

# 2. Rebuild dist/novnc from the pinned source + patch (writes only dist/novnc).
node build.mjs

# 3. Node tests: deterministic patch/build + real patched ownmesh.js, Display, RawDecoder
#    and RFB class behaviors (DOM lightly stubbed, no browser).
node --test tests/novnc-rfb.test.mjs
```

`--check` fails on any drift in the archive, patch bytes, committed `patched/` tree, or
committed `dist/` bundle/SHA256SUMS.

### Authoring tools (not part of verification)

* `tools/ownmesh.js` — source of `core/ownmesh.js` inside the patched tree.
* `tools/regenerate-patched.mjs` — rebuilds `patched/noVNC-1.7.0` from `upstream/` and
  `tools/ownmesh.js` using explicit context-checked replacements.
* `tools/make-patch.mjs` — regenerates `patches/0001-ownmesh-strict-rfb.patch` in a
  throwaway git repo (`core.autocrlf=false`, `core.ignorestat=false`).
* `tools/hash-tree.mjs` — deterministic LF-normalized text tree hashing.

Updating the noVNC pin requires: replace the archive and extract to `upstream/<root>`,
update `UPSTREAM_VERSION.json` version/commit/archive hash, re-run `regenerate-patched.mjs`
(rebasing the narrow replacements), `make-patch.mjs`, `node build.mjs --update-pin`, then
`node build.mjs --check` and the Node tests, and re-run the real VNC/bridge E2E gate.

## Tests: what is and is not covered here

`tests/novnc-rfb.test.mjs` (24 tests, real Node execution) covers:

* archive SHA-256, deterministic `git apply`, patched-tree and dist-tree hashes (spawns
  `build.mjs --check`), `SHA256SUMS` consistency, MPL notice/files;
* static assertions on the patched `core/rfb.js` / `core/display.js` (forbidden encoding
  offers, removed Continuous Updates paths, required patched calls);
* exact 20-byte `SetPixelFormat` bytes emitted by both the helper **and** the real patched
  `RFB.messages.pixelFormat` method loaded from `core/rfb.js`;
* exact `SetEncodings` wire bytes from the real patched `RFB.prototype._sendEncodings`
  (7 entries; 8 with the clipboard text extension after `setClipboardGranted(true)`);
* clipboard gating of `clipboardPasteFrom` (no bytes when denied, real `ClientCutText` when
  granted), and `EndOfContinuousUpdates` (type 150) producing no client bytes and leaving
  Continuous Updates disabled;
* first-frame regression. The state must be connected before the initial
  non-incremental request passes the request-pacing guard,
* request pacing with a fake clock: real `_sendFramebufferUpdateRequest()` /
  `_scheduleIncrementalUpdateRequest()` produce delays of 1000/60, 1000/30, 1000/15 ms and
  send exactly one incremental request per timer fire; pending timers coalesce repeated
  schedules (including after `nextAllowed`) without duplicate sends; preset changes
  60→30/15 cancel and re-anchor to `lastSent + newInterval`, 30→60 follows the new
  interval; continuous timer cadence gaps never drop below the nominal interval;
* RGB decoding through the **real patched `Display.prototype.blitImage`** (immediate and
  queued paths, offsets) and `_setFillColor`, plus the real upstream `RawDecoder` wired to
  the patched Display: canonical wire bytes for red/blue pixels arrive as correct RGBA;
* a real `TightDecoder` wired to the patched Display: Tight Fill (`#102030`), Copy,
  Gradient, 2-colour/256-colour Palette RGB output, including render-queue fill/blit
  paths, plus static assertions that Tight output is normalized to canonical wire order;
* bridge token redaction helper and the patched log statement.

The desktop package also includes `npm run check:webview`. The production
bundle loads this patched client in headless Chromium under the release CSP.
A loopback RFB fixture checks the first rendered pixel, blocked keyboard and
pointer input, and frame erasure on withdrawal. Native IPC is simulated.

Remaining coverage includes

* a packaged Tauri WebView on Windows and Linux,
* real TightVNC and TigerVNC through the full packaged client. The separate
  opt-in Linux headless TigerVNC test ends at the Rust WebSocket bridge.
* upstream noVNC's own Karma browser test-suite (not executed here).

## Licensing / notices

noVNC core files are MPL-2.0 (`LICENSE.txt`, `AUTHORS`; full text also in
`patched/noVNC-1.7.0/docs/LICENSE.MPL-2.0`). Modifications are made by OwnMesh and the
modified source files remain under MPL-2.0; the complete patched source is committed in
`patched/noVNC-1.7.0/` and shipped in the release source bundle, satisfying MPL-2.0 source
availability. File-level modification notices are included at the top of `core/rfb.js`,
`core/display.js` and `core/decoders/tight.js`, and `core/ownmesh.js` carries the
OwnMesh/MPL-2.0 header.
`dist/novnc/OWNMESH_NOTICE.txt`, `OWNMESH_PATCH.patch`, `UPSTREAM_VERSION.json` and
`SHA256SUMS` ship with the bundle. Repository-level `THIRD_PARTY_NOTICES.md` is maintained
outside this directory (not modified by this component).
