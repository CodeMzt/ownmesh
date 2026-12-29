# OwnMesh desktop overlay

This private helper uses Go 1.27.5 and [Tailscale v1.104.7](https://github.com/tailscale/tailscale/releases/tag/v1.104.7).
Keep this pin while the deployment pairs Headscale 0.27.0 with older peers.
[Headscale v0.29.8](https://github.com/juanfont/headscale/releases/tag/v0.29.8) documents the peer capability mismatch affecting Tailscale 1.106 and newer.

The parent supplies one newline-terminated JSON config over stdin, reads one
JSON status line, then keeps the pipe open until shutdown. Never pass the
auth key or proxy password in command arguments or environment variables.
Use a separate private `dir` per identity. The helper stores state in
`<dir>/ownmesh-tsnet` and resumes it when `auth_key` is empty.
The parent limits initial enrollment to 30 seconds. On a paired device it
keeps one node until the user cancels, the app exits or startup fails.
Readiness requires a private route to the control service. The app still
checks the assigned addresses and the HTTPS session response before use.

The proxy accepts authenticated HTTP CONNECT on a random IPv4 loopback port.
It maps configured DNS names on port 443 to `control_ip` and accepts overlay
IP literals on port 22380. Only tsnet's private TCP stack dials peers. Keep
the `Server.Sys` call under review when changing the upstream version. It
avoids the host-network fallback in `Server.Dial`.

## Build and test

Run these commands from this directory in a POSIX shell with Go 1.27.5 on PATH.
Set `OUT` to an absolute staging directory or use the temporary default.
The first four tags are required to exclude log uploads, flow logs, OAuth key
resolution and port mapping. The fifth excludes the unused web client.
The Windows helper requires direct HTTPS access to Headscale. It skips system
proxy discovery and leaves the system proxy settings unchanged.

```sh
export GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0
export GOMODCACHE="$(go env GOMODCACHE)"
OUT="${OUT:-$(mktemp -d)}"
tags=ts_omit_logtail,ts_omit_netlog,ts_omit_oauthkey,ts_omit_portmapper,ts_omit_webclient
go mod download
go mod verify
export GOPROXY=off
go test -mod=readonly -trimpath -count=1 .
GOOS=windows GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -tags "$tags,ts_omit_useproxy" -ldflags '-s -w' -o "$OUT/windows/ownmesh-overlay.exe" .
GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false -tags "$tags" -ldflags '-s -w' -o "$OUT/linux/ownmesh-overlay" .
go run notices.go "$OUT/windows/ownmesh-overlay.exe" "$OUT/linux/ownmesh-overlay"
```

Ship each generated `ownmesh-overlay-NOTICES.txt` with its corresponding binary. The notice
generator reads the linked module list and license files from the local
build cache. Tests use an in-memory peer and a loopback listener.

## Package the desktop app

The manual `desktop-package.yml` workflow builds unsigned Windows and Linux
installers. Only the packaging commands below add the helper. Plain `cargo check`,
`cargo test` and `cargo tauri dev` still work without staging it.

Use Node 22+, Rust and the platform's packaging tools. The desktop lockfile pins
Tauri CLI 2.13.0, installed locally by `npm ci`.
Prepare the frontend and Go module cache from `apps/desktop` on the build host.
The Go download requires Go 1.27.5 and can be skipped with a trusted prebuilt pair.

```sh
npm --prefix ../web ci
npm --prefix ../web run prebuild
npm ci
go -C overlay mod download
```

For Windows, run this in PowerShell from `apps/desktop`.

```powershell
./tools/package-desktop.ps1 -Bundles 'nsis,msi'
```

For Linux, run the following in a POSIX shell from `apps/desktop`.

```sh
config="$(node tools/prepare-overlay.mjs)" &&
./node_modules/.bin/tauri build --config "$config" --no-sign --bundles deb,appimage
```

The preparation script verifies the Go cache, builds with module downloads
disabled and generates the notices for the linked dependencies. Other build
tools can still require network access for their dependencies. Tauri runs the
frontend build once. Use `-SkipFrontendBuild` or `--skip-frontend-build` only
with a current `dist/` directory.

To reuse an existing helper, pass `-OverlayPrebuiltDir <dir>` to the PowerShell
script or `--prebuilt <dir>` to the Node script. Supply the corresponding
`windows/` or `linux/` directory produced above, containing both the executable
and `ownmesh-overlay-NOTICES.txt`. This path needs no Go installation. It checks
for build and notice mismatches without running the helper. Verify the origin
and integrity of the pair before packaging.

The script uses the host triple from `rustc -vV`. Set `--target <rust-triple>`
to stage a specific target and use that same target when building the app.
The generated `src-tauri/binaries/ownmesh-overlay-<rust-triple>.json` merges
with the base configuration. Tauri installs the
[sidecar](https://v2.tauri.app/develop/sidecar/) alongside the desktop binary
and the [notices](https://v2.tauri.app/develop/resources/) in the resource directory.
