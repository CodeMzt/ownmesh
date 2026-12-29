#!/bin/sh
# Linux-only image build stage. OWNMESH_SOURCES may point at a read-only offline mirror.
set -eu
export GOTOOLCHAIN=local CGO_ENABLED=0
test "$(go env GOVERSION)" = go1.26.12
test "$(go env GOOS)" = linux
arch=$(go env GOARCH)
case "$arch" in
    amd64) hy2_sha=fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2 ;;
    arm64) hy2_sha=e7c52241299fe85aba11e9d36e85d8d88ddbb5799ac0e33d272219d20e313bab ;;
    *) echo "Unsupported platform" >&2; exit 1 ;;
esac
verify() {
    printf '%s  %s\n' "$1" "$2" | sha256sum -c -
}
fetch() {
    if test -n "${OWNMESH_SOURCES:-}"; then
        cp "$OWNMESH_SOURCES/$1" "$1"
    else
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --retry 3 --connect-timeout 15 --max-time 300 -o "$1" "$2"
    fi
    verify "$3" "$1"
}

mkdir -p /out/bin /out/notices
fetch hysteria "https://github.com/HyNetworks/hysteria/releases/download/app/v2.14.0/hysteria-linux-$arch" "$hy2_sha"
verify b279cfdac4db4b077f0660b5d8156d50a8bc7bd410036dc356499af43c4e84f5 LICENSE.hysteria
install -m 0755 hysteria /out/bin/hysteria
install -m 0644 LICENSE.hysteria /out/notices/

fetch gost-3.3.3.tgz https://codeload.github.com/go-gost/gost/tar.gz/refs/tags/v3.3.3 \
    2c79c7675894cfd5849d646f037dc82e4278cd43439e3e0b0160fdf112269564
tar -xzf gost-3.3.3.tgz
cd gost-3.3.3
# go.sum from the verified release authenticates the module. Never edit the shared module cache.
grep -Fxq 'github.com/go-gost/x v0.28.1 h1:fTx3bp5P+/igTuCNiZwf0k2YCGJY/kpWEgb0ZYeWxJI=' go.sum
go mod download
go mod verify
cp -R "$(go env GOMODCACHE)/github.com/go-gost/x@v0.28.1" ../x
install -m 0644 LICENSE /out/notices/LICENSE.gost
cd ../x
file=handler/socks/v5/udp.go
verify c7ab9011af4d77fde7b5a6e23caf8210f107f3ed524171f8150e9f999b90dc84 "$file"
git -c core.autocrlf=false apply --whitespace=nowarn ../patches/go-gost-x-v0.28.1-udp-metrics.patch
verify 98b424991940aec5a127a445e6f73e7c431c48ab12f2d6dd1465581c02c2de16 "$file"
git -c core.autocrlf=false apply --whitespace=nowarn ../patches/go-gost-x-v0.28.1-session-kick.patch
verify 2633ad2ef089c9bcc6680ab84e9c6193fa77a9bbfb929b94782ffbc3eca7d5b3 handler/socks/v5/handler.go
verify cad8093ef00b860bf6663e2589cc342cb5441a7db43ce472b0929af81a1d7b27 handler/socks/v5/selector.go
verify 4322f4fc70417ef72c4b98b0393fb49985d4f40236fb7132c6b01209475e84fd handler/socks/v5/session.go
verify 1d56ee8f6d2a9c1af2e02dbe1a3cd6900730f9c858a8c9f9e002eb3d1f467e9b metrics/service/service.go
install -m 0644 ../patches/go-gost-x-v0.28.1-session-kick.patch /out/notices/
install -m 0644 LICENSE /out/notices/LICENSE.go-gost-x
install -m 0644 ../patches/go-gost-x-v0.28.1-udp-metrics.patch /out/notices/
cd ../gost-3.3.3
go mod edit -replace=github.com/go-gost/x=../x
go build -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -X main.version=3.3.3-ownmesh.2" \
    -o /out/bin/gost ./cmd/gost
go version -m /out/bin/gost > /out/notices/gost.modules
grep -Fq '../x' /out/notices/gost.modules
cd /out/bin
sha256sum hysteria gost > /out/notices/SHA256SUMS
