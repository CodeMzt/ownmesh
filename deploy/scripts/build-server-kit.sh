#!/usr/bin/env bash
# Run from the matching checkout on Linux amd64 with Python 3.12.
set -euo pipefail
out=$(cd "${1:?directory with images.lock.toml and release-manifest.json}" && pwd -P)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
kit=$stage/ownmesh-server
mkdir -p "$kit"/{deploy/scripts,contracts/config,tools/meshctl/meshctl}
cp "$out"/{images.lock.toml,release-manifest.json} LICENSE VERSION "$kit/"
cp deploy/deployment.example.toml deploy/images.lock.example.toml "$kit/deploy/"
cp deploy/scripts/ownmesh-runtime.conf "$kit/deploy/scripts/"
cp contracts/config/{control,deployment}.schema.json "$kit/contracts/config/"
cp tools/meshctl/meshctl/*.py "$kit/tools/meshctl/meshctl/"
install -m 755 deploy/scripts/ownmesh "$kit/ownmesh"
cp deploy/SERVER.md "$kit/README.md"
# Ship the runtime, including its license metadata. Never install packages as root on the server.
sed '/^pytest==/d' tools/meshctl/requirements.txt > "$kit/requirements.txt"
python3.12 -m pip install --disable-pip-version-check --only-binary=:all: --no-compile \
    --target "$kit/lib" -r "$kit/requirements.txt"
rm -rf -- "$kit/lib/bin"
"$kit/ownmesh" up --domain example.test --email ops@example.test --json >/dev/null
archive=ownmesh-server-linux-amd64.tar.gz
tar -C "$stage" -czf "$out/$archive" ownmesh-server
(cd "$out" && sha256sum "$archive" > "$archive.sha256")
