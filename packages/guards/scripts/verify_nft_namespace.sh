#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Host launcher only. No firewall, network namespace, or routing commands run here.
set -euo pipefail

blocked() { echo "BLOCKED: $*" >&2; exit 2; }
[[ $# == 1 && $1 =~ ^[A-Za-z0-9][A-Za-z0-9_.:/@-]*$ ]] || blocked "usage: $0 LOCAL_IMAGE"
[[ $(uname -s) == Linux ]] || blocked "requires a Linux host"
for tool in docker readlink timeout; do
  command -v "$tool" >/dev/null || blocked "$tool is required"
done
endpoint=$(docker context inspect --format '{{ (index .Endpoints "docker").Host }}')
[[ $endpoint == unix:///* && ${DOCKER_HOST:-unix:///} == unix:///* ]] || blocked "local Docker only"
host_ns=$(readlink /proc/self/ns/net)
[[ $host_ns =~ ^net:\[[0-9]+\]$ ]] || blocked "cannot identify launcher network namespace"
image=$(docker image inspect --format '{{if not (index .Config "Volumes")}}{{.Id}}{{end}}' "$1") || blocked "build the image locally"
[[ $image =~ ^sha256:[a-f0-9]{64}$ ]] || blocked "must use a local image with no volumes"

read -r run_id < /proc/sys/kernel/random/uuid
[[ $run_id =~ ^[a-f0-9-]{36}$ ]] || blocked "missing run id"
label="test.ownmesh.nft=$run_id"
name="om-nft-$run_id"
entry=/opt/ownmesh-guards/scripts/nft_probe.py
network=
peer=
probe=
cleanup() {
  local status=$?
  trap - EXIT
  for id in "$probe" "$peer"; do
    if [[ $id =~ ^[a-f0-9]{64}$ ]]; then
      docker container rm -f "$id" >/dev/null || status=1
    fi
  done
  if [[ $network =~ ^[a-f0-9]{64}$ ]]; then
    docker network rm "$network" >/dev/null || status=1
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

network=$(docker network create --driver bridge --internal --label "$label" "$name")
[[ $network =~ ^[a-f0-9]{64}$ ]] || blocked "missing network ID"
[[ $(docker network inspect --format '{{.Driver}} {{.Internal}} {{.Scope}}' "$network") == "bridge true local" ]] ||
  blocked "unexpected network isolation"
common=(--pull never --label "$label" --read-only --network "$name" --cap-drop ALL
  --security-opt no-new-privileges:true --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m
  --pids-limit 80 --no-healthcheck --entrypoint python3)
peer=$(docker container create "${common[@]}" --user 21003:21003 "$image" -B -u "$entry" peer)
[[ $peer =~ ^[a-f0-9]{64}$ ]] || blocked "missing peer ID"
docker container start "$peer" >/dev/null
peer_ip=$(docker container inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$peer")
[[ $peer_ip =~ ^[0-9.]+$ ]] || blocked "missing peer address"

probe=$(docker container create "${common[@]}" --user 0:0 --hostname "$name" --cap-add NET_ADMIN \
  "$image" -B -u "$entry" probe "$host_ns" "$name" "$peer_ip")
[[ $probe =~ ^[a-f0-9]{64}$ ]] || blocked "missing probe ID"
for id in "$probe" "$peer"; do
  test_mode=$(docker container inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{if or (index .HostConfig "Binds") (index .HostConfig "Mounts") (index .HostConfig "VolumesFrom") (index .Config "Volumes")}}1{{else}}0{{end}}' "$id")
  [[ $test_mode == "$name false true 0" ]] || blocked "unexpected container settings"
done
docker container start "$probe" >/dev/null
for uid in 21001 21002 21003; do
  docker container exec -d --user "$uid:$uid" "$probe" python3 -B -u "$entry" client "$peer_ip"
done
result=$(timeout 100 docker container wait "$probe") || result=124
docker container logs "$probe"
if [[ $result != 0 ]]; then
  docker container logs "$peer" >&2
  echo "FAILED: isolated nftables probe exited $result" >&2
  exit 1
fi
