#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Host launcher only. No firewall, network namespace, or routing commands run here.
set -euo pipefail

blocked() { echo "BLOCKED: $*" >&2; exit 2; }
is_ula_v6() {
  local value=${1%%/*}
  [[ $value == *:* && $value =~ ^[fF][cCdD][0-9a-fA-F:]*$ ]]
}
[[ $# == 1 || ($# == 2 && ${2:-} == ipv6) ]] || blocked "usage: $0 LOCAL_IMAGE [ipv6]"
[[ ${1:-} =~ ^[A-Za-z0-9][A-Za-z0-9_.:/@-]*$ ]] || blocked "usage: $0 LOCAL_IMAGE [ipv6]"
[[ $(uname -s) == Linux ]] || blocked "requires a Linux host"
for tool in docker readlink timeout; do
  command -v "$tool" >/dev/null || blocked "$tool is required"
done
mode=ipv4
if [[ $# == 2 ]]; then mode=ipv6; fi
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
probe_started=0
probe_logs_shown=0
cleanup() {
  local status=$?
  trap - EXIT
  if [[ $probe_started == 1 && $probe_logs_shown == 0 && $probe =~ ^[a-f0-9]{64}$ ]]; then
    docker container logs "$probe" || true
  fi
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

if [[ $mode == ipv6 ]]; then
  if ! network=$(docker network create --driver bridge --internal --ipv6 --label "$label" "$name"); then
    network=
    blocked "Docker IPv6 temporary internal bridge unavailable"
  fi
else
  network=$(docker network create --driver bridge --internal --label "$label" "$name")
fi
[[ $network =~ ^[a-f0-9]{64}$ ]] || blocked "missing network ID"
if [[ $mode == ipv6 ]]; then
  [[ $(docker network inspect --format '{{.Driver}} {{.Internal}} {{.Scope}} {{.EnableIPv6}}' "$network") == "bridge true local true" ]] ||
    blocked "unexpected IPv6 network isolation"
  if ! ipam=$(docker network inspect --format '{{range .IPAM.Config}}{{with index . "Subnet"}}{{.}} {{end}}{{with index . "Gateway"}}{{.}} {{end}}{{end}}' "$network"); then
    blocked "cannot inspect Docker IPv6 network address configuration"
  fi
  ipv6_seen=0
  for token in $ipam; do
    if [[ $token == *:* ]]; then
      is_ula_v6 "$token" || blocked "Docker IPv6 network is not a private ULA"
      ipv6_seen=1
    fi
  done
  [[ $ipv6_seen == 1 ]] || blocked "Docker IPv6 network has no private ULA"
else
  [[ $(docker network inspect --format '{{.Driver}} {{.Internal}} {{.Scope}}' "$network") == "bridge true local" ]] ||
    blocked "unexpected network isolation"
fi
peer_cmd=(peer)
if [[ $mode == ipv6 ]]; then peer_cmd+=(ipv6); fi
common=(--pull never --label "$label" --read-only --network "$name" --cap-drop ALL
  --security-opt no-new-privileges:true --tmpfs /tmp:rw,nosuid,nodev,noexec,mode=1777,size=16m
  --pids-limit 80 --no-healthcheck --entrypoint python3)
peer=$(docker container create "${common[@]}" --user 21003:21003 "$image" -B -u "$entry" "${peer_cmd[@]}")
[[ $peer =~ ^[a-f0-9]{64}$ ]] || blocked "missing peer ID"
docker container start "$peer" >/dev/null
if [[ $mode == ipv6 ]]; then
  if ! peer_ip=$(docker container inspect --format '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "$peer"); then
    blocked "missing peer IPv6 address"
  fi
  is_ula_v6 "$peer_ip" || blocked "missing or non-ULA peer IPv6 address"
else
  peer_ip=$(docker container inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$peer")
  [[ $peer_ip =~ ^[0-9.]+$ ]] || blocked "missing peer address"
fi

probe=$(docker container create "${common[@]}" --user 0:0 --hostname "$name" --cap-add NET_ADMIN \
  "$image" -B -u "$entry" probe "$host_ns" "$name" "$peer_ip")
[[ $probe =~ ^[a-f0-9]{64}$ ]] || blocked "missing probe ID"
for id in "$probe" "$peer"; do
  test_mode=$(docker container inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{if or (index .HostConfig "Binds") (index .HostConfig "Mounts") (index .HostConfig "VolumesFrom") (index .Config "Volumes")}}1{{else}}0{{end}} {{if index .HostConfig "PortBindings"}}1{{else}}0{{end}} {{if index .HostConfig "PublishAllPorts"}}1{{else}}0{{end}}' "$id")
  [[ $test_mode == "$name false true 0 0 0" ]] || blocked "unexpected container settings"
done
docker container start "$probe" >/dev/null
probe_started=1
for uid in 21001 21002 21003; do
  docker container exec -d --user "$uid:$uid" "$probe" python3 -B -u "$entry" client "$peer_ip"
done
result=$(timeout 100 docker container wait "$probe") || result=124
if docker container logs "$probe"; then probe_logs_shown=1; fi
if [[ $result != 0 ]]; then
  docker container logs "$peer" >&2
  echo "FAILED: isolated nftables probe exited $result" >&2
  exit 1
fi
