#!/usr/bin/env bash
# OwnMesh Linux host preparation helper (idempotent, no downloads, no secrets).
# Review before running as root. Creates the host groups (ownmesh-http, ownmesh-egress),
# bind-backed volume directories and runtime directories with the exact production ownership/modes.
# Secrets and key material are created separately by `meshctl bootstrap --apply`.
# Never run automatically from CI; Docker Compose is not touched.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "host-prep.sh: must run as root on the Linux control/egress host" >&2
  exit 1
fi

MESH_STATE_ROOT="${MESH_STATE_ROOT:-/srv/ownmesh}"
MESH_HTTP_GID="${MESH_HTTP_GID:-21001}"
MESH_EGRESS_GID="${MESH_EGRESS_GID:-21002}"
RUN_ROOT="${MESH_RUNTIME_ROOT:-/run/ownmesh}"

ensure_group() {
  local name="$1" gid="$2"
  if getent group "${name}" >/dev/null 2>&1; then
    local existing
    existing="$(getent group "${name}" | cut -d: -f3)"
    if [ "${existing}" != "${gid}" ]; then
      echo "host-prep.sh: group ${name} exists with gid ${existing}, expected ${gid}; resolve manually" >&2
      exit 1
    fi
  else
    groupadd --system --gid "${gid}" "${name}"
  fi
}

ensure_group ownmesh-http "${MESH_HTTP_GID}"
ensure_group ownmesh-egress "${MESH_EGRESS_GID}"

install -d -m 0755 -o root -g root "${MESH_STATE_ROOT}"
install -d -m 0755 -o root -g root "${MESH_STATE_ROOT}/config" "${MESH_STATE_ROOT}/volumes"

# Bind-backed named volume directories (see deploy/compose/*.yml driver_opts).
install -d -m 0700 -o 10001 -g 10001 "${MESH_STATE_ROOT}/volumes/control-data" "${MESH_STATE_ROOT}/volumes/auth-secrets"
install -d -m 0700 -o 20002 -g 20002 "${MESH_STATE_ROOT}/volumes/headscale-data"
install -d -m 0700 -o 20001 -g 20001 "${MESH_STATE_ROOT}/volumes/caddy-data" "${MESH_STATE_ROOT}/volumes/caddy-config"
install -d -m 0700 -o 10003 -g 10003 "${MESH_STATE_ROOT}/volumes/egress-state"
install -d -m 0700 -o 20003 -g 20003 "${MESH_STATE_ROOT}/volumes/overlay-state"

# Egress TLS directory ownership matrix (egress-ctl sole writer; hy2/ group-readable by proxy).
install -d -m 0750 -o 10003 -g "${MESH_EGRESS_GID}" "${MESH_STATE_ROOT}/egress-tls"
install -d -m 0750 -o 10003 -g "${MESH_EGRESS_GID}" "${MESH_STATE_ROOT}/egress-tls/hy2"
install -d -m 0700 -o 10003 -g 10003 "${MESH_STATE_ROOT}/egress-tls/metrics"

# Runtime directories (/run is tmpfs; ownmesh-runtime.conf recreates them on boot).
install -d -m 0755 -o root -g root "${RUN_ROOT}"
install -d -m 0750 -o 10001 -g "${MESH_HTTP_GID}" "${RUN_ROOT}/control"
install -d -m 0750 -o 10003 -g "${MESH_EGRESS_GID}" "${RUN_ROOT}/egress"
# G4-01 runtime paths: /run/ownmesh/control, /run/ownmesh/egress, /run/ownmesh/egress/proxy (default RUN_ROOT=/run/ownmesh).
# egress-proxy (UID 10002) owns this writable subdirectory and creates control.sock 0660 inside it;
# egress-ctl (UID 10003) traverses it through the ownmesh-egress supplementary group.
install -d -m 0750 -o 10002 -g "${MESH_EGRESS_GID}" "${RUN_ROOT}/egress/proxy"

echo "host-prep.sh: groups and directories ready under ${MESH_STATE_ROOT} and ${RUN_ROOT}"
echo "next: meshctl bootstrap --apply --config ${MESH_STATE_ROOT}/config/deployment.toml"
