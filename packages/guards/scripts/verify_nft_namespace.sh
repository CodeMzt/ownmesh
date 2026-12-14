#!/usr/bin/env bash
# OwnMesh guards - privileged Linux namespace/kernel verification skeleton (15-guards.md 7).
#
# STATUS: NOT EXECUTED in the development environment (no Linux host / root / nftables
# kernel in the guards workspace). This script is an unverified skeleton for the
# self-hosted nightly Linux runner. Do not treat it, or any unit test, as kernel evidence
# until it has been run and recorded on that runner.
#
# It requires root, nft (>= a pinned version verified for `ct direction reply` and
# concatenated timeout sets), conntrack-tools, iproute2, python3, and the guards package.
# It creates a throw-away network namespace and removes it on exit; it never touches the
# host's real firewall.
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "BLOCKED: must run as root in a disposable VM/network namespace" >&2
  exit 2
fi
command -v nft >/dev/null || { echo "BLOCKED: nft not installed" >&2; exit 2; }
command -v conntrack >/dev/null || { echo "BLOCKED: conntrack-tools not installed" >&2; exit 2; }
command -v ip >/dev/null || { echo "BLOCKED: iproute2 not installed" >&2; exit 2; }

POLICY=${POLICY:-/etc/ownmesh/guard-policy.json}
WORK=$(mktemp -d)
NS="ownmesh-guard-test-$$"
cleanup() {
  ip netns delete "$NS" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

python3 -m ownmesh_guards plan "$POLICY" --out "$WORK/plan.json" --rules-out "$WORK/baseline.nft" --state-dir "$WORK/state" >/dev/null
nft --check --file "$WORK/baseline.nft"
echo "[1/6] plan rendered and nft --check accepted the baseline ruleset"
ip netns add "$NS"
ip netns exec "$NS" nft -f "$WORK/baseline.nft"
echo "[2/6] baseline loaded atomically inside isolated netns $NS"

# Example probes (the runner must replace the interface/UID/endpoint with a valid fixture
# and assert real connect(2) results):
#   - configured UID direct connect to a non-allowed public address => blocked (timeout/EPERM)
#   - configured UID connect to 127.0.0.1 fixture server => allowed (loopback)
#   - configured UID connect through the configured overlay interface => allowed
#   - unconfigured UID connect to the same public address => unaffected
#   - configured UID connect to the rescue endpoint without a grant => blocked
#   - response packets of an inbound connection to the configured UID traverse output in
#     conntrack `ct direction reply` and are accepted, while new outbound established-like
#     flows are still dropped unless on an allowed interface
echo "[3/6] TODO runner assertions: blocked direct connect, loopback/interface allow, UID isolation, rescue denied by default"
echo "      This skeleton intentionally does not fake pass these assertions."

# Recovery window (requires a grant signed offline for this policy and TEST rescue endpoint):
#   python3 -m ownmesh_guards sign "$POLICY" /path/to/offline.key "$WORK/grant.json" ...
#   python3 -m ownmesh_guards recover "$WORK/grant.json" "$POLICY" --state-dir "$WORK/state" --apply &
# Then on the runner:
#   - verify /etc/nftables or `nft list table inet ownmesh_guard` shows recovery_allow with a kernel timeout <= 300s and ct mark set
#   - open a TCP connection from the configured UID to the rescue fixture during the window
#   - keep it open past expires_at and assert the supervisor removes the allow, drops the
#     marked flow and deletes the marked conntrack entry; assert new flows are blocked
#   - verify UDP residual is bounded/documented (no instant UDP close claim)
#   - restart the supervisor mid-window and assert the kernel set timeout fails closed
echo "[4/6] TODO runner: signed grant window, connection kept past expiry, ct mark drop + conntrack delete, UDP residual bound"
echo "[5/6] TODO runner: atomic rollback (bad ruleset keeps previous table) and no reboot persistence without the systemd unit"
echo "[6/6] BLOCKED until executed and recorded on the privileged self-hosted Linux runner"
exit 1
