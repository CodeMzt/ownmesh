# Egress firewall verifier on Linux

This socket verifies the current policy before either egress process reads
tokens, launches a child or binds a listener. The host retains control of
nftables. Both services run without `CAP_NET_ADMIN`. The verifier has no
client-supplied parameters, does no writes to the ruleset and makes no
outbound connections.

## Installation checklist

1. Use the Linux host network and user namespaces for the services and
   verifier. Reserve UIDs 10002 and 10003 and the `ownmesh-egress` group.
   Ensure the group's numeric GID matches the rendered configuration and
   Compose supplementary groups. Do not give ordinary accounts membership.
2. Install the reviewed, matching `egress-ctl` binary as
   `/usr/local/libexec/ownmesh/egress-ctl` and provide `/usr/sbin/nft`.
   Keep the binary, units, configuration files and their parent directories
   root-owned, with no group or other write permission. Symlinks in either
   configuration path are rejected. The non-secret TOML files under
   `/srv/ownmesh/config/egress` must also be readable by their service UIDs.
3. Render **after** adopting the node. Use the same binary, DNS endpoints and
   control addresses for both rendering and verification. The
   [policy guide](../../services/egress-agent/firewall/README.md) describes
   checking and installing the rules. Keep both services stopped during a
   policy change.

   **Persist the egress table safely across reboots.** On Ubuntu/Debian,
   `/etc/nftables.conf` commonly ships with `flush ruleset`. Never keep or
   add a global `flush ruleset` line on a host running Docker, fail2ban, or
   other nftables users: loading that file flushes every table, including
   Docker's and fail2ban's. Use a scoped include instead, with no global
   flush, for example:

   ```nft
   # /etc/nftables.conf — must NOT contain `flush ruleset`
   include "/srv/ownmesh/config/egress/firewall.nft"
   ```

   Replace `/srv/ownmesh` with the actual `<state_root>`. Keep the rendered
   `firewall.nft` reviewed, root-owned and unchanged; enable the
   distribution's `nftables.service` (for example `systemctl enable
   nftables`) and verify after a reboot with
   `nft -s list table inet ownmesh_egress`. Do not run `nft -f
   /etc/nftables.conf` while that file contains `flush ruleset`.
   **If the table is not persisted, egress is fail-closed after reboot:**
   `egress-ctl`/`egress-proxy` refuse to start because the firewall verifier
   cannot find the table, UDP 443 does not listen, and registration stays
   `degraded` (or remains down) until the table is restored. That is a safe
   failure, not a working egress state (R13 evidence).
4. Review both unit files. Install them under `/etc/systemd/system/` and
   adjust the command for any non-default paths or network arguments.
   For example, a split host with two adopted control addresses needs a
   drop-in for `ownmesh-firewall@.service` like the following. Replace
   the example addresses with the exact local deployment values.

   ```ini
   [Service]
   ExecStart=
   ExecStart=/usr/local/libexec/ownmesh/egress-ctl --config /srv/ownmesh/config/egress/egress-ctl.toml --attest-firewall /srv/ownmesh/config/egress/egress-proxy.toml --dns-resolver 1.1.1.1:53 --control-overlay-ip 100.64.0.2 --control-overlay-ip fd7a:115c:a1e0::2
   ```

   For adopted split egress renders, `meshctl config render` and
   `meshctl egress join` emit this rendered drop-in at
   `<state_root>/config/egress/ownmesh-firewall@.service.d/split.conf`
   for the operator to inspect and install manually; `meshctl` never
   modifies `/etc/systemd/system/`.

5. Reload systemd and enable `ownmesh-firewall.socket`. The unit uses
   `CollectMode=inactive-or-failed` so rejected verifier instances are
   collected instead of accumulating as failed units and marking the system
   degraded. Systemd accepts
   connections on `/run/ownmesh/firewall/check.sock` (root, group
   `ownmesh-egress`, mode 0660) and starts one short-lived verifier per
   connection. The Compose bind mount exposes this directory read-only.
   Check `meshctl doctor` result `NET003` before starting either process.
   An unadopted or absent node may report a skip. Only a successful result
   is evidence for an active deployment. Restart both processes after
   replacing the policy or configurations. Exercise the packet tests on
   the target system before opening access.

## Split egress host prerequisites

- On the egress host, `internal.<domain>` must resolve to the **control
  node's adopted overlay IP** (for example `100.64.0.1` or its
  `fd7a:115c:a1e0::` IPv6 address), never to the control node's underlay IP.
  Configure the resolver or `/etc/hosts` used by `egress-ctl` and pass the
  matching `--dns-resolver` and `--control-overlay-ip` values to the
  firewall verifier.
- A container's `/etc/hosts` is snapshotted when the container is created.
  After changing the host `/etc/hosts` or resolver mapping, recreate the
  affected containers (for example
  `docker compose ... up -d --force-recreate <service>`). Restarting the
  process alone can keep the old snapshot.
- `/etc/ownmesh` is reserved for **backup keys only** (`backup-signing-*`
  and `backup-encryption.key*`). Any operator file there (for example
  `admin-password`, configuration, tokens, or a scratch file) makes
  `meshctl bootstrap` reject the tree with `BOOT013`. Store operator files
  outside `/etc/ownmesh` (for example a root-owned 0600 file under `/root`)
  and keep rendered configuration under the state root, such as
  `/srv/ownmesh/config/egress`.

## What the check covers

The verifier reads `nft -s -n list table inet ownmesh_egress` and compares
the complete ordered numeric listing against the generated plan. Blank
lines, indentation and known numeric and anonymous-set representations are
normalized. Unknown formats fail closed. The reference test used nftables
1.0.6. A legacy iptables plan alone cannot satisfy this check.

A successful response binds the network and user namespaces, both exact
file hashes and both parsed configuration hashes. Each process verifies
the root peer, namespace and its own raw and effective hashes. Doctor
checks the peer, namespace and both raw file hashes. A missing socket,
wrong namespace, unknown reply, timeout or inconsistent policy prevents
startup. Inspect the verifier journal and the local table on failure.
Re-render and review changes before installing them.

This is a startup check. It does not continuously monitor the table,
other hooks, later rule changes, routing or traffic. The isolated network
test exercised real nftables and Unix peer credentials with a test socket
listener. The systemd units have been checked with `systemd-analyze verify`.
Real boot ordering and socket activation on a deployment host remain open.
