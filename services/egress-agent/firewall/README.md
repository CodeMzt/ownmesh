# Per-UID egress OUTPUT policy

Generate the rules from the **adopted egress configuration** with the exact
listener ports and service UIDs. The committed examples are fixtures with a
synthetic address. Both processes need distinct dedicated numeric UIDs in
the network namespace where the rules are enforced.

## Generate and check

For a single host, no DNS access is needed by the controller when its
control origin is a loopback IP. The example below checks an nftables
transaction without installing it. Use a disposable network namespace
with its own netfilter state and `CAP_NET_ADMIN`.

```sh
set -eu
egress-ctl --config "$CTL_CONFIG" --print-firewall-plan nft > plan.nft
nft -c -f plan.nft
```

For split deployment, authorize only the adopted control node. Supply one
literal per address family and repeat `--dns-resolver` for each resolver
actually used by the controller. A resolver grants TCP and UDP port 53 on
that IP alone. Re-render whenever an endpoint or address changes.

```sh
egress-ctl --config "$CTL_CONFIG" --print-firewall-plan nft \
  --control-overlay-ip "$CONTROL_IPV4" --control-overlay-ip "$CONTROL_IPV6" \
  --dns-resolver "$RESOLVER_IP:53" > plan.nft
```

Omit the second control address for IPv4-only nodes. Use the form
`[IPv6]:53` for an IPv6 resolver. The generator validates syntax, prefix
membership and family uniqueness. The operator still needs to verify the
pinned addresses against the adopted control node. No DNS lookup during
generation can expand the destination list.

## Enforcement and scope

- The native nft transaction replaces only `table inet ownmesh_egress`.
  It requires inet-family tables, connection tracking, `meta skuid` and
  IPv4/IPv6 FIB route-type expressions. See the
  [nft reference](https://netfilter.org/projects/nftables/manpage.html).
  Load a checked plan in the **isolated target namespace** with
  `nft -f plan.nft` before starting either service. Inspect
  `nft list table inet ownmesh_egress` and verify the hook and counters.
  An unprivileged service must never receive `CAP_NET_ADMIN`. Set up the
  [startup verifier](../../../deploy/systemd/README.md). Its one-shot host
  process inspects the table on every service start. Test fixtures under
  `internal/firewall/testdata` contain numeric listings captured from
  nftables 1.0.6 for single-host, split and single-blocked-port policies.
- Only tracked **established reply-direction** packets with a matching
  listener source are exempt from new-destination restrictions. HY2 replies
  use its UDP listener, SOCKS replies require the adopted IPv4 and
  configured TCP or UDP relay source ports and an overlay peer. Stats
  require both ends on `127.0.0.1` and the stats TCP source ports. Metrics
  replies require the adopted bind address, overlay peer and metrics port.
  There is no blanket established or related exception.
- For other proxy traffic the rules reject the loopback interface,
  non-unicast routes including the host's own public addresses, non-public
  IPv4/IPv6 ranges, and configured blocked TCP and UDP ports. Only remaining
  TCP or UDP destinations are accepted. The proxy's public resolver is
  subject to the same policy as all other proxy connections.
- The controller can initiate connections only to its explicitly supplied
  DNS resolvers, the two IPv4 loopback stats endpoints, and the selected
  control origin. Single-host control uses loopback TCP 8002. Split control
  uses only the specified remote overlay IPs on TCP 443.
- This is an OUTPUT policy. Keep separate ingress restrictions for the
  overlay listeners and public ports. Check live kernel enforcement and
  listener ownership before enabling traffic. A successful render or a
  syntax check alone cannot establish either condition.

## Verification in the isolated namespace

Before accepting the plan, check successful HY2, authenticated SOCKS TCP
and UDP, stats polling, and metrics responses. Verify that new TCP and UDP
destinations on loopback, another local address, private networks, overlay,
link-local metadata, multicast and configured blocked ports fail. Confirm
that an unrelated overlay address on TCP 443 fails for the split controller,
and DNS fails on unlisted IPs. Compare rule counters before and after. Do
not relax a deny for TEST-NET fixtures, which are intentionally blocked.

## Legacy fixtures for comparison

The current startup verifier requires the native nftables table. An
iptables-only deployment cannot start either egress service.

The `iptables` mode emits a separate script requiring both `iptables`
and `ip6tables` with owner, conntrack direction, addrtype and multiport
support. See the [extension reference](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html).
The legacy changes are sequential. Keep both services stopped while applying
or validating them. Each permit returns to the existing host OUTPUT chain
so other restrictions still apply. Prefer the atomic native nft transaction.

Regenerate the committed references from `services/egress-agent` with
Go 1.24.5 or newer and run the comparison tests.

```sh
go run ./cmd/egress-ctl --config deploy/egress-ctl.example.toml \
  --print-firewall-plan nft --dns-resolver 1.1.1.1:53 > firewall/nftables-single-host.conf
go run ./cmd/egress-ctl --config deploy/egress-ctl.example.toml \
  --print-firewall-plan iptables --dns-resolver 1.1.1.1:53 > firewall/iptables-single-host.sh
go test ./internal/firewall -count=1
```
