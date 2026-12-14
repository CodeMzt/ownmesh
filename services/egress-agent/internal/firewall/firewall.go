// Package firewall generates the per-UID egress firewall plan for the two
// egress processes (nftables inet family and iptables/ip6tables scripts).
//
// Matrix (docs/design/10 §4.5, G3-04):
//   - egress-proxy (UID 10002): outbound public Internet only. All loopback,
//     RFC1918 private, link-local, CGNAT/overlay, multicast, metadata, host-
//     local and reserved destinations and the blocked SMTP ports are denied
//     BEFORE any accept. There is no loopback exception: the proxy reaches
//     egress-ctl only over Unix sockets, and stats/auth callbacks flow in the
//     other direction (egress-ctl polls 127.0.0.1 stats ports).
//   - egress-ctl (UID 10003): outbound allowlist only: configured DNS resolver
//     port 53 (UDP/TCP), provider-local proxy stats APIs on 127.0.0.1
//     (default 21090/tcp and 21091/tcp), single-host control loopback
//     127.0.0.1/[::1]:8002 OR split overlay control TCP 443 inside the adopted
//     overlay prefixes. Everything else is dropped.
//
// The generator only renders rules; installation and kernel enforcement are
// verified later on a real Linux host in M0.5 (no kernel/firewall execution was
// possible in the development environment).
package firewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
)

// Plan is the fully validated input of a firewall rendering.
type Plan struct {
	ProxyUID     int
	CtlUID       int
	BlockedPorts []int

	// ControlMode is "single-host" (loopback control) or "split" (overlay 443).
	ControlMode string
	// LoopbackControlPort is the single-host egress-auth control port (8002).
	LoopbackControlPort int
	// OverlayPrefixes are the CIDRs allowed for split overlay control TCP 443.
	OverlayPrefixes []netip.Prefix
	// DNSResolvers are unicast ip:port endpoints (port 53) reachable by ctl.
	DNSResolvers []string
	// StatsLoopbackPorts are 127.0.0.1 TCP ports of the proxy stats APIs.
	StatsLoopbackPorts []int

	// Informational context rendered into comments.
	OverlayIPv4   string
	MetricsPort   int
	HY2PublicPort int
	SOCKSPort     int
	RelayPortMin  int
	RelayPortMax  int
}

// BuildPlan derives a Plan from egress-ctl configuration plus optional DNS
// resolver overrides.
func BuildPlan(c *config.CtlConfig, dnsResolvers []string) (*Plan, error) {
	if c == nil {
		return nil, errors.New("firewall: nil ctl config")
	}
	p := &Plan{
		ProxyUID:            c.Identity.ProxyUID,
		CtlUID:              c.Identity.CtlUID,
		BlockedPorts:        append([]int(nil), c.Egress.BlockedPorts...),
		ControlMode:         c.Egress.Profile,
		LoopbackControlPort: 8002,
		DNSResolvers:        append([]string(nil), dnsResolvers...),
		OverlayIPv4:         c.Egress.OverlayIPv4,
		MetricsPort:         c.Egress.MetricsPort,
		HY2PublicPort:       c.Egress.HY2PublicPort,
		SOCKSPort:           c.Egress.SOCKSPort,
		RelayPortMin:        c.Egress.RelayPortMin,
		RelayPortMax:        c.Egress.RelayPortMax,
	}
	prefixes, err := c.Prefixes()
	if err != nil {
		return nil, fmt.Errorf("firewall: overlay prefixes: %w", err)
	}
	p.OverlayPrefixes = prefixes
	// Single-host loopback control port comes from control.base_url.
	if u, perr := url.Parse(c.Control.BaseURL); perr == nil && u.Scheme == "http" {
		if port, aerr := strconv.Atoi(u.Port()); aerr == nil {
			p.LoopbackControlPort = port
		}
	}
	// Stats loopback ports come from the polling URLs.
	for _, raw := range []string{c.Stats.HY2PollURL, c.Stats.GOSTPollURL} {
		u, uerr := url.Parse(raw)
		if uerr != nil {
			return nil, fmt.Errorf("firewall: stats url %q: %v", raw, uerr)
		}
		port, aerr := strconv.Atoi(u.Port())
		if aerr != nil {
			return nil, fmt.Errorf("firewall: stats url %q: invalid port", raw)
		}
		p.StatsLoopbackPorts = append(p.StatsLoopbackPorts, port)
	}
	if len(p.DNSResolvers) == 0 {
		// Default: allow only the control-plane base URL host for split
		// deployments; operators pass --dns-resolver explicitly otherwise.
		if u, uerr := url.Parse(c.Control.BaseURL); uerr == nil && u.Scheme == "https" {
			return nil, errors.New("firewall: split deployments require at least one --dns-resolver ip:53 for egress-ctl")
		}
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Validate checks all plan invariants.
func (p *Plan) Validate() error {
	if p == nil {
		return errors.New("firewall: nil plan")
	}
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if p.ProxyUID <= 0 || p.CtlUID <= 0 || p.ProxyUID == p.CtlUID {
		add("proxy_uid and ctl_uid must be distinct positive UIDs")
	}
	if len(p.BlockedPorts) == 0 {
		add("blocked_ports must not be empty")
	}
	for _, port := range p.BlockedPorts {
		if port < 1 || port > 65535 {
			add("blocked port %d out of range", port)
		}
	}
	switch p.ControlMode {
	case "single-host":
		if p.LoopbackControlPort < 1 || p.LoopbackControlPort > 65535 {
			add("single-host control port out of range")
		}
	case "split":
		if len(p.OverlayPrefixes) == 0 {
			add("split mode requires overlay prefixes")
		}
	default:
		add("unknown control mode %q", p.ControlMode)
	}
	if len(p.StatsLoopbackPorts) != 2 {
		add("exactly two stats loopback ports are required (hy2, gost)")
	}
	for _, port := range p.StatsLoopbackPorts {
		if port < 1 || port > 65535 {
			add("stats loopback port %d out of range", port)
		}
	}
	if p.StatsLoopbackPorts[0] == p.StatsLoopbackPorts[1] && len(p.StatsLoopbackPorts) == 2 {
		add("stats loopback ports must differ")
	}
	for _, raw := range p.DNSResolvers {
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			add("invalid DNS resolver %q: %v", raw, err)
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			add("DNS resolver %q must be a unicast IP literal", raw)
		}
		if port != "53" {
			add("DNS resolver %q must use port 53", raw)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("firewall: invalid plan: %w", errors.Join(errs...))
	}
	return nil
}

// StrictProxyV4 lists non-public IPv4 destination ranges denied for egress-proxy.
func StrictProxyV4() []string { return append([]string(nil), config.NonPublicV4...) }

// StrictProxyV6 lists non-public IPv6 destination ranges denied for egress-proxy.
func StrictProxyV6() []string { return append([]string(nil), config.NonPublicV6...) }

func dedupSortedPorts(ports []int) []string {
	seen := map[int]bool{}
	var out []int
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	res := make([]string, len(out))
	for i, p := range out {
		res[i] = strconv.Itoa(p)
	}
	return res
}

func splitResolvers(resolvers []string) (v4, v6 []string) {
	seen := map[string]bool{}
	for _, raw := range resolvers {
		host, _, err := net.SplitHostPort(raw)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		if v4ip := ip.To4(); v4ip != nil {
			s := v4ip.String()
			if !seen[s] {
				seen[s] = true
				v4 = append(v4, s)
			}
		} else {
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				v6 = append(v6, s)
			}
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

func splitPrefixes(prefixes []netip.Prefix) (v4, v6 []string) {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

func setLiteral(items []string) string { return "{ " + strings.Join(items, ", ") + " }" }

// RenderNFT renders a complete nftables script for the plan.
func RenderNFT(p *Plan) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("#!/usr/sbin/nft -f")
	line("# OwnMesh egress per-UID output firewall plan (nftables, inet family).")
	line("# Generated by `egress-ctl --print-firewall-plan nft`; do not edit by hand.")
	line("# Identity matrix: egress-proxy UID %d, egress-ctl UID %d.", p.ProxyUID, p.CtlUID)
	line("# Deployment context: control mode %s, overlay IPv4 %s, metrics :%d/tcp, HY2 :%d/udp, SOCKS :%d/tcp, relay :%d-%d/udp.",
		p.ControlMode, p.OverlayIPv4, p.MetricsPort, p.HY2PublicPort, p.SOCKSPort, p.RelayPortMin, p.RelayPortMax)
	line("# NOTE: rules are rendered only here; real kernel enforcement is verified in M0.5 on Linux.")
	line("")
	line("# Idempotent reload: delete a previous table of the same name if present.")
	line("table inet ownmesh_egress")
	line("delete table inet ownmesh_egress")
	line("")
	line("table inet ownmesh_egress {")
	line("    chain output {")
	line("        type filter hook output priority 0; policy accept;")
	line("        meta skuid %d jump egress_proxy_out", p.ProxyUID)
	if p.ControlMode == "split" {
		line("        meta skuid %d jump egress_ctl_out", p.CtlUID)
	} else {
		line("        meta skuid %d jump egress_ctl_out", p.CtlUID)
	}
	line("    }")
	line("")
	line("    # egress-proxy (UID %d): deny non-public destinations and blocked ports, then allow public Internet only.", p.ProxyUID)
	line("    chain egress_proxy_out {")
	line("        # 1) deny loopback, RFC1918, link-local, CGNAT/overlay, metadata, multicast, reserved IPv4")
	line("        ip daddr %s drop", setLiteral(StrictProxyV4()))
	line("        # 2) deny IPv6 loopback, IPv4-mapped, NAT64, ULA/overlay, link-local, multicast, documentation")
	line("        ip6 daddr %s drop", setLiteral(StrictProxyV6()))
	line("        # 3) deny blocked SMTP ports on TCP and UDP for any address family")
	line("        tcp dport %s drop", setLiteral(dedupSortedPorts(p.BlockedPorts)))
	line("        udp dport %s drop", setLiteral(dedupSortedPorts(p.BlockedPorts)))
	line("        # 4) remaining destinations are public Internet: allow")
	line("        accept")
	line("    }")
	line("")
	line("    # egress-ctl (UID %d): narrow outbound allowlist, default drop.", p.CtlUID)
	line("    chain egress_ctl_out {")
	resV4, resV6 := splitResolvers(p.DNSResolvers)
	line("        # 1) configured DNS resolver(s), UDP/TCP 53 only")
	for _, ip := range resV4 {
		line("        ip daddr %s udp dport 53 accept", ip)
		line("        ip daddr %s tcp dport 53 accept", ip)
	}
	for _, ip := range resV6 {
		line("        ip6 daddr %s udp dport 53 accept", ip)
		line("        ip6 daddr %s tcp dport 53 accept", ip)
	}
	line("        # 2) provider-local proxy stats APIs (HY2 trafficStats, GOST metrics) on 127.0.0.1")
	line("        ip daddr 127.0.0.1 tcp dport %s accept", setLiteral(dedupSortedPorts(p.StatsLoopbackPorts)))
	if p.ControlMode == "single-host" {
		line("        # 3) single-host control-plane egress-service listener on loopback")
		line("        ip daddr 127.0.0.1 tcp dport %d accept", p.LoopbackControlPort)
		line("        ip6 daddr ::1 tcp dport %d accept", p.LoopbackControlPort)
	} else {
		prefV4, prefV6 := splitPrefixes(p.OverlayPrefixes)
		line("        # 3) split overlay control origin (internal.<domain>) TCP 443 inside the adopted overlay prefixes")
		if len(prefV4) > 0 {
			line("        ip daddr %s tcp dport 443 accept", setLiteral(prefV4))
		}
		if len(prefV6) > 0 {
			line("        ip6 daddr %s tcp dport 443 accept", setLiteral(prefV6))
		}
	}
	line("        # 4) default deny for every other destination (other loopback ports, private, public, metadata)")
	line("        drop")
	line("    }")
	line("}")
	return b.String(), nil
}

// RenderIPTables renders an iptables/ip6tables shell script for the plan.
func RenderIPTables(p *Plan) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	line("#!/bin/sh")
	line("# OwnMesh egress per-UID output firewall plan (iptables + ip6tables).")
	line("# Generated by `egress-ctl --print-firewall-plan iptables`; do not edit by hand.")
	line("# Identity matrix: egress-proxy UID %d, egress-ctl UID %d.", p.ProxyUID, p.CtlUID)
	line("# NOTE: rules are rendered only here; real kernel enforcement is verified in M0.5 on Linux.")
	line("set -eu")
	line("")
	line("iptables -w -N OWNMESH-PROXY-OUT 2>/dev/null || true")
	line("iptables -w -F OWNMESH-PROXY-OUT")
	line("iptables -w -N OWNMESH-CTL-OUT 2>/dev/null || true")
	line("iptables -w -F OWNMESH-CTL-OUT")
	line("ip6tables -w -N OWNMESH-PROXY-OUT 2>/dev/null || true")
	line("ip6tables -w -F OWNMESH-PROXY-OUT")
	line("ip6tables -w -N OWNMESH-CTL-OUT 2>/dev/null || true")
	line("ip6tables -w -F OWNMESH-CTL-OUT")
	line("")
	line("# --- egress-proxy IPv4 (UID %d): deny non-public, deny blocked ports, allow public ---", p.ProxyUID)
	line("iptables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -d %s -j DROP", p.ProxyUID, setLiteral(StrictProxyV4()))
	line("iptables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -p tcp -m multiport --dports %s -j DROP", p.ProxyUID, strings.Join(dedupSortedPorts(p.BlockedPorts), ","))
	line("iptables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -p udp -m multiport --dports %s -j DROP", p.ProxyUID, strings.Join(dedupSortedPorts(p.BlockedPorts), ","))
	line("iptables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -j ACCEPT", p.ProxyUID)
	line("")
	line("# --- egress-proxy IPv6 (UID %d) ---", p.ProxyUID)
	line("ip6tables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -d %s -j DROP", p.ProxyUID, setLiteral(StrictProxyV6()))
	line("ip6tables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -p tcp -m multiport --dports %s -j DROP", p.ProxyUID, strings.Join(dedupSortedPorts(p.BlockedPorts), ","))
	line("ip6tables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -p udp -m multiport --dports %s -j DROP", p.ProxyUID, strings.Join(dedupSortedPorts(p.BlockedPorts), ","))
	line("ip6tables -w -A OWNMESH-PROXY-OUT -m owner --uid-owner %d -j ACCEPT", p.ProxyUID)
	line("")
	line("# --- egress-ctl IPv4 (UID %d): allowlist then default drop ---", p.CtlUID)
	resV4, resV6 := splitResolvers(p.DNSResolvers)
	for _, ip := range resV4 {
		line("iptables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d %s -p udp --dport 53 -j ACCEPT", p.CtlUID, ip)
		line("iptables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d %s -p tcp --dport 53 -j ACCEPT", p.CtlUID, ip)
	}
	line("iptables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d 127.0.0.1 -p tcp -m multiport --dports %s -j ACCEPT", p.CtlUID, strings.Join(dedupSortedPorts(p.StatsLoopbackPorts), ","))
	if p.ControlMode == "single-host" {
		line("iptables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d 127.0.0.1 -p tcp --dport %d -j ACCEPT", p.CtlUID, p.LoopbackControlPort)
	} else {
		prefV4, _ := splitPrefixes(p.OverlayPrefixes)
		for _, cidr := range prefV4 {
			line("iptables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d %s -p tcp --dport 443 -j ACCEPT", p.CtlUID, cidr)
		}
	}
	line("iptables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -j DROP", p.CtlUID)
	line("")
	line("# --- egress-ctl IPv6 (UID %d) ---", p.CtlUID)
	for _, ip := range resV6 {
		line("ip6tables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d %s -p udp --dport 53 -j ACCEPT", p.CtlUID, ip)
		line("ip6tables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d %s -p tcp --dport 53 -j ACCEPT", p.CtlUID, ip)
	}
	if p.ControlMode == "single-host" {
		line("ip6tables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d ::1 -p tcp --dport %d -j ACCEPT", p.CtlUID, p.LoopbackControlPort)
	} else {
		_, prefV6 := splitPrefixes(p.OverlayPrefixes)
		for _, cidr := range prefV6 {
			line("ip6tables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -d %s -p tcp --dport 443 -j ACCEPT", p.CtlUID, cidr)
		}
	}
	line("ip6tables -w -A OWNMESH-CTL-OUT -m owner --uid-owner %d -j DROP", p.CtlUID)
	line("")
	line("# --- hook the per-UID chains into OUTPUT (remove first so re-runs do not duplicate) ---")
	line("iptables -w -D OUTPUT -m owner --uid-owner %d -j OWNMESH-PROXY-OUT 2>/dev/null || true", p.ProxyUID)
	line("iptables -w -D OUTPUT -m owner --uid-owner %d -j OWNMESH-CTL-OUT 2>/dev/null || true", p.CtlUID)
	line("ip6tables -w -D OUTPUT -m owner --uid-owner %d -j OWNMESH-PROXY-OUT 2>/dev/null || true", p.ProxyUID)
	line("ip6tables -w -D OUTPUT -m owner --uid-owner %d -j OWNMESH-CTL-OUT 2>/dev/null || true", p.CtlUID)
	line("iptables -w -I OUTPUT 1 -m owner --uid-owner %d -j OWNMESH-PROXY-OUT", p.ProxyUID)
	line("iptables -w -I OUTPUT 1 -m owner --uid-owner %d -j OWNMESH-CTL-OUT", p.CtlUID)
	line("ip6tables -w -I OUTPUT 1 -m owner --uid-owner %d -j OWNMESH-PROXY-OUT", p.ProxyUID)
	line("ip6tables -w -I OUTPUT 1 -m owner --uid-owner %d -j OWNMESH-CTL-OUT", p.CtlUID)
	return b.String(), nil
}
