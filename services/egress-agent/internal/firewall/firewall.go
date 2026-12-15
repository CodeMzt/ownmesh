// Package firewall generates the per-UID egress firewall plan for the two
// egress processes (nftables inet family and iptables/ip6tables scripts).
//
// Matrix (docs/design/10 §4.5, G3-04):
//   - egress-proxy (UID 10002): outbound public Internet only. All loopback,
//     RFC1918 private, link-local, CGNAT/overlay, multicast, metadata, host-
//     local and reserved destinations and the blocked SMTP ports are denied
//     for original flows. Only tracked replies from listeners are exempt: the proxy reaches
//     egress-ctl only over Unix sockets, and stats/auth callbacks flow in the
//     other direction (egress-ctl polls 127.0.0.1 stats ports).
//   - egress-ctl (UID 10003): outbound allowlist only: configured DNS resolver
//     port 53 (UDP/TCP), provider-local proxy stats APIs on 127.0.0.1
//     (default 21090/tcp and 21091/tcp), single-host control loopback
//     127.0.0.1/[::1]:8002 OR split control TCP 443 on the explicitly
//     supplied adopted addresses. Everything else is dropped.
//
// A separate host-side check of the installed nftables table is required
// before either egress process can start. Generation never installs rules.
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
	// Prefixes validate addresses but never authorize a whole prefix for split control.
	OverlayPrefixes []netip.Prefix
	ControlIPs      []netip.Addr
	OverlayIPv6     string
	MetricsBind     string
	// DNSResolvers are unicast ip:port endpoints (port 53) reachable by ctl.
	DNSResolvers []string
	// StatsLoopbackPorts are 127.0.0.1 TCP ports of the proxy stats APIs.
	StatsLoopbackPorts []int

	// Adopted IP and exact listener ports used to scope conntrack replies.
	OverlayIPv4   string
	MetricsPort   int
	HY2PublicPort int
	SOCKSPort     int
	RelayPortMin  int
	RelayPortMax  int
}

// BuildPlan derives a Plan from egress-ctl configuration plus optional DNS
// resolver overrides.
func BuildPlan(c *config.CtlConfig, dnsResolvers []string, controlIPs ...string) (*Plan, error) {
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
		OverlayIPv6:         c.Egress.OverlayIPv6,
		MetricsBind:         c.Egress.MetricsBind,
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
	if p.MetricsBind == "" {
		p.MetricsBind = p.OverlayIPv4
	}
	for _, raw := range controlIPs {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("firewall: invalid control address: %w", err)
		}
		p.ControlIPs = append(p.ControlIPs, ip)
	}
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
	for _, port := range []int{p.MetricsPort, p.HY2PublicPort, p.SOCKSPort, p.RelayPortMin, p.RelayPortMax} {
		if port < 1 || port > 65535 {
			add("invalid listener port %d", port)
		}
	}
	if p.RelayPortMax < p.RelayPortMin || (p.RelayPortMin <= p.HY2PublicPort && p.HY2PublicPort <= p.RelayPortMax) {
		add("invalid or conflicting UDP relay range")
	}
	for _, raw := range []string{p.OverlayIPv4, p.MetricsBind} {
		ip, err := config.ValidateAdoptedOverlayIP(raw, p.OverlayPrefixes)
		if err != nil || ip.String() != raw {
			add("invalid adopted address %q", raw)
		}
	}
	if ip, _ := netip.ParseAddr(p.OverlayIPv4); !ip.Is4() {
		add("invalid overlay IPv4 address")
	}
	if p.MetricsBind != p.OverlayIPv4 && p.MetricsBind != p.OverlayIPv6 {
		add("metrics must bind an adopted overlay address")
	}
	switch p.ControlMode {
	case "single-host":
		if p.LoopbackControlPort != 8002 || len(p.ControlIPs) != 0 {
			add("single-host requires loopback control port 8002 and no --control-overlay-ip")
		}
	case "split":
		if len(p.DNSResolvers) == 0 || len(p.ControlIPs) == 0 {
			add("split mode requires --dns-resolver ip:53 and --control-overlay-ip")
		}
		seen := map[bool]bool{}
		for _, ip := range p.ControlIPs {
			if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" || !config.InPrefixes(ip, p.OverlayPrefixes) ||
				ip.String() == p.OverlayIPv4 || ip.String() == p.OverlayIPv6 || seen[ip.Is4()] {
				add("supply only the remote control node's adopted address per family")
			}
			seen[ip.Is4()] = true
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
	if len(p.StatsLoopbackPorts) == 2 && p.StatsLoopbackPorts[0] == p.StatsLoopbackPorts[1] {
		add("stats loopback ports must differ")
	}
	for _, raw := range p.DNSResolvers {
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			add("invalid DNS resolver %q: %v", raw, err)
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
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

// replyRule describes a reverse-direction flow from one configured listener.
// Never use a blanket established/related exception for either service UID.
type replyRule struct {
	src, proto  string
	first, last int
}

func (p *Plan) proxyReplies() []replyRule {
	rules := []replyRule{
		{"", "udp", p.HY2PublicPort, p.HY2PublicPort},
		{p.OverlayIPv4, "tcp", p.SOCKSPort, p.SOCKSPort},
		{p.OverlayIPv4, "udp", p.RelayPortMin, p.RelayPortMax},
	}
	for _, port := range p.StatsLoopbackPorts {
		rules = append(rules, replyRule{"127.0.0.1", "tcp", port, port})
	}
	return rules
}

func (p *Plan) ctlReplies() []replyRule {
	return []replyRule{{p.MetricsBind, "tcp", p.MetricsPort, p.MetricsPort}}
}

// Limit management and relay replies to configured overlay networks. The
// public UDP listener has no peer prefix restriction. Stats use loopback only.
func (p *Plan) peers(r replyRule) []string {
	switch r.src {
	case "":
		return []string{""}
	case "127.0.0.1":
		return []string{"127.0.0.1"}
	}
	var peers []string
	for _, prefix := range p.OverlayPrefixes {
		if prefix.Addr().Is4() == (family(r.src) == "ip") {
			peers = append(peers, prefix.String())
		}
	}
	return peers
}

func (r replyRule) ports(sep string) string {
	if r.first == r.last {
		return strconv.Itoa(r.first)
	}
	return fmt.Sprintf("%d%s%d", r.first, sep, r.last)
}

func family(ip string) string {
	if strings.Contains(ip, ":") {
		return "ip6"
	}
	return "ip"
}

func setLiteral(items []string) string {
	// nft lists a one-element anonymous set as a scalar.
	if len(items) == 1 {
		return items[0]
	}
	return "{ " + strings.Join(items, ", ") + " }"
}

// RenderNFT emits one atomic inet transaction. Only the OwnMesh table is replaced.
func RenderNFT(p *Plan) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	replies := func(rules []replyRule) {
		for _, rule := range rules {
			for _, peer := range p.peers(rule) {
				match := ""
				if rule.src != "" {
					match = fmt.Sprintf("%s saddr %s %s daddr %s ", family(rule.src), rule.src, family(peer), peer)
				}
				line("        ct state established ct direction reply %s%s sport %s accept", match, rule.proto, rule.ports("-"))
			}
		}
	}
	line("#!/usr/sbin/nft -f")
	line("# OwnMesh egress per-UID OUTPUT policy, generated by egress-ctl for %s.", p.ControlMode)
	line("add table inet ownmesh_egress")
	line("delete table inet ownmesh_egress")
	line("table inet ownmesh_egress {")
	line("    chain egress_proxy_out {")
	replies(p.proxyReplies())
	line("        oifname \"lo\" counter drop")
	line("        fib daddr type != unicast counter drop")
	line("        ip daddr %s counter drop", setLiteral(StrictProxyV4()))
	line("        ip6 daddr %s counter drop", setLiteral(StrictProxyV6()))
	for _, proto := range []string{"tcp", "udp"} {
		line("        %s dport %s counter drop", proto, setLiteral(dedupSortedPorts(p.BlockedPorts)))
	}
	line("        meta l4proto { tcp, udp } accept")
	line("        counter drop")
	line("    }")
	line("    chain egress_ctl_out {")
	replies(p.ctlReplies())
	v4, v6 := splitResolvers(p.DNSResolvers)
	for _, ip := range append(v4, v6...) {
		for _, proto := range []string{"udp", "tcp"} {
			line("        %s daddr %s %s dport 53 accept", family(ip), ip, proto)
		}
	}
	line("        ip daddr 127.0.0.1 tcp dport %s accept", setLiteral(dedupSortedPorts(p.StatsLoopbackPorts)))
	if p.ControlMode == "single-host" {
		line("        ip daddr 127.0.0.1 tcp dport %d accept", p.LoopbackControlPort)
		line("        ip6 daddr ::1 tcp dport %d accept", p.LoopbackControlPort)
	} else {
		for _, ip := range p.ControlIPs {
			line("        %s daddr %s tcp dport 443 accept", family(ip.String()), ip)
		}
	}
	line("        counter drop")
	line("    }")
	line("    chain output {")
	line("        type filter hook output priority 0; policy accept;")
	line("        meta skuid %d jump egress_proxy_out", p.ProxyUID)
	line("        meta skuid %d jump egress_ctl_out", p.CtlUID)
	line("    }")
	line("}")
	return b.String(), nil
}

// RenderIPTables generates the legacy alternative. Apply only with both
// egress processes stopped, since the two address families are not atomic.
func RenderIPTables(p *Plan) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("#!/bin/sh")
	line("# OwnMesh %s fallback. Keep both services stopped during installation.", p.ControlMode)
	line("set -eu")
	res4, res6 := splitResolvers(p.DNSResolvers)
	for _, v := range []struct {
		tool, family      string
		denied, resolvers []string
	}{
		{"iptables", "ip", StrictProxyV4(), res4},
		{"ip6tables", "ip6", StrictProxyV6(), res6},
	} {
		for _, spec := range []struct {
			chain   string
			uid     int
			replies []replyRule
		}{
			{"OWNMESH-PROXY-OUT", p.ProxyUID, p.proxyReplies()},
			{"OWNMESH-CTL-OUT", p.CtlUID, p.ctlReplies()},
		} {
			line("%s -w -N %s 2>/dev/null || %s -w -F %s", v.tool, spec.chain, v.tool, spec.chain)
			rule := func(format string, args ...any) {
				line("%s -w -A %s %s", v.tool, spec.chain, fmt.Sprintf(format, args...))
			}
			for _, r := range spec.replies {
				if r.src != "" && family(r.src) != v.family {
					continue
				}
				for _, peer := range p.peers(r) {
					match := ""
					if r.src != "" {
						match = fmt.Sprintf("-s %s -d %s ", r.src, peer)
					}
					rule("-m conntrack --ctstate ESTABLISHED --ctdir REPLY %s-p %s --sport %s -j RETURN", match, r.proto, r.ports(":"))
				}
			}
			if spec.uid == p.ProxyUID {
				rule("-o lo -j DROP")
				rule("-m addrtype ! --dst-type UNICAST -j DROP")
				for _, cidr := range v.denied {
					rule("-d %s -j DROP", cidr)
				}
				ports := dedupSortedPorts(p.BlockedPorts)
				for _, proto := range []string{"tcp", "udp"} {
					// xt_multiport accepts at most 15 individual ports per rule.
					for i := 0; i < len(ports); i += 15 {
						rule("-p %s -m multiport --dports %s -j DROP", proto, strings.Join(ports[i:min(i+15, len(ports))], ","))
					}
					rule("-p %s -j RETURN", proto)
				}
			} else {
				for _, ip := range v.resolvers {
					for _, proto := range []string{"udp", "tcp"} {
						rule("-d %s -p %s --dport 53 -j RETURN", ip, proto)
					}
				}
				if v.family == "ip" {
					rule("-d 127.0.0.1 -p tcp -m multiport --dports %s -j RETURN", strings.Join(dedupSortedPorts(p.StatsLoopbackPorts), ","))
				}
				if p.ControlMode == "single-host" {
					loopback := "127.0.0.1"
					if v.family == "ip6" {
						loopback = "::1"
					}
					rule("-d %s -p tcp --dport %d -j RETURN", loopback, p.LoopbackControlPort)
				} else {
					for _, ip := range p.ControlIPs {
						if family(ip.String()) == v.family {
							rule("-d %s -p tcp --dport 443 -j RETURN", ip)
						}
					}
				}
			}
			rule("-j DROP")
			hook := fmt.Sprintf("-m owner --uid-owner %d -j %s", spec.uid, spec.chain)
			line("%s -w -D OUTPUT %s 2>/dev/null || true", v.tool, hook)
			line("%s -w -I OUTPUT 1 %s", v.tool, hook)
		}
	}
	return b.String(), nil
}
