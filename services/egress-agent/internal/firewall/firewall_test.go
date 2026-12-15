package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
)

func testCtl(mode string) *config.CtlConfig {
	c := config.DefaultCtlConfig()
	c.Egress.NodeID = "egress-1"
	c.Egress.OverlayIPv4 = "100.64.0.5"
	c.Egress.Profile = mode
	if mode == "split" {
		c.Control.BaseURL = "https://internal.example.test"
	} else {
		c.Control.BaseURL = "http://127.0.0.1:8002"
	}
	c.ApplyDerived()
	return c
}

func parseNftChains(t *testing.T, script string) map[string][]string {
	t.Helper()
	chains := map[string][]string{}
	var cur string
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{") {
			cur = strings.TrimSuffix(strings.TrimPrefix(line, "chain "), " {")
			chains[cur] = nil
			continue
		}
		if cur != "" {
			if line == "}" {
				cur = ""
				continue
			}
			chains[cur] = append(chains[cur], line)
		}
	}
	return chains
}

func parseCidrSet(t *testing.T, line, prefix string) []string {
	t.Helper()
	if !strings.HasPrefix(line, prefix) {
		t.Fatalf("line %q does not start with %q", line, prefix)
	}
	rest := strings.TrimPrefix(line, prefix)
	start := strings.Index(rest, "{")
	end := strings.Index(rest, "}")
	if start < 0 || end < start {
		t.Fatalf("line %q has no set literal", line)
	}
	var out []string
	for _, p := range strings.Split(rest[start+1:end], ",") {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

func TestRenderNFTProxyChainStrictOrder(t *testing.T) {
	plan, err := BuildPlan(testCtl("single-host"), []string{"1.1.1.1:53"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderNFT(plan)
	if err != nil {
		t.Fatal(err)
	}
	chains := parseNftChains(t, out)
	if len(chains["output"]) != 3 {
		t.Fatalf("output chain should have hook line + 2 jumps: %v", chains["output"])
	}
	if chains["output"][1] != "meta skuid 10002 jump egress_proxy_out" || chains["output"][2] != "meta skuid 10003 jump egress_ctl_out" {
		t.Fatalf("UID jump rules wrong: %v", chains["output"])
	}
	proxy := chains["egress_proxy_out"]
	if len(proxy) < 5 {
		t.Fatalf("proxy chain too short: %v", proxy)
	}
	// Exempt only reverse-direction traffic from an actual listener.
	expected := []string{
		"udp sport 443",
		"ip saddr 100.64.0.5 ip daddr 100.64.0.0/10 tcp sport 21080",
		"ip saddr 100.64.0.5 ip daddr 100.64.0.0/10 udp sport 21100-21199",
		"ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport 21090",
		"ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp sport 21091",
	}
	for i, match := range expected {
		if proxy[i] != "ct state established ct direction reply "+match+" accept" {
			t.Fatalf("unexpected reply rule %q", proxy[i])
		}
	}
	proxy = proxy[len(expected):]
	if len(proxy) != 8 || proxy[0] != `oifname "lo" counter drop` || proxy[1] != "fib daddr type != unicast counter drop" {
		t.Fatalf("host-local or route guard missing: %v", proxy)
	}
	if proxy[6] != "meta l4proto { tcp, udp } accept" || proxy[7] != "counter drop" {
		t.Fatalf("expected TCP/UDP only after drops: %v", proxy)
	}
	for _, rule := range proxy[:6] {
		if !strings.HasSuffix(rule, " counter drop") {
			t.Fatalf("unexpected permit before deny list: %q", rule)
		}
	}
	proxy = proxy[2:6]
	v4 := parseCidrSet(t, proxy[0], "ip daddr ")
	for _, need := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "0.0.0.0/8", "198.18.0.0/15"} {
		if !contains(v4, need) {
			t.Errorf("proxy IPv4 deny set missing %s", need)
		}
	}
	if !strings.HasPrefix(proxy[1], "ip6 daddr {") {
		t.Fatalf("second proxy rule must deny non-public IPv6 destinations: %q", proxy[1])
	}
	v6 := parseCidrSet(t, proxy[1], "ip6 daddr ")
	for _, need := range []string{"::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8", "::ffff:0:0/96"} {
		if !contains(v6, need) {
			t.Errorf("proxy IPv6 deny set missing %s", need)
		}
	}
	if !strings.Contains(proxy[2], "tcp dport { 25, 465, 587 } counter drop") || !strings.Contains(proxy[3], "udp dport { 25, 465, 587 } counter drop") {
		t.Fatalf("blocked port drops missing/misordered: %q %q", proxy[2], proxy[3])
	}

}

func TestRenderNFTCtlChainSingleHost(t *testing.T) {
	plan, err := BuildPlan(testCtl("single-host"), []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderNFT(plan)
	if err != nil {
		t.Fatal(err)
	}
	ctl := parseNftChains(t, out)["egress_ctl_out"]
	if len(ctl) == 0 || ctl[len(ctl)-1] != "counter drop" {
		t.Fatalf("ctl chain must end with drop: %v", ctl)
	}
	for _, l := range ctl[:len(ctl)-1] {
		if !strings.HasSuffix(l, " accept") {
			t.Fatalf("ctl chain rule before final drop is not an explicit accept: %q", l)
		}
	}
	body := strings.Join(ctl, "\n")
	wants := []string{
		"ip daddr 1.1.1.1 udp dport 53 accept",
		"ip daddr 1.1.1.1 tcp dport 53 accept",
		"ip6 daddr 2606:4700:4700::1111 udp dport 53 accept",
		"ip6 daddr 2606:4700:4700::1111 tcp dport 53 accept",
		"ip daddr 127.0.0.1 tcp dport { 21090, 21091 } accept",
		"ip daddr 127.0.0.1 tcp dport 8002 accept",
		"ip6 daddr ::1 tcp dport 8002 accept",
	}
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("ctl chain missing %q:\n%s", w, body)
		}
	}
	for _, forbidden := range []string{"0.0.0.0/0", "100.64.0.0/10 tcp dport", "dport 443 accept", "tcp dport 25 ", "udp dport 123 "} {
		if strings.Contains(body, forbidden) {
			t.Errorf("ctl single-host chain must not contain %q:\n%s", forbidden, body)
		}
	}
	if ctl[0] != "ct state established ct direction reply ip saddr 100.64.0.5 ip daddr 100.64.0.0/10 tcp sport 9100 accept" {
		t.Fatalf("metrics replies not restricted: %q", ctl[0])
	}
	// DNS(4) + stats(1) + control(2) + tracked metrics replies(1).
	if strings.Count(body, " accept") != 8 {
		t.Errorf("expected 8 accepts in single-host ctl chain, got %d:\n%s", strings.Count(body, " accept"), body)
	}
}

func TestRenderNFTCtlChainSplit(t *testing.T) {
	plan, err := BuildPlan(testCtl("split"), []string{"1.1.1.1:53"}, "100.64.0.3", "fd7a:115c:a1e0::3")
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderNFT(plan)
	if err != nil {
		t.Fatal(err)
	}
	ctl := parseNftChains(t, out)["egress_ctl_out"]
	body := strings.Join(ctl, "\n")
	for _, w := range []string{
		"ip daddr 1.1.1.1 udp dport 53 accept",
		"ip daddr 127.0.0.1 tcp dport { 21090, 21091 } accept",
		"ip daddr 100.64.0.3 tcp dport 443 accept",
		"ip6 daddr fd7a:115c:a1e0::3 tcp dport 443 accept",
	} {
		if !strings.Contains(body, w) {
			t.Errorf("split ctl chain missing %q:\n%s", w, body)
		}
	}
	for _, forbidden := range []string{"8002", "127.0.0.1 tcp dport 8002", "::1", "/10 tcp dport 443", "/48 tcp dport 443"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("split ctl chain must not contain single-host loopback control rule %q:\n%s", forbidden, body)
		}
	}
	if ctl[len(ctl)-1] != "counter drop" {
		t.Fatal("split ctl chain must end with drop")
	}
}

func TestRenderIPTablesOrderAndScope(t *testing.T) {
	for _, mode := range []string{"single-host", "split"} {
		t.Run(mode, func(t *testing.T) {
			var peers []string
			if mode == "split" {
				peers = []string{"100.64.0.3", "fd7a:115c:a1e0::3"}
			}
			plan, err := BuildPlan(testCtl(mode), []string{"1.1.1.1:53"}, peers...)
			if err != nil {
				t.Fatal(err)
			}
			script, err := RenderIPTables(plan)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(script, "-d {") || strings.Contains(script, "-j ACCEPT") {
				t.Fatal("iptables must use one address per rule and preserve host policy")
			}
			for _, tool := range []string{"iptables", "ip6tables"} {
				for _, hook := range []string{
					"10002 -j OWNMESH-PROXY-OUT", "10003 -j OWNMESH-CTL-OUT",
				} {
					if !strings.Contains(script, tool+" -w -I OUTPUT 1 -m owner --uid-owner "+hook) {
						t.Fatalf("missing %s hook: %s", tool, hook)
					}
				}
				prefix := tool + " -w -A OWNMESH-PROXY-OUT "
				deny := StrictProxyV4()
				if tool == "ip6tables" {
					deny = StrictProxyV6()
				}
				allow := strings.Index(script, prefix+"-p tcp -j RETURN")
				for _, cidr := range deny {
					pos := strings.Index(script, prefix+"-d "+cidr+" -j DROP")
					if pos < 0 || pos >= allow {
						t.Errorf("missing or late denial %s %s", tool, cidr)
					}
				}
				for _, match := range []string{
					"-o lo -j DROP", "-m addrtype ! --dst-type UNICAST -j DROP",
					"-p tcp -m multiport --dports 25,465,587 -j DROP",
					"-p udp -m multiport --dports 25,465,587 -j DROP",
					"-m conntrack --ctstate ESTABLISHED --ctdir REPLY -p udp --sport 443 -j RETURN",
				} {
					if !strings.Contains(script, prefix+match) {
						t.Errorf("missing %s rule %q", tool, match)
					}
				}
				if !strings.Contains(script, tool+" -w -A OWNMESH-CTL-OUT -j DROP") {
					t.Fatalf("missing ctl deny in %s", tool)
				}
			}
			for _, rule := range []string{
				"-d 127.0.0.1 -p tcp -m multiport --dports 21090,21091 -j RETURN",
				"--ctdir REPLY -s 100.64.0.5 -d 100.64.0.0/10 -p udp --sport 21100:21199 -j RETURN",
				"--ctdir REPLY -s 127.0.0.1 -d 127.0.0.1 -p tcp --sport 21090 -j RETURN",
			} {
				if !strings.Contains(script, rule) {
					t.Fatalf("missing rule %q", rule)
				}
			}
			if strings.Contains(script, "--dport 8002") != (mode == "single-host") || strings.Contains(script, "--dport 443") != (mode == "split") {
				t.Fatal("control origin mismatch")
			}
			for _, ip := range peers {
				if !strings.Contains(script, "-d "+ip+" -p tcp --dport 443 -j RETURN") {
					t.Errorf("missing split IP %q", ip)
				}
			}
		})
	}
}

func TestRejectBroadControlOrWrongProfile(t *testing.T) {
	c := testCtl("split")
	c.Egress.OverlayPrefixes = []string{"100.64.0.0/16", "fd7a:115c:a1e0::/48"}
	dns := []string{"100.100.100.100:53"}
	for _, peers := range [][]string{
		nil, {"100.64.0.5"}, {"100.65.0.2"}, {"127.0.0.1"}, {"::ffff:100.64.0.3"},
		{"100.64.0.3", "100.64.0.4"}, {"100.64.0.0/16"}, {"fd7a:115c:a1e0::3%eth0"},
	} {
		if _, err := BuildPlan(c, dns, peers...); err == nil {
			t.Errorf("accepted unsafe peers %v", peers)
		}
	}
	if _, err := BuildPlan(testCtl("single-host"), nil, "100.64.0.3"); err == nil {
		t.Fatal("single-host must reject a split IP")
	}
}

func TestCustomListenersAndNoDNS(t *testing.T) {
	c := testCtl("single-host")
	c.Egress.OverlayIPv6 = "fd7a:115c:a1e0::5"
	c.Egress.MetricsBind = c.Egress.OverlayIPv6
	c.Egress.MetricsPort = 19100
	c.Egress.HY2PublicPort = 1443
	c.Egress.RelayPortMin, c.Egress.RelayPortMax = 32100, 32100
	p, err := BuildPlan(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, err := RenderNFT(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ct direction reply udp sport 1443 accept",
		"ip daddr 100.64.0.0/10 udp sport 32100 accept",
		"ip6 saddr fd7a:115c:a1e0::5 ip6 daddr fd7a:115c:a1e0::/48 tcp sport 19100 accept",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing reply restriction %q", want)
		}
	}
	if strings.Contains(out, "dport 53 accept") {
		t.Fatal("unspecified DNS allow")
	}
	p.StatsLoopbackPorts = nil
	if _, err := RenderNFT(p); err == nil {
		t.Fatal("missing stats ports should return validation error")
	}
}

func TestPlanValidationErrors(t *testing.T) {
	if _, err := BuildPlan(testCtl("split"), nil); err == nil {
		t.Fatal("split plan without DNS resolver must fail")
	}
	if _, err := BuildPlan(testCtl("single-host"), []string{"1.1.1.1:5353"}); err == nil {
		t.Fatal("resolver on non-53 port must fail")
	}
	if _, err := BuildPlan(testCtl("single-host"), []string{"0.0.0.0:53"}); err == nil {
		t.Fatal("wildcard resolver must fail")
	}
	if _, err := BuildPlan(testCtl("single-host"), []string{"not-an-ip"}); err == nil {
		t.Fatal("malformed resolver must fail")
	}
	p, err := BuildPlan(testCtl("single-host"), nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := *p
	bad.CtlUID = bad.ProxyUID
	if err := bad.Validate(); err == nil {
		t.Fatal("identical UIDs must fail validation")
	}
	bad = *p
	bad.StatsLoopbackPorts = []int{21090, 21090}
	if err := bad.Validate(); err == nil {
		t.Fatal("duplicate stats ports must fail")
	}
	if _, err := RenderNFT(&bad); err == nil {
		t.Fatal("RenderNFT must validate the plan")
	}
	bad = *p
	bad.ControlMode = "weird"
	if _, err := RenderIPTables(&bad); err == nil {
		t.Fatal("RenderIPTables must validate the plan")
	}
}

func TestFirewallReferenceFilesFromExampleConfig(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "deploy", "egress-ctl.example.toml")
	cfg, err := config.LoadCtlConfig(cfgPath)
	if err != nil {
		t.Fatalf("load example config: %v", err)
	}
	plan, err := BuildPlan(cfg, []string{"1.1.1.1:53"})
	if err != nil {
		t.Fatal(err)
	}
	nft, err := RenderNFT(plan)
	if err != nil {
		t.Fatal(err)
	}
	ipt, err := RenderIPTables(plan)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		file, want string
	}{{"nftables-single-host.conf", nft}, {"iptables-single-host.sh", ipt}} {
		got, err := os.ReadFile(filepath.Join("..", "..", "firewall", tc.file))
		if err != nil {
			t.Fatalf("read firewall reference %s: %v", tc.file, err)
		}
		if string(got) != tc.want {
			t.Errorf("firewall/%s is stale: regenerate with `egress-ctl --print-firewall-plan` from deploy/egress-ctl.example.toml --dns-resolver 1.1.1.1:53", tc.file)
		}
	}
	// Spot-check the committed reference contains the required deny/allow matrix.
	if !strings.Contains(string(nft), "meta skuid 10002 jump egress_proxy_out") || !strings.Contains(string(nft), "ip daddr 127.0.0.1 tcp dport 8002 accept") {
		t.Fatal("nft reference missing key rules")
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
