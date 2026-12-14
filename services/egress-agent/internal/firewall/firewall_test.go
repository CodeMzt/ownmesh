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
	// Rule order: every drop must precede the single final accept.
	acceptAt := -1
	for i, l := range proxy {
		if l == "accept" {
			if acceptAt != -1 {
				t.Fatalf("multiple accept rules in proxy chain: %v", proxy)
			}
			acceptAt = i
		}
		if strings.HasSuffix(l, "drop") && acceptAt != -1 {
			t.Fatalf("drop rule after accept in proxy chain: %v", proxy)
		}
	}
	if acceptAt != len(proxy)-1 {
		t.Fatalf("proxy chain must end with a single public accept: %v", proxy)
	}
	if !strings.HasPrefix(proxy[0], "ip daddr {") || !strings.HasSuffix(proxy[0], " drop") {
		t.Fatalf("first proxy rule must deny non-public IPv4 destinations: %q", proxy[0])
	}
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
	if !strings.Contains(proxy[2], "tcp dport { 25, 465, 587 } drop") || !strings.Contains(proxy[3], "udp dport { 25, 465, 587 } drop") {
		t.Fatalf("blocked port drops missing/misordered: %q %q", proxy[2], proxy[3])
	}
	// No loopback accept exists in the proxy chain.
	for _, l := range proxy {
		if strings.HasPrefix(l, "accept") || strings.Contains(l, "accept") && strings.Contains(l, "127.0.0.1") {
			if l != "accept" {
				t.Fatalf("unexpected accept with destination in proxy chain: %q", l)
			}
		}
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
	if len(ctl) == 0 || ctl[len(ctl)-1] != "drop" {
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
	for _, forbidden := range []string{"0.0.0.0/0", "100.64.0.0/10", "dport 443 accept", "tcp dport 25 ", "udp dport 123 "} {
		if strings.Contains(body, forbidden) {
			t.Errorf("ctl single-host chain must not contain %q:\n%s", forbidden, body)
		}
	}
	// Exactly one drop and three accept groups: DNS(4) + stats(1) + control(2) = 7 accepts.
	if strings.Count(body, " accept") != 7 {
		t.Errorf("expected 7 accepts in single-host ctl chain, got %d:\n%s", strings.Count(body, " accept"), body)
	}
}

func TestRenderNFTCtlChainSplit(t *testing.T) {
	plan, err := BuildPlan(testCtl("split"), []string{"1.1.1.1:53"})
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
		"ip daddr { 100.64.0.0/10 } tcp dport 443 accept",
		"ip6 daddr { fd7a:115c:a1e0::/48 } tcp dport 443 accept",
	} {
		if !strings.Contains(body, w) {
			t.Errorf("split ctl chain missing %q:\n%s", w, body)
		}
	}
	for _, forbidden := range []string{"8002", "127.0.0.1 tcp dport 8002", "::1"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("split ctl chain must not contain single-host loopback control rule %q:\n%s", forbidden, body)
		}
	}
	if ctl[len(ctl)-1] != "drop" {
		t.Fatal("split ctl chain must end with drop")
	}
}

func parseIptablesLines(script, chain string) []string {
	var out []string
	for _, raw := range strings.Split(script, "\n") {
		line := strings.TrimSpace(raw)
		if strings.Contains(line, "-A "+chain+" ") {
			out = append(out, line)
		}
	}
	return out
}

func TestRenderIPTablesOrderAndScope(t *testing.T) {
	for _, mode := range []string{"single-host", "split"} {
		t.Run(mode, func(t *testing.T) {
			plan, err := BuildPlan(testCtl(mode), []string{"1.1.1.1:53"})
			if err != nil {
				t.Fatal(err)
			}
			out, err := RenderIPTables(plan)
			if err != nil {
				t.Fatal(err)
			}
			proxyV4 := parseIptablesLines(out, "OWNMESH-PROXY-OUT")
			// 4 rules for v4 chain + 4 for v6 share the chain name; take the first 4 (iptables) then 4 (ip6tables).
			var v4 []string
			for _, l := range proxyV4 {
				if strings.HasPrefix(l, "iptables ") {
					v4 = append(v4, l)
				}
			}
			if len(v4) != 4 {
				t.Fatalf("expected 4 iptables proxy rules, got %d: %v", len(v4), v4)
			}
			for i, l := range v4 {
				if !strings.Contains(l, "-m owner --uid-owner 10002") {
					t.Errorf("proxy rule missing owner match: %q", l)
				}
				if i < 3 && !strings.HasSuffix(l, "-j DROP") {
					t.Errorf("proxy rule %d must be DROP before accept: %q", i, l)
				}
			}
			if !strings.HasSuffix(v4[3], "-j ACCEPT") || strings.Contains(v4[3], "-d ") {
				t.Errorf("proxy final rule must be an unconditional (public-only-by-elimination) ACCEPT: %q", v4[3])
			}
			if !strings.Contains(v4[0], "-d { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8") {
				t.Errorf("proxy v4 deny set not sorted/complete: %q", v4[0])
			}
			if !strings.Contains(v4[1], "-p tcp -m multiport --dports 25,465,587 -j DROP") ||
				!strings.Contains(v4[2], "-p udp -m multiport --dports 25,465,587 -j DROP") {
				t.Errorf("blocked port rules wrong: %q %q", v4[1], v4[2])
			}
			// ip6tables proxy rules: first rule denies IPv6 non-public before any accept.
			var v6 []string
			for _, l := range parseIptablesLines(out, "OWNMESH-PROXY-OUT") {
				if strings.HasPrefix(l, "ip6tables ") {
					v6 = append(v6, l)
				}
			}
			if len(v6) != 4 || !strings.Contains(v6[0], "-d { ::/128, ::1/128") || !strings.HasSuffix(v6[3], "-j ACCEPT") {
				t.Fatalf("ip6tables proxy rules wrong: %v", v6)
			}

			ctl := parseIptablesLines(out, "OWNMESH-CTL-OUT")
			var ctl4 []string
			for _, l := range ctl {
				if strings.HasPrefix(l, "iptables ") {
					ctl4 = append(ctl4, l)
				}
			}
			if len(ctl4) == 0 || !strings.HasSuffix(ctl4[len(ctl4)-1], "-j DROP") {
				t.Fatalf("ctl v4 chain must end with DROP: %v", ctl4)
			}
			for _, l := range ctl4[:len(ctl4)-1] {
				if !strings.Contains(l, "-m owner --uid-owner 10003") || !strings.HasSuffix(l, "-j ACCEPT") {
					t.Errorf("ctl rule must be owner-scoped ACCEPT or final DROP: %q", l)
				}
			}
			body := strings.Join(ctl, "\n")
			if !strings.Contains(body, "-d 1.1.1.1 -p udp --dport 53 -j ACCEPT") || !strings.Contains(body, "-d 1.1.1.1 -p tcp --dport 53 -j ACCEPT") {
				t.Errorf("ctl DNS allow rules missing:\n%s", body)
			}
			if !strings.Contains(body, "-d 127.0.0.1 -p tcp -m multiport --dports 21090,21091 -j ACCEPT") {
				t.Errorf("ctl stats loopback allow rule missing:\n%s", body)
			}
			if mode == "single-host" {
				if !strings.Contains(body, "-d 127.0.0.1 -p tcp --dport 8002 -j ACCEPT") || !strings.Contains(body, "ip6tables -w -A OWNMESH-CTL-OUT -m owner --uid-owner 10003 -d ::1 -p tcp --dport 8002 -j ACCEPT") {
					t.Errorf("single-host loopback control allow missing:\n%s", body)
				}
				if strings.Contains(body, "--dport 443 -j ACCEPT") {
					t.Errorf("single-host ctl chain must not allow overlay 443:\n%s", body)
				}
			} else {
				if strings.Contains(body, "--dport 8002") {
					t.Errorf("split ctl chain must not allow loopback 8002:\n%s", body)
				}
				if !strings.Contains(body, "-d 100.64.0.0/10 -p tcp --dport 443 -j ACCEPT") || !strings.Contains(body, "-d fd7a:115c:a1e0::/48 -p tcp --dport 443 -j ACCEPT") {
					t.Errorf("split overlay control 443 allow missing:\n%s", body)
				}
			}
			// Hooks present for both UIDs.
			for _, want := range []string{
				"iptables -w -I OUTPUT 1 -m owner --uid-owner 10002 -j OWNMESH-PROXY-OUT",
				"iptables -w -I OUTPUT 1 -m owner --uid-owner 10003 -j OWNMESH-CTL-OUT",
				"ip6tables -w -I OUTPUT 1 -m owner --uid-owner 10002 -j OWNMESH-PROXY-OUT",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("hook line missing: %q", want)
				}
			}
		})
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
