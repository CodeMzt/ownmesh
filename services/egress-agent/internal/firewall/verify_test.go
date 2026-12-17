package firewall

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
)

// Captured with nftables 1.0.6 in separate offline network namespaces:
// install each generated plan with nft -f -, then nft -s -n list table inet
// ownmesh_egress. Keep these fixtures independent of the Go normalizer.
func TestFirewallLinuxListings(t *testing.T) {
	for _, name := range []string{"single-host", "split", "one-port"} {
		t.Run(name, func(t *testing.T) {
			ctl, _, err := config.LoadCtlWithDigest("../../deploy/egress-ctl.example.toml")
			if err != nil {
				t.Fatal(err)
			}
			var dns, control []string
			switch name {
			case "split":
				ctl.Control.BaseURL = "https://internal.example.test"
				ctl.Egress.Profile = "split"
				dns = []string{"1.1.1.1:53"}
				control = []string{"100.64.0.2", "fd7a:115c:a1e0::2"}
			case "one-port":
				ctl.Egress.BlockedPorts = []int{25}
			}
			plan, err := BuildPlan(ctl, dns, control...)
			if err != nil {
				t.Fatal(err)
			}
			live, err := os.ReadFile("testdata/nft-1.0.6-" + name + ".nft")
			if err != nil {
				t.Fatal(err)
			}
			if err := checkTable(plan, live); err != nil {
				t.Fatal(err)
			}
			if checkTable(plan, bytes.Replace(live, []byte("counter drop"), []byte("counter accept"), 1)) == nil {
				t.Fatal("modified kernel output accepted")
			}
		})
	}
}

// Captured on Linux 6.8.0-149-generic with nftables 1.0.6 in a disposable
// user+network namespace: install the generated single-host plan with nft -f,
// then nft -s -n list table inet ownmesh_egress. This kernel prints the final
// IPv4/IPv6 intervals as explicit ranges instead of merged prefixes.
func TestFirewallKernelIntervalListing(t *testing.T) {
	ctl, _, err := config.LoadCtlWithDigest("../../deploy/egress-ctl.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(ctl, nil)
	if err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile("testdata/nft-1.0.6-interval-single-host.nft")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkTable(plan, live); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"counter drop", "counter accept"},
		{"224.0.0.0-255.255.255.255", "224.0.0.0-255.255.255.254"},
		{"ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ff00::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"},
		{"meta skuid 10002", "meta skuid 10001"},
	} {
		if checkTable(plan, bytes.Replace(live, []byte(change[0]), []byte(change[1]), 1)) == nil {
			t.Fatalf("modified kernel output accepted: %s", change[0])
		}
	}
}

func TestFirewallRejectsPolicyDrift(t *testing.T) {
	plan, err := BuildPlan(testCtl("single-host"), nil)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := canonicalNFT(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(expected, "ct state 0x2 ct direction 1") || strings.Contains(expected, "add table") {
		t.Fatal("expected the numeric kernel listing")
	}
	if err := checkTable(plan, []byte(strings.ReplaceAll(expected, "\n", "\n\t"))); err != nil {
		t.Fatal(err)
	}
	changes := [][2]string{
		{"counter drop", "counter accept"},
		{"ct direction 1 ", ""},
		{"meta skuid 10002", "meta skuid 10001"},
		{"jump egress_ctl_out", "accept"},
		{"192.168.0.0/16, ", ""},
		{"::/127", "::1/128"},
		{"fib daddr type != 1 counter drop\n", ""},
		{"tcp dport 8002", "tcp dport 8000-9000"},
		{"priority 0", "priority -10"},
		{"chain egress_proxy_out {", "chain egress_proxy_out {\naccept"},
		{"tcp sport 21080", "tcp sport 21081"},
		{"table inet ownmesh_egress", "table ip ownmesh_egress"},
	}
	for _, c := range changes {
		t.Run(c[0], func(t *testing.T) {
			changed := strings.Replace(expected, c[0], c[1], 1)
			if expected == changed || checkTable(plan, []byte(changed)) == nil {
				t.Fatal("drift was not exercised or rejected")
			}
		})
	}
	if checkTable(plan, nil) == nil || checkTable(plan, []byte(expected+strings.Repeat("\n", maxTable))) == nil {
		t.Fatal("invalid listing accepted")
	}
	b := &bytes.Buffer{}
	if _, err := (tableWriter{b}).Write(make([]byte, maxTable+1)); err == nil || b.Len() != 0 {
		t.Fatal("oversize listing retained")
	}
}

func TestFirewallProofBoundToRoleAndNamespace(t *testing.T) {
	ctl, proxy := strings.Repeat("a", 64), strings.Repeat("b", 64)
	ns := "net:[4026533115]/user:[4026531837]"
	effective := strings.Repeat("c", 64)
	data := []byte("OMFW1 " + ns + " " + ctl + " " + proxy + " " + effective + " " + effective + "\n")
	if checkProof(data, ns, ctl, effective, 10003) != nil || checkProof(data, ns, proxy, effective, 10002) != nil {
		t.Fatal("valid proofs rejected")
	}
	if checkProof(data, ns, ctl, proxy, 10003) == nil {
		t.Fatal("different effective config accepted")
	}
	for _, test := range []struct {
		reply         []byte
		netns, digest string
		uid           int
	}{
		{nil, ns, ctl, 10003},
		{data, "net:[1]", ctl, 10003},
		{data, ns, ctl, 10002},
		{data, ns, proxy, 10003},
		{data, ns, ctl, 0},
		{data, ns, strings.Repeat("1", 64), 10003},
		{data[:len(data)-1], ns, ctl, 10003},
		{bytes.Repeat(data, 2), ns, ctl, 10003},
		{bytes.Replace(data, []byte("OMFW1"), []byte("OMFW2"), 1), ns, ctl, 10003},
		{bytes.Replace(data, []byte(proxy), []byte("bad"), 1), ns, ctl, 10003},
	} {
		if checkProof(test.reply, test.netns, test.digest, effective, test.uid) == nil {
			t.Fatal("accepted stale or malformed approval")
		}
	}
}

func TestFirewallConfigPair(t *testing.T) {
	cp := "../../deploy/egress-ctl.example.toml"
	pp := "../../deploy/egress-proxy.example.toml"
	ctl, cd, err := config.LoadCtlWithDigest(cp)
	if err != nil {
		t.Fatal(err)
	}
	proxy, pd, err := config.LoadProxyWithDigest(pp)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{cp: cd, pp: pd} {
		body, err := os.ReadFile(path)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(body)) != want {
			t.Fatal("config digest drift")
		}
	}
	if err := checkPair(ctl, proxy); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*config.ProxyConfig){
		func(p *config.ProxyConfig) { p.Listeners.SOCKSPort++ },
		func(p *config.ProxyConfig) { p.Listeners.HY2Listen = "0.0.0.0:8443" },
		func(p *config.ProxyConfig) { p.Listeners.OverlayIP = "100.64.0.199" },
		func(p *config.ProxyConfig) { p.Listeners.RelayPortMax++ },
		func(p *config.ProxyConfig) { p.Listeners.BlockedPorts = []int{25} },
		func(p *config.ProxyConfig) { p.Identity.EgressGID++ },
		func(p *config.ProxyConfig) { p.Stats.HY2StatsBind = "127.0.0.1:21092" },
	} {
		p := *proxy
		change(&p)
		if checkPair(ctl, &p) == nil {
			t.Fatal("mismatched proxy accepted")
		}
	}
}
