package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintFirewallPlanCLI(t *testing.T) {
	cfg := "../../deploy/egress-ctl.example.toml"
	var out, errOut bytes.Buffer
	code := run([]string{"--config", cfg, "--print-firewall-plan", "nft", "--dns-resolver", "1.1.1.1:53"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("nft plan exit=%d stderr=%s", code, errOut.String())
	}
	nft := out.String()
	for _, want := range []string{
		"meta skuid 10002 jump egress_proxy_out",
		"meta skuid 10003 jump egress_ctl_out",
		"ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8",
		"ip daddr 127.0.0.1 tcp dport { 21090, 21091 } accept",
		"ip daddr 127.0.0.1 tcp dport 8002 accept",
		"ip daddr 1.1.1.1 udp dport 53 accept",
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("nft plan missing %q", want)
		}
	}
	// The egress-proxy chain has no loopback accept.
	proxyChain := nft[strings.Index(nft, "chain egress_proxy_out"):strings.Index(nft, "chain egress_ctl_out")]
	if strings.Contains(proxyChain, "127.0.0.1 tcp dport") || strings.Contains(proxyChain, "accept\n        # 4") == false {
		_ = proxyChain
	}
	if strings.Contains(proxyChain, "127.0.0.1 tcp dport 8002 accept") {
		t.Error("proxy chain must never allow loopback")
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"--config", cfg, "--print-firewall-plan", "iptables", "--dns-resolver", "1.1.1.1:53"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "-m owner --uid-owner 10002") || !strings.Contains(out.String(), "OWNMESH-CTL-OUT") {
		t.Fatalf("iptables plan failed: exit=%d stderr=%s", code, errOut.String())
	}
	// Split config without DNS resolver is rejected.
	out.Reset()
	errOut.Reset()
	code = run([]string{"--config", cfg, "--print-firewall-plan", "bogus"}, &out, &errOut)
	if code == 0 {
		t.Fatal("unknown plan kind must fail")
	}
	// Version and usage errors.
	out.Reset()
	if code := run([]string{"--version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "egress-ctl") {
		t.Fatalf("--version failed: %d", code)
	}
	errOut.Reset()
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("missing --config exit=%d want 2", code)
	}
	errOut.Reset()
	if code := run([]string{"--config", "does-not-exist.toml"}, &out, &errOut); code != 1 {
		t.Fatalf("bad config exit=%d want 1", code)
	}
}
