package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMeshctlRenderedConfigs consumes fresh files produced by the Python
// integration test, so schema drift cannot hide behind a hand-written fixture.
func TestMeshctlRenderedConfigs(t *testing.T) {
	root := os.Getenv("OWNMESH_RENDER_TEST_ROOT")
	if root == "" {
		t.Skip("run tools/meshctl/tests/test_egress_render.py with Go on PATH")
	}
	for _, profile := range []string{"pending", "single-host", "egress"} {
		t.Run(profile, func(t *testing.T) {
			dir := filepath.Join(root, profile, "egress")
			ctl, ctlErr := LoadCtlConfig(filepath.Join(dir, "egress-ctl.toml"))
			proxy, proxyErr := LoadProxyConfig(filepath.Join(dir, "egress-proxy.toml"))
			if profile == "pending" {
				if ctlErr == nil || proxyErr == nil || !strings.Contains(ctlErr.Error(), "egress.overlay_ipv4") || !strings.Contains(proxyErr.Error(), "listeners.overlay_ip") {
					t.Fatalf("unbound templates must fail identity validation, got ctl: %v, proxy: %v", ctlErr, proxyErr)
				}
				return
			}
			if ctlErr != nil || proxyErr != nil {
				t.Fatalf("ctl: %v, proxy: %v", ctlErr, proxyErr)
			}
			origin, kind, v6 := "http://127.0.0.1:8002", "single-host", ""
			if profile == "egress" {
				origin, kind, v6 = "https://internal.example.test", "split", "fd7a:115c:a1e0::5"
			}
			if ctl.Control.BaseURL != origin || ctl.Egress.Profile != kind || ctl.Egress.NodeID != "17" ||
				ctl.Egress.OverlayIPv4 != "100.64.0.5" || ctl.Egress.OverlayIPv6 != v6 || proxy.Listeners.OverlayIP != ctl.Egress.OverlayIPv4 {
				t.Fatal("profile or adopted identity mismatch")
			}
			if ctl.Identity.EgressGID != 31234 || proxy.Identity.EgressGID != 31234 ||
				ctl.Paths.StatsAuthFile != proxy.Paths.StatsAuthFile || ctl.Paths.ControlSocket != proxy.Paths.ControlSocket {
				t.Fatal("shared paths or egress group mismatch")
			}
			if ctl.Egress.HY2PublicPort != 1443 || proxy.Listeners.HY2Listen != "0.0.0.0:1443" ||
				ctl.Egress.MetricsPort != 19100 || proxy.Listeners.SOCKSPort != 22080 ||
				proxy.Listeners.RelayPortMin != 22100 || proxy.Listeners.RelayPortMax != 22199 ||
				ctl.Stats.SampleIntervalMS != 3000 || ctl.Stats.StaleAfterS != 12 || ctl.TLS.DrainWaitS != 7200 {
				t.Fatal("listener or timing mismatch")
			}
		})
	}
}
