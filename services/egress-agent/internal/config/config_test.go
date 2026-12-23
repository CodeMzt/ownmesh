package config

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func tokenFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// validCtlConfig returns a minimal valid single-host ctl config in dir.
func validCtlConfig(t *testing.T, dir string) *CtlConfig {
	t.Helper()
	c := DefaultCtlConfig()
	c.Paths.RuntimeDir = filepath.Join(dir, "run")
	c.Paths.TLSDir = filepath.Join(dir, "tls")
	c.Paths.StateDir = filepath.Join(dir, "state")
	c.Secrets.ServiceTokenFile = tokenFile(t, dir, "service.token", strings.Repeat("a", 40)+"\n")
	c.Secrets.MetricsTokenFile = tokenFile(t, dir, "metrics.token", strings.Repeat("b", 40)+"\n")
	c.Secrets.JoinTokenFile = tokenFile(t, dir, "join.token", strings.Repeat("J", 43)+"\n")
	c.Control.BaseURL = "http://127.0.0.1:8002"
	c.Egress.NodeID = "egress-1"
	c.Egress.OverlayIPv4 = "100.64.0.5"
	c.Egress.OverlayIPv6 = "fd7a:115c:a1e0::5"
	c.ApplyDerived()
	return c
}

func TestCtlConfigValidSingleHost(t *testing.T) {
	dir := t.TempDir()
	c := validCtlConfig(t, dir)
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if c.Egress.MetricsBind != "100.64.0.5" {
		t.Fatalf("metrics_bind should default to adopted overlay IP, got %q", c.Egress.MetricsBind)
	}
	if c.Paths.AuthSocket != filepath.Join(c.Paths.RuntimeDir, "auth.sock") {
		t.Fatalf("derived auth socket wrong: %q", c.Paths.AuthSocket)
	}
	if c.Paths.ControlSocket != filepath.Join(c.Paths.RuntimeDir, "proxy", "control.sock") {
		t.Fatalf("derived control socket wrong: %q", c.Paths.ControlSocket)
	}
	if c.MetricsBindAddr() != "100.64.0.5:9100" {
		t.Fatalf("metrics bind addr = %q", c.MetricsBindAddr())
	}
}

func mustIP(s string) net.IP {
	ip := net.ParseIP(s)
	if ip == nil {
		panic("bad test IP: " + s)
	}
	return ip
}

func TestCtlConfigMetricsBindRules(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(c *CtlConfig)
		wantErr string
	}{
		{"wildcard v4", func(c *CtlConfig) { c.Egress.MetricsBind = "0.0.0.0" }, "wildcard"},
		{"wildcard v6", func(c *CtlConfig) { c.Egress.MetricsBind = "::" }, "wildcard"},
		{"public ip", func(c *CtlConfig) { c.Egress.MetricsBind = "203.0.113.9" }, "adopted overlay"},
		{"private ip", func(c *CtlConfig) { c.Egress.MetricsBind = "10.1.2.3" }, "adopted overlay"},
		{"other overlay ip", func(c *CtlConfig) { c.Egress.MetricsBind = "100.64.0.99" }, "must equal the adopted overlay IP"},
		{"loopback without test flag", func(c *CtlConfig) { c.Egress.MetricsBind = "127.0.0.1" }, "allow_loopback_metrics_for_tests"},
		{"default empty with no overlay", func(c *CtlConfig) { c.Egress.MetricsBind = ""; c.Egress.OverlayIPv4 = "" }, "required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validCtlConfig(t, t.TempDir())
			tc.mutate(c)
			err := c.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
	// Loopback is accepted only with the explicit test flag.
	c := validCtlConfig(t, t.TempDir())
	c.Egress.MetricsBind = "127.0.0.1"
	c.Egress.AllowLoopbackMetrics = true
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback bind with test flag should validate: %v", err)
	}
	// Adopted IPv6 address is a valid metrics bind too.
	c = validCtlConfig(t, t.TempDir())
	c.Egress.MetricsBind = "fd7a:115c:a1e0::5"
	if err := c.Validate(); err != nil {
		t.Fatalf("ipv6 metrics bind should validate: %v", err)
	}
	if got := c.MetricsBindAddr(); got != "[fd7a:115c:a1e0::5]:9100" {
		t.Fatalf("ipv6 metrics addr = %q", got)
	}
}

func TestCtlConfigOverlayIPRules(t *testing.T) {
	cases := []struct {
		name    string
		ip      string
		prefix  []string
		wantErr string
	}{
		{"valid", "100.64.3.4", nil, ""},
		{"wildcard", "0.0.0.0", nil, "not loopback/wildcard"},
		{"loopback", "127.0.0.1", nil, "not loopback/wildcard"},
		{"private", "10.0.0.4", nil, "not inside the configured overlay prefixes"},
		{"outside canonical overlay", "100.128.0.1", nil, "not inside the configured overlay prefixes"},
		{"narrow prefix", "100.64.1.4", []string{"100.64.0.0/16"}, "not inside"},
		{"bad prefix", "100.64.0.4", []string{"10.0.0.0/8"}, "outside 100.64.0.0/10"},
		{"bad ipv6 prefix", "fd7a:115c:a1e0::5", []string{"fd00:64::/48"}, "outside fd7a:115c:a1e0::/48"},
		{"garbage", "not-an-ip", nil, "invalid IP"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validCtlConfig(t, t.TempDir())
			c.Egress.OverlayIPv4 = tc.ip
			c.Egress.MetricsBind = tc.ip
			if tc.prefix != nil {
				c.Egress.OverlayPrefixes = tc.prefix
				c.Egress.MetricsBind = tc.ip
			}
			err := c.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestCtlConfigControlBaseURL(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8002", "http://[::1]:8002/", "https://internal.example.test",
		"https://internal.example.test:443",
	}
	for _, raw := range valid {
		if _, err := ValidateControlBaseURL(raw); err != nil {
			t.Fatalf("expected %q valid: %v", raw, err)
		}
	}
	invalid := []string{
		"http://192.168.1.2:8002", "http://127.0.0.1", "https://127.0.0.1:8002",
		"http://internal.example.test:8002", "https://Internal.Example.Test", "ftp://internal.example.test",
		"https://user:pass@internal.example.test", "https://internal.example.test/path",
		"https://internal.example.test?x=1", "", "internal.example.test",
	}
	for _, raw := range invalid {
		if _, err := ValidateControlBaseURL(raw); err == nil {
			t.Fatalf("expected %q invalid", raw)
		}
	}
	c := validCtlConfig(t, t.TempDir())
	c.Egress.Profile = "split"
	c.Control.BaseURL = "https://internal.example.test"
	if err := c.Validate(); err != nil {
		t.Fatalf("split https base url should validate: %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Control.BaseURL = "http://10.0.0.5:8002"
	if err := c.Validate(); err == nil {
		t.Fatal("non-loopback http control URL must be rejected (split must use https internal origin)")
	}
	// Deployment profile and control origin style must agree.
	c = validCtlConfig(t, t.TempDir())
	c.Control.BaseURL = "https://internal.example.test" // profile still single-host
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "single-host expects a loopback http") {
		t.Fatalf("profile/origin mismatch must be rejected, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Egress.Profile = "split" // base_url still http loopback
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "split expects https") {
		t.Fatalf("profile/origin mismatch must be rejected, got %v", err)
	}
	// transport is the registration transport (hy2|socks5|both), not the profile.
	for _, tr := range []string{"both", "hy2", "socks5"} {
		c = validCtlConfig(t, t.TempDir())
		c.Egress.Transport = tr
		if err := c.Validate(); err != nil {
			t.Errorf("transport %q should validate: %v", tr, err)
		}
	}
	for _, tr := range []string{"single-host", "split", "grpc", ""} {
		c = validCtlConfig(t, t.TempDir())
		c.Egress.Transport = tr
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "egress.transport") {
			t.Errorf("transport %q must be rejected as registration transport, got %v", tr, err)
		}
	}
	c = validCtlConfig(t, t.TempDir())
	c.Egress.Profile = "weird"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "egress.profile") {
		t.Errorf("unknown profile must be rejected, got %v", err)
	}
	// Optional hy2_host populates DNS SANs when set and stays nil when omitted.
	c = validCtlConfig(t, t.TempDir())
	if got := c.HY2DNSNames(); got != nil {
		t.Errorf("empty hy2_host should yield nil DNSNames, got %v", got)
	}
	c.Egress.HY2Host = "egress.example.test"
	if err := c.Validate(); err != nil {
		t.Errorf("valid hy2_host should validate: %v", err)
	}
	if got := c.HY2DNSNames(); len(got) != 1 || got[0] != "egress.example.test" {
		t.Errorf("HY2DNSNames = %v, want [egress.example.test]", got)
	}
	for _, bad := range []string{"Egress.Example.Test", "192.0.2.1", "https://egress.example.test", "egress.example.test:443", " egress.example.test", strings.Repeat("a", 254)} {
		c = validCtlConfig(t, t.TempDir())
		c.Egress.HY2Host = bad
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "egress.hy2_host") {
			t.Errorf("invalid hy2_host %q must be rejected, got %v", bad, err)
		}
	}
}

func TestCtlConfigTimeoutAndMiscValidation(t *testing.T) {
	// Auth timeout must be <= 2000 ms (docs: bounded timeout, SHOULD <= 2s).
	c := validCtlConfig(t, t.TempDir())
	c.Control.AuthTimeoutMS = 2001
	c.Control.RequestTimeoutMS = 5000
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "auth_timeout_ms") {
		t.Fatalf("expected auth timeout error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Identity.ProxyUID = c.Identity.CtlUID
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("expected UID separation error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Secrets.ServiceTokenFile = c.Secrets.MetricsTokenFile
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Fatalf("expected distinct token files error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Egress.NodeID = "bad node id!"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "node_id") {
		t.Fatalf("expected node id error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Stats.HY2PollURL = "http://127.0.0.1:21090/other"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "path must be /traffic") {
		t.Fatalf("expected poll path error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Stats.GOSTPollURL = "http://0.0.0.0:21091/metrics"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("expected loopback poll URL error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.TLS.DrainMode = "forever"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "drain_mode") {
		t.Fatalf("expected drain mode error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Debug.PprofBind = "0.0.0.0:6060"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "pprof_bind") {
		t.Fatalf("expected pprof loopback error, got %v", err)
	}
	c = validCtlConfig(t, t.TempDir())
	c.Debug.PprofBind = "127.0.0.1:6060"
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback pprof should validate: %v", err)
	}
}

func TestLoadCtlConfigStrictTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "egress-ctl.toml")
	content := `
[identity]
proxy_uid = 10002
[secrets]
service_token_file = "` + filepath.ToSlash(filepath.Join(dir, "svc")) + `"
metrics_token_file = "` + filepath.ToSlash(filepath.Join(dir, "met")) + `"
[control]
base_url = "http://127.0.0.1:8002"
[egress]
node_id = "egress-1"
overlay_ipv4 = "100.64.0.5"
[paths]
runtime_dir = "` + filepath.ToSlash(filepath.Join(dir, "run")) + `"
tls_dir = "` + filepath.ToSlash(filepath.Join(dir, "tls")) + `"
state_dir = "` + filepath.ToSlash(filepath.Join(dir, "state")) + `"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadCtlConfig(path)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if cfg.Control.AuthTimeoutMS != 1000 || cfg.Stats.HY2PollURL != "http://127.0.0.1:21090/traffic" {
		t.Fatalf("defaults not applied: %+v", cfg.Control)
	}
	// Unknown keys are rejected (secrets must never be embedded in TOML).
	bad := path + ".bad"
	badContent := strings.Replace(content, "[secrets]\n", "[secrets]\nservice_token = \"inline-secret\"\n", 1)
	if err := os.WriteFile(bad, []byte(badContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCtlConfig(bad); err == nil || !strings.Contains(err.Error(), "unknown keys") {
		t.Fatalf("expected unknown-key rejection, got %v", err)
	}
}

func TestTokenFileParsing(t *testing.T) {
	dir := t.TempDir()
	p := tokenFile(t, dir, "tok", "# comment\n\n"+strings.Repeat("x", 40)+"\n"+strings.Repeat("y", 36)+"\n"+strings.Repeat("x", 40)+"\n")
	toks, err := LoadTokenFile(p, 32)
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) != 2 || toks[0] != strings.Repeat("x", 40) || toks[1] != strings.Repeat("y", 36) {
		t.Fatalf("unexpected tokens: %v", toks)
	}
	short := tokenFile(t, dir, "short", "too-short\n")
	if _, err := LoadTokenFile(short, 32); err == nil {
		t.Fatal("short token must be rejected")
	}
	empty := tokenFile(t, dir, "empty", "# only comments\n\n")
	if _, err := LoadTokenFile(empty, 32); err == nil {
		t.Fatal("empty token file must be rejected")
	}
	if _, err := LoadTokenFile(filepath.Join(dir, "missing"), 32); err == nil {
		t.Fatal("missing token file must error")
	}
}

func TestDefaultConfigsValidate(t *testing.T) {
	c := DefaultCtlConfig()
	c.Paths.RuntimeDir = "/run/ownmesh/egress"
	c.Paths.TLSDir = "/var/lib/ownmesh/egress-tls"
	c.Paths.StateDir = "/var/lib/ownmesh/egress-state"
	c.Secrets.ServiceTokenFile = "/run/secrets/egress.service_token"
	c.Secrets.MetricsTokenFile = "/run/secrets/egress.metrics_token"
	c.Egress.NodeID = "egress-1"
	c.Egress.OverlayIPv4 = "100.64.0.5"
	c.ApplyDerived()
	if err := c.Validate(); err != nil {
		t.Fatalf("default ctl config invalid: %v", err)
	}
	p := DefaultProxyConfig()
	p.Binaries.HY2 = "/usr/local/bin/hysteria"
	p.Binaries.GOST = "/usr/local/bin/gost"
	p.Listeners.OverlayIP = "100.64.0.5"
	p.ApplyDerived()
	if err := p.Validate(); err != nil {
		t.Fatalf("default proxy config invalid: %v", err)
	}
}

func TestProxyConfigRules(t *testing.T) {
	validProxy := func(t *testing.T) *ProxyConfig {
		dir := t.TempDir()
		c := DefaultProxyConfig()
		c.Paths.RuntimeDir = filepath.Join(dir, "run")
		c.Paths.HY2CertFile = filepath.Join(dir, "tls", "hy2", "cert.pem")
		c.Paths.HY2KeyFile = filepath.Join(dir, "tls", "hy2", "key.pem")
		c.Binaries.HY2 = "/usr/local/bin/hysteria"
		c.Binaries.GOST = "/usr/local/bin/gost"
		c.Listeners.OverlayIP = "100.64.0.5"
		c.ApplyDerived()
		return c
	}
	if err := validProxy(t).Validate(); err != nil {
		t.Fatalf("valid proxy config rejected: %v", err)
	}
	// HY2 public listener: wildcard (v4 or v6) or public unicast only.
	for _, raw := range []string{"0.0.0.0:443", "[::]:443", "1.1.1.1:443"} {
		c := validProxy(t)
		c.Listeners.HY2Listen = raw
		if err := c.Validate(); err != nil {
			t.Fatalf("hy2 listen %q should be allowed: %v", raw, err)
		}
	}
	// A bare ":8443" (omitted host) is rejected: binds must name the wildcard
	// explicitly (0.0.0.0 or ::).
	{
		c := validProxy(t)
		c.Listeners.HY2Listen = ":8443"
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "missing host") {
			t.Fatalf("implicit wildcard hy2 listen must be rejected, got %v", err)
		}
	}
	for _, raw := range []string{"127.0.0.1:443", "100.64.0.5:443", "10.0.0.5:443", "169.254.1.1:443", "192.168.1.1:443", "224.0.0.1:443", "fd7a:115c:a1e0::5:443"} {
		c := validProxy(t)
		c.Listeners.HY2Listen = raw
		if err := c.Validate(); err == nil {
			t.Fatalf("hy2 listen %q must be rejected (overlay identity != public wildcard bind)", raw)
		}
	}
	cases := []struct {
		name    string
		mutate  func(c *ProxyConfig)
		wantErr string
	}{
		{"overlay wildcard", func(c *ProxyConfig) { c.Listeners.OverlayIP = "0.0.0.0" }, "overlay_ip"},
		{"overlay public", func(c *ProxyConfig) { c.Listeners.OverlayIP = "203.0.113.5" }, "overlay_ip"},
		{"overlay v6", func(c *ProxyConfig) { c.Listeners.OverlayIP = "fd7a:115c:a1e0::5" }, "IPv4"},
		{"hy2 stats wildcard", func(c *ProxyConfig) { c.Stats.HY2StatsBind = "0.0.0.0:21090" }, "127.0.0.1"},
		{"gost stats wildcard", func(c *ProxyConfig) { c.Stats.GOSTStatsBind = "0.0.0.0:21091" }, "127.0.0.1"},
		{"stats same port", func(c *ProxyConfig) { c.Stats.GOSTStatsBind = "127.0.0.1:21090" }, "different ports"},
		{"resolver loopback", func(c *ProxyConfig) { c.EgressResolver = "127.0.0.53:53" }, "public unicast"},
		{"resolver private", func(c *ProxyConfig) { c.EgressResolver = "10.0.0.1:53" }, "public unicast"},
		{"resolver wrong port", func(c *ProxyConfig) { c.EgressResolver = "1.1.1.1:5353" }, "port 53"},
		{"config dir outside proxy dir", func(c *ProxyConfig) { c.Paths.ConfigDir = "/tmp/evil" }, "config_dir"},
		{"ctl uid equals proxy uid", func(c *ProxyConfig) { c.Identity.CtlUID = c.Identity.ProxyUID }, "must differ"},
		{"empty hy2 binary", func(c *ProxyConfig) { c.Binaries.HY2 = "" }, "binaries.hy2"},
		{"bad reload mode", func(c *ProxyConfig) { c.Reload.Mode = "explode" }, "reload.mode"},
		{"zero socks port", func(c *ProxyConfig) { c.Listeners.SOCKSPort = 0 }, "socks_port"},
		{"bad relay range", func(c *ProxyConfig) { c.Listeners.RelayPortMin = 22000; c.Listeners.RelayPortMax = 21000 }, "relay_port_min"},
		{"hy2 listen missing host", func(c *ProxyConfig) { c.Listeners.HY2Listen = "443" }, "host:port"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validProxy(t)
			tc.mutate(c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
	// SOCKS bind is derived from the adopted overlay IP only.
	c := validProxy(t)
	if got := c.SOCKSBind(); got != "100.64.0.5:21080" {
		t.Fatalf("SOCKSBind = %q", got)
	}
}

func TestStatsAuthLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stats-auth.json")
	sa, created, err := EnsureStatsAuth(path, "127.0.0.1:21090", "127.0.0.1:21091", 0)
	if err != nil || !created {
		t.Fatalf("ensure create: %v created=%v", err, created)
	}
	if len(sa.HY2.Secret) != 64 || len(sa.GOST.Password) != 64 || sa.HY2.Secret == sa.GOST.Password {
		t.Fatalf("secrets malformed or not independent")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Fatalf("stats-auth mode = %o, want 0640 (Linux-only POSIX permission assertion)", info.Mode().Perm())
	}
	// Second call is stable.
	sa2, created2, err := EnsureStatsAuth(path, "127.0.0.1:21090", "127.0.0.1:21091", 0)
	if err != nil || created2 || sa2.HY2.Secret != sa.HY2.Secret {
		t.Fatalf("ensure should reuse existing descriptor: err=%v created=%v", err, created2)
	}
	// Changed ports regenerate secrets.
	sa3, created3, err := EnsureStatsAuth(path, "127.0.0.1:31090", "127.0.0.1:31091", 0)
	if err != nil || !created3 || sa3.HY2.Secret == sa.HY2.Secret {
		t.Fatalf("port change should regenerate descriptor: err=%v created=%v", err, created3)
	}
	if _, err := LoadStatsAuth(path); err != nil {
		t.Fatalf("load: %v", err)
	}
	// Redaction never reveals secrets.
	red := sa3.Redacted()
	if red.HY2.Secret != "[REDACTED]" || red.GOST.Password != "[REDACTED]" {
		t.Fatalf("redaction failed: %+v", red)
	}
	// Wildcard listeners are rejected.
	if _, _, err := EnsureStatsAuth(path, "0.0.0.0:21090", "127.0.0.1:21091", 0); err == nil {
		t.Fatal("wildcard stats listener must be rejected")
	}
	// Corrupt file fails loading.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStatsAuth(path); err == nil {
		t.Fatal("corrupt stats-auth file must fail")
	}
}

func TestNonPublicRangesCoverRequiredDestinations(t *testing.T) {
	needV4 := []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"}
	for _, n := range needV4 {
		if !containsString(NonPublicV4, n) {
			t.Errorf("NonPublicV4 missing %s", n)
		}
	}
	needV6 := []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}
	for _, n := range needV6 {
		if !containsString(NonPublicV6, n) {
			t.Errorf("NonPublicV6 missing %s", n)
		}
	}
	if IsPublicUnicastIP(mustIP("169.254.169.254")) {
		t.Error("metadata IP must not be public")
	}
	if IsPublicUnicastIP(mustIP("100.64.0.5")) || IsPublicUnicastIP(mustIP("fd7a:115c:a1e0::1")) {
		t.Error("overlay addresses must not be public")
	}
	if !IsPublicUnicastIP(mustIP("1.1.1.1")) || !IsPublicUnicastIP(mustIP("2606:4700:4700::1111")) {
		t.Error("public unicast addresses misclassified")
	}
	if !(func() bool { c := validCtlConfig(t, t.TempDir()); return c.Stats.HY2PollURLHost() == "127.0.0.1:21090" })() {
		t.Error("HY2PollURLHost mismatch")
	}
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
