package proxycfg

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
)

const testHelper = "/opt/ownmesh/ownmesh-hy2-auth"

func setupProxy(t *testing.T) (*config.ProxyConfig, *config.StatsAuth) {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultProxyConfig()
	cfg.Paths.RuntimeDir = filepath.Join(dir, "run")
	cfg.Paths.HY2CertFile = filepath.Join(dir, "tls", "hy2", "cert.pem")
	cfg.Paths.HY2KeyFile = filepath.Join(dir, "tls", "hy2", "key.pem")
	if err := os.MkdirAll(filepath.Join(dir, "tls", "hy2"), 0o750); err != nil {
		t.Fatal(err)
	}
	pair, err := tlsmgr.GeneratePair(tlsmgr.DefaultOptions("ownmesh-egress-hy2", nil, 365, time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Paths.HY2CertFile, pair.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Paths.HY2KeyFile, pair.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Binaries.HY2 = "/usr/local/bin/hysteria"
	cfg.Binaries.GOST = "/usr/local/bin/gost"
	cfg.Listeners.OverlayIP = "100.64.0.5"
	cfg.ApplyDerived()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test proxy config invalid: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.Paths.RuntimeDir, "proxy"), 0o750); err != nil {
		t.Fatal(err)
	}
	sa, _, err := config.EnsureStatsAuth(cfg.Paths.StatsAuthFile, cfg.Stats.HY2StatsBind, cfg.Stats.GOSTStatsBind, 0)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, sa
}

func TestMappedIPv6DoesNotDenyAllIPv4(t *testing.T) {
	// Reproduce the pinned Hysteria matcher, including its net.IP behavior.
	_, prefix, err := net.ParseCIDR("::ffff:0:0/96")
	if err != nil || !prefix.Contains(net.ParseIP("192.31.196.23")) {
		t.Fatal("re-evaluate pinned Hysteria mapped CIDR semantics")
	}
	expr := HY2ACLMatch([]int{25})[0]
	if strings.Contains(expr, "::ffff:0:0/96") ||
		!strings.Contains(expr, `dst.host contains ":" && cidr("0.0.0.0/0")`) ||
		!strings.Contains(expr, `dst.ipv6 contains "."`) {
		t.Fatal("mapped-address rule must discriminate between native IPv4 and IPv6 literals")
	}
}

func TestRenderHY2ForcedAuthAndACL(t *testing.T) {
	cfg, sa := setupProxy(t)
	r, err := Render(cfg, sa, testHelper)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(r.HY2YAML, &doc); err != nil {
		t.Fatalf("HY2 YAML invalid: %v", err)
	}
	auth, _ := doc["auth"].(map[string]any)
	if auth["type"] != "command" || auth["command"] != testHelper {
		t.Fatalf("HY2 auth must be forced to command helper %q, got %v", testHelper, auth)
	}
	if doc["listen"] != "0.0.0.0:443" {
		t.Fatalf("HY2 listen = %v", doc["listen"])
	}
	tlsDoc, _ := doc["tls"].(map[string]any)
	if tlsDoc["cert"] != cfg.Paths.HY2CertFile || tlsDoc["key"] != cfg.Paths.HY2KeyFile {
		t.Fatalf("HY2 TLS paths wrong: %v", tlsDoc)
	}
	ts, _ := doc["trafficStats"].(map[string]any)
	if ts["listen"] != "127.0.0.1:21090" || ts["secret"] != sa.HY2.Secret {
		t.Fatal("HY2 trafficStats mismatch")
	}
	// Must not contain control-plane tokens or credentials.
	if strings.Contains(string(r.HY2YAML), "service_token") || strings.Contains(string(r.HY2YAML), "metrics_token") {
		t.Fatal("HY2 config must never contain control tokens")
	}
	// ACL: reject non-public/blocked ports before final direct rule.
	aclDoc, _ := doc["acl"].(map[string]any)
	rules, _ := aclDoc["rules"].([]any)
	if len(rules) != 3 {
		t.Fatalf("expected 3 ACL rules, got %d", len(rules))
	}
	r0, _ := rules[0].(map[string]any)
	r1, _ := rules[1].(map[string]any)
	r2, _ := rules[2].(map[string]any)
	if r0["outbound"] != "reject" || r1["outbound"] != "reject" || r2["outbound"] != "direct" {
		t.Fatalf("ACL rule order wrong: %v", rules)
	}
	if _, hasMatch := r2["match"]; hasMatch {
		t.Fatalf("final direct rule must be unconditional: %v", r2)
	}
	m0, _ := r0["match"].(string)
	for _, cidr := range []string{`cidr("127.0.0.0/8")`, `cidr("10.0.0.0/8")`, `cidr("172.16.0.0/12")`, `cidr("192.168.0.0/16")`, `cidr("169.254.0.0/16")`, `cidr("100.64.0.0/10")`, `cidr("224.0.0.0/4")`, `cidr("::1/128")`, `cidr("fc00::/7")`, `cidr("fe80::/10")`, `cidr("ff00::/8")`} {
		if !strings.Contains(m0, cidr) {
			t.Errorf("HY2 ACL address reject expression missing %s", cidr)
		}
	}
	m1, _ := r1["match"].(string)
	for _, p := range []string{"dst.port == 25", "dst.port == 465", "dst.port == 587"} {
		if !strings.Contains(m1, p) {
			t.Errorf("HY2 ACL port reject expression missing %s: %s", p, m1)
		}
	}
	resolver, _ := doc["resolver"].(map[string]any)
	if resolver["type"] != "udp" {
		t.Fatalf("HY2 resolver wrong: %v", resolver)
	}
	udp, _ := resolver["udp"].(map[string]any)
	if udp["addr"] != "1.1.1.1:53" {
		t.Fatalf("HY2 resolver addr = %v (must use public resolver, not loopback stub)", udp["addr"])
	}

}

func TestRenderGOSTForcedAuthAndOverlayOnlyBinds(t *testing.T) {
	cfg, sa := setupProxy(t)
	r, err := Render(cfg, sa, testHelper)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(r.GOSTYAML, &doc); err != nil {
		t.Fatalf("GOST YAML invalid: %v", err)
	}
	if strings.Contains(string(r.GOSTYAML), "0.0.0.0") {
		t.Fatal("GOST config must never bind a wildcard address")
	}
	services, _ := doc["services"].([]any)
	if len(services) != 1 {
		t.Fatalf("expected one GOST service, got %d", len(services))
	}
	svc, _ := services[0].(map[string]any)
	if svc["name"] != GOSTServiceName || svc["addr"] != "100.64.0.5:21080" {
		t.Fatalf("GOST service name/addr wrong: %v %v", svc["name"], svc["addr"])
	}
	if svc["resolver"] != GOSTResolverName {
		t.Fatalf("GOST service resolver = %v", svc["resolver"])
	}
	handler, _ := svc["handler"].(map[string]any)
	if handler["type"] != "socks5" || handler["auther"] != GOSTAutherName {
		t.Fatalf("GOST handler auth not forced: %v", handler)
	}
	md, _ := handler["metadata"].(map[string]any)
	if md["udp"] != true || md["bind"] != false || md["publicAddr"] != "100.64.0.5" {
		t.Fatalf("GOST metadata wrong: %v", md)
	}
	if md["udp.bindRange.min"] != 21100 || md["udp.bindRange.max"] != 21199 {
		t.Fatalf("GOST UDP relay range metadata wrong (must be flat dotted keys): %v", md)
	}
	listener, _ := svc["listener"].(map[string]any)
	if listener["type"] != "tcp" {
		t.Fatalf("GOST listener wrong: %v", listener)
	}
	authers, _ := doc["authers"].([]any)
	a0, _ := authers[0].(map[string]any)
	plugin, _ := a0["plugin"].(map[string]any)
	if a0["name"] != GOSTAutherName || plugin["type"] != "grpc" || plugin["addr"] != "unix://"+cfg.Paths.GOSTAuthSocket {
		t.Fatalf("GOST auther plugin wrong: %v", a0)
	}
	met, _ := doc["metrics"].(map[string]any)
	if met["addr"] != "127.0.0.1:21091" || met["path"] != "/metrics" {
		t.Fatal("GOST metrics service mismatch")
	}
	mauth, _ := met["auth"].(map[string]any)
	if mauth["username"] != "ownmesh" || mauth["password"] != sa.GOST.Password {
		t.Fatal("GOST metrics auth mismatch")
	}
	resolvers, _ := doc["resolvers"].([]any)
	res0, _ := resolvers[0].(map[string]any)
	ns, _ := res0["nameservers"].([]any)
	ns0, _ := ns[0].(map[string]any)
	if ns0["addr"] != "1.1.1.1:53" {
		t.Fatalf("GOST resolver wrong: %v", ns0)
	}
}

func TestValidationFailsClosedOnTamperedConfigs(t *testing.T) {
	cfg, sa := setupProxy(t)
	r, err := Render(cfg, sa, testHelper)
	if err != nil {
		t.Fatal(err)
	}
	hy2 := string(r.HY2YAML)
	tamperedHY2 := []struct {
		name string
		yaml string
	}{
		{"weakened ACL", strings.Replace(hy2, "outbound: reject", "outbound: direct", 1)},
		{"password auth instead of command", strings.Replace(hy2, "type: command", "type: password", 1)},
		{"helper path changed", strings.Replace(hy2, testHelper, "/bin/true", 1)},
		{"password auth block", strings.Replace(hy2, "auth:\n    command:", "auth:\n    type: password\n    password: x\n    unused:", 1)},
		{"missing trafficStats secret", strings.Replace(hy2, "secret: "+sa.HY2.Secret, `secret: ""`, 1)},
	}
	for _, tc := range tamperedHY2 {
		if err := ValidateHY2Config([]byte(tc.yaml), testHelper, cfg); err == nil {
			t.Errorf("HY2 tamper %q must fail validation", tc.name)
		}
	}
	gost := string(r.GOSTYAML)
	tamperedGOST := []struct {
		name string
		yaml string
	}{
		{"empty metrics password", strings.Replace(gost, sa.GOST.Password, "", 1)},
		{"UDP range missing", strings.Replace(gost, "udp.bindRange.max:", "ignored:", 1)},
		{"UDP public address mismatch", strings.Replace(gost, "publicAddr: 100.64.0.5", "publicAddr: 0.0.0.0", 1)},
		{"skipauth injection", strings.Replace(gost, "udp: true", "skipauth: true", 1)},
		{"remove auther reference", strings.Replace(gost, "auther: ownmesh-auther", "auther: \"\"", 1)},
		{"plugin type http", strings.Replace(gost, "type: grpc", "type: http", 1)},
		{"plugin wrong socket", strings.Replace(gost, "unix://"+cfg.Paths.GOSTAuthSocket, "http://127.0.0.1:1234", 1)},
		{"wildcard socks listener", strings.Replace(gost, "100.64.0.5:21080", "0.0.0.0:21080", 1)},
		{"wildcard metrics", strings.Replace(gost, "127.0.0.1:21091", "0.0.0.0:21091", 1)},
		{"listener type not tcp", strings.Replace(gost, "type: tcp", "type: udp", 1)},
	}
	for _, tc := range tamperedGOST {
		if err := ValidateGOSTConfig([]byte(tc.yaml), cfg, r.GostGRPCAddr); err == nil {
			t.Errorf("GOST tamper %q must fail validation", tc.name)
		}
	}
	if err := ValidateGOSTConfig([]byte("not: [valid"), cfg, r.GostGRPCAddr); err == nil {
		t.Error("invalid YAML must fail validation")
	}
}

func TestRenderRejectsBadInputs(t *testing.T) {
	cfg, sa := setupProxy(t)
	if _, err := Render(cfg, nil, testHelper); err == nil {
		t.Fatal("nil stats auth must fail")
	}
	bad := *sa
	bad.HY2.Listen = "127.0.0.1:31090"
	if _, err := Render(cfg, &bad, testHelper); err == nil {
		t.Fatal("stats auth listen mismatch must fail")
	}
	for _, name := range []string{"", "relative/ownmesh-hy2-auth", "/opt/egress-proxy", "/opt/../ownmesh-hy2-auth"} {
		if _, err := Render(cfg, sa, name); err == nil {
			t.Errorf("invalid helper path accepted: %q", name)
		}
	}
}

func TestWriteArtifactsAndChildSpecs(t *testing.T) {
	cfg, sa := setupProxy(t)
	r, err := Render(cfg, sa, testHelper)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteArtifacts(cfg, r); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{r.HY2ConfigPath, r.GOSTConfigPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("artifact missing %s: %v", p, err)
		}
	}
	if runtime.GOOS != "windows" {
		check := func(p string, want os.FileMode) {
			t.Helper()
			fi, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != want {
				t.Errorf("%s mode = %o, want %o", p, fi.Mode().Perm(), want)
			}
		}
		check(cfg.Paths.ConfigDir, 0o700)
		check(r.HY2ConfigPath, 0o400)
		check(r.GOSTConfigPath, 0o400)
	}
	// Configs contain the ephemeral stats secrets (0400/0600 proxy-only files).
	hy2, _ := os.ReadFile(r.HY2ConfigPath)
	if !strings.Contains(string(hy2), sa.HY2.Secret) {
		t.Error("HY2 config missing trafficStats secret")
	}
	// No shell script or other executable may be created in the writable runtime.
	if entries, err := os.ReadDir(cfg.Paths.ConfigDir); err != nil || len(entries) != 2 {
		t.Fatal("expected exactly two generated configuration files")
	}
	specs := ChildSpecs(cfg, r)
	if len(specs) != 2 {
		t.Fatalf("expected 2 child specs, got %d", len(specs))
	}
	if specs[0].Name != "hy2" || specs[0].Path != cfg.Binaries.HY2 || strings.Join(specs[0].Args, " ") != "server -c "+r.HY2ConfigPath {
		t.Fatalf("hy2 child spec wrong: %+v", specs[0])
	}
	if specs[1].Name != "gost" || specs[1].Path != cfg.Binaries.GOST || strings.Join(specs[1].Args, " ") != "-C "+r.GOSTConfigPath {
		t.Fatalf("gost child spec wrong: %+v", specs[1])
	}
	if strings.Join(specs[0].Env, " ") != "HYSTERIA_DISABLE_UPDATE_CHECK=true HYSTERIA_LOG_LEVEL=warn OWNMESH_HY2_AUTH_SOCKET="+cfg.Paths.AuthSocket || len(specs[1].Env) != 0 {
		t.Fatal("only Hysteria receives the helper socket and explicit runtime settings")
	}
	if specs[0].Dir != cfg.Paths.ProxyDir || specs[1].Dir != cfg.Paths.ProxyDir {
		t.Fatalf("child working dirs must be proxy_dir: %+v", specs)
	}
}

func TestCheckHY2KeyReadable(t *testing.T) {
	cfg, sa := setupProxy(t)
	_ = sa
	pair, err := CheckHY2KeyReadable(cfg)
	if err != nil || !pair.IsP256() {
		t.Fatalf("expected readable P-256 pair: %v", err)
	}
	if err := os.WriteFile(cfg.Paths.HY2KeyFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckHY2KeyReadable(cfg); err == nil {
		t.Fatal("corrupt key must fail clearly")
	}
	if err := os.Remove(cfg.Paths.HY2KeyFile); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckHY2KeyReadable(cfg); err == nil || !strings.Contains(err.Error(), "hy2") {
		t.Fatalf("missing key error should mention hy2: %v", err)
	}
}
