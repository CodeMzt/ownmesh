package metrics

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/stats"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
)

type fakeState struct {
	phase  string
	active bool
	tls    TLSInfo
	pkt    *stats.Packet
	pktErr error
}

func (f *fakeState) RegistrationPhase() (string, bool) { return f.phase, f.active }
func (f *fakeState) TLSInfo() TLSInfo                  { return f.tls }
func (f *fakeState) TrafficPacket(time.Time) (stats.Packet, error) {
	if f.pkt == nil {
		if f.pktErr != nil {
			return stats.Packet{}, f.pktErr
		}
		return stats.Packet{}, stats.ErrNoSamples
	}
	return *f.pkt, nil
}

func TestRegistryRender(t *testing.T) {
	now := time.Unix(1765000000, 0)
	reg := NewRegistry("1.0.0-test", func() time.Time { return now })
	reg.Goroutines = func() int { return 7 }
	fs := &fakeState{
		phase: "registered", active: true,
		tls: TLSInfo{
			HY2Pin: "hy2pin", HY2NotAfter: now.Add(24 * time.Hour),
			MetricsPin: "metricspin", MetricsNotAfter: now.Add(48 * time.Hour),
			StagedHY2Pin: "stagedpin", PendingRetire: 1,
		},
		pkt: &stats.Packet{
			At: now.Unix(), Generation: "gen", Clock: 12.5,
			Counters: stats.Counters{
				HY2:   map[string]stats.ByteCounters{"dev-1": {Tx: 100, Rx: 40}},
				Socks: map[string]stats.ByteCounters{"100.64.0.9": {Tx: 7, Rx: 3}},
			},
		},
	}
	reg.State = fs
	reg.AuthAttempt("hy2", "allowed", 10*time.Millisecond)
	reg.AuthAttempt("hy2", "allowed", 20*time.Millisecond)
	reg.AuthAttempt("hy2", "denied", 5*time.Millisecond)
	reg.AuthAttempt("socks", "error", 5*time.Millisecond)
	reg.RegistrationAttempt("success")
	reg.TLSRenewal("failure")
	reg.StatsPoll("hy2", "success")

	out1 := reg.Render()
	out2 := reg.Render()
	if out1 != out2 {
		t.Fatal("Render must be deterministic")
	}
	wants := []string{
		"ownmesh_egress_uptime_seconds 0",
		`ownmesh_egress_build_info{service="egress-ctl",version="1.0.0-test"} 1`,
		`ownmesh_egress_auth_requests_total{protocol="hy2",outcome="allowed"} 2`,
		`ownmesh_egress_auth_requests_total{protocol="hy2",outcome="denied"} 1`,
		`ownmesh_egress_auth_requests_total{protocol="socks",outcome="error"} 1`,
		`ownmesh_egress_auth_requests_total{protocol="socks",outcome="allowed"} 0`,
		`ownmesh_egress_auth_request_duration_seconds_count{protocol="hy2"} 3`,
		`ownmesh_egress_registration_phase{phase="registered"} 1`,
		`ownmesh_egress_registration_phase{phase="pending"} 0`,
		`ownmesh_egress_registration_active 1`,
		`ownmesh_egress_registration_attempts_total{outcome="success"} 1`,
		`ownmesh_egress_proxy_tx_bytes{protocol="hy2"} 100`,
		`ownmesh_egress_proxy_rx_bytes{protocol="hy2"} 40`,
		`ownmesh_egress_proxy_tx_bytes{protocol="socks"} 7`,
		`ownmesh_egress_proxy_stats_stale{protocol="hy2"} 0`,
		`ownmesh_egress_proxy_counters{protocol="hy2"} 1`,
		`ownmesh_egress_tls_spki_info{pair="hy2",spki_sha256="hy2pin"} 1`,
		`ownmesh_egress_tls_spki_info{pair="metrics",spki_sha256="metricspin"} 1`,
		`ownmesh_egress_tls_cert_not_after_timestamp_seconds{pair="hy2"} 1765086400`,
		`ownmesh_egress_tls_staged_pin{pair="hy2"} 1`,
		`ownmesh_egress_tls_pending_retire_pins 1`,
		`ownmesh_egress_tls_renewals_total{outcome="failure"} 1`,
		`ownmesh_egress_goroutines 7`,
	}
	for _, w := range wants {
		if !strings.Contains(out1, w) {
			t.Errorf("metrics output missing %q\n%s", w, out1)
		}
	}
	// Every non-comment line must be a valid Prometheus sample with a numeric value.
	sc := bufio.NewScanner(strings.NewReader(out1))
	lines := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines++
		idx := strings.LastIndexByte(line, ' ')
		if idx <= 0 {
			t.Fatalf("malformed metric line: %q", line)
		}
		val := line[idx+1:]
		if val == "" || (val[0] < '0' || val[0] > '9') && val[0] != '-' {
			t.Fatalf("non-numeric metric value in %q", line)
		}
	}
	if lines < 20 {
		t.Fatalf("too few metric samples: %d", lines)
	}
	// Stale when sampler packet is absent.
	fs.pkt = nil
	stale := reg.Render()
	if !strings.Contains(stale, `ownmesh_egress_proxy_stats_stale{protocol="hy2"} 1`) {
		t.Fatal("expected stale=1 without samples")
	}
	// Pending registration phase.
	reg.State = &fakeState{phase: "pending"}
	pending := reg.Render()
	if !strings.Contains(pending, `ownmesh_egress_registration_phase{phase="pending"} 1`) ||
		!strings.Contains(pending, "ownmesh_egress_registration_active 0") {
		t.Fatal("pending phase not rendered")
	}
}

func TestTokenAuthorized(t *testing.T) {
	tokens := []string{"token-one-0123456789abcdef0123456789", "token-two-0123456789abcdef0123456789"}
	good := []string{
		"Bearer token-one-0123456789abcdef0123456789",
		"Bearer token-two-0123456789abcdef0123456789",
	}
	for _, h := range good {
		if !TokenAuthorized(h, tokens) {
			t.Errorf("expected authorized for %q", h)
		}
	}
	bad := []string{
		"", "Bearer", "Bearer ", "Basic token-one-0123456789abcdef0123456789",
		"bearer token-one-0123456789abcdef0123456789",
		"Bearer token-one-0123456789abcdef0123456789x",
		"Bearer token-onX-0123456789abcdef0123456789",
		"Bearer wrong", "Token token-one-0123456789abcdef0123456789",
	}
	for _, h := range bad {
		if TokenAuthorized(h, tokens) {
			t.Errorf("expected unauthorized for %q", h)
		}
	}
	if TokenAuthorized("Bearer token-one-0123456789abcdef0123456789", nil) {
		t.Error("empty token set must never authorize")
	}
	// A service token must not be accepted when only metrics tokens are configured.
	if TokenAuthorized("Bearer service-token-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", tokens) {
		t.Error("independent tokens must not substitute")
	}
}

func writePairFiles(t *testing.T, dir string, p *tlsmgr.Pair) (string, string) {
	t.Helper()
	cert := filepath.Join(dir, "cert.pem")
	key := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cert, p.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, p.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func pinnedClient(pin string) *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // verification is done by SPKI pin below
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					cert, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return err
					}
					sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					if base64.RawURLEncoding.EncodeToString(sum[:]) != pin {
						return errors.New("SPKI pin mismatch")
					}
					return nil
				},
			},
		},
	}
}

func TestServerEndpointsAuthAndPin(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	pair, err := tlsmgr.GeneratePair(tlsmgr.DefaultOptions("ownmesh-egress-metrics", []string{"localhost"}, 365, now))
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writePairFiles(t, dir, pair)

	reg := NewRegistry("1.0.0-test", nil)
	reg.Goroutines = func() int { return 1 }
	fs := &fakeState{
		phase: "registered", active: true,
		pkt: &stats.Packet{
			At: time.Now().Unix(), Generation: "gen1", Clock: 3.5,
			Counters: stats.Counters{HY2: map[string]stats.ByteCounters{"dev-1": {Tx: 10, Rx: 20}}},
		},
	}
	reg.State = fs
	tokens := []string{strings.Repeat("M", 48)}
	srv, err := NewServer(ServerConfig{
		Bind: "127.0.0.1:0", CertFile: certFile, KeyFile: keyFile,
		MetricsTokens: tokens, Registry: reg, Version: "1.0.0-test",
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Shutdown(context.Background())

	base := "https://" + srv.Addr().String()
	client := pinnedClient(pair.Pin)

	// Wrong pin is rejected at TLS layer.
	badClient := pinnedClient("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if _, err := badClient.Get(base + "/healthz"); err == nil {
		t.Fatal("client with wrong pin must fail")
	}

	get := func(path, token string) (int, string, http.Header) {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(data), resp.Header
	}

	// /healthz needs no token and is lightweight.
	code, body, _ := get("/healthz", "")
	if code != 200 || !strings.Contains(body, `"status":"ok"`) || strings.Contains(body, "token") {
		t.Fatalf("healthz unexpected: %d %s", code, body)
	}
	// /metrics requires bearer metrics token.
	if code, _, _ := get("/metrics", ""); code != 401 {
		t.Fatalf("/metrics without token = %d, want 401", code)
	}
	if code, _, _ := get("/metrics", "wrong"); code != 401 {
		t.Fatalf("/metrics with wrong token = %d, want 401", code)
	}
	code, body, hdr := get("/metrics", tokens[0])
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") || hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("/metrics headers/status wrong: %d %v", code, hdr)
	}
	if !strings.Contains(body, "ownmesh_egress_auth_requests_total") || !strings.Contains(body, `ownmesh_egress_registration_phase{phase="registered"} 1`) {
		t.Fatalf("/metrics body missing expected series: %s", body)
	}
	// /traffic returns the sampler JSON and requires the same token.
	if code, _, _ := get("/traffic", ""); code != 401 {
		t.Fatalf("/traffic without token = %d, want 401", code)
	}
	code, body, _ = get("/traffic", tokens[0])
	if code != 200 {
		t.Fatalf("/traffic = %d %s", code, body)
	}
	var pkt stats.Packet
	if err := json.Unmarshal([]byte(body), &pkt); err != nil {
		t.Fatalf("/traffic JSON invalid: %v (%s)", err, body)
	}
	if pkt.Generation != "gen1" || pkt.Counters.HY2["dev-1"].Tx != 10 || pkt.Earlier == nil {
		t.Fatalf("unexpected traffic packet: %+v", pkt)
	}
	// No samples -> 503 with no-store.
	fs.pkt = nil
	if code, _, _ := get("/traffic", tokens[0]); code != 503 {
		t.Fatalf("/traffic without samples = %d, want 503", code)
	}
	// Unknown path 404, POST 405.
	if code, _, _ := get("/other", tokens[0]); code != 404 {
		t.Fatalf("unknown path = %d, want 404", code)
	}
	req, _ := http.NewRequest(http.MethodPost, base+"/metrics", strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer "+tokens[0])
	if resp, err := client.Do(req); err != nil || resp.StatusCode != 405 {
		t.Fatalf("POST /metrics should be 405, got %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}

	// Same-key renewal keeps the pin and ReloadCert serves the new certificate.
	renewed, err := tlsmgr.RenewCertSameKey(pair, tlsmgr.DefaultOptions("ownmesh-egress-metrics", []string{"localhost"}, 365, now.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Pin != pair.Pin {
		t.Fatal("same-key renewal must keep pin")
	}
	// Overwrite with renewed pair files and reload.
	if err := os.WriteFile(certFile, renewed.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := srv.ReloadCert(); err != nil {
		t.Fatalf("ReloadCert: %v", err)
	}
	leaf, err := srv.Leaf()
	if err != nil || !leaf.NotAfter.Equal(renewed.NotAfter) {
		t.Fatalf("served leaf not reloaded: %v", err)
	}
}

func TestServerBindRestrictions(t *testing.T) {
	dir := t.TempDir()
	pair, _ := tlsmgr.GeneratePair(tlsmgr.DefaultOptions("m", nil, 30, time.Now()))
	certFile, keyFile := writePairFiles(t, dir, pair)
	reg := NewRegistry("t", nil)
	mk := func(bind string, prefixes ...netip.Prefix) error {
		_, err := NewServer(ServerConfig{Bind: bind, CertFile: certFile, KeyFile: keyFile, MetricsTokens: []string{"t"}, Registry: reg, OverlayPrefixes: prefixes})
		return err
	}
	bad := []string{"0.0.0.0:9100", "[::]:9100", ":9100", "8.8.8.8:9100", "10.0.0.1:9100", "192.168.1.1:9100", "127.0.0.1", "localhost:9100"}
	for _, b := range bad {
		if err := mk(b); err == nil {
			t.Errorf("bind %q must be rejected", b)
		}
	}
	if err := mk("100.64.0.5:9100", netip.MustParsePrefix("100.64.0.0/10")); err != nil {
		t.Errorf("adopted overlay bind rejected: %v", err)
	}
	if err := mk("100.64.0.5:9100", netip.MustParsePrefix("100.64.1.0/24")); err == nil {
		t.Error("overlay bind outside configured prefixes must be rejected")
	}
	if err := mk("127.0.0.1:9100"); err != nil {
		t.Errorf("loopback bind should be accepted for tests: %v", err)
	}
	// Missing tokens/cert material fails.
	if _, err := NewServer(ServerConfig{Bind: "127.0.0.1:9100", CertFile: certFile, KeyFile: keyFile, Registry: reg}); err == nil {
		t.Error("missing metrics tokens must fail")
	}
	if _, err := NewServer(ServerConfig{Bind: "127.0.0.1:9100", CertFile: filepath.Join(dir, "absent"), KeyFile: keyFile, MetricsTokens: []string{"t"}, Registry: reg}); err == nil {
		t.Error("missing certificate must fail")
	}
}

func TestPprofRejectsNonLoopback(t *testing.T) {
	if err := ServePprof(context.Background(), "0.0.0.0:6060", nil); err == nil {
		t.Fatal("pprof on wildcard must be rejected")
	}
	if err := ServePprof(context.Background(), "100.64.0.5:6060", nil); err == nil {
		t.Fatal("pprof on overlay must be rejected")
	}
}

func TestKickRequiresMetricsTokenAndConfirmation(t *testing.T) {
	var calls int
	s := Server{cfg: ServerConfig{MetricsTokens: []string{"valid"}, Kick: func(ctx context.Context, ids []string) error {
		if len(ids) != 1 || ids[0] != "dev_one~1" {
			t.Fatal("invalid session passed through")
		}
		calls++
		switch calls {
		case 1:
			return stats.ErrKickPending
		case 2:
			return errors.New("stats down")
		default:
			return nil
		}
	}}}
	for _, tc := range []struct {
		token, body string
		want        int
	}{
		{"other", `["dev_one~1"]`, 401},
		{"valid", `["*"]`, 400},
		{"valid", `["dev_one~1"]`, 202},
		{"valid", `["dev_one~1"]`, 503},
		{"valid", `["dev_one~1"]`, 200},
	} {
		req := httptest.NewRequest("POST", "/kick", strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("got %d, expected %d", w.Code, tc.want)
		}
	}
}
