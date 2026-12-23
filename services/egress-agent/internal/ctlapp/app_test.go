package ctlapp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authserver"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	authproto "github.com/ownmesh/ownmesh/services/egress-agent/internal/gostplugin/authproto"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxyctl"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/state"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/stats"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

const (
	svcToken   = "SERVICE-TOKEN-0123456789abcdef0123456789abcdef"
	metricsTok = "METRICS-TOKEN-0123456789abcdef0123456789abcdef"
	joinTok    = "JOIN-0123456789abcdef0123456789abcdef012345" // 43-char base64url
	goodDevice = "dev-1"
	goodCred   = "credential-GOOD-1"
)

// ---------- mock control plane ----------

type mockControl struct {
	mu           sync.Mutex
	token        string
	srv          *httptest.Server
	registerReqs []map[string]any
	authReqs     []map[string]any
	tlsCalls     []map[string]any
	pinSet       []string
	expectedJoin string
	joinConsumed bool
	registerFail int // fail the next N register calls with 503
	registerHits int
	authFail     int // fail the next N auth calls with 500
	authDelay    time.Duration
	rejectAuth   bool
}

func newMockControl(t *testing.T, joinToken string) *mockControl {
	t.Helper()
	m := &mockControl{token: svcToken, expectedJoin: joinToken}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.srv.Close)
	return m
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *mockControl) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+m.token {
		writeJSON(w, 401, map[string]any{"code": "service_auth_failed"})
		return
	}
	data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body map[string]any
	_ = json.Unmarshal(data, &body)
	switch r.URL.Path {
	case "/internal/v1/egress/auth":
		m.mu.Lock()
		m.authReqs = append(m.authReqs, body)
		delay := m.authDelay
		fail := m.authFail > 0
		if fail {
			m.authFail--
		}
		m.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if fail {
			writeJSON(w, 500, map[string]any{"code": "internal_error"})
			return
		}
		if body["username"] == goodDevice && body["password"] == goodCred {
			proto, _ := body["protocol"].(string)
			if proto == "hy2" || proto == "socks5" {
				writeJSON(w, 200, map[string]any{"ok": true, "device_id": goodDevice, "epoch": 7})
				return
			}
		}
		writeJSON(w, 200, map[string]any{"ok": false})
	case "/internal/v1/egress/register":
		m.mu.Lock()
		m.registerReqs = append(m.registerReqs, body)
		m.registerHits++
		fail := m.registerFail > 0
		if fail {
			m.registerFail--
		}
		m.mu.Unlock()
		if fail {
			writeJSON(w, 503, map[string]any{"code": "headscale_unavailable"})
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		j, _ := body["join_token"].(string)
		if j != m.expectedJoin || m.joinConsumed {
			writeJSON(w, 403, map[string]any{"code": "join_token_invalid"})
			return
		}
		// Mirror the control-plane validation: transport is hy2 | socks5 | both.
		if tr, _ := body["transport"].(string); tr != "hy2" && tr != "socks5" && tr != "both" {
			writeJSON(w, 422, map[string]any{"code": "validation_failed"})
			return
		}
		m.joinConsumed = true
		ip, _ := body["addresses"].(map[string]any)["ipv4"].(string)
		writeJSON(w, 200, map[string]any{
			"phase": "active", "subscription_rev": 4,
			"metrics_url": fmt.Sprintf("https://%s:%v/metrics", ip, body["metrics_port"]),
		})
	case "/internal/v1/egress/tls":
		m.mu.Lock()
		defer m.mu.Unlock()
		m.tlsCalls = append(m.tlsCalls, body)
		action, _ := body["action"].(string)
		pin, _ := body["spki_sha256"].(string)
		switch action {
		case "stage":
			if !containsStr(m.pinSet, pin) {
				m.pinSet = append(m.pinSet, pin)
			}
		case "retire":
			kept := m.pinSet[:0]
			for _, p := range m.pinSet {
				if p != pin {
					kept = append(kept, p)
				}
			}
			m.pinSet = append([]string(nil), kept...)
		default:
			writeJSON(w, 400, map[string]any{"code": "invalid_request"})
			return
		}
		writeJSON(w, 200, map[string]any{"pin_set": append([]string(nil), m.pinSet...), "subscription_rev": 10 + len(m.tlsCalls)})
	default:
		writeJSON(w, 404, map[string]any{"code": "not_found"})
	}
}

func (m *mockControl) snapshot() (regReqs []map[string]any, authReqs []map[string]any, tlsCalls []map[string]any, pins []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := func(in []map[string]any) []map[string]any {
		out := make([]map[string]any, len(in))
		copy(out, in)
		return out
	}
	return cp(m.registerReqs), cp(m.authReqs), cp(m.tlsCalls), append([]string(nil), m.pinSet...)
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// ---------- fake stats APIs (loopback) ----------

type fakeHY2Stats struct {
	mu       sync.Mutex
	tx, rx   uint64
	authFile string
	srv      *httptest.Server
}

func newFakeHY2Stats(t *testing.T, authFile string) *fakeHY2Stats {
	f := &fakeHY2Stats{tx: 1000, rx: 250, authFile: authFile}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sa, err := config.LoadStatsAuth(f.authFile)
		if err != nil || r.URL.Path != "/traffic" || r.Header.Get("Authorization") != sa.HY2.Secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		tx, rx := f.tx, f.rx
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]map[string]uint64{
			goodDevice: {"tx": tx, "rx": rx},
		})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func newFakeGOSTStats(t *testing.T, authFile string) (*httptest.Server, *sync.Mutex, *uint64) {
	t.Helper()
	var mu sync.Mutex
	var outBytes uint64 = 777
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sa, err := config.LoadStatsAuth(authFile)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != sa.GOST.Username || p != sa.GOST.Password || r.URL.Path != "/metrics" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		ob := outBytes
		mu.Unlock()
		fmt.Fprintf(w, "gost_service_transfer_output_bytes_total{client=\"100.64.0.9:41000\",service=\"ownmesh-socks5\"} %d\n", ob)
		fmt.Fprintf(w, "gost_service_transfer_input_bytes_total{client=\"100.64.0.9:41000\",service=\"ownmesh-socks5\"} 33\n")
	}))
	t.Cleanup(srv.Close)
	return srv, &mu, &outBytes
}

// ---------- fake proxy control.sock server (reload target) ----------

type fakeProxy struct {
	mu         sync.Mutex
	reloads    int
	failReload bool
	ln         net.Listener
}

func startFakeProxy(t *testing.T, sock string) *fakeProxy {
	t.Helper()
	ln, err := uds.Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeProxy{ln: ln}
	h := &proxyctl.Server{Handler: fakeProxyHandler{f}, ConnTimeout: 2 * time.Second}
	fl := uds.NewFilteredListener(ln, uds.Checker{AllowAny: true})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Serve(ctx, fl); close(done) }()
	t.Cleanup(func() { cancel(); _ = ln.Close(); <-done })
	return f
}

type fakeProxyHandler struct{ p *fakeProxy }

func (h fakeProxyHandler) Handle(_ context.Context, command string) proxyctl.Response {
	h.p.mu.Lock()
	defer h.p.mu.Unlock()
	switch command {
	case proxyctl.CmdReload:
		h.p.reloads++
		if h.p.failReload {
			return proxyctl.Response{OK: false, Command: "reload", Error: "tls_invalid: simulated failure"}
		}
		return proxyctl.Response{OK: true, Command: "reload", ReloadedAt: time.Now().UTC().Format(time.RFC3339), Mode: "hot"}
	case proxyctl.CmdStatus:
		return proxyctl.Response{OK: true, Command: "status", Mode: "hot"}
	default:
		return proxyctl.Response{OK: false, Command: command, Error: "unknown_command"}
	}
}

// ---------- harness ----------

type ctlHarness struct {
	t         *testing.T
	app       *App
	cfg       *config.CtlConfig
	mock      *mockControl
	dir       string
	logs      *bytes.Buffer
	logger    *logx.Logger
	proxyUID  atomic.Uint32
	fakeProxy *fakeProxy
	hy2Stats  *fakeHY2Stats
	gostStats *httptest.Server
	gostOutMu *sync.Mutex
	gostOut   *uint64
	cancel    context.CancelFunc
	done      chan error
}

func baseConfig(t *testing.T, dir string, ctlURL string, hy2URL, gostURL string) *config.CtlConfig {
	t.Helper()
	tokenFile := func(name, value string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c := config.DefaultCtlConfig()
	c.Paths.RuntimeDir = filepath.Join(dir, "run")
	c.Paths.TLSDir = filepath.Join(dir, "tls")
	c.Paths.StateDir = filepath.Join(dir, "state")
	c.Secrets.ServiceTokenFile = tokenFile("service.token", svcToken)
	c.Secrets.MetricsTokenFile = tokenFile("metrics.token", metricsTok)
	c.Secrets.JoinTokenFile = tokenFile("join.token", joinTok)
	c.Control.BaseURL = ctlURL
	c.Control.AuthTimeoutMS = 250
	c.Control.RequestTimeoutMS = 2000
	c.Egress.NodeID = "egress-test"
	c.Egress.Version = "1.0.0-test"
	c.Egress.OverlayIPv4 = "100.64.0.5"
	c.Egress.OverlayIPv6 = "fd7a:115c:a1e0::5"
	c.Egress.MetricsPort = testutil.FreeLocalPort(t)
	c.Egress.MetricsBind = "127.0.0.1"
	c.Egress.AllowLoopbackMetrics = true
	c.Stats.HY2PollURL = hy2URL
	c.Stats.GOSTPollURL = gostURL
	c.Stats.PollTimeoutMS = 500
	c.Stats.SampleIntervalMS = 100
	c.Registration.RetryMinMS = 40
	c.Registration.RetryMaxMS = 120
	c.TLS.DrainWaitS = 0
	c.TLS.DrainMode = "wait"
	c.TLS.ReloadTimeoutMS = 1500
	c.ApplyDerived()
	return c
}

func startHarness(t *testing.T, setup func(c *config.CtlConfig, m *mockControl), skipProxySetup bool) *ctlHarness {
	t.Helper()
	dir := testutil.ShortDir(t, "omctl-")
	authFile := filepath.Join(dir, "run", "stats-auth.json")
	hy2 := newFakeHY2Stats(t, authFile)
	gostSrv, gostMu, gostOut := newFakeGOSTStats(t, authFile)
	hy2URL := "http://" + hy2.srv.Listener.Addr().String() + "/traffic"
	gostURL := "http://" + gostSrv.Listener.Addr().String() + "/metrics"
	mock := newMockControl(t, joinTok)
	cfg := baseConfig(t, dir, mock.srv.URL, hy2URL, gostURL)
	if setup != nil {
		setup(cfg, mock)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("harness config invalid: %v", err)
	}
	h := &ctlHarness{t: t, cfg: cfg, mock: mock, dir: dir, hy2Stats: hy2, gostStats: gostSrv, gostOutMu: gostMu, gostOut: gostOut}
	h.logs = &bytes.Buffer{}
	h.logger = logx.New(h.logs, "egress-ctl", logx.LevelDebug)
	// Provider-created proxy/ subdirectory (0750 10002:ownmesh-egress in production).
	if err := os.MkdirAll(filepath.Join(cfg.Paths.RuntimeDir, "proxy"), 0o750); err != nil {
		t.Fatal(err)
	}
	if !skipProxySetup {
		h.fakeProxy = startFakeProxy(t, cfg.Paths.ControlSocket)
	}
	h.startApp()
	return h
}

func (h *ctlHarness) newApp() *App {
	h.t.Helper()
	app, err := New(h.cfg, h.logger, h.cfg.Egress.Version)
	if err != nil {
		h.t.Fatalf("New app: %v", err)
	}
	h.proxyUID.Store(uint32(h.cfg.Identity.ProxyUID))
	// Synthetic peer credential (tests run on Windows where SO_PEERCRED is
	// unavailable; Linux CI exercises the real SO_PEERCRED path in internal/uds).
	app.PeerProvider = uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
		return h.proxyUID.Load(), true, nil
	})
	app.Drainer = tlsmgr.RealDrain{}
	h.app = app
	return app
}

func (h *ctlHarness) startApp() {
	h.t.Helper()
	h.newApp()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() { h.done <- h.app.Run(ctx) }()
	// Wait for the metrics HTTPS server to answer /healthz.
	waitCtx, wcancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer wcancel()
	client := h.pinnedMetricsClient()
	lastErr := error(nil)
	for {
		req, _ := http.NewRequestWithContext(waitCtx, http.MethodGet, h.metricsBase()+"/healthz", nil)
		if resp, err := client.Do(req); err == nil {
			lastErr = nil
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		select {
		case err := <-h.done:
			h.t.Fatalf("app.Run exited early: %v\nlogs:\n%s", err, h.logs.String())
		case <-waitCtx.Done():
			h.t.Fatalf("metrics server did not become healthy: last error: %v\nlogs:\n%s", lastErr, h.logs.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	// Wait for registration + pin staging.
	rctx, rcancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer rcancel()
	if err := h.app.WaitRegistered(rctx); err != nil {
		h.t.Fatalf("registration did not complete: %v\nlogs:\n%s", err, h.logs.String())
	}
}

func (h *ctlHarness) stopApp() {
	h.t.Helper()
	h.cancel()
	select {
	case err := <-h.done:
		if err != nil {
			h.t.Fatalf("app.Run returned error: %v", err)
		}
	case <-time.After(6 * time.Second):
		h.t.Fatal("app did not stop")
	}
}

func (h *ctlHarness) metricsBase() string {
	st := h.app.State()
	ip := "127.0.0.1"
	if st.TLS.MetricsPin == "" {
		h.t.Fatal("metrics pin missing")
	}
	return fmt.Sprintf("https://%s:%d", ip, h.cfg.Egress.MetricsPort)
}

func (h *ctlHarness) pinnedMetricsClient() *http.Client {
	h.t.Helper()
	// Pin is read lazily so the client survives renewals.
	pin := func() string {
		if h.app == nil {
			return ""
		}
		return h.app.State().TLS.MetricsPin
	}
	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					cert, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return err
					}
					sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					got := base64.RawURLEncoding.EncodeToString(sum[:])
					if want := pin(); want != "" && got != want {
						return errors.New("metrics SPKI pin mismatch")
					}
					return nil
				},
			},
		},
	}
}

func (h *ctlHarness) getMetrics(path, auth string) (int, string, http.Header) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodGet, h.metricsBase()+path, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := h.pinnedMetricsClient().Do(req)
	if err != nil {
		h.t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data), resp.Header
}

// postAuth calls auth.sock /auth/hy2 or /auth/socks with the given JSON.
func (h *ctlHarness) postAuth(path, body string) (int, string, error) {
	client := authserver.UDSHTTPClient(h.cfg.Paths.AuthSocket, 3*time.Second)
	req, err := http.NewRequest(http.MethodPost, "http://unix"+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data), nil
}

func (h *ctlHarness) grpcGost(sock string) (authproto.AuthenticatorClient, func()) {
	conn, err := grpc.NewClient(
		"passthrough:///ownmesh-gost-auth",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", sock)
		}),
	)
	if err != nil {
		h.t.Fatal(err)
	}
	return authproto.NewAuthenticatorClient(conn), func() { _ = conn.Close() }
}

// ---------- tests ----------

func TestEndToEndRegistrationAuthStatsMetrics(t *testing.T) {
	h := startHarness(t, nil, false)
	defer h.stopApp()

	// --- Registration & initial pin staging ---
	regReqs, _, tlsCalls, pins := h.mock.snapshot()
	if len(regReqs) != 1 {
		t.Fatalf("expected exactly one register call, got %d", len(regReqs))
	}
	reg := regReqs[0]
	expectedKeys := map[string]bool{"join_token": true, "node_id": true, "addresses": true, "metrics_port": true, "spki_sha256": true, "certificate_pem": true, "transport": true}
	for k := range reg {
		if !expectedKeys[k] {
			t.Errorf("register body has unexpected field %q", k)
		}
	}
	for k := range expectedKeys {
		if _, ok := reg[k]; !ok {
			t.Errorf("register body missing %q", k)
		}
	}
	if reg["join_token"] != joinTok || reg["node_id"] != "egress-test" || reg["transport"] != "both" {
		t.Errorf("register identity fields wrong: %v", reg)
	}
	if int(reg["metrics_port"].(float64)) != h.cfg.Egress.MetricsPort {
		t.Errorf("register metrics_port wrong: %v", reg["metrics_port"])
	}
	addr, _ := reg["addresses"].(map[string]any)
	if addr["ipv4"] != "100.64.0.5" || addr["ipv6"] != "fd7a:115c:a1e0::5" {
		t.Errorf("register addresses wrong: %v", addr)
	}
	st := h.app.State()
	if reg["spki_sha256"] != st.TLS.MetricsPin || !strings.HasPrefix(fmt.Sprint(reg["certificate_pem"]), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("register must submit the metrics SPKI pin + certificate")
	}
	if !strings.Contains(st.Registration.MetricsURL, "https://100.64.0.5:") {
		t.Errorf("metrics_url not recorded: %q", st.Registration.MetricsURL)
	}
	if len(tlsCalls) == 0 || tlsCalls[0]["action"] != "stage" || tlsCalls[0]["spki_sha256"] != st.TLS.HY2Pin {
		t.Fatalf("initial HY2 pin must be staged after registration: %v", tlsCalls)
	}
	if !containsStr(pins, st.TLS.HY2Pin) {
		t.Fatalf("control pin set missing HY2 pin: %v", pins)
	}
	if !st.Registration.Active || !st.Registration.HY2PinStaged || st.Registration.Phase != state.RegPhaseRegistered {
		t.Fatalf("unexpected local state: %+v", st.Registration)
	}
	if phase, active := h.app.RegistrationPhase(); phase != "registered" || !active {
		t.Fatalf("RegistrationPhase = %s %v", phase, active)
	}

	// --- HY2 auth adapter through auth.sock → control ---
	code, body, err := h.postAuth("/auth/hy2", fmt.Sprintf(`{"protocol":"hy2","username":"%s","password":"%s"}`, goodDevice, goodCred))
	if err != nil || code != 200 || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"id":"dev-1"`) {
		t.Fatalf("hy2 auth allow failed: code=%d body=%s err=%v", code, body, err)
	}
	code, body, err = h.postAuth("/auth/hy2", fmt.Sprintf(`{"protocol":"hy2","username":"%s","password":"wrong"}`, goodDevice))
	if err != nil || code != 200 || !strings.Contains(body, `"ok":false`) {
		t.Fatalf("hy2 auth deny failed: code=%d body=%s err=%v", code, body, err)
	}
	// SOCKS5 via auth.sock (same authorizer).
	code, body, err = h.postAuth("/auth/socks", fmt.Sprintf(`{"protocol":"socks5","username":"%s","password":"%s"}`, goodDevice, goodCred))
	if err != nil || code != 200 || !strings.Contains(body, `"id":"dev-1"`) {
		t.Fatalf("socks auth allow failed: code=%d body=%s err=%v", code, body, err)
	}
	// Control returning 500 → deny (fail closed).
	h.mock.mu.Lock()
	h.mock.authFail = 1
	h.mock.mu.Unlock()
	code, body, err = h.postAuth("/auth/hy2", fmt.Sprintf(`{"protocol":"hy2","username":"%s","password":"%s"}`, goodDevice, goodCred))
	if err != nil || code != 200 || !strings.Contains(body, `"ok":false`) {
		t.Fatalf("control 500 must deny: code=%d body=%s err=%v", code, body, err)
	}
	// Control slower than auth_timeout_ms → deny within the bounded timeout.
	h.mock.mu.Lock()
	h.mock.authDelay = 700 * time.Millisecond
	h.mock.mu.Unlock()
	start := time.Now()
	code, body, err = h.postAuth("/auth/hy2", fmt.Sprintf(`{"protocol":"hy2","username":"%s","password":"%s"}`, goodDevice, goodCred))
	elapsed := time.Since(start)
	if err != nil || code != 200 || !strings.Contains(body, `"ok":false`) {
		t.Fatalf("slow control must deny: code=%d body=%s err=%v", code, body, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("auth timeout not bounded: took %v", elapsed)
	}
	h.mock.mu.Lock()
	h.mock.authDelay = 0
	h.mock.mu.Unlock()
	// Control receives only rebuilt fields with the service bearer token.
	_, authReqs, _, _ := h.mock.snapshot()
	for _, ar := range authReqs {
		if len(ar) != 3 {
			t.Fatalf("control auth body must contain only protocol/username/password: %v", ar)
		}
	}

	// --- GOST gRPC plugin over gost-auth.sock ---
	gcli, gclose := h.grpcGost(h.cfg.Paths.GOSTAuthSocket)
	gctx, gcancel := context.WithTimeout(context.Background(), 3*time.Second)
	reply, err := gcli.Authenticate(gctx, &authproto.AuthenticateRequest{Service: GOSTServiceName, Username: goodDevice, Password: goodCred, Client: "100.64.0.9:41000"})
	if err != nil || !reply.Ok || reply.Id != goodDevice {
		t.Fatalf("gost grpc allow failed: %+v err=%v", reply, err)
	}
	reply, err = gcli.Authenticate(gctx, &authproto.AuthenticateRequest{Service: GOSTServiceName, Username: goodDevice, Password: "bad"})
	if err != nil || reply.Ok {
		t.Fatalf("gost grpc deny failed: %+v err=%v", reply, err)
	}
	reply, err = gcli.Authenticate(gctx, &authproto.AuthenticateRequest{Service: "other", Username: goodDevice, Password: goodCred})
	if err != nil || reply.Ok {
		t.Fatalf("gost grpc other service must be denied: %+v err=%v", reply, err)
	}
	gcancel()
	gclose()

	// --- Peer UID rejection (provider returns an unexpected UID) ---
	h.proxyUID.Store(10099)
	if _, _, err := h.postAuth("/auth/hy2", fmt.Sprintf(`{"protocol":"hy2","username":"%s","password":"%s"}`, goodDevice, goodCred)); err == nil {
		t.Fatal("auth.sock must reject a peer whose UID is not proxy_uid")
	}
	gcli2, gclose2 := h.grpcGost(h.cfg.Paths.GOSTAuthSocket)
	gctx2, gcancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	if reply, err := gcli2.Authenticate(gctx2, &authproto.AuthenticateRequest{Service: GOSTServiceName, Username: goodDevice, Password: goodCred}); err == nil && reply.Ok {
		t.Fatal("gost-auth.sock must reject a peer whose UID is not proxy_uid")
	}
	gcancel2()
	gclose2()
	h.proxyUID.Store(uint32(h.cfg.Identity.ProxyUID))
	// auth.sock works again for the rightful UID.
	if code, body, err := h.postAuth("/auth/hy2", fmt.Sprintf(`{"protocol":"hy2","username":"%s","password":"%s"}`, goodDevice, goodCred)); err != nil || code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("auth.sock should recover for proxy UID: %d %s %v", code, body, err)
	}

	// --- Optional auxiliary proxy-stats.sock push ---
	pushConn, err := net.DialTimeout("unix", h.cfg.Paths.ProxyStatsSocket, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy-stats.sock: %v", err)
	}
	line, err := stats.EncodePushMessage(stats.PushMessage{
		Type: "stats", Protocol: stats.ProtoHY2,
		Sample: &stats.Sample{At: time.Now().Unix(), Clock: 1, Generation: "aux",
			Counters: stats.Counters{HY2: map[string]stats.ByteCounters{"aux-dev": {Tx: 5, Rx: 6}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pushConn.Write(line); err != nil {
		t.Fatal(err)
	}
	_ = pushConn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if ctr := h.app.AuxStore().Counters(); ctr.HY2["aux-dev"].Tx == 5 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy-stats.sock push not applied: %+v", h.app.AuxStore().Counters())
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Rejected peer on proxy-stats.sock must not update the store.
	h.proxyUID.Store(10098)
	badConn, err := net.DialTimeout("unix", h.cfg.Paths.ProxyStatsSocket, 2*time.Second)
	if err == nil {
		line2, _ := stats.EncodePushMessage(stats.PushMessage{Type: "stats", Protocol: stats.ProtoHY2,
			Sample: &stats.Sample{At: time.Now().Unix() + 5, Counters: stats.Counters{HY2: map[string]stats.ByteCounters{"evil-dev": {Tx: 1}}}}})
		_, _ = badConn.Write(line2)
		_ = badConn.Close()
	}
	time.Sleep(100 * time.Millisecond)
	if _, evil := h.app.AuxStore().Counters().HY2["evil-dev"]; evil {
		t.Fatal("push from unexpected UID must be rejected")
	}
	h.proxyUID.Store(uint32(h.cfg.Identity.ProxyUID))

	// --- Traffic sampler polling the loopback stats APIs ---
	var pkt stats.Packet
	deadline = time.Now().Add(4 * time.Second)
	for {
		code, body, _ := h.getMetrics("/traffic", "Bearer "+metricsTok)
		if code == 200 {
			if err := json.Unmarshal([]byte(body), &pkt); err != nil {
				t.Fatalf("traffic JSON invalid: %v (%s)", err, body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("/traffic never returned 200: last code=%d body=%s", code, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if pkt.Generation == "" || pkt.At <= 0 || pkt.Clock < 0 {
		t.Fatalf("traffic packet missing envelope fields: %+v", pkt)
	}
	if pkt.Counters.HY2[goodDevice].Up() != 1000 || pkt.Counters.HY2[goodDevice].Down() != 250 {
		t.Fatalf("HY2 counters wrong: %+v", pkt.Counters.HY2)
	}
	if pkt.Counters.Socks["100.64.0.9"].Tx != 777 || pkt.Counters.Socks["100.64.0.9"].Rx != 33 {
		t.Fatalf("GOST counters wrong: %+v", pkt.Counters.Socks)
	}
	if pkt.Earlier == nil || pkt.Cycle.Start <= 0 || pkt.Cycle.End <= pkt.Cycle.Start {
		t.Fatalf("traffic packet missing earlier/cycle: %+v", pkt)
	}

	// --- Metrics/health HTTPS server ---
	if code, body, _ := h.getMetrics("/healthz", ""); code != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Fatalf("healthz: %d %s", code, body)
	}
	if code, _, _ := h.getMetrics("/metrics", ""); code != 401 {
		t.Fatalf("/metrics without token = %d", code)
	}
	if code, _, _ := h.getMetrics("/metrics", "Bearer "+svcToken); code != 401 {
		t.Fatalf("service token must not authorize /metrics (tokens are independent): %d", code)
	}
	code, body, hdr := h.getMetrics("/metrics", "Bearer "+metricsTok)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") || hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("/metrics failed: %d %v", code, hdr)
	}
	for _, want := range []string{
		`ownmesh_egress_registration_phase{phase="registered"} 1`,
		`ownmesh_egress_registration_active 1`,
		// hy2: allow(initial) + allow(after UID restore) = 2; wrong password = 1 denied;
		// control 500 + slow-control timeout = 2 errors.
		`ownmesh_egress_auth_requests_total{protocol="hy2",outcome="allowed"} 2`,
		`ownmesh_egress_auth_requests_total{protocol="hy2",outcome="denied"} 1`,
		`ownmesh_egress_auth_requests_total{protocol="hy2",outcome="error"} 2`,
		// socks: auth.sock allow + gost grpc allow = 2; gost deny = 1; unexpected service = bad_request.
		`ownmesh_egress_auth_requests_total{protocol="socks",outcome="allowed"} 2`,
		`ownmesh_egress_auth_requests_total{protocol="socks",outcome="denied"} 1`,
		`ownmesh_egress_auth_requests_total{protocol="socks",outcome="bad_request"} 1`,
		`ownmesh_egress_tls_spki_info{pair="hy2",spki_sha256="` + st.TLS.HY2Pin + `"} 1`,
		`ownmesh_egress_tls_spki_info{pair="metrics",spki_sha256="` + st.TLS.MetricsPin + `"} 1`,
		`ownmesh_egress_proxy_tx_bytes{protocol="hy2"} 250`,
		`ownmesh_egress_proxy_rx_bytes{protocol="hy2"} 1000`,
		`ownmesh_egress_proxy_tx_bytes{protocol="socks"} 777`,
		`ownmesh_egress_proxy_stats_aux_pushes_total{protocol="hy2"} 1`,
		`ownmesh_egress_uptime_seconds`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing %q", want)
		}
	}
	// Secrets must never appear in metrics or logs.
	for _, secret := range []string{svcToken, metricsTok, joinTok, goodCred} {
		if strings.Contains(body, secret) {
			t.Errorf("metrics output leaked secret material")
		}
	}
	logs := h.logs.String()
	for _, secret := range []string{svcToken, metricsTok, joinTok, goodCred} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs leaked secret material (%d chars)", len(secret))
		}
	}
}

func TestRegistrationRetryThenSuccessAndJoinTokenAppearsLater(t *testing.T) {
	dir := testutil.ShortDir(t, "omctl-")
	authFile := filepath.Join(dir, "run", "stats-auth.json")
	hy2 := newFakeHY2Stats(t, authFile)
	gostSrv, _, _ := newFakeGOSTStats(t, authFile)
	hy2URL := "http://" + hy2.srv.Listener.Addr().String() + "/traffic"
	gostURL := "http://" + gostSrv.Listener.Addr().String() + "/metrics"
	mock := newMockControl(t, joinTok)
	mock.registerFail = 2 // first two attempts fail with 503
	cfg := baseConfig(t, dir, mock.srv.URL, hy2URL, gostURL)
	// Join token file starts absent: registration stays pending/failed without
	// inventing anything, then succeeds once the file is provided.
	joinPath := cfg.Secrets.JoinTokenFile
	if err := os.Remove(joinPath); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	logs := &bytes.Buffer{}
	app, err := New(cfg, logx.New(logs, "egress-ctl", logx.LevelError), "test")
	if err != nil {
		t.Fatal(err)
	}
	app.PeerProvider = uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return 10002, true, nil })
	if err := os.MkdirAll(filepath.Join(cfg.Paths.RuntimeDir, "proxy"), 0o750); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	defer func() { cancel(); <-done }()

	// Stay pending while join token missing.
	time.Sleep(300 * time.Millisecond)
	if phase, active := app.RegistrationPhase(); active || (phase != "pending" && phase != "failed") {
		t.Fatalf("without join token must stay pending/failed, got phase=%s active=%v", phase, active)
	}
	regReqs, _, _, _ := mock.snapshot()
	if len(regReqs) != 0 {
		t.Fatalf("no register call without join token, got %d", len(regReqs))
	}
	// Provide the join token; the first two register calls fail with 503, the third succeeds.
	if err := os.WriteFile(joinPath, []byte(joinTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wctx, wcancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer wcancel()
	if err := app.WaitRegistered(wctx); err != nil {
		t.Fatalf("registration did not converge after retries: %v", err)
	}
	regReqs, _, _, _ = mock.snapshot()
	if len(regReqs) != 3 {
		t.Fatalf("expected 3 register attempts (2 failures + success), got %d", len(regReqs))
	}
	st := app.State()
	if st.Registration.Attempts < 3 || st.Registration.Phase != state.RegPhaseRegistered {
		t.Fatalf("state not recorded correctly: %+v", st.Registration)
	}
}

func TestRestartPreservesActiveRegistrationWithoutJoinToken(t *testing.T) {
	h := startHarness(t, nil, false)
	regReqs, _, tlsCalls, _ := h.mock.snapshot()
	regCount, stageCount := len(regReqs), len(tlsCalls)
	h.stopApp()

	// After restart neither the join token nor another registration is needed.
	if err := os.Remove(h.cfg.Secrets.JoinTokenFile); err != nil {
		t.Fatal(err)
	}
	h.logs.Reset()
	h.newApp()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan error, 1)
	go func() { h.done <- h.app.Run(ctx) }()
	wctx, wcancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer wcancel()
	if err := h.app.WaitRegistered(wctx); err != nil {
		t.Fatalf("restart should keep registration active without join token: %v", err)
	}
	regReqs, _, tlsCalls, _ = h.mock.snapshot()
	if len(regReqs) != regCount {
		t.Fatalf("restart must not re-register: register calls %d -> %d", regCount, len(regReqs))
	}
	if len(tlsCalls) != stageCount {
		t.Fatalf("restart must not re-stage an already staged pin: tls calls %d -> %d", stageCount, len(tlsCalls))
	}
	h.stopApp()
}

func TestTLSRenewalSuccessAndReloadFailureKeepsOldPair(t *testing.T) {
	h := startHarness(t, nil, false)
	defer h.stopApp()

	st0 := h.app.State()
	oldPin := st0.TLS.HY2Pin
	oldMetricsPin := st0.TLS.MetricsPin
	oldMetricsNotAfter, _ := time.Parse(time.RFC3339, st0.TLS.MetricsNotAfter)
	_, _, tlsBefore, _ := h.mock.snapshot()
	stageBefore, retireBefore := 0, 0
	for _, c := range tlsBefore {
		if c["action"] == "stage" {
			stageBefore++
		} else {
			retireBefore++
		}
	}

	// Force both pairs due and shift the renewal clock 48h forward so the
	// renewed certificates visibly extend expiry.
	rm := h.app.RenewalManager()
	rm.RenewBefore = 400 * 24 * time.Hour
	rm.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }

	// ---- Success path ----
	h.app.RunRenewalCheck(context.Background())
	st1 := h.app.State()
	if st1.TLS.HY2Pin == oldPin || len(st1.TLS.HY2Pin) != 43 {
		t.Fatalf("HY2 pin not rotated: old=%s new=%s (err=%s)", oldPin, st1.TLS.HY2Pin, st1.TLS.LastRenewalError)
	}
	newPin := st1.TLS.HY2Pin
	if !containsStr(tlsPins(h.mock), newPin) || containsStr(tlsPins(h.mock), oldPin) {
		t.Fatalf("control pin set should contain only the new pin: %v", tlsPins(h.mock))
	}
	pairNow, err := tlsmgr.LoadPair(h.cfg.Paths.TLSDir+"/hy2/cert.pem", h.cfg.Paths.TLSDir+"/hy2/key.pem")
	if err != nil || pairNow.Pin != newPin {
		t.Fatalf("installed HY2 pair pin mismatch: %v", err)
	}
	if h.fakeProxy.reloads != 1 {
		t.Fatalf("expected exactly one proxy reload, got %d", h.fakeProxy.reloads)
	}
	if st1.TLS.MetricsPin != oldMetricsPin {
		t.Fatalf("metrics same-key renewal must keep SPKI pin")
	}
	newMetricsNotAfter, _ := time.Parse(time.RFC3339, st1.TLS.MetricsNotAfter)
	if !newMetricsNotAfter.After(oldMetricsNotAfter) {
		t.Fatalf("metrics certificate expiry not extended: %v -> %v", oldMetricsNotAfter, newMetricsNotAfter)
	}
	leaf, err := h.app.MetricsServer().Leaf()
	if err != nil || !leaf.NotAfter.Equal(newMetricsNotAfter) {
		t.Fatalf("metrics listener did not reload renewed cert: %v", err)
	}
	if st1.TLS.StagedHY2Pin != "" || len(st1.TLS.PendingRetire) != 0 || st1.TLS.LastRenewalResult != "rotated" {
		t.Fatalf("unexpected tls state after renewal: %+v", st1.TLS)
	}
	// Check ordering of control calls: stage(new) ... retire(old).
	_, _, tlsAfter, _ := h.mock.snapshot()
	var seq []string
	for _, c := range tlsAfter[len(tlsBefore):] {
		seq = append(seq, fmt.Sprintf("%v:%v", c["action"], c["spki_sha256"]))
	}
	wantSeq := []string{"stage:" + newPin, "retire:" + oldPin}
	if strings.Join(seq, ",") != strings.Join(wantSeq, ",") {
		t.Fatalf("renewal control sequence = %v, want %v", seq, wantSeq)
	}
	// Metrics endpoint now advertises the new pin; old pin gone.
	code, body, _ := h.getMetrics("/metrics", "Bearer "+metricsTok)
	if code != 200 || !strings.Contains(body, `spki_sha256="`+newPin+`"`) {
		t.Fatalf("/metrics does not reflect the new pin")
	}
	stageBefore += 1
	retireBefore += 1

	// ---- Failure path: proxy reload fails -> old pair restored, old pin stays ----
	h.fakeProxy.mu.Lock()
	h.fakeProxy.failReload = true
	reloadsBefore := h.fakeProxy.reloads
	h.fakeProxy.mu.Unlock()
	h.app.RunRenewalCheck(context.Background())
	st2 := h.app.State()
	if st2.TLS.HY2Pin != newPin {
		t.Fatalf("failed reload must keep the active pin %s, got %s", newPin, st2.TLS.HY2Pin)
	}
	pairAfterFail, err := tlsmgr.LoadPair(h.cfg.Paths.TLSDir+"/hy2/cert.pem", h.cfg.Paths.TLSDir+"/hy2/key.pem")
	if err != nil || pairAfterFail.Pin != newPin {
		t.Fatalf("old (currently active) pair must be restored after reload failure: %v", err)
	}
	if containsStr(st2.TLS.PendingRetire, "") || st2.TLS.StagedHY2Pin != "" {
		t.Fatalf("staged pin must be cleared/compensated after failure: %+v", st2.TLS)
	}
	if st2.TLS.LastRenewalError == "" {
		t.Fatalf("renewal failure must be recorded in state")
	}
	// The failed candidate pin was retired as compensation; the active pin remains.
	_, _, tlsFinal, _ := h.mock.snapshot()
	if !containsStr(tlsFinalPins(tlsFinal), newPin) {
		t.Fatalf("active pin must remain in pin set after failed renewal: %v", tlsFinalPins(tlsFinal))
	}
	stages := 0
	for _, c := range tlsFinal[len(tlsBefore):] {
		if c["action"] == "stage" && c["spki_sha256"] != newPin {
			stages++
			if containsStr(tlsFinalPins(tlsFinal), c["spki_sha256"].(string)) {
				t.Fatalf("compensating retire of staged candidate failed: %v", tlsFinalPins(tlsFinal))
			}
		}
	}
	if stages < 1 {
		t.Fatalf("expected a new candidate pin stage during the failed renewal")
	}
	h.fakeProxy.mu.Lock()
	failedReloads := h.fakeProxy.reloads - reloadsBefore
	h.fakeProxy.mu.Unlock()
	if failedReloads < 2 {
		t.Fatalf("failed renewal should attempt reload(new) and rollback reload(old), got %d reload calls", failedReloads)
	}
	// The old active pair still works: a subsequent check after clearing the
	// proxy failure rotates forward successfully.
	h.fakeProxy.mu.Lock()
	h.fakeProxy.failReload = false
	h.fakeProxy.mu.Unlock()
	h.app.RunRenewalCheck(context.Background())
	st3 := h.app.State()
	if st3.TLS.HY2Pin == newPin || !containsStr(tlsPins(h.mock), st3.TLS.HY2Pin) || containsStr(tlsPins(h.mock), newPin) {
		t.Fatalf("retry after clearing failure should rotate and retire the previous pin: state=%s pins=%v", st3.TLS.HY2Pin, tlsPins(h.mock))
	}
}

func tlsPins(m *mockControl) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.pinSet...)
}

func tlsFinalPins(calls []map[string]any) []string {
	// Replay pin set from initial stage..retire calls is unnecessary: derive
	// from the final pin_set returned nowhere, so use actions.
	var pins []string
	for _, c := range calls {
		pin, _ := c["spki_sha256"].(string)
		switch c["action"] {
		case "stage":
			if !containsStr(pins, pin) {
				pins = append(pins, pin)
			}
		case "retire":
			kept := pins[:0]
			for _, p := range pins {
				if p != pin {
					kept = append(kept, p)
				}
			}
			pins = append([]string(nil), kept...)
		}
	}
	return pins
}

var _ = errors.New

func TestHY2CertDNSSANsInitialRenewedAndEmpty(t *testing.T) {
	t.Run("configured_host_initial_and_renewed", func(t *testing.T) {
		const host = "egress.example.test"
		h := startHarness(t, func(c *config.CtlConfig, _ *mockControl) {
			c.Egress.HY2Host = host
		}, false)
		defer h.stopApp()

		// (a) Initial self-signed HY2 leaf cert carries the configured DNS SAN;
		// metrics leaf cert remains overlay-IP/localhost pinned.
		hy2Init, err := tlsmgr.LoadPair(filepath.Join(h.cfg.Paths.TLSDir, "hy2", "cert.pem"), filepath.Join(h.cfg.Paths.TLSDir, "hy2", "key.pem"))
		if err != nil {
			t.Fatalf("load initial hy2 pair: %v", err)
		}
		if len(hy2Init.Cert.DNSNames) != 1 || hy2Init.Cert.DNSNames[0] != host {
			t.Fatalf("initial HY2 DNSNames = %v, want [%s]", hy2Init.Cert.DNSNames, host)
		}
		if err := hy2Init.Cert.VerifyHostname(host); err != nil {
			t.Fatalf("initial HY2 cert failed hostname verification for %s: %v", host, err)
		}
		metricsInit, err := tlsmgr.LoadPair(filepath.Join(h.cfg.Paths.TLSDir, "metrics", "cert.pem"), filepath.Join(h.cfg.Paths.TLSDir, "metrics", "key.pem"))
		if err != nil {
			t.Fatalf("load initial metrics pair: %v", err)
		}
		if containsStr(metricsInit.Cert.DNSNames, host) {
			t.Fatalf("metrics cert must not include public HY2 host %s: %v", host, metricsInit.Cert.DNSNames)
		}
		if !containsStr(metricsInit.Cert.DNSNames, "localhost") {
			t.Fatalf("metrics cert should retain localhost SAN: %v", metricsInit.Cert.DNSNames)
		}

		// (b) Renewed self-signed HY2 leaf cert preserves the configured DNS SAN;
		// renewed metrics leaf cert stays unchanged in SAN scope.
		rm := h.app.RenewalManager()
		rm.RenewBefore = 400 * 24 * time.Hour
		rm.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
		h.app.RunRenewalCheck(context.Background())

		hy2Renewed, err := tlsmgr.LoadPair(filepath.Join(h.cfg.Paths.TLSDir, "hy2", "cert.pem"), filepath.Join(h.cfg.Paths.TLSDir, "hy2", "key.pem"))
		if err != nil {
			t.Fatalf("load renewed hy2 pair: %v", err)
		}
		if hy2Renewed.Pin == hy2Init.Pin {
			t.Fatalf("expected renewed HY2 cert to rotate pin")
		}
		if len(hy2Renewed.Cert.DNSNames) != 1 || hy2Renewed.Cert.DNSNames[0] != host {
			t.Fatalf("renewed HY2 DNSNames = %v, want [%s]", hy2Renewed.Cert.DNSNames, host)
		}
		if err := hy2Renewed.Cert.VerifyHostname(host); err != nil {
			t.Fatalf("renewed HY2 cert failed hostname verification for %s: %v", host, err)
		}
		metricsRenewed, err := tlsmgr.LoadPair(filepath.Join(h.cfg.Paths.TLSDir, "metrics", "cert.pem"), filepath.Join(h.cfg.Paths.TLSDir, "metrics", "key.pem"))
		if err != nil {
			t.Fatalf("load renewed metrics pair: %v", err)
		}
		if containsStr(metricsRenewed.Cert.DNSNames, host) {
			t.Fatalf("renewed metrics cert must not include public HY2 host %s: %v", host, metricsRenewed.Cert.DNSNames)
		}
		if !containsStr(metricsRenewed.Cert.DNSNames, "localhost") {
			t.Fatalf("renewed metrics cert should retain localhost SAN: %v", metricsRenewed.Cert.DNSNames)
		}
	})

	t.Run("empty_host_backward_compatible", func(t *testing.T) {
		h := startHarness(t, func(c *config.CtlConfig, _ *mockControl) {
			c.Egress.HY2Host = ""
		}, false)
		defer h.stopApp()

		hy2Init, err := tlsmgr.LoadPair(filepath.Join(h.cfg.Paths.TLSDir, "hy2", "cert.pem"), filepath.Join(h.cfg.Paths.TLSDir, "hy2", "key.pem"))
		if err != nil {
			t.Fatalf("load initial hy2 pair: %v", err)
		}
		if len(hy2Init.Cert.DNSNames) != 0 {
			t.Fatalf("empty hy2_host initial DNSNames = %v, want empty", hy2Init.Cert.DNSNames)
		}

		rm := h.app.RenewalManager()
		rm.RenewBefore = 400 * 24 * time.Hour
		rm.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
		h.app.RunRenewalCheck(context.Background())

		hy2Renewed, err := tlsmgr.LoadPair(filepath.Join(h.cfg.Paths.TLSDir, "hy2", "cert.pem"), filepath.Join(h.cfg.Paths.TLSDir, "hy2", "key.pem"))
		if err != nil {
			t.Fatalf("load renewed hy2 pair: %v", err)
		}
		if hy2Renewed.Pin == hy2Init.Pin {
			t.Fatalf("expected renewed HY2 cert to rotate pin")
		}
		if len(hy2Renewed.Cert.DNSNames) != 0 {
			t.Fatalf("empty hy2_host renewed DNSNames = %v, want empty", hy2Renewed.Cert.DNSNames)
		}
	})
}
