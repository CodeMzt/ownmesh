package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/ctlapp"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxyctl"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/state"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

const (
	renewalServiceToken = "SERVICE-TOKEN-renewal-lifecycle-0123456789abcdef"
	renewalMetricsToken = "METRICS-TOKEN-renewal-lifecycle-0123456789abcdef"
	renewalJoinToken    = "JOIN-0123456789abcdef0123456789abcdef012345"
	renewalOverlayIPv4  = "100.64.0.5"
	renewalOverlayIPv6  = "fd7a:115c:a1e0::5"
)

// TestEgressRenewalControlHelper is a child-process entrypoint only. When
// OWNMESH_RENEWAL_HELPER=ctl it runs the production ctlapp.App against a real
// TOML configuration, real UDS/metrics listeners, real state/TLS files and the
// parent test's loopback HTTP control endpoint.
func TestEgressRenewalControlHelper(t *testing.T) {
	if os.Getenv("OWNMESH_RENEWAL_HELPER") != "ctl" {
		t.Skip("helper process mode only")
	}
	cfgPath := os.Getenv("OWNMESH_RENEWAL_CTL_CONFIG")
	if cfgPath == "" {
		t.Fatal("missing OWNMESH_RENEWAL_CTL_CONFIG")
	}
	cfg, err := config.LoadCtlConfig(cfgPath)
	if err != nil {
		t.Fatalf("load ctl config: %v", err)
	}
	app, err := ctlapp.New(cfg, logx.New(os.Stderr, "egress-ctl", logx.LevelInfo), cfg.Egress.Version)
	if err != nil {
		t.Fatalf("ctlapp.New: %v", err)
	}
	// Tests run under the developer/CI UID, not the production 10002/10003
	// UIDs. The real UDS peer-UID provider is covered by internal/uds tests;
	// here we retain real socket bind/connect/JSON behavior and map the test
	// peer to the configured production UID for this child process.
	app.PeerProvider = uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
		return uint32(cfg.Identity.ProxyUID), true, nil
	})
	app.Drainer = tlsmgr.RealDrain{}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if obsAddr := os.Getenv("OWNMESH_RENEWAL_OBSERVED_STATE_ADDR"); obsAddr != "" {
		if udpAddr, err := net.ResolveUDPAddr("udp", obsAddr); err == nil {
			if conn, derr := net.DialUDP("udp", nil, udpAddr); derr == nil {
				go func() {
					defer conn.Close()
					send := func() {
						data, merr := json.Marshal(app.State())
						if merr == nil {
							_, _ = conn.Write(data)
						}
					}
					send()
					ticker := time.NewTicker(10 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							send()
						}
					}
				}()
			}
		}
	}
	if err := app.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("ctlapp.Run: %v", err)
	}
}

// TestEgressRenewalTLSChild is a real child process launched by the production
// proxy Manager. It loads the configured HY2 cert/key once at startup (like a
// restarted upstream Hysteria child) and serves real TLS handshakes on
// loopback so tests can verify which certificate is actually live.
func TestEgressRenewalTLSChild(t *testing.T) {
	if os.Getenv("OWNMESH_RENEWAL_HELPER") != "tls-child" {
		t.Skip("helper process mode only")
	}
	certPath := os.Getenv("OWNMESH_RENEWAL_TLS_CERT")
	keyPath := os.Getenv("OWNMESH_RENEWAL_TLS_KEY")
	addr := os.Getenv("OWNMESH_RENEWAL_TLS_ADDR")
	if certPath == "" || keyPath == "" || addr == "" {
		t.Fatal("missing TLS child environment")
	}
	pair, err := tlsmgr.LoadPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load TLS child pair: %v", err)
	}
	cert, err := tls.X509KeyPair(pair.CertPEM, pair.KeyPEM)
	if err != nil {
		t.Fatalf("parse TLS child pair: %v", err)
	}
	ln, err := tls.Listen("tcp", addr, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatalf("TLS child listen %s: %v", addr, err)
	}
	defer ln.Close()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				_ = tc.Handshake()
			}
		}(conn)
	}
}

type renewalControlEvent struct {
	Action   string
	Pin      string
	Rev      int64
	Pins     []string
	ProxyPin string
	At       time.Time
}

type renewalControl struct {
	mu              sync.Mutex
	srv             *httptest.Server
	controlSocket   string
	joinToken       string
	joinConsumed    bool
	registered      bool
	metricsPin      string
	subscriptionRev int64
	pins            []string
	events          []renewalControlEvent
	registerCalls   int
	tlsCalls        int
}

func newRenewalControl(t *testing.T, controlSocket string) *renewalControl {
	t.Helper()
	c := &renewalControl{controlSocket: controlSocket, joinToken: renewalJoinToken}
	c.srv = httptest.NewServer(http.HandlerFunc(c.handle))
	t.Cleanup(c.srv.Close)
	return c
}

func writeRenewalJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (c *renewalControl) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+renewalServiceToken {
		writeRenewalJSON(w, http.StatusUnauthorized, map[string]any{"code": "service_auth_failed"})
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeRenewalJSON(w, http.StatusBadRequest, map[string]any{"code": "invalid_request"})
		return
	}
	var body map[string]any
	if err := json.Unmarshal(data, &body); err != nil {
		writeRenewalJSON(w, http.StatusBadRequest, map[string]any{"code": "invalid_request"})
		return
	}
	switch r.URL.Path {
	case "/internal/v1/egress/register":
		c.handleRegister(w, body)
	case "/internal/v1/egress/tls":
		c.handleTLS(w, body)
	case "/internal/v1/egress/auth":
		writeRenewalJSON(w, http.StatusOK, map[string]any{"ok": false})
	default:
		writeRenewalJSON(w, http.StatusNotFound, map[string]any{"code": "not_found"})
	}
}

func (c *renewalControl) handleRegister(w http.ResponseWriter, body map[string]any) {
	join, _ := body["join_token"].(string)
	transport, _ := body["transport"].(string)
	nodeID, _ := body["node_id"].(string)
	addresses, _ := body["addresses"].(map[string]any)
	ipv4, _ := addresses["ipv4"].(string)
	ipv6, _ := addresses["ipv6"].(string)
	metricsPort, _ := body["metrics_port"].(float64)
	pin, _ := body["spki_sha256"].(string)
	certPEM, _ := body["certificate_pem"].(string)

	var declared []netip.Addr
	if a, err := netip.ParseAddr(ipv4); err != nil || a.Is4() == false || a.String() != ipv4 {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	} else {
		declared = append(declared, a)
	}
	if ipv6 != "" {
		if a, err := netip.ParseAddr(ipv6); err != nil || a.Is6() == false || a.String() != ipv6 {
			writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
			return
		} else {
			declared = append(declared, a)
		}
	}
	if transport != "both" && transport != "hy2" && transport != "socks5" || nodeID == "" ||
		metricsPort < 1 || metricsPort > 65535 || len(pin) != 43 {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	sum := sha256.Sum256(spki)
	if base64.RawURLEncoding.EncodeToString(sum[:]) != pin || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	for _, want := range declared {
		ok := false
		for _, have := range cert.IPAddresses {
			if have.Equal(want.AsSlice()) {
				ok = true
				break
			}
		}
		if !ok {
			writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
			return
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.registerCalls++
	if join != c.joinToken || c.joinConsumed {
		writeRenewalJSON(w, http.StatusForbidden, map[string]any{"code": "join_token_invalid"})
		return
	}
	c.joinConsumed = true
	c.registered = true
	c.metricsPin = pin
	c.subscriptionRev++
	writeRenewalJSON(w, http.StatusOK, map[string]any{
		"phase": "active", "subscription_rev": c.subscriptionRev,
		"metrics_url": fmt.Sprintf("https://%s:%d/traffic", ipv4, int(metricsPort)),
	})
}

func (c *renewalControl) handleTLS(w http.ResponseWriter, body map[string]any) {
	action, _ := body["action"].(string)
	pin, _ := body["spki_sha256"].(string)
	raw, err := base64.RawURLEncoding.DecodeString(pin)
	if err != nil || len(raw) != 32 || len(pin) != 43 || base64.RawURLEncoding.EncodeToString(raw) != pin {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
		return
	}
	// Observe the real proxy control.sock at retire time. A successful retire
	// of the old pin must therefore happen after the proxy reports the new
	// active TLS pin over its real Unix socket.
	c.mu.Lock()
	sock := c.controlSocket
	c.mu.Unlock()
	proxyPin := ""
	if action == "retire" && sock != "" {
		client := &proxyctl.Client{Socket: sock, Timeout: 2 * time.Second}
		if st, err := client.Status(context.Background()); err == nil {
			proxyPin = st.TLSPin
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.tlsCalls++
	if !c.registered {
		writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "device_state_invalid"})
		return
	}
	switch action {
	case "stage":
		if pin == c.metricsPin {
			writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "validation_failed"})
			return
		}
		if !containsRenewalString(c.pins, pin) {
			if len(c.pins) >= 2 {
				writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "device_state_invalid"})
				return
			}
			c.pins = append(c.pins, pin)
			c.subscriptionRev++
			c.events = append(c.events, renewalControlEvent{
				Action: action, Pin: pin, Rev: c.subscriptionRev,
				Pins: append([]string(nil), c.pins...), At: time.Now(),
			})
		}
	case "retire":
		if !containsRenewalString(c.pins, pin) {
			writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "invalid_request"})
			return
		}
		if len(c.pins) <= 1 {
			writeRenewalJSON(w, http.StatusUnprocessableEntity, map[string]any{"code": "device_state_invalid"})
			return
		}
		kept := c.pins[:0]
		for _, p := range c.pins {
			if p != pin {
				kept = append(kept, p)
			}
		}
		c.pins = append([]string(nil), kept...)
		c.subscriptionRev++
		c.events = append(c.events, renewalControlEvent{
			Action: action, Pin: pin, Rev: c.subscriptionRev,
			Pins: append([]string(nil), c.pins...), ProxyPin: proxyPin, At: time.Now(),
		})
	default:
		writeRenewalJSON(w, http.StatusBadRequest, map[string]any{"code": "invalid_request"})
		return
	}
	writeRenewalJSON(w, http.StatusOK, map[string]any{
		"pin_set": append([]string(nil), c.pins...), "subscription_rev": c.subscriptionRev,
	})
}

func (c *renewalControl) snapshot() (events []renewalControlEvent, pins []string, rev int64, metricPin string, registers, tlsCalls int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	events = make([]renewalControlEvent, len(c.events))
	copy(events, c.events)
	for i := range events {
		events[i].Pins = append([]string(nil), events[i].Pins...)
	}
	return events, append([]string(nil), c.pins...), c.subscriptionRev, c.metricsPin, c.registerCalls, c.tlsCalls
}

func containsRenewalString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

type renewalProxyHarness struct {
	cfg      *config.ProxyConfig
	rt       *Runtime
	tlsAddr  string
	ctl      *proxyctl.Client
	cancel   context.CancelFunc
	done     chan error
	stopped  bool
	stopOnce sync.Once
}

func renewalControlEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		switch strings.ToUpper(name) {
		case "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH", "HOME", "USERPROFILE", "LOCALAPPDATA":
			env = append(env, kv)
		}
	}
	return env
}

func renewalTLSChildSpec(t *testing.T, dir, certFile, keyFile string) (proxycfg.ChildSpec, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	port := testutil.FreeLocalPort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	env := renewalControlEnv()
	env = append(env,
		"OWNMESH_RENEWAL_HELPER=tls-child",
		"OWNMESH_RENEWAL_TLS_CERT="+certFile,
		"OWNMESH_RENEWAL_TLS_KEY="+keyFile,
		"OWNMESH_RENEWAL_TLS_ADDR="+addr,
	)
	return proxycfg.ChildSpec{
		Name: "hy2",
		Path: exe,
		Args: []string{"-test.run=^TestEgressRenewalTLSChild$"},
		Env:  env,
		Dir:  dir,
	}, addr
}

func renewalDialTLS(addr string) (string, *x509.Certificate, error) {
	var leaf *x509.Certificate
	dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			leaf = cert
			return nil
		},
	})
	if err != nil {
		return "", nil, err
	}
	_ = conn.Close()
	if leaf == nil {
		return "", nil, errors.New("missing peer certificate")
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return base64.RawURLEncoding.EncodeToString(sum[:]), leaf, nil
}

func waitRenewalTLS(t *testing.T, addr, wantPin string, timeout time.Duration) *x509.Certificate {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		pin, cert, err := renewalDialTLS(addr)
		if err == nil && (wantPin == "" || pin == wantPin) {
			return cert
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("pin %s != %s", pin, wantPin)
		}
		if time.Now().After(deadline) {
			t.Fatalf("TLS endpoint %s did not serve expected pin %s: %v", addr, wantPin, lastErr)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func startRenewalProxy(t *testing.T, dir, certFile, keyFile string, statsAuthFile string) *renewalProxyHarness {
	t.Helper()
	pcfg := config.DefaultProxyConfig()
	pcfg.Paths.RuntimeDir = filepath.Join(dir, "run")
	pcfg.Paths.HY2CertFile = certFile
	pcfg.Paths.HY2KeyFile = keyFile
	pcfg.Binaries.HY2 = "/usr/local/bin/hysteria"
	pcfg.Binaries.GOST = "/usr/local/bin/gost"
	pcfg.Listeners.OverlayIP = renewalOverlayIPv4
	sa, err := config.LoadStatsAuth(statsAuthFile)
	if err != nil {
		t.Fatalf("LoadStatsAuth: %v", err)
	}
	pcfg.Stats.HY2StatsBind = sa.HY2.Listen
	pcfg.Stats.GOSTStatsBind = sa.GOST.Listen
	pcfg.Stats.StatsAuthWaitS = 5
	pcfg.Reload.Mode = "restart"
	pcfg.ApplyDerived()
	if err := pcfg.Validate(); err != nil {
		t.Fatalf("proxy config invalid: %v", err)
	}
	// Write and reload the config through the production strict TOML loader.
	configPath := filepath.Join(dir, "proxy.toml")
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(pcfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadProxyConfig(configPath)
	if err != nil {
		t.Fatalf("LoadProxyConfig: %v", err)
	}
	if err := os.MkdirAll(loaded.Paths.ProxyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// proxycfg validates helper paths with slash semantics (the container path
	// is POSIX); the helper itself is never executed because this test injects
	// a real TLS child spec through SetChildren.
	helperBin := "/opt/ownmesh/ownmesh-hy2-auth"
	rt, err := NewRuntime(loaded, sa, helperBin, logx.New(io.Discard, "test-proxy", logx.LevelError))
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	spec, tlsAddr := renewalTLSChildSpec(t, dir, certFile, keyFile)
	mgr := rt.SetChildren([]proxycfg.ChildSpec{spec})
	mgr.stopGrace = 250 * time.Millisecond
	mgr.Stdout = io.Discard
	mgr.Stderr = io.Discard
	rt.ControlPeerChecker.Provider = uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
		return uint32(loaded.Identity.CtlUID), true, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	h := &renewalProxyHarness{
		cfg: loaded, rt: rt, tlsAddr: tlsAddr, cancel: cancel, done: done,
		ctl: &proxyctl.Client{Socket: loaded.Paths.ControlSocket, Timeout: 2 * time.Second},
	}
	t.Cleanup(func() { h.stop(t) })
	deadline := time.Now().Add(6 * time.Second)
	for {
		if _, err := h.ctl.Ping(context.Background()); err == nil {
			break
		}
		select {
		case err := <-done:
			h.stopped = true
			t.Fatalf("proxy runtime exited early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("proxy control.sock did not become reachable")
		}
		time.Sleep(25 * time.Millisecond)
	}
	waitRenewalTLS(t, tlsAddr, "", 5*time.Second)
	return h
}

func (h *renewalProxyHarness) stop(t *testing.T) {
	h.stopOnce.Do(func() {
		h.cancel()
		select {
		case err := <-h.done:
			h.stopped = true
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("proxy runtime shutdown: %v", err)
			}
		case <-time.After(6 * time.Second):
			h.stopped = true
			t.Fatal("proxy runtime did not stop")
		}
	})
}

type renewalCtlProcess struct {
	cmd      *exec.Cmd
	logPath  string
	done     chan error
	stopOnce sync.Once
	obsConn  net.PacketConn
	obsMu    sync.Mutex
	obsState *state.State
}

func startRenewalCtl(t *testing.T, dir, cfgPath string) *renewalCtlProcess {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "ctl-child.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	obsConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = logFile.Close()
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestEgressRenewalControlHelper$")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"OWNMESH_RENEWAL_HELPER=ctl",
		"OWNMESH_RENEWAL_CTL_CONFIG="+cfgPath,
		"OWNMESH_RENEWAL_OBSERVED_STATE_ADDR="+obsConn.LocalAddr().String(),
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = obsConn.Close()
		_ = logFile.Close()
		t.Fatalf("start ctl helper: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		_ = logFile.Close()
	}()
	p := &renewalCtlProcess{cmd: cmd, logPath: logPath, done: done, obsConn: obsConn}
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, _, rerr := obsConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			var snapshot state.State
			if json.Unmarshal(buf[:n], &snapshot) != nil || snapshot.Schema != state.Schema {
				continue
			}
			p.obsMu.Lock()
			p.obsState = &snapshot
			p.obsMu.Unlock()
		}
	}()
	t.Cleanup(func() { p.stop(t) })
	return p
}

func (p *renewalCtlProcess) stop(t *testing.T) {
	p.stopOnce.Do(func() {
		if p.obsConn != nil {
			_ = p.obsConn.Close()
		}
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Logf("ctl helper did not exit promptly: %s", p.logTail())
		}
	})
}

func (p *renewalCtlProcess) logTail() string {
	data, _ := os.ReadFile(p.logPath)
	if len(data) > 4096 {
		data = data[len(data)-4096:]
	}
	return string(data)
}

func (p *renewalCtlProcess) observedState() (*state.State, error) {
	p.obsMu.Lock()
	defer p.obsMu.Unlock()
	if p.obsState == nil {
		return nil, errors.New("no state observation from ctl helper yet")
	}
	cp := *p.obsState
	cp.TLS.PendingRetire = append([]string(nil), p.obsState.TLS.PendingRetire...)
	return &cp, nil
}

type renewalSetup struct {
	dir           string
	tlsDir        string
	hy2Paths      tlsmgr.Paths
	metricsPaths  tlsmgr.Paths
	oldHY2        *tlsmgr.Pair
	oldMetrics    *tlsmgr.Pair
	ctlConfig     *config.CtlConfig
	ctlConfigPath string
	control       *renewalControl
	statePath     string
	confirmPath   string
	statsAuth     string
	metricsAddr   string
}

func prepareRenewalSetup(t *testing.T) *renewalSetup {
	t.Helper()
	dir := testutil.ShortDir(t, "omlife-")
	tlsDir := filepath.Join(dir, "tls")
	runDir := filepath.Join(dir, "run")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(filepath.Join(runDir, "proxy"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := tlsmgr.EnsureDirs(tlsDir, 0); err != nil {
		t.Fatal(err)
	}
	hy2Paths, metricsPaths := tlsmgr.DefaultPaths(tlsDir, 0)
	now := time.Now().UTC()
	oldHY2, err := tlsmgr.GeneratePair(tlsmgr.GenerateOptions{
		CommonName: "ownmesh-egress-hy2", DNSNames: []string{"egress.example.test"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	oldMetrics, err := tlsmgr.GeneratePair(tlsmgr.GenerateOptions{
		CommonName: "ownmesh-egress-metrics", DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP(renewalOverlayIPv4), net.ParseIP(renewalOverlayIPv6), net.ParseIP("127.0.0.1")},
		NotBefore:   now.Add(-5 * time.Minute), NotAfter: now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlsmgr.InstallPair(hy2Paths, oldHY2); err != nil {
		t.Fatal(err)
	}
	if _, err := tlsmgr.InstallPair(metricsPaths, oldMetrics); err != nil {
		t.Fatal(err)
	}
	writeToken := func(name, value string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	statsAuth := filepath.Join(runDir, "stats-auth.json")
	hy2StatsBind := "127.0.0.1:" + strconv.Itoa(testutil.FreeLocalPort(t))
	gostStatsBind := "127.0.0.1:" + strconv.Itoa(testutil.FreeLocalPort(t))
	if _, _, err := config.EnsureStatsAuth(statsAuth, hy2StatsBind, gostStatsBind, 0); err != nil {
		t.Fatal(err)
	}
	ctlCfg := config.DefaultCtlConfig()
	ctlCfg.Paths.RuntimeDir = runDir
	ctlCfg.Paths.TLSDir = tlsDir
	ctlCfg.Paths.StateDir = stateDir
	ctlCfg.Secrets.ServiceTokenFile = writeToken("service.token", renewalServiceToken)
	ctlCfg.Secrets.MetricsTokenFile = writeToken("metrics.token", renewalMetricsToken)
	ctlCfg.Secrets.JoinTokenFile = writeToken("join.token", renewalJoinToken)
	ctlCfg.Control.BaseURL = ""
	ctlCfg.Control.AuthTimeoutMS = 500
	ctlCfg.Control.RequestTimeoutMS = 2000
	ctlCfg.Egress.NodeID = "egress-renewal-1"
	ctlCfg.Egress.Version = "1.0.0-test"
	ctlCfg.Egress.OverlayIPv4 = renewalOverlayIPv4
	ctlCfg.Egress.OverlayIPv6 = renewalOverlayIPv6
	ctlCfg.Egress.MetricsPort = testutil.FreeLocalPort(t)
	ctlCfg.Egress.MetricsBind = "127.0.0.1"
	ctlCfg.Egress.AllowLoopbackMetrics = true
	ctlCfg.Stats.HY2PollURL = "http://" + hy2StatsBind + "/traffic"
	ctlCfg.Stats.GOSTPollURL = "http://" + gostStatsBind + "/metrics"
	ctlCfg.Stats.PollTimeoutMS = 200
	ctlCfg.Stats.SampleIntervalMS = 1000
	ctlCfg.Registration.RetryMinMS = 50
	ctlCfg.Registration.RetryMaxMS = 200
	ctlCfg.TLS.CertValidityDays = 2
	ctlCfg.TLS.RenewBeforeDays = 1
	ctlCfg.TLS.RenewCheckIntervalS = 1
	ctlCfg.TLS.DrainMode = "operator-confirm"
	ctlCfg.TLS.DrainWaitS = 0
	ctlCfg.TLS.OperatorConfirmFile = filepath.Join(dir, "renewal.confirm")
	ctlCfg.TLS.ReloadTimeoutMS = 1500
	ctlCfg.ApplyDerived()

	control := newRenewalControl(t, filepath.Join(runDir, "proxy", "control.sock"))
	ctlCfg.Control.BaseURL = control.srv.URL
	if err := ctlCfg.Validate(); err != nil {
		t.Fatalf("ctl config invalid: %v", err)
	}
	ctlConfigPath := filepath.Join(dir, "ctl.toml")
	var ctlBuf bytes.Buffer
	if err := toml.NewEncoder(&ctlBuf).Encode(ctlCfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ctlConfigPath, ctlBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return &renewalSetup{
		dir: dir, tlsDir: tlsDir, hy2Paths: hy2Paths, metricsPaths: metricsPaths,
		oldHY2: oldHY2, oldMetrics: oldMetrics, ctlConfig: ctlCfg, ctlConfigPath: ctlConfigPath,
		control: control, statePath: filepath.Join(stateDir, "state.json"),
		confirmPath: ctlCfg.TLS.OperatorConfirmFile, statsAuth: statsAuth,
		metricsAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(ctlCfg.Egress.MetricsPort)),
	}
}

func waitRenewalState(t *testing.T, proc *renewalCtlProcess, timeout time.Duration, desc string, cond func(*state.State) bool) *state.State {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last *state.State
	var lastErr error
	for {
		st, err := proc.observedState()
		if err != nil {
			lastErr = err
		} else {
			last = st
			lastErr = nil
			if cond(st) {
				return st
			}
		}
		select {
		case err := <-proc.done:
			t.Fatalf("ctl helper exited early while waiting for %s: %v\nlog:\n%s", desc, err, proc.logTail())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; last state=%+v err=%v\nctl log:\n%s", desc, last, lastErr, proc.logTail())
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func waitRenewalCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func writeRenewalConfirm(t *testing.T, path, pin string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(pin+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(path)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func readRenewalPair(t *testing.T, paths tlsmgr.Paths) *tlsmgr.Pair {
	t.Helper()
	pair, err := tlsmgr.LoadPair(paths.Cert, paths.Key)
	if err != nil {
		t.Fatalf("LoadPair: %v", err)
	}
	return pair
}

func waitRenewalCandidate(t *testing.T, setup *renewalSetup, proc *renewalCtlProcess, oldPin string) *state.State {
	t.Helper()
	st := waitRenewalState(t, proc, 8*time.Second, "staged HY2 candidate before switch", func(st *state.State) bool {
		return st.Registration.Active && st.Registration.HY2PinStaged &&
			st.TLS.StagedHY2Pin != "" && st.TLS.StagedHY2Pin != oldPin && st.TLS.HY2Pin == oldPin
	})
	waitRenewalCondition(t, 3*time.Second, "control staged new pin with old+new pin set", func() bool {
		_, pins, _, _, _, _ := setup.control.snapshot()
		return len(pins) == 2 && containsRenewalString(pins, oldPin) && containsRenewalString(pins, st.TLS.StagedHY2Pin)
	})
	return st
}

func startRenewalReadyStack(t *testing.T, setup *renewalSetup, proxyCert, proxyKey string) (*renewalProxyHarness, *renewalCtlProcess) {
	t.Helper()
	proxy := startRenewalProxy(t, setup.dir, proxyCert, proxyKey, setup.statsAuth)
	initialPin, _, err := renewalDialTLS(proxy.tlsAddr)
	if err != nil || initialPin != setup.oldHY2.Pin {
		t.Fatalf("initial old HY2 TLS handshake failed: pin=%s err=%v want=%s", initialPin, err, setup.oldHY2.Pin)
	}
	proc := startRenewalCtl(t, setup.dir, setup.ctlConfigPath)
	st := waitRenewalState(t, proc, 8*time.Second, "registration and initial HY2 pin staging", func(st *state.State) bool {
		return st.Registration.Active && st.Registration.Phase == state.RegPhaseRegistered &&
			st.Registration.HY2PinStaged && st.TLS.HY2Pin == setup.oldHY2.Pin && st.TLS.MetricsPin == setup.oldMetrics.Pin
	})
	// Metrics old pair must also be actually served over TLS by the real ctl.
	metricsPin, _, err := renewalDialTLS(setup.metricsAddr)
	if err != nil {
		t.Fatalf("initial metrics TLS handshake: %v", err)
	}
	if metricsPin != setup.oldMetrics.Pin {
		t.Fatalf("initial metrics pin = %s, want %s", metricsPin, setup.oldMetrics.Pin)
	}
	waitRenewalCondition(t, 3*time.Second, "control initial pin set and registration", func() bool {
		events, pins, rev, metricsPin, regs, _ := setup.control.snapshot()
		return regs == 1 && len(events) >= 1 && len(pins) == 1 && pins[0] == setup.oldHY2.Pin &&
			metricsPin == setup.oldMetrics.Pin && rev > 0 && st.Registration.SubscriptionRev == rev
	})
	return proxy, proc
}

func assertSuccessfulRotation(t *testing.T, setup *renewalSetup, proc *renewalCtlProcess, proxy *renewalProxyHarness, oldPin, newPin, oldMetricsPin string, oldMetricsNotAfter time.Time) {
	t.Helper()
	events, pins, rev, _, _, _ := setup.control.snapshot()
	if len(pins) != 1 || pins[0] != newPin {
		t.Fatalf("control pin_set after rotation = %v, want [%s]", pins, newPin)
	}
	stageIdx, retireOldIdx := -1, -1
	for i, ev := range events {
		if ev.Action == "stage" && ev.Pin == newPin {
			if len(ev.Pins) != 2 || !containsRenewalString(ev.Pins, oldPin) || !containsRenewalString(ev.Pins, newPin) {
				t.Fatalf("stage event must contain old+new pins: %+v", ev)
			}
			stageIdx = i
		}
		if ev.Action == "retire" && ev.Pin == oldPin {
			if ev.ProxyPin != newPin {
				t.Fatalf("old pin retired before proxy reported new active pin: event=%+v want proxy_pin=%s", ev, newPin)
			}
			retireOldIdx = i
		}
	}
	if stageIdx < 0 || retireOldIdx < 0 || stageIdx >= retireOldIdx {
		t.Fatalf("invalid control event order: %+v", events)
	}
	lastRev := events[len(events)-1].Rev
	if rev != lastRev {
		t.Fatalf("control revision %d != last event revision %d", rev, lastRev)
	}
	st := waitRenewalState(t, proc, 3*time.Second, "persisted subscription revision latest", func(st *state.State) bool {
		return st.Registration.SubscriptionRev == rev
	})
	if st.TLS.HY2Pin != newPin || st.TLS.StagedHY2Pin != "" || len(st.TLS.PendingRetire) != 0 {
		t.Fatalf("unexpected final TLS state: %+v", st.TLS)
	}
	if st.TLS.MetricsPin != oldMetricsPin {
		t.Fatalf("metrics same-key renewal changed pin: %s -> %s", oldMetricsPin, st.TLS.MetricsPin)
	}
	newMetricsNotAfter, err := time.Parse(time.RFC3339, st.TLS.MetricsNotAfter)
	if err != nil || !newMetricsNotAfter.After(oldMetricsNotAfter) {
		t.Fatalf("metrics certificate expiry not extended: %v -> %s (err=%v)", oldMetricsNotAfter, st.TLS.MetricsNotAfter, err)
	}

	status, err := proxy.ctl.Status(context.Background())
	if err != nil || !status.OK || status.TLSPin != newPin || status.ReloadedAt == "" || status.Mode != "restart" {
		t.Fatalf("proxy status after reload: %+v err=%v", status, err)
	}
	newLeaf := waitRenewalTLS(t, proxy.tlsAddr, newPin, 5*time.Second)
	if !newLeaf.NotAfter.After(time.Now()) {
		t.Fatal("new HY2 certificate is not currently valid")
	}
	var metricsLeaf *x509.Certificate
	waitRenewalCondition(t, 5*time.Second, "metrics listener to serve extended certificate", func() bool {
		pin, cert, dialErr := renewalDialTLS(setup.metricsAddr)
		if dialErr == nil && pin == oldMetricsPin {
			metricsLeaf = cert
			return cert.NotAfter.Equal(newMetricsNotAfter)
		}
		return false
	})
	if metricsLeaf == nil {
		t.Fatal("metrics TLS leaf not observed")
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					cert, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return err
					}
					sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					if base64.RawURLEncoding.EncodeToString(sum[:]) != oldMetricsPin {
						return errors.New("metrics SPKI mismatch")
					}
					return nil
				},
			},
		},
	}
	resp, err := client.Get("https://" + setup.metricsAddr + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics /healthz over pinned TLS: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
}

func assertPersistedStateAfterStop(t *testing.T, setup *renewalSetup, proc *renewalCtlProcess, newPin, oldMetricsPin string) {
	t.Helper()
	proc.stop(t)
	persisted, err := state.Load(setup.statePath)
	if err != nil {
		t.Fatalf("load persisted state after stopping ctl: %v", err)
	}
	if persisted.Registration.HY2PinStaged != true || persisted.Registration.Active != true {
		t.Fatalf("persisted registration not active/staged: %+v", persisted.Registration)
	}
	if persisted.TLS.HY2Pin != newPin || persisted.TLS.StagedHY2Pin != "" ||
		persisted.TLS.MetricsPin != oldMetricsPin || persisted.TLS.LastRenewalResult != "rotated" {
		t.Fatalf("persisted final TLS state mismatch: %+v", persisted.TLS)
	}
}

func TestEgressRenewalLifecycleRealProcess(t *testing.T) {
	setup := prepareRenewalSetup(t)
	proxy, proc := startRenewalReadyStack(t, setup, setup.hy2Paths.Cert, setup.hy2Paths.Key)
	oldHY2Pin := setup.oldHY2.Pin
	oldMetricsPin := setup.oldMetrics.Pin
	oldMetricsNotAfter := setup.oldMetrics.NotAfter

	// The short-lived seeded old pairs are immediately inside the renewal
	// window. The real ctl subprocess stages a fresh pin and waits for operator
	// confirmation without touching the live files.
	st := waitRenewalCandidate(t, setup, proc, oldHY2Pin)
	newPin := st.TLS.StagedHY2Pin
	if pair := readRenewalPair(t, setup.hy2Paths); pair.Pin != oldHY2Pin {
		t.Fatalf("HY2 files changed before operator confirmation: %s", pair.Pin)
	}
	status, err := proxy.ctl.Status(context.Background())
	if err != nil || status.TLSPin != oldHY2Pin {
		t.Fatalf("proxy active pin changed before confirmation: %+v err=%v", status, err)
	}
	events, pins, rev, _, _, _ := setup.control.snapshot()
	if len(pins) != 2 || !containsRenewalString(pins, oldHY2Pin) || !containsRenewalString(pins, newPin) {
		t.Fatalf("pre-switch pin set must hold old+new pins: %v", pins)
	}
	if st.Registration.SubscriptionRev != rev {
		t.Fatalf("staged subscription_rev = %d, control rev = %d", st.Registration.SubscriptionRev, rev)
	}
	if len(events) == 0 || events[len(events)-1].Action != "stage" || events[len(events)-1].Pin != newPin {
		t.Fatalf("control did not receive staged pin before switch: %+v", events)
	}
	// Old pair remains live for a real handshake while staged.
	oldPinSeen, _, err := renewalDialTLS(proxy.tlsAddr)
	if err != nil || oldPinSeen != oldHY2Pin {
		t.Fatalf("old HY2 pair not serviceable before switch: pin=%s err=%v", oldPinSeen, err)
	}

	writeRenewalConfirm(t, setup.confirmPath, newPin)
	waitRenewalState(t, proc, 10*time.Second, "successful HY2 rotation and metrics renewal", func(st *state.State) bool {
		return st.TLS.HY2Pin == newPin && st.TLS.StagedHY2Pin == "" && st.TLS.LastRenewalResult == "rotated" &&
			st.TLS.LastRenewalError == "" && st.TLS.MetricsPin == oldMetricsPin &&
			st.TLS.MetricsNotAfter != "" && st.TLS.MetricsNotAfter != setup.oldMetrics.NotAfter.UTC().Format(time.RFC3339)
	})
	assertSuccessfulRotation(t, setup, proc, proxy, oldHY2Pin, newPin, oldMetricsPin, oldMetricsNotAfter)
	assertPersistedStateAfterStop(t, setup, proc, newPin, oldMetricsPin)
	if pair := readRenewalPair(t, setup.hy2Paths); pair.Pin != newPin {
		t.Fatalf("installed HY2 pair pin = %s, want %s", pair.Pin, newPin)
	}
}

func TestEgressRenewalReloadUnavailableRestoresOldPairRealProcess(t *testing.T) {
	setup := prepareRenewalSetup(t)
	proxy, proc := startRenewalReadyStack(t, setup, setup.hy2Paths.Cert, setup.hy2Paths.Key)
	oldHY2Pin := setup.oldHY2.Pin
	oldMetricsPin := setup.oldMetrics.Pin
	st := waitRenewalCandidate(t, setup, proc, oldHY2Pin)
	failedPin := st.TLS.StagedHY2Pin

	// Take the real proxy (and its control.sock) down before confirmation.
	proxy.stop(t)
	writeRenewalConfirm(t, setup.confirmPath, failedPin)
	stFail := waitRenewalState(t, proc, 10*time.Second, "failed renewal after proxy unavailable", func(st *state.State) bool {
		// The 1s renewal loop may already have staged the next retry candidate
		// by the time the parent observes the failed tick. The failed candidate
		// must be gone and the active pin must still be the old pair.
		return st.TLS.LastRenewalError != "" && st.TLS.HY2Pin == oldHY2Pin &&
			st.TLS.StagedHY2Pin != failedPin
	})
	if !strings.Contains(stFail.TLS.LastRenewalError, "reload") {
		t.Fatalf("failure should be recorded as reload failure: %q", stFail.TLS.LastRenewalError)
	}
	if pair := readRenewalPair(t, setup.hy2Paths); pair.Pin != oldHY2Pin {
		t.Fatalf("old HY2 pair files not restored: got %s want %s", pair.Pin, oldHY2Pin)
	}
	events, pins, _, _, _, _ := setup.control.snapshot()
	if !containsRenewalString(pins, oldHY2Pin) || containsRenewalString(pins, failedPin) {
		t.Fatalf("failed reload must keep old pin active and drop failed candidate: %v", pins)
	}
	var candidateRetire bool
	for _, ev := range events {
		if ev.Action == "retire" && ev.Pin == failedPin {
			candidateRetire = true
		}
		if ev.Action == "retire" && ev.Pin == oldHY2Pin {
			t.Fatalf("old pin must not be retired on failed reload: %+v", events)
		}
	}
	if !candidateRetire {
		t.Fatalf("failed candidate pin was not compensated/retired: %+v", events)
	}
	// Old pair files can still complete a real TLS handshake.
	oldFilesProxy := startRenewalProxy(t, setup.dir, setup.hy2Paths.Cert, setup.hy2Paths.Key, setup.statsAuth)
	oldPinSeen, _, err := renewalDialTLS(oldFilesProxy.tlsAddr)
	if err != nil || oldPinSeen != oldHY2Pin {
		t.Fatalf("old pair not serviceable after failure: pin=%s err=%v", oldPinSeen, err)
	}
	// Recovery: the still-short-lived old pair is still due, so the next tick
	// stages a fresh candidate; confirm and finish after the real proxy exists.
	stRetry := waitRenewalState(t, proc, 8*time.Second, "retry candidate after recovery", func(st *state.State) bool {
		return st.Registration.Active && st.TLS.StagedHY2Pin != "" && st.TLS.StagedHY2Pin != failedPin &&
			st.TLS.HY2Pin == oldHY2Pin
	})
	retryPin := stRetry.TLS.StagedHY2Pin
	writeRenewalConfirm(t, setup.confirmPath, retryPin)
	waitRenewalState(t, proc, 10*time.Second, "recovered renewal success", func(st *state.State) bool {
		return st.TLS.HY2Pin == retryPin && st.TLS.StagedHY2Pin == "" && st.TLS.LastRenewalResult == "rotated" &&
			st.TLS.LastRenewalError == ""
	})
	assertSuccessfulRotation(t, setup, proc, oldFilesProxy, oldHY2Pin, retryPin, oldMetricsPin, setup.oldMetrics.NotAfter)
	assertPersistedStateAfterStop(t, setup, proc, retryPin, oldMetricsPin)
}

func TestEgressRenewalUnreadableNewPairRestoresOldPairRealProcess(t *testing.T) {
	setup := prepareRenewalSetup(t)
	// Fault injection: proxy is configured with a separate pair path whose
	// contents are initially the same old pair, then made unreadable before
	// confirmation. This reproduces the proxy-side "new pair unreadable" reload
	// failure while ctl's real TLS directory remains intact.
	proxyView := filepath.Join(setup.dir, "proxy-view", "hy2")
	if err := os.MkdirAll(proxyView, 0o750); err != nil {
		t.Fatal(err)
	}
	viewCert := filepath.Join(proxyView, "cert.pem")
	viewKey := filepath.Join(proxyView, "key.pem")
	if err := os.WriteFile(viewCert, setup.oldHY2.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(viewKey, setup.oldHY2.KeyPEM, 0o440); err != nil {
		t.Fatal(err)
	}
	badProxy, proc := startRenewalReadyStack(t, setup, viewCert, viewKey)
	oldHY2Pin := setup.oldHY2.Pin
	oldMetricsPin := setup.oldMetrics.Pin
	st := waitRenewalCandidate(t, setup, proc, oldHY2Pin)
	failedPin := st.TLS.StagedHY2Pin
	// Make the proxy's HY2 pair unreadable for reload validation. Existing
	// running child still serves the old loaded pair until a restart.
	if err := os.WriteFile(viewCert, []byte("not a certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeRenewalConfirm(t, setup.confirmPath, failedPin)
	stFail := waitRenewalState(t, proc, 10*time.Second, "failed renewal on unreadable proxy pair", func(st *state.State) bool {
		return st.TLS.LastRenewalError != "" && st.TLS.HY2Pin == oldHY2Pin &&
			st.TLS.StagedHY2Pin != failedPin
	})
	if pair := readRenewalPair(t, setup.hy2Paths); pair.Pin != oldHY2Pin {
		t.Fatalf("ctl TLS old pair not restored after unreadable-pair reload failure: %s", pair.Pin)
	}
	_, pins, _, _, _, _ := setup.control.snapshot()
	if !containsRenewalString(pins, oldHY2Pin) || containsRenewalString(pins, failedPin) {
		t.Fatalf("old pin must stay active and failed candidate must be retired: %v", pins)
	}
	// The old child process was never restarted by the failed reload and
	// still serves the old loaded pair.
	oldPinSeen, _, err := renewalDialTLS(badProxy.tlsAddr)
	if err != nil || oldPinSeen != oldHY2Pin {
		t.Fatalf("old running proxy child no longer serves old pair: pin=%s err=%v", oldPinSeen, err)
	}
	if stFail.TLS.LastRenewalError == "" {
		t.Fatal("missing renewal failure state")
	}
	// Recovery: replace the failing proxy with a healthy runtime pointing at
	// ctl's real TLS files, then confirm the retried candidate.
	badProxy.stop(t)
	healthy := startRenewalProxy(t, setup.dir, setup.hy2Paths.Cert, setup.hy2Paths.Key, setup.statsAuth)
	oldPinSeen, _, err = renewalDialTLS(healthy.tlsAddr)
	if err != nil || oldPinSeen != oldHY2Pin {
		t.Fatalf("restored old pair not serviceable: pin=%s err=%v", oldPinSeen, err)
	}
	stRetry := waitRenewalState(t, proc, 8*time.Second, "retry candidate after unreadable-pair recovery", func(st *state.State) bool {
		return st.Registration.Active && st.TLS.StagedHY2Pin != "" && st.TLS.StagedHY2Pin != failedPin &&
			st.TLS.HY2Pin == oldHY2Pin
	})
	retryPin := stRetry.TLS.StagedHY2Pin
	writeRenewalConfirm(t, setup.confirmPath, retryPin)
	waitRenewalState(t, proc, 10*time.Second, "recovered renewal success", func(st *state.State) bool {
		return st.TLS.HY2Pin == retryPin && st.TLS.StagedHY2Pin == "" && st.TLS.LastRenewalResult == "rotated" &&
			st.TLS.LastRenewalError == ""
	})
	assertSuccessfulRotation(t, setup, proc, healthy, oldHY2Pin, retryPin, oldMetricsPin, setup.oldMetrics.NotAfter)
	assertPersistedStateAfterStop(t, setup, proc, retryPin, oldMetricsPin)
}
