package proxy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxyctl"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

type runtimeHarness struct {
	rt      *Runtime
	cfg     *config.ProxyConfig
	tlsDir  string
	marker  string
	client  *proxyctl.Client
	peerUID *atomic.Uint32
	cancel  context.CancelFunc
	done    chan error
}

func setupRuntime(t *testing.T, reloadMode string, exitNow bool) *runtimeHarness {
	t.Helper()
	short := testutil.ShortDir(t, "omr-")
	rtDir := filepath.Join(short, "run")
	if err := os.MkdirAll(filepath.Join(rtDir, "proxy"), 0o750); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(short, "tls")
	if _, _, _, err := tlsmgr.EnsureInitial(tlsDir, 0, 365, time.Now(), nil, []net.IP{net.ParseIP("100.64.0.5")}); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultProxyConfig()
	cfg.Paths.RuntimeDir = rtDir
	cfg.Paths.HY2CertFile = filepath.Join(tlsDir, "hy2", "cert.pem")
	cfg.Paths.HY2KeyFile = filepath.Join(tlsDir, "hy2", "key.pem")
	cfg.Binaries.HY2 = "/usr/local/bin/hysteria"
	cfg.Binaries.GOST = "/usr/local/bin/gost"
	cfg.Listeners.OverlayIP = "100.64.0.5"
	cfg.Reload.Mode = reloadMode
	cfg.Stats.HY2StatsBind = "127.0.0.1:" + itoa(testutil.FreeLocalPort(t))
	cfg.Stats.GOSTStatsBind = "127.0.0.1:" + itoa(testutil.FreeLocalPort(t))
	cfg.ApplyDerived()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("runtime test config invalid: %v", err)
	}
	sa, _, err := config.EnsureStatsAuth(cfg.Paths.StatsAuthFile, cfg.Stats.HY2StatsBind, cfg.Stats.GOSTStatsBind, 0)
	if err != nil {
		t.Fatal(err)
	}
	logger := logx.New(os.Stderr, "test-proxy", logx.LevelError)
	rt, err := NewRuntime(cfg, sa, "/opt/ownmesh/ownmesh-hy2-auth", logger)
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	marker := filepath.Join(short, "marker.log")
	extra := []string{}
	if exitNow {
		extra = append(extra, "EGRESS_FAKE_EXIT_NOW=1")
	}
	m := rt.SetChildren([]proxycfg.ChildSpec{fakeChildSpec(t, "hy2", marker, extra...), fakeChildSpec(t, "gost", marker, extra...)})
	m.restartMin = 30 * time.Millisecond
	m.restartMax = 80 * time.Millisecond
	m.stopGrace = 400 * time.Millisecond
	uid := new(atomic.Uint32)
	uid.Store(uint32(cfg.Identity.CtlUID))
	rt.ControlPeerChecker.Provider = uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return uid.Load(), true, nil })
	client := &proxyctl.Client{Socket: cfg.Paths.ControlSocket, Timeout: 2 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
	h := &runtimeHarness{rt: rt, cfg: cfg, tlsDir: tlsDir, marker: marker, client: client, peerUID: uid, cancel: cancel, done: done}
	// Wait until control.sock answers ping.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := client.Ping(context.Background()); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Runtime.Run exited early: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("control.sock did not become reachable in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitForFileContains(t, marker, "start hy2", 5*time.Second)
	waitForFileContains(t, marker, "start gost", 5*time.Second)
	return h
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func (h *runtimeHarness) stop() error {
	h.cancel()
	select {
	case err := <-h.done:
		return err
	case <-time.After(6 * time.Second):
		return context.DeadlineExceeded
	}
}

func (h *runtimeHarness) hy2Paths() tlsmgr.Paths {
	p, _ := tlsmgr.DefaultPaths(h.tlsDir, 0)
	return p
}

func TestRuntimeHotReloadAndInvalidTLS(t *testing.T) {
	h := setupRuntime(t, "hot", false)
	pair0, err := tlsmgr.LoadPair(h.cfg.Paths.HY2CertFile, h.cfg.Paths.HY2KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	st, err := h.client.Status(context.Background())
	if err != nil || !st.OK || st.TLSPin != pair0.Pin || len(st.Children) != 2 || !st.Children[0].Running || !st.Children[1].Running {
		t.Fatalf("unexpected status: %+v err=%v", st, err)
	}
	oldPIDs := []int{st.Children[0].PID, st.Children[1].PID}

	// Install a new pair (as egress-ctl would) and signal reload.
	newPair, err := tlsmgr.GeneratePair(tlsmgr.DefaultOptions("ownmesh-egress-hy2", nil, 365, time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlsmgr.InstallPair(h.hy2Paths(), newPair); err != nil {
		t.Fatal(err)
	}
	reloaded, err := h.client.Reload(context.Background())
	if err != nil || !reloaded.OK || reloaded.TLSPin != newPair.Pin || reloaded.Mode != "hot" || reloaded.ReloadedAt == "" {
		t.Fatalf("reload failed: %+v err=%v", reloaded, err)
	}
	st, _ = h.client.Status(context.Background())
	if st.TLSPin != newPair.Pin || len(st.Children) != 2 || st.Children[0].PID != oldPIDs[0] || st.Children[1].PID != oldPIDs[1] {
		t.Fatalf("hot reload must not restart children: %+v (old pids %v)", st, oldPIDs)
	}
	if pin, _ := h.rt.ActiveTLS(); pin != newPair.Pin {
		t.Fatalf("ActiveTLS = %s, want %s", pin, newPair.Pin)
	}

	// Invalid TLS material: reload fails and the recorded active pin stays.
	origCert, _ := os.ReadFile(h.cfg.Paths.HY2CertFile)
	if err := os.WriteFile(h.cfg.Paths.HY2CertFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.client.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "reload") {
		t.Fatalf("reload with corrupted certificate must fail, got %v", err)
	}
	if pin, _ := h.rt.ActiveTLS(); pin != newPair.Pin {
		t.Fatalf("active pin must remain %s after failed reload, got %s", newPair.Pin, pin)
	}
	// Restore and reload again.
	if _, err := tlsmgr.InstallPair(h.hy2Paths(), newPair); err != nil {
		t.Fatal(err)
	}
	_ = origCert
	if _, err := h.client.Reload(context.Background()); err != nil {
		t.Fatalf("reload after restore failed: %v", err)
	}

	// Shutdown removes the socket and stops children.
	if err := h.stop(); err != nil {
		t.Fatalf("Runtime.Run returned error on shutdown: %v", err)
	}
	if _, err := os.Lstat(h.cfg.Paths.ControlSocket); !os.IsNotExist(err) {
		t.Fatalf("control.sock should be removed on shutdown, lstat err=%v", err)
	}
	for _, s := range h.rt.Manager().Status() {
		if s.Running {
			t.Fatalf("child %s still running after shutdown", s.Name)
		}
	}
}

func TestRuntimeCleanRebindAfterRestart(t *testing.T) {
	h := setupRuntime(t, "hot", false)
	if err := h.stop(); err != nil {
		t.Fatalf("first run shutdown: %v", err)
	}
	// Start a second runtime on the same paths: control.sock must be created
	// cleanly again (G4-01 restart/rebind).
	logger := logx.New(os.Stderr, "test-proxy", logx.LevelError)
	sa, err := config.LoadStatsAuth(h.cfg.Paths.StatsAuthFile)
	if err != nil {
		t.Fatal(err)
	}
	rt2, err := NewRuntime(h.cfg, sa, "/opt/ownmesh/ownmesh-hy2-auth", logger)
	if err != nil {
		t.Fatalf("second NewRuntime: %v", err)
	}
	marker2 := filepath.Join(t.TempDir(), "marker2.log")
	m := rt2.SetChildren([]proxycfg.ChildSpec{fakeChildSpec(t, "hy2", marker2), fakeChildSpec(t, "gost", marker2)})
	m.stopGrace = 300 * time.Millisecond
	uid := uint32(h.cfg.Identity.CtlUID)
	rt2.ControlPeerChecker.Provider = uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return uid, true, nil })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rt2.Run(ctx) }()
	client := &proxyctl.Client{Socket: h.cfg.Paths.ControlSocket, Timeout: 2 * time.Second}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := client.Ping(context.Background()); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rebound control.sock not reachable")
		}
		time.Sleep(20 * time.Millisecond)
	}
	st, err := client.Status(context.Background())
	if err != nil || len(st.Children) != 2 {
		t.Fatalf("status after rebind failed: %+v err=%v", st, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second run shutdown error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second run did not stop")
	}
}

func TestRuntimeRestartModeReload(t *testing.T) {
	h := setupRuntime(t, "restart", false)
	st, err := h.client.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oldPIDs := map[string]int{}
	for _, c := range st.Children {
		oldPIDs[c.Name] = c.PID
	}
	newPair, err := tlsmgr.GeneratePair(tlsmgr.DefaultOptions("ownmesh-egress-hy2", nil, 365, time.Now().Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tlsmgr.InstallPair(h.hy2Paths(), newPair); err != nil {
		t.Fatal(err)
	}
	resp, err := h.client.Reload(context.Background())
	if err != nil || !resp.OK || resp.TLSPin != newPair.Pin || resp.Mode != "restart" {
		t.Fatalf("restart reload failed: %+v err=%v", resp, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err = h.client.Status(context.Background())
		if err == nil && len(st.Children) == 2 {
			changed := true
			for _, c := range st.Children {
				if !c.Running || c.PID == 0 || c.PID == oldPIDs[c.Name] {
					changed = false
				}
			}
			if changed {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("children were not restarted by reload: %+v", st)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Both children were started a second time (the new processes append to
	// the marker asynchronously after Start, so poll for it).
	deadline = time.Now().Add(3 * time.Second)
	for {
		data, _ := os.ReadFile(h.marker)
		if strings.Count(string(data), "start hy2") >= 2 && strings.Count(string(data), "start gost") >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected restarted children in marker: %s", data)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRuntimePeerUIDRejectionOnControlSocket(t *testing.T) {
	h := setupRuntime(t, "hot", false)
	h.peerUID.Store(10099)
	if _, err := h.client.Ping(context.Background()); err == nil {
		t.Fatal("peer UID != ctl_uid must be rejected on control.sock")
	}
	h.peerUID.Store(uint32(h.cfg.Identity.CtlUID))
	if _, err := h.client.Ping(context.Background()); err != nil {
		t.Fatalf("peer UID == ctl_uid should be accepted: %v", err)
	}
}

func TestRuntimeUnexpectedChildExitIsRestarted(t *testing.T) {
	h := setupRuntime(t, "hot", true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, err := h.client.Status(context.Background())
		if err == nil {
			restarted := false
			for _, c := range status.Children {
				if c.Restarts >= 1 {
					restarted = true
				}
			}
			if restarted {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("manager did not restart crash-looping children")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestRuntimeNewFailsWhenProxyDirMissing(t *testing.T) {
	short := testutil.ShortDir(t, "omx-")
	rtDir := filepath.Join(short, "run")
	// intentionally do not create run/proxy
	tlsDir := filepath.Join(short, "tls")
	if _, _, _, err := tlsmgr.EnsureInitial(tlsDir, 0, 365, time.Now(), nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultProxyConfig()
	cfg.Paths.RuntimeDir = rtDir
	cfg.Paths.HY2CertFile = filepath.Join(tlsDir, "hy2", "cert.pem")
	cfg.Paths.HY2KeyFile = filepath.Join(tlsDir, "hy2", "key.pem")
	cfg.Binaries.HY2 = "/usr/local/bin/hysteria"
	cfg.Binaries.GOST = "/usr/local/bin/gost"
	cfg.Listeners.OverlayIP = "100.64.0.5"
	cfg.Stats.HY2StatsBind = "127.0.0.1:" + itoa(testutil.FreeLocalPort(t))
	cfg.Stats.GOSTStatsBind = "127.0.0.1:" + itoa(testutil.FreeLocalPort(t))
	cfg.ApplyDerived()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	sa, _, err := config.EnsureStatsAuth(cfg.Paths.StatsAuthFile, cfg.Stats.HY2StatsBind, cfg.Stats.GOSTStatsBind, 0)
	if err != nil {
		// runtime dir does not exist yet; create only for stats-auth file
		if mkErr := os.MkdirAll(rtDir, 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		sa, _, err = config.EnsureStatsAuth(cfg.Paths.StatsAuthFile, cfg.Stats.HY2StatsBind, cfg.Stats.GOSTStatsBind, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRuntime(cfg, sa, "/opt/ownmesh/ownmesh-hy2-auth", nil); err == nil || !strings.Contains(err.Error(), "proxy directory") {
		t.Fatalf("missing provider-created proxy dir must fail with clear error, got %v", err)
	}
}
