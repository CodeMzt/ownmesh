package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxyctl"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

// Runtime ties together configuration rendering, upstream supervision and the
// control.sock reload endpoint of egress-proxy.
type Runtime struct {
	cfg      *config.ProxyConfig
	logger   *logx.Logger
	rendered *proxycfg.Rendered
	manager  *Manager
	now      func() time.Time

	// ControlPeerChecker validates connecting peers on control.sock. It is
	// initialised to require UID ctl_uid via SO_PEERCRED (Linux); tests on
	// platforms without peer credentials inject a synthetic provider.
	ControlPeerChecker uds.Checker

	mu             sync.Mutex
	activePin      string
	activeNotAfter time.Time
	reloadedAt     time.Time
}

// NewRuntime validates cfg, renders the upstream configs and writes them into
// the proxy-owned generated directory. It does not start listening or spawn
// children yet.
func NewRuntime(cfg *config.ProxyConfig, statsAuth *config.StatsAuth, helperBin string, logger *logx.Logger) (*Runtime, error) {
	if cfg == nil {
		return nil, errors.New("proxy: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = logx.New(nil, "egress-proxy", logx.LevelInfo)
	}
	if fi, err := os.Stat(cfg.Paths.ProxyDir); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("proxy: provider-created proxy directory %s is missing or not a directory (bootstrap must create it 0750 10002:ownmesh-egress): %v", cfg.Paths.ProxyDir, err)
	}
	rendered, err := proxycfg.Render(cfg, statsAuth, helperBin)
	if err != nil {
		return nil, err
	}
	pair, err := proxycfg.CheckHY2KeyReadable(cfg)
	if err != nil {
		return nil, err
	}
	if err := proxycfg.WriteArtifacts(cfg, rendered); err != nil {
		return nil, err
	}
	rt := &Runtime{
		cfg:            cfg,
		logger:         logger,
		rendered:       rendered,
		manager:        NewManager(proxycfg.ChildSpecs(cfg, rendered), logger),
		now:            time.Now,
		activePin:      pair.Pin,
		activeNotAfter: pair.NotAfter,
	}
	rt.ControlPeerChecker = uds.Checker{
		ExpectedUID: uint32(cfg.Identity.CtlUID),
		RejectLog: func(reason string, uid uint32, known bool) {
			logger.Warn("control.sock peer rejected", "reason", reason, "known_uid", known)
		},
	}
	return rt, nil
}

// Rendered returns the generated artifacts metadata.
func (rt *Runtime) Rendered() *proxycfg.Rendered { return rt.rendered }

// Manager returns the child-process manager.
func (rt *Runtime) Manager() *Manager { return rt.manager }

// SetChildren replaces the supervised child specs and returns the new Manager.
// Production uses the specs built from configuration in NewRuntime; tests use
// this to substitute fake upstream processes.
func (rt *Runtime) SetChildren(specs []proxycfg.ChildSpec) *Manager {
	m := NewManager(specs, rt.logger)
	rt.manager = m
	return m
}

// ActiveTLS returns the currently recorded HY2 pin and NotAfter.
func (rt *Runtime) ActiveTLS() (pin string, notAfter time.Time) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.activePin, rt.activeNotAfter
}

// Handle implements proxyctl.Handler.
func (rt *Runtime) Handle(ctx context.Context, command string) proxyctl.Response {
	switch command {
	case proxyctl.CmdStatus:
		return rt.statusResponse()
	case proxyctl.CmdReload:
		return rt.reload(ctx)
	default:
		return proxyctl.Response{OK: false, Command: command, Error: "unknown_command"}
	}
}

func (rt *Runtime) statusResponse() proxyctl.Response {
	rt.mu.Lock()
	pin, notAfter, reloadedAt := rt.activePin, rt.activeNotAfter, rt.reloadedAt
	rt.mu.Unlock()
	resp := proxyctl.Response{
		OK:       true,
		Command:  proxyctl.CmdStatus,
		Mode:     rt.cfg.Reload.Mode,
		TLSPin:   pin,
		Children: rt.manager.Status(),
	}
	if !notAfter.IsZero() {
		resp.TLSNotAfter = notAfter.UTC().Format(time.RFC3339)
	}
	if !reloadedAt.IsZero() {
		resp.ReloadedAt = reloadedAt.UTC().Format(time.RFC3339)
	}
	return resp
}

func (rt *Runtime) reload(ctx context.Context) proxyctl.Response {
	fail := func(msg string, err error) proxyctl.Response {
		rt.logger.Error("tls reload failed", "error", err.Error())
		return proxyctl.Response{OK: false, Command: proxyctl.CmdReload, Error: msg + ": " + err.Error()}
	}
	// 1) Validate the new TLS material before touching any child. If the new
	// files are unreadable or mismatched, keep serving with the old state.
	pair, err := proxycfg.CheckHY2KeyReadable(rt.cfg)
	if err != nil {
		return fail("tls_invalid", err)
	}
	// 2) Apply the configured reload strategy.
	switch rt.cfg.Reload.Mode {
	case "hot":
		// Hysteria re-reads certificate and key on every TLS handshake, so a
		// validated pair is picked up without dropping QUIC sessions.
	case "signal":
		if err := rt.manager.SignalAll(sigHUP); err != nil {
			return fail("signal_failed", err)
		}
	case "restart":
		if err := rt.manager.RestartAll(ctx); err != nil {
			return fail("restart_failed", err)
		}
	default:
		return fail("reload_mode", fmt.Errorf("unknown reload mode %q", rt.cfg.Reload.Mode))
	}
	rt.mu.Lock()
	rt.activePin = pair.Pin
	rt.activeNotAfter = pair.NotAfter
	rt.reloadedAt = rt.now()
	rt.mu.Unlock()
	rt.logger.Info("tls reload applied", "mode", rt.cfg.Reload.Mode, "pin", pair.Pin, "not_after", pair.NotAfter.UTC().Format(time.RFC3339))
	resp := rt.statusResponse()
	resp.OK = true
	resp.Command = proxyctl.CmdReload
	return resp
}

// Run creates control.sock, starts the control server and launches children.
// It blocks until ctx is cancelled, then stops children and removes the
// control socket. If any step fails the partially started state is torn down.
func (rt *Runtime) Run(ctx context.Context) error {
	// Ensure the generated directory exists (owned by proxy UID, 0700).
	if err := os.MkdirAll(rt.cfg.Paths.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("proxy: prepare config dir: %w", err)
	}
	// The provider-created proxy/ subdirectory must exist and be writable by
	// the proxy UID (docs/design/10 §1.1, G4-01). Do not create it silently;
	// report a clear error if the deployment prerequisites are missing.
	if fi, err := os.Stat(rt.cfg.Paths.ProxyDir); err != nil || !fi.IsDir() {
		return fmt.Errorf("proxy: proxy directory %s missing (created by bootstrap 0750 10002:ownmesh-egress)", rt.cfg.Paths.ProxyDir)
	}
	ln, err := uds.Listen(rt.cfg.Paths.ControlSocket, 0o660)
	if err != nil {
		return fmt.Errorf("proxy: create control socket: %w", err)
	}
	if runtime.GOOS == "linux" && rt.cfg.Identity.EgressGID > 0 {
		if err := os.Chown(rt.cfg.Paths.ControlSocket, -1, rt.cfg.Identity.EgressGID); err != nil {
			_ = ln.Close()
			return fmt.Errorf("proxy: chgrp control.sock to egress gid %d: %w", rt.cfg.Identity.EgressGID, err)
		}
	}
	filtered := uds.NewFilteredListener(ln, rt.ControlPeerChecker)
	srv := &proxyctl.Server{Handler: rt, Logger: rt.logger}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx, filtered) }()

	if err := rt.manager.Start(); err != nil {
		_ = ln.Close()
		<-serveErr
		return err
	}
	rt.logger.Info("egress-proxy started",
		"control_socket", rt.cfg.Paths.ControlSocket,
		"socks_listen", rt.cfg.SOCKSBind(),
		"hy2_listen", rt.cfg.Listeners.HY2Listen,
		"reload_mode", rt.cfg.Reload.Mode,
		"generated_dir", rt.cfg.Paths.ConfigDir,
		"auth_socket", rt.cfg.Paths.AuthSocket,
		"gost_auth_socket", rt.cfg.Paths.GOSTAuthSocket,
	)

	select {
	case <-ctx.Done():
	case err := <-serveErr:
		_ = rt.manager.Stop(context.Background())
		return fmt.Errorf("proxy: control server stopped: %w", err)
	}
	_ = ln.Close()
	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = rt.manager.Stop(stopCtx)
	removeSocket(rt.cfg.Paths.ControlSocket)
	rt.logger.Info("egress-proxy stopped")
	return nil
}

func removeSocket(path string) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
}

// GeneratedFilesExist verifies the rendered artifacts are present on disk
// (used by health checks/tests).
func (rt *Runtime) GeneratedFilesExist() error {
	for _, p := range []string{rt.rendered.HY2ConfigPath, rt.rendered.GOSTConfigPath, rt.rendered.AuthScriptPath, filepath.Join(rt.cfg.Paths.ConfigDir, proxycfg.HY2ConfigName)} {
		if _, err := os.Stat(p); err != nil {
			return err
		}
	}
	return nil
}

// Ensure tlsmgr.Pair stays referenced for documentation of the reloaded data.
var _ = tlsmgr.Pair{}
