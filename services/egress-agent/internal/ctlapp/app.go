// Package ctlapp wires the egress-ctl process: auth adapter UDS servers,
// control-plane registration and pin staging, TLS manager/renewal, traffic
// sampler, and the overlay-only metrics/health HTTPS server.
package ctlapp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authclient"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authserver"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/fsutil"
	authproto "github.com/ownmesh/ownmesh/services/egress-agent/internal/gostplugin/authproto"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/metrics"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxyctl"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/state"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/stats"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

// GOSTServiceName is the GOST service name expected by the gRPC auther plugin.
const GOSTServiceName = "ownmesh-socks5"

// App is the egress-ctl runtime.
type App struct {
	cfg      *config.CtlConfig
	log      *logx.Logger
	version  string
	prefixes []netip.Prefix
	now      func() time.Time

	serviceTokens []string
	metricsTokens []string
	client        *authclient.Client

	hy2Paths     tlsmgr.Paths
	metricsPaths tlsmgr.Paths
	statePath    string
	statsAuth    *config.StatsAuth

	mu          sync.Mutex
	st          *state.State
	hy2Pair     *tlsmgr.Pair
	metricsPair *tlsmgr.Pair

	registry    *metrics.Registry
	metricsSrv  *metrics.Server
	sampler     *stats.Sampler
	renew       *tlsmgr.RenewalManager
	proxyClient *proxyctl.Client
	auxStore    *stats.AuxStore

	// Test hooks (never set by cmd/egress-ctl):
	// PeerProvider overrides SO_PEERCRED lookup (platforms without peer creds).
	PeerProvider uds.PeerUIDProvider
	// Drainer overrides the TLS renewal drain wait.
	Drainer tlsmgr.DrainWaiter
	// DialContext overrides the control-plane dialer (tests mapping internal.<domain>).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Generation overrides the sampler generation string.
	Generation string
	// SkipUDS avoids binding UDS listeners (unit tests of registration only).
	SkipUDS bool

	serversMu sync.Mutex
	closed    bool
}

// New validates cfg, loads tokens, prepares TLS pairs and builds subsystems.
func New(cfg *config.CtlConfig, logger *logx.Logger, version string) (*App, error) {
	if cfg == nil {
		return nil, errors.New("ctlapp: nil config")
	}
	cfg.ApplyDerived()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = logx.New(nil, "egress-ctl", logx.LevelInfo)
	}
	if version == "" {
		version = config.DefaultVersion
	}
	prefixes, err := cfg.Prefixes()
	if err != nil {
		return nil, err
	}
	a := &App{
		cfg: cfg, log: logger, version: version, prefixes: prefixes,
		now: time.Now,
	}

	// Tokens: held only by egress-ctl, never logged.
	svc, err := config.LoadTokenFile(cfg.Secrets.ServiceTokenFile, config.MinTokenBytes)
	if err != nil {
		return nil, fmt.Errorf("ctlapp: service token: %w", err)
	}
	met, err := config.LoadTokenFile(cfg.Secrets.MetricsTokenFile, config.MinTokenBytes)
	if err != nil {
		return nil, fmt.Errorf("ctlapp: metrics token: %w", err)
	}
	if tokensOverlap(svc, met) {
		return nil, errors.New("ctlapp: egress.service_token and egress.metrics_token must be independent")
	}
	a.serviceTokens, a.metricsTokens = svc, met

	a.client, err = authclient.New(authclient.Options{
		BaseURL:        cfg.Control.BaseURL,
		ServiceToken:   svc[0],
		AuthTimeout:    time.Duration(cfg.Control.AuthTimeoutMS) * time.Millisecond,
		RequestTimeout: time.Duration(cfg.Control.RequestTimeoutMS) * time.Millisecond,
		CAFile:         cfg.Control.CAFile,
		ServerName:     cfg.Control.ServerName,
		UserAgent:      "ownmesh-egress-ctl/" + version,
		DialContext:    a.DialContext,
	})
	if err != nil {
		return nil, err
	}

	// State directory (0700).
	if err := fsutil.EnsureDir(cfg.Paths.StateDir, 0o700, -1, -1); err != nil {
		return nil, fmt.Errorf("ctlapp: state dir: %w", err)
	}
	a.statePath = filepath.Join(cfg.Paths.StateDir, "state.json")
	st, err := state.Load(a.statePath)
	if err != nil {
		return nil, err
	}
	a.st = st

	// TLS pairs (generate 365-day P-256 pairs on first start).
	metricsIPs := []net.IP{}
	if ip := net.ParseIP(cfg.Egress.OverlayIPv4); ip != nil {
		metricsIPs = append(metricsIPs, ip)
	}
	if cfg.Egress.OverlayIPv6 != "" {
		if ip := net.ParseIP(cfg.Egress.OverlayIPv6); ip != nil {
			metricsIPs = append(metricsIPs, ip)
		}
	}
	metricsIPs = append(metricsIPs, net.ParseIP("127.0.0.1"))
	oldHY2Pin := st.TLS.HY2Pin
	oldMetricsPin := st.TLS.MetricsPin
	hy2Pair, metricsPair, generated, err := tlsmgr.EnsureInitial(cfg.Paths.TLSDir, cfg.Identity.EgressGID, cfg.TLS.CertValidityDays, a.now(), cfg.HY2DNSNames(), metricsIPs)
	if err != nil {
		return nil, fmt.Errorf("ctlapp: tls init: %w", err)
	}
	if !hy2Pair.IsP256() || !metricsPair.IsP256() {
		return nil, errors.New("ctlapp: TLS pairs must be P-256")
	}
	a.hy2Pair, a.metricsPair = hy2Pair, metricsPair
	a.hy2Paths, a.metricsPaths = tlsmgr.DefaultPaths(cfg.Paths.TLSDir, cfg.Identity.EgressGID)
	st.TLS.HY2Pin = hy2Pair.Pin
	st.TLS.HY2NotAfter = hy2Pair.NotAfter.UTC().Format(time.RFC3339)
	st.TLS.MetricsPin = metricsPair.Pin
	st.TLS.MetricsNotAfter = metricsPair.NotAfter.UTC().Format(time.RFC3339)
	switch {
	case oldHY2Pin == "" || oldHY2Pin == hy2Pair.Pin:
		// First boot or normal restart: recorded pin matches the files on disk.
	case st.TLS.StagedHY2Pin == hy2Pair.Pin:
		// Crash recovery: a previous renewal installed the staged pair and the
		// proxy reloaded it, but the process died before recording the new
		// active pin. The new pair is live, so keep its pin staged and queue
		// the previous pin for retirement.
		st.TLS.StagedHY2Pin = ""
		already := false
		for _, p := range st.TLS.PendingRetire {
			if p == oldHY2Pin {
				already = true
				break
			}
		}
		if !already {
			st.TLS.PendingRetire = append(st.TLS.PendingRetire, oldHY2Pin)
		}
		st.Registration.HY2PinStaged = true
	default:
		// HY2 key material changed outside the staged renewal flow (e.g. the
		// pair was regenerated because files were corrupt): the current pin
		// has not been staged with control yet.
		st.Registration.HY2PinStaged = false
	}
	if oldMetricsPin != "" && oldMetricsPin != metricsPair.Pin {
		// Metrics key changed: control's registered SPKI pin is stale, a new
		// authenticated registration is required (join token).
		st.Registration.Active = false
		st.Registration.Phase = state.RegPhasePending
		st.Registration.HY2PinStaged = false
	}
	if err := state.Save(a.statePath, st); err != nil {
		return nil, err
	}
	if generated {
		logger.Info("generated initial egress TLS pairs", "tls_dir", cfg.Paths.TLSDir, "hy2_pin", hy2Pair.Pin, "metrics_pin", metricsPair.Pin)
	}

	a.registry = metrics.NewRegistry(version, a.now)
	a.registry.State = a
	a.registry.StaleAfter = time.Duration(cfg.Stats.StaleAfterS) * time.Second
	a.auxStore = stats.NewAuxStore()
	a.registry.Aux = a.auxStore
	return a, nil
}

func tokensOverlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// Registry returns the metrics registry.
func (a *App) Registry() *metrics.Registry { return a.registry }

// State returns a copy of the persisted local state.
func (a *App) State() *state.State {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.st.Clone()
}

// updateState mutates state under lock and persists it atomically.
func (a *App) updateState(mutate func(st *state.State)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cp := a.st.Clone()
	mutate(cp)
	if err := state.Save(a.statePath, cp); err != nil {
		return err
	}
	a.st = cp
	return nil
}

// RegistrationPhase implements metrics.StateProvider.
func (a *App) RegistrationPhase() (phase string, active bool) {
	st := a.State()
	if st.Registration.Active {
		if st.Registration.HY2PinStaged {
			return "registered", true
		}
		return "pending", false
	}
	if st.Registration.Phase == state.RegPhaseFailed {
		return "failed", false
	}
	return "pending", false
}

// TLSInfo implements metrics.StateProvider.
func (a *App) TLSInfo() metrics.TLSInfo {
	st := a.State()
	info := metrics.TLSInfo{
		HY2Pin: st.TLS.HY2Pin, MetricsPin: st.TLS.MetricsPin,
		StagedHY2Pin: st.TLS.StagedHY2Pin, PendingRetire: len(st.TLS.PendingRetire),
	}
	if t, err := time.Parse(time.RFC3339, st.TLS.HY2NotAfter); err == nil {
		info.HY2NotAfter = t
	}
	if t, err := time.Parse(time.RFC3339, st.TLS.MetricsNotAfter); err == nil {
		info.MetricsNotAfter = t
	}
	return info
}

// TrafficPacket implements metrics.StateProvider.
func (a *App) TrafficPacket(now time.Time) (stats.Packet, error) {
	if a.sampler == nil {
		return stats.Packet{}, stats.ErrNoSamples
	}
	return a.sampler.Packet(now)
}

// ensureRuntimeDirs creates/verifies the runtime directory and stats-auth file.
func (a *App) ensureRuntimeDirs() error {
	rt := a.cfg.Paths.RuntimeDir
	if err := os.MkdirAll(rt, 0o750); err != nil {
		return fmt.Errorf("ctlapp: runtime dir %s: %w", rt, err)
	}
	if err := os.Chmod(rt, 0o750); err != nil {
		return fmt.Errorf("ctlapp: chmod runtime dir: %w", err)
	}
	if runtime.GOOS == "linux" && a.cfg.Identity.EgressGID > 0 {
		if err := chgrpIfNeeded(rt, a.cfg.Identity.EgressGID); err != nil {
			return fmt.Errorf("ctlapp: runtime dir group: %w", err)
		}
	}
	sa, _, err := config.EnsureStatsAuth(a.cfg.Paths.StatsAuthFile, a.cfg.Stats.HY2PollURLHost(), a.cfg.Stats.GOSTPollURLHost(), a.cfg.Identity.EgressGID)
	if err != nil {
		return fmt.Errorf("ctlapp: stats auth: %w", err)
	}
	a.statsAuth = sa
	return nil
}

func (a *App) newSampler(hy2 *stats.HY2Poller, gost *stats.GOSTPoller) (*stats.Sampler, error) {
	gen := a.Generation
	if gen == "" {
		gen = stats.GenerationFor(readBootID(), a.statsAuth.HY2.Secret, a.statsAuth.GOST.Password)
	}
	return stats.NewSampler(stats.SamplerConfig{
		Interval:   time.Duration(a.cfg.Stats.SampleIntervalMS) * time.Millisecond,
		RingSize:   a.cfg.Stats.RingSize,
		Generation: gen,
		Logger:     a.log,
		Sources: []stats.Source{
			{Protocol: stats.ProtoHY2, Poll: func(ctx context.Context) (map[string]stats.ByteCounters, error) { return hy2.Poll(ctx) }},
			{Protocol: stats.ProtoSocks, Poll: func(ctx context.Context) (map[string]stats.ByteCounters, error) { return gost.Poll(ctx) }},
		},
	})
}

func readBootID() string {
	if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	host, _ := os.Hostname()
	h := sha256.Sum256([]byte(host + "|" + fmt.Sprint(time.Now().UnixNano())))
	return hex.EncodeToString(h[:8])
}

// setupRenewal builds the proxy control client and the renewal manager.
func (a *App) setupRenewal() {
	a.proxyClient = &proxyctl.Client{
		Socket:   a.cfg.Paths.ControlSocket,
		Timeout:  time.Duration(a.cfg.TLS.ReloadTimeoutMS) * time.Millisecond,
		Provider: a.PeerProvider,
	}
	reloader := reloaderFunc(func(ctx context.Context) error {
		_, err := a.proxyClient.Reload(ctx)
		return err
	})
	api := &controlTLSAdapter{client: a.client}
	drain := tlsmgr.DrainConfig{
		Mode:        a.cfg.TLS.DrainMode,
		Seconds:     a.cfg.TLS.DrainWaitS,
		ConfirmFile: a.cfg.TLS.OperatorConfirmFile,
	}
	if a.Drainer != nil {
		// test override handled below
	}
	drainer := a.Drainer
	if drainer == nil {
		drainer = tlsmgr.RealDrain{}
	}
	rm := &tlsmgr.RenewalManager{
		HY2Paths: a.hy2Paths, MetricsPaths: a.metricsPaths,
		CommonName:  "ownmesh-egress-hy2",
		DNSNames:    a.cfg.HY2DNSNames(),
		ValidDays:   a.cfg.TLS.CertValidityDays,
		RenewBefore: time.Duration(a.cfg.TLS.RenewBeforeDays) * 24 * time.Hour,
		Drain:       drain, API: api, Reloader: reloader, Drainer: drainer,
		Logger: a.log, Now: a.now,
		Hooks: tlsmgr.Hooks{
			OnSubscriptionRev: func(rev int64) error {
				if rev <= 0 {
					return nil
				}
				return a.updateState(func(st *state.State) {
					if rev > st.Registration.SubscriptionRev {
						st.Registration.SubscriptionRev = rev
					}
				})
			},
			OnStaged: func(pin string) error {
				return a.updateState(func(st *state.State) { st.TLS.StagedHY2Pin = pin })
			},
			OnInstalled: func(pin string, notAfter time.Time) error {
				return a.updateState(func(st *state.State) {
					st.TLS.HY2Pin = pin
					st.TLS.HY2NotAfter = notAfter.UTC().Format(time.RFC3339)
					st.TLS.StagedHY2Pin = ""
					st.TLS.LastRenewalAt = a.now().UTC().Format(time.RFC3339)
					st.TLS.LastRenewalResult = "rotated"
					st.TLS.LastRenewalError = ""
				})
			},
			OnRetirePending: func(oldPin string) {
				_ = a.updateState(func(st *state.State) {
					for _, p := range st.TLS.PendingRetire {
						if p == oldPin {
							return
						}
					}
					st.TLS.PendingRetire = append(st.TLS.PendingRetire, oldPin)
				})
			},
			OnRetired: func(oldPin string) {
				_ = a.updateState(func(st *state.State) {
					kept := st.TLS.PendingRetire[:0]
					for _, p := range st.TLS.PendingRetire {
						if p != oldPin {
							kept = append(kept, p)
						}
					}
					st.TLS.PendingRetire = append([]string(nil), kept...)
				})
			},
			OnFailed: func(stage string, err error) {
				_ = a.updateState(func(st *state.State) {
					st.TLS.LastRenewalError = stage + ": " + err.Error()
					// A failed rotation never switches the listener: the
					// candidate pin is compensated/retired and the old pair
					// plus old pin remain active.
					st.TLS.StagedHY2Pin = ""
				})
			},
			OnMetricsInstalled: func(pin string, notAfter time.Time) error {
				if a.metricsSrv != nil {
					if err := a.metricsSrv.ReloadCert(); err != nil {
						return err
					}
				}
				return a.updateState(func(st *state.State) {
					st.TLS.MetricsNotAfter = notAfter.UTC().Format(time.RFC3339)
				})
			},
		},
	}
	a.renew = rm
}

type reloaderFunc func(ctx context.Context) error

func (f reloaderFunc) Reload(ctx context.Context) error { return f(ctx) }

type controlTLSAdapter struct{ client *authclient.Client }

func (c *controlTLSAdapter) TLSStage(ctx context.Context, pin string) ([]string, int64, error) {
	res, err := c.client.TLSStage(ctx, pin)
	if err != nil {
		return nil, 0, err
	}
	return res.PinSet, res.SubscriptionRev, nil
}

func (c *controlTLSAdapter) TLSRetire(ctx context.Context, pin string) ([]string, int64, error) {
	res, err := c.client.TLSRetire(ctx, pin)
	if err != nil {
		return nil, 0, err
	}
	return res.PinSet, res.SubscriptionRev, nil
}

// Run starts every subsystem and blocks until ctx is cancelled or a fatal
// server error occurs.
func (a *App) Run(ctx context.Context) error {
	if err := a.ensureRuntimeDirs(); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Sampler.
	timeout := time.Duration(a.cfg.Stats.PollTimeoutMS) * time.Millisecond
	hy2 := stats.NewHY2Poller(a.cfg.Stats.HY2PollURL, a.statsAuth.HY2.Secret, timeout)
	gost := stats.NewGOSTPoller(a.cfg.Stats.GOSTPollURL, a.statsAuth.GOST.Username, a.statsAuth.GOST.Password, timeout)
	sampler, err := a.newSampler(hy2, gost)
	if err != nil {
		return err
	}
	a.sampler = sampler

	// Metrics/health HTTPS server.
	metricsSrv, err := metrics.NewServer(metrics.ServerConfig{
		Bind:          a.cfg.MetricsBindAddr(),
		CertFile:      a.metricsPaths.Cert,
		KeyFile:       a.metricsPaths.Key,
		MetricsTokens: a.metricsTokens,
		Kick: func(ctx context.Context, ids []string) error {
			return stats.Kick(ctx, ids, hy2, gost)
		},
		Registry:        a.registry,
		Logger:          a.log,
		Version:         a.version,
		Now:             a.now,
		OverlayPrefixes: a.prefixes,
	})
	if err != nil {
		return err
	}
	if err := listenMetricsWithRetry(
		runCtx,
		metricsSrv.Listen,
		a.log,
		metricsBindRetryBudget,
		metricsBindRetryInitial,
		metricsBindRetryMax,
		time.Now,
		sleepCtx,
	); err != nil {
		if metricsListenError(err) == nil {
			return nil
		}
		return err
	}
	a.metricsSrv = metricsSrv
	a.setupRenewal()

	// UDS listeners (auth.sock HTTP, gost-auth.sock gRPC, optional proxy-stats.sock).
	var closers []func()
	if !a.SkipUDS {
		c, err := a.startUDS(runCtx)
		if err != nil {
			_ = metricsSrv.Shutdown(context.Background())
			return err
		}
		closers = append(closers, c...)
	}
	defer func() {
		for _, c := range closers {
			c()
		}
		shctx, shCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shCancel()
		_ = metricsSrv.Shutdown(shctx)
	}()

	if a.cfg.Debug.PprofBind != "" {
		if err := metrics.ServePprof(runCtx, a.cfg.Debug.PprofBind, a.log); err != nil {
			return err
		}
	}

	errCh := make(chan error, 4)
	go func() {
		if serr := metricsSrv.Serve(); serr != nil {
			errCh <- fmt.Errorf("metrics server: %w", serr)
		}
	}()
	// Take an immediate best-effort first sample so /traffic becomes available
	// quickly after registration; failures are simply retried on the next tick.
	go func() {
		sctx, cancel := context.WithTimeout(runCtx, a.sampler.Interval())
		defer cancel()
		_, _ = a.sampler.SampleOnce(sctx)
	}()
	go a.sampler.Run(runCtx)
	go a.registrationLoop(runCtx)
	go a.renewalLoop(runCtx)

	a.log.Info("egress-ctl started",
		"metrics_bind", a.cfg.MetricsBindAddr(),
		"control_base_url", a.cfg.Control.BaseURL,
		"node_id", a.cfg.Egress.NodeID,
		"overlay_ipv4", a.cfg.Egress.OverlayIPv4,
		"runtime_dir", a.cfg.Paths.RuntimeDir,
		"auth_socket", a.cfg.Paths.AuthSocket,
		"gost_auth_socket", a.cfg.Paths.GOSTAuthSocket,
		"control_socket", a.cfg.Paths.ControlSocket,
		"hy2_pin", a.hy2Pair.Pin,
		"metrics_pin", a.metricsPair.Pin,
	)

	select {
	case <-runCtx.Done():
		a.log.Info("egress-ctl stopping")
		return nil
	case err := <-errCh:
		cancel()
		return err
	}
}

// startUDS creates the three egress-ctl Unix sockets and their servers.
func (a *App) startUDS(ctx context.Context) ([]func(), error) {
	var closers []func()
	cleanup := func() {
		for _, c := range closers {
			c()
		}
	}
	checker := uds.Checker{
		ExpectedUID: uint32(a.cfg.Identity.ProxyUID),
		Provider:    a.PeerProvider,
		RejectLog: func(reason string, uid uint32, known bool) {
			a.log.Warn("uds peer rejected", "reason", reason, "uid_known", known)
		},
	}
	wrap := func(ln net.Listener) net.Listener { return uds.NewFilteredListener(ln, checker) }

	// 1) auth.sock: HTTP JSON adapter.
	authLn, err := uds.Listen(a.cfg.Paths.AuthSocket, 0o660)
	if err != nil {
		return nil, err
	}
	closers = append(closers, func() { _ = authLn.Close() })
	if err := chgrpIfNeeded(a.cfg.Paths.AuthSocket, a.cfg.Identity.EgressGID); err != nil {
		cleanup()
		return nil, err
	}
	authorizer := &authserver.ControlAuthorizer{API: a.client}
	limits := authserver.DefaultLimits()
	limits.Timeout = 2 * time.Second
	adapter := authserver.NewAuthHTTPServer(authorizer, a.registry, a.log.With("component", "auth-adapter"), limits)
	authSrv := adapter.NewHTTPServer()
	go func() {
		if serr := authSrv.Serve(wrap(authLn)); serr != nil && !errors.Is(serr, http.ErrServerClosed) && !errors.Is(serr, net.ErrClosed) {
			a.log.Warn("auth.sock server stopped", "error", serr.Error())
		}
	}()
	closers = append(closers, func() {
		shctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = authSrv.Shutdown(shctx)
	})

	// 2) gost-auth.sock: gRPC external authenticator plugin for GOST.
	gostLn, err := uds.Listen(a.cfg.Paths.GOSTAuthSocket, 0o660)
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := chgrpIfNeeded(a.cfg.Paths.GOSTAuthSocket, a.cfg.Identity.EgressGID); err != nil {
		_ = gostLn.Close()
		cleanup()
		return nil, err
	}
	plugin := &authserver.GOSTPluginServer{
		Authorizer:      authorizer,
		Observer:        a.registry,
		Logger:          a.log.With("component", "gost-auth"),
		ExpectedService: GOSTServiceName,
		Timeout:         2 * time.Second,
	}
	grpcSrv := authserver.NewGOSTGRPCServer(plugin)
	authproto.RegisterAuthenticatorServer(grpcSrv, plugin)
	go func() {
		if serr := grpcSrv.Serve(wrap(gostLn)); serr != nil {
			a.log.Warn("gost-auth.sock gRPC server stopped", "error", serr.Error())
		}
	}()
	closers = append(closers, func() {
		grpcSrv.Stop()
		_ = gostLn.Close()
	})

	// 3) proxy-stats.sock: optional auxiliary stats push channel (peer UID 10002).
	statsLn, err := uds.Listen(a.cfg.Paths.ProxyStatsSocket, 0o660)
	if err != nil {
		cleanup()
		return nil, err
	}
	if err := chgrpIfNeeded(a.cfg.Paths.ProxyStatsSocket, a.cfg.Identity.EgressGID); err != nil {
		_ = statsLn.Close()
		cleanup()
		return nil, err
	}
	statsCh := make(chan struct{}, 64)
	go func() {
		for {
			conn, aerr := statsLn.Accept()
			if aerr != nil {
				return
			}
			statsCh <- struct{}{}
			go func(c net.Conn) {
				defer func() { <-statsCh; _ = c.Close() }()
				if cerr := checker.Check(c); cerr != nil {
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
				before := a.auxStore.ProtocolUpdates()
				n, rerr := stats.ReadPushLines(c, a.auxStore)
				if n > 0 {
					after := a.auxStore.ProtocolUpdates()
					for _, proto := range []string{stats.ProtoHY2, stats.ProtoSocks} {
						if d := after[proto] - before[proto]; d > 0 {
							a.registry.AuxPush(proto, int(d))
						}
					}
				}
				if rerr != nil {
					a.log.Warn("proxy-stats.sock push rejected", "error", rerr.Error())
				}
			}(conn)
		}
	}()
	closers = append(closers, func() { _ = statsLn.Close() })

	return closers, nil
}

// registrationLoop retries registration and initial HY2 pin staging until done.
func (a *App) registrationLoop(ctx context.Context) {
	backoff := time.Duration(a.cfg.Registration.RetryMinMS) * time.Millisecond
	maxBackoff := time.Duration(a.cfg.Registration.RetryMaxMS) * time.Millisecond
	for {
		if ctx.Err() != nil {
			return
		}
		done, progressed, err := a.registrationStep(ctx)
		if done {
			return
		}
		if progressed {
			backoff = time.Duration(a.cfg.Registration.RetryMinMS) * time.Millisecond
		}
		if err != nil {
			a.log.Warn("registration step failed; will retry", "error", err.Error(), "retry_in", backoff.String())
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// registrationStep performs one registration or pin-staging attempt.
// done=true means the node is registered and its HY2 pin is staged.
func (a *App) registrationStep(ctx context.Context) (done bool, progressed bool, err error) {
	st := a.State()
	metricsPin := st.TLS.MetricsPin
	hy2Pin := st.TLS.HY2Pin
	wantMetricsURL := ""

	if !st.Registration.Active || !st.RegistrationMatches(
		a.cfg.Egress.NodeID, a.cfg.Egress.OverlayIPv4, a.cfg.Egress.OverlayIPv6,
		a.cfg.Egress.MetricsPort, metricsPin) {
		// Registration required.
		joinToken, terr := a.readJoinToken()
		if terr != nil {
			_ = a.updateState(func(s *state.State) {
				s.Registration.Attempts++
				s.Registration.LastAttemptAt = a.now().UTC().Format(time.RFC3339)
				s.Registration.LastError = "join token unavailable"
				s.Registration.Phase = state.RegPhaseFailed
				s.Registration.Active = false
			})
			return false, false, terr
		}
		req := authclient.RegisterRequest{
			JoinToken:      joinToken,
			NodeID:         a.cfg.Egress.NodeID,
			Addresses:      authclient.Addresses{IPv4: a.cfg.Egress.OverlayIPv4, IPv6: a.cfg.Egress.OverlayIPv6},
			MetricsPort:    a.cfg.Egress.MetricsPort,
			SPKISHA256:     metricsPin,
			CertificatePEM: string(a.metricsPair.CertPEM),
			Transport:      a.cfg.Egress.Transport,
		}
		attemptAt := a.now().UTC().Format(time.RFC3339)
		res, rerr := a.client.Register(ctx, req)
		if rerr != nil {
			a.registry.RegistrationAttempt("failure")
			_ = a.updateState(func(s *state.State) {
				s.Registration.Attempts++
				s.Registration.LastAttemptAt = attemptAt
				s.Registration.LastError = rerr.Error()
				s.Registration.Phase = state.RegPhaseFailed
				s.Registration.Active = false
			})
			return false, false, rerr
		}
		a.registry.RegistrationAttempt("success")
		wantMetricsURL = res.MetricsURL
		if werr := a.updateState(func(s *state.State) {
			s.Registration.Active = true
			s.Registration.Phase = state.RegPhaseRegistered
			s.Registration.NodeID = a.cfg.Egress.NodeID
			s.Registration.OverlayIPv4 = a.cfg.Egress.OverlayIPv4
			s.Registration.OverlayIPv6 = a.cfg.Egress.OverlayIPv6
			s.Registration.MetricsPort = a.cfg.Egress.MetricsPort
			s.Registration.MetricsPin = metricsPin
			s.Registration.MetricsURL = res.MetricsURL
			s.Registration.SubscriptionRev = res.SubscriptionRev
			s.Registration.RegisteredAt = attemptAt
			s.Registration.LastAttemptAt = attemptAt
			s.Registration.LastError = ""
			s.Registration.Attempts++
			s.Registration.HY2PinStaged = false
		}); werr != nil {
			return false, false, fmt.Errorf("persist registration state: %w", werr)
		}
		a.log.Info("egress node registered with control plane",
			"node_id", a.cfg.Egress.NodeID, "phase", res.Phase,
			"subscription_rev", res.SubscriptionRev, "metrics_url", wantMetricsURL)
		st = a.State()
	}

	// Initial HY2 pin staging (idempotent add to the subscription pin set).
	if !st.Registration.HY2PinStaged || st.Registration.MetricsPin != metricsPin {
		res, serr := a.client.TLSStage(ctx, hy2Pin)
		if serr != nil {
			a.registry.RegistrationAttempt("failure")
			_ = a.updateState(func(s *state.State) {
				s.Registration.LastError = "hy2 pin stage: " + serr.Error()
			})
			return false, false, fmt.Errorf("stage initial hy2 pin: %w", serr)
		}
		if !contains(res.PinSet, hy2Pin) {
			err := fmt.Errorf("control pin_set %v does not contain current hy2 pin", res.PinSet)
			_ = a.updateState(func(s *state.State) { s.Registration.LastError = err.Error() })
			return false, false, err
		}
		if werr := a.updateState(func(s *state.State) {
			s.Registration.HY2PinStaged = true
			s.Registration.SubscriptionRev = res.SubscriptionRev
			s.Registration.LastError = ""
		}); werr != nil {
			return false, false, fmt.Errorf("persist pin staging state: %w", werr)
		}
		a.log.Info("initial hy2 pin staged with control plane", "pin", hy2Pin, "subscription_rev", res.SubscriptionRev)
		return true, true, nil
	}
	return true, false, nil
}

func (a *App) readJoinToken() (string, error) {
	if a.cfg.Secrets.JoinTokenFile == "" {
		return "", errors.New("join_token_file is not configured")
	}
	data, err := os.ReadFile(a.cfg.Secrets.JoinTokenFile)
	if err != nil {
		return "", fmt.Errorf("read join token file: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !config.IsCanonicalPin(line) {
			// Join tokens are 43-character unpadded base64url strings
			// (docs/design/02 POST /ops/v1/egress/join-tokens).
			return "", errors.New("join token must be a 43-character unpadded base64url string")
		}
		return line, nil
	}
	return "", errors.New("join token file is empty")
}

// renewalLoop periodically retires pending pins and renews certificates inside
// the renewal window.
func (a *App) renewalLoop(ctx context.Context) {
	a.cleanupStaleStagedPin(ctx)
	interval := time.Duration(a.cfg.TLS.RenewCheckIntervalS) * time.Second
	if interval <= 0 {
		interval = time.Hour
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.renewalTick(ctx)
		}
	}
}

// cleanupStaleStagedPin retires a pin that was staged by a renewal which
// crashed before the listener switch (old pair still active).
func (a *App) cleanupStaleStagedPin(ctx context.Context) {
	st := a.State()
	if st.TLS.StagedHY2Pin == "" || st.TLS.StagedHY2Pin == st.TLS.HY2Pin {
		return
	}
	stale := st.TLS.StagedHY2Pin
	_ = a.updateState(func(s *state.State) { s.TLS.StagedHY2Pin = "" })
	if a.renew != nil {
		remaining := a.renew.RetirePending(ctx, []string{stale})
		if len(remaining) > 0 {
			_ = a.updateState(func(s *state.State) { s.TLS.PendingRetire = append(s.TLS.PendingRetire, remaining...) })
		}
	}
}

// renewalTick is one renewal pass (also callable from tests).
func (a *App) renewalTick(ctx context.Context) {
	if a.renew == nil {
		return
	}
	st := a.State()
	if !(st.Registration.Active && st.Registration.HY2PinStaged) {
		return
	}
	if len(st.TLS.PendingRetire) > 0 {
		remaining := a.renew.RetirePending(ctx, st.TLS.PendingRetire)
		if len(remaining) != len(st.TLS.PendingRetire) {
			_ = a.updateState(func(s *state.State) { s.TLS.PendingRetire = append([]string(nil), remaining...) })
		}
	}
	hy2Due, metricsDue, err := a.renew.Due()
	if err != nil {
		a.log.Warn("tls renewal check failed", "error", err.Error())
		return
	}
	if hy2Due {
		res, rerr := a.renew.RenewHY2(ctx)
		if rerr != nil {
			a.registry.TLSRenewal("failure")
			a.log.Error("hy2 tls renewal failed; old pair remains active", "error", rerr.Error())
		} else {
			a.registry.TLSRenewal("success")
			a.log.Info("hy2 tls renewal complete", "new_pin", res.NewPin, "old_pin", res.OldPin, "retired", res.Retired)
		}
	}
	if metricsDue {
		pin, notAfter, merr := a.renew.RenewMetricsSameKey(ctx)
		if merr != nil {
			a.registry.TLSRenewal("failure")
			a.log.Error("metrics tls renewal failed", "error", merr.Error())
		} else {
			a.registry.TLSRenewal("success")
			a.log.Info("metrics tls certificate renewed", "pin", pin, "not_after", notAfter.UTC().Format(time.RFC3339))
		}
	}
}

// WaitRegistered waits until the node is registered and its HY2 pin is staged,
// or the context expires. It is intended for tests and `meshctl egress join`
// style probes.
func (a *App) WaitRegistered(ctx context.Context) error {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		phase, active := a.RegistrationPhase()
		if active && phase == "registered" {
			return nil
		}
		select {
		case <-ctx.Done():
			st := a.State()
			return fmt.Errorf("egress not registered: phase=%s last_error=%q: %w", phase, st.Registration.LastError, ctx.Err())
		case <-t.C:
		}
	}
}

// RunRenewalCheck executes one renewal pass immediately (used by tests and
// administrative probes).
func (a *App) RunRenewalCheck(ctx context.Context) { a.renewalTick(ctx) }

// RenewalManager returns the renewal manager (tests).
func (a *App) RenewalManager() *tlsmgr.RenewalManager { return a.renew }

// MetricsServer returns the HTTPS server (tests).
func (a *App) MetricsServer() *metrics.Server { return a.metricsSrv }

// Sampler returns the traffic sampler (tests).
func (a *App) Sampler() *stats.Sampler { return a.sampler }

// AuxStore returns the optional auxiliary stats store.
func (a *App) AuxStore() *stats.AuxStore { return a.auxStore }

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
