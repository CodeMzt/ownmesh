// Command egress-proxy is the OwnMesh egress proxy process (UID 10002):
// it supervises the pinned Hysteria 2 and GOST binaries, forces client
// authentication through egress-ctl Unix sockets, serves control.sock for
// TLS reload commands and owns the public HY2 / overlay GOST listeners.
// It never holds control-plane tokens or credentials.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authserver"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/firewall"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxy"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
)

func main() {
	// The kernel follows the symlink, but argv[0] keeps the invoked name.
	// Dispatch before parsing flags so no credential can appear in usage errors.
	if filepath.Base(os.Args[0]) == proxycfg.HY2AuthHelperName {
		socket := os.Getenv(proxycfg.HY2AuthSocketEnv)
		if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.ContainsAny(socket, "\r\n") {
			fmt.Fprintln(os.Stderr, "hy2 auth helper: invalid or missing socket path")
			os.Exit(2)
		}
		os.Exit(authserver.RunHY2Helper(context.Background(), socket, os.Args[1:], os.Stdout, os.Stderr))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to egress-proxy.toml")
	showVersion := fs.Bool("version", false, "print version and exit")
	logLevel := fs.String("log-level", envOr("OWNMESH_LOG_LEVEL", "info"), "log level: debug | info | warn | error")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "egress-proxy "+config.DefaultVersion)
		return 0
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "egress-proxy: --config is required")
		return 2
	}
	cfg, digest, err := config.LoadProxyWithDigest(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "egress-proxy:", err)
		return 1
	}
	if err := firewall.Require(cfg.Identity.ProxyUID, digest, cfg); err != nil {
		fmt.Fprintln(stderr, "egress-proxy:", err)
		return 1
	}
	logger := logx.New(stderr, "egress-proxy", logx.ParseLevel(*logLevel))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	exe, err := os.Executable()
	if err != nil {
		logger.Error("egress-proxy startup failed: cannot resolve own executable")
		return 1
	}
	helperBin, err := installedHelper(exe)
	if err != nil {
		logger.Error("egress-proxy startup failed: invalid HY2 auth helper", "error", err.Error())
		return 1
	}

	statsAuth, err := waitForStatsAuth(ctx, cfg, logger)
	if err != nil {
		logger.Error("egress-proxy startup failed: stats-auth descriptor unavailable", "error", err.Error(), "path", cfg.Paths.StatsAuthFile)
		return 1
	}
	rt, err := proxy.NewRuntime(cfg, statsAuth, helperBin, logger)
	if err != nil {
		logger.Error("egress-proxy startup failed", "error", err.Error())
		return 1
	}
	if err := rt.Run(ctx); err != nil {
		logger.Error("egress-proxy exited with error", "error", err.Error())
		return 1
	}
	return 0
}

// waitForStatsAuth waits for egress-ctl to publish the shared runtime
// stats-auth descriptor (loopback stats API secrets). It retries until
// stats_auth_wait_s, then fails closed with a clear error.
func waitForStatsAuth(ctx context.Context, cfg *config.ProxyConfig, logger *logx.Logger) (*config.StatsAuth, error) {
	deadline := time.Now().Add(time.Duration(cfg.Stats.StatsAuthWaitS) * time.Second)
	logged := false
	for {
		sa, err := config.LoadStatsAuth(cfg.Paths.StatsAuthFile)
		if err == nil && sa.StatsAuthMatchesConfig(cfg.Stats.HY2StatsBind, cfg.Stats.GOSTStatsBind) {
			return sa, nil
		}
		if err == nil {
			err = errors.New("stats-auth descriptor does not match configured stats binds")
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for %s: %v", cfg.Paths.StatsAuthFile, err)
		}
		if !logged {
			logger.Info("waiting for egress-ctl stats-auth descriptor", "path", cfg.Paths.StatsAuthFile)
			logged = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// installedHelper requires the image's own adjacent alias. Never resolve the
// returned path itself, since Hysteria must execute it with the alias name.
func installedHelper(exe string) (string, error) {
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	self, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	alias := filepath.Join(filepath.Dir(resolved), proxycfg.HY2AuthHelperName)
	helper, err := os.Stat(alias)
	if err != nil {
		return "", err
	}
	if !self.Mode().IsRegular() || !os.SameFile(self, helper) {
		return "", errors.New("ownmesh-hy2-auth must link to egress-proxy")
	}
	return alias, nil
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
