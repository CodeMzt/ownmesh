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
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxy"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "auth-helper" {
		return runAuthHelper(args[1:], stdout, stderr)
	}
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
	cfg, err := config.LoadProxyConfig(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "egress-proxy:", err)
		return 1
	}
	logger := logx.New(stderr, "egress-proxy", logx.ParseLevel(*logLevel))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	statsAuth, err := waitForStatsAuth(ctx, cfg, logger)
	if err != nil {
		logger.Error("egress-proxy startup failed: stats-auth descriptor unavailable", "error", err.Error(), "path", cfg.Paths.StatsAuthFile)
		return 1
	}
	helperBin := cfg.Binaries.AuthHelper
	if helperBin == "" {
		exe, exErr := os.Executable()
		if exErr != nil {
			logger.Error("egress-proxy startup failed: cannot resolve own executable for HY2 auth helper", "error", exErr.Error())
			return 1
		}
		if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
			exe = resolved
		}
		helperBin = exe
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

// runAuthHelper implements `egress-proxy auth-helper --socket <path> --protocol hy2 -- <addr> <auth> <tx>`.
// It is invoked by Hysteria 2 command authentication; exit code 0 + stdout id
// allows the client, any other outcome rejects it.
func runAuthHelper(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("auth-helper", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "/run/ownmesh/egress/auth.sock", "path to egress-ctl auth.sock")
	protocol := fs.String("protocol", "hy2", "auth protocol (hy2)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *protocol != "hy2" {
		fmt.Fprintln(stderr, "hy2 auth helper: unsupported protocol (only hy2 is supported via command auth)")
		return 2
	}
	return authserver.RunHY2Helper(context.Background(), *socket, fs.Args(), stdout, stderr)
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
