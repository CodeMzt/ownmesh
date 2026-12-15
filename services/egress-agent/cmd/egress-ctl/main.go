// Command egress-ctl is the OwnMesh egress control process (UID 10003):
// auth adapter (auth.sock HTTP JSON + gost-auth.sock gRPC), metrics/health
// HTTPS on the adopted overlay address, TLS manager and pin-staged renewal,
// registration and traffic sampling.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/ctlapp"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/firewall"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			*m = append(*m, p)
		}
	}
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress-ctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to egress-ctl.toml")
	attest := fs.String("attest-firewall", "", "host verifier only: path to trusted egress-proxy.toml")
	printPlan := fs.String("print-firewall-plan", "", "print the per-UID firewall plan and exit: nft | iptables")
	showVersion := fs.Bool("version", false, "print version and exit")
	logLevel := fs.String("log-level", envOr("OWNMESH_LOG_LEVEL", "info"), "log level: debug | info | warn | error")
	var dnsResolvers, controlIPs multiFlag
	fs.Var(&controlIPs, "control-overlay-ip", "adopted control node IP for split plans (repeat for dual stack)")
	fs.Var(&dnsResolvers, "dns-resolver", "DNS resolver ip:53 reachable by egress-ctl (repeatable; required for split firewall plans)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "egress-ctl "+config.DefaultVersion)
		return 0
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "egress-ctl: --config is required")
		return 2
	}
	if *attest != "" {
		if err := firewall.TrustedInputs(*configPath, *attest); err != nil {
			fmt.Fprintln(stderr, "egress-ctl:", err)
			return 1
		}
	}
	cfg, digest, err := config.LoadCtlWithDigest(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "egress-ctl:", err)
		return 1
	}
	if *attest != "" {
		if *printPlan != "" {
			return 2
		}
		if err := firewall.Attest(cfg, digest, *attest, dnsResolvers, controlIPs, stdout); err != nil {
			fmt.Fprintln(stderr, "egress-ctl:", err)
			return 1
		}
		return 0
	}
	if *printPlan != "" {
		if err := printFirewallPlan(cfg, *printPlan, dnsResolvers, controlIPs, stdout); err != nil {
			fmt.Fprintln(stderr, "egress-ctl:", err)
			return 1
		}
		return 0
	}
	if err := firewall.Require(cfg.Identity.CtlUID, digest, cfg); err != nil {
		fmt.Fprintln(stderr, "egress-ctl:", err)
		return 1
	}
	logger := logx.New(stderr, "egress-ctl", logx.ParseLevel(*logLevel))
	app, err := ctlapp.New(cfg, logger, cfg.Egress.Version)
	if err != nil {
		logger.Error("egress-ctl initialization failed", "error", err.Error())
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx); err != nil {
		logger.Error("egress-ctl exited with error", "error", err.Error())
		return 1
	}
	return 0
}

func printFirewallPlan(cfg *config.CtlConfig, kind string, resolvers, controlIPs []string, w io.Writer) error {
	plan, err := firewall.BuildPlan(cfg, resolvers, controlIPs...)
	if err != nil {
		return err
	}
	var out string
	switch kind {
	case "nft", "nftables":
		out, err = firewall.RenderNFT(plan)
	case "iptables":
		out, err = firewall.RenderIPTables(plan)
	default:
		return fmt.Errorf("unknown firewall plan kind %q (want nft or iptables)", kind)
	}
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, out)
	return err
}

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
