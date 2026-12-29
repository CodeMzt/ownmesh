// Command host-agent is the OwnMesh managed-host agent: an embedded
// publickey-only SSH server exposing only allowlisted subsystems/execs under a
// verified, monotonically-expiring host-policy lease.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"ownmesh/services/host-agent/internal/agent"
	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/config"
	"ownmesh/services/host-agent/internal/identity"
	"ownmesh/services/host-agent/internal/policy"
)

func main() {
	configPath := flag.String("config", "", "path to host-agent JSON configuration")
	desktop := flag.Bool("desktop", false, "use a console download with private desktop-user state")
	printFP := flag.Bool("print-fingerprint", false, "load/create the host key, print its SHA-256 fingerprint, and exit")
	checkOnly := flag.Bool("check-config", false, "validate configuration and exit")
	clipboard := flag.Bool("clipboard", false, "enable the clipboard helper installed alongside host-agent")
	flag.Parse()
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "usage: host-agent -config <host-agent.json> [-desktop] [-clipboard] [-print-fingerprint|-check-config]")
		os.Exit(2)
	}
	load := config.Load
	if *desktop {
		load = loadDesktop
	}
	cfg, err := load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("locate host-agent: %v", err)
	}
	if err := prepareHost(cfg, *configPath, exe, *clipboard); err != nil {
		log.Fatalf("config: %v", err)
	}
	if *checkOnly {
		fmt.Printf("config ok: target_id=%s listen=%s policy_keys_file=%s clipboard_helper=%t\n", cfg.TargetID, cfg.Listen, cfg.PolicyKeysFile, cfg.ClipboardHelper != "")
		return
	}
	var hostKey *identity.HostKey
	if *desktop {
		hostKey, err = desktopIdentity(cfg)
	} else if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		log.Fatalf("state_dir: %v", err)
	} else {
		hostKey, err = identity.LoadOrCreate(cfg.HostKeyPath)
	}
	if err != nil {
		log.Fatalf("host key: %v", err)
	}
	if *printFP {
		fmt.Printf("host_key_fingerprint_sha256=%s\nopenssh=%s\n", hostKey.FingerprintHex(), hostKey.FingerprintOpenSSH())
		fmt.Printf("ssh_host_fingerprint=%s\n", hostKey.FingerprintPolicy())
		return
	}

	if *desktop && !confirmDesktop(cfg, hostKey, os.Stdin, os.Stdout) {
		return
	}
	al, err := openAudit(cfg)
	if err != nil {
		log.Fatalf("audit: %v", err)
	}
	defer al.Close()

	initialHost, err := convertKeys(cfg.InitialPins.HostPolicyKeys, policy.PurposeHostPolicy)
	if err != nil {
		log.Fatalf("initial_pins.host_policy_keys: %v", err)
	}
	initialTicket, err := convertKeys(cfg.InitialPins.PasswordTicketKeys, policy.PurposePasswordTicket)
	if err != nil {
		log.Fatalf("initial_pins.password_ticket_keys: %v", err)
	}
	store, err := policy.OpenStateStore(cfg.PolicyKeysFile, initialHost, initialTicket)
	if err != nil {
		log.Fatalf("policy key state: %v", err)
	}
	client, err := policy.NewOriginClient(cfg.InternalOrigin, cfg.InternalAddress)
	if err != nil {
		log.Fatalf("policy client: %v", err)
	}
	pm, err := policy.NewManager(policy.ManagerConfig{
		Origin: cfg.InternalOrigin, TargetID: cfg.TargetID, TargetName: cfg.TargetName,
		MaxTTL: cfg.PolicyTTL, Skew: cfg.Skew, PollInterval: cfg.Poll, HTTPTimeout: cfg.PolicyHTTPDeadline,
		MaxBodyBytes: cfg.MaxPolicyBodyBytes, Audit: al, Client: client,
	}, store)
	if err != nil {
		log.Fatalf("policy manager: %v", err)
	}
	ag, err := agent.New(agent.Options{Config: cfg, HostKey: hostKey, Manager: pm, Audit: al})
	if err != nil {
		log.Fatalf("agent: %v", err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ln, err := listenOnMesh(ctx, cfg.Listen, net.Listen, 2*time.Minute)
	if err != nil {
		_ = ag.Close()
		if ctx.Err() != nil {
			return
		}
		log.Fatalf("listen %s: %v", cfg.Listen, err)
	}

	al.Log(audit.Event{
		Event: "server_start", Code: "ok", Detail: fmt.Sprintf("listen=%s clock=%s suspend_inclusive=%t host_key_sha256=%s host_key_generated=%t", ln.Addr(), pm.ClockName(), pm.SuspendInclusive(), hostKey.FingerprintHex(), hostKey.Generated),
	})
	log.Printf("ownmesh host-agent starting: target=%s listen=%s host_key_sha256=%s clock=%s", cfg.TargetID, ln.Addr(), hostKey.FingerprintHex(), pm.ClockName())

	go pm.Run(ctx)
	go transferJanitor(ctx, ag)
	go func() {
		<-ctx.Done()
		_ = ag.Close()
	}()
	serveErr := ag.Serve(ln)
	_ = ag.Close()
	if serveErr != nil && ctx.Err() == nil {
		log.Fatalf("serve: %v", serveErr)
	}
	al.Log(audit.Event{Event: "server_stop", Code: "ok"})
}

func convertKeys(in []config.KeyObject, purpose string) ([]policy.KeyBinding, error) {
	out := make([]policy.KeyBinding, 0, len(in))
	for _, k := range in {
		kb, err := policy.ParseKeyBinding(policy.KeyObject{
			Kid: k.Kid, Purpose: k.Purpose, PublicKey: k.PublicKey, NotBefore: k.NotBefore, NotAfter: k.NotAfter,
		}, purpose)
		if err != nil {
			return nil, err
		}
		out = append(out, kb)
	}
	return out, nil
}

func openAudit(cfg *config.Config) (*audit.Logger, error) {
	if cfg.AuditFile != "" {
		return audit.OpenFile(cfg.AuditFile, cfg.TargetID)
	}
	return audit.New(os.Stderr, cfg.TargetID), nil
}

func transferJanitor(ctx context.Context, ag *agent.Agent) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = ag.Transfer().CleanupExpired()
		}
	}
}
