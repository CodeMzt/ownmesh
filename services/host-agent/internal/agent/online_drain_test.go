// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/agent"
	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/config"
	"ownmesh/services/host-agent/internal/identity"
	"ownmesh/services/host-agent/internal/policy"
)

type drainTarget struct {
	Origin string             `json:"origin"`
	ID     string             `json:"target_id"`
	Name   string             `json:"target_name"`
	Pins   config.InitialPins `json:"initial_pins"`
}

// TestOnlineTargetDrain uses real elapsed time and the normal poller. The Python
// control plane runs on loopback with a test overlay source and fake Headscale.
func TestOnlineTargetDrain(t *testing.T) {
	python := os.Getenv("OWNMESH_CONTROL_PYTHON")
	if python == "" {
		t.Skip("set OWNMESH_CONTROL_PYTHON to the control-plane interpreter")
	}
	if !filepath.IsAbs(python) {
		t.Fatal("OWNMESH_CONTROL_PYTHON must be an absolute path")
	}
	for _, action := range []string{"disable", "revoke"} {
		t.Run(action, func(t *testing.T) {
			dev := newP256Device("", "phone-a")
			// Bound startup, control replies and cleanup even if the child hangs.
			ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
			t.Cleanup(cancel)
			cmd := exec.CommandContext(ctx, python, "-u", "tests/host_policy_fixture.py", dev.Pub)
			cmd.Dir = filepath.Join("..", "..", "..", "control-plane")
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = stdin.Close()
				if err := cmd.Wait(); err != nil {
					t.Errorf("control fixture exit: %v", err)
				}
			})
			replies := json.NewDecoder(stdout)
			var target drainTarget
			if err := replies.Decode(&target); err != nil {
				t.Fatalf("control fixture startup: %v", err)
			}
			h := startDrainAgent(t, target)
			waitUntil(t, 10*time.Second, "initial signed policy", func() bool { return h.manager.Current() != nil })
			initial := h.manager.Current()
			if initial.SignedDuration != 120*time.Second || len(initial.AuthenticatedKids) == 0 || len(initial.Policy.Grants) != 1 {
				t.Fatal("expected one signed grant with default TTL")
			}
			_, sc := openLiveSFTP(t, h, dev)
			start := time.Now()
			if _, err := fmt.Fprintln(stdin, action); err != nil {
				t.Fatal(err)
			}
			var ack struct {
				OK bool `json:"ok"`
			}
			if err := replies.Decode(&ack); err != nil || !ack.OK {
				t.Fatalf("target action not acknowledged: %v", err)
			}

			// Wait passively for the client to see the channel close. No new I/O,
			// manual FetchOnce, deadline check or audit polling can trigger it.
			closed := make(chan struct{})
			go func() { _ = sc.Wait(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(30*time.Second - time.Since(start)):
				t.Fatal("SFTP did not close within 30s")
			}
			elapsed := time.Since(start)
			if elapsed > 30*time.Second {
				t.Fatalf("late close: %v", elapsed)
			}
			waitAuditCount(t, h, 1, func(event, _, detail, reason string) bool {
				return event == "channel_close" && detail == "sftp" && reason == "policy_revoked"
			})
			next := h.manager.Current()
			if next == nil || next.PolicyRevision <= initial.PolicyRevision || len(next.AuthenticatedKids) == 0 ||
				len(next.Policy.Grants) != 0 || len(next.Policy.Peers) != 0 || h.audit.HasMatch("lease_expired", "") {
				t.Fatal("expected a newer signed empty policy, not lease expiry")
			}
			if _, err := sc.ReadDir("Documents"); err == nil {
				t.Fatal("revoked SFTP channel still usable")
			}
			if client, err := h.dialDev(dev); err == nil {
				_ = client.Close()
				t.Fatal("new SSH authentication accepted after drain")
			} else if !strings.Contains(err.Error(), "unable to authenticate") {
				t.Fatalf("expected SSH authentication denial, not transport failure: %v", err)
			}
			waitAuditCount(t, h, 1, func(event, code, _, _ string) bool { return event == "auth_failure" && code == "auth_failed" })
			t.Logf("action=%s elapsed_ms=%d revision=%d->%d clock=%s", action, elapsed.Milliseconds(), initial.PolicyRevision, next.PolicyRevision, h.manager.ClockName())
		})
	}
}

func startDrainAgent(t *testing.T, target drainTarget) *harness {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		Listen: "127.0.0.1:0", InternalOrigin: target.Origin, TargetID: target.ID, TargetName: target.Name,
		InitialPins: target.Pins, StateDir: filepath.Join(dir, "state"), PolicyKeysFile: filepath.Join(dir, "state", "policy-keys.json"),
		HostKeyPath: filepath.Join(dir, "host_key"), VNCBackend: "tcp://127.0.0.1:1", FilesRoot: filepath.Join(dir, "files"), FilesAccount: "alice",
	}
	if err := os.MkdirAll(filepath.Join(cfg.FilesRoot, "Documents"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.FilesRoot, "Documents", "hello.txt"), []byte("hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatal(err)
	}
	if cfg.Poll != 15*time.Second || cfg.PolicyTTL != 120*time.Second {
		t.Fatal("unexpected policy defaults")
	}
	bindings := func(keys []config.KeyObject, purpose string) []policy.KeyBinding {
		var pins []policy.KeyBinding
		for _, k := range keys {
			pin, err := policy.ParseKeyBinding(policy.KeyObject(k), purpose)
			if err != nil {
				t.Fatal(err)
			}
			pins = append(pins, pin)
		}
		return pins
	}
	store, err := policy.OpenStateStore(cfg.PolicyKeysFile, bindings(target.Pins.HostPolicyKeys, policy.PurposeHostPolicy), bindings(target.Pins.PasswordTicketKeys, policy.PurposePasswordTicket))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, cfg: cfg, audit: audit.New(nil, cfg.TargetID)}
	h.hostKey, err = identity.LoadOrCreate(cfg.HostKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	h.manager, err = policy.NewManager(policy.ManagerConfig{
		Origin: cfg.InternalOrigin, TargetID: cfg.TargetID, TargetName: cfg.TargetName,
		MaxTTL: cfg.PolicyTTL, Skew: cfg.Skew, PollInterval: cfg.Poll, HTTPTimeout: cfg.PolicyHTTPDeadline, Audit: h.audit,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	h.ag, err = agent.New(agent.Options{Config: cfg, HostKey: h.hostKey, Manager: h.manager, Audit: h.audit})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.ag.Close() })
	h.ln, err = net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = h.ag.Serve(h.ln) }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.manager.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return h
}
