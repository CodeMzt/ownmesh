package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"ownmesh/services/host-agent/internal/audit"
)

// TestHostBinaryRestart runs the shipping command, not a test-mode agent. For
// two independent boots, supply OWNMESH_REBOOT_BINARY and run just this test
// with OWNMESH_REBOOT_PHASE=learn then resume and the same dedicated volume.
func TestHostBinaryRestart(t *testing.T) {
	if phase := os.Getenv(rebootPhaseEnv); phase != "" {
		binary := os.Getenv("OWNMESH_REBOOT_BINARY")
		if !filepath.IsAbs(binary) || (phase != rebootPhaseLearn && phase != rebootPhaseResume) {
			t.Fatal("expected absolute OWNMESH_REBOOT_BINARY and phase learn or resume")
		}
		runBinaryPhase(t, binary, rebootDedicatedDir(t, phase), phase)
		return
	}
	if testing.Short() {
		t.Skip("builds and launches the production host-agent")
	}
	binary := filepath.Join(t.TempDir(), "host-agent.exe")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd/host-agent")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build host-agent: %v: %s", err, out)
	}
	dir := t.TempDir()
	if t.Run(rebootPhaseLearn, func(t *testing.T) { runBinaryPhase(t, binary, dir, rebootPhaseLearn) }) {
		t.Run(rebootPhaseResume, func(t *testing.T) { runBinaryPhase(t, binary, dir, rebootPhaseResume) })
	}
}

func runBinaryPhase(t *testing.T, binary, dir, phase string) {
	pins := filepath.Join(dir, "pins")
	path := filepath.Join(pins, rebootStateFile)
	key := filepath.Join(dir, "host.key")
	var priorKey []byte
	revision := int64(1)
	host, tickets := []rebootTestKey{rebootHostK0, rebootHostK1}, []rebootTestKey{rebootTicketK0, rebootTicketK1}
	id, name, addr := rebootOldPeerID, rebootOldName, "100.64.0.10"
	allowed, denied := byte(0x71), byte(0x72)
	k0 := StatusPinned
	if phase == rebootPhaseResume {
		rebootAssertStateDirLayout(t, pins)
		var err error
		priorKey, err = os.ReadFile(key)
		if err != nil {
			t.Fatal("missing learned host identity")
		}
		revision, host, tickets = 2, host[1:], tickets[1:]
		id, name, addr = rebootNewPeerID, rebootNewName, "100.64.0.20"
		allowed, denied = denied, allowed
		k0 = StatusRetired
	}

	// Hold the very first response until both real SSH attempts are denied.
	// A TCP failure is not an authentication denial.
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	server := rebootStartServer(t, host, func(nonce string) map[string]any {
		once.Do(func() { close(entered) })
		<-release
		now := time.Now().UTC().Truncate(time.Second)
		return rebootPolicyPayload(nonce, revision, now, now.Add(120*time.Second), id, name, addr,
			rebootDevicePublicKey(allowed), "view", "read", false, host, tickets)
	})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	work := t.TempDir()
	auditPath := filepath.Join(work, "audit.jsonl")
	configPath := filepath.Join(work, "host.json")
	cfg, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "target_id": rebootTargetID, "target_name": rebootTargetName,
		"internal_origin": server.srv.URL, "host_key_path": key, "policy_keys_file": path,
		"state_dir": filepath.Join(dir, "state"), "files_root": filepath.Join(dir, "files"),
		"vnc_backend": "tcp://127.0.0.1:5900", "audit_file": auditPath,
		"initial_pins": map[string]any{"host_policy_keys": rebootKeyList(rebootHostK0),
			"password_ticket_keys": rebootKeyList(rebootTicketK0)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-config", configPath)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("agent exited before policy fetch: %v", err)
	case <-ctx.Done():
		t.Fatal("agent did not fetch policy")
	}
	data, err := os.ReadFile(auditPath)
	var event audit.Event
	if err != nil || json.NewDecoder(bytes.NewReader(data)).Decode(&event) != nil || event.Event != "server_start" {
		t.Fatal("missing server_start audit")
	}
	listen, _, _ := strings.Cut(strings.TrimPrefix(event.Detail, "listen="), " ")
	if !strings.HasPrefix(listen, "127.0.0.1:") {
		t.Fatal("expected loopback listener")
	}
	raw, err := os.ReadFile(key)
	if err != nil || (priorKey != nil && !bytes.Equal(priorKey, raw)) {
		t.Fatal("host identity missing or changed")
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	authorized := func(seed byte) bool {
		t.Helper()
		peer, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)))
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", listen, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		client, _, _, err := ssh.NewClientConn(conn, listen, &ssh.ClientConfig{User: "ownmesh", Auth: []ssh.AuthMethod{ssh.PublicKeys(peer)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey())})
		if err != nil {
			if !strings.Contains(err.Error(), "unable to authenticate") {
				t.Fatalf("unexpected SSH failure: %v", err)
			}
			return false
		}
		client.Close()
		return true
	}
	if authorized(denied) || authorized(allowed) {
		t.Fatal("authorization before fresh policy")
	}
	unblock()
	// Releasing the HTTP handler does not mean verification, pin persistence
	// and lease installation have completed. Do not probe readiness with SSH.
	rebootWaitForPolicy(t, auditPath, revision)
	if !authorized(allowed) {
		t.Fatal("freshly granted key rejected after policy installation")
	}
	if authorized(denied) {
		t.Fatal("unexpected grant after refresh")
	}
	cancel()
	<-done
	rebootAssertStateDirLayout(t, pins)
	rebootAssertNoAuthorizationPersisted(t, path)
	initialHost, initialTicket := rebootInitialBindings(t)
	store, err := OpenStateStore(path, initialHost, initialTicket)
	if err != nil {
		t.Fatal(err)
	}
	rebootAssertPinState(t, store.State(), revision,
		map[string]string{rebootHostK0.kid: k0, rebootHostK1.kid: StatusPinned},
		map[string]string{rebootTicketK0.kid: k0, rebootTicketK1.kid: StatusPinned})
}

func rebootWaitForPolicy(t *testing.T, path string, revision int64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// This boot has its own audit log. Only consume complete JSON lines.
		for line := range bytes.Lines(data) {
			if line[len(line)-1] != '\n' {
				break
			}
			var event audit.Event
			if err := json.Unmarshal(line, &event); err != nil {
				t.Fatalf("invalid host audit event: %v", err)
			}
			switch event.Event {
			case "policy_fetch_failed", "policy_verification_failed":
				t.Fatalf("%s: %s", event.Event, event.Code)
			case "policy_applied":
				if event.Code != "ok" || event.TargetID != rebootTargetID || event.Revision != revision {
					t.Fatalf("unexpected applied policy: code=%q revision=%d", event.Code, event.Revision)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no policy_applied audit event for revision %d", revision)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
