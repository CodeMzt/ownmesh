package agent_test

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"ownmesh/services/host-agent/internal/agent"
	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/policy"
)

func (h *harness) restartAgent(t *testing.T) {
	t.Helper()
	if err := h.ag.Close(); err != nil {
		t.Fatalf("close agent before restart: %v", err)
	}
	hk, err := policy.ParseKeyBinding(h.hpKey.obj, policy.PurposeHostPolicy)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := policy.ParseKeyBinding(h.ptKey.obj, policy.PurposePasswordTicket)
	if err != nil {
		t.Fatal(err)
	}
	st, err := policy.OpenStateStore(h.cfg.PolicyKeysFile, []policy.KeyBinding{hk}, []policy.KeyBinding{tk})
	if err != nil {
		t.Fatalf("reopen state store: %v", err)
	}
	h.audit = audit.New(nil, h.cfg.TargetID)
	pm, err := policy.NewManager(policy.ManagerConfig{
		Origin: h.cfg.InternalOrigin, TargetID: h.cfg.TargetID, TargetName: h.cfg.TargetName,
		MaxTTL: h.cfg.PolicyTTL, Skew: h.cfg.Skew, PollInterval: h.cfg.Poll, HTTPTimeout: h.cfg.PolicyHTTPDeadline,
		MaxBodyBytes: h.cfg.MaxPolicyBodyBytes, Clock: h.clock, Now: h.now, Audit: h.audit,
	}, st)
	if err != nil {
		t.Fatalf("reopen policy manager: %v", err)
	}
	h.manager = pm
	ag, err := agent.New(agent.Options{
		Config: h.cfg, HostKey: h.hostKey, Manager: pm, Audit: h.audit,
		Clipboard: h.clipboard, Rotator: h.rotator, Now: h.now,
	})
	if err != nil {
		t.Fatalf("reopen agent: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ag.Close()
		t.Fatalf("re-listen: %v", err)
	}
	h.ag = ag
	h.ln = ln
	t.Cleanup(func() { _ = ag.Close() })
	go func() { _ = ag.Serve(ln) }()
}

func TestTransferSSHCleanupAcrossRestartAndExpiry(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	client := h.dial(h.devA)
	defer func() { _ = client.Close() }()
	tc, err := openTransfer(t, client)
	if err != nil {
		t.Fatalf("open transfer: %v", err)
	}

	// Start transfer A at t=0 (TTL is 1h in harness).
	payloadA := bytes.Repeat([]byte("expire-on-restart-"), 3000) // 54000 bytes
	beginA := tc.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "stale.bin", "dest_rel_dir": "Documents",
		"size": len(payloadA), "source_mtime_ns": 100,
	})
	if transferErrCode(beginA) != "" {
		t.Fatalf("beginA: %v", beginA)
	}
	idA := beginA["result"].(map[string]any)["transfer_id"].(string)
	if w := tc.write(idA, 0, payloadA[:20000]); transferErrCode(w) != "" {
		t.Fatalf("writeA: %v", w)
	}
	recA, _ := h.ag.Transfer().Record(idA)

	// Advance 30m and start transfer B so B stays valid when A expires at +35m.
	h.advanceWall(30 * time.Minute)
	h.fetch()
	payloadB := bytes.Repeat([]byte("survive-restart-"), 2000) // 32000 bytes
	beginB := tc.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "resumed.bin", "dest_rel_dir": "Documents",
		"size": len(payloadB), "source_mtime_ns": 200,
	})
	if transferErrCode(beginB) != "" {
		t.Fatalf("beginB: %v", beginB)
	}
	idB := beginB["result"].(map[string]any)["transfer_id"].(string)
	if w := tc.write(idB, 0, payloadB[:10000]); transferErrCode(w) != "" {
		t.Fatalf("writeB: %v", w)
	}
	recB, _ := h.ag.Transfer().Record(idB)
	tc.close()

	// Append uncommitted trailing bytes to B's temp to simulate a crash between
	// temp write and durable record update.
	tempBPath := filepath.Join(h.rootDir, "Documents", recB.TempName)
	tempAPath := filepath.Join(h.rootDir, "Documents", recA.TempName)
	if err := h.ag.Close(); err != nil {
		t.Fatalf("close before injecting crash bytes: %v", err)
	}
	f, err := os.OpenFile(tempBPath, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("CRASH-TAIL")); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	// Advance 35m (t=65m): A expired, B still open.
	h.advanceWall(35 * time.Minute)
	h.restartAgent(t)

	// Startup recovery expired A and removed its temp, truncated B back to 10000.
	if _, err := os.Stat(tempAPath); !os.IsNotExist(err) {
		t.Fatalf("expired temp A still exists after restart: %v", err)
	}
	gotA, ok := h.ag.Transfer().Record(idA)
	if !ok || gotA.State != "expired" || !gotA.TempRemoved {
		t.Fatalf("record A after restart = %+v ok=%v", gotA, ok)
	}
	if !h.audit.HasMatch("transfer_expired", "expired") {
		t.Fatalf("startup expiry not audited: %+v", h.audit.Events())
	}
	fiB, err := os.Stat(tempBPath)
	if err != nil || fiB.Size() != 10000 {
		t.Fatalf("temp B after restart: fi=%v err=%v, want size 10000", fiB, err)
	}

	// Authenticate again over real SSH after restart.
	h.fetch()
	client2 := h.dial(h.devA)
	defer func() { _ = client2.Close() }()
	tc2, err := openTransfer(t, client2)
	if err != nil {
		t.Fatalf("open transfer after restart: %v", err)
	}
	defer tc2.close()

	// A is expired and cannot be resumed, written, committed, or aborted.
	stA := tc2.call("status", map[string]any{"transfer_id": idA})
	if stA["result"].(map[string]any)["state"] != "expired" {
		t.Fatalf("status(A) = %v, want expired", stA)
	}
	if code := transferErrCode(tc2.call("resume", map[string]any{"transfer_id": idA, "source_size": len(payloadA), "source_mtime_ns": 100})); code != "invalid_state" {
		t.Fatalf("resume(A) code = %q", code)
	}
	if code := transferErrCode(tc2.write(idA, 20000, []byte("x"))); code != "invalid_state" {
		t.Fatalf("write(A) code = %q", code)
	}
	if code := transferErrCode(tc2.call("commit", map[string]any{"transfer_id": idA})); code != "replay_rejected" {
		t.Fatalf("commit(A) code = %q", code)
	}
	if code := transferErrCode(tc2.call("abort", map[string]any{"transfer_id": idA})); code != "replay_rejected" {
		t.Fatalf("abort(A) code = %q", code)
	}

	// B resumes cleanly from the truncated durable offset and commits with SHA-256 readback.
	resB := tc2.call("resume", map[string]any{"transfer_id": idB, "source_size": len(payloadB), "source_mtime_ns": 200})
	if transferErrCode(resB) != "" {
		t.Fatalf("resume(B): %v", resB)
	}
	rr := resB["result"].(map[string]any)
	if rr["bytes_committed"].(json.Number).String() != "10000" || rr["prefix_sha256"] != sha256Hex(payloadB[:10000]) {
		t.Fatalf("resume(B) = %v", rr)
	}
	if w := tc2.write(idB, 10000, payloadB[10000:]); transferErrCode(w) != "" {
		t.Fatalf("write(B): %v", w)
	}
	commitB := tc2.call("commit", map[string]any{"transfer_id": idB})
	if transferErrCode(commitB) != "" || commitB["result"].(map[string]any)["sha256"] != sha256Hex(payloadB) {
		t.Fatalf("commit(B) = %v", commitB)
	}
	gotBBytes, err := os.ReadFile(filepath.Join(h.rootDir, "Documents", "resumed.bin"))
	if err != nil || !bytes.Equal(gotBBytes, payloadB) {
		t.Fatalf("resumed.bin mismatch: %v", err)
	}

	// Runtime expiry janitor sweep removes an active open transfer past TTL.
	beginC := tc2.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "janitor.bin", "dest_rel_dir": "Documents",
		"size": 100, "source_mtime_ns": 300,
	})
	if transferErrCode(beginC) != "" {
		t.Fatalf("beginC: %v", beginC)
	}
	idC := beginC["result"].(map[string]any)["transfer_id"].(string)
	if w := tc2.write(idC, 0, bytes.Repeat([]byte("j"), 100)); transferErrCode(w) != "" {
		t.Fatalf("writeC: %v", w)
	}
	recC, _ := h.ag.Transfer().Record(idC)
	tempCPath := filepath.Join(h.rootDir, "Documents", recC.TempName)
	h.advanceWall(61 * time.Minute)
	h.fetch()
	if n := h.ag.Transfer().CleanupExpired(); n != 1 {
		t.Fatalf("CleanupExpired = %d, want 1", n)
	}
	if _, err := os.Stat(tempCPath); !os.IsNotExist(err) {
		t.Fatalf("janitor did not remove expired temp C: %v", err)
	}
	stC := tc2.call("status", map[string]any{"transfer_id": idC})
	if stC["result"].(map[string]any)["state"] != "expired" {
		t.Fatalf("status(C) = %v, want expired", stC)
	}
	if code := transferErrCode(tc2.call("commit", map[string]any{"transfer_id": idC})); code != "replay_rejected" {
		t.Fatalf("commit(C) after janitor code = %q", code)
	}
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "janitor.bin")); !os.IsNotExist(err) {
		t.Fatalf("expired transfer C published destination")
	}

	// Unreferenced fixture temp (.ownmesh-part-deadbeef) is never scanned/deleted,
	// and remains invisible and unreadable over raw SFTP.
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", ".ownmesh-part-deadbeef")); err != nil {
		t.Fatalf("unreferenced fixture temp was removed: %v", err)
	}
	sc, err := sftp.NewClient(client2)
	if err != nil {
		t.Fatalf("sftp client: %v", err)
	}
	defer sc.Close()
	if f, err := sc.Open("Documents/.ownmesh-part-deadbeef"); err == nil {
		_ = f.Close()
		t.Fatalf("raw SFTP opened internal temp")
	}
	ents, err := sc.ReadDir("Documents")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".ownmesh-part-") || strings.HasPrefix(e.Name(), ".ownmesh-trash") {
			t.Fatalf("raw SFTP listing leaked internal entry %q", e.Name())
		}
	}
}
