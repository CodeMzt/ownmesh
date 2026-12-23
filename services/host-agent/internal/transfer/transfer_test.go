package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/canonjson"
)

var callerAlice = Caller{Principal: "dev_phone_a", Device: "dev_work_pc"}
var callerBob = Caller{Principal: "dev_phone_b", Device: "dev_work_pc"}

type testEnv struct {
	t      *testing.T
	root   string
	state  string
	mgr    *Manager
	nowMu  sync.Mutex
	nowVal time.Time
	auditL *audit.Logger
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	root := t.TempDir()
	state := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "Documents"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := &testEnv{t: t, root: root, state: state, nowVal: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC), auditL: audit.New(nil, "dev_work_pc")}
	e.mgr = e.open()
	return e
}

func (e *testEnv) open() *Manager {
	e.t.Helper()
	m, err := NewManager(ManagerConfig{
		StateDir: e.state, RootDir: e.root, Account: "alice", DeviceID: "dev_work_pc", TargetID: "dev_work_pc",
		TTL: time.Hour, Now: e.now, Audit: e.auditL,
	})
	if err != nil {
		e.t.Fatalf("NewManager: %v", err)
	}
	return m
}

func (e *testEnv) now() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.nowVal
}

func (e *testEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.nowVal = e.nowVal.Add(d)
	e.nowMu.Unlock()
}

func (e *testEnv) begin(name string, data []byte) map[string]any {
	e.t.Helper()
	res, pe := e.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: name, Size: int64(len(data)), SourceMtimeNS: 1767225600000000000, ChunkSize: ChunkSize})
	if pe != nil {
		e.t.Fatalf("begin: %v", pe)
	}
	return res
}

func (e *testEnv) writeAll(c Caller, id string, data []byte, chunk int) {
	e.t.Helper()
	for off := 0; off < len(data); off += chunk {
		end := off + chunk
		if end > len(data) {
			end = len(data)
		}
		res, pe := e.mgr.Write(c, WriteParams{TransferID: id, Offset: int64(off), Length: int64(end - off)}, data[off:end])
		if pe != nil {
			e.t.Fatalf("write at %d: %v", off, pe)
		}
		if res["bytes_committed"].(int64) != int64(end) {
			e.t.Fatalf("bytes_committed = %v, want %d", res["bytes_committed"], end)
		}
	}
}

func TestBeginWriteCommitReadback(t *testing.T) {
	env := newTestEnv(t)
	defer env.mgr.Close()
	payload := bytes.Repeat([]byte("ownmesh-upload-payload-"), 4000)
	sum := sha256.Sum256(payload)
	res := env.begin("report.pdf", payload)
	id := res["transfer_id"].(string)
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatalf("transfer_id = %q", id)
	}
	limits := res["limits"].(map[string]any)
	if limits["max_data_bytes"] != MaxDataPayload || limits["transfer_v1"] != true || limits["rename_noreplace"] != true || limits["max_path_bytes"] != 2048 {
		t.Fatalf("limits = %v", limits)
	}
	if res["chunk_size"] != ChunkSize {
		t.Fatalf("chunk_size = %v", res["chunk_size"])
	}
	// Durable record exists, temp exists with internal name, dest untouched.
	if _, err := os.Stat(env.mgr.RecordPath(id)); err != nil {
		t.Fatalf("record file missing: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Join(env.root, "Documents"))
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), TempPrefix) {
		t.Fatalf("expected exactly one .ownmesh-part temp in Documents, got %v", entries)
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", "report.pdf")); !os.IsNotExist(err) {
		t.Fatalf("destination exists before commit")
	}
	if runtime.GOOS != "windows" {
		fi, _ := entries[0].Info()
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("temp mode = %o, want 0600", fi.Mode().Perm())
		}
		ri, _ := os.Stat(env.mgr.RecordPath(id))
		if ri.Mode().Perm() != 0o600 {
			t.Fatalf("record mode = %o, want 0600", ri.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Join(env.state, "transfers"))
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("records dir mode = %o, want 0700", di.Mode().Perm())
		}
	}
	// Wrong offset, oversize, incomplete commit.
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 5, Length: 4}, []byte("abcd")); pe == nil || pe.Code != "offset_mismatch" {
		t.Fatalf("bad offset: %v", pe)
	}
	if _, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("incomplete commit: %v", pe)
	}
	// Write in legal chunks (first 65536 then remainder).
	first := 65536
	if first > len(payload) {
		first = len(payload)
	}
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 0, Length: int64(first)}, payload[:first]); pe != nil {
		t.Fatalf("first write: %v", pe)
	}
	if first < len(payload) {
		rest := payload[first:]
		if len(rest) > MaxDataPayload {
			t.Fatalf("test payload remainder %d exceeds one data frame", len(rest))
		}
		res2, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: int64(first), Length: int64(len(rest))}, rest)
		if pe != nil {
			t.Fatalf("second write: %v", pe)
		}
		if res2["bytes_committed"].(int64) != int64(len(payload)) {
			t.Fatalf("bytes_committed = %v", res2["bytes_committed"])
		}
	}
	// Mis-sized data rejected by manager.
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: int64(len(payload)) - 1, Length: 1}, []byte("ab")); pe == nil || pe.Code != "frame_sequence_error" {
		t.Fatalf("bad data length: %v", pe)
	}
	// Data beyond declared size rejected (offset is already at committed length).
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: int64(len(payload)), Length: 1}, []byte("x")); pe == nil || pe.Code != "size_exceeded" {
		t.Fatalf("oversize: %v", pe)
	}
	cres, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id})
	if pe != nil {
		t.Fatalf("commit: %v", pe)
	}
	if cres["sha256"] != hex.EncodeToString(sum[:]) || cres["committed_bytes"].(int64) != int64(len(payload)) || cres["transfer_id"] != id {
		t.Fatalf("commit result = %v", cres)
	}
	got, err := os.ReadFile(filepath.Join(env.root, "Documents", "report.pdf"))
	if err != nil {
		t.Fatalf("read committed file: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("committed content mismatch")
	}
	entries, _ = os.ReadDir(filepath.Join(env.root, "Documents"))
	if len(entries) != 1 || entries[0].Name() != "report.pdf" {
		t.Fatalf("temp not removed after commit: %v", entries)
	}
	rec, _ := env.mgr.Record(id)
	if rec.State != StateCommitted || !rec.TempRemoved {
		t.Fatalf("record after commit = %+v", rec)
	}
	// Replays rejected.
	if _, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id}); pe == nil || pe.Code != "replay_rejected" {
		t.Fatalf("replay commit: %v", pe)
	}
	if _, pe := env.mgr.Abort(callerAlice, AbortParams{TransferID: id}); pe == nil || pe.Code != "replay_rejected" {
		t.Fatalf("abort after commit: %v", pe)
	}
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 0, Length: 1}, []byte("x")); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("write after commit: %v", pe)
	}
	// Destination exists: begin fails.
	if _, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "report.pdf", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize}); pe == nil || pe.Code != "destination_exists" {
		t.Fatalf("begin on existing dest: %v", pe)
	}
}

func TestResumeAfterRestartAndBinding(t *testing.T) {
	env := newTestEnv(t)
	payload := []byte(strings.Repeat("0123456789abcdef", 6000)) // 96000 bytes
	res := env.begin("big.bin", payload)
	id := res["transfer_id"].(string)
	prefix := 40000
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 0, Length: int64(prefix)}, payload[:prefix]); pe != nil {
		t.Fatalf("prefix write: %v", pe)
	}
	// Simulate process restart: close manager (handle closed), reopen.
	if err := env.mgr.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// Manually append garbage past the recorded committed length to simulate
	// a crash after a temp write but before record persistence.
	entries, _ := os.ReadDir(filepath.Join(env.root, "Documents"))
	var tempName string
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), TempPrefix) {
			tempName = ent.Name()
		}
	}
	if tempName == "" {
		t.Fatal("temp not found after restart")
	}
	f, err := os.OpenFile(filepath.Join(env.root, "Documents", tempName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("GARBAGE-UNCOMMITTED"))
	_ = f.Close()

	env.mgr = env.open()
	defer env.mgr.Close()
	// Source metadata mismatch first.
	if _, pe := env.mgr.Resume(callerAlice, ResumeParams{TransferID: id, SourceSize: 1, SourceMtimeNS: 1}); pe == nil || pe.Code != "source_changed" {
		t.Fatalf("source mismatch: %v", pe)
	}
	// Cross-principal access yields no oracle: transfer_not_found everywhere.
	for _, op := range []func() *ProtoError{
		func() *ProtoError {
			_, pe := env.mgr.Resume(callerBob, ResumeParams{TransferID: id, SourceSize: int64(len(payload)), SourceMtimeNS: 1767225600000000000})
			return pe
		},
		func() *ProtoError {
			_, pe := env.mgr.Status(callerBob, StatusParams{TransferID: id})
			return pe
		},
		func() *ProtoError {
			_, pe := env.mgr.Write(callerBob, WriteParams{TransferID: id, Offset: int64(prefix), Length: 1}, []byte("x"))
			return pe
		},
		func() *ProtoError { _, pe := env.mgr.Commit(callerBob, CommitParams{TransferID: id}); return pe },
		func() *ProtoError { _, pe := env.mgr.Abort(callerBob, AbortParams{TransferID: id}); return pe },
	} {
		if pe := op(); pe == nil || pe.Code != "transfer_not_found" {
			t.Fatalf("cross-principal access: %v", pe)
		}
	}
	// Same principal but different device binding.
	wrongDevice := Caller{Principal: callerAlice.Principal, Device: "dev_other_pc"}
	if _, pe := env.mgr.Status(wrongDevice, StatusParams{TransferID: id}); pe == nil || pe.Code != "unauthorized_binding" {
		t.Fatalf("wrong device: %v", pe)
	}
	if _, pe := env.mgr.Status(callerAlice, StatusParams{TransferID: "00000000000000000000000000000000"}); pe == nil || pe.Code != "transfer_not_found" {
		t.Fatalf("unknown id: %v", pe)
	}
	if _, pe := env.mgr.Status(callerAlice, StatusParams{TransferID: "../../etc/passwd"}); pe == nil || pe.Code != "transfer_not_found" {
		t.Fatalf("path id: %v", pe)
	}
	// Resume from the same binding returns server-observed prefix and hash.
	rres, pe := env.mgr.Resume(callerAlice, ResumeParams{TransferID: id, SourceSize: int64(len(payload)), SourceMtimeNS: 1767225600000000000})
	if pe != nil {
		t.Fatalf("resume: %v", pe)
	}
	psum := sha256.Sum256(payload[:prefix])
	if rres["bytes_committed"].(int64) != int64(prefix) || rres["prefix_sha256"] != hex.EncodeToString(psum[:]) || rres["chunk_size"] != ChunkSize {
		t.Fatalf("resume result = %v", rres)
	}
	// (Full resume/write/commit after restart is covered by
	// TestResumeRestartFullFlow.)
}

func TestResumeRestartFullFlow(t *testing.T) {
	env := newTestEnv(t)
	payload := bytes.Repeat([]byte("resume-data-"), 9000) // 108000 bytes
	res := env.begin("resume.bin", payload)
	id := res["transfer_id"].(string)
	prefix := 50000
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 0, Length: int64(prefix)}, payload[:prefix]); pe != nil {
		t.Fatal(pe)
	}
	_ = env.mgr.Close()
	// Simulate crash garbage.
	entries, _ := os.ReadDir(filepath.Join(env.root, "Documents"))
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), TempPrefix) {
			f, _ := os.OpenFile(filepath.Join(env.root, "Documents", ent.Name()), os.O_WRONLY|os.O_APPEND, 0)
			_, _ = f.Write([]byte("PARTIAL"))
			_ = f.Close()
		}
	}
	env.mgr = env.open()
	defer func() { _ = env.mgr.Close() }()
	rres, pe := env.mgr.Resume(callerAlice, ResumeParams{TransferID: id, SourceSize: int64(len(payload)), SourceMtimeNS: 1767225600000000000})
	if pe != nil {
		recs, _ := os.ReadDir(filepath.Join(env.state, "transfers"))
		t.Fatalf("resume: %v (id=%s records=%v events=%+v)", pe, id, recs, env.auditL.Events())
	}
	committed := int(rres["bytes_committed"].(int64))
	if committed != prefix {
		t.Fatalf("bytes_committed = %d, want %d", committed, prefix)
	}
	for off := committed; off < len(payload); off += MaxDataPayload {
		end := off + MaxDataPayload
		if end > len(payload) {
			end = len(payload)
		}
		if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: int64(off), Length: int64(end - off)}, payload[off:end]); pe != nil {
			t.Fatalf("write at %d: %v", off, pe)
		}
	}
	cres, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id})
	if pe != nil {
		t.Fatalf("commit after resume: %v", pe)
	}
	sum := sha256.Sum256(payload)
	if cres["sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("sha256 mismatch after resumed commit")
	}
	got, err := os.ReadFile(filepath.Join(env.root, "Documents", "resume.bin"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed file content mismatch: %v", err)
	}
}

func TestAbortExpiryAndOrphanCleanup(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()
	payload := []byte("abort-me-payload")
	res := env.begin("abort.bin", payload)
	id := res["transfer_id"].(string)
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 0, Length: 5}, payload[:5]); pe != nil {
		t.Fatal(pe)
	}
	ares, pe := env.mgr.Abort(callerAlice, AbortParams{TransferID: id})
	if pe != nil || ares["state"] != StateAborted {
		t.Fatalf("abort: %v %v", ares, pe)
	}
	entries, _ := os.ReadDir(filepath.Join(env.root, "Documents"))
	if len(entries) != 0 {
		t.Fatalf("temp not removed by abort: %v", entries)
	}
	if _, pe := env.mgr.Abort(callerAlice, AbortParams{TransferID: id}); pe != nil {
		t.Fatalf("idempotent abort: %v", pe)
	}
	if _, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id}); pe == nil || pe.Code != "replay_rejected" {
		t.Fatalf("commit after abort: %v", pe)
	}
	if _, pe := env.mgr.Resume(callerAlice, ResumeParams{TransferID: id, SourceSize: int64(len(payload)), SourceMtimeNS: 1767225600000000000}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("resume after abort: %v", pe)
	}
	// Expiry cleanup.
	res2 := env.begin("expire.bin", payload)
	id2 := res2["transfer_id"].(string)
	env.advance(2 * time.Hour)
	sres, pe := env.mgr.Status(callerAlice, StatusParams{TransferID: id2})
	if pe != nil || sres["state"] != StateExpired {
		t.Fatalf("status expired: %v %v", sres, pe)
	}
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id2, Offset: 0, Length: 1}, payload[:1]); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("write after expiry: %v", pe)
	}
	if _, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id2}); pe == nil || pe.Code != "replay_rejected" {
		t.Fatalf("commit after expiry: %v", pe)
	}
	for _, ent := range func() []os.DirEntry { e, _ := os.ReadDir(filepath.Join(env.root, "Documents")); return e }() {
		if strings.HasPrefix(ent.Name(), TempPrefix) {
			t.Fatalf("expired temp not cleaned: %s", ent.Name())
		}
	}
	// CleanupExpired with active work.
	res3 := env.begin("expire2.bin", payload)
	id3 := res3["transfer_id"].(string)
	env.advance(2 * time.Hour)
	if n := env.mgr.CleanupExpired(); n != 1 {
		t.Fatalf("CleanupExpired = %d, want 1", n)
	}
	if rec, _ := env.mgr.Record(id3); rec.State != StateExpired {
		t.Fatalf("record not expired: %+v", rec)
	}
	// Orphan temp on restart: temp deleted externally -> record closed on load.
	res4, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "orphan.bin", Size: 10, SourceMtimeNS: 1, ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	id4 := res4["transfer_id"].(string)
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id4, Offset: 0, Length: 10}, bytes.Repeat([]byte("x"), 10)); pe != nil {
		t.Fatal(pe)
	}
	_ = env.mgr.Close()
	// delete referenced temp directly
	rec4, _ := env.mgr.Record(id4)
	_ = os.Remove(filepath.Join(env.root, "Documents", rec4.TempName))
	env.mgr = env.open()
	rec4b, _ := env.mgr.Record(id4)
	if rec4b.State != StateExpired || rec4b.LastError != "temp_missing" {
		t.Fatalf("orphan record = %+v", rec4b)
	}
}

func TestPathPolicyAndDestinationRace(t *testing.T) {
	env := newTestEnv(t)
	defer env.mgr.Close()
	bad := []BeginParams{
		{DestRelDir: "Documents", DestName: ".ownmesh-part-abc", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: ".ownmesh-trash", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: ".ownmesh-trash-x", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: ".ownmesh-trash/2026", DestName: "a.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "../outside", DestName: "a.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents/../Documents", DestName: "a.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "/abs", DestName: "a.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: "CON", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: "COM1.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: "a:b", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: "dot.", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: "sp ", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: ".hidden", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
		{DestRelDir: "Documents", DestName: "a\\b", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize},
	}
	for i, p := range bad {
		if _, pe := env.mgr.Begin(callerAlice, p); pe == nil || pe.Code != "path_invalid" {
			t.Fatalf("bad path %d (%+v): got %v, want path_invalid", i, p, pe)
		}
	}
	if _, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "a.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: 4096}); pe == nil || pe.Code != "chunk_size_unsupported" {
		t.Fatalf("chunk size: %v", pe)
	}
	if _, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Missing", DestName: "a.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize}); pe == nil || pe.Code != "path_invalid" {
		t.Fatalf("missing dir: %v", pe)
	}
	// Active transfer limit per device (2).
	r1, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "one.txt", Size: 4, SourceMtimeNS: 1, ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	r2, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "two.txt", Size: 4, SourceMtimeNS: 1, ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	if _, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "three.txt", Size: 4, SourceMtimeNS: 1, ChunkSize: ChunkSize}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("active limit: %v", pe)
	}
	// Close the second transfer so its temp is cleaned before the race test.
	if _, pe := env.mgr.Abort(callerAlice, AbortParams{TransferID: r2["transfer_id"].(string)}); pe != nil {
		t.Fatalf("abort r2: %v", pe)
	}
	// Commit race: destination appears after writes, commit must not overwrite.
	id := r1["transfer_id"].(string)
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id, Offset: 0, Length: 4}, []byte("NEW!")); pe != nil {
		t.Fatal(pe)
	}
	if err := os.WriteFile(filepath.Join(env.root, "Documents", "one.txt"), []byte("ORIGINAL"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id}); pe == nil || pe.Code != "destination_exists" {
		t.Fatalf("commit race: %v", pe)
	}
	got, _ := os.ReadFile(filepath.Join(env.root, "Documents", "one.txt"))
	if string(got) != "ORIGINAL" {
		t.Fatalf("existing destination overwritten: %q", got)
	}
	rec, _ := env.mgr.Record(id)
	if rec.State != StateAborted {
		t.Fatalf("failed commit record = %+v", rec)
	}
	for _, ent := range func() []os.DirEntry { e, _ := os.ReadDir(filepath.Join(env.root, "Documents")); return e }() {
		if strings.HasPrefix(ent.Name(), TempPrefix) {
			t.Fatalf("failed commit left temp: %s", ent.Name())
		}
	}
	_ = r2
	// Symlinked directory inside root is rejected (skip if symlink creation is
	// not permitted on this Windows host).
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o600)
	linkPath := filepath.Join(env.root, "linkdir")
	if err := os.Symlink(outside, linkPath); err == nil {
		if _, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "linkdir", DestName: "x.txt", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize}); pe == nil || pe.Code != "symlink_rejected" {
			t.Fatalf("symlink dir: %v", pe)
		}
	}
}

// ---- server framing tests over net.Pipe ----

type wireClient struct {
	t    *testing.T
	conn net.Conn
	id   int64
}

func (c *wireClient) sendFrame(typ uint8, payload []byte) {
	c.t.Helper()
	if err := WriteFrame(c.conn, typ, payload); err != nil {
		c.t.Fatalf("write frame: %v", err)
	}
}

func (c *wireClient) request(op string, params any) map[string]any {
	c.t.Helper()
	return c.requestRaw(map[string]any{"id": c.id, "op": op, "params": params})
}

func (c *wireClient) requestRaw(obj map[string]any) map[string]any {
	c.t.Helper()
	payload, err := canonjson.MarshalCanonical(obj)
	if err != nil {
		c.t.Fatalf("marshal request: %v", err)
	}
	c.sendFrame(FrameRequest, payload)
	return c.readResponse()
}

func (c *wireClient) readResponse() map[string]any {
	c.t.Helper()
	typ, payload, pe, eof := ReadFrame(c.conn)
	if eof || pe != nil || typ != FrameResponse {
		c.t.Fatalf("read response: typ=%d pe=%v eof=%v", typ, pe, eof)
	}
	var resp map[string]any
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if err := dec.Decode(&resp); err != nil {
		c.t.Fatalf("decode response: %v (%s)", err, payload)
	}
	c.id++
	return resp
}

func startWireServer(t *testing.T, env *testEnv, caller Caller, auth Authorizer) (*wireClient, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	srv := NewServer(env.mgr, c2, caller, auth, env.auditL)
	done := make(chan struct{})
	go func() {
		srv.Serve()
		close(done)
	}()
	return &wireClient{t: t, conn: c1, id: 1}, func() {
		_ = c1.Close()
		<-done
	}
}

func respError(t *testing.T, resp map[string]any) string {
	t.Helper()
	if ok, _ := resp["ok"].(bool); ok {
		t.Fatalf("expected error response, got ok: %v", resp)
	}
	e := resp["error"].(map[string]any)
	return e["code"].(string)
}

func TestTransferSubsystemFraming(t *testing.T) {
	env := newTestEnv(t)
	defer env.mgr.Close()
	payload := []byte("framed-transfer-payload-0123456789")
	c, stop := startWireServer(t, env, callerAlice, nil)
	defer stop()
	// begin
	resp := c.request("begin", map[string]any{"chunk_size": ChunkSize, "dest_name": "framed.txt", "dest_rel_dir": "Documents", "size": len(payload), "source_mtime_ns": 1767225600000000000})
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("begin failed: %v", resp)
	}
	if got := resp["id"].(json.Number).String(); got != "1" {
		t.Fatalf("id = %s, want 1", got)
	}
	result := resp["result"].(map[string]any)
	id := result["transfer_id"].(string)
	// write with follow-up data frame
	wreq, _ := canonjson.MarshalCanonical(map[string]any{"id": c.id, "op": "write", "params": map[string]any{"transfer_id": id, "offset": 0, "length": len(payload)}})
	c.sendFrame(FrameRequest, wreq)
	c.sendFrame(FrameData, payload)
	wresp := c.readResponse()
	if ok, _ := wresp["ok"].(bool); !ok {
		t.Fatalf("write failed: %v", wresp)
	}
	// status
	sresp := c.request("status", map[string]any{"transfer_id": id})
	if ok, _ := sresp["ok"].(bool); !ok {
		t.Fatalf("status failed: %v", sresp)
	}
	sr := sresp["result"].(map[string]any)
	if sr["state"] != "open" || sr["bytes_committed"].(json.Number).String() != strconv.Itoa(len(payload)) {
		t.Fatalf("status result = %v", sr)
	}
	// unknown op keeps channel alive
	uresp := c.request("frobnicate", map[string]any{})
	if code := respError(t, uresp); code != "unknown_op" {
		t.Fatalf("unknown op code = %s", code)
	}
	// unknown params field -> invalid_params, channel alive
	bad := c.request("status", map[string]any{"transfer_id": id, "extra": true})
	if code := respError(t, bad); code != "invalid_params" {
		t.Fatalf("extra params field code = %s", code)
	}
	// unknown request field -> invalid_request and terminates
	ureq, _ := canonjson.MarshalCanonical(map[string]any{"id": 7, "op": "status", "params": map[string]any{"transfer_id": id}, "extra": 1})
	c.sendFrame(FrameRequest, ureq)
	iresp := c.readResponse()
	if code := respError(t, iresp); code != "invalid_request" {
		t.Fatalf("extra request field code = %s", code)
	}
	if _, _, pe, eof := ReadFrame(c.conn); !eof && pe == nil {
		t.Fatalf("channel did not terminate after malformed request")
	}
}

func TestTransferSubsystemSequenceViolations(t *testing.T) {
	env := newTestEnv(t)
	defer env.mgr.Close()

	t.Run("wrong_id", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		resp := c.requestRaw(map[string]any{"id": 2, "op": "status", "params": map[string]any{"transfer_id": "ffffffffffffffffffffffffffffffff"}})
		if code := respError(t, resp); code != "frame_sequence_error" {
			t.Fatalf("code = %s", code)
		}
		if _, _, pe, eof := ReadFrame(c.conn); !eof && pe == nil {
			t.Fatalf("channel did not terminate")
		}
	})
	t.Run("unexpected_data_frame", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		c.sendFrame(FrameData, []byte("surprise"))
		resp := c.readResponse()
		if code := respError(t, resp); code != "unexpected_frame" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("bad_version", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[0:4], 2)
		hdr[4] = 9
		hdr[5] = FrameRequest
		// Header only: the server rejects on version before reading payload.
		_, _ = c.conn.Write(hdr[:])
		resp := c.readResponse()
		if code := respError(t, resp); code != "unsupported_version" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("reserved_nonzero", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[0:4], 2)
		hdr[4] = 1
		hdr[5] = FrameRequest
		hdr[7] = 1
		_, _ = c.conn.Write(hdr[:])
		resp := c.readResponse()
		if code := respError(t, resp); code != "invalid_request" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("oversized_control", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[0:4], MaxControlPayload+1)
		hdr[4] = 1
		hdr[5] = FrameRequest
		_, _ = c.conn.Write(hdr[:])
		resp := c.readResponse()
		if code := respError(t, resp); code != "frame_too_large" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("oversized_data", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		var hdr [8]byte
		binary.BigEndian.PutUint32(hdr[0:4], MaxDataPayload+1)
		hdr[4] = 1
		hdr[5] = FrameData
		_, _ = c.conn.Write(hdr[:])
		resp := c.readResponse()
		if code := respError(t, resp); code != "frame_too_large" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("write_missing_data_frame", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		// send write request followed by another request instead of data
		wreq, _ := canonjson.MarshalCanonical(map[string]any{"id": 1, "op": "write", "params": map[string]any{"transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "offset": 0, "length": 1}})
		c.sendFrame(FrameRequest, wreq)
		next, _ := canonjson.MarshalCanonical(map[string]any{"id": 2, "op": "status", "params": map[string]any{"transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
		c.sendFrame(FrameRequest, next)
		resp := c.readResponse()
		if code := respError(t, resp); code != "unexpected_frame" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("write_data_length_mismatch", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, nil)
		defer stop()
		wreq, _ := canonjson.MarshalCanonical(map[string]any{"id": 1, "op": "write", "params": map[string]any{"transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "offset": 0, "length": 3}})
		c.sendFrame(FrameRequest, wreq)
		c.sendFrame(FrameData, []byte("ab"))
		resp := c.readResponse()
		if code := respError(t, resp); code != "frame_sequence_error" {
			t.Fatalf("code = %s", code)
		}
	})
	t.Run("authorization_denied", func(t *testing.T) {
		c, stop := startWireServer(t, env, callerAlice, func() *ProtoError { return perr("unauthorized_binding", "files=write grant unavailable") })
		defer stop()
		resp := c.request("status", map[string]any{"transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
		if code := respError(t, resp); code != "unauthorized_binding" {
			t.Fatalf("code = %s", code)
		}
		// channel stays usable for a second request
		resp2 := c.request("status", map[string]any{"transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
		if code := respError(t, resp2); code != "unauthorized_binding" {
			t.Fatalf("second code = %s", code)
		}
		if !env.auditL.HasMatch("transfer_denied", "unauthorized_binding") {
			t.Fatalf("denial not audited")
		}
	})
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameRequest, []byte(`{"id":1}`)); err != nil {
		t.Fatal(err)
	}
	typ, payload, pe, eof := ReadFrame(&buf)
	if eof || pe != nil || typ != FrameRequest || string(payload) != `{"id":1}` {
		t.Fatalf("round trip: %d %q %v %v", typ, payload, pe, eof)
	}
	if _, _, _, eof := ReadFrame(&buf); !eof {
		t.Fatalf("expected clean EOF")
	}
}

func TestPrefixHashEmpty(t *testing.T) {
	env := newTestEnv(t)
	defer env.mgr.Close()
	res, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "", DestName: "rootfile.txt", Size: 0, SourceMtimeNS: 0, ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatalf("begin at root: %v", pe)
	}
	id := res["transfer_id"].(string)
	rres, pe := env.mgr.Resume(callerAlice, ResumeParams{TransferID: id, SourceSize: 0, SourceMtimeNS: 0})
	if pe != nil {
		t.Fatalf("resume: %v", pe)
	}
	empty := sha256.Sum256(nil)
	if rres["prefix_sha256"] != hex.EncodeToString(empty[:]) {
		t.Fatalf("empty prefix hash = %v", rres["prefix_sha256"])
	}
	cres, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id})
	if pe != nil {
		t.Fatalf("commit empty: %v", pe)
	}
	if cres["sha256"] != hex.EncodeToString(empty[:]) {
		t.Fatalf("empty commit hash = %v", cres["sha256"])
	}
	if fi, err := os.Stat(filepath.Join(env.root, "rootfile.txt")); err != nil || fi.Size() != 0 {
		t.Fatalf("empty file not committed: %v", err)
	}
	_ = io.Discard
	_ = errors.Is
}

func writeRawRecord(t *testing.T, stateDir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(stateDir, "transfers", name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write raw record %s: %v", name, err)
	}
	return p
}

func TestCrashRecoveryQuarantineAndTempStates(t *testing.T) {
	env := newTestEnv(t)
	payload := bytes.Repeat([]byte("crash-recovery-"), 2000) // 30000 bytes

	// Valid open record with trailing uncommitted bytes past BytesCommitted.
	resTrunc := env.begin("truncate.bin", payload)
	idTrunc := resTrunc["transfer_id"].(string)
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: idTrunc, Offset: 0, Length: 12000}, payload[:12000]); pe != nil {
		t.Fatal(pe)
	}
	recTrunc, _ := env.mgr.Record(idTrunc)

	// Valid open record whose temp will be shortened below BytesCommitted.
	resShort := env.begin("short.bin", payload)
	idShort := resShort["transfer_id"].(string)
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: idShort, Offset: 0, Length: 10000}, payload[:10000]); pe != nil {
		t.Fatal(pe)
	}
	recShort, _ := env.mgr.Record(idShort)

	if err := env.mgr.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate uncommitted trailing bytes on recTrunc.
	truncTemp := filepath.Join(env.root, "Documents", recTrunc.TempName)
	f, err := os.OpenFile(truncTemp, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("UNCOMMITTED-TAIL")); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	// Simulate truncated temp on recShort.
	shortTemp := filepath.Join(env.root, "Documents", recShort.TempName)
	if err := os.Truncate(shortTemp, 5000); err != nil {
		t.Fatal(err)
	}

	// Unreferenced temp file in Documents must NOT be scanned or deleted.
	untrackedTemp := filepath.Join(env.root, "Documents", ".ownmesh-part-untracked-do-not-delete")
	if err := os.WriteFile(untrackedTemp, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Corrupt and invalid records that must be quarantined on startup.
	corruptID := "11111111111111111111111111111111"
	mismatchID := "22222222222222222222222222222222"
	badTempID := "33333333333333333333333333333333"
	badDirID := "44444444444444444444444444444444"
	badStateID := "55555555555555555555555555555555"
	badSizeID := "66666666666666666666666666666666"
	badExpID := "77777777777777777777777777777777"
	validBase := func(id string) Record {
		return Record{
			TransferID: id, Principal: callerAlice.Principal, Device: callerAlice.Device, Account: "alice",
			RootHash: env.mgr.RootHash(), DestRelDir: "Documents", DestName: "q.bin",
			TempName: TempPrefix + "00000000-0000-4000-8000-000000000001",
			Size: 100, ChunkSize: ChunkSize, CreatedAt: env.now().UTC().Format(time.RFC3339Nano),
			UpdatedAt: env.now().UTC().Format(time.RFC3339Nano), ExpiresAt: env.now().Add(time.Hour).UTC().Format(time.RFC3339Nano),
			State: StateOpen,
		}
	}
	mustJSON := func(r Record) []byte {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rMismatch := validBase("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	rBadTemp := validBase(badTempID)
	rBadTemp.TempName = "not-a-host-temp"
	rBadDir := validBase(badDirID)
	rBadDir.DestRelDir = "../escape"
	rBadState := validBase(badStateID)
	rBadState.State = "bogus"
	rBadSize := validBase(badSizeID)
	rBadSize.BytesCommitted = 101
	rBadExp := validBase(badExpID)
	rBadExp.ExpiresAt = "not-a-timestamp"

	quarantineTargets := []string{
		writeRawRecord(t, env.state, corruptID+".json", []byte("{not json")),
		writeRawRecord(t, env.state, mismatchID+".json", mustJSON(rMismatch)),
		writeRawRecord(t, env.state, badTempID+".json", mustJSON(rBadTemp)),
		writeRawRecord(t, env.state, badDirID+".json", mustJSON(rBadDir)),
		writeRawRecord(t, env.state, badStateID+".json", mustJSON(rBadState)),
		writeRawRecord(t, env.state, badSizeID+".json", mustJSON(rBadSize)),
		writeRawRecord(t, env.state, badExpID+".json", mustJSON(rBadExp)),
	}

	// Open record expired at startup whose temp exists on disk.
	expID := "88888888888888888888888888888888"
	rExp := validBase(expID)
	rExp.TempName = TempPrefix + "00000000-0000-4000-8000-000000000002"
	rExp.ExpiresAt = env.now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	expTemp := filepath.Join(env.root, "Documents", rExp.TempName)
	if err := os.WriteFile(expTemp, []byte("expired-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRawRecord(t, env.state, expID+".json", mustJSON(rExp))

	// Previously expired record with temp_removed=false (transient delete failure retry).
	retryID := "99999999999999999999999999999999"
	rRetry := validBase(retryID)
	rRetry.TempName = TempPrefix + "00000000-0000-4000-8000-000000000003"
	rRetry.State = StateExpired
	rRetry.LastError = "expired"
	rRetry.TempRemoved = false
	retryTemp := filepath.Join(env.root, "Documents", rRetry.TempName)
	if err := os.WriteFile(retryTemp, []byte("retry-delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRawRecord(t, env.state, retryID+".json", mustJSON(rRetry))

	// Record belonging to a different root must NOT delete matching file in this root.
	otherRootID := "abababababababababababababababab"
	rOtherRoot := validBase(otherRootID)
	rOtherRoot.RootHash = strings.Repeat("f", 64)
	rOtherRoot.TempName = TempPrefix + "00000000-0000-4000-8000-000000000004"
	rOtherRoot.ExpiresAt = env.now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	otherRootTemp := filepath.Join(env.root, "Documents", rOtherRoot.TempName)
	if err := os.WriteFile(otherRootTemp, []byte("foreign-root-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRawRecord(t, env.state, otherRootID+".json", mustJSON(rOtherRoot))

	// Open record belonging to a different root (non-expired) must stay untouched.
	otherOpenID := "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	rOtherOpen := validBase(otherOpenID)
	rOtherOpen.RootHash = strings.Repeat("e", 64)
	rOtherOpen.TempName = TempPrefix + "00000000-0000-4000-8000-000000000005"
	rOtherOpen.BytesCommitted = 5
	otherOpenTemp := filepath.Join(env.root, "Documents", rOtherOpen.TempName)
	if err := os.WriteFile(otherOpenTemp, []byte("foreign-open-longer-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRawRecord(t, env.state, otherOpenID+".json", mustJSON(rOtherOpen))

	// Symlink temp file and symlink record (skipped when OS refuses symlinks).
	outsideDir := t.TempDir()
	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("do-not-touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkID := "efefefefefefefefefefefefefefefef"
	symlinkTemp := filepath.Join(env.root, "Documents", TempPrefix+"00000000-0000-4000-8000-000000000006")
	symlinkTested := false
	if err := os.Symlink(outsideSecret, symlinkTemp); err == nil {
		symlinkTested = true
		rSym := validBase(symlinkID)
		rSym.TempName = filepath.Base(symlinkTemp)
		writeRawRecord(t, env.state, symlinkID+".json", mustJSON(rSym))
	}
	outsideRec := filepath.Join(outsideDir, "outside.json")
	if err := os.WriteFile(outsideRec, mustJSON(validBase("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f")), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkRecPath := filepath.Join(env.state, "transfers", "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f.json")
	symlinkRecTested := os.Symlink(outsideRec, symlinkRecPath) == nil

	// Reopen manager to trigger recoverLocked().
	env.mgr = env.open()
	defer func() { _ = env.mgr.Close() }()

	// Every bad record was quarantined (moved aside, not deleted).
	for _, p := range quarantineTargets {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("bad record still active: %s", p)
		}
		if _, err := os.Stat(p + ".quarantine"); err != nil {
			t.Errorf("bad record not quarantined at %s.quarantine: %v", p, err)
		}
	}

	// Trailing uncommitted bytes truncated immediately on restart (before Resume).
	fi, err := os.Stat(truncTemp)
	if err != nil || fi.Size() != 12000 {
		t.Fatalf("truncTemp after restart: size=%v err=%v, want 12000", fi, err)
	}
	gotTrunc, ok := env.mgr.Record(idTrunc)
	if !ok || gotTrunc.State != StateOpen || gotTrunc.BytesCommitted != 12000 {
		t.Fatalf("truncated open record = %+v ok=%v", gotTrunc, ok)
	}

	// Shortened temp removed and record marked expired/temp_truncated.
	if _, err := os.Stat(shortTemp); !os.IsNotExist(err) {
		t.Fatalf("truncated temp not deleted: %v", err)
	}
	gotShort, _ := env.mgr.Record(idShort)
	if gotShort.State != StateExpired || gotShort.LastError != "temp_truncated" || !gotShort.TempRemoved {
		t.Fatalf("short record = %+v", gotShort)
	}

	// Expired record at startup removed its temp and persisted expired state.
	if _, err := os.Stat(expTemp); !os.IsNotExist(err) {
		t.Fatalf("expired temp not removed on startup: %v", err)
	}
	gotExp, _ := env.mgr.Record(expID)
	if gotExp.State != StateExpired || gotExp.LastError != "expired" || !gotExp.TempRemoved {
		t.Fatalf("expired record = %+v", gotExp)
	}

	// Retry record removed its orphan temp on restart and updated TempRemoved.
	if _, err := os.Stat(retryTemp); !os.IsNotExist(err) {
		t.Fatalf("retry temp not removed on restart: %v", err)
	}
	gotRetry, _ := env.mgr.Record(retryID)
	if gotRetry.State != StateExpired || !gotRetry.TempRemoved {
		t.Fatalf("retry record = %+v", gotRetry)
	}

	// Different-root records never touched files in the current root.
	if _, err := os.Stat(otherRootTemp); err != nil {
		t.Fatalf("wrong-root expired record touched current root file: %v", err)
	}
	gotOtherRoot, _ := env.mgr.Record(otherRootID)
	if gotOtherRoot.State != StateExpired || gotOtherRoot.TempRemoved {
		t.Fatalf("wrong-root expired record = %+v", gotOtherRoot)
	}
	fiOtherOpen, err := os.Stat(otherOpenTemp)
	if err != nil || fiOtherOpen.Size() != int64(len("foreign-open-longer-bytes")) {
		t.Fatalf("wrong-root open record modified current root file: fi=%v err=%v", fiOtherOpen, err)
	}
	gotOtherOpen, _ := env.mgr.Record(otherOpenID)
	if gotOtherOpen.State != StateOpen {
		t.Fatalf("wrong-root open record = %+v", gotOtherOpen)
	}
	if _, pe := env.mgr.Status(callerAlice, StatusParams{TransferID: otherOpenID}); pe == nil || pe.Code != "unauthorized_binding" {
		t.Fatalf("wrong-root status = %v, want unauthorized_binding", pe)
	}

	// Unreferenced temp file was never deleted by startup recovery or CleanupExpired.
	_ = env.mgr.CleanupExpired()
	if _, err := os.Stat(untrackedTemp); err != nil {
		t.Fatalf("unreferenced temp deleted by bounded cleanup: %v", err)
	}

	// Symlink temp was neither followed nor deleted.
	if symlinkTested {
		gotSym, _ := env.mgr.Record(symlinkID)
		if gotSym.State != StateExpired || gotSym.LastError != "temp_not_regular" || gotSym.TempRemoved {
			t.Fatalf("symlink record = %+v", gotSym)
		}
		if _, err := os.Lstat(symlinkTemp); err != nil {
			t.Fatalf("symlink temp was deleted: %v", err)
		}
		if got, err := os.ReadFile(outsideSecret); err != nil || string(got) != "do-not-touch" {
			t.Fatalf("symlink target modified: %q %v", got, err)
		}
	}
	if symlinkRecTested {
		if _, ok := env.mgr.Record("0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"); ok {
			t.Fatalf("symlink record in records dir was followed and loaded")
		}
	}

	// CleanupExpired retries an expired record persisted with TempRemoved=false.
	retry2ID := "12121212121212121212121212121212"
	rRetry2 := validBase(retry2ID)
	rRetry2.TempName = TempPrefix + "00000000-0000-4000-8000-000000000007"
	rRetry2.State = StateExpired
	rRetry2.LastError = "expired"
	rRetry2.TempRemoved = false
	retry2Temp := filepath.Join(env.root, "Documents", rRetry2.TempName)
	if err := os.WriteFile(retry2Temp, []byte("retry2"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRawRecord(t, env.state, retry2ID+".json", mustJSON(rRetry2))
	if err := env.mgr.Close(); err != nil {
		t.Fatal(err)
	}
	// Make temp read-only? Skip OS-dependent failure injection; load record directly
	// via a second manager only after checking the normal retry path above, and verify
	// audit coverage from startup recovery.
	env.mgr = env.open()
	if _, err := os.Stat(retry2Temp); !os.IsNotExist(err) {
		t.Fatalf("retry2 temp still exists after restart: %v", err)
	}
	if !env.auditL.HasMatch("transfer_record_quarantined", "corrupt_record") {
		t.Fatalf("missing quarantine audit event")
	}
	if !env.auditL.HasMatch("transfer_expired", "expired") || !env.auditL.HasMatch("transfer_expired", "temp_truncated") {
		t.Fatalf("missing expiry audit events: %+v", env.auditL.Events())
	}
}

func TestExpirySweepAndActiveSlotReclaim(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()
	payload := []byte("expiry-sweep-payload")

	// Fill both active slots (MaxActivePerDevice=2).
	r1 := env.begin("slot1.bin", payload)
	id1 := r1["transfer_id"].(string)
	rec1, _ := env.mgr.Record(id1)
	r2 := env.begin("slot2.bin", payload)
	id2 := r2["transfer_id"].(string)
	rec2, _ := env.mgr.Record(id2)
	if _, pe := env.mgr.Begin(callerAlice, BeginParams{DestRelDir: "Documents", DestName: "slot3.bin", Size: int64(len(payload)), SourceMtimeNS: 1, ChunkSize: ChunkSize}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("expected active limit rejection, got %v", pe)
	}

	// Advance past TTL: Begin expires stale records, cleans temps, and admits slot3.
	env.advance(time.Hour + time.Second)
	r3 := env.begin("slot3.bin", payload)
	id3 := r3["transfer_id"].(string)
	for _, pair := range []struct {
		id, temp string
	}{{id1, rec1.TempName}, {id2, rec2.TempName}} {
		rec, _ := env.mgr.Record(pair.id)
		if rec.State != StateExpired || !rec.TempRemoved {
			t.Fatalf("stale record %s not expired on Begin: %+v", pair.id, rec)
		}
		if _, err := os.Stat(filepath.Join(env.root, "Documents", pair.temp)); !os.IsNotExist(err) {
			t.Fatalf("stale temp %s still exists", pair.temp)
		}
	}

	// Advance 30m: slot3 is still valid; add slot4 at t+30m.
	env.advance(30 * time.Minute)
	r4 := env.begin("slot4.bin", payload)
	id4 := r4["transfer_id"].(string)
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id3, Offset: 0, Length: int64(len(payload))}, payload); pe != nil {
		t.Fatal(pe)
	}
	if _, pe := env.mgr.Write(callerAlice, WriteParams{TransferID: id4, Offset: 0, Length: int64(len(payload))}, payload); pe != nil {
		t.Fatal(pe)
	}
	rec3, _ := env.mgr.Record(id3)
	rec4, _ := env.mgr.Record(id4)

	// Advance 35m: slot3 (created at t=0) expires; slot4 (created at t+30m) remains open.
	env.advance(35 * time.Minute)
	if n := env.mgr.CleanupExpired(); n != 1 {
		t.Fatalf("CleanupExpired = %d, want 1", n)
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", rec3.TempName)); !os.IsNotExist(err) {
		t.Fatalf("expired open-handle temp not removed")
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", rec4.TempName)); err != nil {
		t.Fatalf("non-expired temp was removed: %v", err)
	}
	if got3, _ := env.mgr.Record(id3); got3.State != StateExpired || !got3.TempRemoved {
		t.Fatalf("slot3 record = %+v", got3)
	}
	if got4, _ := env.mgr.Record(id4); got4.State != StateOpen {
		t.Fatalf("slot4 record = %+v, want open", got4)
	}

	// Commit after expiry (without janitor running) triggers expiry and never publishes.
	env.advance(time.Hour)
	if _, pe := env.mgr.Commit(callerAlice, CommitParams{TransferID: id4}); pe == nil || pe.Code != "replay_rejected" {
		t.Fatalf("commit after expiry = %v, want replay_rejected", pe)
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", "slot4.bin")); !os.IsNotExist(err) {
		t.Fatalf("expired transfer published destination")
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", rec4.TempName)); !os.IsNotExist(err) {
		t.Fatalf("expired transfer temp not removed by commit-time expiry")
	}

	// Abort after expiry also triggers expiry and removes the temp.
	r5 := env.begin("slot5.bin", payload)
	id5 := r5["transfer_id"].(string)
	rec5, _ := env.mgr.Record(id5)
	env.advance(time.Hour + time.Second)
	if _, pe := env.mgr.Abort(callerAlice, AbortParams{TransferID: id5}); pe == nil || pe.Code != "replay_rejected" {
		t.Fatalf("abort after expiry = %v, want replay_rejected", pe)
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", rec5.TempName)); !os.IsNotExist(err) {
		t.Fatalf("expired transfer temp not removed by abort-time expiry")
	}
	if got5, _ := env.mgr.Record(id5); got5.State != StateExpired || !got5.TempRemoved {
		t.Fatalf("slot5 record = %+v", got5)
	}

	// CleanupExpired retries an expired record in memory whose TempRemoved=false.
	r6 := env.begin("slot6.bin", payload)
	id6 := r6["transfer_id"].(string)
	env.mgr.mu.Lock()
	rec6Ptr := env.mgr.records[id6]
	rec6Ptr.State = StateExpired
	rec6Ptr.LastError = "expired"
	rec6Ptr.TempRemoved = false
	temp6 := rec6Ptr.TempName
	env.mgr.mu.Unlock()
	if n := env.mgr.CleanupExpired(); n != 1 {
		t.Fatalf("CleanupExpired retry = %d, want 1", n)
	}
	if _, err := os.Stat(filepath.Join(env.root, "Documents", temp6)); !os.IsNotExist(err) {
		t.Fatalf("CleanupExpired retry did not delete temp")
	}
	if got6, _ := env.mgr.Record(id6); !got6.TempRemoved {
		t.Fatalf("CleanupExpired retry did not persist TempRemoved=true: %+v", got6)
	}
}

func TestAbortCommitRace(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()
	payload := bytes.Repeat([]byte("race-payload-"), 1024)
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	for i := 0; i < 20; i++ {
		name := "race-" + strconv.Itoa(i) + ".bin"
		res := env.begin(name, payload)
		id := res["transfer_id"].(string)
		env.writeAll(callerAlice, id, payload, ChunkSize)
		recBefore, _ := env.mgr.Record(id)

		start := make(chan struct{})
		var wg sync.WaitGroup
		var commitErr, abortErr *ProtoError
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, commitErr = env.mgr.Commit(callerAlice, CommitParams{TransferID: id})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, abortErr = env.mgr.Abort(callerAlice, AbortParams{TransferID: id})
		}()
		close(start)
		wg.Wait()

		if _, err := os.Stat(filepath.Join(env.root, "Documents", recBefore.TempName)); !os.IsNotExist(err) {
			t.Fatalf("iter %d: temp %s left behind", i, recBefore.TempName)
		}
		recAfter, _ := env.mgr.Record(id)
		destPath := filepath.Join(env.root, "Documents", name)
		switch recAfter.State {
		case StateCommitted:
			if commitErr != nil || abortErr == nil || abortErr.Code != "replay_rejected" {
				t.Fatalf("iter %d committed mismatch: commitErr=%v abortErr=%v", i, commitErr, abortErr)
			}
			got, err := os.ReadFile(destPath)
			if err != nil {
				t.Fatalf("iter %d missing committed dest: %v", i, err)
			}
			gotSum := sha256.Sum256(got)
			if hex.EncodeToString(gotSum[:]) != wantHex {
				t.Fatalf("iter %d committed sha256 mismatch", i)
			}
		case StateAborted:
			if abortErr != nil || commitErr == nil || commitErr.Code != "replay_rejected" {
				t.Fatalf("iter %d aborted mismatch: commitErr=%v abortErr=%v", i, commitErr, abortErr)
			}
			if _, err := os.Stat(destPath); !os.IsNotExist(err) {
				t.Fatalf("iter %d aborted transfer published destination", i)
			}
		default:
			t.Fatalf("iter %d unexpected final state: %+v", i, recAfter)
		}
	}
}
