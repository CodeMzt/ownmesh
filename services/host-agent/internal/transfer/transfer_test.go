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
