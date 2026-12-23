package transfer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/canonjson"
)

func writeTestFile(t *testing.T, root, rel string, data []byte) os.FileInfo {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestDownloadMultiChunkStreamAndResume(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()

	payload := bytes.Repeat([]byte("ownmesh-download-chunk-"), 7200) // 165600 bytes (> 2 chunks)
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])
	fi := writeTestFile(t, env.root, "Documents/movie.bin", payload)

	// Begin with root_hash mismatch rejected.
	badRoot := "0000000000000000000000000000000000000000000000000000000000000000"
	if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/movie.bin", ChunkSize: ChunkSize, RootHash: &badRoot,
	}); pe == nil || pe.Code != "unauthorized_binding" {
		t.Fatalf("root_hash mismatch = %v, want unauthorized_binding", pe)
	}
	emptyRoot := ""
	if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/movie.bin", ChunkSize: ChunkSize, RootHash: &emptyRoot,
	}); pe == nil || pe.Code != "invalid_params" {
		t.Fatalf("empty root_hash = %v, want invalid_params", pe)
	}

	// Begin with expected_sha256 mismatch rejected without allocating slot.
	badSHA := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/movie.bin", ChunkSize: ChunkSize, ExpectedSHA256: &badSHA,
	}); pe == nil || pe.Code != "digest_mismatch" {
		t.Fatalf("expected_sha256 mismatch = %v, want digest_mismatch", pe)
	}
	if got := env.mgr.ActiveDownloads(""); got != 0 {
		t.Fatalf("slot leaked after digest_mismatch: %d", got)
	}

	// Begin with valid preconditions and compute_sha256=true.
	rootHash := env.mgr.RootHash()
	expSize := fi.Size()
	expMtime := fi.ModTime().UnixNano()
	bres, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path:            "Documents/movie.bin",
		ChunkSize:       ChunkSize,
		RootHash:        &rootHash,
		ExpectedSize:    &expSize,
		ExpectedMtimeNS: &expMtime,
		ComputeSHA256:   true,
		ExpectedSHA256:  &wantHex,
	})
	if pe != nil {
		t.Fatalf("DownloadBegin: %v", pe)
	}
	id := bres["transfer_id"].(string)
	if len(id) != 32 || bres["size"].(int64) != int64(len(payload)) ||
		bres["chunk_size"].(int) != ChunkSize || bres["mtime_ns"].(int64) != expMtime ||
		bres["root_hash"].(string) != rootHash || bres["offset_supported"] != true ||
		bres["sha256"].(string) != wantHex {
		t.Fatalf("unexpected DownloadBegin result: %v", bres)
	}
	if env.mgr.ActiveDownloads(callerAlice.Principal) != 1 {
		t.Fatalf("active downloads = %d, want 1", env.mgr.ActiveDownloads(callerAlice.Principal))
	}

	// Stream all chunks sequentially.
	var got bytes.Buffer
	var offset int64
	var finalSHA string
	chunks := 0
	for {
		rres, chunk, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
			TransferID: id, Offset: offset, Length: MaxDataPayload,
		})
		if pe != nil {
			t.Fatalf("DownloadRead at %d: %v", offset, pe)
		}
		chunks++
		if rres["offset"].(int64) != offset || rres["length"].(int64) != int64(len(chunk)) {
			t.Fatalf("chunk metadata mismatch: %v len=%d", rres, len(chunk))
		}
		got.Write(chunk)
		offset = rres["next_offset"].(int64)
		if rres["eof"].(bool) {
			if s, ok := rres["sha256"].(string); ok {
				finalSHA = s
			}
			break
		}
	}
	if chunks != 3 {
		t.Fatalf("chunks = %d, want 3", chunks)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("downloaded payload mismatch")
	}
	if finalSHA != wantHex {
		t.Fatalf("final sha256 = %q, want %q", finalSHA, wantHex)
	}

	// Out-of-range offset and invalid lengths rejected without closing session.
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
		TransferID: id, Offset: int64(len(payload)) + 1, Length: 16,
	}); pe == nil || pe.Code != "offset_mismatch" {
		t.Fatalf("offset past EOF = %v, want offset_mismatch", pe)
	}
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
		TransferID: id, Offset: 0, Length: 0,
	}); pe == nil || pe.Code != "invalid_params" {
		t.Fatalf("length 0 = %v, want invalid_params", pe)
	}
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
		TransferID: id, Offset: 0, Length: MaxDataPayload + 1,
	}); pe == nil || pe.Code != "invalid_params" {
		t.Fatalf("length > max = %v, want invalid_params", pe)
	}

	// Close is idempotent for owner.
	cres, pe := env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: id})
	if pe != nil || cres["state"] != StateClosed {
		t.Fatalf("DownloadClose: %v %v", cres, pe)
	}
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("slot not freed on close")
	}
	if cres2, pe := env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: id}); pe != nil || cres2["state"] != StateClosed {
		t.Fatalf("idempotent DownloadClose: %v %v", cres2, pe)
	}
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
		TransferID: id, Offset: 0, Length: 10,
	}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("read after close = %v, want invalid_state", pe)
	}

	// Resume from mid-file offset on a fresh download session.
	bres2, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/movie.bin", ChunkSize: ChunkSize, RootHash: &rootHash,
		ExpectedSize: &expSize, ExpectedMtimeNS: &expMtime,
	})
	if pe != nil {
		t.Fatalf("resume DownloadBegin: %v", pe)
	}
	id2 := bres2["transfer_id"].(string)
	startOff := int64(50000)
	var tail bytes.Buffer
	off := startOff
	for {
		rres, chunk, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
			TransferID: id2, Offset: off, Length: MaxDataPayload,
		})
		if pe != nil {
			t.Fatalf("resume read at %d: %v", off, pe)
		}
		tail.Write(chunk)
		off = rres["next_offset"].(int64)
		if rres["eof"].(bool) {
			if _, hasSHA := rres["sha256"]; hasSHA {
				t.Fatalf("resumed non-zero download unexpectedly emitted full-file sha256")
			}
			break
		}
	}
	if !bytes.Equal(tail.Bytes(), payload[startOff:]) {
		t.Fatalf("resumed tail mismatch")
	}
	if _, pe := env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: id2}); pe != nil {
		t.Fatalf("close id2: %v", pe)
	}

	// Empty 0-byte file download yields EOF + empty SHA-256.
	writeTestFile(t, env.root, "Documents/empty.bin", nil)
	ebres, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/empty.bin", ChunkSize: ChunkSize,
	})
	if pe != nil {
		t.Fatalf("empty DownloadBegin: %v", pe)
	}
	eid := ebres["transfer_id"].(string)
	erres, echunk, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{
		TransferID: eid, Offset: 0, Length: MaxDataPayload,
	})
	if pe != nil {
		t.Fatalf("empty DownloadRead: %v", pe)
	}
	emptySum := sha256.Sum256(nil)
	if len(echunk) != 0 || erres["eof"] != true || erres["next_offset"].(int64) != 0 ||
		erres["sha256"] != hex.EncodeToString(emptySum[:]) {
		t.Fatalf("empty download read = %v len=%d", erres, len(echunk))
	}
	_, _ = env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: eid})
}

func TestDownloadSecurityAndPathPolicy(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()

	writeTestFile(t, env.root, "Documents/secret.txt", []byte("alice-only-data"))
	writeTestFile(t, env.root, "Documents/.ownmesh-part-deadbeef", []byte("internal"))
	writeTestFile(t, env.root, "Documents/.ownmesh-trash/old.txt", []byte("trash"))
	writeTestFile(t, env.root, "Documents/.hidden", []byte("hidden"))
	if err := os.MkdirAll(filepath.Join(env.root, "Documents", "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Bad paths and non-regular targets.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"../outside.txt", "path_invalid"},
		{"Documents/../Documents/secret.txt", "path_invalid"},
		{"/abs/path.txt", "path_invalid"},
		{"Documents\\secret.txt", "path_invalid"},
		{"Documents/.ownmesh-part-deadbeef", "path_invalid"},
		{"Documents/.ownmesh-trash/old.txt", "path_invalid"},
		{"Documents/.hidden", "path_invalid"},
		{"Documents/missing.txt", "path_invalid"},
		{"Documents/subdir", "not_regular"},
		{"Documents/CON", "path_invalid"},
		{"", "path_invalid"},
	} {
		if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
			Path: tc.path, ChunkSize: ChunkSize,
		}); pe == nil || pe.Code != tc.want {
			t.Fatalf("DownloadBegin(%q) = %v, want %s", tc.path, pe, tc.want)
		}
	}

	// Symlink file & symlink parent dir (skip if OS denies symlink creation).
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "escape.txt")
	if err := os.WriteFile(outsideFile, []byte("escaped"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(env.root, "Documents", "link.txt")); err == nil {
		if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
			Path: "Documents/link.txt", ChunkSize: ChunkSize,
		}); pe == nil || pe.Code != "symlink_rejected" {
			t.Fatalf("symlink file = %v, want symlink_rejected", pe)
		}
	}
	if err := os.Symlink(outside, filepath.Join(env.root, "linkdir")); err == nil {
		if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
			Path: "linkdir/escape.txt", ChunkSize: ChunkSize,
		}); pe == nil || pe.Code != "symlink_rejected" {
			t.Fatalf("symlink dir = %v, want symlink_rejected", pe)
		}
	}

	// Chunk size unsupported.
	if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/secret.txt", ChunkSize: 4096,
	}); pe == nil || pe.Code != "chunk_size_unsupported" {
		t.Fatalf("bad chunk_size = %v, want chunk_size_unsupported", pe)
	}

	// Cross-principal isolation (active, closed, expired, unknown, path-like).
	bres, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{
		Path: "Documents/secret.txt", ChunkSize: ChunkSize,
	})
	if pe != nil {
		t.Fatal(pe)
	}
	id := bres["transfer_id"].(string)

	for _, badID := range []string{id, "00000000000000000000000000000000", "../../etc/passwd"} {
		if _, _, pe := env.mgr.DownloadRead(callerBob, DownloadReadParams{TransferID: badID, Offset: 0, Length: 8}); pe == nil || pe.Code != "transfer_not_found" {
			t.Fatalf("cross-principal read(%q) = %v, want transfer_not_found", badID, pe)
		}
		if _, pe := env.mgr.DownloadClose(callerBob, DownloadCloseParams{TransferID: badID}); pe == nil || pe.Code != "transfer_not_found" {
			t.Fatalf("cross-principal close(%q) = %v, want transfer_not_found", badID, pe)
		}
	}
	// Same principal, different device binding.
	wrongDev := Caller{Principal: callerAlice.Principal, Device: "dev_other_pc"}
	if _, _, pe := env.mgr.DownloadRead(wrongDev, DownloadReadParams{TransferID: id, Offset: 0, Length: 8}); pe == nil || pe.Code != "unauthorized_binding" {
		t.Fatalf("wrong device read = %v, want unauthorized_binding", pe)
	}
	if _, pe := env.mgr.DownloadClose(wrongDev, DownloadCloseParams{TransferID: id}); pe == nil || pe.Code != "unauthorized_binding" {
		t.Fatalf("wrong device close = %v, want unauthorized_binding", pe)
	}

	// Owner closes -> Bob still sees transfer_not_found (no oracle).
	if _, pe := env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: id}); pe != nil {
		t.Fatal(pe)
	}
	if _, _, pe := env.mgr.DownloadRead(callerBob, DownloadReadParams{TransferID: id, Offset: 0, Length: 8}); pe == nil || pe.Code != "transfer_not_found" {
		t.Fatalf("cross-principal read after close = %v, want transfer_not_found", pe)
	}
	if _, pe := env.mgr.DownloadClose(callerBob, DownloadCloseParams{TransferID: id}); pe == nil || pe.Code != "transfer_not_found" {
		t.Fatalf("cross-principal close after close = %v, want transfer_not_found", pe)
	}
}

func TestDownloadMidTransferMutationAndSlotExpiry(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()

	data := bytes.Repeat([]byte("mutable-"), 1000) // 8000 bytes
	filePath := filepath.Join(env.root, "Documents", "mut.bin")

	// 1. Mid-download in-place modification (size/mtime change).
	writeTestFile(t, env.root, "Documents/mut.bin", data)
	bres, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	id := bres["transfer_id"].(string)
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{TransferID: id, Offset: 0, Length: 100}); pe != nil {
		t.Fatal(pe)
	}
	if err := os.WriteFile(filePath, append(append([]byte(nil), data...), []byte("MUTATED")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{TransferID: id, Offset: 100, Length: 100}); pe == nil || pe.Code != "source_changed" {
		t.Fatalf("mutated read = %v, want source_changed", pe)
	}
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("slot not freed after source_changed")
	}
	// Close after mutation abort is idempotent for owner.
	if cres, pe := env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: id}); pe != nil || cres["state"] != StateClosed {
		t.Fatalf("close after source_changed = %v %v", cres, pe)
	}

	// 2. Mid-download truncation.
	writeTestFile(t, env.root, "Documents/mut.bin", data)
	bres2, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	id2 := bres2["transfer_id"].(string)
	if err := os.Truncate(filePath, 100); err != nil {
		t.Fatal(err)
	}
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{TransferID: id2, Offset: 0, Length: 50}); pe == nil || pe.Code != "source_changed" {
		t.Fatalf("truncated read = %v, want source_changed", pe)
	}
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("slot not freed after truncation")
	}

	// 3. Mid-download replacement (unlink + recreate new file with identical size/mtime).
	writeTestFile(t, env.root, "Documents/mut.bin", data)
	origFI, err := os.Stat(filePath)
	if err != nil {
		t.Fatal(err)
	}
	bres3, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	id3 := bres3["transfer_id"].(string)
	tmpPath := filepath.Join(env.root, "Documents", "mut-replacement.bin")
	replacement := bytes.Repeat([]byte("REPLACED"), 1000)
	if err := os.WriteFile(tmpPath, replacement, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmpPath, origFI.ModTime(), origFI.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, filePath); err != nil {
		// On some Windows setups rename over an open file can fail; skip only if rename fails.
		_ = os.Remove(tmpPath)
		_, _ = env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: id3})
		t.Logf("skipping rename-over-open assertion on this OS: %v", err)
	} else {
		if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{TransferID: id3, Offset: 0, Length: 100}); pe == nil || pe.Code != "source_changed" {
			t.Fatalf("replaced read = %v, want source_changed", pe)
		}
		if env.mgr.ActiveDownloads("") != 0 {
			t.Fatalf("slot not freed after replacement")
		}
	}

	// 4. Bounded concurrent slots per principal + isolation between principals + idle expiry reclaim.
	r1, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	r2, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatal(pe)
	}
	if _, pe := env.mgr.DownloadBegin(callerAlice, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("active download limit = %v, want invalid_state", pe)
	}
	// Bob has his own independent slot budget.
	rb, pe := env.mgr.DownloadBegin(callerBob, DownloadBeginParams{Path: "Documents/mut.bin", ChunkSize: ChunkSize})
	if pe != nil {
		t.Fatalf("bob download blocked by alice limit: %v", pe)
	}
	// Advance past idle TTL -> CleanupExpired reclaims all 3 handles/slots.
	env.advance(defaultDownloadIdleTTL + time.Second)
	if n := env.mgr.CleanupExpired(); n != 3 {
		t.Fatalf("CleanupExpired = %d, want 3", n)
	}
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("active downloads after expiry = %d, want 0", env.mgr.ActiveDownloads(""))
	}
	idA1 := r1["transfer_id"].(string)
	if _, _, pe := env.mgr.DownloadRead(callerAlice, DownloadReadParams{TransferID: idA1, Offset: 0, Length: 8}); pe == nil || pe.Code != "invalid_state" {
		t.Fatalf("read after expiry = %v, want invalid_state", pe)
	}
	if cres, pe := env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: idA1}); pe != nil || cres["state"] != StateClosed {
		t.Fatalf("close after expiry = %v %v", cres, pe)
	}
	_, _ = env.mgr.DownloadClose(callerAlice, DownloadCloseParams{TransferID: r2["transfer_id"].(string)})
	_, _ = env.mgr.DownloadClose(callerBob, DownloadCloseParams{TransferID: rb["transfer_id"].(string)})
}

func TestDownloadWireFramingAndChannelCleanup(t *testing.T) {
	env := newTestEnv(t)
	defer func() { _ = env.mgr.Close() }()

	payload := bytes.Repeat([]byte("wire-dl-"), 12000) // 96000 bytes
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])
	writeTestFile(t, env.root, "Documents/wire.bin", payload)

	// Open channel, stream download, check exact framing and EOF sha256.
	c, stop := startWireServer(t, env, callerAlice, nil)
	bresp := c.request("download_begin", map[string]any{"chunk_size": ChunkSize, "path": "Documents/wire.bin"})
	if ok, _ := bresp["ok"].(bool); !ok {
		t.Fatalf("download_begin failed: %v", bresp)
	}
	id := bresp["result"].(map[string]any)["transfer_id"].(string)

	var out bytes.Buffer
	var off int64
	var gotSHA string
	for {
		rresp := c.request("download_read", map[string]any{"length": MaxDataPayload, "offset": off, "transfer_id": id})
		if ok, _ := rresp["ok"].(bool); !ok {
			t.Fatalf("download_read failed: %v", rresp)
		}
		res := rresp["result"].(map[string]any)
		wantLen, _ := strconv.ParseInt(res["length"].(json.Number).String(), 10, 64)
		typ, data, pe, eof := ReadFrame(c.conn)
		if eof || pe != nil || typ != FrameData {
			t.Fatalf("expected data frame after download_read: typ=%d pe=%v eof=%v", typ, pe, eof)
		}
		if int64(len(data)) != wantLen {
			t.Fatalf("data frame len = %d, want %d", len(data), wantLen)
		}
		out.Write(data)
		off, _ = strconv.ParseInt(res["next_offset"].(json.Number).String(), 10, 64)
		if res["eof"] == true {
			if s, ok := res["sha256"].(string); ok {
				gotSHA = s
			}
			break
		}
	}
	if !bytes.Equal(out.Bytes(), payload) || gotSHA != wantHex {
		t.Fatalf("wire download mismatch: sha=%q want=%q len=%d", gotSHA, wantHex, out.Len())
	}

	// Unknown params field -> invalid_params, no trailing data frame.
	bad := c.request("download_read", map[string]any{"extra": true, "length": 8, "offset": 0, "transfer_id": id})
	if code := respError(t, bad); code != "invalid_params" {
		t.Fatalf("extra field code = %s", code)
	}
	// Error on download_read produces no data frame; channel stays usable.
	errResp := c.request("download_read", map[string]any{"length": 8, "offset": len(payload) + 10, "transfer_id": id})
	if code := respError(t, errResp); code != "offset_mismatch" {
		t.Fatalf("offset_mismatch code = %s", code)
	}
	// Abrupt channel close without calling download_close frees handle & slot!
	stop()
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("slot leaked after abrupt channel close: %d", env.mgr.ActiveDownloads(""))
	}

	// Authorization denial closes owned download immediately even if pipe stays open.
	denied := false
	auth := func() *ProtoError {
		if denied {
			return perr("unauthorized_binding", "lease expired")
		}
		return nil
	}
	c2, stop2 := startWireServer(t, env, callerAlice, auth)
	defer stop2()
	bresp2 := c2.request("download_begin", map[string]any{"chunk_size": ChunkSize, "path": "Documents/wire.bin"})
	if ok, _ := bresp2["ok"].(bool); !ok {
		t.Fatalf("download_begin 2 failed: %v", bresp2)
	}
	id2 := bresp2["result"].(map[string]any)["transfer_id"].(string)
	if env.mgr.ActiveDownloads("") != 1 {
		t.Fatalf("expected 1 active download")
	}
	denied = true
	dresp := c2.request("download_read", map[string]any{"length": 8, "offset": 0, "transfer_id": id2})
	if code := respError(t, dresp); code != "unauthorized_binding" {
		t.Fatalf("denied read code = %s", code)
	}
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("slot leaked after auth denial: %d", env.mgr.ActiveDownloads(""))
	}

	// Separate write authorizer allows download ops while rejecting upload ops
	// (including draining a paired write data frame without desynchronizing).
	c3, c4 := net.Pipe()
	readAuth := func() *ProtoError { return nil }
	writeAuth := func() *ProtoError { return perr("permission_denied", "files=write grant required") }
	srv3 := NewServer(env.mgr, c4, callerAlice, readAuth, env.auditL)
	srv3.SetWriteAuthorizer(writeAuth)
	done3 := make(chan struct{})
	go func() {
		srv3.Serve()
		close(done3)
	}()
	c3w := &wireClient{t: t, conn: c3, id: 1}
	defer func() {
		_ = c3.Close()
		<-done3
	}()
	db3 := c3w.request("download_begin", map[string]any{"chunk_size": ChunkSize, "path": "Documents/wire.bin"})
	if ok, _ := db3["ok"].(bool); !ok {
		t.Fatalf("read-only download_begin failed: %v", db3)
	}
	wreq, _ := canonjson.MarshalCanonical(map[string]any{"id": c3w.id, "op": "write", "params": map[string]any{"length": 4, "offset": 0, "transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
	c3w.sendFrame(FrameRequest, wreq)
	c3w.sendFrame(FrameData, []byte("nope"))
	wresp := c3w.readResponse()
	if code := respError(t, wresp); code != "permission_denied" {
		t.Fatalf("read-only write code = %s, want permission_denied", code)
	}
	if env.mgr.ActiveDownloads("") != 0 {
		t.Fatalf("slot leaked after write-auth denial: %d", env.mgr.ActiveDownloads(""))
	}
	// Channel remains synchronized after denied write.
	sresp := c3w.request("status", map[string]any{"transfer_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
	if code := respError(t, sresp); code != "permission_denied" {
		t.Fatalf("read-only status code = %s, want permission_denied", code)
	}
	_ = canonjson.MarshalCanonical
}
