package agent_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/transfer"
)

func (c *transferClient) downloadRead(transferID string, offset, length int64) (map[string]any, []byte) {
	c.t.Helper()
	resp := c.call("download_read", map[string]any{
		"length": length, "offset": offset, "transfer_id": transferID,
	})
	if transferErrCode(resp) != "" {
		return resp, nil
	}
	typ, data, pe, eof := transferReadFrame(c.ch)
	if eof || pe != nil || typ != transfer.FrameData {
		c.t.Fatalf("download_read expected data frame: typ=%d pe=%v eof=%v", typ, pe, eof)
	}
	return resp, data
}

func TestDownloadSSHStreamingResumeIsolationAndRevocation(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()

	payload := bytes.Repeat([]byte("ssh-download-stream-"), 8000) // 160000 bytes (> 2 chunks)
	wantSHA := sha256Hex(payload)
	srcPath := filepath.Join(h.rootDir, "Documents", "stream.bin")
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	srcFI, err := os.Stat(srcPath)
	if err != nil {
		t.Fatal(err)
	}

	clientA := h.dial(h.devA)
	tcA, err := openTransfer(t, clientA)
	if err != nil {
		t.Fatalf("open transfer A: %v", err)
	}

	// ---- 1. Full multi-chunk streaming download + EOF SHA-256 verification ----
	begin := tcA.call("download_begin", map[string]any{
		"chunk_size": transfer.ChunkSize, "path": "Documents/stream.bin",
	})
	if transferErrCode(begin) != "" {
		t.Fatalf("download_begin: %v", begin)
	}
	bres := begin["result"].(map[string]any)
	idA := bres["transfer_id"].(string)
	rootHash := bres["root_hash"].(string)
	if bres["offset_supported"] != true || bres["size"].(json.Number).String() != strconv.Itoa(len(payload)) {
		t.Fatalf("unexpected begin result: %v", bres)
	}
	var got bytes.Buffer
	var off int64
	var gotSHA string
	for {
		resp, chunk := tcA.downloadRead(idA, off, transfer.MaxDataPayload)
		if transferErrCode(resp) != "" {
			t.Fatalf("download_read at %d: %v", off, resp)
		}
		res := resp["result"].(map[string]any)
		wantLen, _ := strconv.ParseInt(res["length"].(json.Number).String(), 10, 64)
		if int64(len(chunk)) != wantLen {
			t.Fatalf("chunk len = %d, want %d", len(chunk), wantLen)
		}
		got.Write(chunk)
		off, _ = strconv.ParseInt(res["next_offset"].(json.Number).String(), 10, 64)
		if res["eof"] == true {
			gotSHA, _ = res["sha256"].(string)
			break
		}
	}
	if !bytes.Equal(got.Bytes(), payload) || gotSHA != wantSHA {
		t.Fatalf("SSH download mismatch: len=%d sha=%q want=%q", got.Len(), gotSHA, wantSHA)
	}

	// ---- 2. Cross-principal download_read / download_close rejected ----
	clientB := h.dial(h.devB)
	tcB, err := openTransfer(t, clientB)
	if err != nil {
		t.Fatalf("open transfer B: %v", err)
	}
	defer tcB.close()
	if resp, _ := tcB.downloadRead(idA, 0, 16); transferErrCode(resp) != "transfer_not_found" {
		t.Fatalf("cross-principal download_read = %v", resp)
	}
	if resp := tcB.call("download_close", map[string]any{"transfer_id": idA}); transferErrCode(resp) != "transfer_not_found" {
		t.Fatalf("cross-principal download_close = %v", resp)
	}

	// ---- 3. Abrupt channel close frees slot; reconnect resumes from mid-file offset ----
	tcA.close()
	waitForDownloads(t, h, 0)

	clientA2 := h.dial(h.devA)
	tcA2, err := openTransfer(t, clientA2)
	if err != nil {
		t.Fatalf("open transfer A2: %v", err)
	}
	resBegin := tcA2.call("download_begin", map[string]any{
		"chunk_size":        transfer.ChunkSize,
		"expected_mtime_ns": srcFI.ModTime().UnixNano(),
		"expected_size":     len(payload),
		"path":              "Documents/stream.bin",
		"root_hash":         rootHash,
	})
	if transferErrCode(resBegin) != "" {
		t.Fatalf("resume download_begin: %v", resBegin)
	}
	idA2 := resBegin["result"].(map[string]any)["transfer_id"].(string)
	var tail bytes.Buffer
	resumeOff := int64(70000)
	off = resumeOff
	for {
		resp, chunk := tcA2.downloadRead(idA2, off, transfer.MaxDataPayload)
		if transferErrCode(resp) != "" {
			t.Fatalf("resume download_read at %d: %v", off, resp)
		}
		res := resp["result"].(map[string]any)
		tail.Write(chunk)
		off, _ = strconv.ParseInt(res["next_offset"].(json.Number).String(), 10, 64)
		if res["eof"] == true {
			break
		}
	}
	if !bytes.Equal(tail.Bytes(), payload[resumeOff:]) {
		t.Fatalf("SSH resumed tail mismatch")
	}

	// ---- 4. Lease expiry revokes channel and reclaims active download slot ----
	if h.ag.Transfer().ActiveDownloads(h.devA.ID) != 1 {
		t.Fatalf("expected 1 active download before expiry")
	}
	h.clock.Add(121 * time.Second)
	h.advanceWall(121 * time.Second)
	h.manager.CheckDeadline()
	waitForDownloads(t, h, 0)

	// ---- 5. Fresh lease allows interleaved upload + download on same channel ----
	h.fetch()
	clientA3 := h.dial(h.devA)
	tcA3, err := openTransfer(t, clientA3)
	if err != nil {
		t.Fatalf("open transfer A3: %v", err)
	}
	defer tcA3.close()
	upData := []byte("interleaved-upload-ok")
	ub := tcA3.call("begin", map[string]any{
		"chunk_size": 65536, "dest_name": "interleaved.bin", "dest_rel_dir": "Documents",
		"size": len(upData), "source_mtime_ns": 9,
	})
	if transferErrCode(ub) != "" {
		t.Fatalf("interleaved upload begin: %v", ub)
	}
	uid := ub["result"].(map[string]any)["transfer_id"].(string)
	if w := tcA3.write(uid, 0, upData); transferErrCode(w) != "" {
		t.Fatalf("interleaved upload write: %v", w)
	}
	db := tcA3.call("download_begin", map[string]any{
		"chunk_size": transfer.ChunkSize, "path": "Documents/hello.txt",
	})
	if transferErrCode(db) != "" {
		t.Fatalf("interleaved download_begin: %v", db)
	}
	did := db["result"].(map[string]any)["transfer_id"].(string)
	dr, dchunk := tcA3.downloadRead(did, 0, transfer.MaxDataPayload)
	if transferErrCode(dr) != "" || string(dchunk) != "hello sftp\n" {
		t.Fatalf("interleaved download_read: %v %q", dr, dchunk)
	}
	if dc := tcA3.call("download_close", map[string]any{"transfer_id": did}); transferErrCode(dc) != "" {
		t.Fatalf("interleaved download_close: %v", dc)
	}
	if c := tcA3.call("commit", map[string]any{"transfer_id": uid}); transferErrCode(c) != "" || c["result"].(map[string]any)["sha256"] != sha256Hex(upData) {
		t.Fatalf("interleaved upload commit: %v", c)
	}
	waitForDownloads(t, h, 0)
}

func TestDownloadSSHReadOnlyGrant(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()

	payload := bytes.Repeat([]byte("readonly-download-chunk-"), 7000) // 168000 bytes (> 2 chunks)
	wantSHA := sha256Hex(payload)
	srcPath := filepath.Join(h.rootDir, "Documents", "readonly.bin")
	if err := os.WriteFile(srcPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	// devC holds files=read (P-256 key).
	clientC := h.dial(h.devC)
	tcC, err := openTransfer(t, clientC)
	if err != nil {
		t.Fatalf("open transfer for files=read device: %v", err)
	}
	defer tcC.close()

	begin := tcC.call("download_begin", map[string]any{
		"chunk_size": transfer.ChunkSize, "path": "Documents/readonly.bin",
	})
	if transferErrCode(begin) != "" {
		t.Fatalf("files=read download_begin: %v", begin)
	}
	id := begin["result"].(map[string]any)["transfer_id"].(string)
	var got bytes.Buffer
	var off int64
	var gotSHA string
	chunks := 0
	for {
		resp, chunk := tcC.downloadRead(id, off, transfer.MaxDataPayload)
		if transferErrCode(resp) != "" {
			t.Fatalf("files=read download_read at %d: %v", off, resp)
		}
		res := resp["result"].(map[string]any)
		got.Write(chunk)
		chunks++
		off, _ = strconv.ParseInt(res["next_offset"].(json.Number).String(), 10, 64)
		if res["eof"] == true {
			gotSHA, _ = res["sha256"].(string)
			break
		}
	}
	if chunks < 3 || !bytes.Equal(got.Bytes(), payload) || gotSHA != wantSHA {
		t.Fatalf("files=read download mismatch: chunks=%d len=%d sha=%q want=%q", chunks, got.Len(), gotSHA, wantSHA)
	}
	if dc := tcC.call("download_close", map[string]any{"transfer_id": id}); transferErrCode(dc) != "" {
		t.Fatalf("files=read download_close: %v", dc)
	}

	// Open another download, then verify upload begin fails closed and closes
	// the owned download handle without creating temp files.
	begin2 := tcC.call("download_begin", map[string]any{
		"chunk_size": transfer.ChunkSize, "path": "Documents/readonly.bin",
	})
	if transferErrCode(begin2) != "" {
		t.Fatalf("files=read download_begin 2: %v", begin2)
	}
	if h.ag.Transfer().ActiveDownloads(h.devC.ID) != 1 {
		t.Fatalf("expected 1 active download for devC before denied begin")
	}
	up := tcC.call("begin", map[string]any{
		"chunk_size": transfer.ChunkSize, "dest_name": "nope.bin", "dest_rel_dir": "Documents",
		"size": 16, "source_mtime_ns": 1,
	})
	if code := transferErrCode(up); code != "permission_denied" {
		t.Fatalf("files=read upload begin code = %q, want permission_denied (%v)", code, up)
	}
	waitForDownloads(t, h, 0)
	if _, err := os.Stat(filepath.Join(h.rootDir, "Documents", "nope.bin")); !os.IsNotExist(err) {
		t.Fatalf("nope.bin should not exist after denied upload begin")
	}
	entries, err := os.ReadDir(filepath.Join(h.rootDir, "Documents"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != ".ownmesh-part-deadbeef" && len(e.Name()) > len(".ownmesh-part-") && e.Name()[:len(".ownmesh-part-")] == ".ownmesh-part-" {
			t.Fatalf("unexpected temp file %q after denied upload begin", e.Name())
		}
	}
}

func waitForDownloads(t *testing.T, h *harness, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.ag.Transfer().ActiveDownloads("") == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("ActiveDownloads = %d, want %d", h.ag.Transfer().ActiveDownloads(""), want)
}
