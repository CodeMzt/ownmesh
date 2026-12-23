// SPDX-License-Identifier: GPL-3.0-or-later

package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/files"
	"ownmesh/remote-go/internal/trust"
)

type dlSession struct {
	id        string
	path      string
	data      []byte
	mtimeNS   int64
	closed    bool
	hasherOff int
	hashValid bool
}

type fakeDownloadHost struct {
	t        *testing.T
	ln       net.Listener
	mu       sync.Mutex
	files    map[string][]byte
	mtimes   map[string]int64
	rootHash string
	sessions map[string]*dlSession

	corruptReadSHA bool
	sendNonData    bool
	sawClose       []string
	sawReadCalls   int
	sawOps         []string
}

func startFakeDownloadHost(t *testing.T) *fakeDownloadHost {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeDownloadHost{
		t:        t,
		ln:       ln,
		files:    map[string][]byte{},
		mtimes:   map[string]int64{},
		rootHash: strings.Repeat("a", 64),
		sessions: map[string]*dlSession{},
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go h.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return h
}

func (h *fakeDownloadHost) dial(t *testing.T) *Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", h.ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewClient(conn)
}

func (h *fakeDownloadHost) serve(conn net.Conn) {
	defer conn.Close()
	br := newBufReader(conn)
	lastID := int64(0)
	sendResp := func(id int64, res map[string]any, code, msg string) bool {
		var obj map[string]any
		if code != "" {
			obj = map[string]any{"id": id, "ok": false, "error": map[string]any{"code": code, "message": msg}}
		} else {
			obj = map[string]any{"id": id, "ok": true, "result": res}
		}
		payload, err := trust.EncodeCanonicalInt64(obj)
		if err != nil {
			return false
		}
		frame, err := EncodeFrame(FrameTypeResponse, payload)
		if err != nil {
			return false
		}
		_, err = conn.Write(frame)
		return err == nil
	}
	for {
		frame, err := ReadFrame(br)
		if err != nil {
			return
		}
		if frame.Type != FrameTypeRequest {
			return
		}
		val, perr := trust.ParseJSONInt64(frame.Payload)
		if perr != nil {
			return
		}
		req, _ := val.(map[string]any)
		id, _ := req["id"].(int64)
		op, _ := req["op"].(string)
		params, _ := req["params"].(map[string]any)
		if id != lastID+1 {
			return
		}
		lastID = id
		h.mu.Lock()
		h.sawOps = append(h.sawOps, op)
		h.mu.Unlock()
		switch op {
		case "download_begin":
			res, code, msg := h.handleBegin(params)
			if !sendResp(id, res, code, msg) {
				return
			}
		case "download_read":
			res, data, code, msg := h.handleRead(params)
			if code != "" {
				if !sendResp(id, nil, code, msg) {
					return
				}
				continue
			}
			if !sendResp(id, res, "", "") {
				return
			}
			h.mu.Lock()
			badFrame := h.sendNonData
			h.mu.Unlock()
			ftype := byte(FrameTypeData)
			if badFrame {
				ftype = FrameTypeResponse
			}
			df, derr := EncodeFrame(ftype, data)
			if derr != nil {
				return
			}
			if _, err := conn.Write(df); err != nil {
				return
			}
		case "download_close":
			res, code, msg := h.handleClose(params)
			if !sendResp(id, res, code, msg) {
				return
			}
		default:
			if !sendResp(id, nil, CodeUnknownOp, "unknown op") {
				return
			}
		}
	}
}

func (h *fakeDownloadHost) handleBegin(params map[string]any) (map[string]any, string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	path, _ := params["path"].(string)
	chunk, _ := params["chunk_size"].(int64)
	if chunk != ChunkSize {
		return nil, CodeChunkSizeUnsupported, "bad chunk_size"
	}
	if rh, ok := params["root_hash"].(string); ok && rh != h.rootHash {
		return nil, CodeUnauthorizedBinding, "root_hash mismatch"
	}
	data, ok := h.files[path]
	if !ok {
		return nil, "not_found", "file missing"
	}
	mtime := h.mtimes[path]
	if es, ok := params["expected_size"].(int64); ok && es != int64(len(data)) {
		return nil, CodeSourceChanged, "size mismatch"
	}
	if em, ok := params["expected_mtime_ns"].(int64); ok && em != mtime {
		return nil, CodeSourceChanged, "mtime mismatch"
	}
	sum := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sum[:])
	if esha, ok := params["expected_sha256"].(string); ok && esha != sumHex {
		return nil, CodeDigestMismatch, "expected_sha256 mismatch"
	}
	var idb [16]byte
	_, _ = rand.Read(idb[:])
	tid := hex.EncodeToString(idb[:])
	h.sessions[tid] = &dlSession{
		id: tid, path: path, data: append([]byte(nil), data...),
		mtimeNS: mtime, hashValid: true,
	}
	res := map[string]any{
		"transfer_id":      tid,
		"size":             int64(len(data)),
		"chunk_size":       int64(ChunkSize),
		"mtime_ns":         mtime,
		"root_hash":        h.rootHash,
		"offset_supported": true,
	}
	if comp, _ := params["compute_sha256"].(bool); comp || params["expected_sha256"] != nil {
		res["sha256"] = sumHex
	}
	return res, "", ""
}

func (h *fakeDownloadHost) handleRead(params map[string]any) (map[string]any, []byte, string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sawReadCalls++
	tid, _ := params["transfer_id"].(string)
	offset, _ := params["offset"].(int64)
	length, _ := params["length"].(int64)
	s := h.sessions[tid]
	if s == nil {
		return nil, nil, CodeTransferNotFound, "not found"
	}
	if s.closed {
		return nil, nil, CodeInvalidState, "closed"
	}
	if offset < 0 || length < 1 || length > MaxDataBytes {
		return nil, nil, CodeInvalidParams, "bad range"
	}
	if offset > int64(len(s.data)) {
		return nil, nil, CodeOffsetMismatch, "offset beyond EOF"
	}
	want := int64(len(s.data)) - offset
	if want > length {
		want = length
	}
	chunk := s.data[offset : offset+want]
	if offset == 0 {
		s.hasherOff = 0
		s.hashValid = true
	}
	if s.hashValid && int(offset) == s.hasherOff {
		s.hasherOff += len(chunk)
	} else if int(offset) != s.hasherOff {
		s.hashValid = false
	}
	nextOff := offset + want
	eof := nextOff == int64(len(s.data))
	res := map[string]any{
		"transfer_id": tid,
		"offset":      offset,
		"next_offset": nextOff,
		"length":      want,
		"eof":         eof,
	}
	if eof && s.hashValid && s.hasherOff == len(s.data) {
		sum := sha256.Sum256(s.data)
		digest := hex.EncodeToString(sum[:])
		if h.corruptReadSHA {
			digest = strings.Repeat("0", 64)
		}
		res["sha256"] = digest
	}
	return res, chunk, "", ""
}

func (h *fakeDownloadHost) handleClose(params map[string]any) (map[string]any, string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	tid, _ := params["transfer_id"].(string)
	s := h.sessions[tid]
	if s == nil {
		return nil, CodeTransferNotFound, "not found"
	}
	s.closed = true
	h.sawClose = append(h.sawClose, tid)
	return map[string]any{"transfer_id": tid, "state": "closed"}, "", ""
}

func testDownloadCipher(t *testing.T) *files.LocatorCipher {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, files.LocatorKeyBytes)
	c, err := files.NewLocatorCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDownloadWireFramingMultiChunkEOFAndErrors(t *testing.T) {
	host := startFakeDownloadHost(t)
	payload := makePayload(2*ChunkSize + 1234)
	host.files["Documents/big.bin"] = payload
	host.mtimes["Documents/big.bin"] = 1767225600000000000
	host.files["Documents/empty.bin"] = nil
	host.mtimes["Documents/empty.bin"] = 100

	c := host.dial(t)

	// 1. Multi-chunk download + SHA-256 + idempotent close.
	begin, err := c.DownloadBegin(DownloadBeginParams{
		Path:          "Documents/big.bin",
		ChunkSize:     ChunkSize,
		ComputeSHA256: true,
	})
	if err != nil {
		t.Fatalf("DownloadBegin: %v", err)
	}
	if begin.Size != uint64(len(payload)) || begin.SHA256 != payloadSHA(payload) || !begin.OffsetSupported {
		t.Fatalf("unexpected begin result: %+v", begin)
	}
	// Error on download_read returns WITHOUT reading a FrameTypeData frame,
	// keeping the framing synchronized for subsequent requests.
	if _, err := c.DownloadRead(begin.TransferID, uint64(len(payload)+10), ChunkSize); CodeOf(err) != CodeOffsetMismatch {
		t.Fatalf("out-of-range read err = %v, want %s", err, CodeOffsetMismatch)
	}
	var got bytes.Buffer
	offset := uint64(0)
	chunks := 0
	var lastSHA string
	for {
		r, rerr := c.DownloadRead(begin.TransferID, offset, ChunkSize)
		if rerr != nil {
			t.Fatalf("DownloadRead(%d): %v", offset, rerr)
		}
		got.Write(r.Data)
		offset = r.NextOffset
		lastSHA = r.SHA256
		chunks++
		if r.EOF {
			break
		}
	}
	if chunks != 3 || !bytes.Equal(got.Bytes(), payload) || lastSHA != payloadSHA(payload) {
		t.Fatalf("multi-chunk mismatch: chunks=%d len=%d sha=%s", chunks, got.Len(), lastSHA)
	}
	for i := 0; i < 2; i++ {
		cl, cerr := c.DownloadClose(begin.TransferID)
		if cerr != nil || cl.State != "closed" {
			t.Fatalf("DownloadClose #%d: %+v err=%v", i+1, cl, cerr)
		}
	}

	// 2. 0-byte file EOF still reads one empty FrameTypeData frame.
	eb, err := c.DownloadBegin(DownloadBeginParams{Path: "Documents/empty.bin", ChunkSize: ChunkSize})
	if err != nil {
		t.Fatalf("empty DownloadBegin: %v", err)
	}
	er, err := c.DownloadRead(eb.TransferID, 0, ChunkSize)
	if err != nil {
		t.Fatalf("empty DownloadRead: %v", err)
	}
	if len(er.Data) != 0 || er.Length != 0 || !er.EOF || er.NextOffset != 0 || er.SHA256 != payloadSHA(nil) {
		t.Fatalf("empty read result = %+v", er)
	}
	if _, err := c.DownloadClose(eb.TransferID); err != nil {
		t.Fatalf("empty DownloadClose: %v", err)
	}

	// 3. Traversal and host-internal paths rejected before sending.
	for _, bad := range []string{"../x", ".ssh/id", ".ownmesh-part-abc"} {
		if _, err := c.DownloadBegin(DownloadBeginParams{Path: bad, ChunkSize: ChunkSize}); CodeOf(err) != CodePathInvalid {
			t.Fatalf("DownloadBegin(%q) = %v, want %s", bad, err, CodePathInvalid)
		}
	}

	// 4. Non-data frame after ok download_read fails with unexpected_frame.
	host.mu.Lock()
	host.sendNonData = true
	host.mu.Unlock()
	b2, err := c.DownloadBegin(DownloadBeginParams{Path: "Documents/empty.bin", ChunkSize: ChunkSize})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DownloadRead(b2.TransferID, 0, ChunkSize); CodeOf(err) != CodeUnexpectedFrame {
		t.Fatalf("expected unexpected_frame, got %v", err)
	}
}

func TestDownloadHelperCancelResumeAndDigestCleanup(t *testing.T) {
	host := startFakeDownloadHost(t)
	payload := makePayload(2*ChunkSize + 512)
	host.files["Reports/data.bin"] = payload
	host.mtimes["Reports/data.bin"] = 1700000000000000000

	localDir := t.TempDir()
	journalDir := t.TempDir()
	store, err := files.NewJournalStore(journalDir)
	if err != nil {
		t.Fatal(err)
	}
	cipher := testDownloadCipher(t)
	binding := files.PlainBinding{
		PeerID:             "dev_home_pc",
		Account:            "acct_1",
		HostKeyFingerprint: "SHA256:fixturefixturefixturefixturefixturefixturefixturefixture=",
		Direction:          files.DirectionDownload,
		LocalRootID:        "local_root_1",
		LocalRelPath:       "Downloads/data.bin",
		RemoteRootID:       "remote_root_1",
		RemoteRelPath:      "Reports/data.bin",
	}
	j, err := files.NewDownloadJournal(cipher, binding, uint64(len(payload)), uint64(len(payload)), host.mtimes["Reports/data.bin"], "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(j.LocalTempName, ".ownmesh-dl-") {
		t.Fatalf("unexpected local temp name %q", j.LocalTempName)
	}

	// Cancel after first chunk: temp file and journal remain intact for resume.
	c := host.dial(t)
	ctx, cancel := context.WithCancel(context.Background())
	_, err = Download(ctx, c, DownloadOptions{
		RemotePath:    "Reports/data.bin",
		LocalDir:      localDir,
		LocalTempName: j.LocalTempName,
		JournalStore:  store,
		Journal:       j,
		FlushEvery:    ChunkSize,
		Now:           func() int64 { return 1001 },
		OnProgress: func(committed, total uint64) {
			if committed >= ChunkSize {
				cancel()
			}
		},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	loaded, err := store.Load(j.JournalID)
	if err != nil {
		t.Fatalf("load flushed journal: %v", err)
	}
	if loaded.BytesCommitted != ChunkSize || loaded.PrefixSHA256 != payloadSHA(payload[:ChunkSize]) {
		t.Fatalf("unexpected journal progress: %+v", loaded)
	}
	tempPath := filepath.Join(localDir, j.LocalTempName)
	if fi, err := os.Stat(tempPath); err != nil || fi.Size() != ChunkSize {
		t.Fatalf("partial temp file missing/wrong size: fi=%v err=%v", fi, err)
	}

	// Wrong prefix_sha256 fails cleanly without modifying the temp file.
	_, err = Download(context.Background(), c, DownloadOptions{
		RemotePath:    "Reports/data.bin",
		LocalDir:      localDir,
		LocalTempName: j.LocalTempName,
		ResumeOffset:  loaded.BytesCommitted,
		PrefixSHA256:  strings.Repeat("f", 64),
	})
	if CodeOf(err) != CodePrefixMismatch {
		t.Fatalf("wrong prefix resume err = %v, want %s", err, CodePrefixMismatch)
	}

	// Resume from verified offset to completion.
	res, err := Download(context.Background(), c, DownloadOptions{
		RemotePath:    "Reports/data.bin",
		LocalDir:      localDir,
		LocalTempName: j.LocalTempName,
		JournalStore:  store,
		Journal:       loaded,
		ResumeOffset:  loaded.BytesCommitted,
		PrefixSHA256:  loaded.PrefixSHA256,
		Now:           func() int64 { return 1002 },
	})
	if err != nil {
		t.Fatalf("resumed Download: %v", err)
	}
	if res.BytesWritten != uint64(len(payload)) || res.SHA256 != payloadSHA(payload) {
		t.Fatalf("unexpected DownloadResult: %+v", res)
	}
	got, err := os.ReadFile(res.LocalTempPath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded file mismatch: len=%d err=%v", len(got), err)
	}

	// Corrupt host digest removes the newly created temp file via CleanupLocalTemp.
	host.mu.Lock()
	host.corruptReadSHA = true
	host.mu.Unlock()
	var badTemp string
	_, err = Download(context.Background(), c, DownloadOptions{
		RemotePath: "Reports/data.bin",
		LocalDir:   localDir,
		OnBegin: func(_ *DownloadBeginResult, tempName string) {
			badTemp = tempName
		},
	})
	if CodeOf(err) != CodeDigestMismatch {
		t.Fatalf("corrupt digest err = %v, want %s", err, CodeDigestMismatch)
	}
	if badTemp == "" {
		t.Fatal("OnBegin did not report temp name")
	}
	if _, serr := os.Stat(filepath.Join(localDir, badTemp)); !os.IsNotExist(serr) {
		t.Fatalf("corrupt download temp file %q was not cleaned up", badTemp)
	}
	host.mu.Lock()
	closes := len(host.sawClose)
	host.mu.Unlock()
	if closes < 4 {
		t.Fatalf("expected download_close called for every Download attempt, got %d", closes)
	}
}
