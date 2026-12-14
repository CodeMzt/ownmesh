// SPDX-License-Identifier: GPL-3.0-or-later

package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/trust"
)

// --- in-memory fake host for tests ---

type hostRecord struct {
	principal string
	destDir   string
	destName  string
	size      uint64
	mtimeNS   int64
	tempName  string
	data      []byte
	state     string
}

type observedWrite struct {
	offset int
	length int
}

type fakeHost struct {
	t             *testing.T
	ln            net.Listener
	principalQ    chan string
	acceptErr     chan error
	mu            sync.Mutex
	records       map[string]*hostRecord
	destinations  map[string][]byte
	temps         map[string]bool
	writes        []observedWrite
	corruptDigest bool
	beginReqs     [][]byte
	requestIDs    []int64
	lastID        int64
}

func startFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h := &fakeHost{
		t: t, ln: ln, principalQ: make(chan string, 32), acceptErr: make(chan error, 4),
		records: map[string]*hostRecord{}, destinations: map[string][]byte{}, temps: map[string]bool{},
	}
	go h.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
	})
	return h
}

func (h *fakeHost) acceptLoop() {
	for {
		conn, err := h.ln.Accept()
		if err != nil {
			return
		}
		principal := <-h.principalQ
		go h.serve(conn, principal)
	}
}

// dialAs opens a loopback TCP connection whose authenticated SSH principal is
// simulated as principal.
func (h *fakeHost) dialAs(t *testing.T, principal string) (*Client, net.Conn) {
	t.Helper()
	h.principalQ <- principal
	conn, err := net.DialTimeout("tcp", h.ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial fake host: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewClient(conn), conn
}

func (h *fakeHost) serve(conn net.Conn, principal string) {
	defer conn.Close()
	br := newBufReader(conn)
	lastID := int64(0)
	respond := func(id int64, result map[string]any, code, message string) bool {
		var obj map[string]any
		if code != "" {
			obj = map[string]any{"id": id, "ok": false, "error": map[string]any{"code": code, "message": message}}
		} else {
			obj = map[string]any{"id": id, "ok": true, "result": result}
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
		v, perr := trust.ParseJSONInt64(frame.Payload)
		if perr != nil {
			return
		}
		req, _ := v.(map[string]any)
		idv, _ := req["id"].(int64)
		op, _ := req["op"].(string)
		params, _ := req["params"].(map[string]any)
		h.mu.Lock()
		h.requestIDs = append(h.requestIDs, idv)
		if op == "begin" {
			h.beginReqs = append(h.beginReqs, append([]byte(nil), frame.Payload...))
		}
		h.mu.Unlock()
		if idv != lastID+1 {
			return
		}
		lastID = idv
		var dataFrame *Frame
		if op == "write" {
			df, ferr := ReadFrame(br)
			if ferr != nil || df.Type != FrameTypeData {
				respond(idv, nil, CodeUnexpectedFrame, "write must be followed by one data frame")
				return
			}
			dataFrame = df
		}
		result, code, msg := h.handle(principal, op, params, dataFrame)
		if !respond(idv, result, code, msg) {
			return
		}
	}
}

func (h *fakeHost) handle(principal, op string, params map[string]any, data *Frame) (map[string]any, string, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	keyAllowed := func(allowed ...string) bool {
		set := map[string]bool{}
		for _, a := range allowed {
			set[a] = true
		}
		for k := range params {
			if !set[k] {
				return false
			}
		}
		return true
	}
	switch op {
	case "begin":
		if !keyAllowed("dest_rel_dir", "dest_name", "size", "source_mtime_ns", "chunk_size") {
			return nil, CodeInvalidParams, "unknown begin parameter"
		}
		chunk, _ := params["chunk_size"].(int64)
		if chunk != ChunkSize {
			return nil, CodeChunkSizeUnsupported, "chunk_size must be 65536"
		}
		dir, _ := params["dest_rel_dir"].(string)
		name, _ := params["dest_name"].(string)
		size, _ := params["size"].(int64)
		mtime, _ := params["source_mtime_ns"].(int64)
		if size < 0 || mtime < 0 || name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") {
			return nil, CodeInvalidParams, "invalid begin arguments"
		}
		if strings.HasPrefix(name, ".ownmesh-part-") || strings.HasPrefix(name, ".ownmesh-trash") {
			return nil, CodePathInvalid, "host-internal path names are rejected"
		}
		destKey := dir + "/" + name
		if _, exists := h.destinations[destKey]; exists {
			return nil, CodeDestinationExists, "destination already exists"
		}
		for _, r := range h.records {
			if r.state == "open" && r.principal == principal && r.destDir+"/"+r.destName == destKey {
				return nil, CodeDestinationExists, "destination already exists"
			}
		}
		var idb [16]byte
		if _, err := rand.Read(idb[:]); err != nil {
			return nil, CodeIOError, "rng failure"
		}
		tid := hex.EncodeToString(idb[:])
		var tb [16]byte
		_, _ = rand.Read(tb[:])
		tempName := ".ownmesh-part-" + hex.EncodeToString(tb[:])
		// Never allow a temp collision.
		for h.temps[tempName] {
			_, _ = rand.Read(tb[:])
			tempName = ".ownmesh-part-" + hex.EncodeToString(tb[:])
		}
		h.temps[tempName] = true
		h.records[tid] = &hostRecord{
			principal: principal, destDir: dir, destName: name, size: uint64(size),
			mtimeNS: mtime, tempName: tempName, state: "open",
		}
		return map[string]any{
			"transfer_id": tid, "chunk_size": int64(ChunkSize),
			"limits": map[string]any{
				"max_data_bytes": int64(MaxDataBytes), "max_path_bytes": int64(MaxPathBytes),
				"rename_noreplace": true, "transfer_v1": true,
			},
		}, "", ""
	case "resume":
		if !keyAllowed("transfer_id", "source_size", "source_mtime_ns") {
			return nil, CodeInvalidParams, "unknown resume parameter"
		}
		tid, _ := params["transfer_id"].(string)
		rec := h.records[tid]
		if rec == nil || rec.principal != principal {
			return nil, CodeTransferNotFound, "transfer not found"
		}
		if rec.state != "open" {
			return nil, CodeInvalidState, "transfer is not open"
		}
		ssize, _ := params["source_size"].(int64)
		smtime, _ := params["source_mtime_ns"].(int64)
		if uint64(ssize) != rec.size || smtime != rec.mtimeNS {
			return nil, CodeSourceChanged, "source metadata changed"
		}
		sum := sha256.Sum256(rec.data)
		return map[string]any{
			"transfer_id": tid, "bytes_committed": int64(len(rec.data)), "chunk_size": int64(ChunkSize),
			"prefix_sha256": hex.EncodeToString(sum[:]),
		}, "", ""
	case "write":
		if !keyAllowed("transfer_id", "offset", "length") {
			return nil, CodeInvalidParams, "unknown write parameter"
		}
		if data == nil {
			return nil, CodeUnexpectedFrame, "missing data frame"
		}
		tid, _ := params["transfer_id"].(string)
		offset, _ := params["offset"].(int64)
		length, _ := params["length"].(int64)
		rec := h.records[tid]
		if rec == nil || rec.principal != principal {
			return nil, CodeTransferNotFound, "transfer not found"
		}
		if rec.state != "open" {
			return nil, CodeInvalidState, "transfer is not open"
		}
		if length != int64(len(data.Payload)) || length < 1 || length > MaxDataBytes {
			return nil, CodeInvalidParams, "length does not match data frame"
		}
		if uint64(offset) != uint64(len(rec.data)) {
			return nil, CodeOffsetMismatch, "offset does not equal committed length"
		}
		if uint64(offset)+uint64(length) > rec.size {
			return nil, CodeSizeExceeded, "write exceeds declared size"
		}
		rec.data = append(rec.data, data.Payload...)
		h.writes = append(h.writes, observedWrite{offset: int(offset), length: len(data.Payload)})
		return map[string]any{"transfer_id": tid, "bytes_committed": int64(len(rec.data))}, "", ""
	case "commit":
		if !keyAllowed("transfer_id") {
			return nil, CodeInvalidParams, "unknown commit parameter"
		}
		tid, _ := params["transfer_id"].(string)
		rec := h.records[tid]
		if rec == nil || rec.principal != principal {
			return nil, CodeTransferNotFound, "transfer not found"
		}
		switch rec.state {
		case "aborted", "committed":
			return nil, CodeReplayRejected, "transfer record is closed"
		case "expired":
			return nil, CodeInvalidState, "transfer expired"
		}
		if uint64(len(rec.data)) != rec.size {
			h.temps[rec.tempName] = false
			rec.state = "aborted"
			return nil, CodeDigestMismatch, "committed data shorter than declared size"
		}
		destKey := rec.destDir + "/" + rec.destName
		if _, exists := h.destinations[destKey]; exists {
			delete(h.temps, rec.tempName)
			rec.state = "aborted"
			return nil, CodeDestinationExists, "destination exists at commit"
		}
		sum := sha256.Sum256(rec.data)
		digest := hex.EncodeToString(sum[:])
		if h.corruptDigest {
			digest = strings.Repeat("0", 64)
		}
		h.destinations[destKey] = append([]byte(nil), rec.data...)
		delete(h.temps, rec.tempName)
		rec.state = "committed"
		return map[string]any{
			"transfer_id": tid, "committed_bytes": int64(len(rec.data)), "sha256": digest,
		}, "", ""
	case "abort":
		if !keyAllowed("transfer_id") {
			return nil, CodeInvalidParams, "unknown abort parameter"
		}
		tid, _ := params["transfer_id"].(string)
		rec := h.records[tid]
		if rec == nil || rec.principal != principal {
			return nil, CodeTransferNotFound, "transfer not found"
		}
		if rec.state == "committed" {
			return nil, CodeReplayRejected, "transfer already committed"
		}
		if rec.state == "expired" {
			return nil, CodeInvalidState, "transfer expired"
		}
		// abort on an already-aborted record is idempotent
		if rec.state == "open" {
			rec.state = "aborted"
			delete(h.temps, rec.tempName)
		}
		return map[string]any{"transfer_id": tid, "state": "aborted"}, "", ""
	case "status":
		if !keyAllowed("transfer_id") {
			return nil, CodeInvalidParams, "unknown status parameter"
		}
		tid, _ := params["transfer_id"].(string)
		rec := h.records[tid]
		if rec == nil || rec.principal != principal {
			return nil, CodeTransferNotFound, "transfer not found"
		}
		return map[string]any{
			"transfer_id": tid, "state": rec.state, "bytes_committed": int64(len(rec.data)), "size": int64(rec.size),
		}, "", ""
	default:
		return nil, CodeUnknownOp, "unknown op"
	}
}

func (h *fakeHost) record(tid string) *hostRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.records[tid]
	if r == nil {
		return nil
	}
	cp := *r
	cp.data = append([]byte(nil), r.data...)
	return &cp
}

func (h *fakeHost) destination(dir, name string) ([]byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, ok := h.destinations[dir+"/"+name]
	return append([]byte(nil), b...), ok
}

func (h *fakeHost) tempExists(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.temps[name]
}

func (h *fakeHost) tempCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, ok := range h.temps {
		if ok {
			n++
		}
	}
	return n
}

type bufReader struct {
	r io.Reader
	b []byte
}

func newBufReader(r io.Reader) *bufReader { return &bufReader{r: r} }

func (b *bufReader) Read(p []byte) (int, error) {
	if len(b.b) == 0 {
		tmp := make([]byte, 64*1024)
		n, err := b.r.Read(tmp)
		if n > 0 {
			b.b = tmp[:n]
		}
		if len(b.b) == 0 {
			return 0, err
		}
	}
	n := copy(p, b.b)
	b.b = b.b[n:]
	return n, nil
}

func makePayload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + 7)
	}
	return b
}

func payloadSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// --- tests ---

func TestFrameCodec(t *testing.T) {
	frame, err := EncodeFrame(FrameTypeRequest, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 0, 0, 3, 1, 1, 0, 0, 'a', 'b', 'c'}
	if !bytes.Equal(frame, want) {
		t.Fatalf("frame = %x, want %x", frame, want)
	}
	f, err := ReadFrame(bytes.NewReader(frame))
	if err != nil || f.Type != FrameTypeRequest || string(f.Payload) != "abc" {
		t.Fatalf("read frame: %+v %v", f, err)
	}
	// Rejections.
	if _, err := EncodeFrame(9, nil); CodeOf(err) != CodeInvalidRequest {
		t.Fatalf("bad type: %v", err)
	}
	if _, err := EncodeFrame(FrameTypeRequest, make([]byte, MaxControlJSON+1)); CodeOf(err) != CodeFrameTooLarge {
		t.Fatalf("control too large: %v", err)
	}
	if _, err := EncodeFrame(FrameTypeData, make([]byte, MaxDataBytes+1)); CodeOf(err) != CodeFrameTooLarge {
		t.Fatalf("data too large: %v", err)
	}
	mut := func(f func(h []byte)) []byte {
		h := append([]byte(nil), frame...)
		f(h)
		return h
	}
	cases := []struct {
		name string
		data []byte
		code string
	}{
		{"unsupported version", mut(func(h []byte) { h[4] = 2 }), CodeUnsupportedVersion},
		{"non-zero reserved", mut(func(h []byte) { h[7] = 1 }), CodeInvalidRequest},
		{"unknown frame type", mut(func(h []byte) { h[5] = 7 }), CodeInvalidRequest},
		{"response payload over 16384", []byte{0, 0, 0x40, 0x01, 1, 2, 0, 0}, CodeFrameTooLarge},
		{"data payload over 65536", []byte{0, 1, 0, 1, 1, 3, 0, 0}, CodeFrameTooLarge},
		{"truncated header", []byte{0, 0, 0}, CodeIOError},
		{"truncated payload", []byte{0, 0, 0, 5, 1, 2, 0, 0, 'a'}, CodeIOError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tc.data))
			if CodeOf(err) != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
	// The max sizes themselves are accepted.
	if _, err := EncodeFrame(FrameTypeResponse, make([]byte, MaxControlJSON)); err != nil {
		t.Fatalf("max control frame rejected: %v", err)
	}
	if _, err := EncodeFrame(FrameTypeData, make([]byte, MaxDataBytes)); err != nil {
		t.Fatalf("max data frame rejected: %v", err)
	}
}

func TestUploadOverLoopback(t *testing.T) {
	host := startFakeHost(t)
	client, _ := host.dialAs(t, "dev_phone_a")
	payload := makePayload(3*ChunkSize + 3392)
	mtime := int64(1767225600000000000) // > 2^53, must survive transfer control JSON
	var gotTID string
	var progress []uint64
	res, err := Upload(context.Background(), client, "Documents/Reports", "report.pdf", bytes.NewReader(payload), uint64(len(payload)), mtime,
		func(tid string) { gotTID = tid },
		func(committed, total uint64) {
			if total != uint64(len(payload)) {
				t.Fatalf("progress total = %d", total)
			}
			progress = append(progress, committed)
		})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if !validTransferID(gotTID) || res.TransferID != gotTID {
		t.Fatalf("transfer id = %q / %q", gotTID, res.TransferID)
	}
	if res.CommittedBytes != uint64(len(payload)) || res.SHA256 != payloadSHA(payload) {
		t.Fatalf("commit result = %+v", res)
	}
	if len(progress) != 4 || progress[3] != uint64(len(payload)) {
		t.Fatalf("progress = %v", progress)
	}
	dest, ok := host.destination("Documents/Reports", "report.pdf")
	if !ok || !bytes.Equal(dest, payload) {
		t.Fatalf("destination content mismatch (ok=%v len=%d)", ok, len(dest))
	}
	rec := host.record(gotTID)
	if rec == nil || rec.state != "committed" || !strings.HasPrefix(rec.tempName, ".ownmesh-part-") {
		t.Fatalf("host record = %+v", rec)
	}
	if host.tempExists(rec.tempName) || host.tempCount() != 0 {
		t.Fatalf("host temp not cleaned up")
	}
	host.mu.Lock()
	writes := append([]observedWrite(nil), host.writes...)
	beginReqs := append([][]byte(nil), host.beginReqs...)
	host.mu.Unlock()
	if len(writes) != 4 || writes[0].length != ChunkSize || writes[1].offset != ChunkSize || writes[3].length != 3392 {
		t.Fatalf("writes = %+v", writes)
	}
	// Wire request is canonical JSON and carries no principal or temp path fields.
	if len(beginReqs) != 1 {
		t.Fatalf("begin requests = %d", len(beginReqs))
	}
	wantBegin := `{"id":1,"op":"begin","params":{"chunk_size":65536,"dest_name":"report.pdf","dest_rel_dir":"Documents/Reports","size":200000,"source_mtime_ns":1767225600000000000}}`
	if string(beginReqs[0]) != wantBegin {
		t.Fatalf("begin wire payload:\n got %s\nwant %s", beginReqs[0], wantBegin)
	}
	for _, forbidden := range []string{"principal", "temp", ".ownmesh-part-", ".ownmesh-trash"} {
		if strings.Contains(string(beginReqs[0]), forbidden) {
			t.Fatalf("begin request leaked %q", forbidden)
		}
	}
	// Status of a committed transfer.
	st, err := client.Status(gotTID)
	if err != nil || st.State != "committed" || st.BytesCommitted != uint64(len(payload)) || st.Size != uint64(len(payload)) {
		t.Fatalf("status = %+v err=%v", st, err)
	}
	// Commit is single-use: replay is rejected by the host.
	if _, err := client.Commit(gotTID); CodeOf(err) != CodeReplayRejected || !err.(*Error).Remote {
		t.Fatalf("commit replay: %v", err)
	}
	// Abort after commit rejected.
	if _, err := client.Abort(gotTID); CodeOf(err) != CodeReplayRejected {
		t.Fatalf("abort after commit: %v", err)
	}
}

func TestUploadZeroBytesAndDestinationExists(t *testing.T) {
	host := startFakeHost(t)
	client, _ := host.dialAs(t, "dev_phone_a")
	res, err := Upload(context.Background(), client, "", "empty.bin", bytes.NewReader(nil), 0, 123, nil, nil)
	if err != nil {
		t.Fatalf("zero-byte upload: %v", err)
	}
	if res.CommittedBytes != 0 || res.SHA256 != payloadSHA(nil) {
		t.Fatalf("zero-byte commit = %+v", res)
	}
	dest, ok := host.destination("", "empty.bin")
	if !ok || len(dest) != 0 {
		t.Fatalf("empty destination missing")
	}
	// Second upload to the same destination is refused without touching it.
	_, err = Upload(context.Background(), client, "", "empty.bin", bytes.NewReader([]byte("overwrite")), 9, 123, nil, nil)
	if CodeOf(err) != CodeDestinationExists {
		t.Fatalf("destination exists: %v", err)
	}
	dest2, _ := host.destination("", "empty.bin")
	if len(dest2) != 0 {
		t.Fatalf("destination was modified")
	}
	if host.tempCount() != 0 {
		t.Fatalf("leaked host temps: %d", host.tempCount())
	}
}

func TestUploadResumeAfterDisconnect(t *testing.T) {
	host := startFakeHost(t)
	payload := makePayload(200000)
	mtime := int64(1700000000000000000)

	// First connection: begin + write two chunks manually, then drop the socket.
	c1, conn1 := host.dialAs(t, "dev_phone_a")
	begin, err := c1.Begin(BeginParams{DestRelDir: "Uploads", DestName: "big.bin", Size: uint64(len(payload)), SourceMtimeNS: mtime, ChunkSize: ChunkSize})
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if begin.ChunkSize != ChunkSize || begin.Limits.MaxDataBytes != MaxDataBytes || !begin.Limits.RenameNoreplace || !begin.Limits.TransferV1 || begin.Limits.MaxPathBytes != MaxPathBytes {
		t.Fatalf("begin result = %+v", begin)
	}
	w1, err := c1.Write(begin.TransferID, 0, payload[:ChunkSize])
	if err != nil || w1.BytesCommitted != ChunkSize {
		t.Fatalf("write1: %+v %v", w1, err)
	}
	part2 := payload[ChunkSize : ChunkSize+34464]
	w2, err := c1.Write(begin.TransferID, ChunkSize, part2)
	if err != nil || w2.BytesCommitted != ChunkSize+34464 {
		t.Fatalf("write2: %+v %v", w2, err)
	}
	rec := host.record(begin.TransferID)
	if rec == nil || rec.principal != "dev_phone_a" || len(rec.data) != ChunkSize+34464 {
		t.Fatalf("record after partial upload = %+v", rec)
	}
	if !host.tempExists(rec.tempName) {
		t.Fatal("temp not present before disconnect")
	}
	_ = conn1.Close()
	c1.Close()

	// Second connection, same principal: resume + commit.
	time.Sleep(10 * time.Millisecond)
	c2, _ := host.dialAs(t, "dev_phone_a")
	resumeView, err := c2.Resume(begin.TransferID, uint64(len(payload)), mtime)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumeView.BytesCommitted != ChunkSize+34464 || resumeView.PrefixSHA256 != payloadSHA(payload[:ChunkSize+34464]) {
		t.Fatalf("resume result = %+v", resumeView)
	}
	var lastCommitted uint64
	commit, err := ResumeUpload(context.Background(), c2, begin.TransferID, bytes.NewReader(payload), uint64(len(payload)), mtime, func(committed, total uint64) {
		lastCommitted = committed
	})
	if err != nil {
		t.Fatalf("ResumeUpload: %v", err)
	}
	if commit.CommittedBytes != uint64(len(payload)) || commit.SHA256 != payloadSHA(payload) || lastCommitted != uint64(len(payload)) {
		t.Fatalf("commit = %+v last=%d", commit, lastCommitted)
	}
	dest, ok := host.destination("Uploads", "big.bin")
	if !ok || !bytes.Equal(dest, payload) {
		t.Fatal("resumed destination content mismatch")
	}
	if host.tempCount() != 0 {
		t.Fatal("temp not cleaned after resumed commit")
	}
	// Verification of host write offsets: resumed writes continue at the committed offset.
	host.mu.Lock()
	ws := append([]observedWrite(nil), host.writes...)
	host.mu.Unlock()
	if len(ws) < 3 || ws[2].offset != ChunkSize+34464 {
		t.Fatalf("resumed write offsets wrong: %+v", ws)
	}
	// Prefix mismatch: wrong source bytes are never appended.
	c3, _ := host.dialAs(t, "dev_phone_a")
	// Start a new partial transfer to test mismatch.
	b3, err := c3.Begin(BeginParams{DestRelDir: "Uploads", DestName: "other.bin", Size: 100000, SourceMtimeNS: mtime, ChunkSize: ChunkSize})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.Write(b3.TransferID, 0, makePayload(70000)[:ChunkSize]); err != nil {
		t.Fatal(err)
	}
	wrong := makePayload(100000)
	for i := range wrong {
		wrong[i] ^= 0x5a
	}
	_, err = ResumeUpload(context.Background(), c3, b3.TransferID, bytes.NewReader(wrong), 100000, mtime, nil)
	if CodeOf(err) != CodePrefixMismatch {
		t.Fatalf("wrong-file resume = %v, want prefix_mismatch", err)
	}
	rec3 := host.record(b3.TransferID)
	if len(rec3.data) != ChunkSize {
		t.Fatalf("wrong resume appended data: %d", len(rec3.data))
	}
	// Correct source resumes from the verified offset (rehash prefix).
	if _, err := ResumeUpload(context.Background(), c3, b3.TransferID, bytes.NewReader(makePayload(100000)), 100000, mtime, nil); err != nil {
		t.Fatalf("valid resume after mismatch: %v", err)
	}
}

func TestCrossPrincipalAccessDenied(t *testing.T) {
	host := startFakeHost(t)
	alice, _ := host.dialAs(t, "dev_phone_a")
	begin, err := alice.Begin(BeginParams{DestRelDir: "Shared", DestName: "secret.txt", Size: 10, SourceMtimeNS: 5, ChunkSize: ChunkSize})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Write(begin.TransferID, 0, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	bob, _ := host.dialAs(t, "dev_tablet_b")
	for name, call := range map[string]func() error{
		"resume": func() error { _, e := bob.Resume(begin.TransferID, 10, 5); return e },
		"write":  func() error { _, e := bob.Write(begin.TransferID, 5, []byte("world")); return e },
		"commit": func() error { _, e := bob.Commit(begin.TransferID); return e },
		"abort":  func() error { _, e := bob.Abort(begin.TransferID); return e },
		"status": func() error { _, e := bob.Status(begin.TransferID); return e },
	} {
		err := call()
		if CodeOf(err) != CodeTransferNotFound {
			t.Errorf("foreign principal %s = %v, want transfer_not_found", name, err)
		}
		if te, ok := err.(*Error); !ok || !te.Remote {
			t.Errorf("foreign principal %s error not marked remote: %v", name, err)
		}
	}
	rec := host.record(begin.TransferID)
	if rec.principal != "dev_phone_a" || len(rec.data) != 5 || rec.state != "open" {
		t.Fatalf("foreign access modified record: %+v", rec)
	}
	// Bob can create his own transfer for the same destination name; dest doesn't exist yet.
	bobBegin, err := bob.Begin(BeginParams{DestRelDir: "Shared", DestName: "secret.txt", Size: 5, SourceMtimeNS: 5, ChunkSize: ChunkSize})
	if err != nil {
		t.Fatalf("bob begin: %v", err)
	}
	if bobBegin.TransferID == begin.TransferID {
		t.Fatal("transfer ids collided")
	}
	if _, err := bob.Write(bobBegin.TransferID, 0, []byte("bob!!")); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Commit(bobBegin.TransferID); err != nil {
		t.Fatalf("bob commit: %v", err)
	}
	// Alice's destination is now occupied: her commit fails cleanly and removes her temp.
	if _, err := alice.Write(begin.TransferID, 5, []byte("world")); err != nil {
		t.Fatal(err)
	}
	_, err = alice.Commit(begin.TransferID)
	if CodeOf(err) != CodeDestinationExists {
		t.Fatalf("alice commit after bob won: %v", err)
	}
	dest, _ := host.destination("Shared", "secret.txt")
	if string(dest) != "bob!!" {
		t.Fatalf("destination = %q", dest)
	}
	if host.tempCount() != 0 {
		t.Fatalf("failed commit left host temp")
	}
	aliceRec := host.record(begin.TransferID)
	if aliceRec.state != "aborted" {
		t.Fatalf("failed commit state = %q", aliceRec.state)
	}
	if _, err := alice.Status(begin.TransferID); err != nil {
		t.Fatalf("status after failed commit: %v", err)
	}
}

func TestOffsetSourceChangedAndAbortSemantics(t *testing.T) {
	host := startFakeHost(t)
	client, _ := host.dialAs(t, "dev_phone_a")
	begin, err := client.Begin(BeginParams{DestRelDir: "work", DestName: "f.bin", Size: 20, SourceMtimeNS: 777, ChunkSize: ChunkSize})
	if err != nil {
		t.Fatal(err)
	}
	// Offset mismatch is rejected by the host.
	if _, err := client.Write(begin.TransferID, 5, []byte("xxxx")); CodeOf(err) != CodeOffsetMismatch {
		t.Fatalf("offset mismatch: %v", err)
	}
	if rec := host.record(begin.TransferID); len(rec.data) != 0 {
		t.Fatalf("offset mismatch wrote data")
	}
	// Over-size write rejected.
	if _, err := client.Write(begin.TransferID, 0, bytes.Repeat([]byte("a"), 30)); CodeOf(err) != CodeSizeExceeded {
		t.Fatalf("size exceeded: %v", err)
	}
	// Resume with changed size/mtime rejected.
	if _, err := client.Resume(begin.TransferID, 21, 777); CodeOf(err) != CodeSourceChanged {
		t.Fatalf("source size change: %v", err)
	}
	if _, err := client.Resume(begin.TransferID, 20, 778); CodeOf(err) != CodeSourceChanged {
		t.Fatalf("source mtime change: %v", err)
	}
	// Write proper prefix and abort: temp removed, abort idempotent, commit replay rejected.
	if _, err := client.Write(begin.TransferID, 0, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	rec := host.record(begin.TransferID)
	if !host.tempExists(rec.tempName) {
		t.Fatal("temp missing before abort")
	}
	ab, err := client.Abort(begin.TransferID)
	if err != nil || ab.State != "aborted" {
		t.Fatalf("abort: %+v %v", ab, err)
	}
	if host.tempExists(rec.tempName) {
		t.Fatal("temp not removed by abort")
	}
	ab2, err := client.Abort(begin.TransferID)
	if err != nil || ab2.State != "aborted" {
		t.Fatalf("idempotent abort: %+v %v", ab2, err)
	}
	if _, err := client.Commit(begin.TransferID); CodeOf(err) != CodeReplayRejected {
		t.Fatalf("commit after abort: %v", err)
	}
	if _, err := client.Write(begin.TransferID, 5, []byte("world")); CodeOf(err) != CodeInvalidState {
		t.Fatalf("write after abort: %v", err)
	}
	st, err := client.Status(begin.TransferID)
	if err != nil || st.State != "aborted" || st.BytesCommitted != 5 || st.Size != 20 {
		t.Fatalf("status after abort: %+v %v", st, err)
	}
	// Source shorter than declared: Upload aborts the host transfer.
	_, err = Upload(context.Background(), client, "work", "short.bin", bytes.NewReader([]byte("abc")), 10, 1, func(tid string) {
		st2, serr := client.Status(tid)
		if serr != nil || st2.State != "open" {
			t.Fatalf("status during upload: %+v %v", st2, serr)
		}
	}, nil)
	if CodeOf(err) != CodeSourceChanged {
		t.Fatalf("short source: %v", err)
	}
	// Source longer than declared also aborts.
	_, err = Upload(context.Background(), client, "work", "long.bin", bytes.NewReader([]byte("abcdefghij")), 5, 1, nil, nil)
	if CodeOf(err) != CodeSourceChanged {
		t.Fatalf("long source: %v", err)
	}
	if host.tempCount() != 0 {
		t.Fatalf("leaked temps: %d", host.tempCount())
	}
}

func TestLocalClientValidation(t *testing.T) {
	host := startFakeHost(t)
	client, _ := host.dialAs(t, "dev_phone_a")
	badBegins := []struct {
		name string
		p    BeginParams
		code string
	}{
		{"chunk size", BeginParams{DestRelDir: "a", DestName: "f", Size: 1, ChunkSize: 1024}, CodeChunkSizeUnsupported},
		{"internal temp name", BeginParams{DestRelDir: "a", DestName: ".ownmesh-part-abc", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"internal trash name", BeginParams{DestRelDir: "a", DestName: ".ownmesh-trash", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"internal dir segment", BeginParams{DestRelDir: ".ownmesh-trash/x", DestName: "f", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"internal part dir segment", BeginParams{DestRelDir: "a/.ownmesh-part-1", DestName: "f", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"absolute dir", BeginParams{DestRelDir: "/etc", DestName: "passwd", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"dotdot dir", BeginParams{DestRelDir: "a/../b", DestName: "f", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"backslash", BeginParams{DestRelDir: "a\\b", DestName: "f", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"name with slash", BeginParams{DestRelDir: "a", DestName: "sub/f", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"nul in name", BeginParams{DestRelDir: "a", DestName: "f\x00", Size: 1, ChunkSize: ChunkSize}, CodePathInvalid},
		{"size over 2^53", BeginParams{DestRelDir: "a", DestName: "f", Size: 9007199254740992, ChunkSize: ChunkSize}, CodeInvalidParams},
		{"negative mtime", BeginParams{DestRelDir: "a", DestName: "f", Size: 1, SourceMtimeNS: -1, ChunkSize: ChunkSize}, CodeInvalidParams},
	}
	for _, tc := range badBegins {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.Begin(tc.p); CodeOf(err) != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
	if _, err := client.Write("validtransferid1234", 0, nil); CodeOf(err) != CodeInvalidParams {
		t.Fatalf("empty write: %v", err)
	}
	if _, err := client.Write("validtransferid1234", 0, make([]byte, MaxDataBytes+1)); CodeOf(err) != CodeInvalidParams {
		t.Fatalf("oversized write: %v", err)
	}
	if _, err := client.Resume("../etc", 1, 1); CodeOf(err) != CodeInvalidParams {
		t.Fatalf("bad transfer id: %v", err)
	}
	if _, err := client.Commit("short"); CodeOf(err) != CodeInvalidParams {
		t.Fatalf("short transfer id: %v", err)
	}
	if _, err := client.Status("validtransferid1234"); CodeOf(err) != CodeTransferNotFound {
		t.Fatalf("unknown transfer status: %v", err)
	}
	client.Close()
	if _, err := client.Status("validtransferid1234"); CodeOf(err) != CodeTransferClosed {
		t.Fatalf("closed client: %v", err)
	}
	// None of the locally rejected requests reached the host.
	host.mu.Lock()
	n := len(host.requestIDs)
	host.mu.Unlock()
	if n != 1 { // only the unknown-transfer status call
		t.Fatalf("host received %d requests, want 1", n)
	}
}

func TestCorruptHostDigestDetected(t *testing.T) {
	host := startFakeHost(t)
	host.corruptDigest = true
	client, _ := host.dialAs(t, "dev_phone_a")
	payload := makePayload(1000)
	_, err := Upload(context.Background(), client, "d", "f", bytes.NewReader(payload), uint64(len(payload)), 1, nil, nil)
	if CodeOf(err) != CodeDigestMismatch {
		t.Fatalf("corrupt host digest: %v", err)
	}
}

func TestContextCancellationLeavesTransferResumable(t *testing.T) {
	host := startFakeHost(t)
	client, _ := host.dialAs(t, "dev_phone_a")
	payload := makePayload(200000)
	ctx, cancel := context.WithCancel(context.Background())
	var tid string
	_, err := Upload(ctx, client, "c", "cancel.bin", bytes.NewReader(payload), uint64(len(payload)), 9, func(id string) {
		tid = id
		cancel()
	}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if tid == "" {
		t.Fatal("no transfer id captured")
	}
	// The transfer remains open (no abort) and can be resumed.
	st, err := client.Status(tid)
	if err != nil || st.State != "open" {
		t.Fatalf("status after cancel = %+v %v", st, err)
	}
	if _, err := ResumeUpload(context.Background(), client, tid, bytes.NewReader(payload), uint64(len(payload)), 9, nil); err != nil {
		t.Fatalf("resume after cancel: %v", err)
	}
}

func TestRequestIDsStrictlyIncrease(t *testing.T) {
	host := startFakeHost(t)
	client, _ := host.dialAs(t, "dev_phone_a")
	for i := 0; i < 5; i++ {
		if _, err := client.Begin(BeginParams{DestRelDir: "d", DestName: fmt.Sprintf("f%d", i), Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize}); err != nil {
			t.Fatalf("begin %d: %v", i, err)
		}
	}
	host.mu.Lock()
	ids := append([]int64(nil), host.requestIDs...)
	host.mu.Unlock()
	if len(ids) != 5 {
		t.Fatalf("ids = %v", ids)
	}
	for i, id := range ids {
		if id != int64(i+1) {
			t.Fatalf("request id %d = %d, want %d", i, id, i+1)
		}
	}
}

// --- crafted response tests ---

type memDuplex struct {
	in  bytes.Buffer
	out bytes.Buffer
}

func (m *memDuplex) Read(p []byte) (int, error)  { return m.in.Read(p) }
func (m *memDuplex) Write(p []byte) (int, error) { return m.out.Write(p) }

func encodeResponseObj(t *testing.T, obj map[string]any) []byte {
	t.Helper()
	payload, err := trust.EncodeCanonicalInt64(obj)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := EncodeFrame(FrameTypeResponse, payload)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestClientRejectsMalformedResponses(t *testing.T) {
	beginParams := BeginParams{DestRelDir: "d", DestName: "f", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize}
	validResult := map[string]any{
		"transfer_id": "0123456789abcdef0123456789abcdef", "chunk_size": int64(ChunkSize),
		"limits": map[string]any{"max_data_bytes": int64(MaxDataBytes), "max_path_bytes": int64(MaxPathBytes), "rename_noreplace": true, "transfer_v1": true},
	}
	cases := []struct {
		name string
		raw  []byte
		code string
	}{
		{"remote error", encodeResponseObj(t, map[string]any{"id": int64(1), "ok": false, "error": map[string]any{"code": "destination_exists", "message": "destination already exists"}}), CodeDestinationExists},
		{"wrong response id", encodeResponseObj(t, map[string]any{"id": int64(2), "ok": true, "result": validResult}), CodeFrameSequence},
		{"unknown top-level field", encodeResponseObj(t, map[string]any{"id": int64(1), "ok": true, "result": validResult, "extra": true}), CodeInvalidResponse},
		{"missing result", encodeResponseObj(t, map[string]any{"id": int64(1), "ok": true}), CodeInvalidResponse},
		{"ok with error", encodeResponseObj(t, map[string]any{"id": int64(1), "ok": true, "result": validResult, "error": map[string]any{"code": "x", "message": "y"}}), CodeInvalidResponse},
		{"error missing code", encodeResponseObj(t, map[string]any{"id": int64(1), "ok": false, "error": map[string]any{"message": "y"}}), CodeInvalidResponse},
		{"unknown result field", encodeResponseObj(t, map[string]any{"id": int64(1), "ok": true, "result": map[string]any{"transfer_id": "0123456789abcdef0123456789abcdef", "chunk_size": int64(ChunkSize), "limits": validResult["limits"], "temp_path": "/tmp/x"}}), CodeInvalidResponse},
		{"non-canonical float in response", mustEncodeFrame(t, FrameTypeResponse, []byte(`{"id":1.5,"ok":true,"result":{}}`)), CodeInvalidResponse},
		{"invalid JSON", mustEncodeFrame(t, FrameTypeResponse, []byte(`{not json`)), CodeInvalidResponse},
		{"unexpected data frame", mustEncodeFrame(t, FrameTypeData, []byte("abc")), CodeUnexpectedFrame},
		{"unsupported version", []byte{0, 0, 0, 2, 2, 2, 0, 0, '{', '}'}, CodeUnsupportedVersion},
		{"non-zero reserved", []byte{0, 0, 0, 2, 1, 2, 0, 1, '{', '}'}, CodeInvalidRequest},
		{"oversized declared response payload", []byte{0, 1, 0, 1, 1, 2, 0, 0}, CodeFrameTooLarge},
		{"truncated response payload", []byte{0, 0, 0, 50, 1, 2, 0, 0, '{', '}'}, CodeIOError},
		{"empty stream", nil, CodeIOError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &memDuplex{}
			d.in.Write(tc.raw)
			c := NewClient(d)
			_, err := c.Begin(beginParams)
			if CodeOf(err) != tc.code {
				t.Fatalf("err = %v, want code %s", err, tc.code)
			}
			if tc.code == CodeDestinationExists {
				te, ok := err.(*Error)
				if !ok || !te.Remote || te.Message != "destination already exists" {
					t.Fatalf("remote error not preserved: %v", err)
				}
			}
		})
	}
}

func mustEncodeFrame(t *testing.T, typ byte, payload []byte) []byte {
	t.Helper()
	f, err := EncodeFrame(typ, payload)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestClientRejectsBadBeginResults(t *testing.T) {
	limits := func(over map[string]any) map[string]any {
		m := map[string]any{"max_data_bytes": int64(MaxDataBytes), "max_path_bytes": int64(MaxPathBytes), "rename_noreplace": true, "transfer_v1": true}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name   string
		result map[string]any
		code   string
	}{
		{"transfer_v1 false", map[string]any{"transfer_id": "0123456789abcdef0123456789abcdef", "chunk_size": int64(ChunkSize), "limits": limits(map[string]any{"transfer_v1": false})}, CodeTransferUnsupported},
		{"bad chunk size", map[string]any{"transfer_id": "0123456789abcdef0123456789abcdef", "chunk_size": int64(1024), "limits": limits(nil)}, CodeChunkSizeUnsupported},
		{"invalid transfer id", map[string]any{"transfer_id": "../etc/passwd", "chunk_size": int64(ChunkSize), "limits": limits(nil)}, CodeInvalidResponse},
		{"transfer id with slash", map[string]any{"transfer_id": "0123456789abcdef/0123456789abcdef", "chunk_size": int64(ChunkSize), "limits": limits(nil)}, CodeInvalidResponse},
		{"bad max_data_bytes", map[string]any{"transfer_id": "0123456789abcdef0123456789abcdef", "chunk_size": int64(ChunkSize), "limits": limits(map[string]any{"max_data_bytes": int64(1 << 20)})}, CodeInvalidResponse},
		{"missing limits field", map[string]any{"transfer_id": "0123456789abcdef0123456789abcdef", "chunk_size": int64(ChunkSize), "limits": map[string]any{"max_data_bytes": int64(MaxDataBytes), "max_path_bytes": int64(MaxPathBytes), "rename_noreplace": true}}, CodeInvalidResponse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &memDuplex{}
			d.in.Write(encodeResponseObj(t, map[string]any{"id": int64(1), "ok": true, "result": tc.result}))
			c := NewClient(d)
			_, err := c.Begin(BeginParams{DestRelDir: "d", DestName: "f", Size: 1, SourceMtimeNS: 1, ChunkSize: ChunkSize})
			if CodeOf(err) != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestWriteResponseOffsetValidation(t *testing.T) {
	d := &memDuplex{}
	// write response with bytes_committed != offset+length → local offset_mismatch.
	resp := encodeResponseObj(t, map[string]any{"id": int64(1), "ok": true, "result": map[string]any{"transfer_id": "0123456789abcdef0123456789abcdef", "bytes_committed": int64(3)}})
	d.in.Write(resp)
	c := NewClient(d)
	_, err := c.Write("0123456789abcdef0123456789abcdef", 0, []byte("hello"))
	if CodeOf(err) != CodeOffsetMismatch {
		t.Fatalf("write response mismatch: %v", err)
	}
	// Request frame was a request followed by exactly one data frame.
	frames := bytes.NewReader(d.out.Bytes())
	f1, err := ReadFrame(frames)
	if err != nil || f1.Type != FrameTypeRequest {
		t.Fatalf("first client frame: %+v %v", f1, err)
	}
	f2, err := ReadFrame(frames)
	if err != nil || f2.Type != FrameTypeData || string(f2.Payload) != "hello" {
		t.Fatalf("second client frame: %+v %v", f2, err)
	}
	if frames.Len() != 0 {
		t.Fatalf("unexpected extra client bytes")
	}
	if !strings.Contains(string(f1.Payload), `"length":5`) || !strings.Contains(string(f1.Payload), `"offset":0`) {
		t.Fatalf("write request payload: %s", f1.Payload)
	}
}
