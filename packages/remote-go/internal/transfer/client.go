// SPDX-License-Identifier: GPL-3.0-or-later

package transfer

import (
	"bufio"
	"io"
	"strings"
	"sync"

	"ownmesh/remote-go/internal/files"
	"ownmesh/remote-go/internal/trust"
)

// Limits returned by begin.
type Limits struct {
	MaxDataBytes    int
	MaxPathBytes    int
	RenameNoreplace bool
	TransferV1      bool
}

// BeginParams are the client inputs to ownmesh-transfer.begin. There is no
// principal or temp-path parameter: the host derives the principal from the
// authenticated SSH channel and allocates the opaque transfer_id and temp name.
type BeginParams struct {
	DestRelDir    string
	DestName      string
	Size          uint64
	SourceMtimeNS int64
	ChunkSize     int
}

// BeginResult is the validated begin response.
type BeginResult struct {
	TransferID string
	ChunkSize  int
	Limits     Limits
}

// ResumeResult is the validated resume response.
type ResumeResult struct {
	TransferID     string
	BytesCommitted uint64
	ChunkSize      int
	PrefixSHA256   string
}

// WriteResult is the validated write response.
type WriteResult struct {
	TransferID     string
	BytesCommitted uint64
}

// CommitResult is the validated commit response (host SHA-256 readback).
type CommitResult struct {
	TransferID     string
	CommittedBytes uint64
	SHA256         string
}

// AbortResult is the validated abort response.
type AbortResult struct {
	TransferID string
	State      string
}

// StatusResult is the validated status response.
type StatusResult struct {
	TransferID     string
	State          string
	BytesCommitted uint64
	Size           uint64
}

// DownloadBeginParams are the client inputs to ownmesh-transfer.download_begin.
type DownloadBeginParams struct {
	Path            string
	ChunkSize       int
	RootHash        *string
	ExpectedSize    *uint64
	ExpectedMtimeNS *int64
	ComputeSHA256   bool
	ExpectedSHA256  *string
}

// DownloadBeginResult is the validated download_begin response.
type DownloadBeginResult struct {
	TransferID      string
	Size            uint64
	ChunkSize       int
	MtimeNS         int64
	RootHash        string
	OffsetSupported bool
	SHA256          string
}

// DownloadReadResult is the validated download_read response plus its paired
// data frame payload (empty on 0-byte EOF).
type DownloadReadResult struct {
	TransferID string
	Offset     uint64
	NextOffset uint64
	Length     uint64
	EOF        bool
	SHA256     string
	Data       []byte
}

// DownloadCloseResult is the validated download_close response.
type DownloadCloseResult struct {
	TransferID string
	State      string
}

// Client is a synchronous ownmesh-transfer v1 RPC client over one
// `ownmesh-transfer` SSH subsystem channel. One request is outstanding at a
// time; ids start at 1 and strictly increase by 1 per request.
type Client struct {
	rw     io.ReadWriter
	br     *bufio.Reader
	mu     sync.Mutex
	nextID uint64
	closed bool
}

// NewClient wraps the subsystem stream.
func NewClient(rw io.ReadWriter) *Client {
	return &Client{rw: rw, br: bufio.NewReaderSize(rw, 128*1024), nextID: 1}
}

// Close marks the client closed; subsequent calls fail with client_closed.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return fail(CodeIOError, "write failed")
		}
		if n <= 0 {
			return fail(CodeIOError, "short write")
		}
		b = b[n:]
	}
	return nil
}

func mapVal(v any, code string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fail(code, "expected JSON object")
	}
	return m, nil
}

func strVal(v any, code string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fail(code, "expected JSON string")
	}
	return s, nil
}

func intVal(v any, code string) (int64, error) {
	n, ok := v.(int64)
	if !ok {
		return 0, fail(code, "expected JSON integer")
	}
	return n, nil
}

func uintVal(v any, code string) (uint64, error) {
	n, ok := v.(int64)
	if !ok || n < 0 {
		return 0, fail(code, "expected non-negative JSON integer")
	}
	return uint64(n), nil
}

func boolVal(v any, code string) (bool, error) {
	b, ok := v.(bool)
	if !ok {
		return false, fail(code, "expected JSON boolean")
	}
	return b, nil
}

func requireOnly(m map[string]any, code string, allowed ...string) error {
	set := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		set[a] = struct{}{}
	}
	for k := range m {
		if _, ok := set[k]; !ok {
			return fail(code, "unknown field "+k)
		}
	}
	return nil
}

func requireFields(m map[string]any, code string, required ...string) error {
	for _, f := range required {
		if _, ok := m[f]; !ok {
			return fail(code, "missing field "+f)
		}
	}
	return nil
}

// call performs one framed request/response exchange. reqData must be non-nil
// only for write (which is followed by exactly one data frame).
func (c *Client) call(op string, params map[string]any, reqData []byte) (map[string]any, error) {
	res, _, err := c.roundTrip(op, params, reqData, false)
	return res, err
}

// callWithDataResponse sends one request frame, reads FrameTypeResponse first,
// returns immediately on error without reading a data frame, and on success
// reads exactly one FrameTypeData frame (including for 0-byte EOF).
func (c *Client) callWithDataResponse(op string, params map[string]any) (map[string]any, []byte, error) {
	return c.roundTrip(op, params, nil, true)
}

func (c *Client) roundTrip(op string, params map[string]any, reqData []byte, expectRespData bool) (map[string]any, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, fail(CodeTransferClosed, "client is closed")
	}
	if c.nextID == 0 {
		c.nextID = 1
	}
	id := c.nextID
	c.nextID++
	req := map[string]any{"id": id, "op": op, "params": params}
	payload, err := trust.EncodeCanonicalInt64(req)
	if err != nil {
		return nil, nil, fail(CodeInvalidParams, "request is not encodable: "+err.Error())
	}
	frame, err := EncodeFrame(FrameTypeRequest, payload)
	if err != nil {
		return nil, nil, err
	}
	if err := writeAll(c.rw, frame); err != nil {
		return nil, nil, err
	}
	if reqData != nil {
		df, derr := EncodeFrame(FrameTypeData, reqData)
		if derr != nil {
			return nil, nil, derr
		}
		if err := writeAll(c.rw, df); err != nil {
			return nil, nil, err
		}
	}
	resp, rerr := ReadFrame(c.br)
	if rerr != nil {
		return nil, nil, rerr
	}
	if resp.Type != FrameTypeResponse {
		return nil, nil, fail(CodeUnexpectedFrame, "expected a response control frame")
	}
	val, perr := trust.ParseJSONInt64(resp.Payload)
	if perr != nil {
		return nil, nil, fail(CodeInvalidResponse, "response is not valid canonical JSON")
	}
	obj, merr := mapVal(val, CodeInvalidResponse)
	if merr != nil {
		return nil, nil, merr
	}
	if err := requireOnly(obj, CodeInvalidResponse, "id", "ok", "result", "error"); err != nil {
		return nil, nil, err
	}
	if err := requireFields(obj, CodeInvalidResponse, "id", "ok"); err != nil {
		return nil, nil, err
	}
	respID, ierr := intVal(obj["id"], CodeInvalidResponse)
	if ierr != nil {
		return nil, nil, ierr
	}
	if respID != int64(id) {
		return nil, nil, fail(CodeFrameSequence, "response id does not match request id")
	}
	ok, berr := boolVal(obj["ok"], CodeInvalidResponse)
	if berr != nil {
		return nil, nil, berr
	}
	if !ok {
		if err := requireOnly(obj, CodeInvalidResponse, "id", "ok", "error"); err != nil {
			return nil, nil, err
		}
		eo, eerr := mapVal(obj["error"], CodeInvalidResponse)
		if eerr != nil {
			return nil, nil, eerr
		}
		if err := requireOnly(eo, CodeInvalidResponse, "code", "message"); err != nil {
			return nil, nil, err
		}
		if err := requireFields(eo, CodeInvalidResponse, "code", "message"); err != nil {
			return nil, nil, err
		}
		code, cerr := strVal(eo["code"], CodeInvalidResponse)
		if cerr != nil || code == "" {
			return nil, nil, fail(CodeInvalidResponse, "invalid error code")
		}
		msg, _ := strVal(eo["message"], CodeInvalidResponse)
		return nil, nil, remoteErr(code, msg)
	}
	if err := requireOnly(obj, CodeInvalidResponse, "id", "ok", "result"); err != nil {
		return nil, nil, err
	}
	res, rerr2 := mapVal(obj["result"], CodeInvalidResponse)
	if rerr2 != nil {
		return nil, nil, rerr2
	}
	if !expectRespData {
		return res, nil, nil
	}
	df, derr := ReadFrame(c.br)
	if derr != nil {
		return nil, nil, derr
	}
	if df.Type != FrameTypeData {
		return nil, nil, fail(CodeUnexpectedFrame, "expected a data frame after successful response")
	}
	return res, df.Payload, nil
}

func validateDestPath(dir, name string) error {
	if name == "" || name == "." || name == ".." || len(name) > MaxPathSegmentBytes {
		return fail(CodePathInvalid, "invalid destination file name")
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return fail(CodePathInvalid, "destination file name must be a single relative segment")
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return fail(CodePathInvalid, "control character in destination name")
		}
	}
	if isInternalName(name) {
		return fail(CodePathInvalid, "host-internal temp/trash names must never be supplied by clients")
	}
	if dir == "" {
		return nil
	}
	if len(dir) > MaxPathBytes || strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, "\\\x00") {
		return fail(CodePathInvalid, "invalid destination directory")
	}
	total := len(dir) + 1 + len(name)
	if total > MaxPathBytes {
		return fail(CodePathInvalid, "destination path exceeds 2048 bytes")
	}
	for _, seg := range strings.Split(dir, "/") {
		if seg == "" || seg == "." || seg == ".." || len(seg) > MaxPathSegmentBytes {
			return fail(CodePathInvalid, "invalid destination directory segment")
		}
		for i := 0; i < len(seg); i++ {
			if seg[i] < 0x20 || seg[i] == 0x7f {
				return fail(CodePathInvalid, "control character in destination directory")
			}
		}
		if isInternalName(seg) {
			return fail(CodePathInvalid, "host-internal temp/trash names must never be supplied by clients")
		}
	}
	return nil
}

func isInternalName(name string) bool {
	return strings.HasPrefix(name, ".ownmesh-part-") || strings.HasPrefix(name, ".ownmesh-trash")
}

// Begin starts an upload: the host allocates the opaque transfer_id and the
// temp file. Clients never send a temp path or principal.
func (c *Client) Begin(p BeginParams) (*BeginResult, error) {
	if p.ChunkSize == 0 {
		p.ChunkSize = ChunkSize
	}
	if p.ChunkSize != ChunkSize {
		return nil, fail(CodeChunkSizeUnsupported, "chunk_size must be 65536")
	}
	if p.Size > uint64(trust.MaxSafeInteger) {
		return nil, fail(CodeInvalidParams, "size exceeds 2^53-1")
	}
	if p.SourceMtimeNS < 0 {
		return nil, fail(CodeInvalidParams, "source_mtime_ns must be non-negative")
	}
	if err := validateDestPath(p.DestRelDir, p.DestName); err != nil {
		return nil, err
	}
	params := map[string]any{
		"dest_rel_dir":    p.DestRelDir,
		"dest_name":       p.DestName,
		"size":            p.Size,
		"source_mtime_ns": p.SourceMtimeNS,
		"chunk_size":      int64(p.ChunkSize),
	}
	res, err := c.call("begin", params, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "chunk_size", "limits"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "chunk_size", "limits"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || !validTransferID(tid) {
		return nil, fail(CodeInvalidResponse, "host returned an invalid transfer_id")
	}
	cs, err := intVal(res["chunk_size"], CodeInvalidResponse)
	if err != nil || cs != ChunkSize {
		return nil, fail(CodeChunkSizeUnsupported, "host chunk_size is not 65536")
	}
	lo, err := mapVal(res["limits"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(lo, CodeInvalidResponse, "max_data_bytes", "max_path_bytes", "rename_noreplace", "transfer_v1"); err != nil {
		return nil, err
	}
	if err := requireFields(lo, CodeInvalidResponse, "max_data_bytes", "max_path_bytes", "rename_noreplace", "transfer_v1"); err != nil {
		return nil, err
	}
	mdb, err := intVal(lo["max_data_bytes"], CodeInvalidResponse)
	if err != nil || mdb != MaxDataBytes {
		return nil, fail(CodeInvalidResponse, "invalid limits.max_data_bytes")
	}
	mpb, err := intVal(lo["max_path_bytes"], CodeInvalidResponse)
	if err != nil || mpb <= 0 || mpb > MaxPathBytes {
		return nil, fail(CodeInvalidResponse, "invalid limits.max_path_bytes")
	}
	rn, err := boolVal(lo["rename_noreplace"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	tv1, err := boolVal(lo["transfer_v1"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	if !tv1 {
		return nil, fail(CodeTransferUnsupported, "host does not advertise transfer_v1")
	}
	return &BeginResult{
		TransferID: tid, ChunkSize: int(cs),
		Limits: Limits{MaxDataBytes: int(mdb), MaxPathBytes: int(mpb), RenameNoreplace: rn, TransferV1: tv1},
	}, nil
}

// Resume asks the host for the committed prefix of an upload. It is accepted
// only from the same authenticated principal/device binding by the host.
func (c *Client) Resume(transferID string, sourceSize uint64, sourceMtimeNS int64) (*ResumeResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	if sourceSize > uint64(trust.MaxSafeInteger) || sourceMtimeNS < 0 {
		return nil, fail(CodeInvalidParams, "invalid source metadata")
	}
	params := map[string]any{"transfer_id": transferID, "source_size": sourceSize, "source_mtime_ns": sourceMtimeNS}
	res, err := c.call("resume", params, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "bytes_committed", "chunk_size", "prefix_sha256"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "bytes_committed", "chunk_size", "prefix_sha256"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "resume transfer_id mismatch")
	}
	committed, err := uintVal(res["bytes_committed"], CodeInvalidResponse)
	if err != nil || committed > sourceSize {
		return nil, fail(CodeInvalidResponse, "resume bytes_committed out of range")
	}
	cs, err := intVal(res["chunk_size"], CodeInvalidResponse)
	if err != nil || cs != ChunkSize {
		return nil, fail(CodeChunkSizeUnsupported, "host chunk_size is not 65536")
	}
	prefix, err := strVal(res["prefix_sha256"], CodeInvalidResponse)
	if err != nil || !validSHA256Hex(prefix) {
		return nil, fail(CodeInvalidResponse, "invalid prefix_sha256")
	}
	return &ResumeResult{TransferID: tid, BytesCommitted: committed, ChunkSize: int(cs), PrefixSHA256: prefix}, nil
}

// Write sends one data chunk (1..65536 bytes) at offset, followed by exactly
// one data frame. The host requires offset == its committed length and returns
// the new committed length.
func (c *Client) Write(transferID string, offset uint64, data []byte) (*WriteResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	if len(data) < 1 || len(data) > MaxDataBytes {
		return nil, fail(CodeInvalidParams, "write data length must be 1..65536")
	}
	if offset > uint64(trust.MaxSafeInteger) {
		return nil, fail(CodeInvalidParams, "offset out of range")
	}
	params := map[string]any{"transfer_id": transferID, "offset": offset, "length": int64(len(data))}
	res, err := c.call("write", params, data)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "bytes_committed"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "bytes_committed"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "write transfer_id mismatch")
	}
	committed, err := uintVal(res["bytes_committed"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	if committed != offset+uint64(len(data)) {
		return nil, fail(CodeOffsetMismatch, "host bytes_committed does not match offset+length")
	}
	return &WriteResult{TransferID: tid, BytesCommitted: committed}, nil
}

// Commit asks the host to verify SHA-256 readback, fsync, and atomically
// no-replace rename the temp to the destination. Commit is single-use.
func (c *Client) Commit(transferID string) (*CommitResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	res, err := c.call("commit", map[string]any{"transfer_id": transferID}, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "committed_bytes", "sha256"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "committed_bytes", "sha256"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "commit transfer_id mismatch")
	}
	cb, err := uintVal(res["committed_bytes"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	sum, err := strVal(res["sha256"], CodeInvalidResponse)
	if err != nil || !validSHA256Hex(sum) {
		return nil, fail(CodeInvalidResponse, "invalid commit sha256")
	}
	return &CommitResult{TransferID: tid, CommittedBytes: cb, SHA256: sum}, nil
}

// Abort removes the host temp and closes the record.
func (c *Client) Abort(transferID string) (*AbortResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	res, err := c.call("abort", map[string]any{"transfer_id": transferID}, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "state"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "state"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "abort transfer_id mismatch")
	}
	state, err := strVal(res["state"], CodeInvalidResponse)
	if err != nil || state != "aborted" {
		return nil, fail(CodeInvalidResponse, "invalid abort state")
	}
	return &AbortResult{TransferID: tid, State: state}, nil
}

// Status returns host-observed progress and record state.
func (c *Client) Status(transferID string) (*StatusResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	res, err := c.call("status", map[string]any{"transfer_id": transferID}, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "state", "bytes_committed", "size"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "state", "bytes_committed", "size"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "status transfer_id mismatch")
	}
	state, err := strVal(res["state"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	switch state {
	case "open", "committed", "aborted", "expired":
	default:
		return nil, fail(CodeInvalidResponse, "unknown transfer state")
	}
	committed, err := uintVal(res["bytes_committed"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	size, err := uintVal(res["size"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	return &StatusResult{TransferID: tid, State: state, BytesCommitted: committed, Size: size}, nil
}

// DownloadBegin opens a confined read-only download session on the host.
func (c *Client) DownloadBegin(p DownloadBeginParams) (*DownloadBeginResult, error) {
	if err := files.ValidateRelativePath(p.Path); err != nil {
		return nil, fail(CodePathInvalid, err.Error())
	}
	if p.ChunkSize == 0 {
		p.ChunkSize = ChunkSize
	}
	if p.ChunkSize != ChunkSize {
		return nil, fail(CodeChunkSizeUnsupported, "chunk_size must be 65536")
	}
	params := map[string]any{
		"path":       p.Path,
		"chunk_size": int64(p.ChunkSize),
	}
	if p.RootHash != nil {
		if *p.RootHash == "" {
			return nil, fail(CodeInvalidParams, "root_hash must be non-empty when provided")
		}
		params["root_hash"] = *p.RootHash
	}
	if p.ExpectedSize != nil {
		if *p.ExpectedSize > uint64(trust.MaxSafeInteger) {
			return nil, fail(CodeInvalidParams, "expected_size exceeds 2^53-1")
		}
		params["expected_size"] = *p.ExpectedSize
	}
	if p.ExpectedMtimeNS != nil {
		if *p.ExpectedMtimeNS < 0 {
			return nil, fail(CodeInvalidParams, "expected_mtime_ns must be non-negative")
		}
		params["expected_mtime_ns"] = *p.ExpectedMtimeNS
	}
	if p.ComputeSHA256 {
		params["compute_sha256"] = true
	}
	if p.ExpectedSHA256 != nil {
		if !validSHA256Hex(*p.ExpectedSHA256) {
			return nil, fail(CodeInvalidParams, "expected_sha256 must be 64 lowercase hex characters")
		}
		params["expected_sha256"] = *p.ExpectedSHA256
	}
	res, err := c.call("download_begin", params, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "size", "chunk_size", "mtime_ns", "root_hash", "offset_supported", "sha256"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "size", "chunk_size", "mtime_ns", "root_hash", "offset_supported"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || !validTransferID(tid) {
		return nil, fail(CodeInvalidResponse, "host returned an invalid transfer_id")
	}
	size, err := uintVal(res["size"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	cs, err := intVal(res["chunk_size"], CodeInvalidResponse)
	if err != nil || cs != ChunkSize {
		return nil, fail(CodeChunkSizeUnsupported, "host chunk_size is not 65536")
	}
	mtimeNS, err := intVal(res["mtime_ns"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	rootHash, err := strVal(res["root_hash"], CodeInvalidResponse)
	if err != nil || rootHash == "" {
		return nil, fail(CodeInvalidResponse, "invalid root_hash")
	}
	offsetSupported, err := boolVal(res["offset_supported"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	var sum string
	if rawSum, ok := res["sha256"]; ok {
		s, serr := strVal(rawSum, CodeInvalidResponse)
		if serr != nil || !validSHA256Hex(s) {
			return nil, fail(CodeInvalidResponse, "invalid sha256")
		}
		sum = s
	}
	if p.ExpectedSHA256 != nil && sum != *p.ExpectedSHA256 {
		return nil, fail(CodeDigestMismatch, "host sha256 does not match expected_sha256")
	}
	return &DownloadBeginResult{
		TransferID:      tid,
		Size:            size,
		ChunkSize:       int(cs),
		MtimeNS:         mtimeNS,
		RootHash:        rootHash,
		OffsetSupported: offsetSupported,
		SHA256:          sum,
	}, nil
}

// DownloadRead reads one bounded chunk at offset and receives the paired
// FrameTypeData payload (including a 0-byte frame on EOF).
func (c *Client) DownloadRead(transferID string, offset uint64, length int) (*DownloadReadResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	if offset > uint64(trust.MaxSafeInteger) {
		return nil, fail(CodeInvalidParams, "offset out of range")
	}
	if length < 1 || length > MaxDataBytes {
		return nil, fail(CodeInvalidParams, "download length must be 1..65536")
	}
	params := map[string]any{
		"transfer_id": transferID,
		"offset":      offset,
		"length":      int64(length),
	}
	res, data, err := c.callWithDataResponse("download_read", params)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "offset", "next_offset", "length", "eof", "sha256"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "offset", "next_offset", "length", "eof"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "download_read transfer_id mismatch")
	}
	respOffset, err := uintVal(res["offset"], CodeInvalidResponse)
	if err != nil || respOffset != offset {
		return nil, fail(CodeOffsetMismatch, "download_read offset mismatch")
	}
	respLen, err := uintVal(res["length"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	if respLen != uint64(len(data)) || respLen > uint64(length) {
		return nil, fail(CodeInvalidResponse, "download_read length does not match data frame")
	}
	nextOffset, err := uintVal(res["next_offset"], CodeInvalidResponse)
	if err != nil || nextOffset != offset+respLen {
		return nil, fail(CodeOffsetMismatch, "download_read next_offset mismatch")
	}
	eof, err := boolVal(res["eof"], CodeInvalidResponse)
	if err != nil {
		return nil, err
	}
	var sum string
	if rawSum, ok := res["sha256"]; ok {
		s, serr := strVal(rawSum, CodeInvalidResponse)
		if serr != nil || !validSHA256Hex(s) {
			return nil, fail(CodeInvalidResponse, "invalid download_read sha256")
		}
		sum = s
	}
	return &DownloadReadResult{
		TransferID: tid,
		Offset:     respOffset,
		NextOffset: nextOffset,
		Length:     respLen,
		EOF:        eof,
		SHA256:     sum,
		Data:       data,
	}, nil
}

// DownloadClose closes an active download session on the host (idempotent).
func (c *Client) DownloadClose(transferID string) (*DownloadCloseResult, error) {
	if !validTransferID(transferID) {
		return nil, fail(CodeInvalidParams, "invalid transfer_id")
	}
	res, err := c.call("download_close", map[string]any{"transfer_id": transferID}, nil)
	if err != nil {
		return nil, err
	}
	if err := requireOnly(res, CodeInvalidResponse, "transfer_id", "state"); err != nil {
		return nil, err
	}
	if err := requireFields(res, CodeInvalidResponse, "transfer_id", "state"); err != nil {
		return nil, err
	}
	tid, err := strVal(res["transfer_id"], CodeInvalidResponse)
	if err != nil || tid != transferID {
		return nil, fail(CodeInvalidResponse, "download_close transfer_id mismatch")
	}
	state, err := strVal(res["state"], CodeInvalidResponse)
	if err != nil || state != "closed" {
		return nil, fail(CodeInvalidResponse, "invalid download_close state")
	}
	return &DownloadCloseResult{TransferID: tid, State: state}, nil
}
