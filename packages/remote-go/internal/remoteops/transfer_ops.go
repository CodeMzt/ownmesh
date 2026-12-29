//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sync"

	"ownmesh/remote-go/internal/files"
	"ownmesh/remote-go/internal/transfer"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/trust"
)

type transferState struct {
	binding   subsystemConnParams
	conn      io.ReadWriteCloser
	client    *transfer.Client
	done      chan struct{}
	closeOnce sync.Once
}

func (ts *transferState) close() {
	ts.closeOnce.Do(func() {
		close(ts.done)
		// Client.Close waits for the current RPC's mutex. Interrupt its
		// network I/O first, including a write awaiting SSH window credit.
		_ = ts.conn.Close()
		ts.client.Close()
	})
}

// Engine calls are serialized per session. Keep one immutable binding per
// connection so a dropped stream's watcher cannot close its replacement.
func (o *ops) getOrDialTransfer(ctx context.Context, sess *transport.Session, cp subsystemConnParams) (*transferState, *transfer.Client, *transport.Error) {
	if sessClosed(sess) {
		return nil, nil, &transport.Error{Code: transport.CodeHandleStale, Message: "transfer session closed"}
	}
	o.mu.Lock()
	ts := o.transfers[sess]
	o.mu.Unlock()
	if ts != nil {
		select {
		case <-ts.done: // A failed RPC dropped the connection. Never replay it.
		default:
			if (cp.TargetID != "" && cp.TargetID != ts.binding.TargetID) ||
				(cp.Host != "" && cp.Host != ts.binding.Host) ||
				(cp.SSHHostFingerprint != "" && cp.SSHHostFingerprint != ts.binding.SSHHostFingerprint) {
				return nil, nil, &transport.Error{Code: transfer.CodeUnauthorizedBinding, Message: "transfer session is bound to a different host"}
			}
			return ts, ts.client, nil
		}
	}

	if cp.TargetID == "" {
		return nil, nil, invalidParam("target_id is required")
	}
	conn, derr := o.dialSubsystem(ctx, sess, cp, subsystemTransfer)
	if derr != nil {
		return nil, nil, derr
	}
	if sessClosed(sess) {
		_ = conn.Close()
		return nil, nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
	}
	ts = &transferState{binding: cp, conn: conn, client: transfer.NewClient(conn), done: make(chan struct{})}
	o.mu.Lock()
	o.transfers[sess] = ts
	o.mu.Unlock()
	o.installSessionCloseHook(sess)
	// Close and Destroy signal Done before taking the engine call lock.
	// The normal close hook runs too late to interrupt an in-flight RPC.
	go func() {
		select {
		case <-sess.Done():
			ts.close()
		case <-ts.done:
		}
	}()
	return ts, ts.client, nil
}

func maybeDropTransfer(ts *transferState, err error) {
	if err == nil {
		return
	}
	switch transfer.CodeOf(err) {
	case transfer.CodeIOError, transfer.CodeUnexpectedFrame, transfer.CodeFrameSequence, transfer.CodeTransferClosed:
		ts.close()
	}
}

func transferWriteAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return &transport.Error{Code: transfer.CodeIOError, Message: "failed writing to borrowed file descriptor"}
		}
		if n <= 0 {
			return &transport.Error{Code: transfer.CodeIOError, Message: "short write to borrowed file descriptor"}
		}
		data = data[n:]
	}
	return nil
}

func (o *ops) transferUploadBegin(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	var (
		cp                              subsystemConnParams
		destDir, destName               string
		hasDestName, hasSize, hasMtime  bool
		size                            uint64
		mtimeNS                         int64
		chunkSize                       int64 = transfer.ChunkSize
	)
	for k, raw := range call.Params {
		handled, perr := parseSubsystemConnKey(&cp, k, raw)
		if perr != nil {
			return nil, perr
		}
		if handled {
			continue
		}
		switch k {
		case "dest_rel_dir":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("dest_rel_dir must be a string")
			}
			destDir = s
		case "dest_name":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("dest_name must be a string")
			}
			destName, hasDestName = s, true
		case "size":
			n, ok := raw.(int64)
			if !ok || n < 0 || n > trust.MaxSafeInteger {
				return nil, invalidParam("size must be an integer in 0..2^53-1")
			}
			size, hasSize = uint64(n), true
		case "source_mtime_ns":
			n, ok := raw.(int64)
			if !ok || n < 0 {
				return nil, invalidParam("source_mtime_ns must be a non-negative integer")
			}
			mtimeNS, hasMtime = n, true
		case "chunk_size":
			n, ok := raw.(int64)
			if !ok || n != transfer.ChunkSize {
				return nil, invalidParam("chunk_size must be 65536")
			}
			chunkSize = n
		default:
			return nil, invalidParam("unknown transfer.upload.begin parameter")
		}
	}
	if !hasDestName || !hasSize || !hasMtime {
		return nil, invalidParam("transfer.upload.begin requires dest_name, size and source_mtime_ns")
	}
	if err := files.ValidateRootDirectory(destDir); err != nil {
		return nil, toTransportError(err)
	}
	if err := files.ValidateDestinationName(destName); err != nil {
		return nil, toTransportError(err)
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.Begin(transfer.BeginParams{
		DestRelDir:    destDir,
		DestName:      destName,
		Size:          size,
		SourceMtimeNS: mtimeNS,
		ChunkSize:     int(chunkSize),
	})
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	return map[string]any{
		"transfer_id": res.TransferID,
		"chunk_size":  int64(res.ChunkSize),
		"limits": map[string]any{
			"max_data_bytes":   int64(res.Limits.MaxDataBytes),
			"max_path_bytes":   int64(res.Limits.MaxPathBytes),
			"rename_noreplace": res.Limits.RenameNoreplace,
			"transfer_v1":      res.Limits.TransferV1,
		},
	}, nil
}

func (o *ops) transferUploadResume(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	var (
		cp                         subsystemConnParams
		tid                        string
		hasTID, hasSize, hasMtime  bool
		size                       uint64
		mtimeNS                    int64
	)
	for k, raw := range call.Params {
		handled, perr := parseSubsystemConnKey(&cp, k, raw)
		if perr != nil {
			return nil, perr
		}
		if handled {
			continue
		}
		switch k {
		case "transfer_id":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("transfer_id must be a string")
			}
			tid, hasTID = s, true
		case "source_size":
			n, ok := raw.(int64)
			if !ok || n < 0 || n > trust.MaxSafeInteger {
				return nil, invalidParam("source_size must be an integer in 0..2^53-1")
			}
			size, hasSize = uint64(n), true
		case "source_mtime_ns":
			n, ok := raw.(int64)
			if !ok || n < 0 {
				return nil, invalidParam("source_mtime_ns must be a non-negative integer")
			}
			mtimeNS, hasMtime = n, true
		default:
			return nil, invalidParam("unknown transfer.upload.resume parameter")
		}
	}
	if !hasTID || !hasSize || !hasMtime {
		return nil, invalidParam("transfer.upload.resume requires transfer_id, source_size and source_mtime_ns")
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.Resume(tid, size, mtimeNS)
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	return map[string]any{
		"transfer_id":     res.TransferID,
		"bytes_committed": res.BytesCommitted,
		"chunk_size":      int64(res.ChunkSize),
		"prefix_sha256":   res.PrefixSHA256,
	}, nil
}

func (o *ops) transferUploadWrite(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	var (
		cp                         subsystemConnParams
		tid                        string
		hasTID, hasOffset, hasLen  bool
		offset                     uint64
		length                     int
	)
	for k, raw := range call.Params {
		handled, perr := parseSubsystemConnKey(&cp, k, raw)
		if perr != nil {
			return nil, perr
		}
		if handled {
			continue
		}
		switch k {
		case "transfer_id":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("transfer_id must be a string")
			}
			tid, hasTID = s, true
		case "offset":
			n, ok := raw.(int64)
			if !ok || n < 0 || n > trust.MaxSafeInteger {
				return nil, invalidParam("offset must be an integer in 0..2^53-1")
			}
			offset, hasOffset = uint64(n), true
		case "length":
			n, ok := raw.(int64)
			if !ok || n < 1 || n > transfer.MaxDataBytes {
				return nil, invalidParam("length must be an integer in 1..65536")
			}
			length, hasLen = int(n), true
		default:
			return nil, invalidParam("unknown transfer.upload.write parameter")
		}
	}
	if !hasTID || !hasOffset {
		return nil, invalidParam("transfer.upload.write requires transfer_id and offset")
	}
	if !call.HasFD || call.FD == nil {
		return nil, invalidParam("transfer.upload.write requires a borrowed regular file descriptor")
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	if hasLen {
		buf := make([]byte, length)
		if _, err := io.ReadFull(call.FD, buf); err != nil {
			return nil, &transport.Error{Code: transport.CodeFDReadFailed, Message: "failed reading chunk from borrowed file descriptor"}
		}
		res, err := client.Write(tid, offset, buf)
		if err != nil {
			maybeDropTransfer(ts, err)
			return nil, toTransportError(err)
		}
		return map[string]any{
			"transfer_id":     res.TransferID,
			"bytes_committed": res.BytesCommitted,
		}, nil
	}
	// Streaming mode: read sequential chunks until EOF from the borrowed FD.
	buf := make([]byte, transfer.ChunkSize)
	h := sha256.New()
	cur := offset
	var written uint64
	lastCommitted := offset
	for {
		n, rerr := call.FD.Read(buf)
		if n > 0 {
			res, werr := client.Write(tid, cur, buf[:n])
			if werr != nil {
				maybeDropTransfer(ts, werr)
				return nil, toTransportError(werr)
			}
			if offset == 0 {
				_, _ = h.Write(buf[:n])
			}
			cur += uint64(n)
			written += uint64(n)
			lastCommitted = res.BytesCommitted
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, &transport.Error{Code: transport.CodeFDReadFailed, Message: "failed reading borrowed file descriptor"}
		}
	}
	out := map[string]any{
		"transfer_id":     tid,
		"bytes_committed": lastCommitted,
		"bytes_written":   written,
	}
	if offset == 0 {
		out["sha256"] = hex.EncodeToString(h.Sum(nil))
	}
	return out, nil
}

func parseTransferIDOnly(opName string, params map[string]any) (subsystemConnParams, string, *transport.Error) {
	var (
		cp     subsystemConnParams
		tid    string
		hasTID bool
	)
	for k, raw := range params {
		handled, perr := parseSubsystemConnKey(&cp, k, raw)
		if perr != nil {
			return cp, "", perr
		}
		if handled {
			continue
		}
		switch k {
		case "transfer_id":
			s, ok := raw.(string)
			if !ok {
				return cp, "", invalidParam("transfer_id must be a string")
			}
			tid, hasTID = s, true
		default:
			return cp, "", invalidParam("unknown " + opName + " parameter")
		}
	}
	if !hasTID {
		return cp, "", invalidParam(opName + " requires transfer_id")
	}
	return cp, tid, nil
}

func (o *ops) transferUploadCommit(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	cp, tid, perr := parseTransferIDOnly("transfer.upload.commit", call.Params)
	if perr != nil {
		return nil, perr
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.Commit(tid)
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	return map[string]any{
		"transfer_id":     res.TransferID,
		"committed_bytes": res.CommittedBytes,
		"sha256":          res.SHA256,
	}, nil
}

func (o *ops) transferUploadAbort(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	cp, tid, perr := parseTransferIDOnly("transfer.upload.abort", call.Params)
	if perr != nil {
		return nil, perr
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.Abort(tid)
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	return map[string]any{
		"transfer_id": res.TransferID,
		"state":       res.State,
	}, nil
}

func (o *ops) transferUploadStatus(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	cp, tid, perr := parseTransferIDOnly("transfer.upload.status", call.Params)
	if perr != nil {
		return nil, perr
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.Status(tid)
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	return map[string]any{
		"transfer_id":     res.TransferID,
		"state":           res.State,
		"bytes_committed": res.BytesCommitted,
		"size":            res.Size,
	}, nil
}

func (o *ops) transferDownloadBegin(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	var (
		cp              subsystemConnParams
		path            string
		hasPath         bool
		chunkSize       int64 = transfer.ChunkSize
		rootHash        *string
		expectedSize    *uint64
		expectedMtimeNS *int64
		computeSHA256   bool
		expectedSHA256  *string
	)
	for k, raw := range call.Params {
		handled, perr := parseSubsystemConnKey(&cp, k, raw)
		if perr != nil {
			return nil, perr
		}
		if handled {
			continue
		}
		switch k {
		case "path":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("path must be a string")
			}
			path, hasPath = s, true
		case "chunk_size":
			n, ok := raw.(int64)
			if !ok || n != transfer.ChunkSize {
				return nil, invalidParam("chunk_size must be 65536")
			}
			chunkSize = n
		case "root_hash":
			s, ok := raw.(string)
			if !ok || s == "" {
				return nil, invalidParam("root_hash must be a non-empty string")
			}
			v := s
			rootHash = &v
		case "expected_size":
			n, ok := raw.(int64)
			if !ok || n < 0 || n > trust.MaxSafeInteger {
				return nil, invalidParam("expected_size must be an integer in 0..2^53-1")
			}
			v := uint64(n)
			expectedSize = &v
		case "expected_mtime_ns":
			n, ok := raw.(int64)
			if !ok || n < 0 {
				return nil, invalidParam("expected_mtime_ns must be a non-negative integer")
			}
			v := n
			expectedMtimeNS = &v
		case "compute_sha256":
			b, ok := raw.(bool)
			if !ok {
				return nil, invalidParam("compute_sha256 must be a boolean")
			}
			computeSHA256 = b
		case "expected_sha256":
			s, ok := raw.(string)
			if !ok || s == "" {
				return nil, invalidParam("expected_sha256 must be a non-empty string")
			}
			v := s
			expectedSHA256 = &v
		default:
			return nil, invalidParam("unknown transfer.download.begin parameter")
		}
	}
	if !hasPath {
		return nil, invalidParam("transfer.download.begin requires path")
	}
	if err := files.ValidateRelativePath(path); err != nil {
		return nil, toTransportError(err)
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.DownloadBegin(transfer.DownloadBeginParams{
		Path:            path,
		ChunkSize:       int(chunkSize),
		RootHash:        rootHash,
		ExpectedSize:    expectedSize,
		ExpectedMtimeNS: expectedMtimeNS,
		ComputeSHA256:   computeSHA256,
		ExpectedSHA256:  expectedSHA256,
	})
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	out := map[string]any{
		"transfer_id":      res.TransferID,
		"size":             res.Size,
		"chunk_size":       int64(res.ChunkSize),
		"mtime_ns":         res.MtimeNS,
		"root_hash":        res.RootHash,
		"offset_supported": res.OffsetSupported,
	}
	if res.SHA256 != "" {
		out["sha256"] = res.SHA256
	}
	return out, nil
}

func (o *ops) transferDownloadRead(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	var (
		cp                         subsystemConnParams
		tid                        string
		hasTID, hasOffset, hasLen  bool
		offset                     uint64
		length                     int
	)
	for k, raw := range call.Params {
		handled, perr := parseSubsystemConnKey(&cp, k, raw)
		if perr != nil {
			return nil, perr
		}
		if handled {
			continue
		}
		switch k {
		case "transfer_id":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("transfer_id must be a string")
			}
			tid, hasTID = s, true
		case "offset":
			n, ok := raw.(int64)
			if !ok || n < 0 || n > trust.MaxSafeInteger {
				return nil, invalidParam("offset must be an integer in 0..2^53-1")
			}
			offset, hasOffset = uint64(n), true
		case "length":
			n, ok := raw.(int64)
			if !ok || n < 1 || n > transfer.MaxDataBytes {
				return nil, invalidParam("length must be an integer in 1..65536")
			}
			length, hasLen = int(n), true
		default:
			return nil, invalidParam("unknown transfer.download.read parameter")
		}
	}
	if !hasTID || !hasOffset {
		return nil, invalidParam("transfer.download.read requires transfer_id and offset")
	}
	if !call.HasFD || call.FD == nil {
		return nil, invalidParam("transfer.download.read requires a borrowed regular file descriptor")
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	if hasLen {
		res, err := client.DownloadRead(tid, offset, length)
		if err != nil {
			maybeDropTransfer(ts, err)
			return nil, toTransportError(err)
		}
		if len(res.Data) > 0 {
			if werr := transferWriteAll(call.FD, res.Data); werr != nil {
				return nil, werr
			}
		}
		out := map[string]any{
			"transfer_id": res.TransferID,
			"offset":      res.Offset,
			"next_offset": res.NextOffset,
			"length":      res.Length,
			"eof":         res.EOF,
		}
		if res.SHA256 != "" {
			out["sha256"] = res.SHA256
		}
		return out, nil
	}
	// Streaming mode: read chunks until EOF into the borrowed FD.
	cur := offset
	var written uint64
	var last *transfer.DownloadReadResult
	for {
		res, err := client.DownloadRead(tid, cur, transfer.ChunkSize)
		if err != nil {
			maybeDropTransfer(ts, err)
			return nil, toTransportError(err)
		}
		last = res
		if len(res.Data) > 0 {
			if werr := transferWriteAll(call.FD, res.Data); werr != nil {
				return nil, werr
			}
			written += uint64(len(res.Data))
		}
		cur = res.NextOffset
		if res.EOF {
			break
		}
		if res.Length == 0 {
			return nil, &transport.Error{Code: transfer.CodeInvalidResponse, Message: "download_read returned empty non-EOF chunk"}
		}
	}
	out := map[string]any{
		"transfer_id":   tid,
		"offset":        offset,
		"next_offset":   cur,
		"length":        written,
		"bytes_written": written,
		"eof":           true,
	}
	if last != nil && last.SHA256 != "" {
		out["sha256"] = last.SHA256
	}
	return out, nil
}

func (o *ops) transferDownloadClose(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	cp, tid, perr := parseTransferIDOnly("transfer.download.close", call.Params)
	if perr != nil {
		return nil, perr
	}
	ts, client, derr := o.getOrDialTransfer(ctx, call.Session, cp)
	if derr != nil {
		return nil, derr
	}
	res, err := client.DownloadClose(tid)
	if err != nil {
		maybeDropTransfer(ts, err)
		return nil, toTransportError(err)
	}
	return map[string]any{
		"transfer_id": res.TransferID,
		"state":       res.State,
	}, nil
}

func extraErrorCode(err error) *transport.Error {
	if c := transfer.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "transfer operation failed"}
	}
	if c := files.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "file operation failed"}
	}
	return nil
}
