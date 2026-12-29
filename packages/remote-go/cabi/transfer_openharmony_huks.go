// SPDX-License-Identifier: GPL-3.0-or-later

//go:build openharmony && ownmesh_huks && cgo

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"ownmesh/remote-go/pkg/remote"
)

const transferChunk = 64 << 10

type fileTransferResult struct {
	ID             string `json:"transfer_id"`
	Size           *int64 `json:"size"`
	BytesCommitted int64  `json:"bytes_committed"`
	CommittedBytes *int64 `json:"committed_bytes"`
	NextOffset     int64  `json:"next_offset"`
	EOF            bool   `json:"eof"`
	SHA256         string `json:"sha256"`
	State          string `json:"state"`
}

func decodeFileTransfer(raw []byte) (fileTransferResult, string) {
	var reply struct {
		OK     bool                `json:"ok"`
		Code   string              `json:"code"`
		Result *fileTransferResult `json:"result"`
	}
	if json.Unmarshal(raw, &reply) == nil {
		if reply.OK && reply.Result != nil {
			return *reply.Result, ""
		}
		if !reply.OK && reply.Code != "" {
			return fileTransferResult{}, reply.Code
		}
	}
	return fileTransferResult{}, "invalid_response"
}

// runFileTransfer drives the existing transfer.* operations in one session.
// Engine.Call borrows a duplicate for each chunk, sharing this file's offset.
// ReadAt hashes each local chunk without moving that offset or loading the
// complete file into memory. The final checkpoint fences cancellation from
// commit so that an already published upload is never reported as cancelled.
func runFileTransfer(eng *remote.Engine, file *os.File, request []byte, upload bool, checkpoint func(bool) bool) (payload, code string) {
	request = bytes.TrimSpace(request)
	if len(request) < 2 || len(request) > remote.MaxRequestJSON || request[0] != '{' || !json.Valid(request) {
		return "", "invalid_request"
	}
	if !checkpoint(false) {
		return "", "cancelled"
	}
	before, err := file.Stat()
	if err != nil {
		return "", "fd_unavailable"
	}
	if !before.Mode().IsRegular() {
		return "", "fd_not_regular"
	}
	if !upload && before.Size() != 0 {
		return "", "destination_exists"
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", "fd_unavailable"
	}

	handle, opened := eng.Open([]byte(`{"v":1,"op":"open","params":{"kind":"files"}}`), nil)
	if handle != 0 {
		defer eng.Close(handle)
	}
	if _, c := decodeFileTransfer(opened); c != "" {
		return "", c
	}
	if handle == 0 {
		return "", "invalid_response"
	}

	direction, chunkOp := "download", "read"
	size := before.Size()
	params := string(request)
	if upload {
		direction, chunkOp = "upload", "write"
		// Leave the original fields intact for the engine's strict parser,
		// including its duplicate-key and unknown-field checks.
		params = fmt.Sprintf(`%s,"size":%d,"source_mtime_ns":%d}`,
			request[:len(request)-1], size, before.ModTime().UnixNano())
	}
	call := func(op, params string, fd *int) (fileTransferResult, string) {
		req := `{"v":1,"op":"transfer.` + direction + "." + op + `","params":` + params + "}"
		return decodeFileTransfer(eng.Call(handle, []byte(req), fd))
	}

	begin, c := call("begin", params, nil)
	if c != "" {
		return "", c
	}
	if begin.ID == "" {
		return "", "invalid_response"
	}
	idParams := fmt.Sprintf(`{"transfer_id":%q}`, begin.ID)
	done := false
	defer func() {
		if !done {
			if upload {
				_, _ = call("abort", idParams, nil)
			} else {
				_, _ = call("close", idParams, nil)
			}
		}
		if !upload && !done {
			if err := file.Truncate(0); err != nil {
				payload, code = "", "fd_cleanup_failed"
			}
		}
	}()

	if !upload {
		if begin.Size == nil || *begin.Size < 0 || *begin.Size > 1<<53-1 {
			return "", "invalid_response"
		}
		size = *begin.Size
	}
	fd := int(file.Fd())
	hash := sha256.New()
	buf := make([]byte, transferChunk)
	var last fileTransferResult
	// An empty download still needs its EOF frame and digest.
	for offset := int64(0); offset < size || (!upload && size == 0); {
		if !checkpoint(false) {
			return "", "cancelled"
		}
		n := min(int64(transferChunk), size-offset)
		chunk := fmt.Sprintf(`{"transfer_id":%q,"offset":%d,"length":%d}`, begin.ID, offset, max(n, 1))
		last, c = call(chunkOp, chunk, &fd)
		if c != "" {
			return "", c
		}
		next := offset + n
		if last.ID != begin.ID || (upload && last.BytesCommitted != next) ||
			(!upload && (last.NextOffset != next || last.EOF != (next == size))) {
			return "", "offset_mismatch"
		}
		if n > 0 {
			if _, err := file.ReadAt(buf[:n], offset); err != nil {
				return "", "fd_read_failed"
			}
			_, _ = hash.Write(buf[:n])
		}
		offset = next
		if offset == size {
			break
		}
	}
	after, err := file.Stat()
	if err != nil || after.Size() != size || (upload && !before.ModTime().Equal(after.ModTime())) {
		return "", "source_changed"
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if !upload {
		if last.SHA256 != digest {
			return "", "digest_mismatch"
		}
		if err := file.Sync(); err != nil {
			return "", "fd_write_failed"
		}
	}
	if !checkpoint(true) {
		return "", "cancelled"
	}
	if upload {
		final, c := call("commit", idParams, nil)
		if c != "" {
			return "", c
		}
		done = true
		if final.ID != begin.ID || final.CommittedBytes == nil || *final.CommittedBytes != size {
			return "", "invalid_response"
		}
		if final.SHA256 != digest {
			return "", "digest_mismatch"
		}
	} else {
		final, c := call("close", idParams, nil)
		if c != "" {
			return "", c
		}
		if final.ID != begin.ID || final.State != "closed" {
			return "", "invalid_response"
		}
		done = true
	}
	return fmt.Sprintf(`{"transfer_id":%q,"size":%d,"sha256":%q}`, begin.ID, size, digest), ""
}
