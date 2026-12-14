// SPDX-License-Identifier: GPL-3.0-or-later

package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
)

// ProgressFunc receives committed byte counts (host-observed).
type ProgressFunc func(committed, total uint64)

// HashPrefixAt computes the SHA-256 hex digest of the first n bytes of src.
func HashPrefixAt(src io.ReaderAt, n uint64) (string, error) {
	h := sha256.New()
	if n > 0 {
		copied, err := io.CopyN(h, io.NewSectionReader(src, 0, int64(n)), int64(n))
		if err != nil || uint64(copied) != n {
			return "", fail(CodeSourceChanged, "source is shorter than the requested prefix")
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func abortBestEffort(client *Client, transferID string) {
	_, _ = client.Abort(transferID)
}

func readOneByteAt(r io.ReaderAt, off int64) (bool, error) {
	var b [1]byte
	n, err := r.ReadAt(b[:], off)
	if n > 0 {
		return true, nil
	}
	if err == io.EOF {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

// Upload streams src (exactly size bytes) to the host using
// ownmesh-transfer.begin/write/commit. The host owns the transfer_id and temp
// name; onBegin receives the opaque transfer_id for the resume journal. The
// commit result's SHA-256 is compared against the locally computed digest.
// Errors after begin leave the host transfer open for resume unless the source
// itself changed (then the transfer is aborted). Context cancellation returns
// ctx.Err() and leaves the transfer resumable.
func Upload(ctx context.Context, client *Client, destDir, destName string, src io.Reader, size uint64, mtimeNS int64, onBegin func(transferID string), onProgress ProgressFunc) (*CommitResult, error) {
	begin, err := client.Begin(BeginParams{
		DestRelDir: destDir, DestName: destName, Size: size, SourceMtimeNS: mtimeNS, ChunkSize: ChunkSize,
	})
	if err != nil {
		return nil, err
	}
	tid := begin.TransferID
	if onBegin != nil {
		onBegin(tid)
	}
	h := sha256.New()
	buf := make([]byte, ChunkSize)
	offset := uint64(0)
	for offset < size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		want := ChunkSize
		if remaining := size - offset; remaining < uint64(want) {
			want = int(remaining)
		}
		if _, err := io.ReadFull(src, buf[:want]); err != nil {
			abortBestEffort(client, tid)
			return nil, fail(CodeSourceChanged, "source ended before the declared size")
		}
		wr, err := client.Write(tid, offset, buf[:want])
		if err != nil {
			return nil, err
		}
		if wr.BytesCommitted != offset+uint64(want) {
			return nil, fail(CodeOffsetMismatch, "unexpected committed length")
		}
		_, _ = h.Write(buf[:want])
		offset += uint64(want)
		if onProgress != nil {
			onProgress(offset, size)
		}
		// Yield for cancellation between chunks.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	// The source must not contain bytes beyond the declared size.
	var extra [1]byte
	if n, rerr := io.ReadFull(src, extra[:]); n > 0 || rerr == nil {
		abortBestEffort(client, tid)
		return nil, fail(CodeSourceChanged, "source is longer than the declared size")
	} else if rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
		abortBestEffort(client, tid)
		return nil, fail(CodeSourceChanged, "source read failed")
	}
	commit, err := client.Commit(tid)
	if err != nil {
		return nil, err
	}
	if commit.CommittedBytes != size {
		return nil, fail(CodeInvalidResponse, "host committed length does not equal source size")
	}
	local := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(local), []byte(commit.SHA256)) != 1 {
		return nil, fail(CodeDigestMismatch, "host SHA-256 readback does not match local digest")
	}
	return commit, nil
}

// ResumeUpload continues an interrupted upload: it calls resume with the same
// source metadata, verifies the host-returned committed length and prefix
// SHA-256 against the local source prefix (rehashing local bytes), streams the
// remaining bytes, and commits with full SHA-256 verification. A prefix
// mismatch returns prefix_mismatch and the caller must restart from zero.
func ResumeUpload(ctx context.Context, client *Client, transferID string, src io.ReaderAt, size uint64, mtimeNS int64, onProgress ProgressFunc) (*CommitResult, error) {
	res, err := client.Resume(transferID, size, mtimeNS)
	if err != nil {
		return nil, err
	}
	offset := res.BytesCommitted
	if offset > size {
		return nil, fail(CodeInvalidResponse, "host committed length exceeds source size")
	}
	localPrefix, err := HashPrefixAt(src, offset)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(localPrefix), []byte(res.PrefixSHA256)) != 1 {
		return nil, fail(CodePrefixMismatch, "local source prefix does not match host prefix digest")
	}
	// Hash the verified prefix and continue with the remaining bytes.
	h := sha256.New()
	if offset > 0 {
		copied, cerr := io.CopyN(h, io.NewSectionReader(src, 0, int64(offset)), int64(offset))
		if cerr != nil || uint64(copied) != offset {
			return nil, fail(CodeSourceChanged, "source changed while rehashing prefix")
		}
	}
	buf := make([]byte, ChunkSize)
	for offset < size {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		want := ChunkSize
		if remaining := size - offset; remaining < uint64(want) {
			want = int(remaining)
		}
		n, rerr := src.ReadAt(buf[:want], int64(offset))
		if rerr != nil && n < want {
			return nil, fail(CodeSourceChanged, "source is shorter than the declared size")
		}
		if n != want {
			return nil, fail(CodeSourceChanged, "short read from source")
		}
		wr, werr := client.Write(transferID, offset, buf[:want])
		if werr != nil {
			return nil, werr
		}
		if wr.BytesCommitted != offset+uint64(want) {
			return nil, fail(CodeOffsetMismatch, "unexpected committed length")
		}
		_, _ = h.Write(buf[:want])
		offset += uint64(want)
		if onProgress != nil {
			onProgress(offset, size)
		}
	}
	extra, err := readOneByteAt(src, int64(size))
	if err != nil {
		return nil, fail(CodeSourceChanged, "source read failed")
	}
	if extra {
		return nil, fail(CodeSourceChanged, "source is longer than the declared size")
	}
	commit, err := client.Commit(transferID)
	if err != nil {
		return nil, err
	}
	if commit.CommittedBytes != size {
		return nil, fail(CodeInvalidResponse, "host committed length does not equal source size")
	}
	local := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(local), []byte(commit.SHA256)) != 1 {
		return nil, fail(CodeDigestMismatch, "host SHA-256 readback does not match local digest")
	}
	return commit, nil
}
