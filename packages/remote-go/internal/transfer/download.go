// SPDX-License-Identifier: GPL-3.0-or-later

package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"

	"ownmesh/remote-go/internal/files"
)

// DownloadOptions configures the streaming Download helper.
// When Dst is nil, Download allocates (or reuses on ResumeOffset > 0) a
// validated client-local temp file under LocalDir using internal/files helpers.
type DownloadOptions struct {
	RemotePath      string
	RootHash        *string
	ExpectedSize    *uint64
	ExpectedMtimeNS *int64
	ExpectedSHA256  *string
	ComputeSHA256   bool
	LocalDir        string
	LocalTempName   string
	JournalStore    *files.JournalStore
	Journal         *files.Journal
	FlushEvery      uint64
	Now             func() int64
	ResumeOffset    uint64
	PrefixSHA256    string
	Dst             io.WriteSeeker
	OnBegin         func(begin *DownloadBeginResult, localTempName string)
	OnProgress      ProgressFunc
}

// DownloadResult describes a verified completed download.
type DownloadResult struct {
	TransferID    string
	LocalTempName string
	LocalTempPath string
	Size          uint64
	MtimeNS       int64
	RootHash      string
	BytesWritten  uint64
	SHA256        string
}

// Download streams a file from the host via ownmesh-transfer download_begin /
// download_read / download_close, updating the optional JournalProgress and
// verifying the full-file SHA-256 digest. Context cancellation leaves the
// client-local temp file and flushed journal intact for resume; fatal integrity
// errors remove a temp file created by this call via files.CleanupLocalTemp.
func Download(ctx context.Context, client *Client, opts DownloadOptions) (*DownloadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := files.ValidateRelativePath(opts.RemotePath); err != nil {
		return nil, fail(CodePathInvalid, err.Error())
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().Unix() }
	}
	if opts.PrefixSHA256 != "" && !validSHA256Hex(opts.PrefixSHA256) {
		return nil, fail(CodeInvalidParams, "prefix_sha256 must be 64 lowercase hex characters")
	}

	var localTempName string
	var localTempPath string
	if opts.Dst == nil {
		if opts.LocalDir == "" {
			return nil, fail(CodeInvalidParams, "LocalDir is required when Dst is nil")
		}
		if opts.LocalTempName == "" {
			if opts.ResumeOffset > 0 {
				return nil, fail(CodeInvalidParams, "LocalTempName is required when resuming into LocalDir")
			}
			n, err := files.NewLocalTempName()
			if err != nil {
				return nil, fail(CodeInvalidParams, err.Error())
			}
			localTempName = n
		} else {
			if err := files.ValidateLocalTempName(opts.LocalTempName); err != nil {
				return nil, fail(CodePathInvalid, err.Error())
			}
			localTempName = opts.LocalTempName
		}
		cleanDir := filepath.Clean(opts.LocalDir)
		localTempPath = filepath.Join(cleanDir, localTempName)
		if filepath.Dir(localTempPath) != cleanDir {
			return nil, fail(CodePathInvalid, "local temp path escapes LocalDir")
		}
	}

	begin, err := client.DownloadBegin(DownloadBeginParams{
		Path:            opts.RemotePath,
		ChunkSize:       ChunkSize,
		RootHash:        opts.RootHash,
		ExpectedSize:    opts.ExpectedSize,
		ExpectedMtimeNS: opts.ExpectedMtimeNS,
		ComputeSHA256:   opts.ComputeSHA256,
		ExpectedSHA256:  opts.ExpectedSHA256,
	})
	if err != nil {
		return nil, err
	}
	tid := begin.TransferID
	defer func() { _, _ = client.DownloadClose(tid) }()

	if opts.ResumeOffset > begin.Size {
		return nil, fail(CodeOffsetMismatch, "resume offset exceeds remote file size")
	}

	var tempFile *os.File
	dst := opts.Dst
	createdTemp := false
	cleanupTemp := func() {
		if tempFile != nil {
			_ = tempFile.Close()
			tempFile = nil
		}
		if createdTemp && localTempName != "" && opts.LocalDir != "" {
			_ = files.CleanupLocalTemp(opts.LocalDir, localTempName)
		}
	}

	h := sha256.New()
	hashValid := true

	if dst == nil {
		if opts.ResumeOffset == 0 {
			f, oerr := os.OpenFile(localTempPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if oerr != nil {
				return nil, fail(CodeIOError, "cannot create local download temp file")
			}
			tempFile = f
			createdTemp = true
			dst = f
		} else {
			fi, lerr := os.Lstat(localTempPath)
			if lerr != nil || !fi.Mode().IsRegular() {
				return nil, fail(CodeSourceChanged, "local resume temp file is unavailable or not regular")
			}
			if uint64(fi.Size()) != opts.ResumeOffset {
				return nil, fail(CodePrefixMismatch, "local resume temp size does not match resume offset")
			}
			f, oerr := os.OpenFile(localTempPath, os.O_RDWR, 0o600)
			if oerr != nil {
				return nil, fail(CodeIOError, "cannot open local download temp file for resume")
			}
			tempFile = f
			if _, serr := io.CopyN(h, io.NewSectionReader(f, 0, int64(opts.ResumeOffset)), int64(opts.ResumeOffset)); serr != nil {
				_ = f.Close()
				return nil, fail(CodePrefixMismatch, "cannot hash local download prefix")
			}
			if opts.PrefixSHA256 != "" {
				localPrefix := hex.EncodeToString(h.Sum(nil))
				if subtle.ConstantTimeCompare([]byte(localPrefix), []byte(opts.PrefixSHA256)) != 1 {
					_ = f.Close()
					return nil, fail(CodePrefixMismatch, "local download prefix does not match expected prefix_sha256")
				}
			}
			if _, serr := f.Seek(int64(opts.ResumeOffset), io.SeekStart); serr != nil {
				_ = f.Close()
				return nil, fail(CodeIOError, "cannot seek local download temp file")
			}
			dst = f
		}
	} else if opts.ResumeOffset > 0 {
		if ra, ok := dst.(io.ReaderAt); ok {
			if _, serr := io.CopyN(h, io.NewSectionReader(ra, 0, int64(opts.ResumeOffset)), int64(opts.ResumeOffset)); serr != nil {
				return nil, fail(CodePrefixMismatch, "cannot hash destination prefix")
			}
			if opts.PrefixSHA256 != "" {
				localPrefix := hex.EncodeToString(h.Sum(nil))
				if subtle.ConstantTimeCompare([]byte(localPrefix), []byte(opts.PrefixSHA256)) != 1 {
					return nil, fail(CodePrefixMismatch, "destination prefix does not match expected prefix_sha256")
				}
			}
		} else {
			hashValid = false
		}
		if _, serr := dst.Seek(int64(opts.ResumeOffset), io.SeekStart); serr != nil {
			return nil, fail(CodeIOError, "cannot seek download destination")
		}
	}

	if opts.OnBegin != nil {
		opts.OnBegin(begin, localTempName)
	}

	var progress *files.JournalProgress
	if opts.JournalStore != nil && opts.Journal != nil {
		progress = files.NewJournalProgress(opts.JournalStore, opts.Journal, opts.FlushEvery)
	}

	offset := opts.ResumeOffset
	var lastChunk *DownloadReadResult
	for {
		if err := ctx.Err(); err != nil {
			if progress != nil {
				_ = progress.Flush(nowFn())
			}
			if tempFile != nil {
				_ = tempFile.Sync()
				_ = tempFile.Close()
				tempFile = nil
			}
			return nil, err
		}
		chunk, rerr := client.DownloadRead(tid, offset, ChunkSize)
		if rerr != nil {
			if progress != nil {
				_ = progress.Flush(nowFn())
			}
			if tempFile != nil {
				_ = tempFile.Sync()
				_ = tempFile.Close()
				tempFile = nil
			}
			return nil, rerr
		}
		lastChunk = chunk
		if len(chunk.Data) > 0 {
			if err := writeAll(dst, chunk.Data); err != nil {
				if progress != nil {
					_ = progress.Flush(nowFn())
				}
				cleanupTemp()
				return nil, err
			}
			if hashValid {
				_, _ = h.Write(chunk.Data)
			}
		}
		offset = chunk.NextOffset
		if progress != nil && hashValid && offset > opts.Journal.BytesCommitted {
			var sum [32]byte
			copy(sum[:], h.Sum(nil))
			if perr := progress.Commit(offset, sum, nowFn()); perr != nil {
				cleanupTemp()
				return nil, fail(CodeIOError, perr.Error())
			}
		}
		if opts.OnProgress != nil {
			opts.OnProgress(offset, begin.Size)
		}
		if chunk.EOF {
			break
		}
		if chunk.Length == 0 {
			cleanupTemp()
			return nil, fail(CodeInvalidResponse, "download_read returned empty non-EOF chunk")
		}
	}

	if offset != begin.Size {
		cleanupTemp()
		return nil, fail(CodeInvalidResponse, "downloaded byte count does not match declared size")
	}

	var digest string
	if hashValid {
		digest = hex.EncodeToString(h.Sum(nil))
		if lastChunk != nil && lastChunk.SHA256 != "" && subtle.ConstantTimeCompare([]byte(digest), []byte(lastChunk.SHA256)) != 1 {
			cleanupTemp()
			return nil, fail(CodeDigestMismatch, "downloaded SHA-256 does not match host read digest")
		}
		if begin.SHA256 != "" && subtle.ConstantTimeCompare([]byte(digest), []byte(begin.SHA256)) != 1 {
			cleanupTemp()
			return nil, fail(CodeDigestMismatch, "downloaded SHA-256 does not match host begin digest")
		}
		if opts.ExpectedSHA256 != nil && subtle.ConstantTimeCompare([]byte(digest), []byte(*opts.ExpectedSHA256)) != 1 {
			cleanupTemp()
			return nil, fail(CodeDigestMismatch, "downloaded SHA-256 does not match expected_sha256")
		}
	} else if lastChunk != nil && lastChunk.SHA256 != "" {
		digest = lastChunk.SHA256
	} else {
		digest = begin.SHA256
	}

	if progress != nil {
		if perr := progress.Flush(nowFn()); perr != nil {
			cleanupTemp()
			return nil, fail(CodeIOError, perr.Error())
		}
	}
	if tempFile != nil {
		if serr := tempFile.Sync(); serr != nil {
			cleanupTemp()
			return nil, fail(CodeIOError, "cannot sync local download temp file")
		}
		if cerr := tempFile.Close(); cerr != nil {
			tempFile = nil
			cleanupTemp()
			return nil, fail(CodeIOError, "cannot close local download temp file")
		}
		tempFile = nil
	}

	return &DownloadResult{
		TransferID:    tid,
		LocalTempName: localTempName,
		LocalTempPath: localTempPath,
		Size:          begin.Size,
		MtimeNS:       begin.MtimeNS,
		RootHash:      begin.RootHash,
		BytesWritten:  offset,
		SHA256:        digest,
	}, nil
}
