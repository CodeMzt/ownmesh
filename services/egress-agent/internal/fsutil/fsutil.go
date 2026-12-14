// Package fsutil provides durable atomic file helpers shared by egress
// components (temp file + fsync + rename + directory fsync).
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// AtomicWriteOptions controls ownership and permissions of an atomic write.
type AtomicWriteOptions struct {
	// Mode is the final file mode (e.g. 0400, 0440, 0640, 0644).
	Mode os.FileMode
	// UID/GID are applied on Linux when >= 0. -1 leaves the value unchanged.
	UID int
	GID int
	// SyncDir issues an fsync on the parent directory after rename.
	SyncDir bool
}

// AtomicWrite writes data to path atomically: it creates a uniquely named temp
// file in the same directory with 0600 exclusive create, writes and fsyncs it,
// applies ownership and mode, renames it over path and optionally fsyncs the
// directory.
func AtomicWrite(path string, data []byte, opts AtomicWriteOptions) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return fmt.Errorf("fsutil: random temp suffix: %w", err)
	}
	tmp := filepath.Join(dir, "."+base+".tmp-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("fsutil: create temp for %s: %w", path, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsutil: write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsutil: fsync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("fsutil: close %s: %w", path, err)
	}
	if err := applyOwnership(tmp, opts.UID, opts.GID); err != nil {
		return err
	}
	if err := os.Chmod(tmp, opts.Mode); err != nil {
		return fmt.Errorf("fsutil: chmod temp for %s: %w", path, err)
	}
	// On Windows a read-only destination (e.g. a 0400/0440 key) cannot be
	// replaced by rename; clear the attribute first. No-op on POSIX.
	if err := prepareReplace(path); err != nil {
		return fmt.Errorf("fsutil: prepare replace %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("fsutil: rename temp to %s: %w", path, err)
	}
	cleanup = false
	if opts.SyncDir {
		if err := SyncDir(dir); err != nil {
			return err
		}
	}
	return nil
}

func applyOwnership(path string, uid, gid int) error {
	if runtime.GOOS != "linux" || (uid < 0 && gid < 0) {
		return nil
	}
	if uid < 0 {
		uid = -1
	}
	if gid < 0 {
		gid = -1
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return fmt.Errorf("fsutil: chown %s (%d:%d): %w", path, uid, gid, err)
	}
	return nil
}

// SyncDir fsyncs a directory so that renames inside it are durable.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("fsutil: open dir %s: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		// Windows does not support fsync on directories; treat as best effort.
		if runtime.GOOS == "windows" {
			return nil
		}
		return fmt.Errorf("fsutil: fsync dir %s: %w", dir, err)
	}
	return nil
}

// EnsureDir creates dir (and parents) with mode and optionally applies
// ownership on Linux. Existing directories have their mode enforced.
func EnsureDir(dir string, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(dir, mode); err != nil {
		return fmt.Errorf("fsutil: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		return fmt.Errorf("fsutil: chmod dir %s: %w", dir, err)
	}
	if runtime.GOOS == "linux" && (uid >= 0 || gid >= 0) {
		if err := os.Chown(dir, uid, gid); err != nil {
			return fmt.Errorf("fsutil: chown dir %s: %w", dir, err)
		}
	}
	return nil
}

// WriteFileNew writes a brand new file exclusively (no overwrite) and fsyncs
// it. Used for one-time documents such as operator confirmation markers.
func WriteFileNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, &sliceReader{data: data}); err != nil {
		return err
	}
	return f.Sync()
}

type sliceReader struct {
	data []byte
	off  int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

// IsNotExist is a small convenience wrapper.
func IsNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }
