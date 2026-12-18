// Package store provides crash-safe local state persistence helpers:
// temp file + fsync + atomic replace + directory fsync. On Windows, state
// files and directories are created with a protected DACL restricted to
// SYSTEM, Administrators, and the current process user; temporary files get
// that DACL when they are created, before any content is written.
package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const tempFilePrefix = ".ownmesh-tmp-"

// EnsureDir creates dir (and parents) with perm and restricts the final
// directory to perm. On Windows it creates missing directories with a
// protected restricted DACL and re-applies that DACL to dir.
func EnsureDir(dir string, perm os.FileMode) error {
	if err := ensureDirPlatform(dir, perm); err != nil {
		return err
	}
	return SyncDir(filepath.Dir(dir))
}

// WriteFileAtomic writes data to path using a temp file in the same
// directory, fsync, atomic replace, and a directory fsync where supported.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := writeFileAtomicPlatform(path, data, perm); err != nil {
		return err
	}
	return SyncDir(filepath.Dir(path))
}

// ReadFileStrict reads path and fails on missing/oversized files.
func ReadFileStrict(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("store: %s is not a regular file", path)
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("store: %s exceeds %d bytes", path, maxBytes)
	}
	buf := make([]byte, 0, st.Size())
	tmp := make([]byte, 32*1024)
	for {
		n, err := f.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if int64(len(buf)) > maxBytes {
				return nil, fmt.Errorf("store: %s exceeds %d bytes", path, maxBytes)
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
	}
	return buf, nil
}
