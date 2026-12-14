// Package store provides crash-safe local state persistence helpers:
// temp file + fsync + atomic rename + directory fsync.
package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// EnsureDir creates dir (and parents) with perm and restricts the final
// directory to perm.
func EnsureDir(dir string, perm os.FileMode) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	if err := os.Chmod(dir, perm); err != nil {
		return err
	}
	return SyncDir(filepath.Dir(dir))
}

// WriteFileAtomic writes data to path using a temp file in the same
// directory, fsync, atomic rename, and a directory fsync where supported.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("store: create dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ownmesh-tmp-*")
	if err != nil {
		return fmt.Errorf("store: create temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(perm); err != nil && !errors.Is(err, os.ErrInvalid) {
		// Windows does not support POSIX chmod semantics; ignore there.
		if !isWindows() {
			cleanup()
			return fmt.Errorf("store: chmod temp: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("store: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("store: fsync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("store: close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("store: rename: %w", err)
	}
	// Best-effort tighten permissions on the final path (umask independent).
	_ = os.Chmod(path, perm)
	return SyncDir(dir)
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
