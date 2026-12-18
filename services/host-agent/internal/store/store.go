// Package store provides crash-safe local state persistence helpers:
// temp file + fsync + atomic replace + directory fsync. On Windows, state
// files and directories are created with a protected DACL restricted to
// SYSTEM, Administrators, and the current process user; temporary files get
// that DACL when they are created, before any content is written.
//
// Trust boundary: state/pin storage uses EnsureDir/WriteFileAtomic and assumes
// the state root and every existing ancestor directory are writable only by
// SYSTEM and Administrators. The store validates the final directory owner,
// rejects reparse points and final-path substitutions, and removes inherited
// ACEs, but it cannot make an untrusted ancestor path safe. Host-managed
// workspace files (for example recycle-bin metadata inside a user profile or
// OneDrive-backed redirect) use WriteFileAtomicWorkspace, which keeps durable
// temp+fsync+write-through replace semantics while allowing ancestor reparse
// points and inheriting the workspace ACL semantics.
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

// WriteFileAtomicWorkspace writes a host-managed workspace file with the same
// temp+fsync+atomic-replace durability as WriteFileAtomic, but for workspace
// paths: on Windows it allows ancestor reparse points (OneDrive/junction
// redirected profiles) and creates the temp file with the workspace
// directory's inherited ACL instead of the restricted state-store DACL. It
// must not be used for state/pin storage.
func WriteFileAtomicWorkspace(path string, data []byte, perm os.FileMode) error {
	if err := writeFileAtomicWorkspacePlatform(path, data, perm); err != nil {
		return err
	}
	return syncDirWorkspace(filepath.Dir(path))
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
