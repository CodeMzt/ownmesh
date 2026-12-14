//go:build linux

package pathsafe

import (
	"errors"
	"path"

	"golang.org/x/sys/unix"
)

// RenameNoReplace atomically renames oldName to newName inside dirRel with
// no-replace semantics using renameat2(RENAME_NOREPLACE), falling back to an
// atomic hard-link+unlink when the filesystem does not support RENAME_NOREPLACE.
func (r *Root) RenameNoReplace(dirRel, oldName, newName string) error {
	normDir, err := ValidateRel(dirRel, true)
	if err != nil {
		return err
	}
	if err := validateInternalName(oldName); err != nil {
		return err
	}
	if err := ValidateName(newName); err != nil {
		return err
	}
	if err := r.CheckParents(normDir); err != nil {
		return err
	}
	d, err := r.OpenDir(normDir)
	if err != nil {
		return err
	}
	defer d.Close()
	dirfd := int(d.Fd())
	rerr := unix.Renameat2(dirfd, oldName, dirfd, newName, unix.RENAME_NOREPLACE)
	if rerr == nil {
		_ = d.Sync()
		return nil
	}
	if errors.Is(rerr, unix.EEXIST) || errors.Is(rerr, unix.ENOTEMPTY) {
		return &Error{Code: "destination_exists", Message: "destination already exists"}
	}
	if errors.Is(rerr, unix.EXDEV) {
		return &Error{Code: "io_error", Message: "cross-device rename is not allowed"}
	}
	if errors.Is(rerr, unix.ENOSPC) || errors.Is(rerr, unix.EDQUOT) {
		return &Error{Code: "no_space", Message: "no space left on device"}
	}
	if errors.Is(rerr, unix.ENOSYS) || errors.Is(rerr, unix.EINVAL) || errors.Is(rerr, unix.EOPNOTSUPP) {
		// Fallback: hard link is atomic and fails with EEXIST if the
		// destination exists; then unlink the old name.
		if lerr := unix.Linkat(dirfd, oldName, dirfd, newName, 0); lerr != nil {
			if errors.Is(lerr, unix.EEXIST) {
				return &Error{Code: "destination_exists", Message: "destination already exists"}
			}
			if errors.Is(lerr, unix.ENOSPC) || errors.Is(lerr, unix.EDQUOT) {
				return &Error{Code: "no_space", Message: "no space left on device"}
			}
			return &Error{Code: "io_error", Message: "link fallback failed: " + lerr.Error()}
		}
		if uerr := unix.Unlinkat(dirfd, oldName, 0); uerr != nil {
			_ = unix.Unlinkat(dirfd, newName, 0)
			return &Error{Code: "io_error", Message: "unlink after link failed: " + uerr.Error()}
		}
		_ = d.Sync()
		return nil
	}
	return mapFSError(rerr)
}

// SyncDirRel fsyncs a directory under the root where supported.
func (r *Root) SyncDirRel(dirRel string) error {
	norm, err := ValidateRel(dirRel, true)
	if err != nil {
		return err
	}
	d, err := r.OpenDir(norm)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return perr("io_error", "fsync directory: %v", err)
	}
	return nil
}

var _ = path.Join
