//go:build linux

package pathsafe

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// RenameRelNoReplace atomically renames oldRel to newRel (both validated
// client paths relative to the root) with no-replace semantics.
func (r *Root) RenameRelNoReplace(oldRel, newRel string) error {
	on, err := ValidateRel(oldRel, false)
	if err != nil {
		return err
	}
	nn, err := ValidateRel(newRel, false)
	if err != nil {
		return err
	}
	return r.renameTrustedLinux(on, nn)
}

// HostRenameNoReplace atomically renames two host-constructed paths (which
// may contain internal components) with no-replace semantics.
func (r *Root) HostRenameNoReplace(oldRel, newRel string) error {
	on, err := validateHostRel(oldRel, false)
	if err != nil {
		return err
	}
	nn, err := validateHostRel(newRel, false)
	if err != nil {
		return err
	}
	return r.renameTrustedLinux(on, nn)
}

func (r *Root) renameTrustedLinux(oldRel, newRel string) error {
	if err := r.CheckParentsHost(oldRel); err != nil {
		return err
	}
	if err := r.CheckParentsHost(newRel); err != nil {
		return err
	}
	oldFi, err := r.root.Lstat(OSName(oldRel))
	if err != nil {
		return mapFSError(err)
	}
	if oldFi.Mode()&os.ModeSymlink != 0 || oldFi.Mode()&os.ModeIrregular != 0 {
		return perr("symlink_rejected", "source is a symlink or special file")
	}
	oldDirRel, oldName := splitDirBase(oldRel)
	newDirRel, newName := splitDirBase(newRel)
	od, err := r.OpenDirHost(oldDirRel)
	if err != nil {
		return err
	}
	defer od.Close()
	nd, err := r.OpenDirHost(newDirRel)
	if err != nil {
		return err
	}
	defer nd.Close()
	odfd, ndfd := int(od.Fd()), int(nd.Fd())
	rerr := unix.Renameat2(odfd, oldName, ndfd, newName, unix.RENAME_NOREPLACE)
	if rerr == nil {
		_ = nd.Sync()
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
		if oldFi.IsDir() {
			return &Error{Code: "io_error", Message: "filesystem does not support no-replace directory rename"}
		}
		if lerr := unix.Linkat(odfd, oldName, ndfd, newName, 0); lerr != nil {
			if errors.Is(lerr, unix.EEXIST) {
				return &Error{Code: "destination_exists", Message: "destination already exists"}
			}
			return &Error{Code: "io_error", Message: "link fallback failed: " + lerr.Error()}
		}
		if uerr := unix.Unlinkat(odfd, oldName, 0); uerr != nil {
			_ = unix.Unlinkat(ndfd, newName, 0)
			return &Error{Code: "io_error", Message: "unlink after link failed: " + uerr.Error()}
		}
		_ = nd.Sync()
		return nil
	}
	return mapFSError(rerr)
}
