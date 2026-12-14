//go:build windows

package pathsafe

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// RenameRelNoReplace atomically renames oldRel to newRel (validated client
// paths) using MoveFileExW without MOVEFILE_REPLACE_EXISTING.
func (r *Root) RenameRelNoReplace(oldRel, newRel string) error {
	on, err := ValidateRel(oldRel, false)
	if err != nil {
		return err
	}
	nn, err := ValidateRel(newRel, false)
	if err != nil {
		return err
	}
	return r.renameTrustedWindows(on, nn)
}

// HostRenameNoReplace atomically renames two host-constructed paths.
func (r *Root) HostRenameNoReplace(oldRel, newRel string) error {
	on, err := validateHostRel(oldRel, false)
	if err != nil {
		return err
	}
	nn, err := validateHostRel(newRel, false)
	if err != nil {
		return err
	}
	return r.renameTrustedWindows(on, nn)
}

func (r *Root) renameTrustedWindows(oldRel, newRel string) error {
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
	if _, err := r.root.Lstat(OSName(newRel)); err == nil {
		return &Error{Code: "destination_exists", Message: "destination already exists"}
	} else if !errors.Is(err, os.ErrNotExist) {
		var pe *os.PathError
		if !errors.As(err, &pe) || !errors.Is(pe.Err, os.ErrNotExist) {
			return mapFSError(err)
		}
	}
	oldAbs := r.abs + string(os.PathSeparator) + filepath.FromSlash(oldRel)
	newAbs := r.abs + string(os.PathSeparator) + filepath.FromSlash(newRel)
	oldp, err := windows.UTF16PtrFromString(oldAbs)
	if err != nil {
		return perr("path_invalid", "invalid source path")
	}
	newp, err := windows.UTF16PtrFromString(newAbs)
	if err != nil {
		return perr("path_invalid", "invalid destination path")
	}
	if err := windows.MoveFileEx(oldp, newp, 0); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return &Error{Code: "destination_exists", Message: "destination already exists"}
		}
		if errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) {
			return &Error{Code: "no_space", Message: "no space left on device"}
		}
		return &Error{Code: "io_error", Message: "rename failed: " + err.Error()}
	}
	return nil
}
