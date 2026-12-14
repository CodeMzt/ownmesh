//go:build windows

package pathsafe

import (
	"errors"
	"os"
	"path"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// RenameNoReplace renames oldName to newName inside dirRel using MoveFileExW
// without MOVEFILE_REPLACE_EXISTING, which fails if the destination exists
// (atomic no-replace on NTFS/ReFS).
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
	oldRel := oldName
	if normDir != "" {
		oldRel = normDir + "/" + oldName
	}
	newRel, err := JoinRel(normDir, newName)
	if err != nil {
		return err
	}
	// Re-validate through the root handle immediately before the rename.
	// The source is a host-internal temp basename, so use LstatInternal.
	if fi, err := r.LstatInternal(oldRel); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return &Error{Code: "path_invalid", Message: "source is not a regular file"}
	}
	if _, err := r.root.Lstat(OSName(newRel)); err == nil {
		return &Error{Code: "destination_exists", Message: "destination already exists"}
	} else if !errors.Is(err, os.ErrNotExist) {
		var lerr *os.PathError
		if !errors.As(err, &lerr) || !errors.Is(lerr.Err, os.ErrNotExist) {
			return mapFSError(err)
		}
	}
	destDirAbs := filepath.Join(r.abs, filepath.FromSlash(normDir))
	oldAbs := filepath.Join(destDirAbs, oldName)
	newAbs := filepath.Join(destDirAbs, newName)
	oldp, err := windows.UTF16PtrFromString(oldAbs)
	if err != nil {
		return perr("path_invalid", "invalid source path")
	}
	newp, err := windows.UTF16PtrFromString(newAbs)
	if err != nil {
		return perr("path_invalid", "invalid destination path")
	}
	// flags=0: fail if destination exists (no MOVEFILE_REPLACE_EXISTING).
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

// SyncDirRel is a no-op on Windows (directory handles cannot be fsynced).
func (r *Root) SyncDirRel(dirRel string) error { return nil }

var _ = path.Join
