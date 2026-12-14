//go:build !linux && !windows

package pathsafe

import (
	"errors"
	"os"
	"path/filepath"
)

// RenameNoReplace falls back to an atomic hard link + unlink on platforms
// without renameat2/MoveFileEx.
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
	oldAbs := filepath.Join(r.abs, filepath.FromSlash(oldRel))
	newAbs := filepath.Join(r.abs, filepath.FromSlash(newRel))
	if err := os.Link(oldAbs, newAbs); err != nil {
		if errors.Is(err, os.ErrExist) {
			return &Error{Code: "destination_exists", Message: "destination already exists"}
		}
		return mapFSError(err)
	}
	if err := os.Remove(oldAbs); err != nil {
		_ = os.Remove(newAbs)
		return mapFSError(err)
	}
	return nil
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
