//go:build !linux && !windows

package pathsafe

import (
	"errors"
	"os"
	"path/filepath"
)

func (r *Root) RenameRelNoReplace(oldRel, newRel string) error {
	on, err := ValidateRel(oldRel, false)
	if err != nil {
		return err
	}
	nn, err := ValidateRel(newRel, false)
	if err != nil {
		return err
	}
	return r.renameTrustedOther(on, nn)
}

func (r *Root) HostRenameNoReplace(oldRel, newRel string) error {
	on, err := validateHostRel(oldRel, false)
	if err != nil {
		return err
	}
	nn, err := validateHostRel(newRel, false)
	if err != nil {
		return err
	}
	return r.renameTrustedOther(on, nn)
}

func (r *Root) renameTrustedOther(oldRel, newRel string) error {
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
	if oldFi.IsDir() {
		return &Error{Code: "io_error", Message: "atomic no-replace directory rename unsupported on this platform"}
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
