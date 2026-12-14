package pathsafe

import (
	"os"
	"strings"
)

// validateInternalName validates a host-generated final component (such as
// .ownmesh-part-<uuid>) which is allowed to be hidden/internal but must still
// be a single safe path component.
func validateInternalName(name string) error {
	if name == "" || len(name) > MaxSegmentBytes {
		return perr("path_invalid", "internal name has invalid length")
	}
	if name == "." || name == ".." || strings.ContainsAny(name, "/\\:") {
		return perr("path_invalid", "internal name is not a single safe component")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return perr("path_invalid", "internal name has control characters")
		}
	}
	return nil
}

// splitInternalRel splits a root-relative path whose directory components are
// client-validated and whose final component is a host-generated internal
// name.
func splitInternalRel(rel string) (dir, name string, err error) {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", "", perr("path_invalid", "invalid internal path")
	}
	i := strings.LastIndexByte(rel, '/')
	if i < 0 {
		dir, name = "", rel
	} else {
		dir, name = rel[:i], rel[i+1:]
	}
	if dir != "" {
		if _, derr := ValidateRel(dir, true); derr != nil {
			return "", "", derr
		}
	}
	if nerr := validateInternalName(name); nerr != nil {
		return "", "", nerr
	}
	return dir, name, nil
}

// LstatInternal stats a root-relative path whose parent directory is
// validated and whose final component is a host-generated internal name.
func (r *Root) LstatInternal(rel string) (os.FileInfo, error) {
	dir, name, err := splitInternalRel(rel)
	if err != nil {
		return nil, err
	}
	if dir != "" {
		if err := r.CheckParents(dir); err != nil {
			return nil, err
		}
	}
	osName := name
	if dir != "" {
		osName = OSName(dir) + string(os.PathSeparator) + name
	}
	fi, lerr := r.root.Lstat(osName)
	if lerr != nil {
		return nil, mapFSError(lerr)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, perr("symlink_rejected", "internal path is a symlink/reparse point")
	}
	if fi.Mode()&os.ModeIrregular != 0 {
		return nil, perr("path_invalid", "internal path is a special file")
	}
	return fi, nil
}

// OpenInternalFile opens a host-internal file under a validated directory.
func (r *Root) OpenInternalFile(rel string, flag int, perm os.FileMode) (*os.File, error) {
	dir, name, err := splitInternalRel(rel)
	if err != nil {
		return nil, err
	}
	if dir != "" {
		if err := r.CheckParents(dir); err != nil {
			return nil, err
		}
	}
	osName := name
	if dir != "" {
		osName = OSName(dir) + string(os.PathSeparator) + name
	}
	f, oerr := r.root.OpenFile(osName, flag, perm)
	if oerr != nil {
		return nil, mapFSError(oerr)
	}
	return f, nil
}

// RemoveInternal removes a host-internal file under a validated directory.
func (r *Root) RemoveInternal(rel string) error {
	dir, name, err := splitInternalRel(rel)
	if err != nil {
		return err
	}
	if dir != "" {
		if err := r.CheckParents(dir); err != nil {
			return err
		}
	}
	osName := name
	if dir != "" {
		osName = OSName(dir) + string(os.PathSeparator) + name
	}
	if fi, lerr := r.root.Lstat(osName); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || fi.IsDir() {
			return perr("path_invalid", "refusing to remove non-regular internal entry")
		}
		if err := r.root.Remove(osName); err != nil {
			return mapFSError(err)
		}
		return nil
	}
	if err := r.root.Remove(osName); err != nil {
		return mapFSError(err)
	}
	return nil
}
