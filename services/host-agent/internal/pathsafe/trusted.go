package pathsafe

import (
	"os"
	"strings"
	"unicode/utf8"
)

// validateHostRel validates a host-constructed path that may contain the
// host-managed internal components .ownmesh-trash or .ownmesh-part-* in any
// component, but never traversal, absolute paths, drive/ADS colons, or
// backslashes. Regular components must still pass ValidateName.
func validateHostRel(rel string, allowEmpty bool) (string, error) {
	if rel == "" {
		if allowEmpty {
			return "", nil
		}
		return "", perr("path_invalid", "empty path")
	}
	if len(rel) > MaxPathBytes || !isValidUTF8(rel) {
		return "", perr("path_invalid", "invalid host path encoding or length")
	}
	if strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\:") {
		return "", perr("path_invalid", "absolute/drive/ADS paths rejected")
	}
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "" {
			return "", perr("path_invalid", "empty component")
		}
		if p == ".ownmesh-trash" || IsInternalName(p) {
			if err := validateInternalName(p); err != nil {
				return "", err
			}
			continue
		}
		if err := ValidateName(p); err != nil {
			return "", err
		}
	}
	return strings.Join(parts, "/"), nil
}

func isValidUTF8(s string) bool { return utf8.ValidString(s) }

func splitDirBase(rel string) (dir, base string) {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

// CheckParentsHost is CheckParents for host-constructed paths.
func (r *Root) CheckParentsHost(rel string) error {
	if rel == "" {
		return nil
	}
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		fi, err := r.root.Lstat(OSName(prefix))
		if err != nil {
			return mapFSError(err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return perr("symlink_rejected", "intermediate component %q is a symlink/reparse point", prefix)
		}
		if !fi.IsDir() {
			return perr("path_invalid", "intermediate component %q is not a directory", prefix)
		}
		if fi.Mode()&os.ModeIrregular != 0 {
			return perr("path_invalid", "intermediate component %q is a special file", prefix)
		}
	}
	return nil
}

// OpenDirHost opens a host-constructed directory path whose components may
// include host-managed internal names (.ownmesh-trash, .ownmesh-part-*),
// applying the same no-symlink/no-special-file rules as OpenDir.
func (r *Root) OpenDirHost(rel string) (*os.File, error) {
	norm, err := validateHostRel(rel, true)
	if err != nil {
		return nil, err
	}
	if err := r.CheckParentsHost(norm); err != nil {
		return nil, err
	}
	osName := OSName(norm)
	fi, lerr := r.root.Lstat(osName)
	if lerr != nil {
		return nil, mapFSError(lerr)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, perr("symlink_rejected", "directory %q is a symlink/reparse point", rel)
	}
	if !fi.IsDir() {
		return nil, perr("path_invalid", "%q is not a directory", rel)
	}
	f, err := r.root.Open(osName)
	if err != nil {
		return nil, mapFSError(err)
	}
	dfi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, mapFSError(err)
	}
	if !dfi.IsDir() {
		_ = f.Close()
		return nil, perr("path_invalid", "%q is not a directory", rel)
	}
	return f, nil
}

// HostLstat stats a host-constructed internal path, rejecting symlinks.
func (r *Root) HostLstat(rel string) (os.FileInfo, error) {
	norm, err := validateHostRel(rel, true)
	if err != nil {
		return nil, err
	}
	if err := r.CheckParentsHost(norm); err != nil {
		return nil, err
	}
	fi, lerr := r.root.Lstat(OSName(norm))
	if lerr != nil {
		return nil, mapFSError(lerr)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, perr("symlink_rejected", "path is a symlink/reparse point")
	}
	if fi.Mode()&os.ModeIrregular != 0 {
		return nil, perr("path_invalid", "path is a special file")
	}
	return fi, nil
}

// HostMkdir creates one directory for a host-constructed path.
func (r *Root) HostMkdir(rel string, perm os.FileMode) error {
	norm, err := validateHostRel(rel, false)
	if err != nil {
		return err
	}
	dir, _ := splitDirBase(norm)
	if err := r.CheckParentsHost(dir); err != nil {
		return err
	}
	if err := r.root.Mkdir(OSName(norm), perm); err != nil {
		return mapFSError(err)
	}
	return nil
}

// HostOpenRead opens a regular file for a host-constructed path.
func (r *Root) HostOpenRead(rel string) (*os.File, os.FileInfo, error) {
	norm, err := validateHostRel(rel, false)
	if err != nil {
		return nil, nil, err
	}
	if err := r.CheckParentsHost(norm); err != nil {
		return nil, nil, err
	}
	osName := OSName(norm)
	lfi, err := r.root.Lstat(osName)
	if err != nil {
		return nil, nil, mapFSError(err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, perr("symlink_rejected", "path is a symlink/reparse point")
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, perr("not_regular", "path is not a regular file")
	}
	f, err := r.root.Open(osName)
	if err != nil {
		return nil, nil, mapFSError(err)
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		_ = f.Close()
		return nil, nil, perr("path_invalid", "opened file does not match validated entry")
	}
	return f, fi, nil
}

// HostRemove removes a regular file or empty directory (host-constructed path).
func (r *Root) HostRemove(rel string) error {
	norm, err := validateHostRel(rel, false)
	if err != nil {
		return err
	}
	fi, err := r.HostLstat(norm)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		// os.Root.Remove only removes empty directories.
	} else if !fi.Mode().IsRegular() {
		return perr("not_regular", "refusing to remove non-regular entry")
	}
	if rerr := r.root.Remove(OSName(norm)); rerr != nil {
		if strings.Contains(strings.ToLower(rerr.Error()), "not empty") || strings.Contains(strings.ToLower(rerr.Error()), "directory is not empty") {
			return perr("directory_not_empty", "directory is not empty")
		}
		return mapFSError(rerr)
	}
	return nil
}

// HostReadDir lists a directory for a host-constructed path.
func (r *Root) HostReadDir(rel string) ([]os.DirEntry, error) {
	norm, err := validateHostRel(rel, true)
	if err != nil {
		return nil, err
	}
	if err := r.CheckParentsHost(norm); err != nil {
		return nil, err
	}
	fi, err := r.HostLstat(norm)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, perr("path_invalid", "path is not a directory")
	}
	d, err := r.root.Open(OSName(norm))
	if err != nil {
		return nil, mapFSError(err)
	}
	defer d.Close()
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, perr("io_error", "read directory: %v", err)
	}
	return ents, nil
}

// HostAbs returns the absolute path for a validated host-constructed path.
func (r *Root) HostAbs(rel string) (string, error) {
	norm, err := validateHostRel(rel, true)
	if err != nil {
		return "", err
	}
	if norm == "" {
		return r.abs, nil
	}
	return r.abs + string(os.PathSeparator) + OSName(norm), nil
}
