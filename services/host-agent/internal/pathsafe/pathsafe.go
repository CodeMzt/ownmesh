// Package pathsafe implements OwnMesh's managed-host path policy: relative
// normalized paths only, no hidden/internal/Windows-invalid names, no
// symlink/reparse traversal, and handle-confined access through os.Root.
package pathsafe

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	MaxPathBytes    = 2048
	MaxSegmentBytes = 240
	TempPrefix      = ".ownmesh-part-"
)

// Error is a path-policy failure with a stable code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func perr(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// IsInternalName reports whether name is a host-agent internal temp/trash
// name (case-insensitive, all platforms).
func IsInternalName(name string) bool {
	l := strings.ToLower(name)
	return strings.HasPrefix(l, ".ownmesh-part-") || strings.HasPrefix(l, ".ownmesh-trash")
}

// IsHiddenName reports whether name starts with a dot.
func IsHiddenName(name string) bool { return strings.HasPrefix(name, ".") }

var reservedWindowsNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// IsReservedWindowsName reports whether name is reserved on Windows
// (case-insensitive, base name before the first dot).
func IsReservedWindowsName(name string) bool {
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	_, ok := reservedWindowsNames[strings.ToUpper(strings.TrimRight(base, " "))]
	return ok
}

// ValidateName validates one client-supplied path component.
func ValidateName(name string) error {
	if name == "" {
		return perr("path_invalid", "empty path component")
	}
	if len(name) > MaxSegmentBytes {
		return perr("path_invalid", "path component exceeds %d bytes", MaxSegmentBytes)
	}
	if !utf8.ValidString(name) {
		return perr("path_invalid", "path component is not valid UTF-8")
	}
	if name == "." || name == ".." {
		return perr("path_invalid", "dot path components are rejected")
	}
	if IsInternalName(name) {
		return perr("path_invalid", "internal host-agent names are rejected")
	}
	if IsHiddenName(name) {
		return perr("path_invalid", "hidden names are rejected")
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return perr("path_invalid", "trailing dots or spaces are rejected")
	}
	if IsReservedWindowsName(name) {
		return perr("path_invalid", "reserved device names are rejected")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return perr("path_invalid", "control characters are rejected")
		}
		switch r {
		case '/', '\\', ':', '<', '>', '|', '?', '*', '"':
			return perr("path_invalid", "invalid path character %q", r)
		}
	}
	return nil
}

// ValidateRel validates a client-supplied relative path (slash-separated) and
// returns its normalized form. When allowEmpty is true, "" denotes the root.
func ValidateRel(rel string, allowEmpty bool) (string, error) {
	if rel == "" {
		if allowEmpty {
			return "", nil
		}
		return "", perr("path_invalid", "empty path is not allowed")
	}
	if len(rel) > MaxPathBytes {
		return "", perr("path_invalid", "path exceeds %d bytes", MaxPathBytes)
	}
	if !utf8.ValidString(rel) {
		return "", perr("path_invalid", "path is not valid UTF-8")
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return "", perr("path_invalid", "absolute paths are rejected")
	}
	if strings.ContainsRune(rel, '\\') {
		return "", perr("path_invalid", "backslashes are rejected")
	}
	if strings.ContainsRune(rel, ':') {
		return "", perr("path_invalid", "drive letters and alternate data streams are rejected")
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" {
			return "", perr("path_invalid", "empty path components are rejected")
		}
		if err := ValidateName(part); err != nil {
			return "", err
		}
	}
	return strings.Join(parts, "/"), nil
}

// ValidEntryName reports whether a directory entry name may be surfaced to a
// client (used to filter listings). Hidden, internal, invalid, and
// non-representable names are skipped.
func ValidEntryName(name string) bool {
	return ValidateName(name) == nil
}

// Root is a handle-confined view of the managed account root directory.
type Root struct {
	abs  string
	root *os.Root
	hash string
}

// Open resolves dir to a regular absolute directory and opens an os.Root.
func Open(dir string) (*Root, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, perr("root_invalid", "root must be an absolute path")
	}
	clean := filepath.Clean(dir)
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return nil, perr("root_invalid", "resolve root: %v", err)
	}
	st, err := os.Stat(resolved)
	if err != nil {
		return nil, perr("root_invalid", "stat root: %v", err)
	}
	if !st.IsDir() {
		return nil, perr("root_invalid", "root is not a directory")
	}
	r, err := os.OpenRoot(resolved)
	if err != nil {
		return nil, perr("root_invalid", "open root: %v", err)
	}
	sum := sha256.Sum256([]byte(filepath.Clean(resolved)))
	return &Root{abs: resolved, root: r, hash: hex.EncodeToString(sum[:])}, nil
}

// Close releases the root handle.
func (r *Root) Close() error { return r.root.Close() }

// Abs returns the canonical absolute root directory path.
func (r *Root) Abs() string { return r.abs }

// Hash returns the SHA-256 hex of the canonical root path (record binding).
func (r *Root) Hash() string { return r.hash }

// OSName converts a validated relative slash path to a platform path.
func OSName(rel string) string {
	if rel == "" {
		return "."
	}
	return filepath.FromSlash(rel)
}

// CheckParents verifies that every intermediate component of rel is a real
// directory (not a symlink, junction, reparse point, or special file).
func (r *Root) CheckParents(rel string) error {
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

func mapFSError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return perr("not_found", "path does not exist")
	}
	if errors.Is(err, os.ErrPermission) {
		return perr("permission_denied", "permission denied")
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		msg := strings.ToLower(pe.Err.Error())
		if strings.Contains(msg, "escapes from parent") || strings.Contains(msg, "is not in the root") || strings.Contains(msg, "outside root") {
			return perr("path_invalid", "path escapes the managed root")
		}
	}
	return perr("io_error", "%v", err)
}

// Lstat performs a validating Lstat. Symlinks and special files are rejected.
func (r *Root) Lstat(rel string, allowEmpty bool) (os.FileInfo, error) {
	norm, err := ValidateRel(rel, allowEmpty)
	if err != nil {
		return nil, err
	}
	if err := r.CheckParents(norm); err != nil {
		return nil, err
	}
	fi, lerr := r.root.Lstat(OSName(norm))
	if lerr != nil {
		return nil, mapFSError(lerr)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, perr("symlink_rejected", "path %q is a symlink/reparse point", rel)
	}
	if fi.Mode()&os.ModeIrregular != 0 {
		return nil, perr("path_invalid", "path %q is a special file", rel)
	}
	return fi, nil
}

// StatDir validates and returns Lstat info for a directory ("" allowed).
func (r *Root) StatDir(rel string) (os.FileInfo, error) {
	fi, err := r.Lstat(rel, true)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, perr("path_invalid", "path %q is not a directory", rel)
	}
	return fi, nil
}

// OpenRead opens a regular file read-only under the root after validating the
// path and re-verifying the opened handle is the same regular file.
func (r *Root) OpenRead(rel string) (*os.File, os.FileInfo, error) {
	norm, err := ValidateRel(rel, false)
	if err != nil {
		return nil, nil, err
	}
	if err := r.CheckParents(norm); err != nil {
		return nil, nil, err
	}
	osName := OSName(norm)
	lfi, err := r.root.Lstat(osName)
	if err != nil {
		return nil, nil, mapFSError(err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, perr("symlink_rejected", "path %q is a symlink/reparse point", rel)
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, perr("not_regular", "path %q is not a regular file", rel)
	}
	f, err := r.root.Open(osName)
	if err != nil {
		return nil, nil, mapFSError(err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, mapFSError(err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		_ = f.Close()
		return nil, nil, perr("path_invalid", "opened file %q does not match the validated entry", rel)
	}
	return f, fi, nil
}

// OpenDir opens a directory under the root after validating it is not a
// symlink.
func (r *Root) OpenDir(rel string) (*os.File, error) {
	norm, err := ValidateRel(rel, true)
	if err != nil {
		return nil, err
	}
	if err := r.CheckParents(norm); err != nil {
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

// Mkdir creates one new directory for a validated relative path.
func (r *Root) Mkdir(rel string, perm os.FileMode) error {
	norm, err := ValidateRel(rel, false)
	if err != nil {
		return err
	}
	parent := ""
	if i := strings.LastIndexByte(norm, '/'); i >= 0 {
		parent = norm[:i]
	}
	if err := r.CheckParents(norm); err != nil {
		return err
	}
	if _, err := r.StatDir(parent); err != nil {
		return err
	}
	if err := r.root.Mkdir(OSName(norm), perm); err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "exists") {
			return &Error{Code: "destination_exists", Message: "path already exists"}
		}
		return mapFSError(err)
	}
	return nil
}

// Exists reports whether rel exists (as a non-symlink entry) under the root.
func (r *Root) Exists(rel string, allowEmpty bool) (bool, error) {
	_, err := r.Lstat(rel, allowEmpty)
	if err == nil {
		return true, nil
	}
	var pe *Error
	if errors.As(err, &pe) && pe.Code == "not_found" {
		return false, nil
	}
	return false, err
}

// JoinRel joins a validated directory path and a validated name.
func JoinRel(dir, name string) (string, error) {
	if dir == "" {
		return ValidateRel(name, false)
	}
	d, err := ValidateRel(dir, true)
	if err != nil {
		return "", err
	}
	if err := ValidateName(name); err != nil {
		return "", err
	}
	out := path.Join(d, name)
	if out == "" || len(out) > MaxPathBytes {
		return "", perr("path_invalid", "resulting path invalid or too long")
	}
	return out, nil
}
