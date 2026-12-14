// SPDX-License-Identifier: GPL-3.0-or-later

// Package files implements the shared path policy, the encrypted transfer
// resume journal (AES-256-GCM locator fields, root registry, needs_reselect
// state logic), and client-local temp naming/cleanup boundaries (03 §7).
package files

import (
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Path limits (03 §7.1, contracts/protocol/limits.json).
const (
	MaxPathBytes        = 2048
	MaxPathSegmentBytes = 240
)

// Error is a stable files/journal error code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

func fail(code, msg string) *Error { return &Error{Code: code, Message: msg} }

// CodeOf returns the stable code of err ("" for non-files errors).
func CodeOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// Stable error codes.
const (
	CodePathInvalid       = "path_invalid"
	CodeJournalInvalid    = "journal_invalid"
	CodeLocatorFailed     = "locator_unavailable"
	CodeRootMissing       = "root_missing"
	CodeRootExpired       = "root_expired"
	CodeRootUnavailable   = "reselect_required"
	CodeBindingMismatch   = "binding_mismatch"
	CodeSourceChanged     = "source_changed"
	CodePrefixMismatch    = "prefix_mismatch"
	CodeTempNameInvalid   = "temp_name_invalid"
	CodeJournalIO         = "journal_io_error"
	CodeJournalNotFound   = "journal_not_found"
	CodeCryptoUnavailable = "crypto_unavailable"
	CodeInvalidState      = "invalid_state"
)

// IsCode reports whether err carries code.
func IsCode(err error, code string) bool {
	return err != nil && CodeOf(err) == code
}

var reservedWindowsNames = map[string]struct{}{
	"con": {}, "prn": {}, "aux": {}, "nul": {},
	"com1": {}, "com2": {}, "com3": {}, "com4": {}, "com5": {}, "com6": {}, "com7": {}, "com8": {}, "com9": {},
	"lpt1": {}, "lpt2": {}, "lpt3": {}, "lpt4": {}, "lpt5": {}, "lpt6": {}, "lpt7": {}, "lpt8": {}, "lpt9": {},
}

// IsHostInternalName reports whether name is a host-agent-internal temp/trash
// name that clients must never create, supply, or address.
func IsHostInternalName(name string) bool {
	if strings.EqualFold(name, ".ownmesh-trash") {
		return true
	}
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, ".ownmesh-part-") || strings.HasPrefix(lower, ".ownmesh-trash")
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// validateSegment enforces per-segment rules (hidden/internal names, Windows
// reserved/invalid names, ADS colons, trailing dots/spaces, forbidden chars).
func validateSegment(seg string) error {
	if seg == "" || seg == "." || seg == ".." {
		return fail(CodePathInvalid, "empty, '.' and '..' segments are rejected")
	}
	if len(seg) > MaxPathSegmentBytes {
		return fail(CodePathInvalid, "path segment exceeds 240 bytes")
	}
	if !utf8.ValidString(seg) || hasControl(seg) {
		return fail(CodePathInvalid, "path segment contains invalid UTF-8 or control characters")
	}
	if strings.EqualFold(seg, ".ssh") {
		return fail(CodePathInvalid, ".ssh is rejected")
	}
	if IsHostInternalName(seg) {
		return fail(CodePathInvalid, "host-internal temp/trash names are rejected")
	}
	if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
		return fail(CodePathInvalid, "segments must not end with a dot or space")
	}
	for _, r := range []byte{'<', '>', '|', '?', '*', '"', ':', '\\'} {
		if strings.IndexByte(seg, r) >= 0 {
			return fail(CodePathInvalid, "segment contains a forbidden character")
		}
	}
	base := seg
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	if _, reserved := reservedWindowsNames[strings.ToLower(base)]; reserved {
		return fail(CodePathInvalid, "Windows-reserved device name")
	}
	return nil
}

// ValidateRelativePath enforces 03 §7.1 for a normalized relative path:
// max 2048 bytes, segments max 240 bytes, no absolute paths, no "."/"..", no
// backslash, no drive colon/ADS, no control characters, no Windows-invalid
// names, and no client-addressable `.ownmesh-part-*`/`.ownmesh-trash*`/`.ssh`
// names.
func ValidateRelativePath(rel string) error {
	if rel == "" {
		return fail(CodePathInvalid, "path must not be empty")
	}
	if len(rel) > MaxPathBytes {
		return fail(CodePathInvalid, "path exceeds 2048 bytes")
	}
	if !utf8.ValidString(rel) || hasControl(rel) {
		return fail(CodePathInvalid, "path contains invalid UTF-8 or control characters")
	}
	if strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return fail(CodePathInvalid, "path must be relative without leading/trailing slash")
	}
	if strings.Contains(rel, "\\") {
		return fail(CodePathInvalid, "backslash is rejected")
	}
	if strings.Contains(rel, "//") {
		return fail(CodePathInvalid, "empty path segment is rejected")
	}
	for _, seg := range strings.Split(rel, "/") {
		if err := validateSegment(seg); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRootDirectory validates a host-side relative directory prefix used in
// ownmesh-transfer.begin. The empty string means the root itself.
func ValidateRootDirectory(dir string) error {
	if dir == "" {
		return nil
	}
	return ValidateRelativePath(dir)
}

// ValidateDestinationName validates a single destination file name.
func ValidateDestinationName(name string) error {
	if err := validateSegment(name); err != nil {
		return err
	}
	if strings.ContainsAny(name, "/") {
		return fail(CodePathInvalid, "destination name must be a single segment")
	}
	return nil
}

// SafeJoin joins a validated relative path under root and verifies lexically
// that the result stays inside root. It never resolves symlinks; the host
// agent performs Lstat/no-follow checks separately.
func SafeJoin(root, rel string) (string, error) {
	if err := ValidateRelativePath(rel); err != nil {
		return "", err
	}
	cleanRoot := filepath.Clean(root)
	joined := filepath.Join(cleanRoot, filepath.FromSlash(rel))
	relCheck, err := filepath.Rel(cleanRoot, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", fail(CodePathInvalid, "path escapes the root")
	}
	return joined, nil
}
