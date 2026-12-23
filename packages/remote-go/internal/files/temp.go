// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"regexp"
)

var (
	localTempNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	hostTempNameRe  = regexp.MustCompile(`^\.ownmesh-part-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// NewLocalTempName returns a random client-local download temp basename. It is
// client-local only and never uses the host-internal `.ownmesh-part-*` or
// `.ownmesh-trash*` namespaces.
func NewLocalTempName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fail(CodeTempNameInvalid, "rng unavailable")
	}
	return ".ownmesh-dl-" + hex.EncodeToString(b[:]), nil
}

// ValidateLocalTempName enforces the client-local temp basename boundary:
// single basename, [A-Za-z0-9._-]{1,128}, never "."/"..", never a host-internal
// temp/trash name, never containing path separators.
func ValidateLocalTempName(name string) error {
	if name == "" || name == "." || name == ".." || len(name) > 128 {
		return fail(CodeTempNameInvalid, "invalid local temp basename")
	}
	if !localTempNameRe.MatchString(name) {
		return fail(CodeTempNameInvalid, "local temp basename must match [A-Za-z0-9._-]{1,128}")
	}
	if IsHostInternalName(name) {
		return fail(CodeTempNameInvalid, "host-internal temp/trash names are never client-local temp names")
	}
	return nil
}

// CleanupLocalTemp removes only a validated client-local regular temp file
// inside dir. It refuses host-internal names, path traversal, symlinks, and
// directories; missing files are ignored.
func CleanupLocalTemp(dir, name string) error {
	if dir == "" {
		return fail(CodeTempNameInvalid, "local temp directory is required")
	}
	if err := ValidateLocalTempName(name); err != nil {
		return err
	}
	cleanDir := filepath.Clean(dir)
	target := filepath.Join(cleanDir, name)
	if filepath.Dir(target) != cleanDir {
		return fail(CodeTempNameInvalid, "temp path escapes the directory")
	}
	fi, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fail(CodeTempNameInvalid, "local temp cleanup failed")
	}
	if !fi.Mode().IsRegular() {
		return fail(CodeTempNameInvalid, "refusing to remove non-regular local temp")
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(CodeTempNameInvalid, "local temp cleanup failed")
	}
	return nil
}

// NewHostTempBasename returns a host-owned `.ownmesh-part-<uuid>` basename for
// the host-agent transfer implementation. Clients never call this to name a
// host path; it is provided for shared host-side code/tests.
func NewHostTempBasename() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fail(CodeTempNameInvalid, "rng unavailable")
	}
	h := hex.EncodeToString(b[:])
	return ".ownmesh-part-" + h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// IsHostTempBasename reports whether name is a well-formed host-internal temp
// basename created by the host agent.
func IsHostTempBasename(name string) bool {
	return hostTempNameRe.MatchString(name)
}
