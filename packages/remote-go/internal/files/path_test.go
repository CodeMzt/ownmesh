// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRelativePathValid(t *testing.T) {
	for _, p := range []string{
		"Documents/report.pdf",
		"a b/c-d_e.tar.gz",
		"Photos/2026/img.png",
		".hidden/config.json",
	} {
		if err := ValidateRelativePath(p); err != nil {
			t.Errorf("valid path %q rejected: %v", p, err)
		}
	}
	// Exactly 240-byte segment and 2048-byte total path are accepted.
	seg := strings.Repeat("a", 240)
	if err := ValidateRelativePath(seg); err != nil {
		t.Errorf("240-byte segment rejected: %v", err)
	}
	// 8 segments of 240 bytes + 8 slashes + one 120-byte segment = 2048 bytes.
	long := strings.Repeat(strings.Repeat("b", 240)+"/", 8) + strings.Repeat("c", 120)
	if len(long) != 2048 {
		t.Fatalf("test construction: long path len = %d", len(long))
	}
	if err := ValidateRelativePath(long); err != nil {
		t.Errorf("2048-byte valid path rejected: %v", err)
	}
	if err := ValidateRelativePath(long + "e"); err == nil {
		t.Error("2049-byte path accepted")
	}
}

func TestValidateRelativePathRejections(t *testing.T) {
	cases := []string{
		"", "/etc/passwd", "../x", "a/../b", "a//b", "a/./b", "a\\b", "C:/x", "a/b/", "a:stream",
		".ssh/id_rsa", "a/.ssh", ".ownmesh-part-x", "a/.ownmesh-part-123/x", ".ownmesh-trash", ".ownmesh-trash/x", ".ownmesh-part-",
		"a/.../b",
		"CON", "con.txt", "a/NUL", "COM1", "LPT9.tar", "sub/PRN.log", "a/b.", "a/b ", "a/<b>", `a/b"c`, "a|b", "a?b", "a*b",
		"a/\x01b", "a/\x00b", "a/\x7fb", "a\nb", string([]byte{0xff, 'a'}), "a/" + strings.Repeat("x", 241),
	}
	for _, p := range cases {
		err := ValidateRelativePath(p)
		if err == nil {
			t.Errorf("invalid path %q accepted", p)
			continue
		}
		if CodeOf(err) != CodePathInvalid {
			t.Errorf("path %q error = %v, want path_invalid", p, err)
		}
	}
}

func TestValidateDestinationAndRootDirectory(t *testing.T) {
	if err := ValidateRootDirectory(""); err != nil {
		t.Fatalf("empty root dir rejected: %v", err)
	}
	if err := ValidateRootDirectory("Documents/Reports"); err != nil {
		t.Fatalf("valid root dir rejected: %v", err)
	}
	if err := ValidateRootDirectory(".ownmesh-part-x"); err == nil {
		t.Fatal("internal root dir accepted")
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\\b", ".ownmesh-part-x", ".ownmesh-trash", "CON"} {
		if err := ValidateDestinationName(bad); err == nil {
			t.Errorf("invalid destination name %q accepted", bad)
		}
	}
	for _, good := range []string{"report.pdf", "a b.txt", ".hidden"} {
		if err := ValidateDestinationName(good); err != nil {
			t.Errorf("valid destination name %q rejected: %v", good, err)
		}
	}
}

func TestSafeJoin(t *testing.T) {
	root := t.TempDir()
	joined, err := SafeJoin(root, "a/b/c.txt")
	if err != nil {
		t.Fatalf("SafeJoin: %v", err)
	}
	rel, rerr := filepath.Rel(root, joined)
	if rerr != nil || rel != filepath.Join("a", "b", "c.txt") {
		t.Fatalf("joined = %q rel=%q err=%v", joined, rel, rerr)
	}
	for _, bad := range []string{"../escape", "a/../../escape", "/abs", "a\\..\\escape", "a/b:c"} {
		if _, err := SafeJoin(root, bad); err == nil {
			t.Errorf("SafeJoin accepted %q", bad)
		}
	}
}

func TestTempNameBoundaries(t *testing.T) {
	name, err := NewLocalTempName()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateLocalTempName(name); err != nil {
		t.Fatalf("generated local temp name rejected: %v", err)
	}
	if IsHostInternalName(name) || IsHostTempBasename(name) {
		t.Fatalf("local temp name uses host namespace: %s", name)
	}
	for _, bad := range []string{
		"", ".", "..", "a/b", "../x", ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef", ".ownmesh-part-x",
		".ownmesh-trash", ".ownmesh-trash-1", strings.Repeat("a", 129), "a\\b",
	} {
		if err := ValidateLocalTempName(bad); err == nil {
			t.Errorf("invalid local temp name accepted: %q", bad)
		}
	}
	// Client-local cleanup removes only the named client temp in the directory.
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, name)
	if err := os.WriteFile(target, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupLocalTemp(dir, name); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("client temp not removed")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("cleanup touched unrelated file: %v", err)
	}
	// Missing temp is ignored.
	if err := CleanupLocalTemp(dir, name); err != nil {
		t.Fatalf("cleanup missing file: %v", err)
	}
	// Host internal names and traversal are refused and never deleted.
	hostTemp := filepath.Join(dir, ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef")
	if err := os.WriteFile(hostTemp, []byte("host"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CleanupLocalTemp(dir, filepath.Base(hostTemp)); err == nil {
		t.Fatal("cleanup accepted host-internal temp name")
	}
	if _, err := os.Stat(hostTemp); err != nil {
		t.Fatalf("host temp was touched: %v", err)
	}
	if err := CleanupLocalTemp(dir, "../keep.txt"); err == nil {
		t.Fatal("cleanup accepted traversal")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("traversal cleanup removed unrelated file")
	}
	// Host-owned temp basename format.
	hn, err := NewHostTempBasename()
	if err != nil {
		t.Fatal(err)
	}
	if !IsHostTempBasename(hn) || !IsHostInternalName(hn) {
		t.Fatalf("host temp basename invalid: %s", hn)
	}
	if ValidateLocalTempName(hn) == nil {
		t.Fatal("host temp basename accepted as client-local temp")
	}
	if ValidateRelativePath(hn) == nil {
		t.Fatal("host temp basename accepted as user path")
	}
	for _, bad := range []string{".ownmesh-part-x", ".ownmesh-part-01234567-89ab-cdef-0123-456789abcde", ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef0"} {
		if IsHostTempBasename(bad) {
			t.Errorf("malformed host temp basename accepted: %s", bad)
		}
	}
}
