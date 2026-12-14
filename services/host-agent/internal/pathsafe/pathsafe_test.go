package pathsafe

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRel(t *testing.T) {
	good := []string{"a", "Documents/report.pdf", "a/b/c.txt", "file-1_2.tar.gz", "日本語/ファイル.txt", "with space.txt"}
	for _, p := range good {
		got, err := ValidateRel(p, false)
		if err != nil || got != p {
			t.Fatalf("ValidateRel(%q) = %q, %v; want accepted", p, got, err)
		}
	}
	if got, err := ValidateRel("", true); err != nil || got != "" {
		t.Fatalf("empty root path rejected: %v", err)
	}
	if _, err := ValidateRel("", false); err == nil {
		t.Fatalf("empty non-root path accepted")
	}
	bad := []string{
		"/etc/passwd", "../x", "a/../b", "a/./b", "a//b", "a/", "a\\b", "C:/x", "a:b", "file.txt:stream",
		".ssh", ".ownmesh-part-x", ".ownmesh-part-", ".ownmesh-trash", ".ownmesh-trash-1", "a/.ownmesh-part-y",
		"CON", "con.txt", "PRN", "AUX", "NUL", "COM1", "com9.log", "LPT1", "LPT9.txt",
		"trail.", "trail ", "a<b", "a>b", "a|b", "a?b", "a*b", "a\"b", "nul\x00byte", "line\nbreak", "tab\there",
		strings.Repeat("a", 241), strings.Repeat("a/", 1025) + "b", "a//", "..", ".",
	}
	for _, p := range bad {
		if _, err := ValidateRel(p, false); err == nil {
			t.Fatalf("ValidateRel(%q) accepted, want rejection", p)
		} else {
			var pe *Error
			if !errors.As(err, &pe) || pe.Code != "path_invalid" {
				t.Fatalf("ValidateRel(%q) error = %v, want path_invalid", p, err)
			}
		}
	}
	if !IsInternalName(".ownmesh-part-1234") || !IsInternalName(".OWNMESH-TRASH-x") || IsInternalName("normal") {
		t.Fatalf("IsInternalName mismatch")
	}
}

func newTestRoot(t *testing.T) (*Root, string) {
	t.Helper()
	dir := t.TempDir()
	rootDir := filepath.Join(dir, "root")
	if err := os.MkdirAll(filepath.Join(rootDir, "Documents", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", "file.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", ".ownmesh-part-x"), []byte("internal"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Open(rootDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, rootDir
}

func TestRootOpenReadAndSymlinks(t *testing.T) {
	r, rootDir := newTestRoot(t)
	if r.Hash() == "" || len(r.Hash()) != 64 {
		t.Fatalf("bad root hash %q", r.Hash())
	}
	f, fi, err := r.OpenRead("Documents/file.txt")
	if err != nil || fi.Size() != 5 {
		t.Fatalf("OpenRead: %v", err)
	}
	_ = f.Close()
	if _, _, err := r.OpenRead("Documents"); err == nil {
		t.Fatalf("OpenRead accepted a directory")
	}
	if _, _, err := r.OpenRead("Documents/.ownmesh-part-x"); err == nil {
		t.Fatalf("OpenRead accepted an internal name")
	}
	if _, _, err := r.OpenRead("../outside"); err == nil {
		t.Fatalf("OpenRead accepted traversal")
	}
	// Symlink file and symlink directory escape attempts.
	outside := filepath.Join(filepath.Dir(rootDir), "secret.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	symlinksOK := false
	if err := os.Symlink(outside, filepath.Join(rootDir, "Documents", "link.txt")); err == nil {
		symlinksOK = true
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(rootDir, "linkdir")); err == nil {
		symlinksOK = true
	}
	if symlinksOK {
		if _, _, err := r.OpenRead("Documents/link.txt"); err == nil {
			t.Fatalf("OpenRead followed a symlink file")
		} else {
			var pe *Error
			if !errors.As(err, &pe) || pe.Code != "symlink_rejected" {
				t.Fatalf("symlink file error = %v, want symlink_rejected", err)
			}
		}
		if _, err := r.StatDir("linkdir"); err == nil {
			t.Fatalf("StatDir followed a symlink directory")
		}
		if _, _, err := r.OpenRead("linkdir/secret.txt"); err == nil {
			t.Fatalf("OpenRead traversed a symlink directory")
		}
		if _, err := r.OpenDir("linkdir"); err == nil {
			t.Fatalf("OpenDir followed a symlink directory")
		}
		if _, _, err := r.OpenRead("Documents/link.txt"); err == nil {
			t.Fatalf("OpenRead followed a symlink")
		}
		if err := r.CheckParents("linkdir/secret.txt"); err == nil {
			t.Fatalf("CheckParents accepted a symlink component")
		}
	}
}

func TestRenameNoReplace(t *testing.T) {
	r, rootDir := newTestRoot(t)
	// Internal temp -> user destination (no-replace).
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", ".ownmesh-part-abc"), []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.RenameNoReplace("Documents", ".ownmesh-part-abc", "published.txt"); err != nil {
		t.Fatalf("RenameNoReplace: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(rootDir, "Documents", "published.txt")); string(got) != "new" {
		t.Fatalf("published content = %q", got)
	}
	if _, err := os.Stat(filepath.Join(rootDir, "Documents", ".ownmesh-part-abc")); !os.IsNotExist(err) {
		t.Fatalf("temp still exists after rename")
	}
	// Existing destination is never overwritten.
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", ".ownmesh-part-def"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := r.RenameNoReplace("Documents", ".ownmesh-part-def", "published.txt")
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != "destination_exists" {
		t.Fatalf("rename over existing: %v, want destination_exists", err)
	}
	if got, _ := os.ReadFile(filepath.Join(rootDir, "Documents", "published.txt")); string(got) != "new" {
		t.Fatalf("existing destination overwritten: %q", got)
	}
	// Cross-directory no-replace rename of a regular file.
	if err := r.RenameRelNoReplace("Documents/published.txt", "Documents/sub/moved.txt"); err != nil {
		t.Fatalf("RenameRelNoReplace: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(rootDir, "Documents", "sub", "moved.txt")); string(got) != "new" {
		t.Fatalf("moved content = %q", got)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", "sub", "other.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = r.RenameRelNoReplace("Documents/sub/other.txt", "Documents/sub/moved.txt")
	if !errors.As(err, &pe) || pe.Code != "destination_exists" {
		t.Fatalf("cross-dir rename over existing: %v", err)
	}
	// User paths reject internal names.
	if err := r.RenameRelNoReplace("Documents/sub/other.txt", "Documents/.ownmesh-part-z"); err == nil {
		t.Fatalf("user rename accepted internal destination")
	}
}

func TestMkdirAndRemove(t *testing.T) {
	r, rootDir := newTestRoot(t)
	if err := r.Mkdir("Documents/newdir", 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(rootDir, "Documents", "newdir")); err != nil || !fi.IsDir() {
		t.Fatalf("Mkdir did not create directory")
	}
	if err := r.Mkdir("Documents/newdir", 0o755); err == nil {
		t.Fatalf("Mkdir existing accepted")
	}
	if err := r.Mkdir("Documents/.ownmesh-part-x", 0o755); err == nil {
		t.Fatalf("Mkdir internal name accepted")
	}
	if err := r.Mkdir("Missing/x", 0o755); err == nil {
		t.Fatalf("Mkdir under missing parent accepted")
	}
	if err := r.HostRemove("Documents/newdir"); err != nil {
		t.Fatalf("HostRemove empty dir: %v", err)
	}
	if err := r.HostRemove("Documents"); err == nil {
		t.Fatalf("removing non-empty directory succeeded")
	} else {
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != "directory_not_empty" {
			t.Fatalf("non-empty dir error = %v", err)
		}
	}
}

func TestListingFilter(t *testing.T) {
	if ValidEntryName(".ssh") || ValidEntryName(".ownmesh-part-x") || ValidEntryName(".ownmesh-trash") || ValidEntryName("CON") || ValidEntryName("a:b") || ValidEntryName("ok.") {
		t.Fatalf("invalid entry name passed filter")
	}
	if !ValidEntryName("hello.txt") || !ValidEntryName("subdir") {
		t.Fatalf("valid entry name rejected")
	}
}
