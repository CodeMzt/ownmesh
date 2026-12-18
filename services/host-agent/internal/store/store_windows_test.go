//go:build windows

// SPDX-License-Identifier: GPL-3.0-or-later

package store

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func testWellKnownSID(t *testing.T, sidType windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(sidType)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(%d): %v", sidType, err)
	}
	return sid
}

func testTokenUserSID(t *testing.T) *windows.SID {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	if tu == nil || tu.User.Sid == nil {
		t.Fatal("process token has no user SID")
	}
	sid, err := tu.User.Sid.Copy()
	if err != nil {
		t.Fatalf("Copy SID: %v", err)
	}
	return sid
}

// assertRestrictedDACL reads the on-disk security descriptor and verifies it
// has a protected DACL (inheritance disabled) containing only explicit
// access-allowed ACEs for SYSTEM, Administrators, and the current process
// user. Users, Everyone, Authenticated Users, and Anonymous must not appear.
func assertRestrictedDACL(t *testing.T, path string, isDir bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	if !sd.IsValid() {
		t.Fatalf("invalid security descriptor for %s", path)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("GetSecurityDescriptorControl(%s): %v", path, err)
	}
	if control&windows.SE_DACL_PRESENT == 0 {
		t.Fatalf("%s has no DACL (control=0x%x)", path, control)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s DACL is not protected (control=0x%x)", path, control)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL(%s): %v", path, err)
	}
	if dacl == nil || dacl.AceCount == 0 {
		t.Fatalf("%s has a nil or empty DACL", path)
	}
	type principal struct {
		name string
		sid  *windows.SID
		seen bool
	}
	allowed := []*principal{
		{name: "SYSTEM", sid: testWellKnownSID(t, windows.WinLocalSystemSid)},
		{name: "Administrators", sid: testWellKnownSID(t, windows.WinBuiltinAdministratorsSid)},
		{name: "current user", sid: testTokenUserSID(t)},
	}
	ownerRights, err := windows.StringToSid("S-1-3-4")
	if err != nil {
		t.Fatalf("owner-rights SID: %v", err)
	}
	forbidden := []*principal{
		{name: "Users", sid: testWellKnownSID(t, windows.WinBuiltinUsersSid)},
		{name: "Everyone", sid: testWellKnownSID(t, windows.WinWorldSid)},
		{name: "Authenticated Users", sid: testWellKnownSID(t, windows.WinAuthenticatedUserSid)},
		{name: "Anonymous", sid: testWellKnownSID(t, windows.WinAnonymousSid)},
	}
	ownerRightsSeen := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("GetAce(%s, %d): %v", path, i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("%s ACE %d has type %d, want access-allowed", path, i, ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			t.Fatalf("%s ACE %d is inherited (flags=0x%x)", path, i, ace.Header.AceFlags)
		}
		inheritFlags := uint8(windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
		if isDir {
			if ace.Header.AceFlags&inheritFlags != inheritFlags {
				t.Fatalf("%s directory ACE %d lacks OICI inheritance flags (flags=0x%x)", path, i, ace.Header.AceFlags)
			}
		} else if ace.Header.AceFlags&inheritFlags != 0 {
			t.Fatalf("%s file ACE %d has inheritance flags=0x%x", path, i, ace.Header.AceFlags)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			t.Fatalf("%s ACE %d has an invalid SID", path, i)
		}
		if sid.Equals(ownerRights) {
			if uint32(ace.Mask)&windows.WRITE_DAC != 0 ||
				uint32(ace.Mask)&windows.FILE_WRITE_DATA != 0 ||
				uint32(ace.Mask)&windows.DELETE != 0 {
				t.Fatalf("%s OWNER RIGHTS ACE %d grants excessive rights mask=0x%x", path, i, ace.Mask)
			}
			ownerRightsSeen = true
			continue
		}
		requiredAccess := uint32(windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.DELETE)
		if uint32(ace.Mask)&requiredAccess != requiredAccess {
			t.Fatalf("%s ACE %d mask=0x%x lacks read/write/delete access", path, i, ace.Mask)
		}
		for _, f := range forbidden {
			if sid.Equals(f.sid) {
				t.Fatalf("%s contains forbidden ACE for %s (%s)", path, f.name, sid.String())
			}
		}
		matched := false
		for _, a := range allowed {
			if sid.Equals(a.sid) {
				a.seen = true
				matched = true
			}
		}
		if !matched {
			t.Fatalf("%s contains unexpected ACE for SID %s (mask=0x%x flags=0x%x)", path, sid.String(), ace.Mask, ace.Header.AceFlags)
		}
	}
	for _, a := range allowed {
		if !a.seen {
			t.Fatalf("%s is missing allow ACE for %s (%s)", path, a.name, a.sid.String())
		}
	}
	if !ownerRightsSeen {
		t.Fatalf("%s is missing restricted OWNER RIGHTS ACE", path)
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), tempFilePrefix) {
			t.Fatalf("leftover temp file in %s: %s", dir, ent.Name())
		}
	}
}

func TestWindowsEnsureDirRestrictedDACL(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "OwnMesh", "host-agent")
	if err := EnsureDir(dir, 0o700); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	assertRestrictedDACL(t, dir, true)
	assertRestrictedDACL(t, filepath.Dir(dir), true)

	// Re-running against an existing restricted directory must succeed.
	if err := EnsureDir(dir, 0o700); err != nil {
		t.Fatalf("EnsureDir (existing): %v", err)
	}
	assertRestrictedDACL(t, dir, true)

	// A pre-existing directory with inherited ACEs is tightened.
	loose := filepath.Join(base, "loose")
	if err := os.MkdirAll(loose, 0o700); err != nil {
		t.Fatalf("MkdirAll(loose): %v", err)
	}
	if err := EnsureDir(loose, 0o700); err != nil {
		t.Fatalf("EnsureDir(loose): %v", err)
	}
	assertRestrictedDACL(t, loose, true)
}

func TestWindowsWriteFileAtomicRestrictedDACL(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	path := filepath.Join(dir, "policy-keys.json")
	data := []byte("{\"schema_version\":1,\"host_policy_keys\":[],\"password_ticket_keys\":[],\"last_policy_revision\":7}\n")
	if err := WriteFileAtomic(path, data, 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("content = %q, want %q", got, data)
	}
	assertRestrictedDACL(t, path, false)
	assertRestrictedDACL(t, dir, true)
	assertNoTempFiles(t, dir)
}

func TestWindowsTempFileRestrictedBeforeWrite(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	f, name, err := createRestrictedTemp(dir)
	if err != nil {
		t.Fatalf("createRestrictedTemp: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
		_ = os.Remove(name)
	}()
	if !strings.HasPrefix(filepath.Base(name), tempFilePrefix) {
		t.Fatalf("temp name %q lacks prefix %q", name, tempFilePrefix)
	}
	if filepath.Dir(name) != dir {
		t.Fatalf("temp dir = %q, want %q", filepath.Dir(name), dir)
	}
	// The DACL is already restricted before any sensitive bytes are written.
	assertRestrictedDACL(t, name, false)
	payload := []byte("{\"pin\":\"sensitive-state\"}\n")
	if _, err := f.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := f.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	closed = true
	assertRestrictedDACL(t, name, false)
	got, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("ReadFile(temp): %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("temp content = %q, want %q", got, payload)
	}
}

func TestWindowsWriteFileAtomicRenameReplace(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	path := filepath.Join(dir, "policy-keys.json")
	oldData := []byte("{\"revision\":0,\"marker\":\"old\"}\n")
	newData := append([]byte("{\"revision\":1,\"marker\":\"new\",\"padding\":\""), bytes.Repeat([]byte("0123456789abcdef"), 4096)...)
	newData = append(newData, []byte("\"}\n")...)

	if err := WriteFileAtomic(path, oldData, 0o600); err != nil {
		t.Fatalf("initial WriteFileAtomic: %v", err)
	}
	alias := filepath.Join(dir, "old-link.json")
	if err := os.Link(path, alias); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if err := WriteFileAtomic(path, newData, 0o600); err != nil {
		t.Fatalf("replacement WriteFileAtomic: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(path): %v", err)
	}
	if !bytes.Equal(got, newData) {
		t.Fatalf("replaced content length=%d, want length=%d and identical bytes", len(got), len(newData))
	}
	// The hard link still sees the old file, proving replacement was a rename
	// and not an in-place rewrite.
	gotOld, err := os.ReadFile(alias)
	if err != nil {
		t.Fatalf("ReadFile(alias): %v", err)
	}
	if !bytes.Equal(gotOld, oldData) {
		t.Fatalf("old alias content = %q, want %q", gotOld, oldData)
	}
	assertRestrictedDACL(t, path, false)
	assertRestrictedDACL(t, alias, false)
	assertNoTempFiles(t, dir)

	// Replacing a pre-existing file whose DACL came from directory
	// inheritance must result in the protected restricted DACL.
	existing := filepath.Join(dir, "pre-existing.json")
	if err := os.WriteFile(existing, oldData, 0o600); err != nil {
		t.Fatalf("WriteFile(existing): %v", err)
	}
	if err := WriteFileAtomic(existing, newData, 0o600); err != nil {
		t.Fatalf("WriteFileAtomic(existing): %v", err)
	}
	gotExisting, err := os.ReadFile(existing)
	if err != nil {
		t.Fatalf("ReadFile(existing): %v", err)
	}
	if !bytes.Equal(gotExisting, newData) {
		t.Fatalf("existing replaced content length=%d, want length=%d", len(gotExisting), len(newData))
	}
	assertRestrictedDACL(t, existing, false)
	assertNoTempFiles(t, dir)
}

func TestWindowsWriteFileAtomicFailureCleanup(t *testing.T) {
	t.Run("target is directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := EnsureDir(dir, 0o700); err != nil {
			t.Fatalf("EnsureDir: %v", err)
		}
		target := filepath.Join(dir, "target")
		if err := os.Mkdir(target, 0o700); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		err := WriteFileAtomic(target, []byte("new-state"), 0o600)
		if err == nil {
			t.Fatal("expected rename failure when target is a directory")
		}
		var linkErr *os.LinkError
		if !errors.As(err, &linkErr) || linkErr.Op != "rename" || linkErr.New != target || filepath.Dir(linkErr.Old) != dir {
			t.Fatalf("expected same-directory rename LinkError for %s, got %v", target, err)
		}
		st, serr := os.Stat(target)
		if serr != nil || !st.IsDir() {
			t.Fatalf("target directory changed: stat err=%v", serr)
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("target is read-only", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := EnsureDir(dir, 0o700); err != nil {
			t.Fatalf("EnsureDir: %v", err)
		}
		target := filepath.Join(dir, "policy-keys.json")
		oldData := []byte("old-state")
		if err := WriteFileAtomic(target, oldData, 0o600); err != nil {
			t.Fatalf("initial WriteFileAtomic: %v", err)
		}
		if err := os.Chmod(target, 0o444); err != nil {
			t.Fatalf("Chmod read-only: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o600) })
		err := WriteFileAtomic(target, []byte("new-state"), 0o600)
		if err == nil {
			t.Fatal("expected replace of read-only target to fail")
		}
		var linkErr *os.LinkError
		if !errors.As(err, &linkErr) || linkErr.Op != "rename" || linkErr.New != target || filepath.Dir(linkErr.Old) != dir {
			t.Fatalf("expected same-directory rename LinkError for %s, got %v", target, err)
		}
		got, rerr := os.ReadFile(target)
		if rerr != nil || !bytes.Equal(got, oldData) {
			t.Fatalf("read-only target changed: data=%q err=%v", got, rerr)
		}
		assertRestrictedDACL(t, target, false)
		assertNoTempFiles(t, dir)
	})

	t.Run("temp write failure", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if err := EnsureDir(dir, 0o700); err != nil {
			t.Fatalf("EnsureDir: %v", err)
		}
		target := filepath.Join(dir, "policy-keys.json")
		oldData := []byte("old-state")
		if err := WriteFileAtomic(target, oldData, 0o600); err != nil {
			t.Fatalf("initial WriteFileAtomic: %v", err)
		}
		injected := errors.New("injected temp write failure")
		err := writeFileAtomicWindowsWith(target, []byte("new-state"), 0o600, func(*os.File, []byte) error {
			return injected
		})
		if !errors.Is(err, injected) {
			t.Fatalf("expected injected write failure, got %v", err)
		}
		got, rerr := os.ReadFile(target)
		if rerr != nil || !bytes.Equal(got, oldData) {
			t.Fatalf("target changed after failed temp write: data=%q err=%v", got, rerr)
		}
		assertRestrictedDACL(t, target, false)
		assertNoTempFiles(t, dir)
	})
}

func TestWindowsSyncDirFlushesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := EnsureDir(dir, 0o700); err != nil {
		t.Fatalf("EnsureDir: %v", err)
	}
	if err := WriteFileAtomic(filepath.Join(dir, "state.json"), []byte("state"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir(%q): %v", dir, err)
	}
	// A no-op implementation would return nil here.
	if err := SyncDir(filepath.Join(dir, "missing-dir")); err == nil {
		t.Fatal("SyncDir on a missing directory returned nil")
	}
}

func testDACLDescriptorString(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	return sd.String()
}

func testMakeJunction(t *testing.T, link, target string) {
	t.Helper()
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J %s -> %s: %v: %s", link, target, err, out)
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func TestWindowsReparsePointDirectoryRejectedWithoutTargetChanges(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatalf("MkdirAll(victim): %v", err)
	}
	before := testDACLDescriptorString(t, victim)
	link := filepath.Join(base, "link")
	testMakeJunction(t, link, victim)

	if err := EnsureDir(link, 0o700); err == nil || !errors.Is(err, errReparsePoint) {
		t.Fatalf("EnsureDir(junction) error = %v, want reparse-point rejection", err)
	}
	if err := EnsureDir(filepath.Join(link, "OwnMesh"), 0o700); err == nil || !errors.Is(err, errReparsePoint) {
		t.Fatalf("EnsureDir(junction child) error = %v, want reparse-point rejection", err)
	}
	if err := WriteFileAtomic(filepath.Join(link, "state.json"), []byte("x"), 0o600); err == nil || !errors.Is(err, errReparsePoint) {
		t.Fatalf("WriteFileAtomic(junction child) error = %v, want reparse-point rejection", err)
	}
	if after := testDACLDescriptorString(t, victim); after != before {
		t.Fatalf("victim DACL changed through junction: before=%s after=%s", before, after)
	}
	entries, err := os.ReadDir(victim)
	if err != nil {
		t.Fatalf("ReadDir(victim): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("junction operations created entries in victim: %v", entries)
	}
}

func TestWindowsDirectoryOwnerValidationAndFailClosed(t *testing.T) {
	allowed := []*windows.SID{
		testWellKnownSID(t, windows.WinLocalSystemSid),
		testWellKnownSID(t, windows.WinBuiltinAdministratorsSid),
		testTokenUserSID(t),
	}
	for _, sid := range allowed {
		if err := validateDirectoryOwner(sid); err != nil {
			t.Fatalf("validateDirectoryOwner(%s) = %v, want nil", sid, err)
		}
	}
	untrusted := testWellKnownSID(t, windows.WinBuiltinUsersSid)
	if err := validateDirectoryOwner(untrusted); !errors.Is(err, errDirectoryOwnerUntrusted) {
		t.Fatalf("validateDirectoryOwner(Users) = %v, want errDirectoryOwnerUntrusted", err)
	}
	if err := validateDirectoryOwner(nil); !errors.Is(err, errDirectoryOwnerUntrusted) {
		t.Fatalf("validateDirectoryOwner(nil) = %v, want errDirectoryOwnerUntrusted", err)
	}

	// The real local directory owner is the current process user, so inject an
	// untrusted owner descriptor to exercise the handle-based fail-closed path
	// and verify the DACL is not mutated before ownership is accepted.
	untrustedSD, err := windows.SecurityDescriptorFromString("O:BUD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(untrusted owner): %v", err)
	}
	base := t.TempDir()
	dir := filepath.Join(base, "owned")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll(owned): %v", err)
	}
	before := testDACLDescriptorString(t, dir)
	original := getSecurityInfoForHandle
	getSecurityInfoForHandle = func(windows.Handle, windows.SE_OBJECT_TYPE, windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
		return untrustedSD, nil
	}
	defer func() { getSecurityInfoForHandle = original }()
	if err := EnsureDir(dir, 0o700); err == nil || !errors.Is(err, errDirectoryOwnerUntrusted) {
		t.Fatalf("EnsureDir(untrusted owner) error = %v, want errDirectoryOwnerUntrusted", err)
	}
	if after := testDACLDescriptorString(t, dir); after != before {
		t.Fatalf("DACL changed despite untrusted owner: before=%s after=%s", before, after)
	}
}

func TestWindowsWriteFileAtomicWorkspaceUnderJunction(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatalf("MkdirAll(victim): %v", err)
	}
	link := filepath.Join(base, "link")
	testMakeJunction(t, link, victim)

	data := []byte("{\"trash_id\":\"abc\"}\n")
	target := filepath.Join(link, "nested", "meta.json")
	if err := WriteFileAtomicWorkspace(target, data, 0o600); err != nil {
		t.Fatalf("WriteFileAtomicWorkspace under junction: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(victim, "nested", "meta.json"))
	if err != nil {
		t.Fatalf("ReadFile workspace target: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("workspace content = %q, want %q", got, data)
	}
	assertNoTempFiles(t, filepath.Join(victim, "nested"))

	control := filepath.Join(victim, "nested", "control.json")
	if err := os.WriteFile(control, data, 0o600); err != nil {
		t.Fatalf("WriteFile control: %v", err)
	}
	if gotDACL, controlDACL := testDACLDescriptorString(t, filepath.Join(victim, "nested", "meta.json")),
		testDACLDescriptorString(t, control); gotDACL != controlDACL {
		t.Fatalf("workspace write must inherit workspace ACL semantics: got=%s control=%s", gotDACL, controlDACL)
	}

	// State/pin storage keeps rejecting the same reparse ancestor.
	if err := WriteFileAtomic(filepath.Join(link, "strict.json"), []byte("x"), 0o600); err == nil || !errors.Is(err, errReparsePoint) {
		t.Fatalf("state WriteFileAtomic(junction) error = %v, want reparse rejection", err)
	}
	if _, err := os.Stat(filepath.Join(victim, "strict.json")); !os.IsNotExist(err) {
		t.Fatalf("state WriteFileAtomic created a file through the junction")
	}
}

func TestWindowsHandleLevelReparseAndFinalPathValidation(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatalf("MkdirAll(victim): %v", err)
	}
	link := filepath.Join(base, "link")
	testMakeJunction(t, link, victim)

	// Directly exercise the handle-level reparse check without the path-level
	// rejectReparsePath precheck.
	h, err := openDirectoryNoReparse(link, windows.FILE_READ_ATTRIBUTES)
	if err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("openDirectoryNoReparse accepted a junction handle")
	}
	if !errors.Is(err, errReparsePoint) {
		t.Fatalf("openDirectoryNoReparse(junction) error = %v, want errReparsePoint", err)
	}

	// Handle resolves to a different final path than requested: fail closed.
	other := filepath.Join(base, "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatalf("MkdirAll(other): %v", err)
	}
	original := getFinalPathNameForHandle
	getFinalPathNameForHandle = func(windows.Handle) (string, error) {
		return `\\?\` + other, nil
	}
	defer func() { getFinalPathNameForHandle = original }()
	h, err = openDirectoryNoReparse(victim, windows.FILE_READ_ATTRIBUTES)
	if err == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("openDirectoryNoReparse accepted a mismatched final path")
	}
	if !errors.Is(err, errFinalPathMismatch) {
		t.Fatalf("openDirectoryNoReparse mismatch error = %v, want errFinalPathMismatch", err)
	}
}
