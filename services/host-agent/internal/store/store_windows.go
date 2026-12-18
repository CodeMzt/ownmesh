//go:build windows

package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	errReparsePoint            = errors.New("store: path contains a reparse point")
	errDirectoryOwnerUntrusted = errors.New("store: directory owner is not trusted")
)

// getSecurityInfoForHandle is a test seam for verifying fail-closed handling
// of a pre-existing directory whose owner is an untrusted SID.
var getSecurityInfoForHandle = windows.GetSecurityInfo

// ensureDirPlatform creates dir (and any missing parents) with a protected
// restricted DACL, then re-applies that DACL to dir itself so an existing
// directory with a broader inherited ACL is tightened as well.
func ensureDirPlatform(dir string, perm os.FileMode) error {
	clean := filepath.Clean(dir)
	if err := mkdirAllRestricted(clean); err != nil {
		return err
	}
	if err := tightenDirDACL(clean); err != nil {
		return &os.PathError{Op: "setdacl", Path: clean, Err: err}
	}
	return os.Chmod(clean, perm)
}

// currentProcessUserSID returns the SID of the user the process token runs
// as. It never resolves account names, so it works for domain, local,
// service, and virtual service accounts in restricted environments.
func currentProcessUserSID() (*windows.SID, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return nil, err
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		return nil, err
	}
	if tu == nil || tu.User.Sid == nil {
		return nil, errors.New("store: process token has no user SID")
	}
	return tu.User.Sid.Copy()
}

// restrictedPrincipalSIDs returns SYSTEM, Administrators, and the current
// process user SID, de-duplicated (for example when running as SYSTEM).
func restrictedPrincipalSIDs() ([]*windows.SID, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	user, err := currentProcessUserSID()
	if err != nil {
		return nil, err
	}
	sids := []*windows.SID{system, admins}
	if !user.Equals(system) && !user.Equals(admins) {
		sids = append(sids, user)
	}
	return sids, nil
}

// restrictedSDDL builds a protected DACL (D:P, no inherited ACEs) that
// grants full control only to SYSTEM, Administrators, and the current
// process user. Directories also propagate those explicit ACEs to children,
// while every file written by this package is created with its own protected
// DACL.
func restrictedSDDL(inherit bool) (string, error) {
	sids, err := restrictedPrincipalSIDs()
	if err != nil {
		return "", err
	}
	aceFlags := ""
	if inherit {
		aceFlags = "OICI"
	}
	var b strings.Builder
	b.WriteString("D:P")
	for _, sid := range sids {
		s := sid.String()
		if s == "" {
			return "", errors.New("store: failed to format SID")
		}
		fmt.Fprintf(&b, "(A;%s;FA;;;%s)", aceFlags, s)
	}
	// Restrict implicit owner rights too: ownership alone must not grant
	// WRITE_DAC or data write/delete access.  The process principal still has
	// its explicit FA ACE above; untrusted owners are rejected before this
	// DACL is applied.
	fmt.Fprintf(&b, "(A;%s;0x00120080;;;S-1-3-4)", aceFlags)
	return b.String(), nil
}

func restrictedSecurityDescriptor(inherit bool) (*windows.SECURITY_DESCRIPTOR, error) {
	sddl, err := restrictedSDDL(inherit)
	if err != nil {
		return nil, err
	}
	return windows.SecurityDescriptorFromString(sddl)
}

func createDirRestricted(path string) error {
	sd, err := restrictedSecurityDescriptor(true)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	err = windows.CreateDirectory(p, &sa)
	runtime.KeepAlive(sd)
	return err
}

func mkdirAllRestricted(dir string) error {
	clean := filepath.Clean(dir)
	if err := rejectReparsePath(clean); err != nil {
		return err
	}
	parent := filepath.Dir(clean)
	if parent == clean {
		return nil
	}
	if err := mkdirAllRestricted(parent); err != nil {
		return err
	}
	if err := createDirRestricted(clean); err != nil {
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			h, oerr := openDirectoryNoReparse(clean, windows.FILE_READ_ATTRIBUTES)
			if oerr != nil {
				return oerr
			}
			_ = windows.CloseHandle(h)
			return nil
		}
		return &os.PathError{Op: "mkdir", Path: clean, Err: err}
	}
	return nil
}

// rejectReparsePath rejects symlink/junction/reparse points at every existing
// path component from the volume root down through path itself.  Missing
// trailing components are fine (they will be created), and callers still
// operate on an OPEN_REPARSE_POINT directory handle for security changes.
func rejectReparsePath(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	vol := filepath.VolumeName(abs)
	root := vol + string(filepath.Separator)
	rest := strings.TrimLeft(strings.TrimPrefix(abs, vol), `\/`)
	if rest == "" {
		return nil
	}
	current := root
	for _, part := range strings.Split(rest, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		p, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return &os.PathError{Op: "open", Path: current, Err: err}
		}
		h, err := windows.CreateFile(
			p,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return nil
			}
			return &os.PathError{Op: "open", Path: current, Err: err}
		}
		var info windows.ByHandleFileInformation
		infoErr := windows.GetFileInformationByHandle(h, &info)
		_ = windows.CloseHandle(h)
		if infoErr != nil {
			return &os.PathError{Op: "open", Path: current, Err: infoErr}
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return &os.PathError{Op: "open", Path: current, Err: errReparsePoint}
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return &os.PathError{Op: "open", Path: current, Err: syscall.ENOTDIR}
		}
	}
	return nil
}

func openDirectoryNoReparse(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: path, Err: errReparsePoint}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, &os.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
	}
	return h, nil
}

func validateDirectoryOwner(owner *windows.SID) error {
	if owner == nil {
		return errDirectoryOwnerUntrusted
	}
	sids, err := restrictedPrincipalSIDs()
	if err != nil {
		return err
	}
	for _, sid := range sids {
		if owner.Equals(sid) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", errDirectoryOwnerUntrusted, owner.String())
}

func tightenDirDACL(dir string) error {
	if err := rejectReparsePath(dir); err != nil {
		return err
	}
	h, err := openDirectoryNoReparse(dir, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sdInfo, err := getSecurityInfoForHandle(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sdInfo.Owner()
	if err != nil {
		return err
	}
	if err := validateDirectoryOwner(owner); err != nil {
		return err
	}
	sd, err := restrictedSecurityDescriptor(true)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("store: restricted security descriptor has an empty DACL")
	}
	err = windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
	runtime.KeepAlive(sd)
	return err
}

// createRestrictedTemp creates a new exclusive temp file inside dir. The
// restricted protected DACL is supplied to CreateFileW as part of creation,
// so the file never exists with a broader or inherited ACL before content is
// written.
func createRestrictedTemp(dir string) (*os.File, string, error) {
	if err := rejectReparsePath(dir); err != nil {
		return nil, "", err
	}
	sd, err := restrictedSecurityDescriptor(false)
	if err != nil {
		return nil, "", err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	for attempt := 0; attempt < 100; attempt++ {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, "", err
		}
		name := filepath.Join(dir, tempFilePrefix+hex.EncodeToString(random[:]))
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return nil, "", err
		}
		h, err := windows.CreateFile(
			p,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0, // exclusive while the temp file is open
			&sa,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		runtime.KeepAlive(sd)
		if err == nil {
			f := os.NewFile(uintptr(h), name)
			if f == nil {
				_ = windows.CloseHandle(h)
				return nil, "", errors.New("store: invalid temp file handle")
			}
			return f, name, nil
		}
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			continue
		}
		return nil, "", &os.PathError{Op: "create", Path: name, Err: err}
	}
	return nil, "", errors.New("store: exhausted temp file name attempts")
}

func writeAndSyncTemp(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("store: write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("store: fsync temp: %w", err)
	}
	return nil
}

func moveFileReplace(from, to string) error {
	if err := rejectReparsePath(filepath.Dir(from)); err != nil {
		return err
	}
	if err := rejectReparsePath(filepath.Dir(to)); err != nil {
		return err
	}
	fromPtr, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toPtr, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(
		fromPtr,
		toPtr,
		windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH,
	)
}

func writeFileAtomicPlatform(path string, data []byte, perm os.FileMode) error {
	return writeFileAtomicWindowsWith(path, data, perm, writeAndSyncTemp)
}

// writeFileAtomicWindowsWith is the Windows atomic replacement path with an
// injectable temp write step for failure-path tests.
func writeFileAtomicWindowsWith(path string, data []byte, perm os.FileMode, writeTemp func(*os.File, []byte) error) error {
	dir := filepath.Dir(path)
	if err := ensureDirPlatform(dir, 0o700); err != nil {
		return fmt.Errorf("store: create dir: %w", err)
	}
	tmp, tmpName, err := createRestrictedTemp(dir)
	if err != nil {
		return fmt.Errorf("store: create temp: %w", err)
	}
	closed := false
	renamed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := writeTemp(tmp, data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		closed = true
		return fmt.Errorf("store: close temp: %w", err)
	}
	closed = true
	if err := moveFileReplace(tmpName, path); err != nil {
		return fmt.Errorf("store: rename: %w", &os.LinkError{Op: "rename", Old: tmpName, New: path, Err: err})
	}
	renamed = true
	// Best-effort tighten attributes on the final path (umask independent).
	_ = os.Chmod(path, perm)
	return nil
}

// SyncDir flushes the directory so a preceding replace is durable. Directory
// handles must be opened with FILE_FLAG_BACKUP_SEMANTICS and write access for
// FlushFileBuffers to succeed. If the filesystem or ACL does not permit
// flushing a directory handle, the refresh is best-effort: files are already
// flushed with FlushFileBuffers before close (os.File.Sync) and replacement
// uses MOVEFILE_WRITE_THROUGH.
func SyncDir(dir string) error {
	if err := rejectReparsePath(dir); err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		if syncDirBestEffortErr(err) {
			return nil
		}
		return &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer windows.CloseHandle(h)
	if err := windows.FlushFileBuffers(h); err != nil {
		if syncDirBestEffortErr(err) {
			return nil
		}
		return &os.PathError{Op: "flush", Path: dir, Err: err}
	}
	return nil
}

func syncDirBestEffortErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_INVALID_FUNCTION) ||
		errors.Is(err, windows.ERROR_NOT_SUPPORTED) ||
		errors.Is(err, windows.ERROR_INVALID_HANDLE)
}
