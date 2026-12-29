package main

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"ownmesh/services/host-agent/internal/store"
)

const (
	installationConfig = "C:\\ProgramData\\OwnMesh\\host-agent.json"
	installationState  = "C:\\ProgramData\\OwnMesh\\host-agent"
	desktopFolder      = "OwnMesh-host"
)

func desktopBase() (string, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return "", errors.New("run the launcher as your desktop user without administrator privileges")
	}
	return os.UserCacheDir()
}

func plainDirectory(path string) bool {
	return len(filepath.VolumeName(path)) == 2 && store.IsPlainDirectory(path)
}

func privateDirectory(path string) bool {
	return len(filepath.VolumeName(path)) == 2 && store.HasPrivateDACL(path)
}

func writableShare(path string) bool {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	const addFile = windows.FILE_WRITE_DATA // FILE_ADD_FILE on a directory
	h, err := windows.CreateFile(name, windows.FILE_LIST_DIRECTORY|addFile,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false
	}
	return windows.CloseHandle(h) == nil
}

func protectedShare(root string) bool {
	dir := filepath.Dir(installationState)
	real, err := filepath.EvalSymlinks(root)
	return err != nil || len(filepath.VolumeName(root)) != 2 || contains(root, dir) || contains(dir, root) ||
		contains(real, dir) || contains(dir, real)
}
