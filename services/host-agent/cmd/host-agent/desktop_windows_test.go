package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"ownmesh/services/host-agent/internal/config"
)

func TestDesktopDirectoryCase(t *testing.T) {
	path, base, data := downloadedConfig(t)
	saveDownload(t, path, data)
	cfg, err := desktopConfig(path, strings.ToLower(base))
	if err != nil {
		t.Fatal(err)
	}
	cfg.FilesRoot = base
	if err := prepareHost(cfg, path, filepath.Join(t.TempDir(), "app.exe"), false); err == nil {
		t.Fatal("accepted a share containing the profile under different case")
	}
}

func TestDesktopDirectoryShortName(t *testing.T) {
	// A runner's TEMP can include a short user name even when its work
	// volume does not generate short names. Probe ProgramData read-only.
	root := filepath.Dir(filepath.Dir(installationState))
	if _, err := os.Stat(root); err != nil {
		t.Skip("standard ProgramData path unavailable")
	}
	name, err := windows.UTF16PtrFromString(root)
	if err != nil {
		t.Fatal(err)
	}
	var buf [windows.MAX_PATH]uint16
	n, err := windows.GetShortPathName(name, &buf[0], uint32(len(buf)))
	short := windows.UTF16ToString(buf[:])
	if err != nil || n == 0 || n >= uint32(len(buf)) || strings.EqualFold(root, short) {
		t.Skip("8.3 alias unavailable")
	}
	if !plainDirectory(short) || !protectedShare(short) {
		t.Fatal("expected a real directory protected from sharing via its 8.3 alias")
	}
	cfg := &config.Config{FilesRoot: short, StateDir: installationState}
	if err := prepareHost(cfg, "", "", false); err == nil {
		t.Fatal("short share name bypassed state overlap check")
	}
}
