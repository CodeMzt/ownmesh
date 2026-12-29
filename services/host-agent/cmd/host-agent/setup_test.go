package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"ownmesh/services/host-agent/internal/config"
)

func TestDesktopSetup(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "host-agent")
	path := filepath.Join(dir, "host-agent.json")
	cfg := config.Config{StateDir: filepath.Join(dir, "state"), FilesRoot: filepath.Join(dir, "share")}
	name := "ownmesh-clipboard-linux"
	if runtime.GOOS == "windows" {
		name = "ownmesh-clipboard.exe"
	}
	helper := filepath.Join(dir, name)
	if err := prepareHost(&cfg, path, exe, true); err == nil {
		t.Fatal("missing requested helper accepted")
	}
	if err := os.WriteFile(helper, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.ClipboardHelper = ""
	if err := prepareHost(&cfg, path, exe, false); err != nil || cfg.ClipboardHelper != "" {
		t.Fatalf("unexpected default helper %q, err=%v", cfg.ClipboardHelper, err)
	}
	if err := prepareHost(&cfg, path, exe, true); err != nil || cfg.ClipboardHelper != helper {
		t.Fatalf("helper %q, err=%v", cfg.ClipboardHelper, err)
	}
	custom := filepath.Join(dir, "custom")
	if err := os.Rename(helper, custom); err != nil {
		t.Fatal(err)
	}
	cfg.ClipboardHelper = custom
	if err := prepareHost(&cfg, path, exe, true); err != nil || cfg.ClipboardHelper != custom {
		t.Fatalf("configured helper %q, err=%v", cfg.ClipboardHelper, err)
	}
}

func TestRefuseSharedAgentFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Config{StateDir: filepath.Join(dir, "private", "state"), ClipboardHelper: filepath.Join(dir, "bin", "helper")}
	for _, root := range []string{dir, filepath.Join(dir, "private"), cfg.StateDir, filepath.Join(cfg.StateDir, "files"), filepath.Join(dir, "bin")} {
		cfg.FilesRoot = root
		if err := prepareHost(&cfg, filepath.Join(dir, "host-agent.json"), filepath.Join(dir, "host-agent"), false); err == nil {
			t.Fatalf("accepted unsafe share %q", root)
		}
	}
}
