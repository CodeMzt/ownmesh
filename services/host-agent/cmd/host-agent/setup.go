package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"ownmesh/services/host-agent/internal/config"
)

func prepareHost(cfg *config.Config, configPath, exe string, clipboard bool) error {
	if clipboard {
		if cfg.ClipboardHelper == "" {
			name := "ownmesh-clipboard-linux"
			if runtime.GOOS == "windows" {
				name = "ownmesh-clipboard.exe"
			}
			cfg.ClipboardHelper = filepath.Join(filepath.Dir(exe), name)
		}
		info, err := os.Stat(cfg.ClipboardHelper)
		if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0) {
			return fmt.Errorf("install the executable clipboard helper at %q or omit -clipboard", cfg.ClipboardHelper)
		}
	}

	// Refuse a dangerous share before creating the host key or starting any
	// helper. Check both the installed path and its resolved destination.
	root, err := resolvePath(cfg.FilesRoot)
	if err != nil {
		return err
	}
	if filepath.Dir(root) == root {
		return errors.New("files_root must be a dedicated folder, not a filesystem root")
	}
	for _, path := range []string{cfg.StateDir, cfg.HostKeyPath, cfg.PolicyKeysFile, configPath,
		exe, cfg.ClipboardHelper, cfg.RotateHelper, cfg.AuditFile, cfg.VNCPasswordFile} {
		if path == "" {
			continue
		}
		resolved, err := resolvePath(path)
		if err != nil {
			return err
		}
		if contains(cfg.FilesRoot, path) || contains(root, resolved) || (path == cfg.StateDir && contains(resolved, root)) {
			return fmt.Errorf("choose a separate files_root: overlaps host-agent path %q", path)
		}
	}
	return nil
}

func contains(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && filepath.IsLocal(rel)
}

// First boot can precede creation of the share and state directories.
// Resolve existing ancestors, including redirected profiles on Windows.
func resolvePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	var suffix string
	for {
		real, err := filepath.EvalSymlinks(abs)
		if err == nil {
			return filepath.Join(real, suffix), nil
		}
		if !os.IsNotExist(err) || filepath.Dir(abs) == abs {
			return "", err
		}
		suffix = filepath.Join(filepath.Base(abs), suffix)
		abs = filepath.Dir(abs)
	}
}
