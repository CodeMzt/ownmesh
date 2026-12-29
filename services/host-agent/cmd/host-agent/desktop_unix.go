//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	installationConfig = "/etc/ownmesh/host-agent.json"
	installationState  = "/var/lib/ownmesh/host-agent"
	desktopFolder      = ".ownmesh-host"
)

func desktopBase() (string, error) {
	if os.Geteuid() == 0 {
		return "", errors.New("run the launcher as your desktop user without sudo")
	}
	return os.UserHomeDir()
}

func privateDirectory(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().Perm()&0o077 == 0 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

func writableShare(path string) bool {
	return unix.Access(path, unix.R_OK|unix.W_OK|unix.X_OK) == nil
}

func protectedShare(root string) bool {
	for _, dir := range []string{"/srv/ownmesh", "/etc/ownmesh", "/var/lib/ownmesh"} {
		if contains(root, dir) || contains(dir, root) {
			return true
		}
	}
	return false
}
