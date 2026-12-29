package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"ownmesh/services/host-agent/internal/canonjson"
	"ownmesh/services/host-agent/internal/config"
	"ownmesh/services/host-agent/internal/identity"
	"ownmesh/services/host-agent/internal/policy"
	"ownmesh/services/host-agent/internal/store"
)

// Only console downloads are accepted by the bundled launchers. The normal
// -config path remains available for custom installations and helper programs.
func loadDesktop(path string) (*config.Config, error) {
	base, err := desktopBase()
	if err != nil {
		return nil, err
	}
	for _, installed := range []string{installationConfig, installationState} {
		if _, err := os.Lstat(installed); !os.IsNotExist(err) {
			return nil, fmt.Errorf("cannot rule out an existing installation at %q, use the manual start instructions in README.md", installed)
		}
	}
	return desktopConfig(path, base)
}

func meshAddress(ip netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(ip) ||
		netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(ip)
}

func desktopConfig(path, base string) (*config.Config, error) {
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("put a regular host-agent.json file from your console next to the launcher")
	}
	data, err := store.ReadFileStrict(path, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("put the downloaded host-agent.json next to the launcher: %w", err)
	}
	var fields map[string]json.RawMessage
	if err := canonjson.DecodeStrict(data, &fields); err != nil {
		return nil, err
	}
	for name := range fields {
		switch name {
		case "listen", "host_key_path", "state_dir", "policy_keys_file", "internal_origin", "internal_address",
			"target_id", "target_name", "vnc_backend", "files_root", "initial_pins", "max_policy_ttl":
		default:
			return nil, errors.New("custom configuration requires manual startup, see README.md")
		}
	}
	cfg := new(config.Config)
	if err := canonjson.DecodeStrict(data, cfg); err != nil {
		return nil, err
	}
	if cfg.StateDir != installationState || cfg.HostKeyPath != filepath.Join(installationState, "host_key") ||
		cfg.PolicyKeysFile != filepath.Join(installationState, "policy-keys.json") {
		return nil, errors.New("download the host configuration for this operating system")
	}
	addr, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || !meshAddress(addr.Addr()) || addr.Port() != 22380 ||
		cfg.VNCBackend != "tcp://127.0.0.1:5900" || !strings.HasPrefix(cfg.InternalOrigin, "https://") ||
		(cfg.InternalAddress != nil && !meshAddress(*cfg.InternalAddress)) {
		return nil, errors.New("expected console mesh addresses, HTTPS and loopback VNC")
	}
	if len(cfg.InitialPins.HostPolicyKeys) == 0 {
		return nil, policy.ErrNoInitialPins
	}
	if _, err := convertKeys(cfg.InitialPins.HostPolicyKeys, policy.PurposeHostPolicy); err != nil {
		return nil, err
	}
	if _, err := convertKeys(cfg.InitialPins.PasswordTicketKeys, policy.PurposePasswordTicket); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(base) || !plainDirectory(base) {
		return nil, errors.New("a local desktop profile directory is required")
	}
	cfg.StateDir = filepath.Join(base, desktopFolder)
	cfg.HostKeyPath = filepath.Join(cfg.StateDir, "host_key")
	cfg.PolicyKeysFile = filepath.Join(cfg.StateDir, "policy-keys.json")
	if err := cfg.Finalize(); err != nil {
		return nil, err
	}
	if protectedShare(cfg.FilesRoot) || !plainDirectory(cfg.FilesRoot) {
		return nil, errors.New("choose an existing dedicated local folder outside the installation and server data")
	}
	if !writableShare(cfg.FilesRoot) {
		return nil, errors.New("choose a folder writable by your desktop account")
	}
	if err := checkDesktopState(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Reject redirected folders before computing the share/state relationship.
func plainDirectory(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return false
	}
	real, err := filepath.EvalSymlinks(path)
	return err == nil && filepath.Clean(path) == real
}

func desktopBinding(cfg *config.Config) []byte {
	// A replacement download may update the control IP or public pins, but
	// must never silently publish another folder or reassign a host identity.
	data, _ := json.Marshal([]string{cfg.TargetID, cfg.InternalOrigin, cfg.FilesRoot})
	return data
}

func checkDesktopState(cfg *config.Config) error {
	if _, err := os.Lstat(cfg.StateDir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if !plainDirectory(cfg.StateDir) || !privateDirectory(cfg.StateDir) {
		return errors.New("desktop state must be a private directory without links")
	}
	entries, err := os.ReadDir(cfg.StateDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("unexpected link in desktop state")
		}
	}
	saved, err := store.ReadFileStrict(filepath.Join(cfg.StateDir, "desktop.json"), 8192)
	if err != nil || !bytes.Equal(saved, desktopBinding(cfg)) {
		return errors.New("existing desktop state does not match this device, controller and shared folder. Keep the original configuration")
	}
	if info, err := os.Lstat(cfg.HostKeyPath); err != nil || !info.Mode().IsRegular() {
		return errors.New("desktop host key missing, restore the original state")
	}
	return nil
}

func desktopIdentity(cfg *config.Config) (*identity.HostKey, error) {
	// Only an exclusive, new directory permits key creation. A second launch
	// must never replace a key, even while the first one is being created.
	err := os.Mkdir(cfg.StateDir, 0o700)
	if os.IsExist(err) {
		if err := checkDesktopState(cfg); err != nil {
			return nil, err
		}
		return identity.Load(cfg.HostKeyPath)
	}
	if err != nil {
		return nil, err
	}
	if err := store.EnsureDir(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	if !privateDirectory(cfg.StateDir) {
		return nil, errors.New("cannot secure the desktop state directory")
	}
	key, err := identity.LoadOrCreate(cfg.HostKeyPath)
	if err != nil {
		return nil, err
	}
	if err := store.WriteFileAtomic(filepath.Join(cfg.StateDir, "desktop.json"), desktopBinding(cfg), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func confirmDesktop(cfg *config.Config, key *identity.HostKey, in io.Reader, out io.Writer) bool {
	fmt.Fprintf(out, "OwnMesh  %s\nShared folder / 共享目录  %s\n", cfg.TargetName, cfg.FilesRoot)
	if _, err := os.Stat(cfg.PolicyKeysFile); err == nil {
		fmt.Fprintln(out, "Press Ctrl+C to stop sharing. 按 Ctrl+C 停止共享。")
		return true
	}
	fmt.Fprintf(out, "ssh_host_fingerprint=%s\n", key.FingerprintPolicy())
	fmt.Fprintln(out, "Register the line above in the console, then press Enter to start. Ctrl+C stops sharing.")
	fmt.Fprintln(out, "将上面整行粘贴到管理台登记，确认共享目录后按回车启动。按 Ctrl+C 停止共享。")
	line, err := bufio.NewReader(in).ReadString('\n')
	return err == nil && strings.TrimSpace(line) == ""
}
