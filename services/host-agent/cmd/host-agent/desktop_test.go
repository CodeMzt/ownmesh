package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func downloadedConfig(t *testing.T) (string, string, map[string]any) {
	t.Helper()
	dir := t.TempDir()
	profile := filepath.Join(dir, "local profile")
	folder := filepath.Join(dir, "共享 Photos")
	for _, path := range []string{profile, folder} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "host-agent.json"), profile, map[string]any{
		"state_dir": installationState, "host_key_path": filepath.Join(installationState, "host_key"),
		"policy_keys_file": filepath.Join(installationState, "policy-keys.json"),
		"listen":           "100.64.0.5:22380", "target_id": "dev_pc", "target_name": "work-pc",
		"internal_origin": "https://internal.example", "internal_address": "100.64.0.2",
		"files_root": folder, "vnc_backend": "tcp://127.0.0.1:5900", "max_policy_ttl": "300s",
		"initial_pins": map[string]any{"host_policy_keys": []map[string]string{{
			"kid": "first", "purpose": "host-policy", "public_key": strings.Repeat("A", 43),
			"not_before": "2026-01-01T00:00:00Z", "not_after": "2030-01-01T00:00:00Z",
		}}},
	}
}

func saveDownload(t *testing.T, path string, data map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDesktopDownloadPreservesIdentityAndSource(t *testing.T) {
	path, base, data := downloadedConfig(t)
	before := saveDownload(t, path, data)
	cfg, err := desktopConfig(path, base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StateDir != filepath.Join(base, desktopFolder) || cfg.PolicyTTL.Seconds() != 300 {
		t.Fatal("unexpected state path or TTL")
	}
	if err := prepareHost(cfg, path, filepath.Join(base, "app"), false); err != nil {
		t.Fatal(err)
	}
	key, err := desktopIdentity(cfg)
	if err != nil || !key.Generated {
		t.Fatalf("create desktop identity: %v", err)
	}
	var prompt bytes.Buffer
	if confirmDesktop(cfg, key, strings.NewReader(""), &prompt) ||
		!strings.Contains(prompt.String(), "ssh_host_fingerprint="+key.FingerprintPolicy()) {
		t.Fatal("first run must show the fingerprint and wait for confirmation")
	}
	if !confirmDesktop(cfg, key, strings.NewReader("\r\n"), io.Discard) {
		t.Fatal("Enter did not continue setup")
	}
	if err := os.WriteFile(cfg.PolicyKeysFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !confirmDesktop(cfg, key, strings.NewReader(""), io.Discard) {
		t.Fatal("asked for registration on restart")
	}
	again, err := desktopIdentity(cfg)
	if err != nil || again.Generated || again.FingerprintPolicy() != key.FingerprintPolicy() {
		t.Fatalf("identity not preserved: %v", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatal("download was changed")
	}
	data["target_id"] = "dev_other"
	saveDownload(t, path, data)
	if _, err := desktopConfig(path, base); err == nil {
		t.Fatal("reassigned the desktop identity")
	}
	data["target_id"] = "dev_pc"
	newShare := t.TempDir()
	data["files_root"] = newShare
	saveDownload(t, path, data)
	if _, err := desktopConfig(path, base); err == nil {
		t.Fatal("silently changed the shared folder")
	}
	if err := os.Remove(cfg.HostKeyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := desktopIdentity(cfg); err == nil {
		t.Fatal("replaced missing key")
	}
}

func TestDesktopRefusesUnsafeTemplate(t *testing.T) {
	for field, value := range map[string]string{
		"host_key_path": "changed", "files_root": "../shared", "listen": "0.0.0.0:22380",
		"internal_origin": "http://127.0.0.1", "internal_address": "192.0.2.5",
		"vnc_backend": "tcp://192.0.2.5:5900", "clipboard_helper": "unexpected",
	} {
		path, base, data := downloadedConfig(t)
		data[field] = value
		saveDownload(t, path, data)
		if _, err := desktopConfig(path, base); err == nil {
			t.Errorf("accepted %s", field)
		}
	}
	if runtime.GOOS == "linux" {
		for _, root := range []string{"/srv", "/srv/ownmesh", "/srv/ownmesh/data", "/etc", "/etc/ownmesh"} {
			if !protectedShare(root) {
				t.Errorf("accepted %s", root)
			}
		}
	}
}

func TestDesktopRefusesForeignOrRedirectedState(t *testing.T) {
	path, base, data := downloadedConfig(t)
	saveDownload(t, path, data)
	state := filepath.Join(base, desktopFolder)
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := desktopConfig(path, base); err == nil {
		t.Fatal("adopted unknown directory")
	}
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(data["files_root"].(string), state); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := desktopConfig(path, base); err == nil {
		t.Fatal("accepted state symlink to share")
	}
}
