package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func validConfigMap(dir string) map[string]any {
	return map[string]any{
		"listen":           "127.0.0.1:22380",
		"host_key_path":    "keys/host_key",
		"state_dir":        "state",
		"policy_keys_file": "state/policy-keys.json",
		"internal_origin":  "https://internal.example",
		"target_id":        "dev_work_pc",
		"target_name":      "work-pc",
		"vnc_backend":      "tcp://127.0.0.1:5900",
		"files_root":       filepath.Join(dir, "root"),
		"files_account":    "alice",
		"audit_file":       "state/audit.jsonl",
		"clipboard_helper": "helpers/clipboard",
		"rotate_helper":    "helpers/rotate",
		"initial_pins": map[string]any{
			"host_policy_keys": []map[string]any{{
				"kid": "hp_k0", "purpose": "host-policy", "public_key": "TtMvY7818O7vyyXyii4fvchzrig1ZxsMlGD18S5FVqg",
				"not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
			}},
			"password_ticket_keys": []map[string]any{{
				"kid": "pt_k0", "purpose": "password-ticket", "public_key": "G6QHW3fJ4_s-zeFc2vUiHzwQNz5iP3sOHvdjZrCvcTc",
				"not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
			}},
		},
	}
}

func writeConfig(t *testing.T, dir string, m map[string]any) string {
	t.Helper()
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "host-agent.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaultsAndPathResolution(t *testing.T) {
	dir := t.TempDir()
	m := validConfigMap(dir)
	m["internal_address"] = "100.64.0.2"
	cfgPath := writeConfig(t, dir, m)
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.InternalAddress == nil || cfg.InternalAddress.String() != "100.64.0.2" {
		t.Fatal("missing internal address")
	}
	if cfg.Poll != DefaultPollInterval || cfg.Poll.Seconds() != 15 {
		t.Fatalf("poll = %s, want 15s", cfg.Poll)
	}
	if cfg.PolicyTTL != 120*time.Second {
		t.Fatalf("policy ttl = %s", cfg.PolicyTTL)
	}
	if cfg.MaxConnections != 8 || cfg.Handshake.Seconds() != 10 || cfg.Idle.Minutes() != 3 || cfg.SessionMax.Hours() != 8 {
		t.Fatalf("connection limits = %d/%s/%s/%s", cfg.MaxConnections, cfg.Handshake, cfg.Idle, cfg.SessionMax)
	}
	if cfg.MaxClipboardBytes != 65536 || cfg.MaxActiveTransfers != 2 || cfg.TransferLifetime.Hours() != 24 {
		t.Fatalf("transfer/clipboard defaults wrong: %d/%d/%s", cfg.MaxClipboardBytes, cfg.MaxActiveTransfers, cfg.TransferLifetime)
	}
	if cfg.HostKeyPath != filepath.Join(dir, "keys", "host_key") {
		t.Fatalf("host_key_path not resolved: %s", cfg.HostKeyPath)
	}
	if cfg.StateDir != filepath.Join(dir, "state") || cfg.PolicyKeysFile != filepath.Join(dir, "state", "policy-keys.json") {
		t.Fatalf("state paths not resolved: %s / %s", cfg.StateDir, cfg.PolicyKeysFile)
	}
	if cfg.AuditFile != filepath.Join(dir, "state", "audit.jsonl") ||
		cfg.ClipboardHelper != filepath.Join(dir, "helpers", "clipboard") ||
		cfg.RotateHelper != filepath.Join(dir, "helpers", "rotate") {
		t.Fatalf("helper/audit paths not resolved: %s / %s / %s", cfg.AuditFile, cfg.ClipboardHelper, cfg.RotateHelper)
	}
	if cfg.FilesAccount != "alice" {
		t.Fatalf("files account = %s", cfg.FilesAccount)
	}
}

func TestLoadRejectsInvalidConfigs(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"missing_listen":    func(m map[string]any) { delete(m, "listen") },
		"bad_target_id":     func(m map[string]any) { m["target_id"] = "../bad" },
		"bad_target_name":   func(m map[string]any) { m["target_name"] = "Bad Name" },
		"plain_http_remote": func(m map[string]any) { m["internal_origin"] = "http://internal.example" },
		"bad_origin_scheme": func(m map[string]any) { m["internal_origin"] = "ftp://internal.example" },
		"origin_with_query": func(m map[string]any) { m["internal_origin"] = "https://internal.example?x=1" },
		"address_with_port": func(m map[string]any) { m["internal_address"] = "100.64.0.2:443" },
		"address_is_domain": func(m map[string]any) { m["internal_address"] = "other.example" },
		"address_without_tls": func(m map[string]any) {
			m["internal_origin"] = "http://127.0.0.1"
			m["internal_address"] = "100.64.0.2"
		},
		"bad_vnc_backend":    func(m map[string]any) { m["vnc_backend"] = "http://127.0.0.1:5900" },
		"missing_files_root": func(m map[string]any) { delete(m, "files_root") },
		"poll_too_slow":      func(m map[string]any) { m["poll_interval"] = "31s" },
		"ttl_too_long":       func(m map[string]any) { m["max_policy_ttl"] = "301s" },
		"bad_initial_purpose": func(m map[string]any) {
			m["initial_pins"].(map[string]any)["host_policy_keys"].([]map[string]any)[0]["purpose"] = "password-ticket"
		},
		"too_many_connections": func(m map[string]any) { m["max_connections"] = 1000 },
		"unknown_field":        func(m map[string]any) { m["unexpected_field"] = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			m := validConfigMap(dir)
			mutate(m)
			path := writeConfig(t, dir, m)
			if _, err := Load(path); err == nil {
				t.Fatalf("invalid config %s accepted", name)
			}
		})
	}
}

func TestLoopbackHTTPOriginAllowedForTests(t *testing.T) {
	dir := t.TempDir()
	m := validConfigMap(dir)
	m["internal_origin"] = "http://127.0.0.1:18080"
	cfg, err := Load(writeConfig(t, dir, m))
	if err != nil {
		t.Fatalf("loopback http origin rejected: %v", err)
	}
	if cfg.InternalOrigin != "http://127.0.0.1:18080" {
		t.Fatalf("origin = %s", cfg.InternalOrigin)
	}
}

func TestDefaultPolicyKeysPath(t *testing.T) {
	p := DefaultPolicyKeysPath("/tmp/state")
	if p == "" {
		t.Fatalf("empty default path")
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(p, "OwnMesh") || !strings.HasSuffix(p, "policy-keys.json") {
			t.Fatalf("windows default path = %s", p)
		}
	} else if p != "/var/lib/ownmesh/host-agent/policy-keys.json" {
		t.Fatalf("linux default path = %s", p)
	}
}

func TestLoadMeshctlGeneratedWindowsConfig(t *testing.T) {
	dir := t.TempDir()
	// Exact JSON schema produced by `meshctl host-agent init-config --platform windows`
	// plus optional `clipboard_helper` documented in services/host-agent/README.md.
	raw := map[string]any{
		"listen":           "100.64.0.12:22380",
		"host_key_path":    filepath.Join(dir, "state", "host_key"),
		"state_dir":        filepath.Join(dir, "state"),
		"policy_keys_file": filepath.Join(dir, "state", "policy-keys.json"),
		"internal_origin":  "https://internal.example.test",
		"target_id":        "dev_win_host",
		"target_name":      "win-host",
		"vnc_backend":      "tcp://127.0.0.1:5900",
		"files_root":       filepath.Join(dir, "shared"),
		"initial_pins": map[string]any{
			"host_policy_keys": []map[string]any{{
				"kid": "hp_k0", "purpose": "host-policy", "public_key": "TtMvY7818O7vyyXyii4fvchzrig1ZxsMlGD18S5FVqg",
				"not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
			}},
			"password_ticket_keys": []map[string]any{{
				"kid": "pt_k0", "purpose": "password-ticket", "public_key": "G6QHW3fJ4_s-zeFc2vUiHzwQNz5iP3sOHvdjZrCvcTc",
				"not_before": "2025-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
			}},
		},
	}
	cfg, err := Load(writeConfig(t, dir, raw))
	if err != nil {
		t.Fatalf("generated config without clipboard_helper failed: %v", err)
	}
	if cfg.ClipboardHelper != "" || cfg.FilesAccount != "dev_win_host" {
		t.Fatalf("unexpected defaults: helper=%q account=%q", cfg.ClipboardHelper, cfg.FilesAccount)
	}

	helperPath := filepath.Join(dir, "bin", "ownmesh-clipboard.exe")
	raw["clipboard_helper"] = helperPath
	cfg2, err := Load(writeConfig(t, dir, raw))
	if err != nil {
		t.Fatalf("generated config with clipboard_helper failed: %v", err)
	}
	if cfg2.ClipboardHelper != helperPath {
		t.Fatalf("clipboard_helper = %q, want %q", cfg2.ClipboardHelper, helperPath)
	}
}
