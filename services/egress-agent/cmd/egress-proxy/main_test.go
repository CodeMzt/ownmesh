package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authserver"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/proxycfg"
)

func TestProxyCLIUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--version"}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "egress-proxy") {
		t.Fatalf("--version failed: %d %q", code, out.String())
	}
	errOut.Reset()
	if code := run(nil, &out, &errOut); code != 2 {
		t.Fatalf("missing --config exit=%d want 2", code)
	}
	errOut.Reset()
	if code := run([]string{"--config", "missing.toml"}, &out, &errOut); code != 1 {
		t.Fatalf("bad config exit=%d want 1", code)
	}
	if code := run([]string{"auth-helper"}, &out, &errOut); code != 2 {
		t.Fatal("legacy helper entry point must not work")
	}
}

func TestProxyRejectsAuthHelperOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.toml")
	if err := os.WriteFile(path, []byte("[binaries]\nauth_helper=\"/bin/true\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if run([]string{"--config", path}, &out, &errOut) != 1 || !strings.Contains(errOut.String(), "unknown keys") {
		t.Fatal("obsolete helper override must fail strict TOML decoding")
	}
}

func TestInstalledHelper(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "egress-proxy")
	alias := filepath.Join(dir, proxycfg.HY2AuthHelperName)
	for _, name := range []string{exe, alias} {
		if err := os.WriteFile(name, nil, 0o500); err != nil {
			t.Fatal(err)
		}
		if _, err := installedHelper(exe); err == nil {
			t.Fatal("missing or unrelated helper accepted")
		}
	}
}

func TestHY2AuthProcess(t *testing.T) {
	// Run the actual binary. Its Go test harness would consume flags before main.
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dir := t.TempDir()
	exe := filepath.Join(dir, "egress-proxy")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.CommandContext(ctx, "go", "build", "-o", exe, ".")
	if err := build.Run(); err != nil {
		t.Fatalf("build egress-proxy: %v", err)
	}
	alias := filepath.Join(dir, proxycfg.HY2AuthHelperName)
	if runtime.GOOS == "windows" {
		// Developer mode may be unavailable. Hard links also test SameFile.
		if err := os.Link(exe, alias); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Symlink(filepath.Base(exe), alias); err != nil {
		t.Fatal(err)
	}
	if got, err := installedHelper(exe); err != nil || got != alias {
		t.Fatalf("helper path not preserved: %v", err)
	}
	// Keep sockaddr_un short even under deeply nested test directories.
	runDir, err := os.MkdirTemp("", "om-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(runDir)
	socket := filepath.Join(runDir, "auth.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authserver.HelperRequest
		ok := r.Method == "POST" && r.URL.Path == "/auth/hy2" &&
			json.NewDecoder(r.Body).Decode(&req) == nil && req.Protocol == authserver.ProtocolHY2 &&
			req.Username == "device" && req.Password == "TEST-CANARY"
		if !ok {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(authserver.HelperResponse{OK: true, ID: "device"})
	})}
	go srv.Serve(ln)
	defer srv.Close()
	for _, tc := range []struct {
		name, argv0, socket, payload string
		code                         int
	}{
		{"approved", alias, socket, "device:TEST-CANARY", 0},
		{"denied", alias, socket, "device:BAD-CANARY", 1},
		{"malformed", alias, socket, "--CANARY", 1},
		{"no socket", alias, "", "device:TEST-CANARY", 2},
		{"relative socket", alias, "auth.sock", "device:TEST-CANARY", 2},
		{"wrong executable name", alias + "-old", socket, "device:TEST-CANARY", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := alias
			if runtime.GOOS == "windows" {
				path = exe // CreateProcess expects the .exe suffix.
			}
			cmd := exec.CommandContext(ctx, path, "192.0.2.10:1234", tc.payload, "123")
			cmd.Args[0] = tc.argv0
			cmd.Env = []string{proxycfg.HY2AuthSocketEnv + "=" + tc.socket}
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			_ = cmd.Run()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code {
				t.Fatalf("unexpected process result: %v", cmd.ProcessState)
			}
			want := ""
			if tc.code == 0 {
				want = "device\n"
			}
			if out.String() != want || strings.Contains(errOut.String(), "CANARY") {
				t.Fatal("wrong stdout or leaked credential")
			}
		})
	}
}
