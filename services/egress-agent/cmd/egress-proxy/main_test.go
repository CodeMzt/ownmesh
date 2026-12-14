package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestProxyCLIUsageAndAuthHelper(t *testing.T) {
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
	// auth-helper: unsupported protocol, wrong arg count, unreachable socket -> non-zero, no credential echo.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"auth-helper", "--socket", "missing.sock", "--protocol", "socks5", "--", "a", "b", "c"}, &out, &errOut); code != 2 {
		t.Fatalf("unsupported helper protocol exit=%d want 2", code)
	}
	errOut.Reset()
	if code := run([]string{"auth-helper", "--socket", "missing.sock", "--protocol", "hy2", "--", "only-one"}, &out, &errOut); code != 2 {
		t.Fatalf("wrong helper arg count exit=%d want 2", code)
	}
	out.Reset()
	errOut.Reset()
	code := run([]string{"auth-helper", "--socket", "missing.sock", "--protocol", "hy2", "--", "1.2.3.4:5", "dev-1:HELPER-CANARY-cred", "123"}, &out, &errOut)
	if code == 0 {
		t.Fatal("auth helper with unreachable socket must fail closed")
	}
	if strings.Contains(out.String(), "CANARY") || strings.Contains(errOut.String(), "CANARY") {
		t.Fatalf("auth helper leaked credential: out=%q err=%q", out.String(), errOut.String())
	}
}
