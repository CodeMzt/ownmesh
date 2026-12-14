package logx

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestStructuredOutputAndRedaction(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "egress-ctl", LevelInfo)
	l.Debug("hidden debug message")
	l.Info("auth allowed", "protocol", "hy2", "device_id", "dev-1", "password", "super-secret-pw", "epoch", 3)
	line := buf.String()
	if strings.Contains(line, "hidden debug") {
		t.Fatal("debug message leaked at info level")
	}
	if strings.Contains(line, "super-secret-pw") {
		t.Fatalf("password value leaked: %s", line)
	}
	if !strings.Contains(line, "[REDACTED]") {
		t.Fatalf("expected redaction marker: %s", line)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &entry); err != nil {
		t.Fatalf("invalid JSON log line: %v (%s)", err, line)
	}
	if entry["service"] != "egress-ctl" || entry["level"] != "info" || entry["msg"] != "auth allowed" || entry["device_id"] != "dev-1" {
		t.Fatalf("unexpected entry: %v", entry)
	}
	if entry["password"] != "[REDACTED]" {
		t.Fatalf("password field not redacted: %v", entry["password"])
	}
}

func TestSensitiveKeyDetection(t *testing.T) {
	for _, k := range []string{"password", "user_password", "ServiceToken", "secret", "Authorization", "credential", "private_key", "cookie", "api-key"} {
		if !IsSensitiveKey(k) {
			t.Errorf("key %q should be treated as sensitive", k)
		}
	}
	for _, k := range []string{"protocol", "device_id", "epoch", "error", "pin", "port"} {
		if IsSensitiveKey(k) {
			t.Errorf("key %q should not be sensitive", k)
		}
	}
}

func TestBearerScrubbingAndNestedValues(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "egress-proxy", LevelInfo).With("token", "base-token").With("component", "test")
	l.Error("upstream failed",
		"detail", "request failed with Authorization: Bearer abc.def.ghi and more",
		"err", errors.New("dial failed for bearer xyz123"),
		"nested", map[string]any{"password": "p1", "name": "ok", "inner": map[string]any{"credential": "c1"}},
		"list", []any{"plain", map[string]any{"token": "t1"}},
	)
	out := buf.String()
	for _, secret := range []string{"base-token", "abc.def.ghi", "xyz123", "p1", "c1", "t1"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked into log: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"component":"test"`) || !strings.Contains(out, `"name":"ok"`) {
		t.Fatalf("non-sensitive fields missing: %s", out)
	}
	entry := map[string]any{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &entry); err != nil {
		t.Fatalf("bad json: %v", err)
	}
}

func TestLevelFilteringAndParse(t *testing.T) {
	if ParseLevel("DEBUG") != LevelDebug || ParseLevel("warn") != LevelWarn || ParseLevel("bogus") != LevelInfo {
		t.Fatal("ParseLevel mismatch")
	}
	var buf bytes.Buffer
	l := New(&buf, "svc", LevelWarn)
	l.Info("no")
	l.Warn("warn-msg", "k", "v")
	l.Error("error-msg", "k", "v")
	out := buf.String()
	if strings.Contains(out, `"msg":"no"`) || !strings.Contains(out, "warn-msg") || !strings.Contains(out, "error-msg") {
		t.Fatalf("level filtering wrong: %s", out)
	}
	l.SetLevel(LevelError)
	buf.Reset()
	l.Warn("filtered")
	if buf.Len() != 0 {
		t.Fatal("SetLevel did not filter")
	}
}

func TestScrubString(t *testing.T) {
	got := ScrubString("a Bearer tok1, b bearer tok2")
	if strings.Contains(got, "tok1") || strings.Contains(got, "tok2") {
		t.Fatalf("scrub failed: %s", got)
	}
	if got := ScrubString("no auth here"); got != "no auth here" {
		t.Fatalf("unexpected change: %s", got)
	}
}
