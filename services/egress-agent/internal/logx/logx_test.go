package logx

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

type serialProbeWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	active    atomic.Int32
	maxActive atomic.Int32
}

func (w *serialProbeWriter) Write(p []byte) (int, error) {
	active := w.active.Add(1)
	for {
		max := w.maxActive.Load()
		if active <= max || w.maxActive.CompareAndSwap(max, active) {
			break
		}
	}
	time.Sleep(20 * time.Microsecond) // widen the race window if output locking regresses
	w.mu.Lock()
	_, err := w.buf.Write(p)
	w.mu.Unlock()
	w.active.Add(-1)
	return len(p), err
}

func (w *serialProbeWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func parseJSONLines(t *testing.T, raw string, want int) []map[string]any {
	t.Helper()
	trimmed := strings.TrimSpace(raw)
	if want == 0 {
		if trimmed != "" {
			t.Fatalf("expected no log lines, got %q", raw)
		}
		return nil
	}
	lines := strings.Split(raw, "\n")
	if len(lines) != want+1 || lines[len(lines)-1] != "" {
		t.Fatalf("expected %d complete newline-terminated lines, got %d", want, len(lines)-1)
	}
	entries := make([]map[string]any, 0, want)
	for i, rawLine := range lines[:len(lines)-1] {
		if rawLine == "" {
			t.Fatalf("empty line %d in output", i)
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(rawLine), &entry); err != nil {
			t.Fatalf("line %d is not complete JSON: %v (%q)", i, err, rawLine)
		}
		entries = append(entries, entry)
	}
	return entries
}

func TestConcurrentFamilyWritesAreSerializedAndCompleteJSON(t *testing.T) {
	writer := &serialProbeWriter{}
	parent := New(writer, "egress-ctl", LevelDebug).With("scope", "parent")
	childA := parent.With("component", "auth")
	childB := parent.With("component", "ctl")
	grandchild := childA.With("component", "grand")
	loggers := []*Logger{parent, childA, childB, grandchild}

	const goroutines = 12
	const perGoroutine = 80
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				loggers[(g+i)%len(loggers)].Info(
					"concurrent event",
					"worker", g,
					"seq", i,
					"detail", map[string]any{"route": "auth", "attempt": i},
				)
			}
		}(g)
	}
	wg.Wait()

	if got := writer.maxActive.Load(); got != 1 {
		t.Fatalf("family writes were not serialized: max concurrent writers = %d", got)
	}
	entries := parseJSONLines(t, writer.String(), goroutines*perGoroutine)
	if len(entries) != goroutines*perGoroutine {
		t.Fatalf("unexpected entry count: %d", len(entries))
	}
	for _, entry := range entries {
		if entry["service"] != "egress-ctl" || entry["msg"] != "concurrent event" || entry["scope"] != "parent" {
			t.Fatalf("unexpected entry: %v", entry)
		}
	}
}

func TestConcurrentFamilyWritesToBytesBufferRaceFree(t *testing.T) {
	var buf bytes.Buffer
	parent := New(&buf, "egress-proxy", LevelInfo)
	child := parent.With("component", "sidecar")
	grandchild := child.With("component", "leaf")
	loggers := []*Logger{parent, child, grandchild}

	const goroutines = 9
	const perGoroutine = 50
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				loggers[(g+i)%len(loggers)].Warn("warning event", "worker", g, "seq", i)
			}
		}(g)
	}
	wg.Wait()
	entries := parseJSONLines(t, buf.String(), goroutines*perGoroutine)
	if len(entries) != goroutines*perGoroutine {
		t.Fatalf("unexpected entry count: %d", len(entries))
	}
}

func TestWithSnapshotsConfigurationAndKeepsIsolation(t *testing.T) {
	var snapshotOut, parentOwn bytes.Buffer
	clock1 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock2 := time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC)
	parent := New(&snapshotOut, "egress-ctl", LevelInfo)
	parent.SetClock(func() time.Time { return clock1 })
	child := parent.With("scope", "child")
	sibling := parent.With("scope", "sibling")
	grandchild := child.With("scope", "grandchild")

	// Snapshot taken by With: changing the parent afterwards affects only parent.
	parent.SetOutput(&parentOwn)
	parent.SetLevel(LevelError)
	parent.SetClock(func() time.Time { return clock2 })
	parent.Info("parent filtered")
	parent.Error("parent error", "k", "v")

	child.Info("child info", "k", "v")
	sibling.Info("sibling info")
	grandchild.Info("grandchild info")

	if parent.Level() != LevelError {
		t.Fatalf("parent level = %v, want error", parent.Level())
	}
	if child.Level() != LevelInfo || sibling.Level() != LevelInfo || grandchild.Level() != LevelInfo {
		t.Fatalf("child levels leaked parent update: child=%v sibling=%v grandchild=%v", child.Level(), sibling.Level(), grandchild.Level())
	}
	parentEntries := parseJSONLines(t, parentOwn.String(), 1)
	if parentEntries[0]["msg"] != "parent error" || parentEntries[0]["ts"] != "2027-02-03T04:05:06Z" {
		t.Fatalf("parent snapshot changed: %v", parentEntries[0])
	}
	childEntries := parseJSONLines(t, snapshotOut.String(), 3)
	for _, entry := range childEntries {
		if entry["ts"] != "2026-01-02T03:04:05Z" {
			t.Fatalf("child clock snapshot leaked parent update: %v", entry)
		}
	}
	if childEntries[0]["scope"] != "child" || childEntries[0]["msg"] != "child info" {
		t.Fatalf("child entry mismatch: %v", childEntries[0])
	}
	if childEntries[1]["scope"] != "sibling" || childEntries[1]["msg"] != "sibling info" {
		t.Fatalf("sibling entry mismatch: %v", childEntries[1])
	}
	if childEntries[2]["scope"] != "grandchild" || childEntries[2]["msg"] != "grandchild info" {
		t.Fatalf("grandchild entry mismatch: %v", childEntries[2])
	}

	// Child updates must not mutate the parent or already-created descendants.
	var childOwn bytes.Buffer
	clock3 := time.Date(2028, 3, 4, 5, 6, 7, 0, time.UTC)
	child.SetOutput(&childOwn)
	child.SetLevel(LevelDebug)
	child.SetClock(func() time.Time { return clock3 })
	child.Debug("child debug")
	grandchild.Info("grandchild still info")
	if child.Level() != LevelDebug {
		t.Fatalf("child level = %v, want debug", child.Level())
	}
	if parent.Level() != LevelError || grandchild.Level() != LevelInfo {
		t.Fatalf("child config leaked to parent/descendant: parent=%v grandchild=%v", parent.Level(), grandchild.Level())
	}
	ownEntries := parseJSONLines(t, childOwn.String(), 1)
	if ownEntries[0]["msg"] != "child debug" || ownEntries[0]["ts"] != "2028-03-04T05:06:07Z" {
		t.Fatalf("child config update wrong: %v", ownEntries[0])
	}
	if !strings.Contains(grandchildEntry(t, snapshotOut.String(), "grandchild still info"), "2026-01-02T03:04:05Z") {
		t.Fatal("grandchild did not retain its original snapshot")
	}
}

func grandchildEntry(t *testing.T, raw, msg string) string {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil && entry["msg"] == msg {
			return line
		}
	}
	t.Fatalf("entry %q not found in %q", msg, raw)
	return ""
}

func TestWithAndConfigurationUpdatesAreRaceFree(t *testing.T) {
	var first, second bytes.Buffer
	parent := New(&first, "egress-ctl", LevelInfo)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				child := parent.With("worker", i, "seq", j)
				child.Info("snapshot event", "n", j)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			parent.SetOutput(&first)
			parent.SetOutput(&second)
			parent.SetLevel(Level(i % 4))
			parent.SetClock(func() time.Time { return time.Unix(int64(1700000000+i), 0).UTC() })
		}
		parent.SetOutput(&first)
		parent.SetLevel(LevelInfo)
	}()
	wg.Wait()
	for name, raw := range map[string]string{"first": first.String(), "second": second.String()} {
		for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
			if line == "" {
				continue
			}
			var entry map[string]any
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				t.Fatalf("%s contains broken JSON line: %v (%q)", name, err, line)
			}
		}
	}
}

type callbackError struct{ logger *Logger }

func (e callbackError) Error() string {
	_ = e.logger.Level()
	_ = e.logger.With("callback", "error")
	return "upstream failed with bearer callback-secret"
}

type callbackJSON struct{ logger *Logger }

func (v callbackJSON) MarshalJSON() ([]byte, error) {
	_ = v.logger.Level()
	_ = v.logger.With("callback", "json")
	return []byte(`"ok"`), nil
}

func TestLocksNotHeldAcrossSanitizeOrJSONCallbacks(t *testing.T) {
	var buf bytes.Buffer
	logger := New(&buf, "egress-ctl", LevelInfo)
	logger.Info(
		"callback test",
		"err", callbackError{logger: logger},
		"custom", callbackJSON{logger: logger},
	)
	entries := parseJSONLines(t, buf.String(), 1)
	if entries[0]["msg"] != "callback test" || entries[0]["custom"] != "ok" {
		t.Fatalf("unexpected callback entry: %v", entries[0])
	}
	raw := buf.String()
	if strings.Contains(raw, "callback-secret") {
		t.Fatalf("bearer secret leaked in callback output: %s", raw)
	}
}
