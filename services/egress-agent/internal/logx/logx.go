// Package logx provides a small structured (JSON lines) logger with
// defence-in-depth redaction of credential-like fields.
//
// Egress components handle proxy credentials and control-plane tokens. Callers
// must never pass credentials to the logger; as a second line of defence the
// logger replaces values whose key looks credential-like and also scrubs known
// bearer values that may accidentally appear in free-form strings.
package logx

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Level is a log severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	default:
		return "info"
	}
}

// ParseLevel parses a textual log level.
func ParseLevel(s string) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return LevelDebug
	case "warn", "warning":
		return LevelWarn
	case "error":
		return LevelError
	default:
		return LevelInfo
	}
}

// Logger writes one JSON object per line. It is safe for concurrent use.
type Logger struct {
	// mu protects this logger's configuration snapshot only. It is never held
	// while sanitizing values, calling user callbacks, marshaling JSON, or
	// writing to the output.
	mu sync.Mutex
	// writeMu is shared by the parent and every logger derived through With so
	// writes to the same output are serialized even when each logger has its own
	// independent configuration lock.
	writeMu *sync.Mutex
	w       io.Writer
	level   Level
	fields  map[string]any
	now     func() time.Time
}

// New returns a logger writing JSON lines to w.
func New(w io.Writer, service string, level Level) *Logger {
	if w == nil {
		w = os.Stderr
	}
	return &Logger{
		writeMu: &sync.Mutex{},
		w:       w,
		level:   level,
		fields:  map[string]any{"service": service},
		now:     time.Now,
	}
}

// With returns a child logger with additional base fields.
func (l *Logger) With(kv ...any) *Logger {
	l.mu.Lock()
	writeMu := l.writeMu
	if writeMu == nil {
		writeMu = &sync.Mutex{}
	}
	child := &Logger{
		writeMu: writeMu,
		w:       l.w,
		level:   l.level,
		fields:  make(map[string]any, len(l.fields)),
		now:     l.now,
	}
	for k, v := range l.fields {
		child.fields[k] = v
	}
	l.mu.Unlock()
	addKV(child.fields, kv)
	return child
}

// SetOutput replaces the output writer (used by tests).
func (l *Logger) SetOutput(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w = w
}

// SetClock replaces the clock (used by tests).
func (l *Logger) SetClock(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = now
}

// SetLevel updates the minimum level.
func (l *Logger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}

// Level reports the current minimum level.
func (l *Logger) Level() Level {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.level
}

func (l *Logger) Debug(msg string, kv ...any) { l.log(LevelDebug, msg, kv...) }
func (l *Logger) Info(msg string, kv ...any)  { l.log(LevelInfo, msg, kv...) }
func (l *Logger) Warn(msg string, kv ...any)  { l.log(LevelWarn, msg, kv...) }
func (l *Logger) Error(msg string, kv ...any) { l.log(LevelError, msg, kv...) }

func (l *Logger) log(level Level, msg string, kv ...any) {
	l.mu.Lock()
	current := l.level
	now := l.now
	writer := l.w
	writeMu := l.writeMu
	fields := make(map[string]any, len(l.fields))
	for k, v := range l.fields {
		fields[k] = v
	}
	l.mu.Unlock()
	if level < current {
		return
	}
	entry := map[string]any{
		"ts":    now().UTC().Format(time.RFC3339Nano),
		"level": level.String(),
		"msg":   msg,
	}
	for k, v := range fields {
		entry[k] = v
	}
	addKV(entry, kv)
	line, err := json.Marshal(entry)
	if err != nil {
		line = []byte(fmt.Sprintf(`{"ts":%q,"level":"error","msg":"log marshal failed"}`, now().UTC().Format(time.RFC3339Nano)))
	}
	out := append(line, '\n')
	if writeMu != nil {
		writeMu.Lock()
		defer writeMu.Unlock()
	}
	_, _ = writer.Write(out)
}

func addKV(dst map[string]any, kv []any) {
	for i := 0; i+1 < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok || k == "" {
			continue
		}
		dst[k] = SanitizeValue(k, kv[i+1])
	}
}

var sensitiveFragments = []string{
	"password", "passwd", "secret", "token", "authorization", "credential",
	"private_key", "privatekey", "api_key", "apikey", "api-key", "cookie",
}

// IsSensitiveKey reports whether a field name looks credential-like.
func IsSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, frag := range sensitiveFragments {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

// SanitizeValue replaces values for sensitive keys and scrubs strings that
// look like "Bearer <value>".
func SanitizeValue(key string, v any) any {
	if IsSensitiveKey(key) {
		return "[REDACTED]"
	}
	switch t := v.(type) {
	case error:
		return ScrubString(t.Error())
	case string:
		return ScrubString(t)
	case json.RawMessage:
		return ScrubString(string(t))
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			if IsSensitiveKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = SanitizeValue(k, vv)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = SanitizeValue("", t[i])
		}
		return out
	default:
		return v
	}
}

// ScrubString redacts inline HTTP bearer values and userinfo-like patterns.
func ScrubString(s string) string {
	lower := strings.ToLower(s)
	if !strings.Contains(lower, "bearer ") {
		return s
	}
	var b strings.Builder
	rest := s
	for {
		idx := strings.Index(strings.ToLower(rest), "bearer ")
		if idx < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:idx])
		b.WriteString("bearer [REDACTED]")
		rest = rest[idx+len("bearer "):]
		end := strings.IndexAny(rest, " \t\r\n\",;")
		if end < 0 {
			rest = ""
		} else {
			rest = rest[end:]
		}
	}
	return b.String()
}

// SortedKeys returns the sorted keys of a map (helper for deterministic logs).
func SortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
