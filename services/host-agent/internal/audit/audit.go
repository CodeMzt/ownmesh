// Package audit records structured, secret-free audit events as JSON lines.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one structured audit record. Fields are intentionally flat and
// must never contain clipboard text, passwords, credentials, or file bytes.
type Event struct {
	Time       string `json:"ts"`
	Event      string `json:"event"`
	TargetID   string `json:"target_id,omitempty"`
	Principal  string `json:"principal,omitempty"`
	Session    string `json:"session,omitempty"`
	Channel    string `json:"channel,omitempty"`
	Code       string `json:"code,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Remote     string `json:"remote,omitempty"`
	Revision   int64  `json:"revision,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	RemoteAddr string `json:"remote_addr,omitempty"`
}

const ringSize = 8192

// Logger writes audit events to an optional sink and retains a bounded
// in-memory ring for diagnostics and tests.
type Logger struct {
	mu       sync.Mutex
	w        io.Writer
	closer   io.Closer
	targetID string
	ring     []Event
	next     int
	count    int
	now      func() time.Time
}

// New creates a Logger writing to w (which may be nil).
func New(w io.Writer, targetID string) *Logger {
	return &Logger{w: w, targetID: targetID, ring: make([]Event, ringSize), now: time.Now}
}

// OpenFile opens (or creates) path in append mode with 0600 permissions.
func OpenFile(path, targetID string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l := New(f, targetID)
	l.closer = f
	return l, nil
}

// SetClock overrides the timestamp clock (tests).
func (l *Logger) SetClock(fn func() time.Time) {
	l.mu.Lock()
	l.now = fn
	l.mu.Unlock()
}

// Log records an event.
func (l *Logger) Log(ev Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Time == "" {
		ev.Time = l.now().UTC().Format(time.RFC3339Nano)
	}
	if ev.TargetID == "" {
		ev.TargetID = l.targetID
	}
	line, err := json.Marshal(ev)
	if err == nil && l.w != nil {
		_, _ = l.w.Write(append(line, '\n'))
	}
	l.ring[l.next] = ev
	l.next = (l.next + 1) % ringSize
	if l.count < ringSize {
		l.count++
	}
}

// Events returns a copy of the retained audit events in chronological order.
func (l *Logger) Events() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, 0, l.count)
	start := 0
	if l.count == ringSize {
		start = l.next
	}
	for i := 0; i < l.count; i++ {
		out = append(out, l.ring[(start+i)%ringSize])
	}
	return out
}

// HasMatch reports whether any retained event matches event and (if non-empty)
// code.
func (l *Logger) HasMatch(event, code string) bool {
	for _, ev := range l.Events() {
		if ev.Event == event && (code == "" || ev.Code == code) {
			return true
		}
	}
	return false
}

// Close closes the underlying file, if any.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closer != nil {
		err := l.closer.Close()
		l.closer = nil
		l.w = nil
		return err
	}
	return nil
}

// String is a debugging helper.
func (ev Event) String() string {
	return fmt.Sprintf("%s %s %s %s", ev.Event, ev.Principal, ev.Code, ev.Reason)
}
