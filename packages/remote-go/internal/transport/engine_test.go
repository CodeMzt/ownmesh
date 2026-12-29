// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func openReq(params string) []byte {
	if params == "" {
		return []byte(`{"v":1,"op":"open","params":{}}`)
	}
	return []byte(`{"v":1,"op":"open","params":` + params + `}`)
}

func callReq(op, params string) []byte {
	if params == "" {
		return []byte(`{"v":1,"op":"` + op + `"}`)
	}
	return []byte(`{"v":1,"op":"` + op + `","params":` + params + `}`)
}

func decodeJSON(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("invalid JSON result %q: %v", b, err)
	}
	return m
}

func envOK(t *testing.T, b []byte) bool {
	t.Helper()
	m := decodeJSON(t, b)
	v, ok := m["ok"].(bool)
	if !ok {
		t.Fatalf("result missing ok: %s", b)
	}
	if _, ok := m["code"].(string); !ok {
		t.Fatalf("result missing stable code field: %s", b)
	}
	return v
}

func envCode(t *testing.T, b []byte) string {
	t.Helper()
	m := decodeJSON(t, b)
	if envOK(t, b) {
		return ""
	}
	code, _ := m["code"].(string)
	return code
}

func mustOpen(t *testing.T, e *Engine, params string) uint64 {
	t.Helper()
	h, res := e.Open(openReq(params), nil)
	if h == 0 || !envOK(t, res) {
		t.Fatalf("open failed: %s", res)
	}
	return h
}

func mustCallOK(t *testing.T, e *Engine, h uint64, req []byte, fd *int) map[string]any {
	t.Helper()
	res := e.Call(h, req, fd)
	if !envOK(t, res) {
		t.Fatalf("call failed: %s", res)
	}
	return decodeJSON(t, res)
}

func TestEngineOpenCallLimitsAndHandles(t *testing.T) {
	e := NewEngine()
	if e.Version() != EngineVersion {
		t.Fatalf("version = %s", e.Version())
	}
	// Invalid open envelopes.
	for _, tc := range []struct {
		req  []byte
		code string
	}{
		{[]byte(`{}`), CodeInvalidRequest},
		{[]byte(`{"v":1,"op":"other"}`), CodeInvalidRequest},
		{[]byte(`{"v":2,"op":"open"}`), CodeUnsupportedVer},
		{[]byte(`{"v":1,"op":"open","extra":1}`), CodeInvalidRequest},
		{[]byte(`{"v":1,"op":"open","params":[]}`), CodeInvalidParams},
		{[]byte(`not json`), CodeInvalidJSON},
		{[]byte(`{"v":1,"v":1,"op":"open"}`), CodeInvalidJSON},
	} {
		if _, res := e.Open(tc.req, nil); envCode(t, res) != tc.code {
			t.Errorf("Open(%s) code = %s, want %s (%s)", tc.req, envCode(t, res), tc.code, res)
		}
	}
	if _, res := e.Open(make([]byte, MaxRequestJSON+1), nil); envCode(t, res) != CodeRequestTooLarge {
		t.Fatalf("oversized open: %s", res)
	}

	// Max 4 active sessions.
	handles := make([]uint64, 0, MaxSessions)
	for i := 0; i < MaxSessions; i++ {
		h := mustOpen(t, e, `{"target_id":"dev_work_pc"}`)
		for _, prev := range handles {
			if prev == h {
				t.Fatalf("duplicate handle %d", h)
			}
		}
		handles = append(handles, h)
	}
	if _, res := e.Open(openReq(""), nil); envCode(t, res) != CodeTooManySessions {
		t.Fatalf("5th session: %s", res)
	}
	// Built-in ops.
	res := mustCallOK(t, e, handles[0], callReq("ping", ""), nil)
	if result, _ := res["result"].(map[string]any); result["pong"] != true {
		t.Fatalf("ping result = %s", res)
	}
	res = mustCallOK(t, e, handles[0], callReq("version", ""), nil)
	if result, _ := res["result"].(map[string]any); result["version"] != EngineVersion {
		t.Fatalf("version result = %s", res)
	}
	// Custom op registration.
	if err := e.RegisterOp("echo", func(ctx context.Context, call *CallContext) (map[string]any, error) {
		return map[string]any{"echo": call.Params["msg"], "session": call.Session != nil}, nil
	}); err != nil {
		t.Fatalf("RegisterOp: %v", err)
	}
	res = mustCallOK(t, e, handles[0], callReq("echo", `{"msg":"hi"}`), nil)
	if result, _ := res["result"].(map[string]any); result["echo"] != "hi" || result["session"] != true {
		t.Fatalf("echo result = %s", res)
	}
	if err := e.RegisterOp("ping", func(context.Context, *CallContext) (map[string]any, error) { return nil, nil }); err == nil {
		t.Fatal("built-in op replaced")
	}
	if err := e.RegisterOp("", nil); err == nil {
		t.Fatal("empty op registered")
	}

	// Request validation on Call.
	for _, tc := range []struct {
		req  []byte
		code string
	}{
		{[]byte(`{}`), CodeInvalidRequest},
		{[]byte(`{"v":1}`), CodeInvalidRequest},
		{[]byte(`{"v":2,"op":"ping"}`), CodeUnsupportedVer},
		{[]byte(`{"v":1,"op":""}`), CodeInvalidRequest},
		{[]byte(`{"v":1,"op":"ping","params":5}`), CodeInvalidParams},
		{[]byte(`{"v":1,"op":"ping","x":1}`), CodeInvalidRequest},
		{[]byte(`{"v":1,"op":"nope"}`), CodeUnknownOp},
		{[]byte(`{bad`), CodeInvalidJSON},
		{[]byte(`{"v":1.0,"op":"ping"}`), CodeInvalidJSON},
	} {
		if got := envCode(t, e.Call(handles[0], tc.req, nil)); got != tc.code {
			t.Errorf("Call(%s) code = %s, want %s", tc.req, got, tc.code)
		}
	}
	if envCode(t, e.Call(handles[0], make([]byte, MaxRequestJSON+1), nil)) != CodeRequestTooLarge {
		t.Fatal("oversized call request accepted")
	}
	// Invalid handles.
	for _, h := range []uint64{0, 1, 99, 1 << 40, ^uint64(0)} {
		if got := envCode(t, e.Call(h, callReq("ping", ""), nil)); got != CodeInvalidHandle && got != CodeHandleStale {
			t.Errorf("Call(handle %#x) = %s, want invalid_handle", h, got)
		}
	}
	// Close first session; same slot is reused with a new generation.
	if !envOK(t, e.Close(handles[0])) {
		t.Fatal("close failed")
	}
	if got := envCode(t, e.Close(handles[0])); got != CodeInvalidHandle {
		t.Fatalf("second close = %s", got)
	}
	if got := envCode(t, e.Call(handles[0], callReq("ping", ""), nil)); got != CodeInvalidHandle {
		t.Fatalf("call after close = %s", got)
	}
	newHandle := mustOpen(t, e, "")
	if newHandle == handles[0] || newHandle>>32 == handles[0]>>32 {
		t.Fatalf("handle generation not advanced: old=%#x new=%#x", handles[0], newHandle)
	}
	if got := envCode(t, e.Call(handles[0], callReq("ping", ""), nil)); got != CodeHandleStale {
		t.Fatalf("stale handle call = %s", got)
	}
	if envOK(t, e.Call(newHandle, callReq("ping", ""), nil)) != true {
		t.Fatal("new handle failed")
	}
	// Destroy: idempotent, all further operations fail closed.
	e.Destroy()
	e.Destroy()
	for _, h := range []uint64{handles[1], newHandle} {
		if got := envCode(t, e.Call(h, callReq("ping", ""), nil)); got != CodeEngineDestroyed {
			t.Fatalf("call after destroy = %s", got)
		}
	}
	if _, res := e.Open(openReq(""), nil); envCode(t, res) != CodeEngineDestroyed {
		t.Fatalf("open after destroy: %s", res)
	}
	if got := envCode(t, e.SetCallback(handles[1], func(CallbackEvent) {})); got != CodeEngineDestroyed {
		t.Fatalf("set callback after destroy = %s", got)
	}
	if err := e.RegisterOp("late", func(context.Context, *CallContext) (map[string]any, error) { return nil, nil }); CodeOf(err) != CodeEngineDestroyed {
		t.Fatalf("register after destroy = %v", err)
	}
	if _, err := e.PublishFrame(handles[1], 1, 1, make([]byte, 4), nil); CodeOf(err) != CodeEngineDestroyed {
		t.Fatalf("publish after destroy = %v", err)
	}
}

func TestEngineResponseTooLargeAndHandlerErrors(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	if err := e.RegisterOp("big", func(context.Context, *CallContext) (map[string]any, error) {
		return map[string]any{"blob": strings.Repeat("x", MaxResponseJSON+10)}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := envCode(t, e.Call(h, callReq("big", ""), nil)); got != CodeResponseTooLarge {
		t.Fatalf("big response code = %s", got)
	}
	if err := e.RegisterOp("fail", func(context.Context, *CallContext) (map[string]any, error) {
		return nil, errors.New("raw internal detail")
	}); err != nil {
		t.Fatal(err)
	}
	res := e.Call(h, callReq("fail", ""), nil)
	if envCode(t, res) != CodeInternalError || bytes.Contains(res, []byte("raw internal detail")) {
		t.Fatalf("generic handler error leaked or wrong: %s", res)
	}
	if err := e.RegisterOp("failcode", func(context.Context, *CallContext) (map[string]any, error) {
		return nil, &Error{Code: "custom_code", Message: "typed"}
	}); err != nil {
		t.Fatal(err)
	}
	if got := envCode(t, e.Call(h, callReq("failcode", ""), nil)); got != "custom_code" {
		t.Fatalf("typed error code = %s", got)
	}
	if err := e.RegisterOp("panic", func(context.Context, *CallContext) (map[string]any, error) {
		panic("boom")
	}); err != nil {
		t.Fatal(err)
	}
	if got := envCode(t, e.Call(h, callReq("panic", ""), nil)); got != CodeInternalError {
		t.Fatalf("panic code = %s", got)
	}
	// Session still usable after handler error/panic.
	if !envOK(t, e.Call(h, callReq("ping", ""), nil)) {
		t.Fatal("session unusable after handler panic")
	}
}

// --- fake fd backend ---

type fakeFD struct {
	data      []byte
	pos       int
	regular   bool
	readErr   error
	statErr   error
	closed    int
	closeErr  error
	readCalls int
}

func (f *fakeFD) Read(p []byte) (int, error) {
	f.readCalls++
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.pos >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	return n, nil
}
func (f *fakeFD) Write(p []byte) (int, error) { return len(p), nil }
func (f *fakeFD) Close() error {
	f.closed++
	return f.closeErr
}
func (f *fakeFD) Stat() (os.FileInfo, error) {
	if f.statErr != nil {
		return nil, f.statErr
	}
	return fakeFileInfo{size: int64(len(f.data)), regular: f.regular}, nil
}

type fakeFileInfo struct {
	size    int64
	regular bool
}

func (fakeFileInfo) Name() string       { return "fake-fd" }
func (f fakeFileInfo) Size() int64      { return f.size }
func (fakeFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }
func (f fakeFileInfo) Mode() os.FileMode {
	if f.regular {
		return 0o600
	}
	return os.ModeNamedPipe
}

type fakeBorrower struct {
	mu        sync.Mutex
	attempts  int
	borrows   int
	fds       []*fakeFD
	failAt    int
	factory   func() *fakeFD
	rawFDs    []int
	borrowErr error
}

func (b *fakeBorrower) Borrow(rawFD int) (BorrowedFD, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.attempts++
	if b.borrowErr != nil {
		return nil, b.borrowErr
	}
	if b.failAt > 0 && b.attempts == b.failAt {
		return nil, errors.New("simulated dup failure")
	}
	b.borrows++
	b.rawFDs = append(b.rawFDs, rawFD)
	fd := b.factory()
	b.fds = append(b.fds, fd)
	return fd, nil
}

func (b *fakeBorrower) stats() (borrows, closes int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, f := range b.fds {
		if f.closed > 0 {
			closes += f.closed
		}
	}
	return b.borrows, closes
}

func TestEngineFDOwnershipSimulated(t *testing.T) {
	payload := []byte("simulated caller fd contents")
	wantSum := sha256.Sum256(payload)
	borrower := &fakeBorrower{factory: func() *fakeFD {
		return &fakeFD{data: append([]byte(nil), payload...), regular: true}
	}}
	e := NewEngine(WithFDBorrower(borrower))
	fdArg := 42

	// Open with fd borrows and closes the duplicate within the call.
	h, res := e.Open(openReq(""), &fdArg)
	if !envOK(t, res) {
		t.Fatalf("open with fd: %s", res)
	}
	borrows, closes := borrower.stats()
	if borrows != 1 || closes != 1 {
		t.Fatalf("open fd borrows/closes = %d/%d, want 1/1", borrows, closes)
	}
	// fd.hash reads through the duplicated fd, returns digest, closes duplicate.
	out := mustCallOK(t, e, h, callReq("fd.hash", ""), &fdArg)
	borrows, closes = borrower.stats()
	if borrows != 2 || closes != 2 {
		t.Fatalf("fd.hash borrows/closes = %d/%d, want 2/2", borrows, closes)
	}
	result := out["result"].(map[string]any)
	if result["bytes"].(json.Number).String() != "28" || result["sha256"] != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("fd.hash result = %s", out)
	}
	// fd.hash without fd is invalid_params.
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), nil)); got != CodeInvalidParams {
		t.Fatalf("fd.hash without fd = %s", got)
	}
	// Handler failure and panic still close the engine duplicate.
	_ = e.RegisterOp("fail.fd", func(ctx context.Context, call *CallContext) (map[string]any, error) {
		if !call.HasFD || call.FD == nil {
			return nil, errors.New("no fd")
		}
		_, _ = call.FD.Read(make([]byte, 4))
		return nil, &Error{Code: "canceled", Message: "simulated cancel"}
	})
	_ = e.RegisterOp("panic.fd", func(ctx context.Context, call *CallContext) (map[string]any, error) {
		if !call.HasFD {
			return nil, errors.New("no fd")
		}
		panic("handler panic with borrowed fd")
	})
	if got := envCode(t, e.Call(h, callReq("fail.fd", ""), &fdArg)); got != "canceled" {
		t.Fatalf("fail.fd code = %s", got)
	}
	borrows, closes = borrower.stats()
	if borrows != 3 || closes != 3 {
		t.Fatalf("failed handler borrows/closes = %d/%d, want 3/3", borrows, closes)
	}
	if got := envCode(t, e.Call(h, callReq("panic.fd", ""), &fdArg)); got != CodeInternalError {
		t.Fatalf("panic.fd code = %s", got)
	}
	borrows, closes = borrower.stats()
	if borrows != 4 || closes != 4 {
		t.Fatalf("panicking handler borrows/closes = %d/%d, want 4/4", borrows, closes)
	}
	// Reading error still closes the duplicate.
	borrower.factory = func() *fakeFD {
		return &fakeFD{data: payload, regular: true, readErr: errors.New("io failure")}
	}
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), &fdArg)); got != CodeFDReadFailed {
		t.Fatalf("fd read error = %s", got)
	}
	borrows, closes = borrower.stats()
	if borrows != 5 || closes != 5 {
		t.Fatalf("read-error borrows/closes = %d/%d, want 5/5", borrows, closes)
	}
	// Non-regular and failing Stat fds are rejected and closed immediately.
	borrower.factory = func() *fakeFD { return &fakeFD{data: []byte("x"), regular: false} }
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), &fdArg)); got != CodeFDNotRegular {
		t.Fatalf("non-regular fd = %s", got)
	}
	borrower.factory = func() *fakeFD { return &fakeFD{regular: true, statErr: errors.New("stat fail")} }
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), &fdArg)); got != CodeFDUnavailable {
		t.Fatalf("stat failure = %s", got)
	}
	// Borrow failure: no fd to leak, call fails with fd_unavailable.
	borrower.factory = func() *fakeFD { return &fakeFD{data: payload, regular: true} }
	borrower.mu.Lock()
	borrower.failAt = borrower.attempts + 1
	borrower.mu.Unlock()
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), &fdArg)); got != CodeFDUnavailable {
		t.Fatalf("borrow failure = %s", got)
	}
	borrower.mu.Lock()
	borrower.failAt = 0
	borrower.mu.Unlock()
	// Repeated operations never leak duplicates.
	for i := 0; i < 25; i++ {
		if !envOK(t, e.Call(h, callReq("fd.hash", ""), &fdArg)) {
			t.Fatalf("repeat fd.hash %d failed", i)
		}
	}
	borrows, closes = borrower.stats()
	if borrows != closes || borrows < 32 {
		t.Fatalf("fd leak: borrows=%d closes=%d", borrows, closes)
	}
	for i, f := range borrower.fds {
		if f.closed != 1 {
			t.Fatalf("duplicate fd %d closed %d times", i, f.closed)
		}
	}
	// Every borrowed fd was the caller's raw fd 42; the engine never closes the
	// caller's fd (only its duplicates are closed, each exactly once).
	for _, raw := range borrower.rawFDs {
		if raw != 42 {
			t.Fatalf("unexpected raw fd %d", raw)
		}
	}
}

func TestEngineFDOwnershipRealOS(t *testing.T) {
	dir := t.TempDir()
	content := []byte("real file descriptor contents for ownmesh fd ownership test")
	want := sha256.Sum256(content)
	path := dir + string(os.PathSeparator) + "payload.bin"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	raw := int(f.Fd())
	e := NewEngine()
	defer e.Destroy()
	fdArg := raw
	// Open borrows the fd for the call and closes only its duplicate.
	_, res := e.Open(openReq(""), &fdArg)
	if !envOK(t, res) {
		t.Fatalf("open with real fd: %s", res)
	}
	h := mustOpen(t, e, "")
	// fd.hash reads through the duplicated fd; the caller's original fd remains
	// open and usable afterwards.
	for i := 0; i < 20; i++ {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatalf("original fd closed or unusable before call %d: %v", i, err)
		}
		out := mustCallOK(t, e, h, callReq("fd.hash", ""), &fdArg)
		result := out["result"].(map[string]any)
		if result["sha256"] != hex.EncodeToString(want[:]) {
			t.Fatalf("fd.hash digest mismatch: %s", out)
		}
		if _, err := f.Stat(); err != nil {
			t.Fatalf("original fd closed after call %d: %v", i, err)
		}
	}
	// Original fd still reads its content after all calls.
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("original fd content changed/closed: %v", err)
	}
	// A non-regular descriptor (pipe) is rejected and the caller's pipe stays usable.
	pr, pw, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	// On Windows, os.Pipe returns handles wrapped as *os.File; Fd() yields the
	// underlying handle accepted by DuplicateHandle.
	rfd := int(pr.Fd())
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), &rfd)); got != CodeFDNotRegular {
		t.Fatalf("pipe fd code = %s, want fd_not_regular", got)
	}
	if _, err := pw.Write([]byte("x")); err != nil {
		t.Fatalf("caller pipe write end unusable: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := pr.Read(buf); err != nil || buf[0] != 'x' {
		t.Fatalf("caller pipe read end unusable: %v", err)
	}
	_ = pr.Close()
	_ = pw.Close()
	// Invalid raw fd fails closed.
	bad := -1
	if got := envCode(t, e.Call(h, callReq("fd.hash", ""), &bad)); got != CodeFDUnavailable {
		t.Fatalf("negative fd code = %s", got)
	}
	// The caller closes its own original fd; the engine never did.
	if err := f.Close(); err != nil {
		t.Fatalf("caller close failed: %v", err)
	}
}

func TestEngineCallbacks(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	var mu sync.Mutex
	var events []CallbackEvent
	var reentrantOK bool
	cb := func(ev CallbackEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		if ev.Kind == "state" {
			// Re-entrant engine call from inside the callback must not deadlock
			// (callbacks never run under engine locks).
			res := e.Call(ev.Handle, callReq("ping", ""), nil)
			mu.Lock()
			reentrantOK = envOKBytes(res)
			mu.Unlock()
		}
		if ev.Kind == "panic" {
			panic("callback panic must be recovered")
		}
	}
	if !envOK(t, e.SetCallback(h, cb)) {
		t.Fatal("SetCallback failed")
	}
	if !envOK(t, e.Call(h, callReq("notify", `{"kind":"state"}`), nil)) {
		t.Fatal("notify failed")
	}
	mu.Lock()
	if len(events) != 1 || events[0].Kind != "state" || events[0].Handle != h || !reentrantOK {
		mu.Unlock()
		t.Fatalf("callback events = %+v reentrant=%v", events, reentrantOK)
	}
	mu.Unlock()
	// Panic in callback is recovered and Call still succeeds.
	if !envOK(t, e.Call(h, callReq("notify", `{"kind":"panic"}`), nil)) {
		t.Fatal("notify with panicking callback failed")
	}
	// invalid notify params.
	if got := envCode(t, e.Call(h, callReq("notify", `{}`), nil)); got != CodeInvalidParams {
		t.Fatalf("notify missing kind = %s", got)
	}
	// Clear callback: no further events.
	if !envOK(t, e.SetCallback(h, nil)) {
		t.Fatal("clear callback failed")
	}
	mu.Lock()
	before := len(events)
	mu.Unlock()
	if !envOK(t, e.Call(h, callReq("notify", `{"kind":"after-clear"}`), nil)) {
		t.Fatal("notify after clear failed")
	}
	mu.Lock()
	if len(events) != before {
		t.Fatal("callback invoked after being cleared")
	}
	mu.Unlock()
	// Callback rejection after close/destroy.
	if !envOK(t, e.Close(h)) {
		t.Fatal("close failed")
	}
	if got := envCode(t, e.SetCallback(h, cb)); got != CodeInvalidHandle && got != CodeCallbackRejected {
		t.Fatalf("callback after close = %s", got)
	}
}

func envOKBytes(b []byte) bool {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return false
	}
	ok, _ := m["ok"].(bool)
	return ok
}

func TestEngineFrames(t *testing.T) {
	e := NewEngine()
	h := mustOpen(t, e, "")
	pix := []byte{
		255, 0, 0, 255, 0, 255, 0, 255,
		0, 0, 255, 255, 255, 255, 255, 255,
	}
	meta, err := e.PollFrame(h, 0)
	if err != nil || meta.Pending || meta.Sequence != 0 {
		t.Fatalf("empty poll = %+v %v", meta, err)
	}
	var cbSeqs []uint64
	var cbKinds []string
	if !envOK(t, e.SetCallback(h, func(ev CallbackEvent) {
		if ev.Kind == "frame" || ev.Kind == "first_frame" {
			// PollFrame inside a frame callback must not deadlock.
			m, perr := e.PollFrame(ev.Handle, 0)
			if perr != nil || m.Sequence != ev.Sequence || m.Width != ev.Width || m.Height != ev.Height {
				t.Errorf("callback poll mismatch: %+v %v", m, perr)
			}
			cbSeqs = append(cbSeqs, ev.Sequence)
			cbKinds = append(cbKinds, ev.Kind)
		}
	})) {
		t.Fatal("set callback failed")
	}
	dirty := []Rect{{X: 0, Y: 0, W: 1, H: 1}}
	seq, err := e.PublishFrame(h, 2, 2, pix, dirty)
	if err != nil || seq != 1 {
		t.Fatalf("publish: seq=%d err=%v", seq, err)
	}
	if len(cbSeqs) != 1 || cbSeqs[0] != 1 || len(cbKinds) != 1 || cbKinds[0] != "first_frame" {
		t.Fatalf("frame callback seqs = %v kinds = %v", cbSeqs, cbKinds)
	}
	meta, err = e.PollFrame(h, 0)
	if err != nil || !meta.Pending || meta.Sequence != 1 || meta.Width != 2 || meta.Height != 2 || len(meta.Dirty) != 1 || meta.Dirty[0] != dirty[0] {
		t.Fatalf("poll after publish = %+v %v", meta, err)
	}
	meta2, _ := e.PollFrame(h, 1)
	if meta2.Pending || meta2.Sequence != 1 {
		t.Fatalf("poll with latest sequence should not be pending: %+v", meta2)
	}
	dst := make([]byte, 16)
	n, err := e.CopyFrame(h, 1, dst)
	if err != nil || n != 16 || !bytes.Equal(dst, pix) {
		t.Fatalf("copy frame: n=%d err=%v dst=%v", n, err, dst)
	}
	// Mutating caller buffer after publish does not affect stored snapshot.
	pix[0] = 0
	check := make([]byte, 16)
	if _, err := e.CopyFrame(h, 1, check); err != nil || check[0] != 255 {
		t.Fatalf("frame snapshot aliased caller buffer: %v %v", check, err)
	}
	// Small buffer reports required size and frame_not_available for stale sequence.
	if need, err := e.CopyFrame(h, 1, make([]byte, 8)); CodeOf(err) != CodeBufferTooSmall || need != 16 {
		t.Fatalf("small buffer: need=%d err=%v", need, err)
	}
	if _, err := e.CopyFrame(h, 2, dst); CodeOf(err) != CodeFrameUnavailable {
		t.Fatalf("unknown sequence: %v", err)
	}
	// Publish second frame; old sequence becomes unavailable.
	seq2, err := e.PublishFrame(h, 1, 1, []byte{9, 8, 7, 255}, nil)
	if err != nil || seq2 != 2 {
		t.Fatalf("second publish: %d %v", seq2, err)
	}
	if len(cbSeqs) != 2 || cbSeqs[1] != 2 || len(cbKinds) != 2 || cbKinds[1] != "frame" {
		t.Fatalf("second frame callback seqs = %v kinds = %v", cbSeqs, cbKinds)
	}
	if _, err := e.CopyFrame(h, 1, dst); CodeOf(err) != CodeFrameUnavailable {
		t.Fatalf("stale frame sequence accepted: %v", err)
	}
	meta, _ = e.PollFrame(h, 1)
	if !meta.Pending || meta.Sequence != 2 || meta.Width != 1 || meta.Height != 1 || len(meta.Dirty) != 0 {
		t.Fatalf("second frame meta = %+v", meta)
	}
	if meta, _ = e.PollFrame(h, 2); meta.Pending || meta.Sequence != 2 {
		t.Fatalf("poll at latest sequence should not be pending: %+v", meta)
	}
	// Invalid frames rejected.
	for _, tc := range []struct {
		name string
		w, h int
		pix  []byte
		dirt []Rect
	}{
		{"zero dims", 0, 2, nil, nil},
		{"too wide", 8193, 1, nil, nil},
		{"too many pixels", 4000, 3000, nil, nil},
		{"short buffer", 2, 2, make([]byte, 15), nil},
		{"dirty outside", 2, 2, make([]byte, 16), []Rect{{X: 1, Y: 1, W: 2, H: 1}}},
		{"negative dirty", 2, 2, make([]byte, 16), []Rect{{X: -1, Y: 0, W: 1, H: 1}}},
	} {
		if _, err := e.PublishFrame(h, tc.w, tc.h, tc.pix, tc.dirt); CodeOf(err) != CodeFrameInvalid {
			t.Errorf("%s: err=%v, want frame_invalid", tc.name, err)
		}
	}
	if _, err := e.PollFrame(12345, 0); CodeOf(err) != CodeInvalidHandle {
		t.Fatalf("poll invalid handle: %v", err)
	}
}

func TestEngineConcurrentCallsAndDestroy(t *testing.T) {
	e := NewEngine()
	started := make(chan struct{})
	if err := e.RegisterOp("slow", func(ctx context.Context, call *CallContext) (map[string]any, error) {
		close(started)
		time.Sleep(40 * time.Millisecond)
		return map[string]any{"done": true}, nil
	}); err != nil {
		t.Fatal(err)
	}
	h := mustOpen(t, e, "")
	done := make(chan []byte, 1)
	go func() {
		done <- e.Call(h, callReq("slow", ""), nil)
	}()
	<-started
	destroyStart := time.Now()
	e.Destroy()
	destroyElapsed := time.Since(destroyStart)
	res := <-done
	if !envOK(t, res) {
		t.Fatalf("in-flight call failed during destroy: %s", res)
	}
	if destroyElapsed < 25*time.Millisecond {
		t.Fatalf("Destroy returned before in-flight call completed (%v)", destroyElapsed)
	}
	if got := envCode(t, e.Call(h, callReq("ping", ""), nil)); got != CodeEngineDestroyed {
		t.Fatalf("call after destroy during in-flight = %s", got)
	}

	// Concurrent ping calls across multiple sessions (race detector target).
	e2 := NewEngine()
	var handles []uint64
	for i := 0; i < 3; i++ {
		handles = append(handles, mustOpen(t, e2, ""))
	}
	var wg sync.WaitGroup
	errs := make(chan string, 300)
	for _, hh := range handles {
		for g := 0; g < 5; g++ {
			wg.Add(1)
			go func(h uint64) {
				defer wg.Done()
				for i := 0; i < 20; i++ {
					if !envOKBytes(e2.Call(h, callReq("ping", ""), nil)) {
						errs <- "ping failed"
						return
					}
				}
			}(hh)
		}
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	e2.Destroy()
}

func TestFrameStoreSnapshotReuse(t *testing.T) {
	var f FrameStore
	src := make([]byte, 32*16*4)
	rects := []Rect{{W: 32, H: 16}}
	first, err := f.Publish(32, 16, src, rects)
	if err != nil {
		t.Fatal(err)
	}
	for i := range src {
		src[i] = 0xff
	}
	second, err := f.Publish(32, 16, src, rects)
	if err != nil {
		t.Fatal(err)
	}
	clear(src)
	rects[0].W = 0
	dst := make([]byte, len(src))
	if _, err := f.Copy(first, dst); CodeOf(err) != CodeFrameUnavailable {
		t.Fatal("stale frame was available")
	}
	if _, err := f.Copy(second, dst); err != nil || !bytes.Equal(dst, bytes.Repeat([]byte{255}, len(dst))) {
		t.Fatal("new snapshot changed with caller data")
	}
	if meta := f.Poll(first); len(meta.Dirty) != 1 || meta.Dirty[0].W != 32 {
		t.Fatal("dirty rectangles aliased caller")
	}
	small, err := f.Publish(1, 1, src[:4], nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.Copy(small, dst); err != nil || n != 4 || !bytes.Equal(dst[:4], src[:4]) {
		t.Fatal("incorrect resized frame")
	}
}

// A renderer racing a publish may miss a sequence, but must never see a
// mixture of two frames or retain the mutable backing array.
func TestFrameStoreConcurrentCopy(t *testing.T) {
	var f FrameStore
	const n = 64 * 64 * 4
	done := make(chan struct{})
	go func() {
		defer close(done)
		pixels := make([]byte, n)
		for i := 1; i <= 64; i++ {
			for j := range pixels {
				pixels[j] = byte(i)
			}
			if _, err := f.Publish(64, 64, pixels, nil); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	dst := make([]byte, n)
	for {
		meta := f.Poll(0)
		if meta.Pending {
			_, err := f.Copy(meta.Sequence, dst)
			if err != nil && CodeOf(err) != CodeFrameUnavailable {
				t.Fatal(err)
			}
			if err == nil && !bytes.Equal(dst, bytes.Repeat([]byte{byte(meta.Sequence)}, n)) {
				t.Fatal("torn frame")
			}
		}
		select {
		case <-done:
			return
		default:
		}
	}
}
