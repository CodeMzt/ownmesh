// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sync"

	"ownmesh/remote-go/internal/trust"
)

// Engine boundary limits (03 §8.2).
const (
	EngineVersion   = "ownmesh-remote-go/1"
	EnvelopeVersion = 1
	MaxRequestJSON  = 64 * 1024
	MaxResponseJSON = 1 << 20
	MaxSessions     = 4
	MaxFDHashBytes  = 64 << 20
)

// CallbackEvent is delivered to a registered session callback on engine
// threads, never while engine locks are held.
type CallbackEvent struct {
	Handle   uint64
	Kind     string
	Code     string
	Sequence uint64
	Width    int
	Height   int
}

// EventJSON encodes the stable callback event JSON payload. event mirrors kind
// for compatibility with clients that read the newer key.
func (ev CallbackEvent) EventJSON() ([]byte, error) {
	return json.Marshal(struct {
		Handle   uint64 `json:"handle"`
		Kind     string `json:"kind"`
		Event    string `json:"event"`
		Code     string `json:"code"`
		Sequence uint64 `json:"sequence"`
		Width    int    `json:"width"`
		Height   int    `json:"height"`
	}{
		Handle: ev.Handle, Kind: ev.Kind, Event: ev.Kind, Code: ev.Code,
		Sequence: ev.Sequence, Width: ev.Width, Height: ev.Height,
	})
}

// Callback receives engine events. Panics inside callbacks are recovered.
type Callback func(CallbackEvent)

// CallContext is passed to op handlers. FD is non-nil only when the caller
// supplied a borrowed file descriptor; it is owned by the engine and closed
// after the handler returns.
type CallContext struct {
	Params  map[string]any
	FD      BorrowedFD
	HasFD   bool
	Session *Session
	notify  func(kind string)
}

// OpHandler handles one engine op and returns a JSON-serializable result map.
// Returning an *Error preserves its stable code; other errors map to
// internal_error.
type OpHandler func(ctx context.Context, call *CallContext) (map[string]any, error)

// Engine is the pure-Go core behind the C ABI/JNI surface.
type Engine struct {
	mu        sync.Mutex
	slots     [MaxSessions]*sessionSlot
	nextGen   uint32
	destroyed bool
	borrow    FDBorrower
	handlers  map[string]OpHandler
}

type sessionSlot struct {
	active bool
	gen    uint32
	s      *Session
}

type queuedEvent struct {
	ev CallbackEvent
}

// Session is one opaque engine session. Handle encodes slot index and
// generation so use-after-destroy and reused slots are detected.
type Session struct {
	engine         *Engine
	idx            int
	handle         uint64
	callMu         sync.Mutex
	destroyed      bool
	openClaimed    bool
	frames         *FrameStore
	firstPublished bool
	cbMu           sync.Mutex
	cb             Callback
	onClose        func()
	cancelCh       chan struct{}
	cancelOnce     sync.Once
	queueMu        sync.Mutex
	queue          []queuedEvent
}

// EngineOption customizes an Engine.
type EngineOption func(*Engine)

// WithFDBorrower injects the fd duplication backend (tests simulate failure,
// cancellation and fd lifecycle without real descriptors).
func WithFDBorrower(b FDBorrower) EngineOption {
	return func(e *Engine) {
		if b != nil {
			e.borrow = b
		}
	}
}

// NewEngine creates an engine with the built-in ops registered.
func NewEngine(opts ...EngineOption) *Engine {
	e := &Engine{borrow: OSFDBorrower{}, handlers: map[string]OpHandler{}}
	for _, o := range opts {
		o(e)
	}
	e.handlers["ping"] = opPing
	e.handlers["version"] = opVersion
	e.handlers["fd.hash"] = opFDHash
	e.handlers["notify"] = opNotify
	return e
}

// RegisterOp registers a custom op handler (used by platform adapters to bind
// trust/RFB/transfer operations). Built-in names cannot be replaced.
func (e *Engine) RegisterOp(name string, h OpHandler) error {
	if name == "" || h == nil {
		return fail(CodeInvalidParams, "op name and handler are required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.destroyed {
		return fail(CodeEngineDestroyed, "engine is destroyed")
	}
	switch name {
	case "ping", "version", "fd.hash", "notify":
		return fail(CodeInvalidParams, "cannot replace a built-in op")
	}
	e.handlers[name] = h
	return nil
}

// Version returns the engine version string.
func (e *Engine) Version() string { return EngineVersion }

func (e *Engine) lookup(handle uint64) (*Session, *Error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.destroyed {
		return nil, fail(CodeEngineDestroyed, "engine is destroyed")
	}
	low := handle & 0xffffffff
	if low == 0 || low > MaxSessions {
		return nil, fail(CodeInvalidHandle, "unknown session handle")
	}
	slot := e.slots[low-1]
	if slot == nil || !slot.active {
		return nil, fail(CodeInvalidHandle, "unknown session handle")
	}
	if uint64(slot.gen) != handle>>32 {
		return nil, fail(CodeHandleStale, "session handle generation is stale")
	}
	return slot.s, nil
}

// --- JSON envelope helpers ---

func errorEnvelope(code, message string) []byte {
	obj := map[string]any{"v": int64(EnvelopeVersion), "ok": false, "code": code, "message": message}
	b, err := trust.EncodeCanonicalInt64(obj)
	if err != nil {
		return []byte(`{"code":"internal_error","message":"cannot encode error","ok":false,"v":1}`)
	}
	return b
}

func successEnvelope(result map[string]any, extra map[string]any) []byte {
	if result == nil {
		result = map[string]any{}
	}
	obj := map[string]any{"v": int64(EnvelopeVersion), "ok": true, "code": "", "result": result}
	for k, v := range extra {
		obj[k] = v
	}
	b, err := trust.EncodeCanonicalInt64(obj)
	if err != nil {
		return errorEnvelope(CodeInternalError, "cannot encode result")
	}
	if len(b) > MaxResponseJSON {
		return errorEnvelope(CodeResponseTooLarge, "result exceeds response limit")
	}
	return b
}

func errEnvelope(err error) []byte {
	if ge, ok := err.(*Error); ok {
		return errorEnvelope(ge.Code, ge.Message)
	}
	return errorEnvelope(CodeInternalError, "internal error")
}

func parseParams(obj map[string]any) (map[string]any, *Error) {
	pv, ok := obj["params"]
	if !ok {
		return map[string]any{}, nil
	}
	pm, ok := pv.(map[string]any)
	if !ok {
		return nil, fail(CodeInvalidParams, "params must be a JSON object")
	}
	return pm, nil
}

func (e *Engine) borrowFD(rawFD int) (BorrowedFD, *Error) {
	b, err := e.borrow.Borrow(rawFD)
	if err != nil || b == nil {
		return nil, fail(CodeFDUnavailable, "cannot borrow caller file descriptor")
	}
	info, serr := b.Stat()
	if serr != nil {
		_ = b.Close()
		return nil, fail(CodeFDUnavailable, "cannot stat borrowed file descriptor")
	}
	if !info.Mode().IsRegular() {
		_ = b.Close()
		return nil, fail(CodeFDNotRegular, "borrowed fd must be a regular file")
	}
	return b, nil
}

// Open creates a session from a versioned request envelope
// `{"v":1,"op":"open","params":{...}}`. When rawFD is non-nil the caller's fd
// is borrowed for this call only: the engine duplicates it, validates that it
// is a regular file, and closes only its duplicate. The caller retains and
// must close its original fd. The returned JSON result carries the opaque
// handle id.
func (e *Engine) Open(requestJSON []byte, rawFD *int) (uint64, []byte) {
	if len(requestJSON) > MaxRequestJSON {
		return 0, errorEnvelope(CodeRequestTooLarge, "request exceeds 64 KiB")
	}
	val, perr := trust.ParseJSONInt64(requestJSON)
	if perr != nil {
		return 0, errorEnvelope(CodeInvalidJSON, "request is not strict JSON")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return 0, errorEnvelope(CodeInvalidRequest, "request must be an object")
	}
	for k := range obj {
		switch k {
		case "v", "op", "params":
		default:
			return 0, errorEnvelope(CodeInvalidRequest, "unknown request field")
		}
	}
	ver, vok := obj["v"].(int64)
	if !vok {
		return 0, errorEnvelope(CodeInvalidRequest, "missing or invalid v")
	}
	if ver != EnvelopeVersion {
		return 0, errorEnvelope(CodeUnsupportedVer, "unsupported envelope version")
	}
	op, ook := obj["op"].(string)
	if !ook || op != "open" {
		return 0, errorEnvelope(CodeInvalidRequest, "open request requires op=open")
	}
	if _, pe := parseParams(obj); pe != nil {
		return 0, errorEnvelope(pe.Code, pe.Message)
	}
	e.mu.Lock()
	destroyed := e.destroyed
	e.mu.Unlock()
	if destroyed {
		return 0, errorEnvelope(CodeEngineDestroyed, "engine is destroyed")
	}
	if rawFD != nil {
		fd, ferr := e.borrowFD(*rawFD)
		if ferr != nil {
			return 0, errorEnvelope(ferr.Code, ferr.Message)
		}
		_ = fd.Close() // fd is borrowed only for the call duration
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.destroyed {
		return 0, errorEnvelope(CodeEngineDestroyed, "engine is destroyed")
	}
	idx := -1
	for i, slot := range e.slots {
		if slot == nil || !slot.active {
			idx = i
			break
		}
	}
	if idx < 0 {
		return 0, errorEnvelope(CodeTooManySessions, "maximum of 4 active sessions reached")
	}
	e.nextGen++
	if e.nextGen == 0 {
		e.nextGen = 1
	}
	gen := e.nextGen
	handle := uint64(gen)<<32 | uint64(idx+1)
	s := &Session{
		engine: e, idx: idx, handle: handle,
		frames: &FrameStore{}, cancelCh: make(chan struct{}),
	}
	e.slots[idx] = &sessionSlot{active: true, gen: gen, s: s}
	return handle, successEnvelope(map[string]any{"id": handle, "version": EngineVersion}, map[string]any{"id": handle})
}

// Call invokes an op on a session. Requests are capped at 64 KiB strict JSON;
// the result always carries ok, stable code and optional fields. A caller fd
// supplied via rawFD is borrowed (duplicated) for this call and closed on all
// paths without touching the caller's original fd.
func (e *Engine) Call(handle uint64, requestJSON []byte, rawFD *int) []byte {
	if len(requestJSON) > MaxRequestJSON {
		return errorEnvelope(CodeRequestTooLarge, "request exceeds 64 KiB")
	}
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return errorEnvelope(lerr.Code, lerr.Message)
	}
	val, perr := trust.ParseJSONInt64(requestJSON)
	if perr != nil {
		return errorEnvelope(CodeInvalidJSON, "request is not strict JSON")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return errorEnvelope(CodeInvalidRequest, "request must be an object")
	}
	for k := range obj {
		switch k {
		case "v", "op", "params":
		default:
			return errorEnvelope(CodeInvalidRequest, "unknown request field")
		}
	}
	ver, vok := obj["v"].(int64)
	if !vok {
		return errorEnvelope(CodeInvalidRequest, "missing or invalid v")
	}
	if ver != EnvelopeVersion {
		return errorEnvelope(CodeUnsupportedVer, "unsupported envelope version")
	}
	op, ook := obj["op"].(string)
	if !ook || op == "" {
		return errorEnvelope(CodeInvalidRequest, "op is required")
	}
	params, pe := parseParams(obj)
	if pe != nil {
		return errorEnvelope(pe.Code, pe.Message)
	}
	e.mu.Lock()
	handler, exists := e.handlers[op]
	destroyed := e.destroyed
	e.mu.Unlock()
	if destroyed {
		return errorEnvelope(CodeEngineDestroyed, "engine is destroyed")
	}
	if !exists {
		return errorEnvelope(CodeUnknownOp, "unknown op")
	}

	// Borrow the caller fd (duplicate) for the call duration only.
	var borrowed BorrowedFD
	if rawFD != nil {
		b, ferr := e.borrowFD(*rawFD)
		if ferr != nil {
			return errorEnvelope(ferr.Code, ferr.Message)
		}
		borrowed = b
	}
	// The engine-owned duplicate is always closed, on success, error or panic.
	if borrowed != nil {
		defer func() { _ = borrowed.Close() }()
	}

	s.callMu.Lock()
	if s.destroyed {
		s.callMu.Unlock()
		return errorEnvelope(CodeHandleStale, "session is closed")
	}
	call := &CallContext{
		Params: params, FD: borrowed, HasFD: borrowed != nil, Session: s,
		notify: func(kind string) { s.enqueue(CallbackEvent{Kind: kind}) },
	}
	res, herr := safeInvoke(handler, call)
	s.callMu.Unlock()
	if herr != nil {
		return errEnvelope(herr)
	}
	// Callbacks queued by the handler are delivered outside callMu.
	e.drainCallbacks(s)
	return successEnvelope(res, nil)
}

func safeInvoke(h OpHandler, call *CallContext) (res map[string]any, err error) {
	defer func() {
		if r := recover(); r != nil {
			res = nil
			err = fail(CodeInternalError, "handler panic")
		}
	}()
	return h(context.Background(), call)
}

// invokeCallback calls cb with panic protection.
func invokeCallback(cb Callback, ev CallbackEvent) {
	defer func() { _ = recover() }()
	cb(ev)
}

func (e *Engine) drainCallbacks(s *Session) {
	for {
		s.queueMu.Lock()
		if len(s.queue) == 0 {
			s.queueMu.Unlock()
			return
		}
		ev := s.queue[0].ev
		s.queue = s.queue[1:]
		s.queueMu.Unlock()
		s.cbMu.Lock()
		cb := s.cb
		s.cbMu.Unlock()
		if cb == nil {
			continue
		}
		invokeCallback(cb, ev)
	}
}

func (s *Session) enqueue(ev CallbackEvent) {
	ev.Handle = s.handle
	s.queueMu.Lock()
	s.queue = append(s.queue, queuedEvent{ev: ev})
	s.queueMu.Unlock()
}

// Handle returns the session's opaque, generation-checked engine handle.
func (s *Session) Handle() uint64 { return s.handle }

// Done returns a channel closed when the session is closed or the engine is
// destroyed. Close and Destroy close it before waiting for any in-flight call,
// so slow dials can observe cancellation without holding callMu.
func (s *Session) Done() <-chan struct{} { return s.cancelCh }

func (s *Session) triggerCancel() {
	if s.cancelCh == nil {
		return
	}
	s.cancelOnce.Do(func() { close(s.cancelCh) })
}

// ClaimOpen reserves the session's single remote open. It must be called from
// an op handler, which the engine serializes with callMu. A second call returns
// false.
func (s *Session) ClaimOpen() bool {
	if s.openClaimed {
		return false
	}
	s.openClaimed = true
	return true
}

// SetOnClose installs the hook invoked once after the session is closed or the
// engine is destroyed. The hook runs outside callMu.
func (s *Session) SetOnClose(fn func()) {
	s.cbMu.Lock()
	s.onClose = fn
	s.cbMu.Unlock()
}

func (s *Session) triggerOnClose() {
	s.cbMu.Lock()
	fn := s.onClose
	s.onClose = nil
	s.cbMu.Unlock()
	if fn == nil {
		return
	}
	defer func() { _ = recover() }()
	fn()
}

// SetCallback registers (or clears with nil) the session callback. Callbacks
// cannot be set after close/destroy. Returns a result envelope.
func (e *Engine) SetCallback(handle uint64, cb Callback) []byte {
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return errorEnvelope(lerr.Code, lerr.Message)
	}
	s.callMu.Lock()
	defer s.callMu.Unlock()
	if s.destroyed {
		return errorEnvelope(CodeCallbackRejected, "session is closed")
	}
	s.cbMu.Lock()
	s.cb = cb
	s.cbMu.Unlock()
	return successEnvelope(map[string]any{"registered": cb != nil}, nil)
}

// PublishFrame atomically publishes an RGBA frame snapshot and notifies the
// session callback outside locks.
func (e *Engine) PublishFrame(handle uint64, w, h int, rgba []byte, dirty []Rect) (uint64, error) {
	return e.publishFrame(handle, w, h, rgba, dirty, false)
}

// PublishUpdate is for a single ordered RFB decoder. Its region covers all
// writes since the previous publication. An empty slice advances the sequence
// without changing pixels. Other publishers use PublishFrame.
func (e *Engine) PublishUpdate(handle uint64, w, h int, rgba []byte, dirty []Rect) (uint64, error) {
	return e.publishFrame(handle, w, h, rgba, dirty, true)
}

func (e *Engine) publishFrame(handle uint64, w, h int, rgba []byte, dirty []Rect, incremental bool) (uint64, error) {
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return 0, lerr
	}
	seq, perr := s.frames.publish(w, h, rgba, dirty, incremental)
	if perr != nil {
		return 0, perr
	}
	s.callMu.Lock()
	destroyed := s.destroyed
	kind := "frame"
	if !destroyed && !s.firstPublished {
		s.firstPublished = true
		kind = "first_frame"
	}
	s.callMu.Unlock()
	if destroyed {
		return 0, fail(CodeHandleStale, "session is closed")
	}
	s.cbMu.Lock()
	cb := s.cb
	s.cbMu.Unlock()
	if cb != nil {
		invokeCallback(cb, CallbackEvent{Handle: handle, Kind: kind, Sequence: seq, Width: w, Height: h})
	}
	return seq, nil
}

// EmitEvent delivers a non-frame session callback event (for example error or
// closed) outside locks. It returns handle_stale when the session is closed.
func (e *Engine) EmitEvent(handle uint64, kind, code string) error {
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return lerr
	}
	s.callMu.Lock()
	destroyed := s.destroyed
	s.callMu.Unlock()
	if destroyed {
		return fail(CodeHandleStale, "session is closed")
	}
	s.cbMu.Lock()
	cb := s.cb
	s.cbMu.Unlock()
	if cb != nil {
		invokeCallback(cb, CallbackEvent{Handle: handle, Kind: kind, Code: code})
	}
	return nil
}

// PollFrame returns frame metadata newer than sinceSequence.
func (e *Engine) PollFrame(handle uint64, sinceSequence uint64) (FrameMeta, error) {
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return FrameMeta{}, lerr
	}
	return s.frames.Poll(sinceSequence), nil
}

// CopyFrame copies the frame snapshot with the given sequence into dst. It
// returns the required length; on buffer_too_small the return value is the
// required length.
func (e *Engine) CopyFrame(handle uint64, sequence uint64, dst []byte) (int, error) {
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return 0, lerr
	}
	return s.frames.Copy(sequence, dst)
}

// Close destroys one session. It waits for any in-flight call to finish and
// clears callbacks; it is safe to call once per handle (a second close returns
// invalid_handle/handle_stale).
func (e *Engine) Close(handle uint64) []byte {
	s, lerr := e.lookup(handle)
	if lerr != nil {
		return errorEnvelope(lerr.Code, lerr.Message)
	}
	// Close/Destroy signal cancellation before taking callMu so a slow dial
	// holding callMu can observe Done and return.
	s.triggerCancel()
	s.callMu.Lock()
	if s.destroyed {
		s.callMu.Unlock()
		return errorEnvelope(CodeHandleStale, "session is already closed")
	}
	s.destroyed = true
	s.cbMu.Lock()
	s.cb = nil
	s.cbMu.Unlock()
	s.callMu.Unlock()
	s.queueMu.Lock()
	s.queue = nil
	s.queueMu.Unlock()
	e.mu.Lock()
	if e.slots[s.idx] != nil && e.slots[s.idx].s == s {
		e.slots[s.idx].active = false
		e.slots[s.idx].s = nil
	}
	e.mu.Unlock()
	s.triggerOnClose()
	return successEnvelope(map[string]any{"closed": true}, nil)
}

// Destroy shuts down the engine and all sessions. It waits for in-flight
// handlers to return, clears callbacks, and is idempotent. Later calls return
// engine_destroyed.
func (e *Engine) Destroy() {
	e.mu.Lock()
	if e.destroyed {
		e.mu.Unlock()
		return
	}
	e.destroyed = true
	sessions := make([]*Session, 0, MaxSessions)
	for i, slot := range e.slots {
		if slot != nil && slot.active && slot.s != nil {
			sessions = append(sessions, slot.s)
		}
		e.slots[i] = nil
	}
	e.mu.Unlock()
	for _, s := range sessions {
		s.triggerCancel()
	}
	for _, s := range sessions {
		s.callMu.Lock()
		s.destroyed = true
		s.cbMu.Lock()
		s.cb = nil
		s.cbMu.Unlock()
		s.callMu.Unlock()
		s.queueMu.Lock()
		s.queue = nil
		s.queueMu.Unlock()
		s.triggerOnClose()
	}
}

// --- built-in ops ---

func opPing(_ context.Context, call *CallContext) (map[string]any, error) {
	return map[string]any{"pong": true, "version": EngineVersion}, nil
}

func opVersion(_ context.Context, call *CallContext) (map[string]any, error) {
	return map[string]any{"version": EngineVersion}, nil
}

func opFDHash(_ context.Context, call *CallContext) (map[string]any, error) {
	if !call.HasFD || call.FD == nil {
		return nil, fail(CodeInvalidParams, "fd.hash requires a borrowed file descriptor")
	}
	h := sha256.New()
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, err := call.FD.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > MaxFDHashBytes {
				return nil, fail(CodeFDReadFailed, "file exceeds fd.hash bound")
			}
			_, _ = h.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fail(CodeFDReadFailed, "reading borrowed fd failed")
		}
	}
	return map[string]any{"bytes": total, "sha256": hex.EncodeToString(h.Sum(nil))}, nil
}

func opNotify(_ context.Context, call *CallContext) (map[string]any, error) {
	kind, _ := call.Params["kind"].(string)
	if kind == "" {
		return nil, fail(CodeInvalidParams, "notify requires a non-empty kind")
	}
	if call.notify != nil {
		call.notify(kind)
	}
	return map[string]any{"queued": true}, nil
}
