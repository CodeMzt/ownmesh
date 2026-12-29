// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/vnc"
)

const (
	testTargetID = "fixture-target-01"
	testPassword = "pass1234"
	testW        = 64
	testH        = 48
)

func fixturePixel(x, y, w, h int) [4]byte {
	switch {
	case x == 0 && y == 0:
		return [4]byte{255, 0, 0, 255}
	case x == w-1 && y == 0:
		return [4]byte{0, 255, 128, 255}
	case x == 0 && y == h-1:
		return [4]byte{64, 128, 255, 255}
	case x == w-1 && y == h-1:
		return [4]byte{200, 100, 50, 255}
	case y == 1:
		return [4]byte{byte(x * 4), byte(x * 2), byte(255 - x*3), 255}
	case x == 1:
		return [4]byte{byte(y * 5), byte(y * 3), byte(255 - y*5), 255}
	default:
		return [4]byte{16, 32, 48, 255}
	}
}

func fixtureRGBA(w, h int) []byte {
	out := make([]byte, 0, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			p := fixturePixel(x, y, w, h)
			out = append(out, p[0], p[1], p[2], p[3])
		}
	}
	return out
}

func rawFrameMessage(w, h int) []byte {
	raw := make([]byte, 0, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			p := fixturePixel(x, y, w, h)
			raw = append(raw, p[2], p[1], p[0], 0)
		}
	}
	msg := make([]byte, 0, 4+12+len(raw))
	msg = append(msg, 0, 0, 0, 1) // FramebufferUpdate, pad, 1 rect
	var rh [12]byte
	binary.BigEndian.PutUint16(rh[4:6], uint16(w))
	binary.BigEndian.PutUint16(rh[6:8], uint16(h))
	msg = append(msg, rh[:]...)
	msg = append(msg, raw...)
	return msg
}

func emptyUpdate() []byte { return []byte{0, 0, 0, 0} }

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1000, 0)} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type fakeDialer struct {
	mu    sync.Mutex
	calls int
	fn    func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error)
}

func (d *fakeDialer) Dial(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
	d.mu.Lock()
	d.calls++
	d.mu.Unlock()
	return d.fn(ctx, p)
}

func (d *fakeDialer) callCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.calls
}

type fakeServerConfig struct {
	beforeFirstRequest func()
	handshakeDelay     time.Duration
	credential         []byte
	rejectAuth         bool
	w, h               int
	firstUpdate        []byte
	updates            [][]byte // optional ordered replies for requests 1..len(updates)
	beforeUpdate       func(reqNum int)
	emptyReplies       bool
	holdOpen           bool
	malicious          bool
	clock              *fakeClock
	requestTimes       []time.Time
	requestInc         []bool
	requestMu          sync.Mutex
	configChecked      bool
}

func (c *fakeServerConfig) recordRequest(now time.Time, incremental bool) int {
	c.requestMu.Lock()
	defer c.requestMu.Unlock()
	c.requestTimes = append(c.requestTimes, now)
	c.requestInc = append(c.requestInc, incremental)
	return len(c.requestTimes)
}

func (c *fakeServerConfig) requests() []time.Time {
	c.requestMu.Lock()
	defer c.requestMu.Unlock()
	return append([]time.Time(nil), c.requestTimes...)
}

func (c *fakeServerConfig) requestFlags() []bool {
	c.requestMu.Lock()
	defer c.requestMu.Unlock()
	return append([]bool(nil), c.requestInc...)
}

func startFakeRFBServer(t *testing.T, cfg *fakeServerConfig) func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
	t.Helper()
	if cfg.credential == nil {
		cfg.credential = []byte(testPassword)
	}
	if cfg.w == 0 {
		cfg.w, cfg.h = testW, testH
	}
	return func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
		client, server := net.Pipe()
		go serveFakeRFB(t, server, cfg)
		return client, nil
	}
}

func serveFakeRFB(t *testing.T, conn net.Conn, cfg *fakeServerConfig) {
	defer conn.Close()
	readFull := func(buf []byte) error {
		_, err := io.ReadFull(conn, buf)
		return err
	}
	if _, err := conn.Write([]byte(rfb.ProtocolVersionString)); err != nil {
		return
	}
	var ver [12]byte
	if err := readFull(ver[:]); err != nil || string(ver[:]) != rfb.ProtocolVersionString {
		return
	}
	time.Sleep(cfg.handshakeDelay)
	if _, err := conn.Write([]byte{2, rfb.SecurityTypeNone, rfb.SecurityTypeVncAuth}); err != nil {
		return
	}
	var sel [1]byte
	if err := readFull(sel[:]); err != nil || sel[0] != rfb.SecurityTypeVncAuth {
		return
	}
	challenge := make([]byte, 16)
	for i := range challenge {
		challenge[i] = byte(i * 0x11)
	}
	time.Sleep(cfg.handshakeDelay)
	if _, err := conn.Write(challenge); err != nil {
		return
	}
	var resp [16]byte
	if err := readFull(resp[:]); err != nil {
		return
	}
	if cfg.rejectAuth {
		var fail [8]byte
		binary.BigEndian.PutUint32(fail[0:4], 1)
		binary.BigEndian.PutUint32(fail[4:8], 4)
		_, _ = conn.Write(append(fail[:], []byte("nope")...))
		return
	}
	want, err := vnc.Response(cfg.credential, challenge)
	if err != nil || subtle.ConstantTimeCompare(resp[:], want[:]) != 1 {
		var fail [4]byte
		binary.BigEndian.PutUint32(fail[:], 1)
		_, _ = conn.Write(fail[:])
		return
	}
	time.Sleep(cfg.handshakeDelay)
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return
	}
	var clientInit [1]byte
	if err := readFull(clientInit[:]); err != nil {
		return
	}
	// ServerInit: 64x48 canonical pixel format, name "Fixture".
	init := make([]byte, 0, 24+7)
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(cfg.w))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(cfg.h))
	init = append(init, hdr[:]...)
	pf := rfb.CanonicalPixelFormat().Marshal()
	init = append(init, pf[:]...)
	var nl [4]byte
	binary.BigEndian.PutUint32(nl[:], 7)
	init = append(init, nl[:]...)
	init = append(init, []byte("Fixture")...)
	if _, err := conn.Write(init); err != nil {
		return
	}
	// Read handshake configuration exactly: SetPixelFormat (20) + SetEncodings (4+4*7).
	var setPF [20]byte
	if err := readFull(setPF[:]); err != nil {
		return
	}
	wantPF := rfb.CanonicalSetPixelFormatMessage()
	if string(setPF[:]) != string(wantPF[:]) {
		return
	}
	var seHdr [4]byte
	if err := readFull(seHdr[:]); err != nil {
		return
	}
	count := int(binary.BigEndian.Uint16(seHdr[2:4]))
	body := make([]byte, count*4)
	if err := readFull(body); err != nil {
		return
	}
	cfg.configChecked = seHdr[0] == rfb.ClientMsgSetEncodings && count == 7
	if cfg.beforeFirstRequest != nil {
		cfg.beforeFirstRequest()
	}
	for {
		var typ [1]byte
		if err := readFull(typ[:]); err != nil {
			return
		}
		switch typ[0] {
		case rfb.ClientMsgFramebufferUpdateRequest:
			var rest [9]byte
			if err := readFull(rest[:]); err != nil {
				return
			}
			var now time.Time
			if cfg.clock != nil {
				now = cfg.clock.Now()
			}
			n := cfg.recordRequest(now, rest[0] != 0)
			if len(cfg.updates) > 0 && n <= len(cfg.updates) {
				if cfg.beforeUpdate != nil {
					cfg.beforeUpdate(n)
				}
				if _, err := conn.Write(cfg.updates[n-1]); err != nil {
					return
				}
				continue
			}
			if n == 1 {
				if cfg.holdOpen {
					continue
				}
				if _, err := conn.Write(cfg.firstUpdate); err != nil {
					return
				}
			} else {
				if cfg.malicious {
					msg := make([]byte, 4+12)
					msg[3] = 1
					binary.BigEndian.PutUint16(msg[4+4:4+6], 1)
					binary.BigEndian.PutUint16(msg[4+6:4+8], 1)
					binary.BigEndian.PutUint32(msg[4+8:4+12], 16) // ZRLE: unoffered
					_, _ = conn.Write(msg)
					continue
				}
				if cfg.emptyReplies {
					if _, err := conn.Write(emptyUpdate()); err != nil {
						return
					}
				}
			}
		case rfb.ClientMsgSetPixelFormat:
			var rest [19]byte
			if err := readFull(rest[:]); err != nil {
				return
			}
		case rfb.ClientMsgSetEncodings:
			var hdr3 [3]byte
			if err := readFull(hdr3[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr3[1:3]))
			if _, err := io.CopyN(io.Discard, conn, int64(n*4)); err != nil {
				return
			}
		case rfb.ClientMsgClientFence:
			var fh [8]byte
			if err := readFull(fh[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, conn, int64(fh[7])); err != nil {
				return
			}
		case rfb.ClientMsgClientCutText:
			var ch [7]byte
			if err := readFull(ch[:]); err != nil {
				return
			}
			l := int32(binary.BigEndian.Uint32(ch[3:7]))
			if l > 0 {
				if _, err := io.CopyN(io.Discard, conn, int64(l)); err != nil {
					return
				}
			}
		default:
			return
		}
	}
}

type testHarness struct {
	engine *transport.Engine
	ops    *ops
	handle uint64
	events chan transport.CallbackEvent
	dialer *fakeDialer
	srvCfg *fakeServerConfig
	clock  *fakeClock
}

func newHarness(t *testing.T, cfg *fakeServerConfig, deps Deps) *testHarness {
	t.Helper()
	e := transport.NewEngine()
	if cfg == nil {
		cfg = &fakeServerConfig{}
	}
	if cfg.credential == nil {
		cfg.credential = []byte(testPassword)
	}
	if cfg.firstUpdate == nil {
		cfg.firstUpdate = rawFrameMessage(testW, testH)
	}
	if cfg.w == 0 {
		cfg.w, cfg.h = testW, testH
	}
	dialFn := startFakeRFBServer(t, cfg)
	d := &fakeDialer{fn: func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) { return dialFn(ctx, p) }}
	if deps.Dialer == nil {
		deps.Dialer = d
	}
	if deps.Clock == nil && cfg.clock != nil {
		deps.Clock = cfg.clock
	}
	o := newOps(e, deps)
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	h := mustOpenSession(t, e)
	events := make(chan transport.CallbackEvent, 256)
	if !envelopeOK(e.SetCallback(h, func(ev transport.CallbackEvent) { events <- ev })) {
		t.Fatal("set callback failed")
	}
	return &testHarness{engine: e, ops: o, handle: h, events: events, dialer: d, srvCfg: cfg, clock: cfg.clock}
}

func mustOpenSession(t *testing.T, e *transport.Engine) uint64 {
	t.Helper()
	h, raw := e.Open([]byte(`{"v":1,"op":"open","params":{}}`), nil)
	if h == 0 || !envelopeOK(raw) {
		t.Fatalf("engine open failed: %s", raw)
	}
	return h
}

func envelopeOK(raw []byte) bool {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return false
	}
	ok, _ := m["ok"].(bool)
	return ok
}

func envelopeCode(raw []byte) string {
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	c, _ := m["code"].(string)
	return c
}

func rfbOpenRequest(params map[string]any) []byte {
	b, _ := json.Marshal(map[string]any{"v": 1, "op": "rfb.open", "params": params})
	return b
}

func baseOpenParams() map[string]any {
	return map[string]any{
		"target_id":            testTargetID,
		"host":                 "100.64.0.10",
		"port":                 22380,
		"ssh_host_fingerprint": "SHA256:fixturefixturefixturefixturefixturefixturefixturefixture=",
		"remote_grant":         "view",
		"clipboard":            false,
		"requested_fps":        30,
		"desktop_password":     testPassword,
	}
}

func waitEvent(t *testing.T, ch <-chan transport.CallbackEvent, kind string) transport.CallbackEvent {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.Kind == kind {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %q", kind)
		}
	}
}

func (h *testHarness) open(t *testing.T, overrides map[string]any) []byte {
	t.Helper()
	params := baseOpenParams()
	for k, v := range overrides {
		if v == nil {
			delete(params, k)
		} else {
			params[k] = v
		}
	}
	return h.engine.Call(h.handle, rfbOpenRequest(params), nil)
}

func (h *testHarness) sessionState() *rfbSession {
	h.ops.mu.Lock()
	defer h.ops.mu.Unlock()
	for _, st := range h.ops.sessions {
		if st.handle == h.handle {
			return st
		}
	}
	return nil
}

func (h *testHarness) prepare() []byte {
	p := baseOpenParams()
	delete(p, "desktop_password")
	req, _ := json.Marshal(map[string]any{"v": 1, "op": "rfb.prepare", "params": p})
	return h.engine.Call(h.handle, req, nil)
}

func TestPreparedStreamAllowsProgressAcrossVNCHandshake(t *testing.T) {
	h := newHarness(t, &fakeServerConfig{handshakeDelay: 200 * time.Millisecond}, Deps{HandshakeTimeout: 500 * time.Millisecond})
	defer h.engine.Destroy()
	if !envelopeOK(h.prepare()) {
		t.Fatal("prepare failed")
	}
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("RFB handshake with progress: %s", envelopeCode(raw))
	}
	waitEvent(t, h.events, "first_frame")
	if h.dialer.callCount() != 1 {
		t.Fatal("repeated a successful authentication")
	}
}

func TestPreparedStreamOpensOnVerifiedConnection(t *testing.T) {
	h := newHarness(t, nil, Deps{})
	defer h.engine.Destroy()
	if !envelopeOK(h.prepare()) || h.dialer.callCount() != 1 {
		t.Fatal("preparation must complete SSH without a desktop password")
	}
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("open after prepare: %s", raw)
	}
	waitEvent(t, h.events, "first_frame")
	if h.dialer.callCount() != 1 || envelopeOK(h.open(t, nil)) {
		t.Fatal("expected one connection and one open")
	}
}

func TestPreparedStreamRejectsTargetChangeAndCannotBeReused(t *testing.T) {
	h := newHarness(t, nil, Deps{})
	defer h.engine.Destroy()
	if !envelopeOK(h.prepare()) {
		t.Fatal("prepare failed")
	}
	if envelopeOK(h.open(t, map[string]any{"ssh_host_fingerprint": "replacement"})) ||
		envelopeOK(h.open(t, nil)) || h.dialer.callCount() != 1 {
		t.Fatal("changed binding must discard the stream without redial")
	}
}

func TestPreparedStreamClosesWithHandle(t *testing.T) {
	h := newHarness(t, nil, Deps{})
	defer h.engine.Destroy()
	if !envelopeOK(h.prepare()) {
		t.Fatal("prepare failed")
	}
	h.engine.Close(h.handle)
	h.ops.mu.Lock()
	defer h.ops.mu.Unlock()
	if len(h.ops.prepared) != 0 {
		t.Fatal("closed handle retained the prepared connection")
	}
}

func TestRFBOpenSuccessFirstFrameAndCloseIdempotent(t *testing.T) {
	cfg := &fakeServerConfig{emptyReplies: true}
	h := newHarness(t, cfg, Deps{})
	defer h.engine.Destroy()
	raw := h.open(t, nil)
	if !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	var result struct {
		OK     bool           `json:"ok"`
		Result map[string]any `json:"result"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Result["opened"] != true || result.Result["width"] != float64(testW) ||
		result.Result["height"] != float64(testH) || result.Result["title"] != "Fixture" {
		t.Fatalf("rfb.open result = %s", raw)
	}
	ev := waitEvent(t, h.events, "first_frame")
	if ev.Sequence != 1 || ev.Width != testW || ev.Height != testH {
		t.Fatalf("first_frame event = %+v", ev)
	}
	meta, err := h.engine.PollFrame(h.handle, 0)
	if err != nil || !meta.Pending || meta.Sequence != 1 || meta.Width != testW || meta.Height != testH {
		t.Fatalf("poll frame = %+v err=%v", meta, err)
	}
	if len(meta.Dirty) != 1 || meta.Dirty[0] != (transport.Rect{X: 0, Y: 0, W: testW, H: testH}) {
		t.Fatalf("dirty = %+v", meta.Dirty)
	}
	dst := make([]byte, testW*testH*4)
	n, err := h.engine.CopyFrame(h.handle, meta.Sequence, dst)
	if err != nil || n != len(dst) {
		t.Fatalf("copy frame n=%d err=%v", n, err)
	}
	want := fixtureRGBA(testW, testH)
	if string(dst) != string(want) {
		for i := range dst {
			if dst[i] != want[i] {
				t.Fatalf("frame pixel byte %d = %02x, want %02x", i, dst[i], want[i])
			}
		}
	}
	// rfb.close is idempotent and returns {closed:true}.
	for i := 0; i < 2; i++ {
		closeRaw := h.engine.Call(h.handle, []byte(`{"v":1,"op":"rfb.close"}`), nil)
		if !envelopeOK(closeRaw) {
			t.Fatalf("rfb.close #%d failed: %s", i+1, closeRaw)
		}
		var m struct {
			Result map[string]any `json:"result"`
		}
		_ = json.Unmarshal(closeRaw, &m)
		if m.Result["closed"] != true {
			t.Fatalf("rfb.close result = %s", closeRaw)
		}
	}
	st := h.sessionState()
	if st == nil {
		t.Fatal("session state missing")
	}
	select {
	case <-st.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("reader did not exit after rfb.close")
	}
	// A second rfb.open on the same engine session is rejected.
	second := h.open(t, nil)
	if envelopeCode(second) != transport.CodeInvalidRequest {
		t.Fatalf("second rfb.open code = %q raw=%s", envelopeCode(second), second)
	}
}

func TestRFBOpenPasswordRequiredAndAuthFailed(t *testing.T) {
	cfg := &fakeServerConfig{}
	h := newHarness(t, cfg, Deps{})
	defer h.engine.Destroy()
	raw := h.open(t, map[string]any{"desktop_password": nil})
	if envelopeCode(raw) != "password_required" {
		t.Fatalf("missing password code = %q raw=%s", envelopeCode(raw), raw)
	}
	if h.dialer.callCount() != 0 {
		t.Fatal("dialer called despite password_required")
	}

	cfg2 := &fakeServerConfig{rejectAuth: true}
	h2 := newHarness(t, cfg2, Deps{})
	defer h2.engine.Destroy()
	raw2 := h2.open(t, map[string]any{"desktop_password": "wrongpass"})
	if envelopeCode(raw2) != "auth_failed" {
		t.Fatalf("auth failure code = %q raw=%s", envelopeCode(raw2), raw2)
	}
}

func TestRFBOpenMaliciousEncodingEvents(t *testing.T) {
	cfg := &fakeServerConfig{malicious: true, emptyReplies: true}
	h := newHarness(t, cfg, Deps{})
	defer h.engine.Destroy()
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	waitEvent(t, h.events, "first_frame")
	evErr := waitEvent(t, h.events, "error")
	if evErr.Code != "unsupported_encoding" {
		t.Fatalf("error event code = %q", evErr.Code)
	}
	evClosed := waitEvent(t, h.events, "closed")
	if evClosed.Code != "unsupported_encoding" {
		t.Fatalf("closed event code = %q", evClosed.Code)
	}
}

func TestRFBOpenHandshakeTimeoutClosesConn(t *testing.T) {
	clientPipe, serverPipe := net.Pipe()
	defer serverPipe.Close()
	tracked := &trackingConn{Conn: clientPipe}
	dialer := &fakeDialer{fn: func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
		return tracked, nil
	}}
	e := transport.NewEngine()
	o := newOps(e, Deps{Dialer: dialer, HandshakeTimeout: 120 * time.Millisecond})
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	defer e.Destroy()
	h := mustOpenSession(t, e)
	start := time.Now()
	raw := e.Call(h, rfbOpenRequest(baseOpenParams()), nil)
	if envelopeCode(raw) != "handshake_timeout" {
		t.Fatalf("timeout code = %q raw=%s", envelopeCode(raw), raw)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("handshake timeout took too long")
	}
	if !tracked.closed.Load() {
		t.Fatal("underlying conn was not closed on handshake timeout")
	}
}

type trackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestRFBOpenDestroyReclaimsReader(t *testing.T) {
	cfg := &fakeServerConfig{holdOpen: true}
	h := newHarness(t, cfg, Deps{})
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	st := h.sessionState()
	if st == nil {
		t.Fatal("session state missing")
	}
	// Ensure the reader is actually blocked in ReadMessage before Destroy.
	time.Sleep(20 * time.Millisecond)
	done := st.doneCh
	h.engine.Destroy()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reader goroutine did not exit after Engine.Destroy")
	}
}

type updateNotifyConn struct {
	net.Conn
	writing chan struct{}
}

func (c *updateNotifyConn) Write(p []byte) (int, error) {
	if len(p) == 10 && p[0] == rfb.ClientMsgFramebufferUpdateRequest {
		close(c.writing)
	}
	return c.Conn.Write(p)
}

func TestCancelWhileFirstUpdateWriteIsBlocked(t *testing.T) {
	stalled, release := make(chan struct{}), make(chan struct{})
	client, server := net.Pipe()
	cfg := &fakeServerConfig{beforeFirstRequest: func() { <-release }}
	h := newHarness(t, cfg, Deps{Dialer: &fakeDialer{fn: func(context.Context, DialParams) (io.ReadWriteCloser, error) {
		go serveFakeRFB(t, server, cfg)
		return &updateNotifyConn{client, stalled}, nil
	}}})
	defer h.engine.Destroy()
	defer close(release)
	opened := make(chan []byte, 1)
	go func() { opened <- h.engine.Call(h.handle, rfbOpenRequest(baseOpenParams()), nil) }()
	select {
	case <-stalled:
	case <-time.After(2 * time.Second):
		t.Fatal("RFB handshake stalled before test")
	}
	closed := make(chan []byte, 1)
	go func() { closed <- h.engine.Close(h.handle) }()
	select {
	case result := <-closed:
		if !envelopeOK(result) {
			t.Fatal("close failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close waited behind the first frame request")
	}
	if raw := <-opened; envelopeCode(raw) != transport.CodeHandleStale {
		t.Fatalf("cancelled open: %s", envelopeCode(raw))
	}
}

func TestRFBOpenCancelWhileDialing(t *testing.T) {
	e := transport.NewEngine()
	entered := make(chan struct{})
	release := make(chan struct{})
	dialer := &fakeDialer{fn: func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
		close(entered)
		<-ctx.Done()
		close(release)
		return nil, ctx.Err()
	}}
	o := newOps(e, Deps{Dialer: dialer})
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	h := mustOpenSession(t, e)
	callDone := make(chan []byte, 1)
	go func() { callDone <- e.Call(h, rfbOpenRequest(baseOpenParams()), nil) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("dial not entered")
	}
	closeDone := make(chan []byte, 1)
	go func() { closeDone <- e.Close(h) }()
	select {
	case raw := <-callDone:
		if envelopeCode(raw) != transport.CodeHandleStale {
			t.Fatalf("cancelled open code = %q raw=%s", envelopeCode(raw), raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dial call did not return after Close")
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked on slow dial")
	}
	select {
	case <-release:
	case <-time.After(2 * time.Second):
		t.Fatal("dial context was not cancelled")
	}
	e.Destroy()
}

func TestRFBOpenDeadlineCoversCredentialDerivation(t *testing.T) {
	dialer := &fakeDialer{fn: func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
		return nil, context.DeadlineExceeded
	}}
	e := transport.NewEngine()
	o := newOps(e, Deps{Dialer: dialer, HandshakeTimeout: time.Nanosecond})
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	defer e.Destroy()
	h := mustOpenSession(t, e)
	params := baseOpenParams()
	params["desktop_password"] = "ownmesh-fixture-passphrase-v1" // long enough to trigger PBKDF2
	raw := e.Call(h, rfbOpenRequest(params), nil)
	if envelopeCode(raw) != "handshake_timeout" {
		t.Fatalf("code = %q raw=%s", envelopeCode(raw), raw)
	}
	if dialer.callCount() != 0 {
		t.Fatalf("dialer calls = %d, want 0 after derivation deadline", dialer.callCount())
	}
}

type blockingVault struct {
	entered chan struct{}
	release chan struct{}
}

func (v *blockingVault) LoadDesktopCredential(ctx context.Context, peerID string) ([]byte, error) {
	close(v.entered)
	<-v.release
	return []byte(testPassword), nil
}

func (v *blockingVault) StoreDesktopCredential(ctx context.Context, peerID string, credential []byte) error {
	return nil
}

func (v *blockingVault) DeleteDesktopCredential(ctx context.Context, peerID string) error {
	return nil
}

func TestRFBOpenCancelAfterCredentialResolutionSkipsDial(t *testing.T) {
	vault := &blockingVault{entered: make(chan struct{}), release: make(chan struct{})}
	dialer := &fakeDialer{fn: func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
		return nil, context.Canceled
	}}
	e := transport.NewEngine()
	o := newOps(e, Deps{Dialer: dialer, CredentialVault: vault, HandshakeTimeout: 30 * time.Second})
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	defer e.Destroy()
	h := mustOpenSession(t, e)
	params := baseOpenParams()
	delete(params, "desktop_password")
	callDone := make(chan []byte, 1)
	go func() { callDone <- e.Call(h, rfbOpenRequest(params), nil) }()
	select {
	case <-vault.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("credential vault was not called")
	}
	closeDone := make(chan []byte, 1)
	go func() { closeDone <- e.Close(h) }()
	// The cancel signal must be observable while the credential callback blocks.
	select {
	case <-closeDone:
		t.Fatal("Close returned before credential resolution finished")
	case <-time.After(30 * time.Millisecond):
	}
	close(vault.release)
	select {
	case raw := <-callDone:
		if envelopeCode(raw) != transport.CodeHandleStale {
			t.Fatalf("cancelled open code = %q raw=%s", envelopeCode(raw), raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("open did not return after credential resolution")
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	if dialer.callCount() != 0 {
		t.Fatalf("dialer calls = %d, want 0 after cancellation", dialer.callCount())
	}
}

func TestRFBOpenTooManySessions(t *testing.T) {
	e := transport.NewEngine()
	for i := 0; i < transport.MaxSessions; i++ {
		mustOpenSession(t, e)
	}
	_, raw := e.Open([]byte(`{"v":1,"op":"open","params":{}}`), nil)
	if envelopeCode(raw) != transport.CodeTooManySessions {
		t.Fatalf("5th open code = %q raw=%s", envelopeCode(raw), raw)
	}
	e.Destroy()
}

func TestRFBOpenPacingIntervals(t *testing.T) {
	cases := []struct {
		fps      int
		interval time.Duration
	}{
		{60, time.Second / 60},
		{30, time.Second / 30},
		{15, time.Second / 15},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%dfps", tc.fps), func(t *testing.T) {
			clock := newFakeClock()
			cfg := &fakeServerConfig{emptyReplies: true, clock: clock}
			h := newHarness(t, cfg, Deps{Clock: clock})
			defer h.engine.Destroy()
			params := baseOpenParams()
			params["requested_fps"] = tc.fps
			raw := h.engine.Call(h.handle, rfbOpenRequest(params), nil)
			if !envelopeOK(raw) {
				t.Fatalf("rfb.open failed: %s", raw)
			}
			waitEvent(t, h.events, "first_frame")
			// Wait for the server to have observed the initial request.
			deadline := time.Now().Add(2 * time.Second)
			for len(cfg.requests()) < 1 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if got := cfg.requests(); len(got) != 1 || !got[0].Equal(clock.Now()) {
				t.Fatalf("initial requests = %v clock=%v", got, clock.Now())
			}
			base := clock.Now()
			for i := 1; i <= 3; i++ {
				clock.Advance(tc.interval - time.Nanosecond)
				time.Sleep(25 * time.Millisecond)
				if n := len(cfg.requests()); n != i {
					t.Fatalf("request %d sent early: got %d requests", i+1, n)
				}
				clock.Advance(time.Nanosecond)
				wantTime := base.Add(time.Duration(i) * tc.interval)
				deadline := time.Now().Add(2 * time.Second)
				for len(cfg.requests()) < i+1 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				reqs := cfg.requests()
				if len(reqs) != i+1 {
					t.Fatalf("request %d not sent within timeout", i+1)
				}
				if !reqs[i].Equal(wantTime) {
					t.Fatalf("request %d at %v, want %v", i+1, reqs[i], wantTime)
				}
				// The empty update triggers a frame event; wait for it before
				// the next pacing window starts.
				waitEvent(t, h.events, "frame")
			}
		})
	}
}

func TestRFBOpenParamsValidation(t *testing.T) {
	cases := []struct {
		name      string
		overrides map[string]any
	}{
		{"unknown key", map[string]any{"extra": 1}},
		{"bad port", map[string]any{"port": 2222}},
		{"bad grant", map[string]any{"remote_grant": "admin"}},
		{"bad fps", map[string]any{"requested_fps": 45}},
		{"tcp wrong host", map[string]any{"transport": "tcp", "host": "10.0.0.1", "port": 5901}},
		{"tcp port low", map[string]any{"transport": "tcp", "host": "127.0.0.1", "port": 1023}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, &fakeServerConfig{}, Deps{})
			defer h.engine.Destroy()
			params := baseOpenParams()
			for k, v := range tc.overrides {
				params[k] = v
			}
			raw := h.engine.Call(h.handle, rfbOpenRequest(params), nil)
			if envelopeCode(raw) != transport.CodeInvalidRequest {
				t.Fatalf("code = %q raw=%s", envelopeCode(raw), raw)
			}
		})
	}
}

func TestParseOpenParamsAcceptsIgnoredFieldsAndDefaults(t *testing.T) {
	params := map[string]any{
		"target_id":            testTargetID,
		"host":                 "100.64.0.10",
		"ssh_host_fingerprint": "SHA256:fixture",
		"remote_grant":         "view",
		"certificate_revision": int64(3),
		"certificate_id":       "abc123",
		"files_grant":          "read",
		"mode":                 "view_only",
	}
	p, err := parseOpenParams(params)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Port != 0 || p.Transport != "ssh" || p.RequestedFPS != 30 || p.Clipboard {
		t.Fatalf("defaults wrong: %+v", p)
	}
	tcp := map[string]any{
		"target_id": testTargetID, "host": "127.0.0.1", "port": int64(5901),
		"remote_grant": "control", "transport": "tcp", "clipboard": true,
	}
	p, err = parseOpenParams(tcp)
	if err != nil {
		t.Fatalf("tcp parse: %v", err)
	}
	if p.Transport != "tcp" || p.Port != 5901 || !p.Clipboard {
		t.Fatalf("tcp params = %+v", p)
	}
}

func desktopSizeUpdate(w, h int) []byte {
	msg := make([]byte, 4+12)
	msg[3] = 1
	binary.BigEndian.PutUint16(msg[8:10], uint16(w))
	binary.BigEndian.PutUint16(msg[10:12], uint16(h))
	enc := rfb.EncodingDesktopSize
	binary.BigEndian.PutUint32(msg[12:16], uint32(enc))
	return msg
}

func extendedDesktopSizeRect(w, h int) []byte {
	var b bytes.Buffer
	var rh [12]byte
	binary.BigEndian.PutUint16(rh[4:6], uint16(w))
	binary.BigEndian.PutUint16(rh[6:8], uint16(h))
	enc := rfb.EncodingExtendedDesktopSize
	binary.BigEndian.PutUint32(rh[8:12], uint32(enc))
	b.Write(rh[:])
	b.Write([]byte{1, 0, 0, 0}) // 1 screen, zero padding
	var scr [16]byte
	binary.BigEndian.PutUint32(scr[0:4], 1)
	binary.BigEndian.PutUint16(scr[8:10], uint16(w))
	binary.BigEndian.PutUint16(scr[10:12], uint16(h))
	b.Write(scr[:])
	return b.Bytes()
}

func extendedDesktopSizeUpdate(w, h int) []byte {
	rect := extendedDesktopSizeRect(w, h)
	msg := make([]byte, 0, 4+len(rect))
	msg = append(msg, 0, 0, 0, 1)
	msg = append(msg, rect...)
	return msg
}

func tightFillRect(w, h int, r, g, b byte) []byte {
	var rh [12]byte
	binary.BigEndian.PutUint16(rh[4:6], uint16(w))
	binary.BigEndian.PutUint16(rh[6:8], uint16(h))
	binary.BigEndian.PutUint32(rh[8:12], uint32(rfb.EncodingTight))
	out := make([]byte, 0, 12+4)
	out = append(out, rh[:]...)
	out = append(out, rfb.TightFill<<4, r, g, b)
	return out
}

func waitRequests(t *testing.T, cfg *fakeServerConfig, want int) []bool {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for len(cfg.requestFlags()) < want && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	flags := cfg.requestFlags()
	if len(flags) < want {
		t.Fatalf("got %d FramebufferUpdateRequests, want at least %d", len(flags), want)
	}
	return flags
}

func TestRFBOpenSkipsNonPixelUpdatesBeforeFirstFrame(t *testing.T) {
	cases := []struct {
		name  string
		first []byte
	}{
		{"DesktopSize-only", desktopSizeUpdate(testW, testH)},
		{"ExtendedDesktopSize-only", extendedDesktopSizeUpdate(testW, testH)},
		{"empty update", emptyUpdate()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req2Seen := make(chan struct{})
			releaseReq2 := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseReq2) }) }
			t.Cleanup(release)

			cfg := &fakeServerConfig{
				updates:      [][]byte{tc.first, rawFrameMessage(testW, testH)},
				emptyReplies: true,
				beforeUpdate: func(reqNum int) {
					if reqNum == 2 {
						close(req2Seen)
						<-releaseReq2
					}
				},
			}
			h := newHarness(t, cfg, Deps{})
			defer h.engine.Destroy()
			if raw := h.open(t, nil); !envelopeOK(raw) {
				t.Fatalf("rfb.open failed: %s", raw)
			}
			// Request 2 is only sent after loop.go finishes handling the first
			// update; hold request 2's reply so any spurious publish is caught
			// before the real frame is sent.
			select {
			case <-req2Seen:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for second FramebufferUpdateRequest")
			}
			flags := cfg.requestFlags()
			if len(flags) < 2 || flags[0] || !flags[1] {
				t.Fatalf("request incremental flags = %v, want [false true ...]", flags)
			}
			select {
			case ev := <-h.events:
				t.Fatalf("unexpected event before real pixel frame: %+v", ev)
			default:
			}
			release()
			ev := waitEvent(t, h.events, "first_frame")
			if ev.Sequence != 1 || ev.Width != testW || ev.Height != testH {
				t.Fatalf("first_frame = %+v", ev)
			}
			dst := make([]byte, testW*testH*4)
			if _, err := h.engine.CopyFrame(h.handle, ev.Sequence, dst); err != nil {
				t.Fatalf("CopyFrame: %v", err)
			}
			if !bytes.Equal(dst, fixtureRGBA(testW, testH)) {
				t.Fatalf("first_frame pixels mismatch (pixel0=%v)", dst[:4])
			}
		})
	}
}

func TestRFBOpenMixedExtendedDesktopSizeAndTightFillPublishesRealFrame(t *testing.T) {
	ext := extendedDesktopSizeRect(testW, testH)
	fill := tightFillRect(testW, testH, 16, 32, 48)
	mixed := make([]byte, 0, 4+len(ext)+len(fill))
	mixed = append(mixed, 0, 0, 0, 2)
	mixed = append(mixed, ext...)
	mixed = append(mixed, fill...)

	cfg := &fakeServerConfig{
		updates:      [][]byte{mixed},
		emptyReplies: true,
	}
	h := newHarness(t, cfg, Deps{})
	defer h.engine.Destroy()
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	ev := waitEvent(t, h.events, "first_frame")
	if ev.Sequence != 1 || ev.Width != testW || ev.Height != testH {
		t.Fatalf("first_frame = %+v", ev)
	}
	dst := make([]byte, testW*testH*4)
	if _, err := h.engine.CopyFrame(h.handle, ev.Sequence, dst); err != nil {
		t.Fatalf("CopyFrame: %v", err)
	}
	want := bytes.Repeat([]byte{16, 32, 48, 255}, testW*testH)
	if !bytes.Equal(dst, want) {
		t.Fatalf("mixed first_frame mismatch (pixel0=%v)", dst[:4])
	}
	flags := waitRequests(t, cfg, 2)
	if flags[0] || !flags[1] {
		t.Fatalf("expected incremental follow-up after same-size ExtendedDesktopSize, got flags=%v", flags)
	}
}

func TestRFBSkipsResizeOnlyUpdateAfterFirstFrame(t *testing.T) {
	const newW, newH = 32, 24
	cfg := &fakeServerConfig{
		updates: [][]byte{
			rawFrameMessage(testW, testH),
			desktopSizeUpdate(newW, newH),
			rawFrameMessage(newW, newH),
		},
		emptyReplies: true,
	}
	h := newHarness(t, cfg, Deps{})
	defer h.engine.Destroy()
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	first := waitEvent(t, h.events, "first_frame")
	if first.Sequence != 1 || first.Width != testW || first.Height != testH {
		t.Fatalf("first_frame = %+v", first)
	}
	flags := waitRequests(t, cfg, 3)
	if flags[0] || !flags[1] || flags[2] {
		t.Fatalf("request incremental flags = %v, want [false true false ...]", flags)
	}
	second := waitEvent(t, h.events, "frame")
	if second.Sequence != 2 || second.Width != newW || second.Height != newH {
		t.Fatalf("second frame = %+v, want seq=2 %dx%d", second, newW, newH)
	}
	dst := make([]byte, newW*newH*4)
	if _, err := h.engine.CopyFrame(h.handle, second.Sequence, dst); err != nil {
		t.Fatalf("CopyFrame: %v", err)
	}
	if !bytes.Equal(dst, fixtureRGBA(newW, newH)) {
		t.Fatalf("resized frame pixels mismatch (pixel0=%v)", dst[:4])
	}
}

// The reader must publish complete snapshots even when a consumer misses a
// small update. Empty replies retain their sequence semantics.
func TestIncrementalFrameAfterSkippedUpdate(t *testing.T) {
	left := rawFrameMessage(2, 2)
	right := rawFrameMessage(2, 2)
	binary.BigEndian.PutUint16(right[4:6], testW-2)
	left[16] = 44
	right[16] = 79
	h := newHarness(t, &fakeServerConfig{updates: [][]byte{rawFrameMessage(testW, testH), left, right, emptyUpdate()}}, Deps{})
	defer h.engine.Destroy()
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatal("open failed")
	}
	first := waitEvent(t, h.events, "first_frame")
	waitEvent(t, h.events, "frame")
	waitEvent(t, h.events, "frame")
	last := waitEvent(t, h.events, "frame")
	meta, err := h.engine.PollFrame(h.handle, first.Sequence)
	if err != nil || meta.Sequence != last.Sequence || len(meta.Dirty) != 1 || meta.Dirty[0] != (transport.Rect{W: testW, H: testH}) {
		t.Fatalf("skipped updates must invalidate the whole frame: %+v", meta)
	}
	want := fixtureRGBA(testW, testH)
	for _, rect := range [][]byte{left, right} {
		x := int(binary.BigEndian.Uint16(rect[4:6]))
		for i := 0; i < 4; i++ {
			pos := 16 + i*4
			idx := ((i/2)*testW + x + i%2) * 4
			copy(want[idx:], []byte{rect[pos+2], rect[pos+1], rect[pos], 255})
		}
	}
	got := make([]byte, len(want))
	if _, err := h.engine.CopyFrame(h.handle, last.Sequence, got); err != nil || !bytes.Equal(got, want) {
		t.Fatal("lost incremental pixels")
	}
}

func BenchmarkBalancedPacingWait(b *testing.B) {
	clock := realClock{}
	p, err := rfb.NewPacing(clock, rfb.QualityBalanced)
	if err != nil {
		b.Fatal(err)
	}
	s := newRFBSession(0, nil, nil, clock, nil, nil, p, rfb.Policy{}, testW, testH)
	defer s.close()
	p.MarkRequest()
	s.waitPacing()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.MarkRequest()
		if !s.waitPacing() || !p.Due() {
			b.Fatal("early request")
		}
	}
}

func TestRFBIncompleteFirstFrameSignalsLostTransport(t *testing.T) {
	h := newHarness(t, &fakeServerConfig{holdOpen: true}, Deps{})
	defer h.engine.Destroy()
	if raw := h.open(t, nil); !envelopeOK(raw) {
		t.Fatalf("open failed: %s", raw)
	}
	st := h.sessionState()
	// Force a stalled connection without waiting for the production timer.
	_ = st.conn.Close()
	for _, name := range []string{"error", "closed"} {
		if ev := waitEvent(t, h.events, name); ev.Code != "transport_lost" {
			t.Fatalf("%s: %s", name, ev.Code)
		}
	}
}

type idleDesktop struct {
	net.Conn
	checks chan struct{}
}

func (c *idleDesktop) keepAlive() error {
	c.checks <- struct{}{}
	_, err := c.Conn.Read(make([]byte, 1))
	return err
}

func TestDisplayWatchKeepsStaticDesktopUntilProbeIsUnanswered(t *testing.T) {
	c, server := net.Pipe()
	defer server.Close()
	peer := &idleDesktop{c, make(chan struct{}, 2)}
	stream := newDisplayStream(peer)
	defer stream.Close()
	stream.receivedPixels.Store(true)
	go stream.watch(100*time.Millisecond, 150*time.Millisecond)
	// First probe answers. No pixels change. Then the peer stops responding.
	_ = server.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := server.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stream.done:
		if len(peer.checks) != 2 {
			t.Fatalf("got %d probes", len(peer.checks))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled keepalive did not release the stream")
	}
}

func TestFirstFrameSilenceChecksPeerBeforeDisconnect(t *testing.T) {
	c, server := net.Pipe()
	defer server.Close()
	peer := &idleDesktop{c, make(chan struct{}, 4)}
	stream := newDisplayStream(peer)
	defer stream.Close()
	go stream.watch(120*time.Millisecond, 450*time.Millisecond)
	_ = server.SetWriteDeadline(time.Now().Add(time.Second))
	for {
		if _, err := server.Write([]byte{1}); err != nil {
			break
		}
	}
	select {
	case <-stream.done:
		if len(peer.checks) == 0 {
			t.Fatal("closed without checking the authenticated peer")
		}
	default:
		t.Fatal("SSH replies cannot substitute for the first frame")
	}
}

func TestFirstFrameWatchFollowsBytesButBoundsEndlessProgress(t *testing.T) {
	c, server := net.Pipe()
	defer server.Close()
	stream := newDisplayStream(c)
	defer stream.Close()
	go stream.watch(200*time.Millisecond, 600*time.Millisecond)
	go func() {
		for {
			if _, err := server.Write([]byte{1}); err != nil {
				return
			}
			time.Sleep(40 * time.Millisecond)
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	started := time.Now()
	for {
		if _, err := stream.Read(make([]byte, 1)); err != nil {
			break
		}
	}
	if elapsed := time.Since(started); elapsed < 500*time.Millisecond || elapsed > 1800*time.Millisecond {
		t.Fatalf("unexpected first frame cutoff %v", elapsed)
	}
}
