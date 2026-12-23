// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/vnc"
)

type interactiveRFBServer struct {
	w, h        int
	credential  []byte
	screens     []rfb.Screen
	sendFence   bool
	cutText     string
	cutExtended bool

	mu         sync.Mutex
	pointers   [][3]int // buttons, x, y
	keys       [][2]uint32
	clipboards []string
	fenceReply chan []byte
	conn       net.Conn
}

func (s *interactiveRFBServer) start(t *testing.T) func(context.Context, DialParams) (io.ReadWriteCloser, error) {
	t.Helper()
	if s.w == 0 {
		s.w, s.h = 128, 96
	}
	if s.credential == nil {
		s.credential = []byte(testPassword)
	}
	s.fenceReply = make(chan []byte, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			server, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			s.mu.Lock()
			s.conn = server
			s.mu.Unlock()
			go s.serve(server)
		}
	}()
	return func(context.Context, DialParams) (io.ReadWriteCloser, error) {
		return net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	}
}

func (s *interactiveRFBServer) sendRaw(b []byte) error {
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c == nil {
		return io.ErrClosedPipe
	}
	_, err := c.Write(b)
	return err
}

func (s *interactiveRFBServer) serve(conn net.Conn) {
	defer conn.Close()
	readFull := func(b []byte) error {
		_, err := io.ReadFull(conn, b)
		return err
	}
	if _, err := conn.Write([]byte(rfb.ProtocolVersionString)); err != nil {
		return
	}
	var ver [12]byte
	if err := readFull(ver[:]); err != nil {
		return
	}
	if _, err := conn.Write([]byte{1, rfb.SecurityTypeVncAuth}); err != nil {
		return
	}
	var sel [1]byte
	if err := readFull(sel[:]); err != nil {
		return
	}
	challenge := make([]byte, 16)
	if _, err := conn.Write(challenge); err != nil {
		return
	}
	var resp [16]byte
	if err := readFull(resp[:]); err != nil {
		return
	}
	want, err := vnc.Response(s.credential, challenge)
	if err != nil || subtle.ConstantTimeCompare(resp[:], want[:]) != 1 {
		_, _ = conn.Write([]byte{0, 0, 0, 1})
		return
	}
	_, _ = conn.Write([]byte{0, 0, 0, 0})
	var ci [1]byte
	if err := readFull(ci[:]); err != nil {
		return
	}
	var init []byte
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(s.w))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(s.h))
	init = append(init, hdr[:]...)
	pf := rfb.CanonicalPixelFormat().Marshal()
	init = append(init, pf[:]...)
	var nl [4]byte
	binary.BigEndian.PutUint32(nl[:], 4)
	init = append(init, nl[:]...)
	init = append(init, []byte("Desk")...)
	if _, err := conn.Write(init); err != nil {
		return
	}
	var setPF [20]byte
	if err := readFull(setPF[:]); err != nil {
		return
	}
	var seHdr [4]byte
	if err := readFull(seHdr[:]); err != nil {
		return
	}
	nEnc := int(binary.BigEndian.Uint16(seHdr[2:4]))
	if _, err := io.CopyN(io.Discard, conn, int64(nEnc*4)); err != nil {
		return
	}

	firstSent := false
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
			if !firstSent {
				firstSent = true
				var msg bytes.Buffer
				if len(s.screens) > 0 {
					var rh [12]byte
					binary.BigEndian.PutUint16(rh[4:6], uint16(s.w))
					binary.BigEndian.PutUint16(rh[6:8], uint16(s.h))
					enc := rfb.EncodingExtendedDesktopSize
					binary.BigEndian.PutUint32(rh[8:12], uint32(enc))
					msg.Write([]byte{0, 0, 0, 2})
					msg.Write(rh[:])
					msg.Write([]byte{byte(len(s.screens)), 0, 0, 0})
					for _, scr := range s.screens {
						var sb [16]byte
						binary.BigEndian.PutUint32(sb[0:4], scr.ID)
						binary.BigEndian.PutUint16(sb[4:6], scr.X)
						binary.BigEndian.PutUint16(sb[6:8], scr.Y)
						binary.BigEndian.PutUint16(sb[8:10], scr.W)
						binary.BigEndian.PutUint16(sb[10:12], scr.H)
						binary.BigEndian.PutUint32(sb[12:16], scr.Flags)
						msg.Write(sb[:])
					}
					var fill [12]byte
					binary.BigEndian.PutUint16(fill[4:6], uint16(s.w))
					binary.BigEndian.PutUint16(fill[6:8], uint16(s.h))
					binary.BigEndian.PutUint32(fill[8:12], uint32(rfb.EncodingTight))
					msg.Write(fill[:])
					msg.Write([]byte{rfb.TightFill << 4, 1, 2, 3})
				} else {
					msg.Write(rawFrameMessage(s.w, s.h))
				}
				if _, err := conn.Write(msg.Bytes()); err != nil {
					return
				}
				if s.cutText != "" {
					if s.cutExtended {
						flags, body, err := rfb.EncodeExtendedClipboardProvide(s.cutText)
						if err == nil {
							_, _ = conn.Write(rfb.EncodeServerExtendedClipboard(flags, body))
						}
					} else {
						_, _ = conn.Write(rfb.EncodeServerCutText(s.cutText))
					}
				}
				if s.sendFence {
					flags := uint32(rfb.FenceFlagRequest | rfb.FenceFlagBlockBefore)
					_, _ = conn.Write([]byte{
						rfb.ServerMsgServerFence, 0, 0, 0,
						byte(flags >> 24), byte(flags >> 16), byte(flags >> 8), byte(flags),
						3, 'x', 'y', 'z',
					})
				}
			}
		case rfb.ClientMsgPointerEvent:
			var rest [5]byte
			if err := readFull(rest[:]); err != nil {
				return
			}
			x := int(binary.BigEndian.Uint16(rest[1:3]))
			y := int(binary.BigEndian.Uint16(rest[3:5]))
			s.mu.Lock()
			s.pointers = append(s.pointers, [3]int{int(rest[0]), x, y})
			s.mu.Unlock()
		case rfb.ClientMsgKeyEvent:
			var rest [7]byte
			if err := readFull(rest[:]); err != nil {
				return
			}
			sym := binary.BigEndian.Uint32(rest[3:7])
			s.mu.Lock()
			s.keys = append(s.keys, [2]uint32{uint32(rest[0]), sym})
			s.mu.Unlock()
		case rfb.ClientMsgClientCutText:
			var ch [7]byte
			if err := readFull(ch[:]); err != nil {
				return
			}
			l := int32(binary.BigEndian.Uint32(ch[3:7]))
			if l >= 0 {
				buf := make([]byte, l)
				if err := readFull(buf); err != nil {
					return
				}
				s.mu.Lock()
				s.clipboards = append(s.clipboards, string(buf))
				s.mu.Unlock()
			} else {
				buf := make([]byte, -int64(l))
				if err := readFull(buf); err != nil {
					return
				}
				flags := binary.BigEndian.Uint32(buf[0:4])
				text, hasText, derr := rfb.DecodeExtendedClipboard(flags, buf[4:])
				if derr == nil && hasText {
					s.mu.Lock()
					s.clipboards = append(s.clipboards, text)
					s.mu.Unlock()
				}
			}
		case rfb.ClientMsgClientFence:
			var fh [8]byte
			if err := readFull(fh[:]); err != nil {
				return
			}
			data := make([]byte, int(fh[7]))
			if len(data) > 0 {
				if err := readFull(data); err != nil {
					return
				}
			}
			select {
			case s.fenceReply <- data:
			default:
			}
		default:
			return
		}
	}
}

func callOp(t *testing.T, e *transport.Engine, h uint64, op string, params map[string]any, rawFD *int) map[string]any {
	t.Helper()
	b, err := json.Marshal(map[string]any{"v": 1, "op": op, "params": params})
	if err != nil {
		t.Fatal(err)
	}
	raw := e.Call(h, b, rawFD)
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode envelope %s: %v", raw, err)
	}
	return env
}

func TestRFBControlClipboardQualityDisplayAndFenceNoDeadlock(t *testing.T) {
	srv := &interactiveRFBServer{
		w: 128, h: 96,
		screens: []rfb.Screen{
			{ID: 1, X: 0, Y: 0, W: 64, H: 96},
			{ID: 2, X: 64, Y: 0, W: 64, H: 96, Flags: 1},
		},
		sendFence:   true,
		cutText:     "hello-from-host",
		cutExtended: true,
	}
	dialFn := srv.start(t)
	e := transport.NewEngine()
	defer e.Destroy()
	if err := Register(e, Deps{Dialer: &fakeDialer{fn: dialFn}}); err != nil {
		t.Fatal(err)
	}
	h := mustOpenSession(t, e)
	events := make(chan transport.CallbackEvent, 64)
	e.SetCallback(h, func(ev transport.CallbackEvent) { events <- ev })

	params := baseOpenParams()
	params["remote_grant"] = "control"
	params["clipboard"] = true
	if raw := e.Call(h, rfbOpenRequest(params), nil); !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	waitEvent(t, events, "first_frame")

	// ServerFence reply must succeed without deadlocking ReadMessage or blocking input.
	select {
	case data := <-srv.fenceReply:
		if string(data) != "xyz" {
			t.Fatalf("fence reply = %q, want xyz", data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for fence reply (possible read/write deadlock)")
	}

	// Wait briefly for ServerCutText event to be cached (no auto-sync!).
	deadline := time.Now().Add(2 * time.Second)
	var fetched map[string]any
	for time.Now().Before(deadline) {
		env := callOp(t, e, h, "rfb.clipboard.fetch", map[string]any{}, nil)
		if env["ok"] != true {
			t.Fatalf("clipboard.fetch failed: %+v", env)
		}
		res := env["result"].(map[string]any)
		if res["available"] == true {
			fetched = res
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if fetched == nil || fetched["text"] != "hello-from-host" || fetched["seq"] != float64(1) {
		t.Fatalf("clipboard.fetch = %+v", fetched)
	}
	// Reject unknown keys on clipboard.fetch.
	if env := callOp(t, e, h, "rfb.clipboard.fetch", map[string]any{"extra": 1}, nil); env["code"] != transport.CodeInvalidRequest {
		t.Fatalf("clipboard.fetch extra key = %+v", env)
	}

	// rfb.clipboard.send valid + invalid.
	if env := callOp(t, e, h, "rfb.clipboard.send", map[string]any{"text": "hi ✓"}, nil); env["ok"] != true {
		t.Fatalf("clipboard.send failed: %+v", env)
	}
	for _, bad := range []string{"", "a\x00b"} {
		if env := callOp(t, e, h, "rfb.clipboard.send", map[string]any{"text": bad}, nil); env["ok"] == true {
			t.Fatalf("clipboard.send accepted invalid text %q", bad)
		}
	}

	// rfb.pointer absolute + relative + clamping + button preservation.
	env := callOp(t, e, h, "rfb.pointer", map[string]any{"x": 100, "y": 200, "buttons": 3}, nil)
	if env["ok"] != true {
		t.Fatalf("abs pointer failed: %+v", env)
	}
	res := env["result"].(map[string]any)
	if res["x"] != float64(100) || res["y"] != float64(95) || res["buttons"] != float64(3) {
		t.Fatalf("abs pointer result = %+v", res)
	}
	// Relative omits buttons -> preserves lastButtons=3; clamps at right edge 127.
	env = callOp(t, e, h, "rfb.pointer", map[string]any{"relative": true, "dx": 50, "dy": -10}, nil)
	if env["ok"] != true {
		t.Fatalf("rel pointer failed: %+v", env)
	}
	res = env["result"].(map[string]any)
	if res["x"] != float64(127) || res["y"] != float64(85) || res["buttons"] != float64(3) {
		t.Fatalf("rel pointer result = %+v", res)
	}
	// Reject mixed/unknown pointer keys.
	for _, bad := range []map[string]any{
		{"x": 1, "y": 2, "dx": 1},
		{"relative": true, "dx": 1, "dy": 2, "x": 1},
		{"x": 1, "y": 2, "extra": 1},
		{"x": 1, "y": 2, "buttons": 256},
	} {
		if env := callOp(t, e, h, "rfb.pointer", bad, nil); env["code"] != transport.CodeInvalidRequest {
			t.Fatalf("pointer(%+v) = %+v, want invalid_request", bad, env)
		}
	}

	// rfb.key.
	if env := callOp(t, e, h, "rfb.key", map[string]any{"keysym": 0x61, "down": true}, nil); env["ok"] != true {
		t.Fatalf("rfb.key failed: %+v", env)
	}
	if env := callOp(t, e, h, "rfb.key", map[string]any{"keysym": 0x61, "down": false}, nil); env["ok"] != true {
		t.Fatalf("rfb.key up failed: %+v", env)
	}

	// rfb.quality.
	env = callOp(t, e, h, "rfb.quality", map[string]any{"requested_fps": 60}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["quality"] != "smooth" || env["result"].(map[string]any)["requested_fps"] != float64(60) {
		t.Fatalf("rfb.quality(60) = %+v", env)
	}
	env = callOp(t, e, h, "rfb.quality", map[string]any{"requested_fps": 30, "quality": "auto"}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["quality"] != "auto" || env["result"].(map[string]any)["requested_fps"] != float64(30) {
		t.Fatalf("rfb.quality(auto) = %+v", env)
	}
	if env := callOp(t, e, h, "rfb.quality", map[string]any{"requested_fps": 45}, nil); env["code"] != transport.CodeInvalidRequest {
		t.Fatalf("rfb.quality(45) = %+v", env)
	}

	// rfb.display: index + display_index alias + both rejected + range check.
	env = callOp(t, e, h, "rfb.display", map[string]any{"index": 1}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["index"] != float64(1) || env["result"].(map[string]any)["display_count"] != float64(2) {
		t.Fatalf("rfb.display(index=1) = %+v", env)
	}
	env = callOp(t, e, h, "rfb.display", map[string]any{"display_index": 0}, nil)
	if env["ok"] != true || env["result"].(map[string]any)["index"] != float64(0) {
		t.Fatalf("rfb.display(display_index=0) = %+v", env)
	}
	for _, bad := range []map[string]any{
		{"index": 0, "display_index": 0},
		{},
		{"index": 2},
		{"index": -1},
		{"index": 0, "extra": 1},
	} {
		if env := callOp(t, e, h, "rfb.display", bad, nil); env["code"] != transport.CodeInvalidRequest {
			t.Fatalf("rfb.display(%+v) = %+v, want invalid_request", bad, env)
		}
	}

	// Confirm wire receipt on server.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		done := len(srv.pointers) == 2 && len(srv.keys) == 2 && len(srv.clipboards) == 1
		srv.mu.Unlock()
		if done {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.pointers) != 2 || srv.pointers[0] != ([3]int{3, 100, 95}) || srv.pointers[1] != ([3]int{3, 127, 85}) {
		t.Fatalf("server pointers = %+v", srv.pointers)
	}
	if len(srv.keys) != 2 || srv.keys[0] != ([2]uint32{1, 0x61}) || srv.keys[1] != ([2]uint32{0, 0x61}) {
		t.Fatalf("server keys = %+v", srv.keys)
	}
	if len(srv.clipboards) != 1 || srv.clipboards[0] != "hi ✓" {
		t.Fatalf("server clipboards = %+v", srv.clipboards)
	}
}

func TestRFBPolicyDeniedViewOnlyAndNoClipboard(t *testing.T) {
	srv := &interactiveRFBServer{cutText: "secret"}
	dialFn := srv.start(t)
	e := transport.NewEngine()
	defer e.Destroy()
	if err := Register(e, Deps{Dialer: &fakeDialer{fn: dialFn}}); err != nil {
		t.Fatal(err)
	}
	h := mustOpenSession(t, e)
	events := make(chan transport.CallbackEvent, 32)
	e.SetCallback(h, func(ev transport.CallbackEvent) { events <- ev })

	params := baseOpenParams()
	params["remote_grant"] = "view"
	params["clipboard"] = false
	if raw := e.Call(h, rfbOpenRequest(params), nil); !envelopeOK(raw) {
		t.Fatalf("rfb.open failed: %s", raw)
	}
	waitEvent(t, events, "first_frame")

	if env := callOp(t, e, h, "rfb.pointer", map[string]any{"x": 1, "y": 1, "buttons": 0}, nil); env["code"] != rfb.ErrPolicyDenied {
		t.Fatalf("view pointer = %+v, want policy_denied", env)
	}
	if env := callOp(t, e, h, "rfb.key", map[string]any{"keysym": 0x61, "down": true}, nil); env["code"] != rfb.ErrPolicyDenied {
		t.Fatalf("view key = %+v, want policy_denied", env)
	}
	if env := callOp(t, e, h, "rfb.clipboard.send", map[string]any{"text": "no"}, nil); env["code"] != rfb.ErrPolicyDenied {
		t.Fatalf("view clipboard.send = %+v, want policy_denied", env)
	}
	if env := callOp(t, e, h, "rfb.clipboard.fetch", map[string]any{}, nil); env["code"] != rfb.ErrPolicyDenied {
		t.Fatalf("view clipboard.fetch = %+v, want policy_denied", env)
	}
	// Display without multi-screen layout allows 0 only.
	if env := callOp(t, e, h, "rfb.display", map[string]any{"index": 0}, nil); env["ok"] != true {
		t.Fatalf("display(0) without layout failed: %+v", env)
	}
	if env := callOp(t, e, h, "rfb.display", map[string]any{"index": 1}, nil); env["code"] != transport.CodeInvalidRequest {
		t.Fatalf("display(1) without layout = %+v", env)
	}
	// Quality is allowed in view mode.
	if env := callOp(t, e, h, "rfb.quality", map[string]any{"requested_fps": 15}, nil); env["ok"] != true {
		t.Fatalf("view quality failed: %+v", env)
	}
}
