package rfb

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

var (
	accessView        = Access{Remote: "view", Clipboard: false, Revision: 3}
	accessViewClip    = Access{Remote: "view", Clipboard: true, Revision: 3}
	accessControlNoCl = Access{Remote: "control", Clipboard: false, Revision: 3}
	accessControlClip = Access{Remote: "control", Clipboard: true, Revision: 3}
)

func TestHandshakeSuccess(t *testing.T) {
	h := startGuard(t, defaultVNCOpts(), accessView)
	h.connectOK()
	if h.client.w != 64 || h.client.h != 48 || h.client.name != "test-vnc" {
		t.Fatalf("ServerInit = %dx%d name=%q", h.client.w, h.client.h, h.client.name)
	}
	// rfb_open is emitted by the guard just after the handshake completes.
	opened := false
	for i := 0; i < 100; i++ {
		if h.audit.HasMatch("rfb_open", "ok") {
			opened = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !opened {
		t.Fatalf("missing rfb_open audit")
	}
	// Close client -> guard closes backend and audits rfb_close.
	_ = h.client.conn.Close()
	select {
	case <-h.done:
	case <-time.After(3 * time.Second):
		t.Fatalf("guard did not finish after client close")
	}
	if !h.audit.HasMatch("rfb_close", "") {
		t.Fatalf("missing rfb_close audit: %+v", h.audit.Events())
	}
}

func TestExtendedClipboardWireEncodingLiteral(t *testing.T) {
	const wireEncoding int32 = -1063131698 // 0xC0A1E5CE
	if EncExtendedClipboard != wireEncoding {
		t.Fatalf("EncExtendedClipboard = %d, want %d (0xC0A1E5CE)", EncExtendedClipboard, wireEncoding)
	}
	// The real desktop client's control+clipboard SetEncodings must be accepted
	// and forwarded verbatim.
	h := startGuard(t, defaultVNCOpts(), accessControlClip)
	h.connectOK()
	msg := setEncodingsMsg(EncRaw, wireEncoding)
	if err := h.client.write(msg); err != nil {
		t.Fatal(err)
	}
	if got := h.rx(MsgSetEncodings); !bytes.Equal(got, msg) {
		t.Fatalf("SetEncodings forwarded mismatch: %x != %x", got, msg)
	}
	// A view grant with clipboard=true still rejects the extended clipboard
	// encoding (clipboard requires control).
	view := startGuard(t, defaultVNCOpts(), accessViewClip)
	view.connectOK()
	_ = view.client.write(setEncodingsMsg(EncRaw, wireEncoding))
	view.expectViolation("unsupported_encoding")
	view.expectNoBackendMessage(MsgSetEncodings)
}

func TestIOViolationUsesRevokedAccessReason(t *testing.T) {
	g := &guard{cfg: Config{
		Current:      func() (Access, bool) { return Access{}, false },
		RevokeReason: func() string { return "lease_expired" },
	}}
	v := g.ioViolation(io.EOF, "client message type")
	if v == nil || v.code != "lease_expired" {
		t.Fatalf("ioViolation() = %+v, want lease_expired", v)
	}
}

func TestHandshakeLongDesktopNameClamped(t *testing.T) {
	opts := defaultVNCOpts()
	opts.name = bytes.Repeat([]byte("N"), 5000)
	h := startGuard(t, opts, accessView)
	h.connectOK()
	if len(h.client.name) != MaxTitleBytes || !strings.HasPrefix(h.client.name, "NNNN") {
		t.Fatalf("clamped desktop name length = %d, want %d", len(h.client.name), MaxTitleBytes)
	}
	// Framing must stay in sync after the discarded remainder of the name.
	if err := h.client.write(fburMsg(0, 0, 0, 64, 48)); err != nil {
		t.Fatalf("write fbur: %v", err)
	}
	msg := h.rx(MsgFramebufferUpdateReq)
	if len(msg) != 10 {
		t.Fatalf("fbur length = %d", len(msg))
	}
}

func TestHandshakeFailures(t *testing.T) {
	t.Run("server_offers_none_and_vncauth", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.securityTypes = []byte{1, 2}
		h := startGuard(t, opts, accessControlClip)
		_ = h.client.handshakeVncAuth("password")
		h.expectViolation("insecure_security_type")
	})
	t.Run("server_offers_only_none", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.securityTypes = []byte{1}
		h := startGuard(t, opts, accessControlClip)
		_ = h.client.handshakeVncAuth("password")
		h.expectViolation("insecure_security_type")
	})
	t.Run("server_lacks_vncauth", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.securityTypes = []byte{16}
		h := startGuard(t, opts, accessView)
		_ = h.client.handshakeVncAuth("password")
		h.expectViolation("unsupported_security_type")
	})
	t.Run("wrong_password_security_result_1", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		err := h.client.handshakeVncAuth("wrong-password")
		if err == nil {
			t.Fatalf("expected handshake failure for wrong password")
		}
		h.waitClosed("authentication_failed")
		if !h.audit.HasMatch("rfb_violation", "authentication_failed") {
			t.Fatalf("missing auth failure audit: %+v", h.audit.Events())
		}
		// VncAuth response still went end-to-end to the backend: the client
		// got as far as a non-zero SecurityResult.
		if !strings.Contains(err.Error(), "security result 1") {
			t.Fatalf("client error = %v", err)
		}
	})
	t.Run("security_result_too_many", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.securityResult = 2
		h := startGuard(t, opts, accessView)
		_ = h.client.handshakeVncAuth("password")
		h.expectViolation("too_many_auth_attempts")
	})
	t.Run("server_version_downgrade", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.version = "RFB 003.007\n"
		h, c := startGuardRaw(t, opts, accessView)
		_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 12)
		if _, err := c.br.Read(buf); err == nil {
			t.Fatalf("guard forwarded a non-3.8 server version")
		}
		h.expectViolation("protocol_error")
	})
	t.Run("client_version_not_3_8", func(t *testing.T) {
		h, c := startGuardRaw(t, defaultVNCOpts(), accessView)
		_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.readFull(12); err != nil {
			t.Fatalf("read server version: %v", err)
		}
		_ = c.write([]byte("RFB 003.003\n"))
		h.expectViolation("protocol_error")
	})
	t.Run("client_selects_none", func(t *testing.T) {
		h, c := startGuardRaw(t, defaultVNCOpts(), accessView)
		_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.readFull(12); err != nil {
			t.Fatal(err)
		}
		if err := c.write([]byte(Version38)); err != nil {
			t.Fatal(err)
		}
		types, err := c.readFull(2)
		if err != nil || types[0] != 1 || types[1] != 2 {
			t.Fatalf("security types = %v, %v", types, err)
		}
		_ = c.write([]byte{1})
		h.expectViolation("unsupported_security_type")
	})
	t.Run("serverinit_zero_width", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.width = 0
		h := startGuard(t, opts, accessView)
		if err := h.client.handshakeVncAuth("password"); err == nil {
			t.Fatalf("expected handshake failure for zero width")
		}
		h.expectViolation("protocol_error")
	})
	t.Run("serverinit_too_many_pixels", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.width, opts.height = 8192, 8192
		h := startGuard(t, opts, accessView)
		if err := h.client.handshakeVncAuth("password"); err == nil {
			t.Fatalf("expected handshake failure for oversized framebuffer")
		}
		h.expectViolation("protocol_error")
	})
	t.Run("serverinit_false_colour", func(t *testing.T) {
		opts := defaultVNCOpts()
		opts.pf[3] = 0
		h := startGuard(t, opts, accessView)
		if err := h.client.handshakeVncAuth("password"); err == nil {
			t.Fatalf("expected handshake failure for false-colour pixel format")
		}
		h.expectViolation("unsupported_pixel_format")
	})
	t.Run("backend_unavailable", func(t *testing.T) {
		al := newAuditForTest(t)
		clientSide, guardSide := net.Pipe()
		cfg := Config{Backend: "tcp://127.0.0.1:1", DialTimeout: 300 * time.Millisecond, Audit: al, TargetID: "dev_work_pc", Principal: "dev_phone_a"}
		done := make(chan struct{})
		go func() { RunGuard(guardSide, cfg); close(done) }()
		_ = clientSide.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("guard did not finish on backend failure")
		}
		if !al.HasMatch("rfb_violation", "backend_unavailable") {
			t.Fatalf("backend failure not audited: %+v", al.Events())
		}
	})
}

func TestServerPixelFormatTracking(t *testing.T) {
	// Start with a 16-bpp RGB565 server format; Raw rectangles use 2 bytes per
	// pixel until the client sends the canonical SetPixelFormat, after which
	// the guard tracks 4 bytes per pixel.
	opts := defaultVNCOpts()
	var pf [16]byte
	pf[0], pf[1] = 16, 16
	pf[2], pf[3] = 0, 1
	pf[4], pf[5] = 0, 31
	pf[6], pf[7] = 0, 63
	pf[8], pf[9] = 0, 31
	pf[10], pf[11], pf[12] = 11, 5, 0
	opts.pf = pf
	h := startGuard(t, opts, accessView)
	h.connectOK()
	payload16 := bytes.Repeat([]byte{0xAB}, 2*2*2)
	frame16 := rawRectFrame(0, 0, 2, 2, EncRaw, payload16)
	h.backend.send <- frame16
	_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(frame16))
	if _, err := ioReadFull(h.client.br, got); err != nil {
		t.Fatalf("read raw16 frame: %v", err)
	}
	if !bytes.Equal(got, frame16) {
		t.Fatalf("raw16 frame mismatch")
	}
	// Switch to canonical 32bpp.
	if err := h.client.write(setPFMessage()); err != nil {
		t.Fatal(err)
	}
	h.rx(MsgSetPixelFormat)
	payload32 := bytes.Repeat([]byte{0x5A}, 2*2*4)
	frame32 := rawRectFrame(0, 0, 2, 2, EncRaw, payload32)
	h.backend.send <- frame32
	got2 := make([]byte, len(frame32))
	if _, err := ioReadFull(h.client.br, got2); err != nil {
		t.Fatalf("read raw32 frame: %v", err)
	}
	if !bytes.Equal(got2, frame32) {
		t.Fatalf("raw32 frame mismatch")
	}
}

func TestClientMessagePolicy(t *testing.T) {
	allowedEncs := []int32{EncRaw, EncCopyRect, EncHextile, EncTight, EncDesktopSize, EncExtendedDesktop, EncFence}
	t.Run("canonical_pixel_format_allowed_view_and_control", func(t *testing.T) {
		for _, acc := range []Access{accessView, accessControlNoCl} {
			h := startGuard(t, defaultVNCOpts(), acc)
			h.connectOK()
			msg := setPFMessage()
			if err := h.client.write(msg); err != nil {
				t.Fatal(err)
			}
			got := h.rx(MsgSetPixelFormat)
			if !bytes.Equal(got, msg) {
				t.Fatalf("forwarded SetPixelFormat differs")
			}
		}
	})
	pfMutations := map[string]func([]byte){
		"wrong_red_shift":  func(m []byte) { m[4+10] = 8 },
		"wrong_blue_shift": func(m []byte) { m[4+12] = 8 },
		"big_endian":       func(m []byte) { m[4+2] = 1 },
		"false_colour":     func(m []byte) { m[4+3] = 0 },
		"depth_16":         func(m []byte) { m[4+1] = 16 },
		"red_max_63":       func(m []byte) { m[4+5] = 63 },
		"nonzero_msg_pad":  func(m []byte) { m[1] = 1 },
		"nonzero_pf_pad":   func(m []byte) { m[4+13] = 1 },
		"nonzero_tail_pad": func(m []byte) { m[19] = 1 },
		"bpp_24":           func(m []byte) { m[4] = 24 },
	}
	for name, mutate := range pfMutations {
		t.Run("pixel_format_"+name, func(t *testing.T) {
			h := startGuard(t, defaultVNCOpts(), accessControlClip)
			h.connectOK()
			msg := setPFMessage()
			mutate(msg)
			_ = h.client.write(msg)
			h.expectViolation("unsupported_pixel_format")
			h.expectNoBackendMessage(MsgSetPixelFormat)
		})
	}
	t.Run("set_encodings_allowed_view", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		msg := setEncodingsMsg(allowedEncs...)
		if err := h.client.write(msg); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgSetEncodings); !bytes.Equal(got, msg) {
			t.Fatalf("SetEncodings forwarded mismatch")
		}
	})
	t.Run("set_encodings_extended_clipboard_only_with_clipboard", func(t *testing.T) {
		// control+clipboard: allowed
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		if err := h.client.write(setEncodingsMsg(EncRaw, EncExtendedClipboard)); err != nil {
			t.Fatal(err)
		}
		h.rx(MsgSetEncodings)
		// control without clipboard: rejected
		h2 := startGuard(t, defaultVNCOpts(), accessControlNoCl)
		h2.connectOK()
		_ = h2.client.write(setEncodingsMsg(EncRaw, EncExtendedClipboard))
		h2.expectViolation("unsupported_encoding")
		// view with clipboard=true still rejected (clipboard needs control too)
		h3 := startGuard(t, defaultVNCOpts(), accessViewClip)
		h3.connectOK()
		_ = h3.client.write(setEncodingsMsg(EncExtendedClipboard))
		h3.expectViolation("unsupported_encoding")
	})
	rejectedEncs := map[string][]int32{
		"continuous_updates": {EncRaw, EncContinuousUpdates},
		"zrle":               {16},
		"tight_jpeg":         {-260},
		"quality_level":      {-32},
		"compress_level":     {-256},
		"cursor":             {-239},
		"desktop_name":       {-307},
		"last_rect":          {-224},
		"unknown_positive":   {1000},
		"unknown_negative":   {-9999},
	}
	for name, encs := range rejectedEncs {
		t.Run("set_encodings_reject_"+name, func(t *testing.T) {
			h := startGuard(t, defaultVNCOpts(), accessControlClip)
			h.connectOK()
			_ = h.client.write(setEncodingsMsg(encs...))
			h.expectViolation("unsupported_encoding")
			h.expectNoBackendMessage(MsgSetEncodings)
		})
	}
	t.Run("set_encodings_nonzero_padding", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		msg := setEncodingsMsg(EncRaw)
		msg[1] = 1
		_ = h.client.write(msg)
		h.expectViolation("protocol_error")
	})
	t.Run("set_encodings_too_many", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		msg := make([]byte, 4)
		msg[0] = MsgSetEncodings
		binary.BigEndian.PutUint16(msg[2:4], MaxEncodings+1)
		_ = h.client.write(msg)
		h.expectViolation("protocol_error")
	})
	t.Run("framebuffer_update_request", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		msg := fburMsg(1, 0, 0, 64, 48)
		if err := h.client.write(msg); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgFramebufferUpdateReq); !bytes.Equal(got, msg) {
			t.Fatalf("FBUR forwarded mismatch")
		}
		// Out of bounds.
		_ = h.client.write(fburMsg(0, 60, 0, 5, 5))
		h.expectViolation("protocol_error")
	})
	t.Run("client_fence", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		msg := fenceMsg(0x00100003, []byte("ping"))
		if err := h.client.write(msg); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgClientFence); !bytes.Equal(got, msg) {
			t.Fatalf("ClientFence forwarded mismatch")
		}
	})
	t.Run("client_fence_too_long", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		msg := fenceMsg(0, make([]byte, MaxFencePayload+1))
		_ = h.client.write(msg)
		h.expectViolation("protocol_error")
	})
	t.Run("view_only_rejects_input_and_clipboard", func(t *testing.T) {
		// View-only with clipboard=true: clipboard must still be rejected.
		cases := map[string][]byte{
			"key":        keyMsg(1, 0x0061),
			"pointer":    pointerMsg(1, 10, 10),
			"client_cut": cutTextMsg([]byte("hello")),
			"ext_cut":    extendedCutTextMsg(0x00000001, []byte("data")),
		}
		for name, msg := range cases {
			t.Run(name, func(t *testing.T) {
				h := startGuard(t, defaultVNCOpts(), accessViewClip)
				h.connectOK()
				_ = h.client.write(msg)
				h.expectViolation("policy_violation")
				h.expectNoBackendMessage(msg[0])
			})
		}
	})
	t.Run("control_allows_input_and_forwards", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlNoCl)
		h.connectOK()
		key := keyMsg(1, 0x0061)
		pt := pointerMsg(5, 63, 47)
		if err := h.client.write(key); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgKeyEvent); !bytes.Equal(got, key) {
			t.Fatalf("KeyEvent forwarded mismatch")
		}
		if err := h.client.write(pt); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgPointerEvent); !bytes.Equal(got, pt) {
			t.Fatalf("PointerEvent forwarded mismatch")
		}
		// Pointer out of bounds closes.
		_ = h.client.write(pointerMsg(0, 64, 0))
		h.expectViolation("protocol_error")
	})
	t.Run("clipboard_requires_control_and_clipboard", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlNoCl)
		h.connectOK()
		_ = h.client.write(cutTextMsg([]byte("secret")))
		h.expectViolation("policy_violation")
		h.expectNoBackendMessage(MsgClientCutText)
	})
	t.Run("clipboard_forwarded_when_allowed", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		msg := cutTextMsg([]byte("hello clipboard"))
		if err := h.client.write(msg); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgClientCutText); !bytes.Equal(got, msg) {
			t.Fatalf("ClientCutText forwarded mismatch")
		}
		ext := extendedCutTextMsg(0x00000001, []byte("ext-data"))
		if err := h.client.write(ext); err != nil {
			t.Fatal(err)
		}
		if got := h.rx(MsgClientCutText); !bytes.Equal(got, ext) {
			t.Fatalf("extended ClientCutText forwarded mismatch")
		}
	})
	t.Run("clipboard_invalid_text", func(t *testing.T) {
		cases := map[string][]byte{
			"invalid_utf8": {0xff, 0xfe},
			"nul":          {'a', 0, 'b'},
		}
		for name, text := range cases {
			t.Run(name, func(t *testing.T) {
				h := startGuard(t, defaultVNCOpts(), accessControlClip)
				h.connectOK()
				_ = h.client.write(cutTextMsg(text))
				h.expectViolation("invalid_clipboard")
			})
		}
	})
	t.Run("clipboard_too_large", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		big := cutTextMsg(bytes.Repeat([]byte("a"), MaxClipboardBytes+1))
		_ = h.client.write(big)
		h.expectViolation("clipboard_too_large")
	})
	t.Run("extended_clipboard_short_payload", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		msg := make([]byte, 10)
		msg[0] = MsgClientCutText
		neg := int32(-2)
		binary.BigEndian.PutUint32(msg[4:8], uint32(neg))
		_ = h.client.write(msg)
		h.expectViolation("protocol_error")
	})
	t.Run("enable_continuous_updates_rejected", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		msg := make([]byte, 10)
		msg[0] = MsgEnableContinuousUpd
		msg[1] = 1
		binary.BigEndian.PutUint16(msg[2:4], 0)
		binary.BigEndian.PutUint16(msg[4:6], 0)
		binary.BigEndian.PutUint16(msg[6:8], 64)
		binary.BigEndian.PutUint16(msg[8:10], 48)
		_ = h.client.write(msg)
		h.expectViolation("unsupported_message")
		h.expectNoBackendMessage(MsgEnableContinuousUpd)
	})
	t.Run("unknown_messages_rejected", func(t *testing.T) {
		for _, typ := range []byte{1, 7, 200, 249, 255} {
			h := startGuard(t, defaultVNCOpts(), accessControlClip)
			h.connectOK()
			_ = h.client.write([]byte{typ})
			h.expectViolation("unsupported_message")
		}
	})
}

func TestServerMessagePolicy(t *testing.T) {
	t.Run("raw_update_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		payload := bytes.Repeat([]byte{0x11, 0x22, 0x33, 0x44}, 4)
		frame := rawRectFrame(0, 0, 2, 2, EncRaw, payload)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read raw frame: %v (audit=%+v)", err, h.audit.Events())
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("raw frame mismatch")
		}
	})
	t.Run("copyrect_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessViewClip)
		h.connectOK()
		src := []byte{0, 0, 0, 0}
		frame := rawRectFrame(0, 0, 4, 4, EncCopyRect, src)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("copyrect frame mismatch")
		}
	})
	t.Run("copyrect_source_out_of_bounds", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		src := []byte{0, 62, 0, 0} // sx=62, sy=0 with w=4 -> sx+w=66 > 64
		frame := rawRectFrame(0, 0, 4, 4, EncCopyRect, src)
		h.backend.send <- frame
		h.expectViolation("protocol_error")
	})
	t.Run("rect_out_of_bounds", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		frame := rawRectFrame(60, 0, 8, 8, EncRaw, make([]byte, 8*8*4))
		h.backend.send <- frame
		h.expectViolation("protocol_error")
	})
	t.Run("unsupported_server_encoding", func(t *testing.T) {
		for _, enc := range []int32{16, EncContinuousUpdates, -239, -307, -3080, -224} {
			h := startGuard(t, defaultVNCOpts(), accessControlClip)
			h.connectOK()
			frame := rawRectFrame(0, 0, 2, 2, enc, make([]byte, 64))
			h.backend.send <- frame
			h.expectViolation("unsupported_encoding")
		}
	})
	t.Run("server_cut_text_gated", func(t *testing.T) {
		frame := serverCutTextFrame([]byte("from-server"))
		for _, acc := range []Access{accessViewClip, accessControlNoCl} {
			h := startGuard(t, defaultVNCOpts(), acc)
			h.connectOK()
			h.backend.send <- frame
			h.expectViolation("policy_violation")
		}
		// control+clipboard: forwarded verbatim.
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read ServerCutText: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("ServerCutText mismatch")
		}
		// Extended ServerCutText forwarded when allowed.
		ext := extendedServerCutTextFrame(0x00000001, []byte("ext-srv"))
		h.backend.send <- ext
		got2 := make([]byte, len(ext))
		if _, err := ioReadFull(h.client.br, got2); err != nil {
			t.Fatalf("read extended ServerCutText: %v", err)
		}
		if !bytes.Equal(got2, ext) {
			t.Fatalf("extended ServerCutText mismatch")
		}
	})
	t.Run("server_cut_text_invalid_text", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		h.backend.send <- serverCutTextFrame([]byte{0xff, 0xfe})
		h.expectViolation("invalid_clipboard")
	})
	t.Run("server_cut_text_too_large", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		h.backend.send <- serverCutTextFrame(bytes.Repeat([]byte("a"), MaxClipboardBytes+1))
		h.expectViolation("clipboard_too_large")
	})
	t.Run("server_fence_and_bell_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		fence := []byte{SrvServerFence, 0, 0, 0, 0, 0, 0, 1, 3, 'a', 'b', 'c'}
		bell := bellFrame()
		h.backend.send <- fence
		h.backend.send <- bell
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(fence)+1)
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read fence/bell: %v", err)
		}
		if !bytes.Equal(got[:len(fence)], fence) || got[len(fence)] != SrvBell {
			t.Fatalf("fence/bell mismatch")
		}
	})
	t.Run("server_fence_pseudo_rect_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		// padding(1)+flags(4)+length(1)+data(3)
		payload := []byte{0, 0, 0, 0, 1, 3, 'x', 'y', 'z'}
		frame := rawRectFrame(0, 0, 0, 0, EncFence, payload)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read fence pseudo-rect: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("fence pseudo-rect mismatch")
		}
	})
	t.Run("desktopsize_updates_bounds", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessViewClip)
		h.connectOK()
		frame := rawRectFrame(0, 0, 32, 24, EncDesktopSize, nil)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read DesktopSize: %v", err)
		}
		// New bounds: 32x24 accepted.
		if err := h.client.write(fburMsg(0, 0, 0, 32, 24)); err != nil {
			t.Fatal(err)
		}
		h.rx(MsgFramebufferUpdateReq)
		// Old bounds 64x48 now out of range.
		_ = h.client.write(fburMsg(0, 0, 0, 64, 48))
		h.expectViolation("protocol_error")
	})
	t.Run("extended_desktop_size_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		// screens=1, 3 pad, one 16-byte screen entry
		payload := append([]byte{1, 0, 0, 0}, make([]byte, 16)...)
		frame := rawRectFrame(0, 0, 40, 30, EncExtendedDesktop, payload)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read ExtendedDesktopSize: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("ExtendedDesktopSize mismatch")
		}
	})
	t.Run("hextile_raw_tile_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		// Rect 4x4 = one tile, subencoding 0x01 (Raw) + 4*4*4 bytes.
		payload := append([]byte{0x01}, bytes.Repeat([]byte{0x77}, 4*4*4)...)
		frame := rawRectFrame(0, 0, 4, 4, EncHextile, payload)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read hextile: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("hextile mismatch")
		}
	})
	t.Run("hextile_plain_tile_with_subrects", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		// subenc: bg specified | any subrects = 0x0A; bg pixel 4 bytes; count 2; two 2-byte subrects
		payload := []byte{0x0A, 0, 0, 0, 0, 2, 0x01, 0x11, 0x02, 0x22}
		frame := rawRectFrame(0, 0, 4, 4, EncHextile, payload)
		h.backend.send <- frame
		_ = h.client.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(frame))
		if _, err := ioReadFull(h.client.br, got); err != nil {
			t.Fatalf("read hextile plain tile: %v", err)
		}
		if !bytes.Equal(got, frame) {
			t.Fatalf("hextile plain mismatch")
		}
	})
	t.Run("tight_copy_filter_forwarded", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		// Explicit CopyFilter with stream id 0, plus reset flags for streams
		// 0 and 2 in the low nibble (which must not be interpreted as a filter).
		raw := bytes.Repeat([]byte{0x33}, 4*4*3)
		chunk := tightZlibChunk(t, raw)
		payload := append([]byte{0x45, 0x00}, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		frame := tightRectFrame(0, 0, 4, 4, payload)
		tightSendAndRead(t, h, frame)
		tightAssertNoViolation(t, h)
	})
	t.Run("tight_bad_filter_rejected", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		// Explicit filter bit set, filter id 3 is not allowlisted.
		frame := tightRectFrame(0, 0, 4, 4, []byte{0x40, 0x03})
		h.backend.send <- frame
		h.expectViolation("unsupported_encoding")
	})
	t.Run("unknown_server_message_rejected", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessViewClip)
		h.connectOK()
		h.backend.send <- []byte{SrvSetColourMap, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}
		h.expectViolation("unsupported_message")
	})
	t.Run("continuous_updates_server_message_rejected", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		h.backend.send <- []byte{150}
		h.expectViolation("unsupported_message")
	})
}

func TestRevocationLeaseExpiryAndDowngrade(t *testing.T) {
	t.Run("revoked_channel_closes_open_relay", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		// Relay is idle; revocation must close it immediately.
		h.mu.Lock()
		h.reason = "lease_expired"
		h.mu.Unlock()
		h.doRevoke(Access{})
		h.expectViolation("lease_expired")
		if !h.audit.HasMatch("rfb_close", "lease_expired") {
			t.Fatalf("close audit missing lease_expired: %+v", h.audit.Events())
		}
	})
	t.Run("viewer_revoked_without_reason", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		h.revoke("")
		h.waitClosed("")
		if !h.audit.HasMatch("rfb_close", "") {
			t.Fatalf("missing rfb_close audit: %+v", h.audit.Events())
		}
	})
	t.Run("downgrade_to_view_closes_on_next_input", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		// Policy revision changes control -> view while the relay is open.
		h.setAccess(accessView)
		_ = h.client.write(keyMsg(1, 0x41))
		h.expectViolation("policy_violation")
		if !h.audit.HasMatch("rfb_violation", "policy_violation") {
			t.Fatalf("downgrade not audited")
		}
	})
	t.Run("downgrade_during_fragmented_key_event", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		msg := keyMsg(1, 0x41)
		if err := h.client.write(msg[:3]); err != nil {
			t.Fatal(err)
		}
		h.setAccess(accessView)
		_ = h.client.write(msg[3:])
		h.expectViolation("policy_violation")
	})
	t.Run("clipboard_revoked_closes_on_cut_text", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		h.setAccess(accessControlNoCl)
		_ = h.client.write(cutTextMsg([]byte("nope")))
		h.expectViolation("policy_violation")
	})
	t.Run("server_cut_text_blocked_after_clipboard_revocation", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessControlClip)
		h.connectOK()
		h.setAccess(accessControlNoCl)
		h.backend.send <- serverCutTextFrame([]byte("blocked"))
		h.expectViolation("policy_violation")
	})
	t.Run("revocation_during_handshake", func(t *testing.T) {
		h, _ := startGuardRaw(t, defaultVNCOpts(), accessControlClip)
		// Wait until the guard has connected to the backend, then revoke.
		select {
		case <-h.backend.accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("backend not contacted")
		}
		h.mu.Lock()
		h.reason = "lease_expired"
		h.mu.Unlock()
		h.doRevoke(Access{})
		h.expectViolation("lease_expired")
	})
}
