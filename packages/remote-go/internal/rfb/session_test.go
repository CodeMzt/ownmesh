// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"reflect"
	"testing"
	"time"
)

func completeFirstFrame(t *testing.T, c *Client, conn *fakeConn, w, h int) {
	t.Helper()
	conn.takeOut()
	if err := c.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	// 1x1 raw rect is enough to unpause after the full request completes.
	conn.send(fbUpdate(rawRect(0, 0, 1, 1, canonPixel(0, 0, 0))))
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	conn.takeOut()
	_ = w
	_ = h
}

func TestInputAndClipboardGating(t *testing.T) {
	t.Run("view-only denies every input and clipboard send", func(t *testing.T) {
		c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(false, true)})
		completeFirstFrame(t, c, conn, 64, 48)
		if err := c.SendKeyEvent(true, 'a'); CodeOf(err) != ErrPolicyDenied {
			t.Fatalf("key event: %v", err)
		}
		if err := c.SendPointerEvent(1, 1, 1); CodeOf(err) != ErrPolicyDenied {
			t.Fatalf("pointer event: %v", err)
		}
		if err := c.SendClientCutText("hello"); CodeOf(err) != ErrPolicyDenied {
			t.Fatalf("cut text: %v", err)
		}
		if out := conn.takeOut(); len(out) != 0 {
			t.Fatalf("view-only client wrote %x", out)
		}
	})
	t.Run("control without clipboard denies clipboard only", func(t *testing.T) {
		c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
		completeFirstFrame(t, c, conn, 64, 48)
		if err := c.SendClientCutText("hello"); CodeOf(err) != ErrPolicyDenied {
			t.Fatalf("cut text should be denied without clipboard grant: %v", err)
		}
		if out := conn.takeOut(); len(out) != 0 {
			t.Fatalf("denied clipboard wrote %x", out)
		}
		if err := c.SendKeyEvent(true, 0x61); err != nil {
			t.Fatalf("key event with control: %v", err)
		}
		if got := conn.takeOut(); !bytes.Equal(got, []byte{4, 1, 0, 0, 0, 0, 0, 0x61}) {
			t.Fatalf("KeyEvent bytes = %x", got)
		}
		if err := c.SendPointerEvent(0x05, 10, 20); err != nil {
			t.Fatalf("pointer event: %v", err)
		}
		if got := conn.takeOut(); !bytes.Equal(got, []byte{5, 0x05, 0, 10, 0, 20}) {
			t.Fatalf("PointerEvent bytes = %x", got)
		}
		if err := c.SendPointerEvent(0, 64, 0); CodeOf(err) != ErrInvalidRectangle {
			t.Fatalf("out-of-bounds pointer: %v", err)
		}
		if err := c.SendPointerEvent(0, 0, 48); CodeOf(err) != ErrInvalidRectangle {
			t.Fatalf("out-of-bounds pointer y: %v", err)
		}
	})
	t.Run("clipboard text validation", func(t *testing.T) {
		c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
		completeFirstFrame(t, c, conn, 64, 48)
		for _, bad := range []string{"", "a\x00b", string([]byte{0xff, 0xfe}), string(bytes.Repeat([]byte("a"), ClipboardMaxBytes+1))} {
			if err := c.SendClientCutText(bad); err == nil {
				t.Errorf("invalid clipboard text accepted (len=%d)", len(bad))
			}
		}
		if out := conn.takeOut(); len(out) != 0 {
			t.Fatalf("invalid clipboard wrote bytes")
		}
		if err := c.SendClientCutText("hello"); err != nil {
			t.Fatal(err)
		}
		want := append([]byte{6, 0, 0, 0, 0, 0, 0, 5}, []byte("hello")...)
		if got := conn.takeOut(); !bytes.Equal(got, want) {
			t.Fatalf("ClientCutText bytes = %x, want %x", got, want)
		}
		// 64 KiB exactly is allowed.
		max := string(bytes.Repeat([]byte("b"), ClipboardMaxBytes))
		if err := c.SendClientCutText(max); err != nil {
			t.Fatalf("max clipboard rejected: %v", err)
		}
		_ = conn.takeOut()
	})
}

func TestServerCutTextGating(t *testing.T) {
	t.Run("surfaced only with control + clipboard", func(t *testing.T) {
		c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
		conn.send(EncodeServerCutText("hello world"))
		ev, err := c.ReadMessage()
		if err != nil || ev.Kind != EventServerCutText || ev.ClipboardText != "hello world" || ev.ClipboardSuppressed {
			t.Fatalf("event = %+v err=%v", ev, err)
		}
		// Latin-1 conversion.
		conn.send(EncodeServerCutText("caf\xe9"))
		ev, err = c.ReadMessage()
		if err != nil || ev.ClipboardText != "café" {
			t.Fatalf("latin1 event = %+v err=%v", ev, err)
		}
	})
	t.Run("suppressed without clipboard grant or in view-only", func(t *testing.T) {
		for _, pol := range []Policy{controlPolicy(true, false), controlPolicy(false, true), {Remote: "view", Clipboard: false}} {
			c, conn, _ := mustHandshake(t, Options{Policy: pol})
			conn.send(EncodeServerCutText("secret text"))
			ev, err := c.ReadMessage()
			if err != nil {
				t.Fatalf("policy %+v: %v", pol, err)
			}
			if ev.Kind != EventServerCutText || !ev.ClipboardSuppressed || ev.ClipboardText != "" {
				t.Fatalf("policy %+v surfaced clipboard: %+v", pol, ev)
			}
		}
	})
	t.Run("oversized cut text rejected before allocation", func(t *testing.T) {
		c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
		msg := make([]byte, 8)
		msg[0] = ServerMsgServerCutText
		binary.BigEndian.PutUint32(msg[4:8], ClipboardMaxBytes+1)
		conn.send(msg)
		_, err := c.ReadMessage()
		expectCode(t, err, ErrClipboardTooLarge)
	})
	t.Run("NUL rejected when clipboard granted", func(t *testing.T) {
		c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
		conn.send(EncodeServerCutText("bad\x00text"))
		_, err := c.ReadMessage()
		expectCode(t, err, ErrClipboardInvalid)
		// When clipboard is denied the same bytes are consumed and suppressed.
		c2, conn2, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
		conn2.send(EncodeServerCutText("bad\x00text"))
		ev, err := c2.ReadMessage()
		if err != nil || !ev.ClipboardSuppressed {
			t.Fatalf("suppressed NUL text: %+v %v", ev, err)
		}
	})
}

func makeProvide(text []byte) (uint32, []byte) {
	raw := make([]byte, 4+len(text))
	binary.BigEndian.PutUint32(raw[0:4], uint32(len(text)))
	copy(raw[4:], text)
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	return ClipboardUTF8 | ClipboardProvide, buf.Bytes()
}

func TestExtendedClipboardReceive(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true), EnableTextExtension: true})
	conn.takeOut() // handshake caps
	flags, body := makeProvide([]byte("remote ✓ text"))
	conn.send(EncodeServerExtendedClipboard(flags, body))
	ev, err := c.ReadMessage()
	if err != nil || ev.Kind != EventServerCutText || ev.ClipboardText != "remote ✓ text" || ev.ClipboardSuppressed {
		t.Fatalf("provide event = %+v err=%v", ev, err)
	}
	// Caps message.
	caps := make([]byte, 4)
	binary.BigEndian.PutUint32(caps, ClipboardMaxBytes)
	conn.send(EncodeServerExtendedClipboard(ClipboardUTF8|ClipboardCaps, caps))
	ev, err = c.ReadMessage()
	if err != nil || ev.Kind != EventClipboardCaps {
		t.Fatalf("caps event = %+v err=%v", ev, err)
	}
	// Notify / Request / Peek carry no payload.
	for _, action := range []uint32{ClipboardNotify, ClipboardRequest, ClipboardPeek} {
		conn.send(EncodeServerExtendedClipboard(ClipboardUTF8|action, nil))
		ev, err = c.ReadMessage()
		if err != nil || ev.Kind != EventServerCutText || ev.ClipboardText != "" {
			t.Fatalf("action %#x event = %+v err=%v", action, ev, err)
		}
	}
	// Unsupported format fails closed.
	conn.send(EncodeServerExtendedClipboard(ClipboardHTML|ClipboardProvide, []byte{1, 2, 3}))
	_, err = c.ReadMessage()
	expectCode(t, err, ErrUnsupportedClipFormat)
	// Oversized inflated text fails closed.
	big := bytes.Repeat([]byte("x"), ClipboardMaxBytes+100)
	flags, body = makeProvide(big)
	c2, conn2, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true), EnableTextExtension: true})
	conn2.takeOut()
	conn2.send(EncodeServerExtendedClipboard(flags, body))
	_, err = c2.ReadMessage()
	expectCode(t, err, ErrClipboardTooLarge)
	// Invalid UTF-8 fails closed.
	flags, body = makeProvide([]byte{0xff, 0xfe})
	c3, conn3, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true), EnableTextExtension: true})
	conn3.takeOut()
	conn3.send(EncodeServerExtendedClipboard(flags, body))
	_, err = c3.ReadMessage()
	expectCode(t, err, ErrClipboardInvalid)
	// Extended clipboard sent without negotiation is rejected.
	c4, conn4, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false), EnableTextExtension: true})
	flags, body = makeProvide([]byte("nope"))
	conn4.send(EncodeServerExtendedClipboard(flags, body))
	_, err = c4.ReadMessage()
	expectCode(t, err, ErrUnsupportedMessage)
}

func TestExtendedClipboardSend(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true), EnableTextExtension: true})
	conn.takeOut()
	if err := c.SendClientCutText("héllo"); err != nil {
		t.Fatal(err)
	}
	msg := conn.takeOut()
	if msg[0] != ClientMsgClientCutText || len(msg) < 13 {
		t.Fatalf("malformed extended cut text: %x", msg)
	}
	l := int32(binary.BigEndian.Uint32(msg[4:8]))
	if l >= 0 {
		t.Fatalf("expected negative length, got %d", l)
	}
	data := msg[8:]
	if len(data) != int(-l) {
		t.Fatalf("negative length mismatch")
	}
	flags := binary.BigEndian.Uint32(data[0:4])
	text, has, err := DecodeExtendedClipboard(flags, data[4:])
	if err != nil || !has || text != "héllo" {
		t.Fatalf("extended clipboard roundtrip failed: %q %v %v", text, has, err)
	}
}

func TestDesktopSizeResizeAndInputPause(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	completeFirstFrame(t, c, conn, 64, 48)
	if c.ResizePending() {
		t.Fatal("input should be enabled after first full frame")
	}
	if err := c.SendKeyEvent(true, 'x'); err != nil {
		t.Fatalf("key event before resize: %v", err)
	}
	conn.takeOut()
	// DesktopSize pseudo-rect: new size 100x80.
	conn.send(fbUpdate(rectHeader(0, 0, 100, 80, EncodingDesktopSize)))
	ev, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("DesktopSize: %v", err)
	}
	if !ev.Resized || ev.Width != 100 || ev.Height != 80 || ev.Rects != 1 || ev.PixelRects != 0 {
		t.Fatalf("event = %+v", ev)
	}
	if c.FrameBuffer().Width != 100 || c.FrameBuffer().Height != 80 {
		t.Fatalf("framebuffer not resized")
	}
	if !c.ResizePending() {
		t.Fatal("input must be paused after resize")
	}
	if err := c.SendKeyEvent(true, 'y'); CodeOf(err) != ErrInputPaused {
		t.Fatalf("input not paused after resize: %v", err)
	}
	if err := c.SendPointerEvent(0, 1, 1); CodeOf(err) != ErrInputPaused {
		t.Fatalf("pointer not paused after resize: %v", err)
	}
	// An update arriving without a pending full request must not unpause input.
	conn.send(fbUpdate())
	if _, err := c.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	if !c.ResizePending() {
		t.Fatal("input unpaused before a full frame was requested")
	}
	if err := c.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	if got := conn.takeOut(); !bytes.Equal(got, []byte{3, 0, 0, 0, 0, 0, 0, 100, 0, 80}) {
		t.Fatalf("full request after resize = %x", got)
	}
	// The first update completing the full request unpauses input.
	conn.send(fbUpdate())
	if _, err := c.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	if c.ResizePending() {
		t.Fatal("input still paused after requested full frame")
	}
	if err := c.SendKeyEvent(true, 'z'); err != nil {
		t.Fatalf("key event after full frame: %v", err)
	}
	conn.takeOut()
	// DesktopSize with invalid dimensions fails closed.
	conn.send(fbUpdate(rectHeader(0, 0, 9000, 10, EncodingDesktopSize)))
	_, err = c.ReadMessage()
	expectCode(t, err, ErrDimensionsOutOfRange)
}

func TestExtendedDesktopSize(t *testing.T) {
	build := func(fbW, fbH int, screens []Screen) []byte {
		var b bytes.Buffer
		b.Write(rectHeader(0, 0, fbW, fbH, EncodingExtendedDesktopSize))
		b.WriteByte(byte(len(screens)))
		b.Write([]byte{0, 0, 0})
		for _, s := range screens {
			var sb [16]byte
			binary.BigEndian.PutUint32(sb[0:4], s.ID)
			binary.BigEndian.PutUint16(sb[4:6], s.X)
			binary.BigEndian.PutUint16(sb[6:8], s.Y)
			binary.BigEndian.PutUint16(sb[8:10], s.W)
			binary.BigEndian.PutUint16(sb[10:12], s.H)
			binary.BigEndian.PutUint32(sb[12:16], s.Flags)
			b.Write(sb[:])
		}
		return fbUpdate(b.Bytes())
	}
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	completeFirstFrame(t, c, conn, 64, 48)
	screens := []Screen{
		{ID: 1, X: 0, Y: 0, W: 64, H: 64},
		{ID: 2, X: 64, Y: 0, W: 64, H: 64, Flags: 1},
	}
	conn.send(build(128, 64, screens))
	ev, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ExtendedDesktopSize: %v", err)
	}
	if !ev.Resized || ev.Width != 128 || ev.Height != 64 || ev.PixelRects != 0 || len(ev.Screens) != 2 || !reflect.DeepEqual(ev.Screens, screens) {
		t.Fatalf("event = %+v", ev)
	}
	if c.FrameBuffer().Width != 128 || c.FrameBuffer().Height != 64 || !c.ResizePending() {
		t.Fatalf("resize state wrong")
	}
	// Same-size ExtendedDesktopSize is a layout confirmation: preserves pixels,
	// does not report Resized, and does not pause input.
	cSame, connSame, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	completeFirstFrame(t, cSame, connSame, 64, 48)
	before := append([]byte(nil), cSame.FrameBuffer().Pixels()...)
	connSame.send(build(64, 48, []Screen{{ID: 1, X: 0, Y: 0, W: 64, H: 48}}))
	if ev, err := cSame.ReadMessage(); err != nil || ev.Resized || ev.PixelRects != 0 || len(ev.Screens) != 1 {
		t.Fatalf("same-size ExtendedDesktopSize: %+v %v", ev, err)
	}
	if cSame.ResizePending() || !bytes.Equal(cSame.FrameBuffer().Pixels(), before) {
		t.Fatalf("same-size ExtendedDesktopSize mutated framebuffer or paused input")
	}
	// Zero screens is valid (empty layout) but still validated dimensions.
	c2, conn2, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	conn2.send(build(32, 32, nil))
	if ev, err := c2.ReadMessage(); err != nil || !ev.Resized || len(ev.Screens) != 0 {
		t.Fatalf("empty layout: %+v %v", ev, err)
	}
	// Screen out of bounds rejected.
	c3, conn3, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	conn3.send(build(64, 64, []Screen{{ID: 1, X: 32, Y: 0, W: 64, H: 64}}))
	_, err = c3.ReadMessage()
	expectCode(t, err, ErrInvalidRectangle)
	// Too many screens rejected.
	c4, conn4, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	var b bytes.Buffer
	b.Write(rectHeader(0, 0, 64, 64, EncodingExtendedDesktopSize))
	b.WriteByte(MaxScreens + 1)
	b.Write([]byte{0, 0, 0})
	conn4.send(fbUpdate(b.Bytes()))
	_, err = c4.ReadMessage()
	expectCode(t, err, ErrFrameTooLarge)
	// Non-zero layout padding rejected.
	c5, conn5, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	b.Reset()
	b.Write(rectHeader(0, 0, 64, 64, EncodingExtendedDesktopSize))
	b.Write([]byte{0, 1, 0, 0})
	conn5.send(fbUpdate(b.Bytes()))
	_, err = c5.ReadMessage()
	expectCode(t, err, ErrProtocolError)
}

func TestFenceHandling(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	completeFirstFrame(t, c, conn, 64, 48)
	// ServerFence requesting a response.
	flags := uint32(FenceFlagRequest | FenceFlagBlockBefore)
	conn.send([]byte{ServerMsgServerFence, 0, 0, 0, byte(flags >> 24), byte(flags >> 16), byte(flags >> 8), byte(flags), 3, 'a', 'b', 'c'})
	ev, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ServerFence: %v", err)
	}
	if ev.Kind != EventFence || ev.FenceFlags != flags || string(ev.FenceData) != "abc" {
		t.Fatalf("fence event = %+v", ev)
	}
	msgs := parseClientMessages(t, conn.takeOut())
	if len(msgs) != 1 || msgs[0][0] != ClientMsgClientFence {
		t.Fatalf("expected one ClientFence reply, got %x", msgs)
	}
	replyFlags := binary.BigEndian.Uint32(msgs[0][4:8])
	if replyFlags != flags&^FenceFlagRequest {
		t.Fatalf("reply flags = %#x, want %#x", replyFlags, flags&^FenceFlagRequest)
	}
	if msgs[0][8] != 3 || string(msgs[0][9:]) != "abc" {
		t.Fatalf("reply payload mismatch: %x", msgs[0])
	}
	// ServerFence without Request: no reply.
	conn.send([]byte{ServerMsgServerFence, 0, 0, 0, 0, 0, 0, 2, 1, 'z'})
	ev, err = c.ReadMessage()
	if err != nil || ev.Kind != EventFence || ev.FenceFlags != FenceFlagBlockAfter || string(ev.FenceData) != "z" {
		t.Fatalf("fence event = %+v err=%v", ev, err)
	}
	if out := conn.takeOut(); len(out) != 0 {
		t.Fatalf("unexpected fence reply: %x", out)
	}
	// Unknown fence flags rejected.
	conn.send([]byte{ServerMsgServerFence, 0, 0, 0, 0, 0, 0, 0x40, 0})
	_, err = c.ReadMessage()
	expectCode(t, err, ErrProtocolError)
	// Oversized fence payload rejected.
	conn.send([]byte{ServerMsgServerFence, 0, 0, 0, 0, 0, 0, 0, FenceMaxData + 1})
	_, err = c.ReadMessage()
	expectCode(t, err, ErrProtocolError)

	// Client-initiated Fence.
	if err := c.SendFence(FenceFlagRequest|FenceFlagSyncNext, []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	msgs = parseClientMessages(t, conn.takeOut())
	if len(msgs) != 1 || msgs[0][0] != ClientMsgClientFence || binary.BigEndian.Uint32(msgs[0][4:8]) != FenceFlagRequest|FenceFlagSyncNext || msgs[0][8] != 10 {
		t.Fatalf("client fence bytes wrong: %x", msgs)
	}
	if err := c.SendFence(0, make([]byte, FenceMaxData+1)); CodeOf(err) != ErrProtocolError {
		t.Fatalf("oversized fence accepted: %v", err)
	}
	if err := c.SendFence(1<<10, nil); CodeOf(err) != ErrProtocolError {
		t.Fatalf("unknown fence flag accepted: %v", err)
	}
}

func TestMalformedFramesAndUnsupportedServerMessages(t *testing.T) {
	cases := []struct {
		name string
		msg  func() []byte
		code string
	}{
		{"unknown server message 99", func() []byte { return []byte{99} }, ErrUnsupportedMessage},
		{"SetColourMapEntries rejected after true-colour", func() []byte { return []byte{1, 0, 0, 0, 0, 1, 0, 1, 0, 2, 0, 3} }, ErrUnexpectedColourMap},
		{"EndOfContinuousUpdates never negotiated", func() []byte { return []byte{150, 0, 0, 0} }, ErrUnsupportedMessage},
		{"ZRLE rect encoding rejected", func() []byte { return fbUpdate(rectHeader(0, 0, 1, 1, 16)) }, ErrUnsupportedEncoding},
		{"ContinuousUpdates rect encoding rejected", func() []byte { return fbUpdate(rectHeader(0, 0, 1, 1, EncodingContinuousUpdates)) }, ErrUnsupportedEncoding},
		{"LastRect encoding rejected (not offered)", func() []byte { return fbUpdate(rectHeader(0, 0, 0, 0, EncodingLastRect)) }, ErrUnsupportedEncoding},
		{"CursorWithAlpha encoding rejected", func() []byte { return fbUpdate(rectHeader(0, 0, 1, 1, -314)) }, ErrUnsupportedEncoding},
		{"Tight PNG via encoding header? no, unknown encoding 8", func() []byte { return fbUpdate(rectHeader(0, 0, 1, 1, 8)) }, ErrUnsupportedEncoding},
		{"too many rectangles", func() []byte { return []byte{0, 0, 0xff, 0xff} }, ErrFrameTooLarge},
		{"update padding non-zero", func() []byte { return []byte{0, 1, 0, 0} }, ErrProtocolError},
		{"raw rect outside framebuffer", func() []byte { return fbUpdate(rawRect(60, 40, 8, 8, make([]byte, 8*8*4))) }, ErrInvalidRectangle},
		{"raw rect overflow x", func() []byte { return fbUpdate(rectHeader(65535, 0, 2, 1, EncodingRaw)) }, ErrInvalidRectangle},
		{"zero-size rect at edge is allowed", func() []byte { return fbUpdate(rectHeader(64, 48, 0, 0, EncodingRaw)) }, ""},
		{"zero-size rect beyond edge is rejected", func() []byte { return fbUpdate(rectHeader(65, 0, 0, 0, EncodingRaw)) }, ErrInvalidRectangle},
		{"CopyRect source outside framebuffer", func() []byte { return fbUpdate(copyRectMsg(0, 0, 4, 4, 62, 0)) }, ErrInvalidRectangle},
		{"CopyRect negative source wrap", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 2, 2, EncodingCopyRect))
			b.Write(u16b(65535))
			b.Write(u16b(0))
			return fbUpdate(b.Bytes())
		}, ErrInvalidRectangle},
		{"truncated raw pixel data", func() []byte { return fbUpdate(rectHeader(0, 0, 2, 2, EncodingRaw), []byte{0, 0, 0, 0}) }, ErrIO},
		{"truncated rect header", func() []byte { return []byte{0, 0, 0, 1, 0, 0} }, ErrIO},
		{"truncated update header", func() []byte { return []byte{0, 0} }, ErrIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
			conn.send(tc.msg())
			_, err := c.ReadMessage()
			if tc.code == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			expectCode(t, err, tc.code)
		})
	}
	// Operations before handshake fail cleanly.
	conn := &fakeConn{}
	c := NewClient(conn, Options{Policy: controlPolicy(true, true)})
	if _, err := c.ReadMessage(); CodeOf(err) != ErrNotConfigured {
		t.Fatalf("ReadMessage before handshake: %v", err)
	}
	if err := c.RequestUpdate(true); CodeOf(err) != ErrNotConfigured {
		t.Fatalf("RequestUpdate before handshake: %v", err)
	}
	if err := c.SendKeyEvent(true, 1); CodeOf(err) != ErrNotConfigured {
		t.Fatalf("SendKeyEvent before handshake: %v", err)
	}
	if len(conn.clientOut.Bytes()) != 0 {
		t.Fatal("client wrote before handshake")
	}
}

type fakeClock struct{ now time.Time }

func (f *fakeClock) Now() time.Time          { return f.now }
func (f *fakeClock) Advance(d time.Duration) { f.now = f.now.Add(d) }

func TestPacingPresetsAndAutoHysteresis(t *testing.T) {
	for q, want := range map[Quality]time.Duration{
		QualitySmooth:   time.Second / 60,
		QualityBalanced: time.Second / 30,
		QualityLow:      time.Second / 15,
	} {
		d, err := q.Interval()
		if err != nil || d != want {
			t.Fatalf("%s interval = %v err=%v, want %v", q, d, err, want)
		}
	}
	clk := &fakeClock{now: time.Unix(1000, 0)}
	p, err := NewPacing(clk, QualitySmooth)
	if err != nil {
		t.Fatal(err)
	}
	if p.Interval() != time.Second/60 {
		t.Fatalf("smooth interval = %v", p.Interval())
	}
	if !p.Due() {
		t.Fatal("first request must be due immediately")
	}
	p.MarkRequest()
	if p.Due() {
		t.Fatal("request due immediately after MarkRequest")
	}
	clk.Advance(time.Second/60 - time.Nanosecond)
	if p.Due() {
		t.Fatal("request due before interval elapsed")
	}
	clk.Advance(time.Nanosecond)
	if !p.Due() {
		t.Fatal("request not due at exact interval")
	}
	if err := p.SetQuality(QualityLow); err != nil {
		t.Fatal(err)
	}
	if p.Interval() != time.Second/15 {
		t.Fatalf("low interval = %v", p.Interval())
	}
	if err := p.SetQuality("turbo"); err == nil {
		t.Fatal("invalid preset accepted")
	}

	// Auto: starts balanced, slows after 3 bad observations, speeds up after 10 good.
	pa, err := NewPacing(clk, QualityAuto)
	if err != nil {
		t.Fatal(err)
	}
	if pa.Interval() != time.Second/30 || pa.CurrentTier() != QualityBalanced {
		t.Fatalf("auto initial tier = %s", pa.CurrentTier())
	}
	// Neutral observations reset streaks.
	pa.Observe(200*time.Millisecond, 0)
	pa.Observe(200*time.Millisecond, 0)
	pa.Observe(80*time.Millisecond, 0)
	pa.Observe(200*time.Millisecond, 0)
	pa.Observe(200*time.Millisecond, 0)
	if pa.CurrentTier() != QualityBalanced {
		t.Fatalf("neutral observation did not reset streak: %s", pa.CurrentTier())
	}
	pa.Observe(200*time.Millisecond, 0)
	if pa.CurrentTier() != QualityLow || pa.Interval() != time.Second/15 {
		t.Fatalf("auto did not slow down: %s %v", pa.CurrentTier(), pa.Interval())
	}
	// Queue depth >= 3 counts as bad too, but at low it stays low.
	for i := 0; i < 3; i++ {
		pa.Observe(10*time.Millisecond, 5)
	}
	if pa.CurrentTier() != QualityLow {
		t.Fatalf("auto went below low: %s", pa.CurrentTier())
	}
	for i := 0; i < 9; i++ {
		pa.Observe(10*time.Millisecond, 0)
	}
	if pa.CurrentTier() != QualityLow {
		t.Fatalf("auto sped up before 10 good observations: %s", pa.CurrentTier())
	}
	pa.Observe(10*time.Millisecond, 0)
	if pa.CurrentTier() != QualityBalanced {
		t.Fatalf("auto did not step up to balanced: %s", pa.CurrentTier())
	}
	for i := 0; i < 10; i++ {
		pa.Observe(10*time.Millisecond, 0)
	}
	if pa.CurrentTier() != QualitySmooth || pa.Interval() != time.Second/60 {
		t.Fatalf("auto did not step up to smooth: %s %v", pa.CurrentTier(), pa.Interval())
	}
	// Bad observations bring it back down.
	for i := 0; i < 3; i++ {
		pa.Observe(200*time.Millisecond, 0)
	}
	if pa.CurrentTier() != QualityBalanced {
		t.Fatalf("auto did not slow down from smooth: %s", pa.CurrentTier())
	}
}

func TestRequestPacingWireAndNoContinuousUpdates(t *testing.T) {
	clk := &fakeClock{now: time.Unix(500, 0)}
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
	pacer, err := NewPacing(clk, QualitySmooth)
	if err != nil {
		t.Fatal(err)
	}
	conn.takeOut()
	// First full request.
	if err := c.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	if got := conn.takeOut(); !bytes.Equal(got, []byte{3, 0, 0, 0, 0, 0, 0, 64, 0, 48}) {
		t.Fatalf("full request = %x", got)
	}
	conn.send(fbUpdate(rawRect(0, 0, 2, 1, rgbToPixelData([3]byte{1, 2, 3}, [3]byte{4, 5, 6}))))
	if _, err := c.ReadMessage(); err != nil {
		t.Fatal(err)
	}
	// Paced incremental requests: 60/s cadence. We advance in 1 ms steps; the
	// integer-nanosecond interval rounds each gap up by < 1 ms, so allow ±2.
	pacer.MarkRequest()
	sent := 0
	for step := 0; step < 1000; step++ {
		clk.Advance(time.Millisecond)
		if !pacer.Due() {
			continue
		}
		pacer.MarkRequest()
		if err := c.RequestUpdate(true); err != nil {
			t.Fatal(err)
		}
		sent++
		conn.send(fbUpdate())
		if _, err := c.ReadMessage(); err != nil {
			t.Fatal(err)
		}
	}
	if sent < 58 || sent > 62 {
		t.Fatalf("smooth requests in 1s = %d, want ~60", sent)
	}
	// Switch to balanced (30/s) and low (15/s).
	for _, tc := range []struct {
		q    Quality
		want int
	}{{QualityBalanced, 30}, {QualityLow, 15}} {
		if err := pacer.SetQuality(tc.q); err != nil {
			t.Fatal(err)
		}
		pacer.MarkRequest()
		count := 0
		for step := 0; step < 1000; step++ {
			clk.Advance(time.Millisecond)
			if !pacer.Due() {
				continue
			}
			pacer.MarkRequest()
			if err := c.RequestUpdate(true); err != nil {
				t.Fatal(err)
			}
			count++
			conn.send(fbUpdate())
			if _, err := c.ReadMessage(); err != nil {
				t.Fatal(err)
			}
		}
		if count < tc.want-2 || count > tc.want+1 {
			t.Fatalf("%s requests in 1s = %d, want ~%d", tc.q, count, tc.want)
		}
	}
	// Exercise input/clipboard/fence and verify every client message parses and
	// that EnableContinuousUpdates (150) never appears.
	if err := c.SendKeyEvent(true, 0x61); err != nil {
		t.Fatal(err)
	}
	if err := c.SendPointerEvent(1, 5, 6); err != nil {
		t.Fatal(err)
	}
	if err := c.SendClientCutText("hi"); err != nil {
		t.Fatal(err)
	}
	if err := c.SendFence(FenceFlagRequest, []byte("f")); err != nil {
		t.Fatal(err)
	}
	msgs := parseClientMessages(t, conn.takeOut())
	if len(msgs) < 4 {
		t.Fatalf("expected client messages, got %d", len(msgs))
	}
	for _, m := range msgs {
		if m[0] == ClientMsgEnableContinuousUpdates {
			t.Fatal("continuous updates message sent")
		}
	}
}

// TestSyntheticTightVNCSession exercises a realistic handshake -> canonical
// format/encodings -> first full frame (Tight fill + persistent-stream copy +
// Hextile) -> incremental update flow with RGB colour assertions.
func TestSyntheticTightVNCSession(t *testing.T) {
	name := []byte("TightVNC-compatible")
	init := encodeServerInit(32, 24, PixelFormat{BitsPerPixel: 32, Depth: 24, BigEndian: 0, TrueColour: 1, RedMax: 255, GreenMax: 255, BlueMax: 255, RedShift: 16, GreenShift: 8, BlueShift: 0}, name, len(name))
	conn := &fakeConn{}
	conn.send(handshakeTranscript([]byte{SecurityTypeNone, SecurityTypeVncAuth}, SecurityResultOK, "", init))
	c := NewClient(conn, Options{Credential: credProvider(testCredential, nil), Policy: controlPolicy(true, true), EnableTextExtension: true})
	if _, err := c.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	handshakeOut := conn.takeOut()
	msgs := parseClientMessages(t, handshakeOut[30:])
	if len(msgs) != 3 {
		t.Fatalf("config messages = %d", len(msgs))
	}
	wantPF := CanonicalSetPixelFormatMessage()
	if !bytes.Equal(msgs[0], wantPF[:]) {
		t.Fatal("SetPixelFormat is not the canonical 20-byte message")
	}
	wantEnc := []int32{0, 1, 5, 7, -223, -308, -312, EncodingExtendedClipboard}
	if !reflect.DeepEqual(parseSetEncodings(msgs[1]), wantEnc) {
		t.Fatalf("SetEncodings = %v, want %v", parseSetEncodings(msgs[1]), wantEnc)
	}
	// First full frame: Tight fill background + Tight copy (persistent zlib) + Hextile rect.
	var first bytes.Buffer
	first.WriteByte(ServerMsgFramebufferUpdate)
	first.WriteByte(0)
	first.Write(u16b(3))
	// 1) Tight fill entire 32x24 with dark blue (0,0,128).
	first.Write(rectHeader(0, 0, 32, 24, EncodingTight))
	first.WriteByte(TightFill << 4)
	first.Write([]byte{0, 0, 128})
	// 2) Tight copy filter (compressed) 8x2 at (4,4): red/green pattern.
	enc := newTightEncoder(6)
	row := make([]byte, 0, 8*2*3)
	for i := 0; i < 8; i++ {
		row = append(row, 255, 0, 0)
	}
	for i := 0; i < 8; i++ {
		row = append(row, 0, 255, 0)
	}
	seg := enc.segment(row)
	first.Write(rectHeader(4, 4, 8, 2, EncodingTight))
	first.WriteByte(0x40)
	first.WriteByte(TightFilterCopy)
	first.Write(compressedBasicPayload(seg))
	// 3) Hextile 2x2 at (20,10): raw pixels blue, white, cyan, magenta.
	first.Write(rectHeader(20, 10, 2, 2, EncodingHextile))
	first.WriteByte(hexRaw)
	first.Write(rgbToPixelData([3]byte{0, 0, 255}, [3]byte{255, 255, 255}, [3]byte{0, 255, 255}, [3]byte{255, 0, 255}))
	conn.send(first.Bytes())
	if err := c.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	takeMsg := conn.takeOut()
	if !bytes.Equal(takeMsg, []byte{3, 0, 0, 0, 0, 0, 0, 32, 0, 24}) {
		t.Fatalf("first request = %x", takeMsg)
	}
	ev, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("first frame: %v", err)
	}
	if ev.Kind != EventFramebufferUpdate || ev.Rects != 3 || c.ResizePending() {
		t.Fatalf("event = %+v pending=%v", ev, c.ResizePending())
	}
	fb := c.FrameBuffer()
	expectColor(t, fb, 0, 0, [3]byte{0, 0, 128}) // fill background
	expectColor(t, fb, 31, 23, [3]byte{0, 0, 128})
	expectColor(t, fb, 4, 4, [3]byte{255, 0, 0}) // Tight copy row 0
	expectColor(t, fb, 11, 4, [3]byte{255, 0, 0})
	expectColor(t, fb, 4, 5, [3]byte{0, 255, 0}) // Tight copy row 1
	expectColor(t, fb, 11, 5, [3]byte{0, 255, 0})
	expectColor(t, fb, 20, 10, [3]byte{0, 0, 255}) // Hextile
	expectColor(t, fb, 21, 10, [3]byte{255, 255, 255})
	expectColor(t, fb, 20, 11, [3]byte{0, 255, 255})
	expectColor(t, fb, 21, 11, [3]byte{255, 0, 255})
	// ServerCutText + Bell messages after the frame.
	conn.send(EncodeServerCutText("clip"))
	ev, err = c.ReadMessage()
	if err != nil || ev.Kind != EventServerCutText || ev.ClipboardText != "clip" {
		t.Fatalf("cut text: %+v %v", ev, err)
	}
	// Incremental Hextile update reusing the same client session.
	var inc bytes.Buffer
	// The host forwards Bell as a single byte immediately before the next frame.
	inc.WriteByte(ServerMsgBell)
	inc.WriteByte(ServerMsgFramebufferUpdate)
	inc.WriteByte(0)
	inc.Write(u16b(1))
	inc.Write(rectHeader(0, 0, 16, 16, EncodingHextile))
	inc.WriteByte(hexBackground | hexAnySubrect | hexColoured)
	inc.Write(canonPixel(0, 0, 0))
	inc.WriteByte(1)
	inc.Write(canonPixel(255, 255, 0))
	inc.WriteByte(0x22) // x=2,y=2
	inc.WriteByte(0x21) // width=3, height=2
	conn.send(inc.Bytes())
	ev, err = c.ReadMessage()
	if err != nil || ev.Kind != EventBell {
		t.Fatalf("bell: %+v %v", ev, err)
	}
	if err := c.RequestUpdate(true); err != nil {
		t.Fatal(err)
	}
	takeMsg = conn.takeOut()
	if !bytes.Equal(takeMsg, []byte{3, 1, 0, 0, 0, 0, 0, 32, 0, 24}) {
		t.Fatalf("incremental request = %x", takeMsg)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("incremental update: %v", err)
	}
	expectColor(t, fb, 2, 2, [3]byte{255, 255, 0})
	expectColor(t, fb, 4, 3, [3]byte{255, 255, 0})
	expectColor(t, fb, 1, 2, [3]byte{0, 0, 0})
	expectColor(t, fb, 5, 2, [3]byte{0, 0, 0})
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeExtendedClipboardDirect(t *testing.T) {
	flags, body, err := EncodeExtendedClipboardProvide("hello")
	if err != nil {
		t.Fatalf("encode provide: %v", err)
	}
	text, has, err := DecodeExtendedClipboard(flags, body)
	if err != nil || !has || text != "hello" {
		t.Fatalf("decode provide: %q %v %v", text, has, err)
	}
	if _, _, err := DecodeExtendedClipboard(ClipboardUTF8, nil); CodeOf(err) != ErrClipboardInvalid {
		t.Fatalf("no action accepted: %v", err)
	}
	if _, _, err := DecodeExtendedClipboard(ClipboardUTF8|ClipboardProvide|ClipboardNotify, nil); CodeOf(err) != ErrClipboardInvalid {
		t.Fatalf("multiple actions accepted: %v", err)
	}
	if _, _, err := DecodeExtendedClipboard(ClipboardProvide, nil); CodeOf(err) != ErrClipboardInvalid {
		t.Fatalf("no format accepted: %v", err)
	}
	if _, _, err := DecodeExtendedClipboard(ClipboardUTF8|ClipboardProvide, bytes.Repeat([]byte{0x78, 0x9c}, ClipboardCompressedMax)); CodeOf(err) != ErrClipboardTooLarge {
		t.Fatalf("oversized compressed input accepted: %v", err)
	}
}

func TestFramebufferUpdatePixelRects(t *testing.T) {
	buildExt := func(fbW, fbH int, screens []Screen) []byte {
		var b bytes.Buffer
		b.Write(rectHeader(0, 0, fbW, fbH, EncodingExtendedDesktopSize))
		b.WriteByte(byte(len(screens)))
		b.Write([]byte{0, 0, 0})
		for _, s := range screens {
			var sb [16]byte
			binary.BigEndian.PutUint32(sb[0:4], s.ID)
			binary.BigEndian.PutUint16(sb[4:6], s.X)
			binary.BigEndian.PutUint16(sb[6:8], s.Y)
			binary.BigEndian.PutUint16(sb[8:10], s.W)
			binary.BigEndian.PutUint16(sb[10:12], s.H)
			binary.BigEndian.PutUint32(sb[12:16], s.Flags)
			b.Write(sb[:])
		}
		return b.Bytes()
	}

	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	completeFirstFrame(t, c, conn, 64, 48)

	// Empty update.
	conn.send(fbUpdate())
	ev, err := c.ReadMessage()
	if err != nil || ev.Rects != 0 || ev.PixelRects != 0 || ev.Resized {
		t.Fatalf("empty update = %+v err=%v", ev, err)
	}

	// Zero-size pixel rect does not count as PixelRects.
	conn.send(fbUpdate(rectHeader(0, 0, 0, 0, EncodingRaw)))
	ev, err = c.ReadMessage()
	if err != nil || ev.Rects != 1 || ev.PixelRects != 0 || ev.Resized {
		t.Fatalf("zero-size raw = %+v err=%v", ev, err)
	}

	// Mixed [ExtendedDesktopSize, TightFill] counts only TightFill.
	var tightFill bytes.Buffer
	tightFill.Write(rectHeader(0, 0, 32, 24, EncodingTight))
	tightFill.WriteByte(TightFill << 4)
	tightFill.Write([]byte{16, 32, 48})
	conn.send(fbUpdate(
		buildExt(32, 24, []Screen{{ID: 1, X: 0, Y: 0, W: 32, H: 24}}),
		tightFill.Bytes(),
	))
	ev, err = c.ReadMessage()
	if err != nil || !ev.Resized || ev.Rects != 2 || ev.PixelRects != 1 || ev.Width != 32 || ev.Height != 24 {
		t.Fatalf("mixed ext+tight = %+v err=%v", ev, err)
	}
	expectColor(t, c.FrameBuffer(), 0, 0, [3]byte{16, 32, 48})
	expectColor(t, c.FrameBuffer(), 31, 23, [3]byte{16, 32, 48})

	// All four pixel encodings increment PixelRects when w > 0 && h > 0.
	var hextile bytes.Buffer
	hextile.Write(rectHeader(2, 0, 1, 1, EncodingHextile))
	hextile.WriteByte(hexRaw)
	hextile.Write(canonPixel(1, 2, 3))
	var tight2 bytes.Buffer
	tight2.Write(rectHeader(3, 0, 1, 1, EncodingTight))
	tight2.WriteByte(TightFill << 4)
	tight2.Write([]byte{4, 5, 6})
	conn.send(fbUpdate(
		rawRect(0, 0, 1, 1, canonPixel(7, 8, 9)),
		copyRectMsg(1, 0, 1, 1, 0, 0),
		hextile.Bytes(),
		tight2.Bytes(),
	))
	ev, err = c.ReadMessage()
	if err != nil || ev.Resized || ev.Rects != 4 || ev.PixelRects != 4 {
		t.Fatalf("four pixel encodings = %+v err=%v", ev, err)
	}
}
