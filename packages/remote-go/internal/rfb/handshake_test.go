// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"ownmesh/remote-go/internal/vnc"
)

func TestCanonicalSetPixelFormatBytes(t *testing.T) {
	msg := CanonicalSetPixelFormatMessage()
	want := []byte{
		0, 0, 0, 0, // type + 3 zero padding
		32, 24, 0, 1, // bpp, depth, big-endian=0, true-colour=1
		0, 255, 0, 255, 0, 255, // red/green/blue max
		16, 8, 0, // red/green/blue shift
		0, 0, 0, // trailing padding
	}
	if !bytes.Equal(msg[:], want) {
		t.Fatalf("canonical SetPixelFormat = %x, want %x", msg, want)
	}
	if len(msg) != ClientMsgSetPixelFormatBytes {
		t.Fatalf("length = %d", len(msg))
	}
	if err := ValidateSetPixelFormatMessage(msg[:]); err != nil {
		t.Fatalf("canonical message rejected: %v", err)
	}
}

func TestSetPixelFormatValidationRejectsHostileFormats(t *testing.T) {
	good := CanonicalSetPixelFormatMessage()
	mutate := func(f func(m []byte)) []byte {
		m := append([]byte(nil), good[:]...)
		f(m)
		return m
	}
	cases := []struct {
		name string
		msg  []byte
	}{
		{"short length", good[:19]},
		{"long length", append(append([]byte(nil), good[:]...), 0)},
		{"wrong type", mutate(func(m []byte) { m[0] = 2 })},
		{"nonzero leading padding", mutate(func(m []byte) { m[1] = 1 })},
		{"nonzero trailing padding", mutate(func(m []byte) { m[18] = 1 })},
		{"16bpp", mutate(func(m []byte) { m[4] = 16; m[5] = 16; m[12] = 11; m[13] = 5; m[14] = 0 })},
		{"depth 32", mutate(func(m []byte) { m[5] = 32 })},
		{"big endian", mutate(func(m []byte) { m[6] = 1 })},
		{"not true colour", mutate(func(m []byte) { m[7] = 0 })},
		{"color map max", mutate(func(m []byte) { m[9] = 31 })},
		{"red/green swapped (shifts 8/16)", mutate(func(m []byte) { m[14] = 8; m[15] = 16 })},
		{"BGR shifts zero", mutate(func(m []byte) { m[14] = 0; m[15] = 0; m[16] = 0 })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := ValidateSetPixelFormatMessage(c.msg); err == nil {
				t.Fatalf("hostile pixel format accepted: %x", c.msg)
			}
		})
	}
	if err := ValidateCanonicalPixelFormat(CanonicalPixelFormat()); err != nil {
		t.Fatal(err)
	}
	bad := CanonicalPixelFormat()
	bad.RedShift, bad.BlueShift = 0, 16
	if err := ValidateCanonicalPixelFormat(bad); CodeOf(err) != ErrUnsupportedPixelFormat {
		t.Fatalf("non-canonical format accepted: %v", err)
	}
}

func TestHandshakeVncAuthAndWireOrder(t *testing.T) {
	calls := 0
	c, conn, init := mustHandshake(t, Options{
		Credential: credProvider(testCredential, &calls), Policy: controlPolicy(true, false),
	})
	if calls != 1 {
		t.Fatalf("credential provider calls = %d, want 1", calls)
	}
	if init.Width != 64 || init.Height != 48 || init.Name != "Test Desktop" || init.TitleTruncated {
		t.Fatalf("unexpected ServerInit: %+v", init)
	}
	if init.PixelFormat != CanonicalPixelFormat() {
		t.Fatalf("server pixel format: %+v", init.PixelFormat)
	}
	// Expected VncAuth response for testCredential over testChallenge.
	var challenge [16]byte
	for i := range challenge {
		challenge[i] = byte(i * 0x11)
	}
	wantResp, err := vnc.Response([]byte(testCredential), challenge[:])
	if err != nil {
		t.Fatal(err)
	}
	out := conn.takeOut()
	// version (12) + security selection (1) + response (16) + clientinit (1)
	if len(out) < 30 {
		t.Fatalf("handshake output too short: %d", len(out))
	}
	if string(out[0:12]) != "RFB 003.008\n" {
		t.Fatalf("client version = %q", out[0:12])
	}
	if out[12] != SecurityTypeVncAuth {
		t.Fatalf("selected security type = %d, want 2 (VncAuth)", out[12])
	}
	if !bytes.Equal(out[13:29], wantResp[:]) {
		t.Fatalf("VncAuth response = %x, want %x", out[13:29], wantResp)
	}
	if out[29] != 0 {
		t.Fatalf("ClientInit shared = %d, want 0", out[29])
	}
	// Remaining: SetPixelFormat (20) + SetEncodings + no caps (text ext off).
	msgs := parseClientMessages(t, out[30:])
	if len(msgs) != 2 {
		t.Fatalf("configuration messages = %d, want 2", len(msgs))
	}
	wantPF := CanonicalSetPixelFormatMessage()
	if msgs[0][0] != ClientMsgSetPixelFormat || !bytes.Equal(msgs[0], wantPF[:]) {
		t.Fatalf("first config message is not canonical SetPixelFormat: %x", msgs[0])
	}
	if msgs[1][0] != ClientMsgSetEncodings {
		t.Fatalf("second config message is not SetEncodings: %d", msgs[1][0])
	}
	gotEnc := parseSetEncodings(msgs[1])
	wantEnc := []int32{0, 1, 5, 7, -223, -308, -312}
	if !reflect.DeepEqual(gotEnc, wantEnc) {
		t.Fatalf("SetEncodings = %v, want %v", gotEnc, wantEnc)
	}
	for _, e := range gotEnc {
		if e == EncodingContinuousUpdates {
			t.Fatal("Continuous Updates offered")
		}
	}
	if c.TextExtensionNegotiated() {
		t.Fatal("text extension negotiated without grant")
	}
	if !c.ResizePending() {
		t.Fatal("input must be paused until the first full frame")
	}
	if c.FrameBuffer() == nil || c.FrameBuffer().Width != 64 || c.FrameBuffer().Height != 48 {
		t.Fatalf("framebuffer not allocated")
	}
}

func TestHandshakeTextExtensionOnlyWhenGranted(t *testing.T) {
	takeConfig := func(conn *fakeConn) []byte {
		out := conn.takeOut()
		// Strip version(12) + security selection(1) + response(16) + clientinit(1).
		if len(out) < 30 {
			t.Fatalf("handshake output too short: %d", len(out))
		}
		return out[30:]
	}
	// Clipboard granted + extension enabled -> ExtendedClipboard appended and caps sent.
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true), EnableTextExtension: true})
	if !c.TextExtensionNegotiated() {
		t.Fatal("text extension not negotiated")
	}
	msgs := parseClientMessages(t, takeConfig(conn))
	if len(msgs) != 3 {
		t.Fatalf("config messages = %d, want 3 (SetPixelFormat, SetEncodings, caps)", len(msgs))
	}
	enc := parseSetEncodings(msgs[1])
	want := []int32{0, 1, 5, 7, -223, -308, -312, EncodingExtendedClipboard}
	if !reflect.DeepEqual(enc, want) {
		t.Fatalf("SetEncodings with text = %v, want %v", enc, want)
	}
	caps := msgs[2]
	if caps[0] != ClientMsgClientCutText || len(caps) != 16 {
		t.Fatalf("caps message malformed: %x", caps)
	}
	if l := int32(binary.BigEndian.Uint32(caps[4:8])); l != -8 {
		t.Fatalf("caps length = %d, want -8", l)
	}
	flags := binary.BigEndian.Uint32(caps[8:12])
	if flags != ClipboardUTF8|ClipboardCaps {
		t.Fatalf("caps flags = %#x", flags)
	}
	if l := binary.BigEndian.Uint32(caps[12:16]); l != ClipboardMaxBytes {
		t.Fatalf("caps max length = %d", l)
	}
	// Clipboard granted but extension disabled -> base list only.
	c2, conn2, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true), EnableTextExtension: false})
	if c2.TextExtensionNegotiated() {
		t.Fatal("text extension negotiated while disabled")
	}
	msgs2 := parseClientMessages(t, takeConfig(conn2))
	if len(msgs2) != 2 || !reflect.DeepEqual(parseSetEncodings(msgs2[1]), []int32{0, 1, 5, 7, -223, -308, -312}) {
		t.Fatalf("unexpected offers without extension")
	}
	// Extension enabled but clipboard denied -> never offered, no caps.
	c3, conn3, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false), EnableTextExtension: true})
	if c3.TextExtensionNegotiated() {
		t.Fatal("text extension offered without clipboard grant")
	}
	msgs3 := parseClientMessages(t, takeConfig(conn3))
	if len(msgs3) != 2 {
		t.Fatalf("caps sent without clipboard grant")
	}
	if !reflect.DeepEqual(parseSetEncodings(msgs3[1]), []int32{0, 1, 5, 7, -223, -308, -312}) {
		t.Fatalf("unexpected offers without clipboard grant")
	}
}

func TestValidateClientEncodings(t *testing.T) {
	if err := ValidateClientEncodings([]int32{0, 1, 5, 7, -223, -308, -312}, false); err != nil {
		t.Fatalf("base allowlist rejected: %v", err)
	}
	for _, bad := range []int32{-313, 16, 2, 4, 6, -224, -314, -239, -307, 999} {
		if err := ValidateClientEncodings([]int32{bad}, false); err == nil {
			t.Errorf("encoding %d accepted", bad)
		}
	}
	if err := ValidateClientEncodings([]int32{EncodingExtendedClipboard}, false); err == nil {
		t.Fatal("text extension accepted without grant")
	}
	if err := ValidateClientEncodings([]int32{EncodingExtendedClipboard}, true); err != nil {
		t.Fatalf("text extension rejected with grant: %v", err)
	}
	// ParsePixelFormat rejects malformed formats.
	for _, pf := range [][]byte{
		{16, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0},         // 16bpp depth 0
		{7, 7, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0},          // invalid bpp
		{32, 24, 2, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0}, // big-endian flag 2
		{32, 24, 0, 1, 0, 0, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0},   // zero red max
		{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 32, 8, 0, 0, 0, 0}, // shift >= bpp
	} {
		if _, err := ParsePixelFormat(pf); err == nil {
			t.Errorf("invalid pixel format accepted: %x", pf)
		}
	}
}

func TestHandshakeRejections(t *testing.T) {
	goodInit := defaultServerInit()
	t.Run("downgrade version 3.7 rejected", func(t *testing.T) {
		conn := &fakeConn{}
		conn.send([]byte("RFB 003.007\n"))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		_, err := c.Handshake()
		expectCode(t, err, ErrUnsupportedVersion)
		if conn.clientOut.Len() != 0 {
			t.Fatalf("client replied to unsupported version")
		}
	})
	t.Run("downgrade version 3.3 rejected", func(t *testing.T) {
		conn := &fakeConn{}
		conn.send([]byte("RFB 003.003\n"))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		_, err := c.Handshake()
		expectCode(t, err, ErrUnsupportedVersion)
	})
	t.Run("None-only security rejected", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeNone}, SecurityResultOK, "", goodInit, Options{})
		_, err := c.Handshake()
		expectCode(t, err, ErrUnsupportedSecurityType)
	})
	t.Run("unknown security types rejected even with None", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeNone, 16, 18}, SecurityResultOK, "", goodInit, Options{})
		_, err := c.Handshake()
		expectCode(t, err, ErrUnsupportedSecurityType)
	})
	t.Run("server refusal count 0", func(t *testing.T) {
		c, _ := newTestClient(nil, SecurityResultOK, "no security types supported", goodInit, Options{})
		_, err := c.Handshake()
		expectCode(t, err, ErrHandshakeFailed)
	})
	t.Run("security result failure", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeVncAuth}, SecurityResultFailed, "Authentication failed", goodInit, Options{})
		_, err := c.Handshake()
		expectCode(t, err, ErrAuthFailed)
	})
	t.Run("security result TooMany", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeVncAuth}, SecurityResultTooMany, "", goodInit, Options{})
		_, err := c.Handshake()
		expectCode(t, err, ErrAuthTooMany)
	})
	t.Run("unknown security result", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeVncAuth}, 77, "", goodInit, Options{})
		_, err := c.Handshake()
		expectCode(t, err, ErrAuthFailedUnknown)
	})
	t.Run("credential provider failure does not leak details", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", goodInit, Options{
			Credential: func() ([]byte, error) { return nil, errors.New("vault locked: secret detail") },
		})
		_, err := c.Handshake()
		expectCode(t, err, ErrCredentialUnavailable)
		if bytes.Contains([]byte(err.Error()), []byte("secret")) {
			t.Fatalf("error leaked provider details: %v", err)
		}
	})
	t.Run("credential wrong length", func(t *testing.T) {
		c, _ := newTestClient([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", goodInit, Options{
			Credential: func() ([]byte, error) { return []byte("short"), nil },
		})
		_, err := c.Handshake()
		expectCode(t, err, ErrCredentialUnavailable)
	})
	t.Run("credential zeroized after use", func(t *testing.T) {
		buf := []byte(testCredential)
		c, _ := newTestClient([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", goodInit, Options{
			Credential: func() ([]byte, error) { return buf, nil },
		})
		if _, err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		for _, b := range buf {
			if b != 0 {
				t.Fatalf("credential buffer not zeroized: %q", buf)
			}
		}
	})
	t.Run("invalid dimensions rejected", func(t *testing.T) {
		for _, dims := range [][2]int{{0, 10}, {10, 0}, {8193, 1}, {3000, 3001}, {8192, 8192}} {
			conn := &fakeConn{}
			conn.send(handshakeTranscript([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", encodeServerInit(dims[0], dims[1], CanonicalPixelFormat(), []byte("x"), 1)))
			c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
			_, err := c.Handshake()
			expectCode(t, err, ErrDimensionsOutOfRange)
		}
	})
	t.Run("invalid server pixel format", func(t *testing.T) {
		pf := CanonicalPixelFormat()
		pf.BitsPerPixel = 7
		conn := &fakeConn{}
		conn.send(handshakeTranscript([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", encodeServerInit(10, 10, pf, nil, 0)))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		_, err := c.Handshake()
		expectCode(t, err, ErrInvalidPixelFormat)
	})
	t.Run("oversized name declared length rejected without allocation", func(t *testing.T) {
		conn := &fakeConn{}
		conn.send(handshakeTranscript([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", encodeServerInit(10, 10, CanonicalPixelFormat(), nil, MaxServerNameRead+1)))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		_, err := c.Handshake()
		expectCode(t, err, ErrTitleTooLong)
	})
	t.Run("title over 4096 truncated by discarding", func(t *testing.T) {
		name := bytes.Repeat([]byte{'A'}, 4096)
		tail := bytes.Repeat([]byte{'B'}, 904)
		conn := &fakeConn{}
		conn.send(handshakeTranscript([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", encodeServerInit(10, 10, CanonicalPixelFormat(), append(name, tail...), 5000)))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		init, err := c.Handshake()
		if err != nil {
			t.Fatalf("handshake with long title: %v", err)
		}
		if !init.TitleTruncated || len(init.Name) != 4096 {
			t.Fatalf("title truncated=%v len=%d", init.TitleTruncated, len(init.Name))
		}
		// The stream must be positioned exactly after the discarded title: the
		// next message (Bell) must parse cleanly.
		conn.send([]byte{ServerMsgBell, 0})
		ev, err := c.ReadMessage()
		if err != nil || ev.Kind != EventBell {
			t.Fatalf("stream desync after title discard: %v %+v", err, ev)
		}
	})
	t.Run("latin1 server name converted to utf8", func(t *testing.T) {
		name := []byte{'c', 'a', 'f', 0xe9}
		conn := &fakeConn{}
		conn.send(handshakeTranscript([]byte{SecurityTypeVncAuth}, SecurityResultOK, "", encodeServerInit(8, 8, CanonicalPixelFormat(), name, len(name))))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		init, err := c.Handshake()
		if err != nil {
			t.Fatal(err)
		}
		if init.Name != "café" {
			t.Fatalf("name = %q, want café", init.Name)
		}
	})
	t.Run("short read maps to io_error", func(t *testing.T) {
		conn := &fakeConn{}
		conn.send([]byte("RFB 003."))
		c := NewClient(conn, Options{Credential: credProvider(testCredential, nil)})
		_, err := c.Handshake()
		expectCode(t, err, ErrIO)
	})
}
