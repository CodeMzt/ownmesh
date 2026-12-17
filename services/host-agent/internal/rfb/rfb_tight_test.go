package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"testing"
	"time"
)

type tightTestRect struct {
	x, y, w, h uint16
	payload    []byte
}

func tightRectFrame(x, y, w, h uint16, payload []byte) []byte {
	return tightUpdateFrame(tightTestRect{x: x, y: y, w: w, h: h, payload: payload})
}

func tightUpdateFrame(rects ...tightTestRect) []byte {
	msg := []byte{SrvFramebufferUpdate, 0, 0, 0}
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(rects)))
	for _, rect := range rects {
		hdr := make([]byte, 12)
		binary.BigEndian.PutUint16(hdr[0:2], rect.x)
		binary.BigEndian.PutUint16(hdr[2:4], rect.y)
		binary.BigEndian.PutUint16(hdr[4:6], rect.w)
		binary.BigEndian.PutUint16(hdr[6:8], rect.h)
		binary.BigEndian.PutUint32(hdr[8:12], uint32(EncTight))
		msg = append(msg, hdr...)
		msg = append(msg, rect.payload...)
	}
	return msg
}

func tightCompactLength(n int) []byte {
	if n < 0 || n > 0x3FFFFF {
		panic("invalid tight compact length")
	}
	out := []byte{byte(n & 0x7F)}
	if n <= 0x7F {
		return out
	}
	out[0] |= 0x80
	n >>= 7
	out = append(out, byte(n&0x7F))
	if n <= 0x7F {
		return out
	}
	out[1] |= 0x80
	out = append(out, byte(n>>7))
	return out
}

func tightCompressedChunk(t *testing.T, data []byte) []byte {
	t.Helper()
	z := newTightTestZlib(t)
	return z.chunk(data)
}

type tightTestZlib struct {
	t   *testing.T
	buf bytes.Buffer
	zw  *zlib.Writer
}

func newTightTestZlib(t *testing.T) *tightTestZlib {
	t.Helper()
	z := &tightTestZlib{t: t}
	zw, err := zlib.NewWriterLevel(&z.buf, zlib.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	z.zw = zw
	return z
}

func (z *tightTestZlib) chunk(data []byte) []byte {
	z.t.Helper()
	if _, err := z.zw.Write(data); err != nil {
		z.t.Fatal(err)
	}
	if err := z.zw.Flush(); err != nil {
		z.t.Fatal(err)
	}
	out := append([]byte(nil), z.buf.Bytes()...)
	z.buf.Reset()
	return out
}

func tightZlibChunk(t *testing.T, data []byte) []byte {
	t.Helper()
	return tightCompressedChunk(t, data)
}

func tightSendAccept(t *testing.T, h *guardHarness, frame []byte) {
	t.Helper()
	h.backend.send <- frame
	h.backend.send <- []byte{SrvBell}
	_ = h.client.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(frame)+1)
	if _, err := ioReadFull(h.client.br, got); err != nil {
		t.Fatalf("read tight frame: %v (audit=%+v)", err, h.audit.Events())
	}
	want := append(append([]byte(nil), frame...), SrvBell)
	if !bytes.Equal(got, want) {
		t.Fatalf("tight frame forwarded bytes mismatch")
	}
	if h.audit.HasMatch("rfb_violation", "") {
		t.Fatalf("valid tight frame was rejected: %+v", h.audit.Events())
	}
	_ = h.client.conn.SetReadDeadline(time.Time{})
}

func tightSendAndRead(t *testing.T, h *guardHarness, frame []byte) {
	t.Helper()
	tightSendAccept(t, h, frame)
}

func tightAssertNoViolation(t *testing.T, h *guardHarness) {
	t.Helper()
	// The Bell round-trip in tightSendAccept already proves the parser returned
	// to the serverLoop; this is a final explicit check for the test reader.
	if h.audit.HasMatch("rfb_violation", "") {
		t.Fatalf("unexpected tight violation: %+v", h.audit.Events())
	}
}

func TestTightTigerVNCSolidFirstFrame(t *testing.T) {
	h := startGuard(t, defaultVNCOpts(), accessView)
	h.connectOK()
	// Real TigerVNC TightEncoder::writeSolidRect for #102030:
	// control 0x80 (FillCompression) + 3-byte RGB TPIXEL 0x10 0x20 0x30.
	h.backend.send <- tightRectFrame(0, 0, 64, 48, []byte{0x80, 0x10, 0x20, 0x30})
	h.backend.send <- []byte{SrvBell}
	_ = h.client.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	frameLen := 16 + 4
	got := make([]byte, frameLen+1)
	if _, err := ioReadFull(h.client.br, got); err != nil {
		t.Fatalf("fill first frame blocked or failed: %v (audit=%+v)", err, h.audit.Events())
	}
	want := tightRectFrame(0, 0, 64, 48, []byte{0x80, 0x10, 0x20, 0x30})
	want = append(want, SrvBell)
	if !bytes.Equal(got, want) {
		t.Fatalf("Tight fill first frame mismatch")
	}
	// Low-nibble reset flags on a Fill must not be treated as filters.
	tightSendAccept(t, h, tightRectFrame(0, 0, 64, 48, []byte{0x81, 0x10, 0x20, 0x30}))
	if h.audit.HasMatch("rfb_violation", "") {
		t.Fatalf("Tight fill reset frame rejected: %+v", h.audit.Events())
	}
}

func TestTightCopyGradientAndUncompressed(t *testing.T) {
	t.Run("copy_compressed_3bytes_per_pixel", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		raw := bytes.Repeat([]byte{0x33}, 4*4*3)
		chunk := tightZlibChunk(t, raw)
		payload := append([]byte{0x00}, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 4, 4, payload))
		if h.audit.HasMatch("rfb_violation", "") {
			t.Fatalf("valid copy filter rejected: %+v", h.audit.Events())
		}
	})
	t.Run("copy_uncompressed_under_12_bytes", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		raw := bytes.Repeat([]byte{0x44}, 2*1*3) // 6 bytes < 12
		payload := append([]byte{0x00}, raw...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 2, 1, payload))
	})
	t.Run("gradient_explicit_filter_compressed", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		raw := bytes.Repeat([]byte{0x55}, 4*4*3)
		chunk := tightZlibChunk(t, raw)
		// Explicit filter bit (0x04) + stream 2, filter byte 2 (Gradient).
		payload := []byte{0x64, 0x02}
		payload = append(payload, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 4, 4, payload))
	})
	t.Run("gradient_uncompressed_under_12_bytes", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		raw := bytes.Repeat([]byte{0x66}, 2*1*3)
		payload := append([]byte{0x60, 0x02}, raw...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 2, 1, payload))
	})
	t.Run("multiple_rects_in_one_update", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		fill := []byte{0x80, 0x10, 0x20, 0x30}
		copyRaw := append([]byte{0x00}, bytes.Repeat([]byte{0x77}, 2*1*3)...)
		frame := tightUpdateFrame(
			tightTestRect{x: 0, y: 0, w: 64, h: 48, payload: fill},
			tightTestRect{x: 0, y: 0, w: 2, h: 1, payload: copyRaw},
		)
		tightSendAccept(t, h, frame)
	})
}

func TestTightPaletteFilters(t *testing.T) {
	palette2 := []byte{0x00, 0x00, 0x00, 0xff, 0xff, 0xff}
	t.Run("two_colour_bitpacked_uncompressed", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		payload := []byte{0x50, 0x01, 0x01}
		payload = append(payload, palette2...)
		payload = append(payload, 0xAA) // 8 pixels, one row byte (< 12)
		tightSendAccept(t, h, tightRectFrame(0, 0, 8, 1, payload))
	})
	t.Run("two_colour_bitpacked_compressed", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		indices := bytes.Repeat([]byte{0xA5}, 2*8) // 16 bytes >= 12
		chunk := tightZlibChunk(t, indices)
		payload := []byte{0x50, 0x01, 0x01}
		payload = append(payload, palette2...)
		payload = append(payload, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 16, 8, payload))
	})
	t.Run("indexed_palette_valid_indices", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		palette4 := bytes.Repeat([]byte{0x11, 0x22, 0x33}, 4)
		chunk := tightZlibChunk(t, []byte{0, 1, 2, 3, 3, 2, 1, 0, 0, 1, 2, 3, 1, 2, 3, 0})
		payload := []byte{0x60, 0x01, 0x03}
		payload = append(payload, palette4...)
		payload = append(payload, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 4, 4, payload))
	})
	t.Run("indexed_palette_256_colours", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		palette256 := make([]byte, 256*3)
		for i := range palette256 {
			palette256[i] = byte(i)
		}
		indices := []byte{0, 1, 2, 255, 254, 127, 128, 64, 32, 16, 8, 4, 2, 1, 0, 255}
		chunk := tightZlibChunk(t, indices)
		payload := []byte{0x60, 0x01, 0xFF}
		payload = append(payload, palette256...)
		payload = append(payload, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 4, 4, payload))
	})
	t.Run("indexed_palette_out_of_range_rejected", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		palette4 := bytes.Repeat([]byte{0x11, 0x22, 0x33}, 4)
		chunk := tightZlibChunk(t, []byte{0, 1, 2, 4, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3})
		payload := []byte{0x60, 0x01, 0x03}
		payload = append(payload, palette4...)
		payload = append(payload, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		h.backend.send <- tightRectFrame(0, 0, 4, 4, payload)
		h.expectViolation("protocol_error")
	})
}

func TestTightPersistentStreamsAcrossUpdatesAndReset(t *testing.T) {
	h := startGuard(t, defaultVNCOpts(), accessView)
	h.connectOK()
	stream0 := newTightTestZlib(t)
	for _, b := range []byte{0x11, 0x22, 0x33} {
		raw := bytes.Repeat([]byte{b}, 4*4*3)
		chunk := stream0.chunk(raw)
		payload := append([]byte{0x00}, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		tightSendAccept(t, h, tightRectFrame(0, 0, 4, 4, payload))
	}

	// Reset stream 0 with the low nibble, then start a fresh zlib stream.
	fresh := newTightTestZlib(t)
	raw3 := bytes.Repeat([]byte{0x44}, 4*4*3)
	chunk3 := fresh.chunk(raw3)
	payload3 := append([]byte{0x01}, tightCompactLength(len(chunk3))...)
	payload3 = append(payload3, chunk3...)
	tightSendAccept(t, h, tightRectFrame(0, 0, 4, 4, payload3))

	// An old stream chunk without a new zlib header must be rejected after reset.
	raw4 := bytes.Repeat([]byte{0x55}, 4*4*3)
	staleChunk := stream0.chunk(raw4)
	payload4 := append([]byte{0x01}, tightCompactLength(len(staleChunk))...)
	payload4 = append(payload4, staleChunk...)
	h.backend.send <- tightRectFrame(0, 0, 4, 4, payload4)
	h.expectViolation("protocol_error")
}

func TestTightCompressedValidationRejectsMalformedWithoutHanging(t *testing.T) {
	t.Run("too_short_decompressed", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		chunk := tightZlibChunk(t, bytes.Repeat([]byte{0x33}, 4*4*3/2))
		payload := append([]byte{0x00}, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		h.backend.send <- tightRectFrame(0, 0, 4, 4, payload)
		h.expectViolation("protocol_error")
	})
	t.Run("too_large_decompressed", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		chunk := tightZlibChunk(t, bytes.Repeat([]byte{0x33}, 4*4*3+16))
		payload := append([]byte{0x00}, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		h.backend.send <- tightRectFrame(0, 0, 4, 4, payload)
		h.expectViolation("protocol_error")
	})
	t.Run("truncated_compressed_chunk", func(t *testing.T) {
		h := startGuard(t, defaultVNCOpts(), accessView)
		h.connectOK()
		chunk := tightZlibChunk(t, bytes.Repeat([]byte{0x33}, 4*4*3))
		chunk = chunk[:len(chunk)/2]
		payload := append([]byte{0x00}, tightCompactLength(len(chunk))...)
		payload = append(payload, chunk...)
		h.backend.send <- tightRectFrame(0, 0, 4, 4, payload)
		h.expectViolation("protocol_error")
	})
	t.Run("disallowed_subencodings", func(t *testing.T) {
		for _, control := range []byte{0x90, 0xA0, 0xB0, 0xF0} {
			t.Run(map[byte]string{0x90: "jpeg", 0xA0: "png", 0xB0: "b0", 0xF0: "f0"}[control], func(t *testing.T) {
				h := startGuard(t, defaultVNCOpts(), accessView)
				h.connectOK()
				h.backend.send <- tightRectFrame(0, 0, 4, 4, []byte{control})
				h.expectViolation("unsupported_encoding")
			})
			_ = control
		}
	})
}

func TestTightMultiByteCompactLength(t *testing.T) {
	for _, tc := range []struct {
		name             string
		width, height    uint16
		minCompressedLen int
	}{
		{name: "two_byte_compact_length", width: 32, height: 32, minCompressedLen: 0x80},
		{name: "three_byte_compact_length", width: 128, height: 128, minCompressedLen: 0x4000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := defaultVNCOpts()
			opts.width, opts.height = 128, 128
			h := startGuard(t, opts, accessView)
			h.connectOK()
			raw := make([]byte, int(tc.width)*int(tc.height)*3)
			x := uint32(0x12345678)
			for i := range raw {
				x = x*1664525 + 1013904223
				raw[i] = byte(x >> 24)
			}
			chunk := tightZlibChunk(t, raw)
			if len(chunk) < tc.minCompressedLen {
				t.Fatalf("compressed fixture length %d below %d; cannot exercise compact length branch", len(chunk), tc.minCompressedLen)
			}
			payload := append([]byte{0x00}, tightCompactLength(len(chunk))...)
			payload = append(payload, chunk...)
			tightSendAccept(t, h, tightRectFrame(0, 0, tc.width, tc.height, payload))
		})
	}
}
