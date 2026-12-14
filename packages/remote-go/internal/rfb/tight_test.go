// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"compress/zlib"
	"testing"
)

func expectColor(t *testing.T, fb *FrameBuffer, x, y int, c [3]byte) {
	t.Helper()
	expectPixel(t, fb, x, y, c[0], c[1], c[2])
}

func TestTightFillAndCopyFilter(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, 6, 4, EncodingTight))
	// Fill compression: control byte 0x80 (high nibble 0x08 = fill) + 3-byte RGB.
	rect.WriteByte(TightFill << 4)
	rect.Write([]byte{10, 20, 30})
	// Copy filter, explicit filter byte 0, compressed segment on stream 0.
	// Rectangle 2: (2,1,4,1) size 12 (compressed path), RGB data.
	row1 := []byte{255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 255}
	enc := newTightEncoder(zlib.DefaultCompression)
	seg := enc.segment(row1)
	rect.Write(rectHeader(2, 1, 4, 1, EncodingTight))
	rect.WriteByte(0x40) // basic, stream 0, explicit filter
	rect.WriteByte(TightFilterCopy)
	rect.Write(compressedBasicPayload(seg))
	// Rectangle 3: same persistent zlib stream, implicit copy filter (stream 0, no
	// explicit filter byte), 4x1 at (0,3): must decode using continued stream state.
	row2 := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	seg2 := enc.segment(row2)
	rect.Write(rectHeader(0, 3, 4, 1, EncodingTight))
	rect.WriteByte(0x00) // basic, stream 0, implicit copy filter
	rect.Write(compressedBasicPayload(seg2))
	// Rectangle 4: uncompressed copy filter (size < 12): 1x2 at (0,0) raw RGB.
	rect.Write(rectHeader(0, 0, 1, 2, EncodingTight))
	rect.WriteByte(0x00)
	rect.Write([]byte{77, 88, 99, 11, 22, 33})

	ev := readUpdate(t, c, conn, fbUpdateMulti(4, rect.Bytes()))
	if ev.Rects != 4 {
		t.Fatalf("rects = %d", ev.Rects)
	}
	fb := c.FrameBuffer()
	expectColor(t, fb, 0, 0, [3]byte{77, 88, 99})
	expectColor(t, fb, 0, 1, [3]byte{11, 22, 33})
	expectColor(t, fb, 5, 0, [3]byte{10, 20, 30})
	expectColor(t, fb, 2, 1, [3]byte{255, 0, 0})
	expectColor(t, fb, 3, 1, [3]byte{0, 255, 0})
	expectColor(t, fb, 4, 1, [3]byte{0, 0, 255})
	expectColor(t, fb, 5, 1, [3]byte{255, 255, 255})
	expectColor(t, fb, 0, 3, [3]byte{1, 2, 3})
	expectColor(t, fb, 3, 3, [3]byte{10, 11, 12})
}

func TestTightZlibStreamReset(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, 4, 1, EncodingTight))
	enc := newTightEncoder(zlib.DefaultCompression)
	row1 := []byte{9, 9, 9, 8, 8, 8, 7, 7, 7, 6, 6, 6}
	rect.WriteByte(0x00)
	rect.Write(compressedBasicPayload(enc.segment(row1)))
	// Reset stream 0 (bit 0) and start a new zlib stream with a fresh header.
	enc2 := newTightEncoder(zlib.DefaultCompression)
	row2 := []byte{1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0}
	rect.Write(rectHeader(0, 1, 4, 1, EncodingTight))
	rect.WriteByte(0x01) // bit 0 reset stream 0, basic stream 0, implicit copy
	rect.Write(compressedBasicPayload(enc2.segment(row2)))
	readUpdate(t, c, conn, fbUpdateMulti(2, rect.Bytes()))
	fb := c.FrameBuffer()
	expectColor(t, fb, 0, 0, [3]byte{9, 9, 9})
	expectColor(t, fb, 3, 0, [3]byte{6, 6, 6})
	expectColor(t, fb, 0, 1, [3]byte{1, 0, 0})
	expectColor(t, fb, 1, 1, [3]byte{0, 2, 0})
	expectColor(t, fb, 2, 1, [3]byte{0, 0, 3})
}

func TestTightPaletteTwoColours(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, 5, 2, EncodingTight))
	rect.WriteByte(0x40) // basic stream 0 explicit filter
	rect.WriteByte(TightFilterPalette)
	rect.WriteByte(1)                          // 2 colours
	rect.Write([]byte{255, 255, 0, 0, 0, 255}) // colour0 yellow, colour1 blue
	// 5x2 mono: rowSize = 1 byte, total 2 bytes (< 12 -> uncompressed).
	// row0 bits: 1 0 1 0 1 (0xA8); row1 bits: 0 1 0 1 0 (0x50).
	rect.Write([]byte{0xA8, 0x50})
	readUpdate(t, c, conn, fbUpdate(rect.Bytes()))
	fb := c.FrameBuffer()
	expectColor(t, fb, 0, 0, [3]byte{0, 0, 255})
	expectColor(t, fb, 1, 0, [3]byte{255, 255, 0})
	expectColor(t, fb, 2, 0, [3]byte{0, 0, 255})
	expectColor(t, fb, 4, 0, [3]byte{0, 0, 255})
	expectColor(t, fb, 0, 1, [3]byte{255, 255, 0})
	expectColor(t, fb, 1, 1, [3]byte{0, 0, 255})
	// Padding bits beyond width must not bleed into the next pixel.
	expectColor(t, fb, 4, 1, [3]byte{255, 255, 0})
}

func TestTightPaletteEightBitCompressed(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	var rect bytes.Buffer
	// 4x4 = 16 pixels >= 12 -> compressed palette indices.
	rect.Write(rectHeader(0, 0, 4, 4, EncodingTight))
	rect.WriteByte(0x40)
	rect.WriteByte(TightFilterPalette)
	rect.WriteByte(3) // 4 colours
	pal := [][3]byte{{255, 0, 0}, {0, 255, 0}, {0, 0, 255}, {9, 8, 7}}
	for _, p := range pal {
		rect.Write(p[:])
	}
	indices := []byte{0, 1, 2, 3, 3, 2, 1, 0, 0, 0, 1, 1, 2, 2, 3, 3}
	seg := zlibSegment(indices) // fresh stream 0 (never used before, no reset needed)
	rect.Write(compressedBasicPayload(seg))
	readUpdate(t, c, conn, fbUpdate(rect.Bytes()))
	fb := c.FrameBuffer()
	for i, idx := range indices {
		expectColor(t, fb, i%4, i/4, pal[idx])
	}
}

func TestTightGradientFilter(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	w, h := 4, 3
	// Source pixels (row-major RGB).
	src := make([]byte, w*h*3)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 3
			src[i] = byte(30 + x*40)
			src[i+1] = byte(10 + y*50)
			src[i+2] = byte(200 - x*20 - y*10)
		}
	}
	// Encode gradient deltas exactly as QEMU/TigerVNC describe:
	// P[i,j]=clamp(left+upper-upperleft); D = V - P (mod 256).
	delta := make([]byte, len(src))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			for ch := 0; ch < 3; ch++ {
				cur := src[(y*w+x)*3+ch]
				var pred int
				if y == 0 && x == 0 {
					pred = 0
				} else if y == 0 {
					pred = int(src[(y*w+x-1)*3+ch])
				} else if x == 0 {
					pred = int(src[((y-1)*w)*3+ch])
				} else {
					left := int(src[(y*w+x-1)*3+ch])
					upper := int(src[((y-1)*w+x)*3+ch])
					ul := int(src[((y-1)*w+x-1)*3+ch])
					pred = left + upper - ul
					if pred < 0 {
						pred = 0
					} else if pred > 255 {
						pred = 255
					}
				}
				delta[(y*w+x)*3+ch] = byte(int(cur) - pred)
			}
		}
	}
	seg := zlibSegment(delta)
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, w, h, EncodingTight))
	rect.WriteByte(0x40)
	rect.WriteByte(TightFilterGradient)
	rect.Write(compressedBasicPayload(seg))
	readUpdate(t, c, conn, fbUpdate(rect.Bytes()))
	fb := c.FrameBuffer()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := (y*w + x) * 3
			expectColor(t, fb, x, y, [3]byte{src[i], src[i+1], src[i+2]})
		}
	}
}

func TestTightRejections(t *testing.T) {
	cases := []struct {
		name string
		rect func() []byte
		code string
	}{
		{"JPEG subencoding", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 2, 4, EncodingTight))
			b.WriteByte(0x90)
			return b.Bytes()
		}, ErrUnsupportedTightSubenc},
		{"PNG subencoding", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 2, 4, EncodingTight))
			b.WriteByte(0xA0)
			return b.Bytes()
		}, ErrUnsupportedTightSubenc},
		{"unknown compression control 0x0B", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 2, 4, EncodingTight))
			b.WriteByte(0xB0)
			return b.Bytes()
		}, ErrProtocolError},
		{"filter 3 unsupported", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 1, EncodingTight))
			b.WriteByte(0x40)
			b.WriteByte(3)
			return b.Bytes()
		}, ErrUnsupportedTightFilter},
		{"filter 4 unsupported", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 1, EncodingTight))
			b.WriteByte(0x40)
			b.WriteByte(4)
			return b.Bytes()
		}, ErrUnsupportedTightFilter},
		{"filter 5 outside guard range", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 1, EncodingTight))
			b.WriteByte(0x40)
			b.WriteByte(5)
			return b.Bytes()
		}, ErrUnsupportedTightFilter},
		{"palette index out of range", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 4, EncodingTight))
			b.WriteByte(0x40)
			b.WriteByte(TightFilterPalette)
			b.WriteByte(2) // 3 colours
			b.Write([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9})
			idx := make([]byte, 16)
			idx[5] = 3 // out of range for 3 colours
			b.Write(compressedBasicPayload(zlibSegment(idx)))
			return b.Bytes()
		}, ErrProtocolError},
		{"truncated zlib stream does not hang and fails", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 1, EncodingTight))
			b.WriteByte(0x00)
			garbage := []byte{0x78, 0x9c, 0xff, 0xff, 0xff}
			b.Write(compactLength(len(garbage)))
			b.Write(garbage)
			return b.Bytes()
		}, ErrProtocolError},
		{"compact length claiming huge segment", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 1, EncodingTight))
			b.WriteByte(0x00)
			b.Write(compactLength(3000)) // > size*2+1024 for 12-byte rect
			return b.Bytes()
		}, ErrFrameTooLarge},
		{"truncated compact length", func() []byte {
			var b bytes.Buffer
			b.Write(rectHeader(0, 0, 4, 1, EncodingTight))
			b.WriteByte(0x00)
			b.WriteByte(0x80)
			return b.Bytes()
		}, ErrIO},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
			conn.send(fbUpdate(tc.rect()))
			_, err := c.ReadMessage()
			expectCode(t, err, tc.code)
		})
	}
	// Sanity: fresh zlib writer segment on unused stream works.
	_ = zlib.DefaultCompression
}
