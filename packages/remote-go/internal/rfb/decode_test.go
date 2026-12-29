// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"image"
	"testing"
)

func readUpdate(t *testing.T, c *Client, conn *fakeConn, msg []byte) *Event {
	t.Helper()
	conn.takeOut()
	conn.send(msg)
	ev, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	return ev
}

func expectPixel(t *testing.T, fb *FrameBuffer, x, y int, r, g, b byte) {
	t.Helper()
	gr, gg, gb, ga := fb.Pixel(x, y)
	if gr != r || gg != g || gb != b || ga != 255 {
		t.Fatalf("pixel(%d,%d) = RGBA(%d,%d,%d,%d), want (%d,%d,%d,255)", x, y, gr, gg, gb, ga, r, g, b)
	}
}

// TestRawPixelShiftsRGB verifies the canonical shifts 16/8/0 mapping:
// little-endian [B,G,R,X] -> RGBA red, green, blue correctly.
func TestRawPixelShiftsRGB(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
	// 2x2: red, green / blue, white
	raw := rgbToPixelData(
		[3]byte{255, 0, 0}, [3]byte{0, 255, 0},
		[3]byte{0, 0, 255}, [3]byte{255, 255, 255},
	)
	if !bytes.Equal(raw, []byte{
		0x00, 0x00, 0xff, 0x00, 0x00, 0xff, 0x00, 0x00,
		0xff, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00,
	}) {
		t.Fatalf("canonical little-endian pixel layout wrong: %x", raw)
	}
	// The MSB/X byte is ignored (alpha ignored).
	raw[15] = 0x7f
	conn.send(fbUpdate(rawRect(0, 0, 2, 2, raw)))
	if err := c.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	ev, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if ev.Kind != EventFramebufferUpdate || ev.Rects != 1 || ev.Resized {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if c.ResizePending() {
		t.Fatal("input still paused after requested full frame")
	}
	fb := c.FrameBuffer()
	expectPixel(t, fb, 0, 0, 255, 0, 0) // red (shift 16)
	expectPixel(t, fb, 1, 0, 0, 255, 0) // green (shift 8)
	expectPixel(t, fb, 0, 1, 0, 0, 255) // blue (shift 0)
	expectPixel(t, fb, 1, 1, 255, 255, 255)
}

func TestRawRectOffsetAndCopyRectOverlap(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	// Fill row 0 of a 4x1 region: red, green, blue, white at (2,3).
	pix := rgbToPixelData(
		[3]byte{1, 0, 0}, [3]byte{0, 2, 0}, [3]byte{0, 0, 3}, [3]byte{9, 8, 7},
	)
	// CopyRect (3,3,4,1) <- (2,3): overlapping copy must shift right.
	msg := fbUpdate(
		rawRect(2, 3, 4, 1, pix),
		copyRectMsg(3, 3, 4, 1, 2, 3),
	)
	ev := readUpdate(t, c, conn, msg)
	if ev.Rects != 2 {
		t.Fatalf("rects = %d", ev.Rects)
	}
	fb := c.FrameBuffer()
	expectPixel(t, fb, 2, 3, 1, 0, 0)
	expectPixel(t, fb, 3, 3, 1, 0, 0) // copied from 2
	expectPixel(t, fb, 4, 3, 0, 2, 0)
	expectPixel(t, fb, 5, 3, 0, 0, 3)
	expectPixel(t, fb, 6, 3, 9, 8, 7)
}

func TestHextileDecoder(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	// 20x18 framebuffer region at (0,0): four tiles: 16x16, 4x16, 16x2, 4x2.
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, 20, 18, EncodingHextile))
	// Tile 1 (0,0,16,16): raw with a colour per pixel (quick pattern).
	tile1 := make([]byte, 16*16*4)
	for i := 0; i < 16*16; i++ {
		tile1[i*4] = byte(i)       // B
		tile1[i*4+1] = byte(i * 2) // G
		tile1[i*4+2] = byte(i * 3) // R
	}
	rect.WriteByte(hexRaw)
	rect.Write(tile1)
	// Tile 2 (16,0,4,16): background + foreground + 2 non-coloured subrects.
	// bg = (10,20,30), fg = (200,100,50); subrect1 at (0,0) 4x2 (x=0,y=0,wh=0x31);
	// subrect2 at (1,2) 1x2 (xy=0x12, wh=0x01).
	rect.WriteByte(hexBackground | hexForeground | hexAnySubrect)
	rect.Write(canonPixel(10, 20, 30))
	rect.Write(canonPixel(200, 100, 50))
	rect.WriteByte(2)
	rect.WriteByte(0x00)
	rect.WriteByte(0x31)
	rect.WriteByte(0x12)
	rect.WriteByte(0x01)
	// Tile 3 (0,16,16,2): background only (7,8,9).
	rect.WriteByte(hexBackground)
	rect.Write(CanonicalPixel(7, 8, 9))
	// Tile 4 (16,16,4,2): coloured subrects: bg (1,2,3); sub1 colour (250,0,0) at
	// (0,0) 4x2 (xy=0x00, wh=0x31); sub2 colour (0,250,0) at (2,0) 2x2 (xy=0x20, wh=0x11).
	rect.WriteByte(hexBackground | hexAnySubrect | hexColoured)
	rect.Write(canonPixel(1, 2, 3))
	rect.WriteByte(2)
	rect.Write(canonPixel(250, 0, 0))
	rect.WriteByte(0x00)
	rect.WriteByte(0x31)
	rect.Write(canonPixel(0, 250, 0))
	rect.WriteByte(0x20)
	rect.WriteByte(0x11)

	readUpdate(t, c, conn, fbUpdate(rect.Bytes()))
	fb := c.FrameBuffer()
	// Tile 1 sampled pixels.
	for _, idx := range []int{0, 1, 17, 255} {
		x, y := idx%16, idx/16
		expectPixel(t, fb, x, y, byte(idx*3), byte(idx*2), byte(idx))
	}
	// Tile 2: (16,0) fg (subrect1 covers x 16..19, y 0..1); (16,2) bg; (17,2) fg (sub2 x=1..2,y=2..4).
	expectPixel(t, fb, 16, 0, 200, 100, 50)
	expectPixel(t, fb, 19, 1, 200, 100, 50)
	expectPixel(t, fb, 16, 2, 10, 20, 30)
	expectPixel(t, fb, 17, 2, 200, 100, 50)
	expectPixel(t, fb, 18, 2, 10, 20, 30)
	// Tile 3.
	expectPixel(t, fb, 0, 16, 7, 8, 9)
	expectPixel(t, fb, 15, 17, 7, 8, 9)
	// Tile 4: red subrect covers the whole 4x2 tile, green subrect overwrites
	// relative x=2..3, y=0..1 (absolute x=18..19).
	expectPixel(t, fb, 16, 16, 250, 0, 0)
	expectPixel(t, fb, 17, 17, 250, 0, 0)
	expectPixel(t, fb, 18, 16, 0, 250, 0)
	expectPixel(t, fb, 19, 17, 0, 250, 0)
}

func TestHextileCarriesColoursAcrossTilesAndRows(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, 18, 18, EncodingHextile))
	rect.WriteByte(hexBackground | hexForeground | hexAnySubrect)
	rect.Write(canonPixel(10, 20, 30))
	rect.Write(canonPixel(90, 80, 70))
	// First pixel, solid background, then another use of the same foreground.
	rect.Write([]byte{1, 0, 0, 0, hexAnySubrect, 1, 0, 0, 0})
	readUpdate(t, c, conn, fbUpdate(rect.Bytes()))
	expectPixel(t, c.FrameBuffer(), 17, 1, 10, 20, 30)
	expectPixel(t, c.FrameBuffer(), 0, 16, 90, 80, 70)
	expectPixel(t, c.FrameBuffer(), 17, 17, 10, 20, 30)

	// The remembered colours belong to this rectangle only.
	conn.send(fbUpdate(append(rectHeader(0, 0, 1, 1, EncodingHextile), 0)))
	_, err := c.ReadMessage()
	expectCode(t, err, ErrProtocolError)
}

func TestHextileMalformedRejected(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	// Tile missing background colour: header with foreground+subrect but no background.
	var rect bytes.Buffer
	rect.Write(rectHeader(0, 0, 8, 8, EncodingHextile))
	rect.WriteByte(hexForeground | hexAnySubrect)
	rect.Write(canonPixel(1, 1, 1))
	rect.WriteByte(0)
	conn.send(fbUpdate(rect.Bytes()))
	_, err := c.ReadMessage()
	expectCode(t, err, ErrProtocolError)

	// Subrect out of tile bounds: bg + subrect at x=15,y=15 size 2x2 in a 16x16 tile.
	c2, conn2, _ := mustHandshake(t, Options{Policy: controlPolicy(true, false)})
	rect.Reset()
	rect.Write(rectHeader(0, 0, 16, 16, EncodingHextile))
	rect.WriteByte(hexBackground | hexForeground | hexAnySubrect)
	rect.Write(canonPixel(0, 0, 0))
	rect.Write(canonPixel(255, 255, 255))
	rect.WriteByte(1)
	rect.WriteByte(0xff)
	rect.WriteByte(0x11)
	conn2.send(fbUpdate(rect.Bytes()))
	_, err = c2.ReadMessage()
	expectCode(t, err, ErrInvalidRectangle)
}

// canonicalPixel helper for tests.
func CanonicalPixel(r, g, b byte) []byte { return []byte{b, g, r, 0} }

func TestCopyRectOverlappingRows(t *testing.T) {
	for _, shift := range [][2]int{{0, 1}, {0, -1}, {1, 1}, {-1, -1}} {
		fb, err := NewFrameBuffer(6, 5)
		if err != nil {
			t.Fatal(err)
		}
		for i := range fb.pixels {
			fb.pixels[i] = byte(i)
		}
		want := bytes.Clone(fb.pixels)
		sx, width := 1, 4
		if shift[0] == 0 {
			sx, width = 0, 6
		}
		x, y := sx+shift[0], 1+shift[1]
		for row := 0; row < 3; row++ {
			src, dst := ((1+row)*6+sx)*4, ((y+row)*6+x)*4
			copy(want[dst:dst+width*4], fb.pixels[src:src+width*4])
		}
		if err := fb.CopyRect(x, y, width, 3, sx, 1); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(fb.pixels, want) {
			t.Errorf("shift %v overwrote source rows", shift)
		}
	}
}

func TestRawFullRowsAndIncompleteUpdate(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
	fb := c.FrameBuffer()
	red := bytes.Repeat(canonPixel(255, 0, 0), fb.Width)
	blue := bytes.Repeat(canonPixel(0, 0, 255), fb.Width)
	readUpdate(t, c, conn, fbUpdate(rawRect(0, 1, fb.Width, 2, append(red, blue...))))
	expectPixel(t, fb, fb.Width-1, 1, 255, 0, 0)
	expectPixel(t, fb, 0, 2, 0, 0, 255)
	conn.send(fbUpdate(rawRect(0, 0, fb.Width, 2, blue)))
	ev, err := c.ReadMessage()
	expectCode(t, err, ErrIO)
	if ev != nil {
		t.Fatal("published an incomplete update")
	}
}

func TestUpdateDamageCoversDestinationsAndResetsOnResize(t *testing.T) {
	c, conn, _ := mustHandshake(t, Options{Policy: controlPolicy(true, true)})
	patch := rawRect(6, 8, 1, 1, []byte{0, 0, 255, 0})
	move := copyRectMsg(10, 12, 2, 2, 0, 0)
	ev := readUpdate(t, c, conn, fbUpdate(patch, move))
	if ev.PixelRects != 2 || ev.Damage != image.Rect(6, 8, 12, 14) {
		t.Fatalf("damage must cover both destinations, not the source: %+v", ev)
	}
	resize := rectHeader(0, 0, 48, 64, EncodingDesktopSize)
	ev = readUpdate(t, c, conn, fbUpdate(patch, resize))
	if !ev.Resized || ev.PixelRects != 0 || !ev.Damage.Empty() {
		t.Fatalf("discarded old pixels must not publish a resize buffer: %+v", ev)
	}
}
