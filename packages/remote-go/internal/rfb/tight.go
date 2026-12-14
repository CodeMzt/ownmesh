// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"compress/zlib"
	"errors"
	"io"
)

var errNeedTightInput = errors.New("tight: compressed segment exhausted before expected output")

// feedReader is an incremental input queue consumed byte-by-byte by
// compress/flate. It lets one persistent zlib stream span multiple Tight
// rectangles (Z_SYNC_FLUSH segments) without blocking.
type feedReader struct {
	queue        [][]byte
	cur          []byte
	needInputErr error
}

func (f *feedReader) append(b []byte) {
	if len(b) > 0 {
		f.queue = append(f.queue, b)
	}
}

func (f *feedReader) fill() error {
	for len(f.cur) == 0 {
		if len(f.queue) > 0 {
			f.cur = f.queue[0]
			f.queue = f.queue[1:]
			continue
		}
		if f.needInputErr != nil {
			return f.needInputErr
		}
		return io.EOF
	}
	return nil
}

func (f *feedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := f.fill(); err != nil {
		return 0, err
	}
	n := copy(p, f.cur)
	f.cur = f.cur[n:]
	return n, nil
}

func (f *feedReader) ReadByte() (byte, error) {
	if err := f.fill(); err != nil {
		return 0, err
	}
	b := f.cur[0]
	f.cur = f.cur[1:]
	return b, nil
}

// tightStream is one persistent zlib stream (0..3). Reset discards all state
// and makes the next inflate call parse a fresh zlib header.
type tightStream struct {
	fr          feedReader
	zr          io.ReadCloser
	initialized bool
}

func (s *tightStream) reset() {
	if s.zr != nil {
		_ = s.zr.Close()
	}
	s.fr = feedReader{}
	s.zr = nil
	s.initialized = false
}

func (s *tightStream) inflate(comp []byte, size int) ([]byte, error) {
	s.fr.needInputErr = errNeedTightInput
	defer func() { s.fr.needInputErr = nil }()
	s.fr.append(comp)
	if !s.initialized {
		zr, err := zlib.NewReader(&s.fr)
		if err != nil {
			return nil, fail(ErrProtocolError, "invalid Tight zlib stream")
		}
		s.zr = zr
		s.initialized = true
	}
	out := make([]byte, size)
	if _, err := io.ReadFull(s.zr, out); err != nil {
		return nil, fail(ErrProtocolError, "Tight zlib stream is truncated or corrupt")
	}
	return out, nil
}

type tightState struct {
	streams [TightMaxStreams]tightStream
}

func newTightState() *tightState {
	return &tightState{}
}

func (t *tightState) resetAll() {
	for i := range t.streams {
		t.streams[i].reset()
	}
}

func (t *tightState) close() {
	for i := range t.streams {
		if t.streams[i].zr != nil {
			_ = t.streams[i].zr.Close()
			t.streams[i].zr = nil
		}
	}
}

// tightReadPixelData reads the Tight basic-compression payload for a filter:
// raw bytes when the uncompressed size is < 12, otherwise a compact length
// followed by a zlib segment producing exactly size bytes.
func (c *Client) tightReadPixelData(streamID, size int, bg *updateBudget) ([]byte, error) {
	if size < 0 {
		return nil, fail(ErrInvalidRectangle, "negative Tight data size")
	}
	if size == 0 {
		return nil, nil
	}
	if size < 12 {
		out := make([]byte, size)
		if err := c.readFullB(out, bg); err != nil {
			return nil, err
		}
		return out, nil
	}
	b0, err := c.readByteB(bg)
	if err != nil {
		return nil, err
	}
	length := int(b0 & 0x7f)
	if b0&0x80 != 0 {
		b1, err := c.readByteB(bg)
		if err != nil {
			return nil, err
		}
		length |= int(b1&0x7f) << 7
		if b1&0x80 != 0 {
			b2, err := c.readByteB(bg)
			if err != nil {
				return nil, err
			}
			length |= int(b2) << 14
		}
	}
	if length <= 0 || length > TightMaxCompactLen {
		return nil, fail(ErrProtocolError, "invalid Tight compact length")
	}
	// A valid zlib segment for size bytes is smaller than 2*size+1024; this
	// prevents an attacker from allocating a huge compressed buffer for a tiny
	// rectangle.
	if length > size*2+1024 {
		return nil, fail(ErrFrameTooLarge, "Tight compressed segment exceeds rectangle bound")
	}
	comp := make([]byte, length)
	if err := c.readFullB(comp, bg); err != nil {
		return nil, err
	}
	return c.tight.streams[streamID].inflate(comp, size)
}

// decodeTight decodes one Tight rectangle (encoding 7) using the canonical
// 32bpp/depth-24 pixel conventions: Tight pixel and palette entries are 3-byte
// RGB, fill pixels are 3-byte RGB. Supported filters: 0 copy, 1 palette
// (including 2-colour 1-bit mode), 2 gradient; JPEG/PNG subencodings and
// filters 3/4 (guard-permitted ids without a defined Tight decoding) fail closed.
func (c *Client) decodeTight(x, y, w, h int, bg *updateBudget) error {
	if err := c.fb.checkRect(x, y, w, h); err != nil {
		return err
	}
	if c.tight == nil {
		c.tight = newTightState()
	}
	ctrl, err := c.readByteB(bg)
	if err != nil {
		return err
	}
	// Bits 0..3 reset the corresponding zlib stream (even for fill/jpeg/png).
	for i := 0; i < TightMaxStreams; i++ {
		if ctrl&(1<<uint(i)) != 0 {
			c.tight.streams[i].reset()
		}
	}
	ctl := ctrl >> 4
	if ctl&TightFill != 0 || ctl == TightJPEG || ctl == TightPNG {
		switch ctl {
		case TightFill:
			var pix [3]byte
			if err := c.readFullB(pix[:], bg); err != nil {
				return err
			}
			return c.fb.FillRect(x, y, w, h, pix[0], pix[1], pix[2])
		case TightJPEG, TightPNG:
			return fail(ErrUnsupportedTightSubenc, "Tight JPEG/PNG subencodings are not allowed")
		default:
			return fail(ErrProtocolError, "invalid Tight compression control")
		}
	}
	// Basic compression: ctl bits 0..1 = zlib stream id, bit 2 = explicit filter.
	streamID := int(ctl & 0x03)
	filter := byte(TightFilterCopy)
	if ctl&TightExplicitFilterBit != 0 {
		filter, err = c.readByteB(bg)
		if err != nil {
			return err
		}
	}
	if filter > TightFilterGradient {
		if filter <= TightMaxFilterID {
			return fail(ErrUnsupportedTightFilter, "Tight filter id has no defined decoding")
		}
		return fail(ErrUnsupportedTightFilter, "Tight filter id exceeds the guard allowlist 0..4")
	}
	switch filter {
	case TightFilterCopy:
		rgb, err := c.tightReadPixelData(streamID, w*h*3, bg)
		if err != nil {
			return err
		}
		return c.fb.BlitRGB(x, y, w, h, rgb)
	case TightFilterPalette:
		return c.decodeTightPalette(streamID, x, y, w, h, bg)
	case TightFilterGradient:
		return c.decodeTightGradient(streamID, x, y, w, h, bg)
	}
	return fail(ErrUnsupportedTightFilter, "unsupported Tight filter")
}

func (c *Client) decodeTightPalette(streamID, x, y, w, h int, bg *updateBudget) error {
	nb, err := c.readByteB(bg)
	if err != nil {
		return err
	}
	numColors := int(nb) + 1 // 2..256
	pal := make([]byte, numColors*3)
	if err := c.readFullB(pal, bg); err != nil {
		return err
	}
	var data []byte
	if numColors == 2 {
		rowSize := (w + 7) / 8
		data, err = c.tightReadPixelData(streamID, rowSize*h, bg)
		if err != nil {
			return err
		}
		rgb := make([]byte, w*h*3)
		for yy := 0; yy < h; yy++ {
			for xx := 0; xx < w; xx++ {
				bit := (data[yy*rowSize+xx/8] >> uint(7-xx%8)) & 1
				pi := int(bit) * 3
				di := (yy*w + xx) * 3
				rgb[di], rgb[di+1], rgb[di+2] = pal[pi], pal[pi+1], pal[pi+2]
			}
		}
		return c.fb.BlitRGB(x, y, w, h, rgb)
	}
	data, err = c.tightReadPixelData(streamID, w*h, bg)
	if err != nil {
		return err
	}
	rgb := make([]byte, w*h*3)
	for i := 0; i < w*h; i++ {
		idx := int(data[i])
		if idx >= numColors {
			return fail(ErrProtocolError, "Tight palette index out of range")
		}
		pi := idx * 3
		di := i * 3
		rgb[di], rgb[di+1], rgb[di+2] = pal[pi], pal[pi+1], pal[pi+2]
	}
	return c.fb.BlitRGB(x, y, w, h, rgb)
}

func (c *Client) decodeTightGradient(streamID, x, y, w, h int, bg *updateBudget) error {
	data, err := c.tightReadPixelData(streamID, w*h*3, bg)
	if err != nil {
		return err
	}
	rgb := make([]byte, w*h*3)
	prev := make([]byte, w*3)
	di := 0
	for yy := 0; yy < h; yy++ {
		cur := rgb[yy*w*3 : (yy+1)*w*3]
		var left [3]byte
		var upperleft [3]byte
		for xx := 0; xx < w; xx++ {
			for ch := 0; ch < 3; ch++ {
				var pred int
				if yy == 0 {
					pred = int(left[ch])
				} else {
					upper := int(prev[xx*3+ch])
					pred = int(left[ch]) + upper - int(upperleft[ch])
					if pred < 0 {
						pred = 0
					} else if pred > 255 {
						pred = 255
					}
					upperleft[ch] = byte(upper)
				}
				val := byte(int(data[di]) + pred)
				di++
				left[ch] = val
				cur[xx*3+ch] = val
			}
		}
		copy(prev, cur)
	}
	return c.fb.BlitRGB(x, y, w, h, rgb)
}

// Close releases decoder resources (zlib readers). It does not close the
// underlying transport stream.
func (c *Client) Close() error {
	if c.tight != nil {
		c.tight.close()
	}
	return nil
}
