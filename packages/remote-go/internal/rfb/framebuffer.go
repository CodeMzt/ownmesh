// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

// ValidateDimensions enforces 1..8192 per dimension and at most 9,000,000
// pixels (03 §6.1).
func ValidateDimensions(w, h int) error {
	if w < MinDimension || h < MinDimension || w > MaxDimension || h > MaxDimension {
		return fail(ErrDimensionsOutOfRange, "width and height must be within 1..8192")
	}
	if int64(w)*int64(h) > MaxPixels {
		return fail(ErrDimensionsOutOfRange, "framebuffer pixel count exceeds 9,000,000")
	}
	return nil
}

// FrameBuffer is the RGBA8888 framebuffer owned by the client core. Pixels are
// stored as [R,G,B,A] with A=255 for every decoded pixel.
type FrameBuffer struct {
	Width  int
	Height int
	pixels []byte
}

// NewFrameBuffer allocates an RGBA framebuffer after validating dimensions.
func NewFrameBuffer(w, h int) (*FrameBuffer, error) {
	if err := ValidateDimensions(w, h); err != nil {
		return nil, err
	}
	return &FrameBuffer{Width: w, Height: h, pixels: make([]byte, w*h*4)}, nil
}

// Resize reallocates the framebuffer, clearing it to opaque black. Input stays
// paused until a fresh frame arrives.
func (f *FrameBuffer) Resize(w, h int) error {
	if err := ValidateDimensions(w, h); err != nil {
		return err
	}
	f.Width, f.Height = w, h
	f.pixels = make([]byte, w*h*4)
	for i := 3; i < len(f.pixels); i += 4 {
		f.pixels[i] = 255
	}
	return nil
}

// Pixels returns the internal RGBA buffer (Width*Height*4 bytes). Callers must
// treat it as read-only except through FrameBuffer methods.
func (f *FrameBuffer) Pixels() []byte { return f.pixels }

// Pixel returns the RGBA value at (x, y).
func (f *FrameBuffer) Pixel(x, y int) (r, g, b, a byte) {
	if x < 0 || y < 0 || x >= f.Width || y >= f.Height {
		return 0, 0, 0, 0
	}
	off := (y*f.Width + x) * 4
	return f.pixels[off], f.pixels[off+1], f.pixels[off+2], f.pixels[off+3]
}

func (f *FrameBuffer) checkRect(x, y, w, h int) error {
	if w < 0 || h < 0 || x < 0 || y < 0 || x+w > f.Width || y+h > f.Height {
		return fail(ErrInvalidRectangle, "rectangle is outside the framebuffer")
	}
	return nil
}

// FillRect fills a rectangle with one RGB colour (alpha 255).
func (f *FrameBuffer) FillRect(x, y, w, h int, r, g, b byte) error {
	if err := f.checkRect(x, y, w, h); err != nil {
		return err
	}
	if w == 0 || h == 0 {
		return nil
	}
	start := (y*f.Width + x) * 4
	row := f.pixels[start : start+w*4]
	for i := 0; i < w; i++ {
		row[i*4] = r
		row[i*4+1] = g
		row[i*4+2] = b
		row[i*4+3] = 255
	}
	for yy := y + 1; yy < y+h; yy++ {
		copy(f.pixels[(yy*f.Width+x)*4:], row)
	}
	return nil
}

// BlitRGB decodes 3-byte RGB Tight pixels (R,G,B in order) into RGBA.
func (f *FrameBuffer) BlitRGB(x, y, w, h int, rgb []byte) error {
	if err := f.checkRect(x, y, w, h); err != nil {
		return err
	}
	if len(rgb) < w*h*3 {
		return fail(ErrIO, "short RGB pixel data")
	}
	for yy := 0; yy < h; yy++ {
		dst := ((y+yy)*f.Width + x) * 4
		src := yy * w * 3
		for xx := 0; xx < w; xx++ {
			f.pixels[dst] = rgb[src]
			f.pixels[dst+1] = rgb[src+1]
			f.pixels[dst+2] = rgb[src+2]
			f.pixels[dst+3] = 255
			dst += 4
			src += 3
		}
	}
	return nil
}

// BlitCanonical decodes 4-byte canonical little-endian pixels [B,G,R,X] into
// RGBA (the X byte is ignored; alpha is always 255).
func (f *FrameBuffer) BlitCanonical(x, y, w, h int, raw []byte) error {
	if err := f.checkRect(x, y, w, h); err != nil {
		return err
	}
	if len(raw) < w*h*4 {
		return fail(ErrIO, "short canonical pixel data")
	}
	for yy := 0; yy < h; yy++ {
		dst := ((y+yy)*f.Width + x) * 4
		src := yy * w * 4
		for xx := 0; xx < w; xx++ {
			f.pixels[dst] = raw[src+2]   // R (shift 16)
			f.pixels[dst+1] = raw[src+1] // G (shift 8)
			f.pixels[dst+2] = raw[src]   // B (shift 0)
			f.pixels[dst+3] = 255
			dst += 4
			src += 4
		}
	}
	return nil
}

// CopyRect copies a w×h block from (srcX, srcY) to (x, y), handling overlaps.
func (f *FrameBuffer) CopyRect(x, y, w, h, srcX, srcY int) error {
	if err := f.checkRect(x, y, w, h); err != nil {
		return err
	}
	if err := f.checkRect(srcX, srcY, w, h); err != nil {
		return err
	}
	if w == 0 || h == 0 || (x == srcX && y == srcY) {
		return nil
	}
	// copy handles overlapping bytes within a row. Walk bottom-up when
	// moving down so each source row is read before it can be overwritten.
	stride, size := f.Width*4, w*4
	src, dst := srcY*stride+srcX*4, y*stride+x*4
	if w == f.Width {
		copy(f.pixels[dst:dst+h*size], f.pixels[src:src+h*size])
		return nil
	}
	if y > srcY {
		src += (h - 1) * stride
		dst += (h - 1) * stride
		stride = -stride
	}
	for range h {
		copy(f.pixels[dst:dst+size], f.pixels[src:src+size])
		src += stride
		dst += stride
	}
	return nil
}
