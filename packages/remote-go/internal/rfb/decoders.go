// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

// readRawPixels reads a validated rectangle into the decoder's private
// framebuffer. Only a complete update is published to the separate FrameStore.
func (c *Client) readRawPixels(x, y, w, h int, bg *updateBudget) error {
	stride := c.fb.Width * 4
	start := y*stride + x*4
	size := w * 4
	if w == c.fb.Width {
		size *= h
		h = 1
	}
	for range h {
		row := c.fb.pixels[start : start+size]
		if err := c.readFullB(row, bg); err != nil {
			return err
		}
		// Canonical little-endian [B,G,R,X] to opaque RGBA.
		for i := 0; i < len(row); i += 4 {
			row[i], row[i+2], row[i+3] = row[i+2], row[i], 255
		}
		start += stride
	}
	return nil
}

// readCanonicalPixelRGB reads one 4-byte canonical little-endian pixel
// [B,G,R,unused] and returns RGB.
func (c *Client) readCanonicalPixelRGB(bg *updateBudget) (r, g, b byte, err error) {
	var p [4]byte
	if err := c.readFullB(p[:], bg); err != nil {
		return 0, 0, 0, err
	}
	return p[2], p[1], p[0], nil
}

const (
	hexRaw        = 1 << 0
	hexBackground = 1 << 1
	hexForeground = 1 << 2
	hexAnySubrect = 1 << 3
	hexColoured   = 1 << 4
)

// decodeHextile decodes one Hextile rectangle (encoding 5) into the canonical
// RGBA framebuffer. Tiles are 16x16 clipped at rectangle edges; raw tiles and
// subrect colours are 4-byte canonical pixels [B,G,R,X].
func (c *Client) decodeHextile(x, y, w, h int, bg *updateBudget) error {
	if err := c.fb.checkRect(x, y, w, h); err != nil {
		return err
	}
	var tile [16 * 16 * 4]byte
	// Colours persist in tile order within one rectangle, including row wraps.
	var bgR, bgG, bgB, fgR, fgG, fgB byte
	hasBG, hasFG := false, false
	for ty := y; ty < y+h; ty += 16 {
		th := 16
		if ty+th > y+h {
			th = y + h - ty
		}
		for tx := x; tx < x+w; tx += 16 {
			tw := 16
			if tx+tw > x+w {
				tw = x + w - tx
			}
			hdr, err := c.readByteB(bg)
			if err != nil {
				return err
			}
			if hdr&hexRaw != 0 {
				hasBG, hasFG = false, false
				n := tw * th * 4
				raw := tile[:n]
				if err := c.readFullB(raw, bg); err != nil {
					return err
				}
				if err := c.fb.BlitCanonical(tx, ty, tw, th, raw); err != nil {
					return err
				}
				continue
			}
			if hdr&hexBackground != 0 {
				bgR, bgG, bgB, err = c.readCanonicalPixelRGB(bg)
				if err != nil {
					return err
				}
				hasBG = true
			}
			if hdr&hexForeground != 0 {
				fgR, fgG, fgB, err = c.readCanonicalPixelRGB(bg)
				if err != nil {
					return err
				}
				hasFG = true
			}
			if !hasBG {
				return fail(ErrProtocolError, "Hextile tile missing background colour")
			}
			if err := c.fb.FillRect(tx, ty, tw, th, bgR, bgG, bgB); err != nil {
				return err
			}
			if hdr&hexColoured != 0 {
				hasFG = false
			}
			if hdr&hexAnySubrect == 0 {
				continue
			}
			nSub, err := c.readByteB(bg)
			if err != nil {
				return err
			}
			for i := 0; i < int(nSub); i++ {
				r, g, b := fgR, fgG, fgB
				if hdr&hexColoured != 0 {
					r, g, b, err = c.readCanonicalPixelRGB(bg)
					if err != nil {
						return err
					}
				} else if !hasFG {
					return fail(ErrProtocolError, "Hextile non-coloured subrect missing foreground colour")
				}
				xyb, err := c.readByteB(bg)
				if err != nil {
					return err
				}
				whb, err := c.readByteB(bg)
				if err != nil {
					return err
				}
				sx := int(xyb >> 4)
				sy := int(xyb & 0x0f)
				sw := int(whb>>4) + 1
				sh := int(whb&0x0f) + 1
				if sx+sw > tw || sy+sh > th {
					return fail(ErrInvalidRectangle, "Hextile subrect exceeds tile bounds")
				}
				if err := c.fb.FillRect(tx+sx, ty+sy, sw, sh, r, g, b); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
