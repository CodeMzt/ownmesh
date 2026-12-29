package rfb

// parseHextile walks complete tiles in the existing 64 KiB server reader.
// One tile needs at most 1540 bytes (flags, two colours, count, 255 subrects).
// Only borrow the current tile. The server writer groups them for SSH.
func (g *guard) parseHextile(w, h, bpp int) *violation {
	for y := 0; y < h; y += 16 {
		for x := 0; x < w; x += 16 {
			head, err := g.brS.Peek(1)
			if err != nil {
				return g.ioViolation(err, "hextile subencoding")
			}
			flags := head[0]
			if flags&0xe0 != 0 {
				return viol("protocol_error", "hextile subencoding 0x%02x has reserved bits set", flags)
			}
			pending := 1
			if flags&1 != 0 {
				pending += min(16, w-x) * min(16, h-y) * bpp
			} else {
				if flags&2 != 0 { // background
					pending += bpp
				}
				if flags&4 != 0 { // foreground
					pending += bpp
				}
				if flags&8 != 0 {
					header, err := g.brS.Peek(pending + 1)
					if err != nil {
						return g.ioViolation(err, "hextile subrect count")
					}
					size := 2 // position and dimensions
					if flags&16 != 0 {
						size += bpp
					}
					pending += 1 + int(header[pending])*size
				}
			}

			tile, err := g.brS.Peek(pending)
			if err != nil {
				return g.ioViolation(err, "hextile payload")
			}
			if v := g.forwardServerBytes(tile, "forward hextile"); v != nil {
				return v
			}
			// Peek succeeded, so Discard cannot block or fail.
			g.brS.Discard(pending)
		}
	}
	return nil
}
