package rfb

// parseHextile parses one Hextile rectangle (encoding 5), forwarding bytes to
// the client as they are validated. Tiles are 16x16 pixels except at edges.
func (g *guard) parseHextile(w, h, bpp int) *violation {
	tilesX := (w + 15) / 16
	tilesY := (h + 15) / 16
	for ty := 0; ty < tilesY; ty++ {
		th := 16
		if ty*16+th > h {
			th = h - ty*16
		}
		for tx := 0; tx < tilesX; tx++ {
			tw := 16
			if tx*16+tw > w {
				tw = w - tx*16
			}
			sub, v := g.readServer(1, "hextile subencoding")
			if v != nil {
				return v
			}
			if v := g.forwardServerBytes(sub, "forward hextile subencoding"); v != nil {
				return v
			}
			b := sub[0]
			if b&0xE0 != 0 {
				return viol("protocol_error", "hextile subencoding 0x%02x has reserved bits set", b)
			}
			if b&0x01 != 0 {
				// Raw tile: tw*th pixels.
				if v := g.copyServerToClient(int64(tw) * int64(th) * int64(bpp)); v != nil {
					return v
				}
				continue
			}
			bgSpecified := b&0x02 != 0
			fgSpecified := b&0x04 != 0
			anySubrects := b&0x08 != 0
			subrectsColoured := b&0x10 != 0
			if bgSpecified {
				if v := g.copyServerToClient(int64(bpp)); v != nil {
					return v
				}
			}
			if fgSpecified {
				if v := g.copyServerToClient(int64(bpp)); v != nil {
					return v
				}
			}
			if anySubrects {
				cnt, v := g.readServer(1, "hextile subrect count")
				if v != nil {
					return v
				}
				if v := g.forwardServerBytes(cnt, "forward hextile subrect count"); v != nil {
					return v
				}
				n := int(cnt[0])
				for i := 0; i < n; i++ {
					if subrectsColoured {
						if v := g.copyServerToClient(int64(bpp)); v != nil {
							return v
						}
					}
					// xy position + wh size bytes.
					if v := g.copyServerToClient(2); v != nil {
						return v
					}
				}
			}
		}
	}
	return nil
}
