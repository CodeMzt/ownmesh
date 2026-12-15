package rfb

import (
	"bytes"
	"compress/zlib"
	"io"
)

// inflateExact inflates zlib data and requires the output to be exactly
// expected bytes (bounded, no zip bombs).
func inflateExact(compressed []byte, expected int64) ([]byte, bool) {
	if expected < 0 || expected > MaxUpdateBytes {
		return nil, false
	}
	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, false
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, expected+1))
	if err != nil || int64(len(out)) != expected {
		return nil, false
	}
	return out, true
}

func (g *guard) readTightCompactLength() (int, int64, *violation) {
	first, v := g.readServer(1, "tight compact length")
	if v != nil {
		return 0, 0, v
	}
	if v := g.forwardServerBytes(first, "forward tight compact length"); v != nil {
		return 0, 0, v
	}
	b := first[0]
	var n int
	var consumed int64 = 1
	switch {
	case b&0x80 == 0:
		n = int(b)
	case b&0xC0 == 0x80:
		more, v := g.readServer(1, "tight compact length")
		if v != nil {
			return 0, 0, v
		}
		if v := g.forwardServerBytes(more, "forward tight compact length"); v != nil {
			return 0, 0, v
		}
		n = (int(b&0x3F) << 8) | int(more[0])
		consumed = 2
	default:
		more, v := g.readServer(2, "tight compact length")
		if v != nil {
			return 0, 0, v
		}
		if v := g.forwardServerBytes(more, "forward tight compact length"); v != nil {
			return 0, 0, v
		}
		n = (int(b&0x3F) << 16) | (int(more[0]) << 8) | int(more[1])
		consumed = 3
	}
	if n > MaxTightCompressed || n > MaxUpdateBytes {
		return 0, consumed, viol("update_too_large", "Tight compressed length %d exceeds limit", n)
	}
	return n, consumed, nil
}

// parseTight parses one Tight rectangle (encoding 7) with filters 0 (copy),
// 1 (palette) and 2 (gradient). Each rectangle's zlib data is inflated
// independently and must produce exactly the expected number of bytes; any
// failure closes the relay (fail closed). It returns the number of wire bytes
// consumed for update-budget accounting.
func (g *guard) parseTight(w, h int, pf pixelFormat) (int64, *violation) {
	bpp := pf.bytesPerPixel()
	if bpp == 0 {
		return 0, viol("unsupported_pixel_format", "unknown server pixel format")
	}
	cc, v := g.readServer(1, "tight compression control")
	if v != nil {
		return 0, v
	}
	if v := g.forwardServerBytes(cc, "forward tight compression control"); v != nil {
		return 0, v
	}
	consumed := int64(1)
	filter := cc[0] & 0x0F
	switch filter {
	case 0: // copy filter
		compLen, n, v := g.readTightCompactLength()
		consumed += n
		if v != nil {
			return consumed, v
		}
		comp, v := g.readServer(compLen, "tight compressed data")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(comp, "forward tight compressed data"); v != nil {
			return consumed, v
		}
		consumed += int64(compLen)
		expected := int64(w) * int64(h) * int64(bpp)
		if _, ok := inflateExact(comp, expected); !ok {
			return consumed, viol("protocol_error", "Tight copy-filter zlib stream did not inflate to %d bytes", expected)
		}
	case 1: // palette filter
		pb, v := g.readServer(1, "tight palette size")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(pb, "forward tight palette size"); v != nil {
			return consumed, v
		}
		consumed++
		count := int(pb[0])
		if count == 0 {
			count = 256
		}
		pal, v := g.readServer(count*3, "tight palette")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(pal, "forward tight palette"); v != nil {
			return consumed, v
		}
		consumed += int64(len(pal))
		compLen, n, v := g.readTightCompactLength()
		consumed += n
		if v != nil {
			return consumed, v
		}
		comp, v := g.readServer(compLen, "tight compressed indices")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(comp, "forward tight compressed indices"); v != nil {
			return consumed, v
		}
		consumed += int64(compLen)
		expected := int64(w) * int64(h)
		idx, ok := inflateExact(comp, expected)
		if !ok {
			return consumed, viol("protocol_error", "Tight palette-filter zlib stream did not inflate to %d bytes", expected)
		}
		for _, b := range idx {
			if int(b) >= count {
				return consumed, viol("protocol_error", "Tight palette index %d out of range (%d colours)", b, count)
			}
		}
	case 2: // gradient filter (3 bytes per pixel in the filtered stream)
		compLen, n, v := g.readTightCompactLength()
		consumed += n
		if v != nil {
			return consumed, v
		}
		comp, v := g.readServer(compLen, "tight compressed gradient data")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(comp, "forward tight compressed gradient data"); v != nil {
			return consumed, v
		}
		consumed += int64(compLen)
		expected := int64(w) * int64(h) * 3
		if _, ok := inflateExact(comp, expected); !ok {
			return consumed, viol("protocol_error", "Tight gradient-filter zlib stream did not inflate to %d bytes", expected)
		}
	default:
		return consumed, viol("unsupported_encoding", "Tight filter type %d is not allowed", filter)
	}
	return consumed, nil
}
