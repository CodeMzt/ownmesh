package rfb

import "errors"

// Tight compression-control high-nibble values.
const (
	tightFillCompression = 0x08
	tightJPEGCompression = 0x09
	tightPNGCompression  = 0x0A
)

func tightTPixelBytes(pf pixelFormat) int {
	switch pf.BPP {
	case 8:
		return 1
	case 16:
		return 2
	case 24, 32:
		// Tight true-colour TPIXEL is 3 bytes even for the canonical 32-bpp
		// pixel format (the fourth wire byte is not part of TPIXEL).
		return 3
	default:
		return 0
	}
}

func (g *guard) resetTightStream(id int) {
	if id < 0 || id >= len(g.tightStreams) {
		return
	}
	if stream := g.tightStreams[id]; stream != nil {
		stream.close()
		g.tightStreams[id] = nil
	}
}

func (g *guard) tightStream(id int) *tightZlibStream {
	if g.tightStreams[id] == nil {
		g.tightStreams[id] = newTightZlibStream()
	}
	return g.tightStreams[id]
}

func (g *guard) closeTightStreams() {
	for i := range g.tightStreams {
		if g.tightStreams[i] != nil {
			g.tightStreams[i].close()
			g.tightStreams[i] = nil
		}
	}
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
	n := int(b & 0x7F)
	var consumed int64 = 1
	if b&0x80 != 0 {
		second, v := g.readServer(1, "tight compact length")
		if v != nil {
			return 0, 0, v
		}
		if v := g.forwardServerBytes(second, "forward tight compact length"); v != nil {
			return 0, 0, v
		}
		consumed++
		n |= int(second[0]&0x7F) << 7
		if second[0]&0x80 != 0 {
			third, v := g.readServer(1, "tight compact length")
			if v != nil {
				return 0, 0, v
			}
			if v := g.forwardServerBytes(third, "forward tight compact length"); v != nil {
				return 0, 0, v
			}
			consumed++
			n |= int(third[0]) << 14
		}
	}
	if n > MaxTightCompressed || n > MaxUpdateBytes {
		return 0, consumed, viol("update_too_large", "Tight compressed length %d exceeds limit", n)
	}
	return n, consumed, nil
}

func tightDecodeViolation(kind string, err error) *violation {
	switch {
	case errors.Is(err, errTightTooShort):
		return viol("protocol_error", "Tight %s-filter zlib stream did not inflate to the expected size", kind)
	case errors.Is(err, errTightTooLarge):
		return viol("protocol_error", "Tight %s-filter zlib stream inflated beyond the expected size", kind)
	case errors.Is(err, errTightStreamEnded):
		return viol("protocol_error", "Tight %s-filter data followed a completed zlib stream without a reset flag", kind)
	case errors.Is(err, errTightOutputPending):
		return viol("protocol_error", "Tight %s-filter zlib stream left unconsumed output", kind)
	case errors.Is(err, errTightStreamClosed):
		return viol("protocol_error", "Tight %s-filter zlib stream is closed", kind)
	default:
		return viol("protocol_error", "Tight %s-filter zlib stream is invalid", kind)
	}
}

func validateTightPalette(data []byte, numColors, width, height int) *violation {
	if numColors <= 2 {
		if numColors == 1 {
			rowBytes := (width + 7) / 8
			for y := 0; y < height; y++ {
				row := data[y*rowBytes : (y+1)*rowBytes]
				for x := 0; x < width; x++ {
					if row[x/8]&(0x80>>uint(x%8)) != 0 {
						return viol("protocol_error", "Tight palette index 1 is out of range for 1 colour")
					}
				}
			}
		}
		return nil
	}
	for _, b := range data {
		if int(b) >= numColors {
			return viol("protocol_error", "Tight palette index %d out of range (%d colours)", b, numColors)
		}
	}
	return nil
}

func (g *guard) parseTightPixels(consumed int64, streamID int, kind string, expected int64, validate func([]byte) *violation) (int64, *violation) {
	if expected < 12 {
		data, v := g.readServer(int(expected), "tight "+kind+" uncompressed data")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(data, "forward tight "+kind+" uncompressed data"); v != nil {
			return consumed, v
		}
		consumed += expected
		if validate != nil {
			if v := validate(data); v != nil {
				return consumed, v
			}
		}
		return consumed, nil
	}
	compLen, n, v := g.readTightCompactLength()
	consumed += n
	if v != nil {
		return consumed, v
	}
	comp, v := g.readServer(compLen, "tight "+kind+" compressed data")
	if v != nil {
		return consumed, v
	}
	if v := g.forwardServerBytes(comp, "forward tight "+kind+" compressed data"); v != nil {
		return consumed, v
	}
	consumed += int64(compLen)
	data, err := g.tightStream(streamID).decodeChunk(comp, int(expected), validate != nil)
	if err != nil {
		return consumed, tightDecodeViolation(kind, err)
	}
	if validate != nil {
		if v := validate(data); v != nil {
			return consumed, v
		}
	}
	return consumed, nil
}

// parseTight validates and forwards one Tight rectangle (encoding 7).
//
// Control byte layout (RFB Tight):
//   - bits 7..4: subencoding / compression filter (0..2 basic filters carry
//     stream id in bits 1..0 and explicit-filter bit in bit 2; 8 is Fill,
//     9 JPEG and 10 PNG)
//   - bits 3..0: zlib stream reset flags for streams 0..3
//
// Each zlib stream is persistent across rectangles and FramebufferUpdate
// messages until a reset flag discards it. JPEG/PNG subencodings remain
// rejected; Fill is forwarded as its exact 3-byte TPIXEL with no compact
// length or zlib data.
func (g *guard) parseTight(w, h int, pf pixelFormat) (int64, *violation) {
	if pf.bytesPerPixel() == 0 {
		return 0, viol("unsupported_pixel_format", "unknown server pixel format")
	}
	tpixel := tightTPixelBytes(pf)
	if tpixel == 0 {
		return 0, viol("unsupported_pixel_format", "Tight requires a valid true-colour pixel format")
	}
	cc, v := g.readServer(1, "tight compression control")
	if v != nil {
		return 0, v
	}
	if v := g.forwardServerBytes(cc, "forward tight compression control"); v != nil {
		return 0, v
	}
	consumed := int64(1)
	control := cc[0] >> 4
	resetFlags := cc[0] & 0x0F
	for i := 0; i < 4; i++ {
		if resetFlags&(1<<uint(i)) != 0 {
			g.resetTightStream(i)
		}
	}

	switch control {
	case tightFillCompression:
		pixel, v := g.readServer(3, "tight fill TPIXEL")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(pixel, "forward tight fill TPIXEL"); v != nil {
			return consumed, v
		}
		return consumed + 3, nil
	case tightJPEGCompression, tightPNGCompression:
		return consumed, viol("unsupported_encoding", "Tight JPEG/PNG subencoding %d is not allowed", control)
	}
	if control&0x08 != 0 {
		return consumed, viol("unsupported_encoding", "Tight compression control %d is not allowed", control)
	}
	streamID := int(control & 0x03)
	filter := 0
	if control&0x04 != 0 {
		fb, v := g.readServer(1, "tight filter")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(fb, "forward tight filter"); v != nil {
			return consumed, v
		}
		consumed++
		filter = int(fb[0])
	}
	switch filter {
	case 0: // CopyFilter
		expected := int64(w) * int64(h) * int64(tpixel)
		if expected <= 0 || expected > MaxUpdateBytes {
			return consumed, viol("protocol_error", "Tight copy-filter size %d is invalid", expected)
		}
		return g.parseTightPixels(consumed, streamID, "copy", expected, nil)
	case 1: // PaletteFilter
		pb, v := g.readServer(1, "tight palette size")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(pb, "forward tight palette size"); v != nil {
			return consumed, v
		}
		consumed++
		numColors := int(pb[0]) + 1
		paletteBytes := numColors * 3
		palette, v := g.readServer(paletteBytes, "tight palette")
		if v != nil {
			return consumed, v
		}
		if v := g.forwardServerBytes(palette, "forward tight palette"); v != nil {
			return consumed, v
		}
		consumed += int64(paletteBytes)
		rowSize := w
		if numColors <= 2 {
			rowSize = (w + 7) / 8
		}
		expected := int64(rowSize) * int64(h)
		if expected <= 0 || expected > MaxUpdateBytes {
			return consumed, viol("protocol_error", "Tight palette-filter size %d is invalid", expected)
		}
		return g.parseTightPixels(consumed, streamID, "palette", expected, func(data []byte) *violation {
			return validateTightPalette(data, numColors, w, h)
		})
	case 2: // GradientFilter
		expected := int64(w) * int64(h) * int64(tpixel)
		if expected <= 0 || expected > MaxUpdateBytes {
			return consumed, viol("protocol_error", "Tight gradient-filter size %d is invalid", expected)
		}
		return g.parseTightPixels(consumed, streamID, "gradient", expected, nil)
	default:
		return consumed, viol("unsupported_encoding", "Tight filter type %d is not allowed", filter)
	}
}
