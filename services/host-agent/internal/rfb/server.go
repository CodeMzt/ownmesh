package rfb

import (
	"bufio"
	"encoding/binary"
	"io"
)

// serverLoop parses every server-to-client message, enforcing framebuffer
// bounds and clipboard gating, before relaying to the client.
func (g *guard) serverLoop() error {
	defer g.closeTightStreams()
	// SSH sends each Write as channel data. Combine small fields, stream
	// large payloads, and never wait for another message to flush a reply.
	g.toClient = bufio.NewWriterSize(g.client, 16*1024)
	for {
		if _, v := g.checkAccess(); v != nil {
			return v
		}
		typ, err := g.brS.ReadByte()
		if err != nil {
			return g.ioViolation(err, "server message type")
		}
		switch typ {
		case SrvFramebufferUpdate:
			if v := g.handleFramebufferUpdate(); v != nil {
				return v
			}
		case SrvSetColourMap:
			return viol("unsupported_message", "server SetColourMapEntries is rejected in true-colour mode")
		case SrvBell:
			if err := writeAll(g.toClient, []byte{SrvBell}); err != nil {
				return g.ioViolation(err, "forward bell")
			}
		case SrvServerCutText:
			access, v := g.checkAccess()
			if v != nil {
				return v
			}
			if v := g.handleServerCutText(access); v != nil {
				return v
			}
		case SrvServerFence:
			if v := g.handleServerFence(); v != nil {
				return v
			}
		default:
			return viol("unsupported_message", "unknown or unsupported server message type %d", typ)
		}
		if err := g.toClient.Flush(); err != nil {
			return g.ioViolation(err, "forward server message")
		}
	}
}

func (g *guard) copyServerToClient(n int64) *violation {
	if n == 0 {
		return nil
	}
	if n < 0 {
		return viol("protocol_error", "negative copy length")
	}
	if _, err := io.CopyN(g.toClient, g.brS, n); err != nil {
		return g.ioViolation(err, "relay server payload")
	}
	return nil
}

func (g *guard) forwardServerBytes(b []byte, where string) *violation {
	if err := writeAll(g.toClient, b); err != nil {
		return g.ioViolation(err, where)
	}
	return nil
}

func (g *guard) handleFramebufferUpdate() *violation {
	// Snapshot once per frame so a concurrent client SetPixelFormat cannot
	// change the interpretation of later rectangles in the same update.
	pf, fbW, fbH := g.snapshotServerState()
	bpp := pf.bytesPerPixel()
	hdr, v := g.readServer(3, "framebuffer update header")
	if v != nil {
		return v
	}
	if hdr[0] != 0 {
		return viol("protocol_error", "FramebufferUpdate padding must be zero")
	}
	numRects := int(binary.BigEndian.Uint16(hdr[1:3]))
	if numRects > MaxRectsPerUpdate {
		return viol("protocol_error", "FramebufferUpdate declares %d rectangles (max %d)", numRects, MaxRectsPerUpdate)
	}
	out := []byte{SrvFramebufferUpdate, 0, hdr[1], hdr[2]}
	if v := g.forwardServerBytes(out, "forward framebuffer update header"); v != nil {
		return v
	}
	var updateBytes int64
	for i := 0; i < numRects; i++ {
		// Release what is ready before waiting on a slow backend. The
		// format snapshot above applies even if the client switches meanwhile.
		if g.brS.Buffered() < 12 {
			if err := g.toClient.Flush(); err != nil {
				return g.ioViolation(err, "forward partial framebuffer update")
			}
		}
		rect, v := g.readServer(12, "rectangle header")
		if v != nil {
			return v
		}
		x := int(binary.BigEndian.Uint16(rect[0:2]))
		y := int(binary.BigEndian.Uint16(rect[2:4]))
		w := int(binary.BigEndian.Uint16(rect[4:6]))
		h := int(binary.BigEndian.Uint16(rect[6:8]))
		enc := int32(binary.BigEndian.Uint32(rect[8:12]))
		checkRect := func() *violation {
			if w < 1 || h < 1 {
				return viol("protocol_error", "rectangle with zero dimension")
			}
			if x+w > fbW || y+h > fbH {
				return viol("protocol_error", "rectangle %dx%d at %d,%d outside framebuffer %dx%d", w, h, x, y, fbW, fbH)
			}
			return nil
		}
		addBytes := func(n int64) *violation {
			updateBytes += n
			if updateBytes > MaxUpdateBytes {
				return viol("update_too_large", "FramebufferUpdate exceeds %d bytes", MaxUpdateBytes)
			}
			return nil
		}
		switch enc {
		case EncRaw:
			if v := checkRect(); v != nil {
				return v
			}
			if bpp == 0 {
				return viol("unsupported_pixel_format", "unknown server pixel format")
			}
			size := int64(w) * int64(h) * int64(bpp)
			if v := addBytes(size); v != nil {
				return v
			}
			if v := g.forwardServerBytes(rect, "forward raw rect header"); v != nil {
				return v
			}
			if v := g.copyServerToClient(size); v != nil {
				return v
			}
		case EncCopyRect:
			if v := checkRect(); v != nil {
				return v
			}
			src, v := g.readServer(4, "copyrect source")
			if v != nil {
				return v
			}
			sx := int(binary.BigEndian.Uint16(src[0:2]))
			sy := int(binary.BigEndian.Uint16(src[2:4]))
			if sx+w > fbW || sy+h > fbH {
				return viol("protocol_error", "CopyRect source %dx%d at %d,%d outside framebuffer %dx%d", w, h, sx, sy, fbW, fbH)
			}
			if v := addBytes(4); v != nil {
				return v
			}
			buf := append(append([]byte{}, rect...), src...)
			if v := g.forwardServerBytes(buf, "forward copyrect"); v != nil {
				return v
			}
		case EncHextile:
			if v := checkRect(); v != nil {
				return v
			}
			if bpp == 0 {
				return viol("unsupported_pixel_format", "unknown server pixel format")
			}
			if v := addBytes(int64(w) * int64(h) * int64(bpp)); v != nil {
				return v
			}
			if v := g.forwardServerBytes(rect, "forward hextile rect header"); v != nil {
				return v
			}
			if v := g.parseHextile(w, h, bpp); v != nil {
				return v
			}
		case EncTight:
			if v := checkRect(); v != nil {
				return v
			}
			if v := g.forwardServerBytes(rect, "forward tight rect header"); v != nil {
				return v
			}
			consumed, v := g.parseTight(w, h, pf)
			if v != nil {
				return v
			}
			if v := addBytes(consumed); v != nil {
				return v
			}
		case EncDesktopSize:
			if w < 1 || h < 1 || w > MaxFBWidth || h > MaxFBHeight || int64(w)*int64(h) > MaxFBPixels {
				return viol("protocol_error", "DesktopSize dimensions %dx%d are invalid", w, h)
			}
			g.setFramebufferSize(w, h)
			fbW, fbH = w, h
			if v := g.forwardServerBytes(rect, "forward desktop size"); v != nil {
				return v
			}
		case EncExtendedDesktop:
			if w < 1 || h < 1 || w > MaxFBWidth || h > MaxFBHeight || int64(w)*int64(h) > MaxFBPixels {
				return viol("protocol_error", "ExtendedDesktopSize dimensions %dx%d are invalid", w, h)
			}
			layout, v := g.readServer(4, "extended desktop layout header")
			if v != nil {
				return v
			}
			if layout[1] != 0 || layout[2] != 0 || layout[3] != 0 {
				return viol("protocol_error", "ExtendedDesktopSize padding must be zero")
			}
			screens := int(layout[0])
			if screens < 1 || screens > MaxScreens {
				return viol("protocol_error", "ExtendedDesktopSize screen count %d is invalid", screens)
			}
			screenData, v := g.readServer(screens*16, "extended desktop screens")
			if v != nil {
				return v
			}
			buf := make([]byte, 0, len(rect)+len(layout)+len(screenData))
			buf = append(buf, rect...)
			buf = append(buf, layout...)
			buf = append(buf, screenData...)
			g.setFramebufferSize(w, h)
			fbW, fbH = w, h
			if v := g.forwardServerBytes(buf, "forward extended desktop size"); v != nil {
				return v
			}
		case EncFence:
			body, v := g.readServer(6, "fence pseudo-rect payload")
			if v != nil {
				return v
			}
			length := int(body[5])
			if length > MaxFencePayload {
				return viol("protocol_error", "fence payload length %d exceeds %d", length, MaxFencePayload)
			}
			data, v := g.readServer(length, "fence pseudo-rect data")
			if v != nil {
				return v
			}
			buf := make([]byte, 0, len(rect)+len(body)+len(data))
			buf = append(buf, rect...)
			buf = append(buf, body...)
			buf = append(buf, data...)
			if v := g.forwardServerBytes(buf, "forward fence pseudo-rect"); v != nil {
				return v
			}
		default:
			return viol("unsupported_encoding", "server rectangle encoding %d is not allowlisted", enc)
		}
	}
	return nil
}

func (g *guard) handleServerCutText(access Access) *violation {
	body, v := g.readServer(7, "server cut text header")
	if v != nil {
		return v
	}
	if body[0] != 0 || body[1] != 0 || body[2] != 0 {
		return viol("protocol_error", "ServerCutText padding must be zero")
	}
	rawLen := int32(binary.BigEndian.Uint32(body[3:7]))
	extended := rawLen < 0
	var payloadLen int64
	if extended {
		payloadLen = -int64(rawLen)
	} else {
		payloadLen = int64(rawLen)
	}
	if extended && payloadLen < 4 {
		return viol("protocol_error", "extended ServerCutText length %d is below the 4-byte flags header", rawLen)
	}
	if payloadLen > int64(g.maxClipboard) {
		return viol("clipboard_too_large", "ServerCutText payload %d exceeds %d bytes", payloadLen, g.maxClipboard)
	}
	if access.Remote != "control" || !access.Clipboard {
		return viol("policy_violation", "ServerCutText blocked: requires remote=control && clipboard=true (remote=%s clipboard=%t)", access.Remote, access.Clipboard)
	}
	data, v := g.readServer(int(payloadLen), "server cut text payload")
	if v != nil {
		return v
	}
	if !extended {
		if v := validateClipboardText(data); v != nil {
			return v
		}
	}
	full := make([]byte, 0, 8+len(data))
	full = append(full, SrvServerCutText)
	full = append(full, body...)
	full = append(full, data...)
	if current, denied := g.checkAccess(); denied != nil {
		return denied
	} else if current.Remote != "control" || !current.Clipboard {
		return viol("policy_violation", "clipboard grant changed during transfer")
	}
	if v := g.forwardServerBytes(full, "forward server cut text"); v != nil {
		return v
	}
	return nil
}

func (g *guard) handleServerFence() *violation {
	body, v := g.readServer(8, "server fence header")
	if v != nil {
		return v
	}
	length := int(body[7])
	if length > MaxFencePayload {
		return viol("protocol_error", "ServerFence payload length %d exceeds %d", length, MaxFencePayload)
	}
	data, v := g.readServer(length, "server fence payload")
	if v != nil {
		return v
	}
	full := make([]byte, 0, 9+len(data))
	full = append(full, SrvServerFence)
	full = append(full, body...)
	full = append(full, data...)
	if v := g.forwardServerBytes(full, "forward server fence"); v != nil {
		return v
	}
	return nil
}
