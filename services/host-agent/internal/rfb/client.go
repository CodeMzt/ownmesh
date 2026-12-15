package rfb

import (
	"encoding/binary"
	"io"
	"unicode/utf8"
)

func isAllowedClientEncoding(enc int32, access Access) bool {
	switch enc {
	case EncRaw, EncCopyRect, EncHextile, EncTight, EncDesktopSize, EncExtendedDesktop, EncFence:
		return true
	case EncExtendedClipboard:
		return access.Remote == "control" && access.Clipboard
	default:
		return false
	}
}

// clientLoop parses every post-authentication client message before relaying
// it to the local VNC server. Any violation closes the relay.
func (g *guard) clientLoop() error {
	for {
		typ, err := g.brC.ReadByte()
		if err != nil {
			return g.ioViolation(err, "client message type")
		}
		// An idle client can outlive a grant. Never cache access across a
		// blocking read, including fragmented input and clipboard frames.
		if _, v := g.checkAccess(); v != nil {
			return v
		}
		switch typ {
		case MsgSetPixelFormat:
			msg, vv := g.readClient(SetPixelFormatTotal-1, "set pixel format")
			if vv != nil {
				return vv
			}
			full := append([]byte{typ}, msg...)
			if !validateCanonicalSetPixelFormat(full) {
				return viol("unsupported_pixel_format", "SetPixelFormat must be the exact canonical 20-byte format (32bpp/depth24/LE/true-colour/max255/shifts16,8,0/zero padding)")
			}
			// Publish the new format before forwarding: the backend may answer
			// immediately with a frame in the new format. The frame parser takes
			// one synchronized snapshot per FramebufferUpdate and never holds
			// stateMu across blocking I/O.
			g.setServerPixelFormat(parsePixelFormat(full[4:20]))
			if v := g.sendBackend(full, "forward set pixel format"); v != nil {
				return v
			}

		case MsgSetColourMapEntries:
			return viol("unsupported_message", "SetColourMapEntries is not allowed in true-colour mode")

		case MsgSetEncodings:
			hdr, vv := g.readClient(3, "set encodings header")
			if vv != nil {
				return vv
			}
			if hdr[0] != 0 {
				return viol("protocol_error", "SetEncodings padding must be zero")
			}
			count := int(binary.BigEndian.Uint16(hdr[1:3]))
			if count > MaxEncodings {
				return viol("protocol_error", "SetEncodings offers %d encodings (max %d)", count, MaxEncodings)
			}
			body, vv := g.readClient(count*4, "set encodings body")
			if vv != nil {
				return vv
			}
			access, denied := g.checkAccess()
			if denied != nil {
				return denied
			}
			for i := 0; i < count; i++ {
				enc := int32(binary.BigEndian.Uint32(body[i*4 : i*4+4]))
				if enc == EncContinuousUpdates {
					return viol("unsupported_encoding", "Continuous Updates (%d) is forbidden", EncContinuousUpdates)
				}
				if !isAllowedClientEncoding(enc, access) {
					return viol("unsupported_encoding", "encoding %d is not allowlisted (clipboard=%t remote=%s)", enc, access.Clipboard, access.Remote)
				}
			}
			full := make([]byte, 0, 4+len(body))
			full = append(full, typ)
			full = append(full, hdr...)
			full = append(full, body...)
			if v := g.sendBackend(full, "forward set encodings"); v != nil {
				return v
			}

		case MsgFramebufferUpdateReq:
			body, vv := g.readClient(9, "framebuffer update request")
			if vv != nil {
				return vv
			}
			incremental := body[0]
			if incremental > 1 {
				return viol("protocol_error", "FramebufferUpdateRequest incremental flag must be 0 or 1")
			}
			x := int(binary.BigEndian.Uint16(body[1:3]))
			y := int(binary.BigEndian.Uint16(body[3:5]))
			w := int(binary.BigEndian.Uint16(body[5:7]))
			h := int(binary.BigEndian.Uint16(body[7:9]))
			fbW, fbH := g.framebufferSize()
			if w == 0 || h == 0 || x+w > fbW || y+h > fbH {
				return viol("protocol_error", "FramebufferUpdateRequest rectangle %dx%d at %d,%d outside framebuffer %dx%d", w, h, x, y, fbW, fbH)
			}
			full := append([]byte{typ}, body...)
			if v := g.sendBackend(full, "forward framebuffer update request"); v != nil {
				return v
			}

		case MsgKeyEvent:
			body, vv := g.readClient(7, "key event")
			if vv != nil {
				return vv
			}
			access, denied := g.checkAccess()
			if denied != nil {
				return denied
			}
			if access.Remote != "control" {
				return viol("policy_violation", "KeyEvent rejected: remote=view grant is view-only")
			}
			if body[0] > 1 {
				return viol("protocol_error", "KeyEvent down flag must be 0 or 1")
			}
			full := append([]byte{typ}, body...)
			if v := g.sendBackend(full, "forward key event"); v != nil {
				return v
			}

		case MsgPointerEvent:
			body, vv := g.readClient(5, "pointer event")
			if vv != nil {
				return vv
			}
			access, denied := g.checkAccess()
			if denied != nil {
				return denied
			}
			if access.Remote != "control" {
				return viol("policy_violation", "PointerEvent rejected: remote=view grant is view-only")
			}
			x := int(binary.BigEndian.Uint16(body[1:3]))
			y := int(binary.BigEndian.Uint16(body[3:5]))
			fbW, fbH := g.framebufferSize()
			if x >= fbW || y >= fbH {
				return viol("protocol_error", "PointerEvent at %d,%d outside framebuffer %dx%d", x, y, fbW, fbH)
			}
			full := append([]byte{typ}, body...)
			if v := g.sendBackend(full, "forward pointer event"); v != nil {
				return v
			}

		case MsgClientCutText:
			body, vv := g.readClient(7, "client cut text header")
			if vv != nil {
				return vv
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
				return viol("protocol_error", "extended ClientCutText length %d is below the 4-byte flags header", rawLen)
			}
			if payloadLen > int64(g.maxClipboard) {
				return viol("clipboard_too_large", "ClientCutText payload %d exceeds %d bytes", payloadLen, g.maxClipboard)
			}
			access, denied := g.checkAccess()
			if denied != nil {
				return denied
			}
			if access.Remote != "control" || !access.Clipboard {
				return viol("policy_violation", "ClientCutText rejected: requires remote=control && clipboard=true (remote=%s clipboard=%t)", access.Remote, access.Clipboard)
			}
			text, vv := g.readClient(int(payloadLen), "client cut text payload")
			if vv != nil {
				return vv
			}
			if extended {
				// Extended clipboard payload begins with a 4-byte flags word;
				// the remainder is bounded by maxClipboard. Decompression (if
				// any) is the endpoint's responsibility.
				_ = text
			} else {
				if err := validateClipboardText(text); err != nil {
					return err
				}
			}
			full := make([]byte, 0, 8+len(text))
			full = append(full, typ)
			full = append(full, body...)
			full = append(full, text...)
			if current, denied := g.checkAccess(); denied != nil {
				return denied
			} else if current.Remote != "control" || !current.Clipboard {
				return viol("policy_violation", "clipboard grant changed during transfer")
			}
			if v := g.sendBackend(full, "forward client cut text"); v != nil {
				return v
			}

		case MsgClientFence:
			body, vv := g.readClient(8, "client fence header")
			if vv != nil {
				return vv
			}
			length := int(body[7])
			if length > MaxFencePayload {
				return viol("protocol_error", "ClientFence payload length %d exceeds %d", length, MaxFencePayload)
			}
			data, vv := g.readClient(length, "client fence payload")
			if vv != nil {
				return vv
			}
			full := make([]byte, 0, 9+len(data))
			full = append(full, typ)
			full = append(full, body...)
			full = append(full, data...)
			if v := g.sendBackend(full, "forward client fence"); v != nil {
				return v
			}

		case MsgEnableContinuousUpd:
			return viol("unsupported_message", "EnableContinuousUpdates (150) is forbidden; Continuous Updates is not negotiated")

		default:
			return viol("unsupported_message", "unknown or unsupported client message type %d", typ)
		}
	}
}

func validateClipboardText(text []byte) *violation {
	if !utf8.Valid(text) {
		return viol("invalid_clipboard", "clipboard text is not valid UTF-8")
	}
	for _, b := range text {
		if b == 0 {
			return viol("invalid_clipboard", "clipboard text contains NUL")
		}
	}
	return nil
}

var _ = io.EOF
