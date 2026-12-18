package rfb

import (
	"bytes"
	"encoding/binary"
	"io"
)

func (g *guard) ioViolation(err error, where string) *violation {
	// If the watcher/registry closed the relay (revocation/lease expiry), the
	// recorded close reason is authoritative.
	if code, ok := g.recordedClose(); ok {
		return &violation{code: code, reason: g.why()}
	}
	// The session registry can close the underlying stream just before the
	// revocation watcher records its close reason. If access is no longer
	// authorized, classify the resulting read/write error under the same
	// authoritative lease/revocation reason instead of a protocol error.
	if _, v := g.checkAccess(); v != nil {
		return v
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return viol("protocol_error", "%s: short read / unexpected EOF", where)
	}
	return viol("io_error", "%s: %v", where, err)
}

func (g *guard) readServer(n int, where string) ([]byte, *violation) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(g.brS, buf); err != nil {
		return nil, g.ioViolation(err, where)
	}
	return buf, nil
}

func (g *guard) readClient(n int, where string) ([]byte, *violation) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(g.brC, buf); err != nil {
		return nil, g.ioViolation(err, where)
	}
	return buf, nil
}

func (g *guard) sendClient(b []byte, where string) *violation {
	if err := writeAll(g.client, b); err != nil {
		return g.ioViolation(err, where)
	}
	return nil
}

func (g *guard) sendBackend(b []byte, where string) *violation {
	if err := writeAll(g.backend, b); err != nil {
		return g.ioViolation(err, where)
	}
	return nil
}

// handshake performs the RFB 3.8 version, VncAuth, SecurityResult, ClientInit
// and ServerInit exchange, forwarding handshake bytes end-to-end.
func (g *guard) handshake() *violation {
	if _, v := g.checkAccess(); v != nil {
		return v
	}
	// 1. Server protocol version: must be RFB 003.008\n.
	sv, v := g.readServer(12, "server version")
	if v != nil {
		return v
	}
	if string(sv) != Version38 {
		return viol("protocol_error", "server version %q is not RFB 003.008", string(sv))
	}
	if v := g.sendClient(sv, "forward server version"); v != nil {
		return v
	}
	// 2. Client protocol version: must echo RFB 003.008\n (no 3.3/3.7 downgrade).
	cv, v := g.readClient(12, "client version")
	if v != nil {
		return v
	}
	if string(cv) != Version38 {
		return viol("protocol_error", "client version %q is not RFB 003.008", string(cv))
	}
	if v := g.sendBackend(cv, "forward client version"); v != nil {
		return v
	}
	// 3. Server security types.
	nbuf, v := g.readServer(1, "security types count")
	if v != nil {
		return v
	}
	n := int(nbuf[0])
	if n == 0 {
		// Failure: 4-byte length + reason string. Forward bounded then close.
		lenbuf, v := g.readServer(4, "security failure length")
		if v != nil {
			return v
		}
		length := binary.BigEndian.Uint32(lenbuf)
		bounded := int(length)
		if bounded > MaxSecurityReasonBytes {
			bounded = MaxSecurityReasonBytes
		}
		reason := make([]byte, bounded)
		if _, err := io.ReadFull(g.brS, reason); err != nil {
			return g.ioViolation(err, "security failure reason")
		}
		_ = writeAll(g.client, append([]byte{0}, lenbuf...))
		_ = writeAll(g.client, reason)
		return viol("handshake_failed", "server reported no security types")
	}
	if n > MaxSecurityTypes {
		return viol("protocol_error", "server offered %d security types", n)
	}
	types, v := g.readServer(n, "security types")
	if v != nil {
		return v
	}
	var hasVncAuth, hasNone bool
	for _, t := range types {
		switch t {
		case 2:
			hasVncAuth = true
		case 1:
			hasNone = true
		}
	}
	if hasNone {
		return viol("insecure_security_type", "server offered security type None (1), which is forbidden")
	}
	if !hasVncAuth {
		return viol("unsupported_security_type", "server security types do not include VncAuth (2)")
	}
	list := append([]byte{byte(n)}, types...)
	if v := g.sendClient(list, "forward security types"); v != nil {
		return v
	}
	// 4. Client selects VncAuth (2).
	sel, v := g.readClient(1, "client security type")
	if v != nil {
		return v
	}
	if sel[0] != 2 {
		return viol("unsupported_security_type", "client selected security type %d, only VncAuth (2) is allowed", sel[0])
	}
	if v := g.sendBackend(sel, "forward security selection"); v != nil {
		return v
	}
	// 5. VncAuth challenge/response: passed through end-to-end (agent never
	// learns the credential).
	challenge, v := g.readServer(16, "vnc auth challenge")
	if v != nil {
		return v
	}
	if v := g.sendClient(challenge, "forward vnc auth challenge"); v != nil {
		return v
	}
	response, v := g.readClient(16, "vnc auth response")
	if v != nil {
		return v
	}
	if v := g.sendBackend(response, "forward vnc auth response"); v != nil {
		return v
	}
	// Zero the local copy of the response (defence in depth).
	for i := range response {
		response[i] = 0
	}
	// 6. SecurityResult.
	resbuf, v := g.readServer(4, "security result")
	if v != nil {
		return v
	}
	result := binary.BigEndian.Uint32(resbuf)
	switch result {
	case 0:
		if v := g.sendClient(resbuf, "forward security result"); v != nil {
			return v
		}
	case 1, 2:
		if v := g.sendClient(resbuf, "forward security failure result"); v != nil {
			return v
		}
		// RFB 3.8 sends a reason string after a failed SecurityResult. Relay
		// it bounded, then close (auth failures are never auto-retried).
		if lenbuf, vv := g.readServer(4, "security failure reason length"); vv == nil {
			length := binary.BigEndian.Uint32(lenbuf)
			if length > MaxReasonDeclared {
				length = 0
			}
			bounded := int(length)
			if bounded > MaxSecurityReasonBytes {
				bounded = MaxSecurityReasonBytes
			}
			reason := make([]byte, bounded)
			if _, err := io.ReadFull(g.brS, reason); err == nil {
				_ = writeAll(g.client, append(lenbuf, reason...))
			}
		}
		if result == 2 {
			return viol("too_many_auth_attempts", "server reported SecurityResult TooMany (2)")
		}
		return viol("authentication_failed", "server reported SecurityResult failure (1)")
	default:
		return viol("protocol_error", "unknown SecurityResult %d", result)
	}
	// 7. ClientInit shared flag.
	ci, v := g.readClient(1, "client init")
	if v != nil {
		return v
	}
	if ci[0] > 1 {
		return viol("protocol_error", "invalid ClientInit shared flag %d", ci[0])
	}
	if v := g.sendBackend(ci, "forward client init"); v != nil {
		return v
	}
	if _, v := g.checkAccess(); v != nil {
		return v
	}
	// 8. ServerInit: width, height, 16-byte pixel format, name length, name.
	hdr, v := g.readServer(24, "server init")
	if v != nil {
		return v
	}
	width := int(binary.BigEndian.Uint16(hdr[0:2]))
	height := int(binary.BigEndian.Uint16(hdr[2:4]))
	pf := parsePixelFormat(hdr[4:20])
	nameLen := binary.BigEndian.Uint32(hdr[20:24])
	if width < 1 || height < 1 || width > MaxFBWidth || height > MaxFBHeight || int64(width)*int64(height) > MaxFBPixels {
		return viol("protocol_error", "invalid framebuffer dimensions %dx%d", width, height)
	}
	if !pf.validate() {
		return viol("unsupported_pixel_format", "server ServerInit pixel format is invalid or not true-colour")
	}
	if nameLen > MaxTitleWireBytes {
		return viol("protocol_error", "server desktop name length %d is too large", nameLen)
	}
	g.setServerState(pf, width, height)
	// Clamp the forwarded desktop name to MaxTitleBytes without allocating the
	// declared length; discard the remainder.
	forwardLen := nameLen
	if forwardLen > MaxTitleBytes {
		forwardLen = MaxTitleBytes
	}
	outHdr := make([]byte, 24)
	copy(outHdr, hdr[:20])
	binary.BigEndian.PutUint32(outHdr[20:24], forwardLen)
	if v := g.sendClient(outHdr, "forward server init header"); v != nil {
		return v
	}
	if forwardLen > 0 {
		name, vv := g.readServer(int(forwardLen), "server init name")
		if vv != nil {
			return vv
		}
		if v := g.sendClient(name, "forward server init name"); v != nil {
			return v
		}
	}
	if remaining := nameLen - forwardLen; remaining > 0 {
		if _, err := io.CopyN(io.Discard, g.brS, int64(remaining)); err != nil {
			return g.ioViolation(err, "discard long desktop name")
		}
	}
	return nil
}

// parseClientPixelFormat validates the exact 20-byte canonical SetPixelFormat.
func validateCanonicalSetPixelFormat(msg []byte) bool {
	if len(msg) != SetPixelFormatTotal {
		return false
	}
	want := canonicalSetPixelFormat()
	return bytes.Equal(msg, want[:])
}
