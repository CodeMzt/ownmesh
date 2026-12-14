// Package rfb implements the host-side RFB 3.8 policy guard. It terminates
// the ownmesh-rfb subsystem, passes the RFB 3.8 version/VncAuth handshake and
// SecurityResult through end-to-end to the local VNC backend, and then parses
// both directions strictly against the authenticated principal's grant.
package rfb

// RFB 3.8 protocol version strings.
const (
	Version38 = "RFB 003.008\n"
)

// Client-to-server message types.
const (
	MsgSetPixelFormat       = 0
	MsgSetColourMapEntries  = 1
	MsgSetEncodings         = 2
	MsgFramebufferUpdateReq = 3
	MsgKeyEvent             = 4
	MsgPointerEvent         = 5
	MsgClientCutText        = 6
	MsgEnableContinuousUpd  = 150
	MsgClientFence          = 248
)

// Server-to-client message types.
const (
	SrvFramebufferUpdate = 0
	SrvSetColourMap      = 1
	SrvBell              = 2
	SrvServerCutText     = 3
	SrvServerFence       = 248
)

// Encodings / pseudo-encodings.
const (
	EncRaw               = 0
	EncCopyRect          = 1
	EncHextile           = 5
	EncTight             = 7
	EncDesktopSize       = -223
	EncExtendedDesktop   = -308
	EncFence             = -312
	EncContinuousUpdates = -313
	EncExtendedClipboard = -1062731778 // 0xC0A1E5CE (UltraVNC/TigerVNC extended clipboard)
)

// Limits.
const (
	PixelFormatMessageBytes = 20
	SetPixelFormatTotal     = 20
	CanonicalPixelFormatBPP = 32
	MaxFBWidth              = 8192
	MaxFBHeight             = 8192
	MaxFBPixels             = 9000000
	MaxTitleBytes           = 4096
	MaxTitleWireBytes       = 1 << 20
	MaxEncodings            = 64
	MaxClipboardBytes       = 65536
	MaxFencePayload         = 64
	MaxRectsPerUpdate       = 4096
	MaxUpdateBytes          = 64 << 20
	MaxTightCompressed      = 16 << 20
	MaxScreens              = 16
	MaxSecurityTypes        = 16
	MaxSecurityReasonBytes  = 4096
	MaxReasonDeclared       = 1 << 20
)

// CanonicalPixelFormat is the only accepted SetPixelFormat pixel format:
// 32 bpp, depth 24, little-endian, true-colour, maxima 255, shifts 16/8/0,
// padding 0.
func CanonicalPixelFormat() [16]byte {
	return [16]byte{
		32, 24, 0, 1, // bpp, depth, big-endian, true-colour
		0, 255, 0, 255, 0, 255, // red/green/blue max
		16, 8, 0, // red/green/blue shift
		0, 0, 0, // padding
	}
}

// canonicalSetPixelFormat is the only accepted 20-byte SetPixelFormat message.
func canonicalSetPixelFormat() [SetPixelFormatTotal]byte {
	var msg [SetPixelFormatTotal]byte
	msg[0] = MsgSetPixelFormat
	pf := CanonicalPixelFormat()
	copy(msg[4:], pf[:])
	return msg
}

// pixelFormat is the parsed 16-byte RFB PIXEL_FORMAT.
type pixelFormat struct {
	BPP        uint8
	Depth      uint8
	BigEndian  uint8
	TrueColour uint8
	RedMax     uint16
	GreenMax   uint16
	BlueMax    uint16
	RedShift   uint8
	GreenShift uint8
	BlueShift  uint8
}

func parsePixelFormat(b []byte) pixelFormat {
	return pixelFormat{
		BPP: b[0], Depth: b[1], BigEndian: b[2], TrueColour: b[3],
		RedMax:   uint16(b[4])<<8 | uint16(b[5]),
		GreenMax: uint16(b[6])<<8 | uint16(b[7]),
		BlueMax:  uint16(b[8])<<8 | uint16(b[9]),
		RedShift: b[10], GreenShift: b[11], BlueShift: b[12],
	}
}

func (p pixelFormat) bytesPerPixel() int {
	switch p.BPP {
	case 8:
		return 1
	case 16:
		return 2
	case 24:
		return 3
	case 32:
		return 4
	}
	return 0
}

// validate checks that a server-advertised pixel format is usable.
func (p pixelFormat) validate() bool {
	if p.BPP != 8 && p.BPP != 16 && p.BPP != 24 && p.BPP != 32 {
		return false
	}
	if p.Depth == 0 || int(p.Depth) > int(p.BPP) {
		return false
	}
	if p.BigEndian > 1 || p.TrueColour != 1 {
		// Colour-map mode (true-colour=0) is rejected by the guard.
		return false
	}
	if p.RedMax == 0 || p.GreenMax == 0 || p.BlueMax == 0 {
		return false
	}
	fits := func(max uint16, shift uint8) bool {
		bits := 0
		for v := max; v > 0; v >>= 1 {
			bits++
		}
		return int(shift)+bits <= int(p.BPP)
	}
	if !fits(p.RedMax, p.RedShift) || !fits(p.GreenMax, p.GreenShift) || !fits(p.BlueMax, p.BlueShift) {
		return false
	}
	return true
}
