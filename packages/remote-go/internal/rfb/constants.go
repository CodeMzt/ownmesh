// SPDX-License-Identifier: GPL-3.0-or-later

// Package rfb implements the guarded RFB 3.8 client core used by the Go remote
// engine: handshake with engine-terminated VncAuth, canonical SetPixelFormat,
// guard-allowlisted SetEncodings (Raw/CopyRect/Hextile/Tight with basic filters
// 0-2, DesktopSize, ExtendedDesktopSize, Fence, and optional extended text
// clipboard only when granted), strict bounds-checked decoders, request-based
// update pacing, and clipboard gating. Continuous Updates (-313) are never
// offered, negotiated, or enabled.
package rfb

// RFB protocol constants.
const (
	ProtocolVersionString = "RFB 003.008\n"
	ProtocolVersionBytes  = 12

	SecurityTypeInvalid = 0
	SecurityTypeNone    = 1
	SecurityTypeVncAuth = 2

	SecurityResultOK        = 0
	SecurityResultFailed    = 1
	SecurityResultTooMany   = 2
	SecurityResultReasonMax = 4096
	SecurityTypesListMax    = 255

	// Client-to-server message types.
	ClientMsgSetPixelFormat           = 0
	ClientMsgSetEncodings             = 2
	ClientMsgFramebufferUpdateRequest = 3
	ClientMsgKeyEvent                 = 4
	ClientMsgPointerEvent             = 5
	ClientMsgClientCutText            = 6
	ClientMsgClientFence              = 248
	ClientMsgEnableContinuousUpdates  = 150 // forbidden in 1.x; never sent
	ClientMsgSetPixelFormatBytes      = 20
	ClientMsgSetPixelFormatPadBytes   = 3

	// Server-to-client message types.
	ServerMsgFramebufferUpdate      = 0
	ServerMsgSetColourMapEntries    = 1
	ServerMsgBell                   = 2
	ServerMsgServerCutText          = 3
	ServerMsgEndOfContinuousUpdates = 150
	ServerMsgServerFence            = 248

	// Encodings and pseudo-encodings.
	EncodingRaw                 int32 = 0
	EncodingCopyRect            int32 = 1
	EncodingHextile             int32 = 5
	EncodingTight               int32 = 7
	EncodingDesktopSize         int32 = -223
	EncodingExtendedDesktopSize int32 = -308
	EncodingFence               int32 = -312
	EncodingContinuousUpdates   int32 = -313        // forbidden
	EncodingLastRect            int32 = -224        // never offered
	EncodingExtendedClipboard   int32 = -1063131698 // 0xC0A1E5CE (UltraVNC/TigerVNC text extension)

	// Tight compression control / filter values (QEMU/TigerVNC Tight spec).
	TightFill              = 0x08
	TightJPEG              = 0x09
	TightPNG               = 0x0A
	TightExplicitFilterBit = 0x04
	TightMaxStreams        = 4
	TightFilterCopy        = 0
	TightFilterPalette     = 1
	TightFilterGradient    = 2
	TightMaxFilterID       = 4 // guard-allowed filter id range is 0..4; decoder supports 0..2
	TightPaletteMax        = 256
	TightMaxCompactLen     = 0x3FFFFF // 22-bit compact length field

	// Fence flags (TigerVNC fenceTypes.h).
	FenceFlagBlockBefore = 1 << 0
	FenceFlagBlockAfter  = 1 << 1
	FenceFlagSyncNext    = 1 << 2
	FenceFlagRequest     = 1 << 31
	FenceFlagsSupported  = FenceFlagBlockBefore | FenceFlagBlockAfter | FenceFlagSyncNext | FenceFlagRequest
	FenceMaxData         = 64

	// Extended clipboard flags (TigerVNC clipboardTypes.h).
	ClipboardUTF8    uint32 = 1 << 0
	ClipboardRTF     uint32 = 1 << 1
	ClipboardHTML    uint32 = 1 << 2
	ClipboardDIB     uint32 = 1 << 3
	ClipboardFiles   uint32 = 1 << 4
	ClipboardFormats        = 0x0000ffff
	ClipboardCaps    uint32 = 1 << 24
	ClipboardRequest uint32 = 1 << 25
	ClipboardPeek    uint32 = 1 << 26
	ClipboardNotify  uint32 = 1 << 27
	ClipboardProvide uint32 = 1 << 28
	ClipboardActions        = 0xff000000
)

// Protocol limits (03 §6.1, §6.3, contracts/protocol/limits.json).
const (
	MinDimension           = 1
	MaxDimension           = 8192
	MaxPixels              = 9_000_000
	MaxServerNameBytes     = 4096      // stored/returned title limit
	MaxServerNameRead      = 64 * 1024 // hard discard cap for oversized titles
	MaxUpdateBytes         = 64 << 20  // per FramebufferUpdate decoded budget
	MaxRectsPerUpdate      = 4096
	MaxScreens             = 64
	ClipboardMaxBytes      = 65536
	ClipboardCompressedMax = 2*ClipboardMaxBytes + 64
	MaxTextSegmentBytes    = 4096
	MaxKeyQueue            = 256
	SharedExclusive        = 0 // ClientInit shared = 0 (exclusive desktop preferred)
)

// BaseAllowedEncodings is the exact SetEncodings allowlist (without the text
// extension): Raw, CopyRect, Hextile, Tight, DesktopSize, ExtendedDesktopSize,
// Fence. The extended text pseudo-encoding is appended only when the clipboard
// grant is present and the text extension is enabled.
var baseAllowedEncodings = []int32{
	EncodingRaw, EncodingCopyRect, EncodingHextile, EncodingTight,
	EncodingDesktopSize, EncodingExtendedDesktopSize, EncodingFence,
}

// AllowedEncodings returns a copy of the encoding offer list for the given
// grant state. EnableContinuousUpdates (-313), Tight JPEG/PNG subencodings,
// QualityLevel/CompressLevel, ZRLE/TRLE and unknown encodings are never listed.
func AllowedEncodings(clipboardGranted, textExtension bool) []int32 {
	out := make([]int32, 0, len(baseAllowedEncodings)+1)
	out = append(out, baseAllowedEncodings...)
	if clipboardGranted && textExtension {
		out = append(out, EncodingExtendedClipboard)
	}
	return out
}

// ValidateClientEncodings checks an encoding list against the guard allowlist.
// It is shared by client tests and host-side guard logic.
func ValidateClientEncodings(encs []int32, textAllowed bool) error {
	for _, e := range encs {
		if e == EncodingExtendedClipboard {
			if !textAllowed {
				return fail("unsupported_encoding", "extended clipboard offered without clipboard grant")
			}
			continue
		}
		ok := false
		for _, a := range baseAllowedEncodings {
			if e == a {
				ok = true
				break
			}
		}
		if !ok {
			return fail("unsupported_encoding", "encoding not in guard allowlist")
		}
	}
	return nil
}
