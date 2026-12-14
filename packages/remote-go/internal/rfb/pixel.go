// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import "encoding/binary"

// PixelFormat is the 16-byte RFB PIXEL_FORMAT wire structure.
type PixelFormat struct {
	BitsPerPixel uint8
	Depth        uint8
	BigEndian    uint8
	TrueColour   uint8
	RedMax       uint16
	GreenMax     uint16
	BlueMax      uint16
	RedShift     uint8
	GreenShift   uint8
	BlueShift    uint8
}

// CanonicalPixelFormat is the single guard-allowed format: 32 bpp, depth 24,
// little-endian, true-colour, maxima 255, shifts red 16 / green 8 / blue 0.
func CanonicalPixelFormat() PixelFormat {
	return PixelFormat{
		BitsPerPixel: 32, Depth: 24, BigEndian: 0, TrueColour: 1,
		RedMax: 255, GreenMax: 255, BlueMax: 255,
		RedShift: 16, GreenShift: 8, BlueShift: 0,
	}
}

// Marshal serializes the 16-byte PIXEL_FORMAT (trailing 3 padding bytes zero).
func (p PixelFormat) Marshal() [16]byte {
	var b [16]byte
	b[0] = p.BitsPerPixel
	b[1] = p.Depth
	b[2] = p.BigEndian
	b[3] = p.TrueColour
	binary.BigEndian.PutUint16(b[4:6], p.RedMax)
	binary.BigEndian.PutUint16(b[6:8], p.GreenMax)
	binary.BigEndian.PutUint16(b[8:10], p.BlueMax)
	b[10] = p.RedShift
	b[11] = p.GreenShift
	b[12] = p.BlueShift
	return b
}

// ParsePixelFormat parses 16 wire bytes and validates sane RFB values.
func ParsePixelFormat(b []byte) (PixelFormat, error) {
	var p PixelFormat
	if len(b) != 16 {
		return p, fail(ErrInvalidPixelFormat, "pixel format must be 16 bytes")
	}
	p = PixelFormat{
		BitsPerPixel: b[0], Depth: b[1], BigEndian: b[2], TrueColour: b[3],
		RedMax: binary.BigEndian.Uint16(b[4:6]), GreenMax: binary.BigEndian.Uint16(b[6:8]),
		BlueMax:  binary.BigEndian.Uint16(b[8:10]),
		RedShift: b[10], GreenShift: b[11], BlueShift: b[12],
	}
	if p.BitsPerPixel != 8 && p.BitsPerPixel != 16 && p.BitsPerPixel != 32 {
		return p, fail(ErrInvalidPixelFormat, "bits-per-pixel must be 8, 16 or 32")
	}
	if p.Depth == 0 || p.Depth > p.BitsPerPixel {
		return p, fail(ErrInvalidPixelFormat, "depth must be 1..bits-per-pixel")
	}
	if p.BigEndian > 1 || p.TrueColour > 1 {
		return p, fail(ErrInvalidPixelFormat, "big-endian-flag and true-colour-flag must be 0 or 1")
	}
	if p.TrueColour == 1 {
		for _, c := range []struct {
			max   uint16
			shift uint8
		}{{p.RedMax, p.RedShift}, {p.GreenMax, p.GreenShift}, {p.BlueMax, p.BlueShift}} {
			if c.max == 0 {
				return p, fail(ErrInvalidPixelFormat, "colour maxima must be non-zero for true colour")
			}
		}
		if p.RedShift >= p.BitsPerPixel || p.GreenShift >= p.BitsPerPixel || p.BlueShift >= p.BitsPerPixel {
			return p, fail(ErrInvalidPixelFormat, "colour shift exceeds pixel size")
		}
	}
	return p, nil
}

// ValidateCanonicalPixelFormat checks that p equals the guard canonical format.
func ValidateCanonicalPixelFormat(p PixelFormat) error {
	if p != CanonicalPixelFormat() {
		return fail(ErrUnsupportedPixelFormat, "pixel format differs from the canonical 32bpp/depth24/LE/true-colour/255/shifts 16-8-0 format")
	}
	return nil
}

// CanonicalSetPixelFormatMessage returns the exact 20-byte SetPixelFormat
// client message: type 0, three zero padding bytes, canonical pixel format.
func CanonicalSetPixelFormatMessage() [ClientMsgSetPixelFormatBytes]byte {
	var msg [ClientMsgSetPixelFormatBytes]byte
	// msg[0] = type 0; msg[1..3] = zero padding
	pf := CanonicalPixelFormat().Marshal()
	copy(msg[4:], pf[:])
	return msg
}

// ValidateSetPixelFormatMessage validates a wire SetPixelFormat message (type
// byte included) against the canonical guard format: exact length 20, zero
// type, zero padding, canonical pixel format, zero trailing padding.
func ValidateSetPixelFormatMessage(msg []byte) error {
	if len(msg) != ClientMsgSetPixelFormatBytes {
		return fail(ErrProtocolError, "SetPixelFormat length must be 20 bytes")
	}
	if msg[0] != ClientMsgSetPixelFormat {
		return fail(ErrProtocolError, "not a SetPixelFormat message")
	}
	if msg[1] != 0 || msg[2] != 0 || msg[3] != 0 {
		return fail(ErrProtocolError, "SetPixelFormat padding must be zero")
	}
	if msg[16] != 0 || msg[17] != 0 || msg[18] != 0 {
		return fail(ErrProtocolError, "SetPixelFormat trailing padding must be zero")
	}
	pf, err := ParsePixelFormat(msg[4:20])
	if err != nil {
		return err
	}
	return ValidateCanonicalPixelFormat(pf)
}
