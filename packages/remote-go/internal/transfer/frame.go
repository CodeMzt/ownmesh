// SPDX-License-Identifier: GPL-3.0-or-later

package transfer

import (
	"encoding/binary"
	"io"
	"regexp"
	"strings"
)

// Framing constants (contracts/protocol/transfer-framing.md).
const (
	FrameVersion        = 1
	FrameTypeRequest    = 1
	FrameTypeResponse   = 2
	FrameTypeData       = 3
	FrameHeaderBytes    = 8
	MaxControlJSON      = 16384
	MaxDataBytes        = 65536
	ChunkSize           = 65536
	MaxPathBytes        = 2048
	MaxPathSegmentBytes = 240
	MaxControlFields    = 64
)

var (
	transferIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	sha256HexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Frame is one decoded v1 frame.
type Frame struct {
	Type    byte
	Payload []byte
}

// EncodeFrame validates and serializes one frame header + payload.
func EncodeFrame(frameType byte, payload []byte) ([]byte, error) {
	if frameType != FrameTypeRequest && frameType != FrameTypeResponse && frameType != FrameTypeData {
		return nil, fail(CodeInvalidRequest, "unknown frame type")
	}
	limit := MaxDataBytes
	if frameType != FrameTypeData {
		limit = MaxControlJSON
	}
	if len(payload) > limit {
		return nil, fail(CodeFrameTooLarge, "frame payload exceeds limit")
	}
	out := make([]byte, FrameHeaderBytes+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(payload)))
	out[4] = FrameVersion
	out[5] = frameType
	out[6], out[7] = 0, 0
	copy(out[FrameHeaderBytes:], payload)
	return out, nil
}

// ParseFrameHeader validates an 8-byte header and returns payload length/type.
func ParseFrameHeader(hdr []byte) (length int, frameType byte, err error) {
	if len(hdr) != FrameHeaderBytes {
		return 0, 0, fail(CodeInvalidRequest, "frame header must be 8 bytes")
	}
	length = int(binary.BigEndian.Uint32(hdr[0:4]))
	version := hdr[4]
	frameType = hdr[5]
	reserved := binary.BigEndian.Uint16(hdr[6:8])
	if version != FrameVersion {
		return 0, 0, fail(CodeUnsupportedVersion, "unsupported frame version")
	}
	if frameType != FrameTypeRequest && frameType != FrameTypeResponse && frameType != FrameTypeData {
		return 0, 0, fail(CodeInvalidRequest, "unknown frame type")
	}
	if reserved != 0 {
		return 0, 0, fail(CodeInvalidRequest, "reserved header bytes must be zero")
	}
	limit := MaxDataBytes
	if frameType != FrameTypeData {
		limit = MaxControlJSON
	}
	if length < 0 || length > limit {
		return 0, 0, fail(CodeFrameTooLarge, "frame payload exceeds limit")
	}
	return length, frameType, nil
}

// ReadFrame reads one frame from r with strict length/header validation.
func ReadFrame(r io.Reader) (*Frame, error) {
	var hdr [FrameHeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fail(CodeIOError, "short frame header")
	}
	length, frameType, err := ParseFrameHeader(hdr[:])
	if err != nil {
		return nil, err
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fail(CodeIOError, "short frame payload")
		}
	}
	return &Frame{Type: frameType, Payload: payload}, nil
}

func validTransferID(id string) bool {
	return transferIDRe.MatchString(id) && !strings.ContainsAny(id, "./\\")
}

func validSHA256Hex(s string) bool { return sha256HexRe.MatchString(s) }
