// Package transfer implements the host-owned ownmesh-transfer v1 subsystem:
// framed binary RPC with host-allocated transfer ids and .ownmesh-part-* temp
// files, durable minimal records, SHA-256 readback at commit, and atomic
// no-replace publish.
package transfer

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	FrameRequest  = 1
	FrameResponse = 2
	FrameData     = 3

	HeaderBytes       = 8
	MaxControlPayload = 16384
	MaxDataPayload    = 65536
	ChunkSize         = 65536
	Version           = 1
	TempPrefix        = ".ownmesh-part-"
)

// ProtoError is a stable, client-safe protocol error.
type ProtoError struct {
	Code    string
	Message string
}

func (e *ProtoError) Error() string { return e.Code + ": " + e.Message }

func perr(code, format string, args ...any) *ProtoError {
	return &ProtoError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// FramingError marks errors that desynchronise the frame stream; the server
// terminates the subsystem after sending the error response.
type FramingError struct {
	*ProtoError
}

func (e *FramingError) Unwrap() error { return e.ProtoError }

var errCleanEOF = fmt.Errorf("transfer: clean EOF")

// ReadFrame reads and validates one frame.
func ReadFrame(r io.Reader) (typ uint8, payload []byte, pe *ProtoError, eof bool) {
	var hdr [HeaderBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if err == io.EOF {
			return 0, nil, nil, true
		}
		return 0, nil, perr("io_error", "read frame header: %v", err), false
	}
	length := binary.BigEndian.Uint32(hdr[0:4])
	version := hdr[4]
	typ = hdr[5]
	reserved := binary.BigEndian.Uint16(hdr[6:8])
	if version != Version {
		return 0, nil, perr("unsupported_version", "frame version %d is not supported", version), false
	}
	if reserved != 0 {
		return 0, nil, perr("invalid_request", "reserved header bytes must be zero"), false
	}
	var limit uint32
	switch typ {
	case FrameRequest, FrameResponse:
		limit = MaxControlPayload
	case FrameData:
		limit = MaxDataPayload
	default:
		return 0, nil, perr("invalid_request", "unknown frame type %d", typ), false
	}
	if length > limit {
		return 0, nil, perr("frame_too_large", "payload length %d exceeds %d for frame type %d", length, limit, typ), false
	}
	payload = make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, perr("io_error", "read frame payload: %v", err), false
	}
	return typ, payload, nil, false
}

// WriteFrame writes one frame with an 8-byte header.
func WriteFrame(w io.Writer, typ uint8, payload []byte) error {
	var limit int
	switch typ {
	case FrameRequest, FrameResponse:
		limit = MaxControlPayload
	case FrameData:
		limit = MaxDataPayload
	default:
		return fmt.Errorf("transfer: invalid frame type %d", typ)
	}
	if len(payload) > limit {
		return fmt.Errorf("transfer: payload %d exceeds %d", len(payload), limit)
	}
	var hdr [HeaderBytes]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(payload)))
	hdr[4] = Version
	hdr[5] = typ
	hdr[6], hdr[7] = 0, 0
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}
