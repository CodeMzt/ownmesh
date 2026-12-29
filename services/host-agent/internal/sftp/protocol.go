// Package sftp implements a minimal, path-confined, read-only SFTP v3
// subsystem server on top of pathsafe.Root. Only REALPATH, STAT/LSTAT,
// OPENDIR/READDIR, negotiated LISTDIR, OPEN(read-only)/READ/FSTAT/CLOSE are supported.
// All mutations (including writes, mkdir, remove, rename, setstat, symlink)
// are rejected; host-side mutations use ownmesh-transfer or ownmesh-fileop-v1.
package sftp

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	fxpInit     = 1
	fxpVersion  = 2
	fxpOpen     = 3
	fxpClose    = 4
	fxpRead     = 5
	fxpWrite    = 6
	fxpLstat    = 7
	fxpFstat    = 8
	fxpSetstat  = 9
	fxpFsetstat = 10
	fxpOpendir  = 11
	fxpReaddir  = 12
	fxpRemove   = 13
	fxpMkdir    = 14
	fxpRmdir    = 15
	fxpRealpath = 16
	fxpStat     = 17
	fxpRename   = 18
	fxpReadlink = 19
	fxpSymlink  = 20

	fxpStatus = 101
	fxpHandle = 102
	fxpData   = 103
	fxpName   = 104
	fxpAttrs  = 105

	fxpExtended      = 200
	fxpExtendedReply = 201
	listdir          = "listdir@ownmesh.test"
)

const (
	statusOK               = 0
	statusEOF              = 1
	statusNoSuchFile       = 2
	statusPermissionDenied = 3
	statusFailure          = 4
	statusBadMessage       = 5
	statusOpUnsupported    = 8
)

const (
	attrSize        = 0x00000001
	attrUIDGID      = 0x00000002
	attrPermissions = 0x00000004
	attrACModTime   = 0x00000008
)

const maxPacketBytes = 256 * 1024
const maxPathBytes = 4096

// packetReader reads SFTP packets from a buffered reader.
type packetReader struct {
	r   io.Reader
	buf []byte
}

func (p *packetReader) readPacket() (typ byte, payload []byte, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(p.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > maxPacketBytes {
		return 0, nil, errors.New("sftp: packet length out of range")
	}
	if cap(p.buf) < int(n) {
		p.buf = make([]byte, n)
	}
	payload = p.buf[:n]
	if _, err := io.ReadFull(p.r, payload); err != nil {
		return 0, nil, err
	}
	return payload[0], payload[1:], nil
}

type payloadWriter struct {
	buf []byte
}

func (w *payloadWriter) byte(b byte) { w.buf = append(w.buf, b) }
func (w *payloadWriter) u32(v uint32) {
	w.buf = append(w.buf, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
func (w *payloadWriter) u64(v uint64) {
	w.buf = append(w.buf, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
func (w *payloadWriter) raw(b []byte) { w.buf = append(w.buf, b...) }
func (w *payloadWriter) str(s string) {
	w.u32(uint32(len(s)))
	w.buf = append(w.buf, s...)
}
func (w *payloadWriter) bytes(b []byte) {
	w.u32(uint32(len(b)))
	w.buf = append(w.buf, b...)
}

type payloadReader struct {
	b   []byte
	off int
}

var errShortPacket = errors.New("sftp: short packet")

func (r *payloadReader) u32() (uint32, error) {
	if r.off+4 > len(r.b) {
		return 0, errShortPacket
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v, nil
}

func (r *payloadReader) u64() (uint64, error) {
	if r.off+8 > len(r.b) {
		return 0, errShortPacket
	}
	v := binary.BigEndian.Uint64(r.b[r.off:])
	r.off += 8
	return v, nil
}

func (r *payloadReader) str() (string, error) {
	u, err := r.u32()
	if err != nil {
		return "", err
	}
	if u > maxPathBytes || r.off+int(u) > len(r.b) {
		return "", errShortPacket
	}
	s := string(r.b[r.off : r.off+int(u)])
	r.off += int(u)
	return s, nil
}

func (r *payloadReader) rest() []byte {
	out := r.b[r.off:]
	r.off = len(r.b)
	return out
}

func encodeStatus(id uint32, code uint32, msg string) []byte {
	var w payloadWriter
	w.byte(fxpStatus)
	w.u32(id)
	w.u32(code)
	w.str(msg)
	// SSH_FXP_STATUS in v3 carries a language tag after the message.
	// Omitting this field makes strict clients lose the stream even on EOF.
	w.str("")
	return w.buf
}
