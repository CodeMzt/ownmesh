// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"encoding/binary"
	"io"
	"sort"
	"strings"
)

// Minimal pure-Go read-only SFTP v3 ReadDir client matching
// services/host-agent/internal/sftp/protocol.go. Zero external dependencies.
const (
	sftpVersion = 3

	fxpInit    = 1
	fxpVersion = 2
	fxpClose   = 4
	fxpOpendir = 11
	fxpReaddir = 12

	fxpStatus = 101
	fxpHandle = 102
	fxpName   = 104

	sftpStatusOK               = 0
	sftpStatusEOF              = 1
	sftpStatusNoSuchFile       = 2
	sftpStatusPermissionDenied = 3
	sftpStatusBadMessage       = 5
	sftpStatusOpUnsupported    = 8

	sftpAttrSize        = 0x00000001
	sftpAttrUIDGID      = 0x00000002
	sftpAttrPermissions = 0x00000004
	sftpAttrACModTime   = 0x00000008
	sftpAttrExtended    = 0x80000000

	sftpModeTypeMask = 0o170000
	sftpModeDir      = 0o040000
	sftpModeRegular  = 0o100000
	sftpModeSymlink  = 0o120000

	sftpMaxPacketBytes  = 256 * 1024
	sftpMaxStringBytes  = 4096
	sftpMaxBatchEntries = 4096
	sftpMaxTotalEntries = 100000
)

// Stable SFTP error codes surfaced by ReadDir.
const (
	CodeSFTPNotFound         = "not_found"
	CodeSFTPPermissionDenied = "permission_denied"
	CodeSFTPProtocolError    = "protocol_error"
	CodeSFTPUnsupported      = "unsupported"
	CodeSFTPIOError          = "io_error"
)

// DirEntry is one validated directory entry returned by SFTP ReadDir.
type DirEntry struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	IsDirectory bool   `json:"is_directory"`
	Size        uint64 `json:"size"`
	Mtime       int64  `json:"mtime"`
}

// SFTPClient is a minimal read-only SFTP v3 client supporting only ReadDir
// (FXP_INIT/FXP_VERSION, FXP_OPENDIR, FXP_READDIR, FXP_CLOSE).
type SFTPClient struct {
	rw     io.ReadWriter
	inited bool
	nextID uint32
}

// NewSFTPClient wraps an SFTP subsystem stream without sending any bytes until
// ReadDir is called.
func NewSFTPClient(rw io.ReadWriter) *SFTPClient {
	return &SFTPClient{rw: rw, nextID: 1}
}

func (c *SFTPClient) init() error {
	if c.inited {
		return nil
	}
	var w sftpWriter
	w.byte(fxpInit)
	w.u32(sftpVersion)
	if err := c.writePacket(w.buf); err != nil {
		return err
	}
	typ, payload, err := c.readPacket()
	if err != nil {
		return err
	}
	if typ != fxpVersion {
		return fail(CodeSFTPProtocolError, "expected SFTP FXP_VERSION")
	}
	r := sftpReader{b: payload}
	ver, err := r.u32()
	if err != nil {
		return fail(CodeSFTPProtocolError, "short FXP_VERSION packet")
	}
	if ver != sftpVersion {
		return fail(CodeSFTPUnsupported, "unsupported SFTP version")
	}
	c.inited = true
	return nil
}

func (c *SFTPClient) allocID() uint32 {
	if c.nextID == 0 {
		c.nextID = 1
	}
	id := c.nextID
	c.nextID++
	return id
}

// ReadDir lists directory entries for relPath ("" or "." denotes the managed
// root). Traversal segments, backslashes, control characters, `.ssh`,
// `.ownmesh-part-*` and `.ownmesh-trash*` are rejected before contacting the
// server, and filtered defensively from server responses.
func (c *SFTPClient) ReadDir(relPath string) ([]DirEntry, error) {
	wirePath := "."
	if relPath != "" && relPath != "." {
		if err := ValidateRelativePath(relPath); err != nil {
			return nil, err
		}
		wirePath = relPath
	}
	if c.rw == nil {
		return nil, fail(CodeSFTPIOError, "nil SFTP stream")
	}
	if err := c.init(); err != nil {
		return nil, err
	}
	openID := c.allocID()
	var openReq sftpWriter
	openReq.byte(fxpOpendir)
	openReq.u32(openID)
	openReq.str(wirePath)
	if err := c.writePacket(openReq.buf); err != nil {
		return nil, err
	}
	typ, payload, err := c.readPacket()
	if err != nil {
		return nil, err
	}
	rd := sftpReader{b: payload}
	respID, err := rd.u32()
	if err != nil || respID != openID {
		return nil, fail(CodeSFTPProtocolError, "SFTP opendir response id mismatch")
	}
	if typ == fxpStatus {
		return nil, c.parseStatusError(&rd)
	}
	if typ != fxpHandle {
		return nil, fail(CodeSFTPProtocolError, "expected FXP_HANDLE from opendir")
	}
	handle, err := rd.str()
	if err != nil || handle == "" {
		return nil, fail(CodeSFTPProtocolError, "invalid SFTP directory handle")
	}
	defer c.closeHandle(handle)

	out := make([]DirEntry, 0)
	for {
		reqID := c.allocID()
		var req sftpWriter
		req.byte(fxpReaddir)
		req.u32(reqID)
		req.str(handle)
		if err := c.writePacket(req.buf); err != nil {
			return nil, err
		}
		typ, payload, err := c.readPacket()
		if err != nil {
			return nil, err
		}
		rd := sftpReader{b: payload}
		respID, err := rd.u32()
		if err != nil || respID != reqID {
			return nil, fail(CodeSFTPProtocolError, "SFTP readdir response id mismatch")
		}
		if typ == fxpStatus {
			code, _, serr := parseSFTPStatus(&rd)
			if serr != nil {
				return nil, serr
			}
			if code == sftpStatusEOF {
				break
			}
			return nil, sftpErrorFromStatus(code)
		}
		if typ != fxpName {
			return nil, fail(CodeSFTPProtocolError, "expected FXP_NAME from readdir")
		}
		count, err := rd.u32()
		if err != nil || count > sftpMaxBatchEntries {
			return nil, fail(CodeSFTPProtocolError, "invalid FXP_NAME entry count")
		}
		for i := uint32(0); i < count; i++ {
			name, err := rd.str()
			if err != nil {
				return nil, fail(CodeSFTPProtocolError, "short FXP_NAME entry name")
			}
			if _, err := rd.str(); err != nil {
				return nil, fail(CodeSFTPProtocolError, "short FXP_NAME longname")
			}
			entry, keep, err := parseSFTPAttrs(&rd, name)
			if err != nil {
				return nil, err
			}
			if !keep || !shouldExposeDirEntry(name) {
				continue
			}
			if len(out) >= sftpMaxTotalEntries {
				return nil, fail(CodeSFTPProtocolError, "directory listing exceeds maximum entries")
			}
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDirectory != out[j].IsDirectory {
			return out[i].IsDirectory
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func shouldExposeDirEntry(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\") {
		return false
	}
	return validateSegment(name) == nil
}

func parseSFTPAttrs(rd *sftpReader, name string) (DirEntry, bool, error) {
	flags, err := rd.u32()
	if err != nil {
		return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs flags")
	}
	var size uint64
	if flags&sftpAttrSize != 0 {
		size, err = rd.u64()
		if err != nil {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs size")
		}
	}
	if flags&sftpAttrUIDGID != 0 {
		if _, err := rd.u32(); err != nil {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs uid")
		}
		if _, err := rd.u32(); err != nil {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs gid")
		}
	}
	isDir := false
	keep := true
	if flags&sftpAttrPermissions != 0 {
		mode, err := rd.u32()
		if err != nil {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs mode")
		}
		ftype := mode & sftpModeTypeMask
		switch ftype {
		case sftpModeDir:
			isDir = true
		case sftpModeRegular, 0:
			isDir = false
		case sftpModeSymlink:
			keep = false
		default:
			keep = false
		}
	}
	var mtime int64
	if flags&sftpAttrACModTime != 0 {
		if _, err := rd.u32(); err != nil {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs atime")
		}
		mt, err := rd.u32()
		if err != nil {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP attrs mtime")
		}
		mtime = int64(mt)
	}
	if flags&sftpAttrExtended != 0 {
		extCount, err := rd.u32()
		if err != nil || extCount > 64 {
			return DirEntry{}, false, fail(CodeSFTPProtocolError, "invalid SFTP extended attrs count")
		}
		for i := uint32(0); i < extCount; i++ {
			if _, err := rd.str(); err != nil {
				return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP extended attr key")
			}
			if _, err := rd.str(); err != nil {
				return DirEntry{}, false, fail(CodeSFTPProtocolError, "short SFTP extended attr value")
			}
		}
	}
	kind := "file"
	if isDir {
		kind = "dir"
	}
	return DirEntry{
		Name:        name,
		Kind:        kind,
		IsDirectory: isDir,
		Size:        size,
		Mtime:       mtime,
	}, keep, nil
}

func (c *SFTPClient) closeHandle(handle string) {
	id := c.allocID()
	var w sftpWriter
	w.byte(fxpClose)
	w.u32(id)
	w.str(handle)
	if err := c.writePacket(w.buf); err != nil {
		return
	}
	// Best-effort read of FXP_STATUS reply for FXP_CLOSE.
	_, _, _ = c.readPacket()
}

func parseSFTPStatus(rd *sftpReader) (uint32, string, error) {
	code, err := rd.u32()
	if err != nil {
		return 0, "", fail(CodeSFTPProtocolError, "short FXP_STATUS code")
	}
	msg, err := rd.str()
	if err != nil {
		return 0, "", fail(CodeSFTPProtocolError, "short FXP_STATUS message")
	}
	// SFTP v3 carries a language tag after the message.
	_, _ = rd.str()
	return code, msg, nil
}

func (c *SFTPClient) parseStatusError(rd *sftpReader) error {
	code, _, err := parseSFTPStatus(rd)
	if err != nil {
		return err
	}
	if code == sftpStatusOK {
		return fail(CodeSFTPProtocolError, "unexpected OK status")
	}
	return sftpErrorFromStatus(code)
}

func sftpErrorFromStatus(code uint32) error {
	switch code {
	case sftpStatusNoSuchFile:
		return fail(CodeSFTPNotFound, "remote path not found")
	case sftpStatusPermissionDenied:
		return fail(CodeSFTPPermissionDenied, "remote permission denied")
	case sftpStatusBadMessage:
		return fail(CodeSFTPProtocolError, "remote rejected SFTP message")
	case sftpStatusOpUnsupported:
		return fail(CodeSFTPUnsupported, "SFTP operation unsupported")
	default:
		return fail(CodeSFTPIOError, "SFTP operation failed")
	}
}

func (c *SFTPClient) writePacket(payload []byte) error {
	if len(payload) < 1 || len(payload) > sftpMaxPacketBytes {
		return fail(CodeSFTPProtocolError, "SFTP packet length out of range")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := sftpWriteAll(c.rw, hdr[:]); err != nil {
		return err
	}
	return sftpWriteAll(c.rw, payload)
}

func (c *SFTPClient) readPacket() (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.rw, hdr[:]); err != nil {
		return 0, nil, fail(CodeSFTPIOError, "short SFTP packet header")
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > sftpMaxPacketBytes {
		return 0, nil, fail(CodeSFTPProtocolError, "SFTP packet length out of range")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.rw, buf); err != nil {
		return 0, nil, fail(CodeSFTPIOError, "short SFTP packet payload")
	}
	return buf[0], buf[1:], nil
}

func sftpWriteAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return fail(CodeSFTPIOError, "SFTP write failed")
		}
		if n <= 0 {
			return fail(CodeSFTPIOError, "SFTP short write")
		}
		b = b[n:]
	}
	return nil
}

type sftpWriter struct {
	buf []byte
}

func (w *sftpWriter) byte(b byte) { w.buf = append(w.buf, b) }
func (w *sftpWriter) u32(v uint32) {
	w.buf = append(w.buf, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
func (w *sftpWriter) str(s string) {
	w.u32(uint32(len(s)))
	w.buf = append(w.buf, s...)
}

type sftpReader struct {
	b   []byte
	off int
}

func (r *sftpReader) u32() (uint32, error) {
	if r.off+4 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint32(r.b[r.off:])
	r.off += 4
	return v, nil
}

func (r *sftpReader) u64() (uint64, error) {
	if r.off+8 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint64(r.b[r.off:])
	r.off += 8
	return v, nil
}

func (r *sftpReader) str() (string, error) {
	u, err := r.u32()
	if err != nil {
		return "", err
	}
	if u > sftpMaxStringBytes || r.off+int(u) > len(r.b) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.b[r.off : r.off+int(u)])
	r.off += int(u)
	return s, nil
}
