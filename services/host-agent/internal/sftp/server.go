package sftp

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/pathsafe"
)

// Authorize is called before each SFTP request; it must return true only when
// the caller's lease is valid and it holds an active files=read or write grant.
type Authorize func() bool

// Server serves the path-confined read-only SFTP v3 subsystem.
type Server struct {
	Root      *pathsafe.Root
	Authorize Authorize
	Audit     *audit.Logger
	Principal string
	Channel   string
	MaxRead   int

	handles map[string]*fileHandle
	nextID  uint64
}

type fileHandle struct {
	kind  byte // 'f' file, 'd' v3 directory, 'l' LISTDIR continuation
	file  *os.File
	first bool // include . and .. in the first directory reply
}

type dirEntry struct {
	name string
	info os.FileInfo
}

// Serve runs the SFTP subsystem until the client closes the channel or a
// protocol violation occurs.
func (s *Server) Serve(r io.Reader, w io.Writer) error {
	s.handles = make(map[string]*fileHandle)
	if s.MaxRead <= 0 || s.MaxRead > 128*1024 {
		s.MaxRead = 128 * 1024
	}
	pr := &packetReader{r: r}
	typ, payload, err := pr.readPacket()
	if err != nil {
		return err
	}
	if typ != fxpInit || len(payload) < 4 {
		s.deny("init_required", "first SFTP packet must be INIT")
		return errors.New("sftp: first packet is not INIT")
	}
	var vw payloadWriter
	vw.byte(fxpVersion)
	vw.u32(3)
	vw.str(listdir)
	vw.str("1")
	if err := writePacket(w, vw.buf); err != nil {
		return err
	}
	defer s.closeAll()
	for {
		typ, payload, err := pr.readPacket()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if typ == fxpInit {
			return s.fatal(w, "unexpected re-INIT")
		}
		rd := &payloadReader{b: payload}
		id, err := rd.u32()
		if err != nil {
			s.deny("short_packet", "request without id")
			return errors.New("sftp: short request")
		}
		if s.Authorize != nil && !s.Authorize() {
			s.deny("not_authorized", "no active read grant or lease")
			_ = writePacket(w, encodeStatus(id, statusPermissionDenied, "permission denied"))
			return errors.New("sftp: unauthorized")
		}
		resp, closeAfter := s.handleRequest(typ, id, rd)
		if resp != nil {
			if err := writePacket(w, resp); err != nil {
				return err
			}
		}
		if closeAfter {
			return nil
		}
	}
}

func (s *Server) deny(code, detail string) {
	if s.Audit != nil {
		s.Audit.Log(audit.Event{Event: "sftp_denied", Code: code, Principal: s.Principal, Channel: s.Channel, Detail: detail})
	}
}

func (s *Server) fatal(w io.Writer, detail string) error {
	s.deny("protocol_error", detail)
	return errors.New("sftp: " + detail)
}

func (s *Server) handleRequest(typ byte, id uint32, rd *payloadReader) (resp []byte, closeAfter bool) {
	switch typ {
	case fxpRealpath:
		path, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad path"), false
		}
		if path == "." || path == "" {
			return encodeName(id, []dirEntry{{name: ".", info: s.rootInfo()}}), false
		}
		rel, err := pathsafe.ValidateRel(path, false)
		if err != nil {
			s.deny("path_invalid", "realpath")
			return encodeStatus(id, statusPermissionDenied, "invalid path"), false
		}
		if _, serr := s.Root.StatDir(rel); serr != nil {
			return encodeStatus(id, statusFromErr(serr), "no such directory"), false
		}
		return encodeName(id, []dirEntry{{name: rel, info: s.rootInfo()}}), false

	case fxpStat, fxpLstat:
		path, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad path"), false
		}
		info, perr := s.lstatRequestPath(path)
		if perr != nil {
			s.deny("path_denied", "stat")
			return encodeStatus(id, statusFromErr(perr), "denied"), false
		}
		return encodeAttrsPacket(id, info), false

	case fxpOpendir, fxpExtended:
		if typ == fxpExtended {
			name, err := rd.str()
			if err != nil {
				return encodeStatus(id, statusBadMessage, "bad extension"), false
			}
			if name != listdir {
				return encodeStatus(id, statusOpUnsupported, "unsupported extension"), false
			}
		}
		path, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad path"), false
		}
		// The first request names a path (root is "."). Only a continuation
		// sends an empty path and the previous page's opaque cursor.
		if typ == fxpExtended && path == "" {
			h, err := rd.str()
			if err != nil || len(rd.rest()) != 0 {
				return encodeStatus(id, statusBadMessage, "bad cursor"), false
			}
			fh := s.handles[h]
			if fh == nil || fh.kind != 'l' {
				return encodeStatus(id, statusFailure, "invalid directory cursor"), false
			}
			return s.listPage(id, fh, h), false
		}
		if typ == fxpExtended && len(rd.rest()) != 0 {
			return encodeStatus(id, statusBadMessage, "bad path"), false
		}
		rel, ok := s.normalizePath(path, true)
		if !ok {
			s.deny("path_invalid", "opendir")
			return encodeStatus(id, statusPermissionDenied, "invalid path"), false
		}
		f, oerr := s.Root.OpenDir(rel)
		if oerr != nil {
			return encodeStatus(id, statusFromErr(oerr), "cannot open directory"), false
		}
		if typ == fxpExtended {
			return s.listPage(id, &fileHandle{kind: 'l', file: f, first: true}, ""), false
		}
		h := s.newHandle(&fileHandle{kind: 'd', file: f, first: true})
		return encodeHandle(id, h), false

	case fxpReaddir:
		h, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad handle"), false
		}
		fh := s.handles[h]
		if fh == nil || fh.kind != 'd' {
			return encodeStatus(id, statusFailure, "invalid directory handle"), false
		}
		packet, _ := s.readDirectory(id, fh)
		return packet, false

	case fxpOpen:
		path, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad path"), false
		}
		pflags, err := rd.u32()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "missing pflags"), false
		}
		if pflags&^uint32(0x1) != 0 {
			// Any write/create/truncate/append/exclusive flag is rejected.
			s.deny("write_attempt", fmt.Sprintf("open pflags=0x%x", pflags))
			return encodeStatus(id, statusPermissionDenied, "read-only SFTP: writes are not allowed"), false
		}
		rel, err := pathsafe.ValidateRel(path, false)
		if err != nil {
			s.deny("path_invalid", "open")
			return encodeStatus(id, statusPermissionDenied, "invalid path"), false
		}
		f, _, oerr := s.Root.OpenRead(rel)
		if oerr != nil {
			return encodeStatus(id, statusFromErr(oerr), "cannot open file"), false
		}
		h := s.newHandle(&fileHandle{kind: 'f', file: f})
		return encodeHandle(id, h), false

	case fxpRead:
		h, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad handle"), false
		}
		off, err := rd.u64()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "missing offset"), false
		}
		length, err := rd.u32()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "missing length"), false
		}
		fh := s.handles[h]
		if fh == nil || fh.kind != 'f' {
			return encodeStatus(id, statusFailure, "invalid file handle"), false
		}
		if length == 0 {
			return encodeStatus(id, statusEOF, "zero-length read"), false
		}
		if int(length) > s.MaxRead {
			s.deny("read_too_large", fmt.Sprintf("read length %d exceeds %d", length, s.MaxRead))
			return encodeStatus(id, statusPermissionDenied, "read length exceeds limit"), false
		}
		if off > uint64(1)<<62 {
			return encodeStatus(id, statusFailure, "offset out of range"), false
		}
		buf := make([]byte, int(length))
		n, rerr := fh.file.ReadAt(buf, int64(off))
		if n > 0 {
			var pw payloadWriter
			pw.byte(fxpData)
			pw.u32(id)
			pw.bytes(buf[:n])
			return pw.buf, false
		}
		if rerr == io.EOF {
			return encodeStatus(id, statusEOF, "end of file"), false
		}
		if rerr != nil {
			return encodeStatus(id, statusFailure, "read failed"), false
		}
		return encodeStatus(id, statusEOF, "end of file"), false

	case fxpFstat:
		h, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad handle"), false
		}
		fh := s.handles[h]
		if fh == nil {
			return encodeStatus(id, statusFailure, "invalid handle"), false
		}
		info, serr := fh.file.Stat()
		if serr != nil {
			return encodeStatus(id, statusFromErr(serr), "stat failed"), false
		}
		return encodeAttrsPacket(id, info), false

	case fxpClose:
		h, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad handle"), false
		}
		if fh := s.handles[h]; fh != nil {
			if fh.file != nil {
				_ = fh.file.Close()
			}
			delete(s.handles, h)
		}
		return encodeStatus(id, statusOK, "ok"), false

	case fxpWrite, fxpSetstat, fxpFsetstat, fxpRemove, fxpMkdir, fxpRmdir, fxpRename, fxpSymlink, fxpReadlink:
		s.deny("unsupported_operation", fmt.Sprintf("request type %d rejected (read-only sftp)", typ))
		return encodeStatus(id, statusPermissionDenied, "operation not permitted on read-only SFTP"), false

	default:
		s.deny("unsupported_packet", fmt.Sprintf("unknown request type %d", typ))
		return encodeStatus(id, statusOpUnsupported, "unsupported operation"), false
	}
}

// Only a partial listing needs a live cursor. EOF, errors and the final
// non-empty page all release the directory here; disconnects use closeAll.
func (s *Server) listPage(id uint32, fh *fileHandle, cursor string) []byte {
	packet, more := s.readDirectory(id, fh)
	if !more {
		_ = fh.file.Close()
		delete(s.handles, cursor)
		cursor = ""
	} else if cursor == "" {
		cursor = s.newHandle(fh)
	}
	if packet[0] != fxpName {
		return packet
	}
	return directoryReply(packet, cursor)
}

// Bound a page by the worst-case entry size and report whether more reads
// are needed. Never consume a name that would not fit in this packet.
func (s *Server) readDirectory(id uint32, fh *fileHandle) (packet []byte, more bool) {
	const page = 256
	const maxEntry = nameOverhead + 2*pathsafe.MaxSegmentBytes
	const maxHeader = 4 + 16 + 1 // cursor string and codec
	const batch = 2048           // bound metadata work before the next authorization check
	const maxScan = 100_000      // entirely filtered pages cannot be reported as EOF
	size := 9                    // NAME, request id and count
	var list []dirEntry
	if fh.first {
		info := s.rootInfo()
		list = append(list, dirEntry{".", info}, dirEntry{"..", info})
		size += nameBytes(".") + nameBytes("..")
		fh.first = false
	}
	for scanned := 0; ; {
		limit := (maxPacketBytes - size - maxHeader) / maxEntry
		if limit == 0 || scanned >= batch && len(list) > 0 {
			return encodeName(id, list), true
		}
		if scanned >= maxScan {
			return encodeStatus(id, statusFailure, "directory scan limit exceeded"), false
		}
		if scanned < batch {
			limit = min(limit, batch-scanned)
		}
		ents, err := fh.file.ReadDir(min(page, limit, maxScan-scanned))
		if err != nil && !errors.Is(err, io.EOF) {
			return encodeStatus(id, statusFailure, "read directory failed"), false
		}
		if len(ents) == 0 {
			if len(list) > 0 {
				return encodeName(id, list), false
			}
			return encodeStatus(id, statusEOF, "end of directory"), false
		}
		scanned += len(ents)
		list = slices.Grow(list, len(ents))
		for _, ent := range ents {
			if !pathsafe.ValidEntryName(ent.Name()) {
				continue
			}
			info, e := ent.Info()
			if e == nil && info.Mode()&os.ModeSymlink == 0 && (info.IsDir() || info.Mode().IsRegular()) {
				list = append(list, dirEntry{ent.Name(), info})
				size += nameBytes(ent.Name())
			}
		}
	}
}

// Empty cursor ends the listing. Only the NAME body is compressed.
func directoryReply(packet []byte, cursor string) []byte {
	body := packet[5:]
	codec := byte(0)
	if len(body) >= 4*1024 {
		var compressed bytes.Buffer
		zw, _ := zlib.NewWriterLevel(&compressed, zlib.BestSpeed)
		_, _ = zw.Write(body)
		_ = zw.Close()
		if compressed.Len() < len(body) {
			codec = 1
			body = compressed.Bytes()
		}
	}
	w := payloadWriter{buf: make([]byte, 0, 10+len(cursor)+len(body))}
	w.byte(fxpExtendedReply)
	w.raw(packet[1:5])
	w.str(cursor)
	w.byte(codec)
	w.raw(body)
	return w.buf
}

func (s *Server) normalizePath(path string, allowRoot bool) (string, bool) {
	if path == "." || path == "" {
		if allowRoot {
			return "", true
		}
		return "", false
	}
	rel, err := pathsafe.ValidateRel(path, allowRoot)
	if err != nil {
		return "", false
	}
	return rel, true
}

func (s *Server) lstatRequestPath(path string) (os.FileInfo, error) {
	if path == "." || path == "" {
		return os.Stat(s.Root.Abs())
	}
	rel, err := pathsafe.ValidateRel(path, false)
	if err != nil {
		return nil, err
	}
	return s.Root.Lstat(rel, false)
}

func (s *Server) rootInfo() os.FileInfo {
	info, err := os.Stat(s.Root.Abs())
	if err != nil {
		return rootFallbackInfo{}
	}
	return info
}

type rootFallbackInfo struct{}

func (rootFallbackInfo) Name() string       { return "." }
func (rootFallbackInfo) Size() int64        { return 0 }
func (rootFallbackInfo) Mode() os.FileMode  { return os.ModeDir | 0o755 }
func (rootFallbackInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (rootFallbackInfo) IsDir() bool        { return true }
func (rootFallbackInfo) Sys() any           { return nil }

func statusFromErr(err error) uint32 {
	var pe *pathsafe.Error
	if errors.As(err, &pe) {
		switch pe.Code {
		case "not_found":
			return statusNoSuchFile
		case "permission_denied", "path_invalid", "symlink_rejected", "not_regular":
			return statusPermissionDenied
		default:
			return statusFailure
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return statusNoSuchFile
	}
	if errors.Is(err, os.ErrPermission) {
		return statusPermissionDenied
	}
	return statusFailure
}

func (s *Server) newHandle(fh *fileHandle) string {
	s.nextID++
	name := fmt.Sprintf("%016x", s.nextID)
	s.handles[name] = fh
	return name
}

func (s *Server) closeAll() {
	for k, fh := range s.handles {
		if fh.file != nil {
			_ = fh.file.Close()
		}
		delete(s.handles, k)
	}
}

func encodeHandle(id uint32, handle string) []byte {
	var w payloadWriter
	w.byte(fxpHandle)
	w.u32(id)
	w.str(handle)
	return w.buf
}

func encodeAttrsPacket(id uint32, info os.FileInfo) []byte {
	var w payloadWriter
	w.byte(fxpAttrs)
	w.u32(id)
	w.attrs(info)
	return w.buf
}

const nameOverhead = 32 // two v3 string lengths and 24 bytes of attributes

func nameBytes(name string) int { return nameOverhead + 2*len(name) }

func encodeName(id uint32, entries []dirEntry) []byte {
	size := 9
	for _, e := range entries {
		size += nameBytes(e.name)
	}
	w := payloadWriter{buf: make([]byte, 0, size)}
	w.byte(fxpName)
	w.u32(id)
	w.u32(uint32(len(entries)))
	for _, e := range entries {
		w.str(e.name)
		w.str(e.name) // v3 longname is display-only; metadata lives in attrs.
		w.attrs(e.info)
	}
	return w.buf
}

func (w *payloadWriter) attrs(info os.FileInfo) {
	w.u32(attrSize | attrPermissions | attrACModTime)
	w.u64(uint64(info.Size()))
	perm := uint32(info.Mode().Perm())
	if info.IsDir() {
		perm |= 0o040000
	} else {
		perm |= 0o100000
	}
	w.u32(perm)
	mt := info.ModTime().Unix()
	if mt < 0 {
		mt = 0
	}
	w.u32(uint32(mt))
	w.u32(uint32(mt))
}

func writePacket(w io.Writer, payload []byte) error {
	write := func(b []byte) error {
		n, err := w.Write(b)
		if err == nil && n != len(b) {
			return io.ErrShortWrite
		}
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := write(hdr[:]); err != nil {
		return err
	}
	// SSH exposes complete channel packets to the reader. Keep one SFTP
	// NAME response but make progress visible during a slow directory read.
	if len(payload) > 0 && (payload[0] == fxpName || payload[0] == fxpExtendedReply) {
		const chunk = 4 * 1024
		for len(payload) > chunk {
			if err := write(payload[:chunk]); err != nil {
				return err
			}
			payload = payload[chunk:]
		}
	}
	return write(payload)
}
