package sftp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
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
	kind    byte // 'f' file, 'd' directory
	file    *os.File
	info    os.FileInfo
	entries []dirEntry
	pos     int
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
			s.deny("path_invalid", "realpath: "+path)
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
			s.deny("path_denied", fmt.Sprintf("stat %q: %v", path, perr))
			return encodeStatus(id, statusFromErr(perr), "denied"), false
		}
		return encodeAttrsPacket(id, info), false

	case fxpOpendir:
		path, err := rd.str()
		if err != nil {
			return encodeStatus(id, statusBadMessage, "bad path"), false
		}
		rel, ok := s.normalizePath(path, true)
		if !ok {
			s.deny("path_invalid", "opendir: "+path)
			return encodeStatus(id, statusPermissionDenied, "invalid path"), false
		}
		f, oerr := s.Root.OpenDir(rel)
		if oerr != nil {
			return encodeStatus(id, statusFromErr(oerr), "cannot open directory"), false
		}
		ents, rerr := f.ReadDir(-1)
		_ = f.Close()
		if rerr != nil {
			return encodeStatus(id, statusFailure, "read directory failed"), false
		}
		rootInfo := s.rootInfo()
		list := make([]dirEntry, 0, len(ents)+2)
		list = append(list, dirEntry{name: ".", info: rootInfo}, dirEntry{name: "..", info: rootInfo})
		for _, ent := range ents {
			name := ent.Name()
			if !pathsafe.ValidEntryName(name) {
				continue
			}
			info, ierr := ent.Info()
			if ierr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				continue
			}
			list = append(list, dirEntry{name: name, info: info})
		}
		h := s.newHandle(&fileHandle{kind: 'd', entries: list})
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
		if fh.pos >= len(fh.entries) {
			return encodeStatus(id, statusEOF, "end of directory"), false
		}
		end := fh.pos + 64
		if end > len(fh.entries) {
			end = len(fh.entries)
		}
		batch := fh.entries[fh.pos:end]
		fh.pos = end
		return encodeName(id, batch), false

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
			s.deny("write_attempt", fmt.Sprintf("open %q pflags=0x%x", path, pflags))
			return encodeStatus(id, statusPermissionDenied, "read-only SFTP: writes are not allowed"), false
		}
		rel, err := pathsafe.ValidateRel(path, false)
		if err != nil {
			s.deny("path_invalid", "open: "+path)
			return encodeStatus(id, statusPermissionDenied, "invalid path"), false
		}
		f, info, oerr := s.Root.OpenRead(rel)
		if oerr != nil {
			return encodeStatus(id, statusFromErr(oerr), "cannot open file"), false
		}
		h := s.newHandle(&fileHandle{kind: 'f', file: f, info: info})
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
		info := fh.info
		if fh.kind == 'f' {
			if st, serr := fh.file.Stat(); serr == nil {
				info = st
			}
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
	w.raw(encodeAttrs(info))
	return w.buf
}

func encodeName(id uint32, entries []dirEntry) []byte {
	var w payloadWriter
	w.byte(fxpName)
	w.u32(id)
	w.u32(uint32(len(entries)))
	for _, e := range entries {
		w.str(e.name)
		w.str(longName(e.name, e.info))
		w.raw(encodeAttrs(e.info))
	}
	return w.buf
}

func encodeAttrs(info os.FileInfo) []byte {
	var w payloadWriter
	w.u32(attrSize | attrUIDGID | attrPermissions | attrACModTime)
	w.u64(uint64(info.Size()))
	w.u32(0)
	w.u32(0)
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
	return w.buf
}

func longName(name string, info os.FileInfo) string {
	mode := info.Mode().Perm()
	prefix := "-"
	if info.IsDir() {
		prefix = "d"
	}
	var b strings.Builder
	b.WriteString(prefix)
	bits := []struct {
		bit os.FileMode
		ch  byte
	}{{0o400, 'r'}, {0o200, 'w'}, {0o100, 'x'}, {0o040, 'r'}, {0o020, 'w'}, {0o010, 'x'}, {0o004, 'r'}, {0o002, 'w'}, {0o001, 'x'}}
	for _, x := range bits {
		if mode&x.bit != 0 {
			b.WriteByte(x.ch)
		} else {
			b.WriteByte('-')
		}
	}
	fmt.Fprintf(&b, " 1 ownmesh ownmesh %d Jan  1 00:00 %s", info.Size(), name)
	return b.String()
}

func writePacket(w io.Writer, payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
