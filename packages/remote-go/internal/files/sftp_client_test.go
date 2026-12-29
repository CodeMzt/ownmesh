// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"testing"
)

type fakeSFTPEntry struct {
	name  string
	size  uint64
	mode  uint32
	mtime uint32
	ext   [][2]string
}

type fakeSFTPServer struct {
	version    uint32
	batches    [][]fakeSFTPEntry
	errCode    uint32 // non-zero returns status on opendir
	badID      bool
	extensions []byte
	nameReply  func([]byte) []byte

	sawInit    bool
	sawOpendir []string
	sawReaddir int
	sawClose   int
	gotOps     []byte
}

func startFakeSFTP(t *testing.T, srv *fakeSFTPServer) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	if srv.version == 0 {
		srv.version = sftpVersion
	}
	go func() {
		defer server.Close()
		readPkt := func() (byte, []byte, error) {
			var hdr [4]byte
			if _, err := io.ReadFull(server, hdr[:]); err != nil {
				return 0, nil, err
			}
			n := binary.BigEndian.Uint32(hdr[:])
			buf := make([]byte, n)
			if _, err := io.ReadFull(server, buf); err != nil {
				return 0, nil, err
			}
			return buf[0], buf[1:], nil
		}
		writePkt := func(payload []byte) error {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
			if _, err := server.Write(hdr[:]); err != nil {
				return err
			}
			_, err := server.Write(payload)
			return err
		}
		batchIdx := 0
		for {
			typ, payload, err := readPkt()
			if err != nil {
				return
			}
			srv.gotOps = append(srv.gotOps, typ)
			switch typ {
			case fxpInit:
				srv.sawInit = true
				var w sftpWriter
				w.byte(fxpVersion)
				w.u32(srv.version)
				w.buf = append(w.buf, srv.extensions...)
				if err := writePkt(w.buf); err != nil {
					return
				}
			case fxpOpendir:
				rd := sftpReader{b: payload}
				id, _ := rd.u32()
				path, _ := rd.str()
				srv.sawOpendir = append(srv.sawOpendir, path)
				if srv.badID {
					id++
				}
				var w sftpWriter
				if srv.errCode != 0 {
					w.byte(fxpStatus)
					w.u32(id)
					w.u32(srv.errCode)
					w.str("error")
					w.str("")
				} else {
					w.byte(fxpHandle)
					w.u32(id)
					w.str("h1")
				}
				if err := writePkt(w.buf); err != nil {
					return
				}
			case fxpReaddir, fxpExtended:
				srv.sawReaddir++
				rd := sftpReader{b: payload}
				id, _ := rd.u32()
				if typ == fxpExtended {
					name, err := rd.str()
					if err != nil || name != "listdir@ownmesh.test" {
						return
					}
					path, err := rd.str()
					if err != nil || (batchIdx == 0) != (path != "") {
						return
					}
					if path == "" {
						if cursor, err := rd.str(); err != nil || cursor != "next" {
							return
						}
					} else {
						srv.sawOpendir = append(srv.sawOpendir, path)
					}
				} else if handle, err := rd.str(); err != nil || handle != "h1" {
					return
				}
				if rd.off != len(payload) {
					return
				}
				var w sftpWriter
				if batchIdx >= len(srv.batches) {
					w.byte(fxpStatus)
					w.u32(id)
					w.u32(sftpStatusEOF)
					w.str("eof")
					w.str("")
				} else {
					batch := srv.batches[batchIdx]
					batchIdx++
					w.byte(fxpName)
					w.u32(id)
					w.u32(uint32(len(batch)))
					for _, e := range batch {
						w.str(e.name)
						w.str("long " + e.name)
						flags := uint32(sftpAttrSize | sftpAttrUIDGID | sftpAttrPermissions | sftpAttrACModTime)
						if len(e.ext) > 0 {
							flags |= sftpAttrExtended
						}
						w.u32(flags)
						var sbuf [8]byte
						binary.BigEndian.PutUint64(sbuf[:], e.size)
						w.buf = append(w.buf, sbuf[:]...)
						w.u32(0)
						w.u32(0)
						w.u32(e.mode)
						w.u32(e.mtime)
						w.u32(e.mtime)
						if len(e.ext) > 0 {
							w.u32(uint32(len(e.ext)))
							for _, kv := range e.ext {
								w.str(kv[0])
								w.str(kv[1])
							}
						}
					}
					if srv.nameReply != nil {
						w.buf = srv.nameReply(w.buf)
					}
				}
				if err := writePkt(w.buf); err != nil {
					return
				}
			case fxpClose:
				srv.sawClose++
				rd := sftpReader{b: payload}
				id, _ := rd.u32()
				_, _ = rd.str()
				var w sftpWriter
				w.byte(fxpStatus)
				w.u32(id)
				w.u32(sftpStatusOK)
				w.str("ok")
				w.str("")
				if err := writePkt(w.buf); err != nil {
					return
				}
			default:
				return
			}
		}
	}()
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func readdirExtensions(version string) []byte {
	var w sftpWriter
	w.str("unrelated@example.test")
	w.str("1")
	w.str("listdir@ownmesh.test")
	w.str(version)
	return w.buf
}

func compressNames(body []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(body)
	_ = zw.Close()
	return buf.Bytes()
}

func TestSFTPReadDirNegotiatedBatches(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		t.Run("version-"+version, func(t *testing.T) {
			srv := &fakeSFTPServer{extensions: readdirExtensions(version), batches: [][]fakeSFTPEntry{
				{{name: "照片.jpg", size: 99, mtime: 42}, {name: ".ssh"}, {name: "x/y"}, {name: "link", mode: sftpModeSymlink}},
				{{name: "Docs", mode: sftpModeDir}},
			}}
			ops := []byte{fxpInit, fxpOpendir, fxpReaddir, fxpReaddir, fxpReaddir, fxpClose}
			if version == "1" {
				ops = []byte{fxpInit, fxpExtended, fxpExtended}
				srv.nameReply = func(name []byte) []byte {
					h := sftpWriter{buf: append([]byte{fxpExtendedReply}, name[1:5]...)}
					if srv.sawReaddir == 1 {
						h.str("next")
						return append(append(h.buf, 1), compressNames(name[5:])...)
					}
					h.str("")
					return append(append(h.buf, 0), name[5:]...)
				}
			}
			got, err := NewSFTPClient(startFakeSFTP(t, srv)).ReadDir("Photos")
			want := []DirEntry{
				{Name: "Docs", Kind: "dir", IsDirectory: true},
				{Name: "照片.jpg", Kind: "file", Size: 99, Mtime: 42},
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("entries = %+v, err = %v", got, err)
			}
			if !bytes.Equal(srv.gotOps, ops) || !reflect.DeepEqual(srv.sawOpendir, []string{"Photos"}) {
				t.Fatalf("unexpected operations %v", srv.gotOps)
			}
		})
	}
}

func TestSFTPReadDirRejectsMalformedBatches(t *testing.T) {
	// A compressed body exactly fills the v3 packet budget after type and ID.
	raw := make([]byte, sftpMaxPacketBytes-5)
	if decoded, err := decodeNameBody(append([]byte{1}, compressNames(raw)...)); err != nil || len(decoded) != len(raw) {
		t.Fatalf("maximum body: %d bytes, %v", len(decoded), err)
	}
	oversized := append([]byte{1}, compressNames(append(raw, 0))...)
	if _, err := decodeNameBody(oversized); CodeOf(err) != CodeSFTPProtocolError {
		t.Fatalf("oversized body reached NAME parser: %v", err)
	}
	encoded := compressNames([]byte{0, 0, 0, 0})
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{"missing codec", nil},
		{"truncated cursor", []byte{0, 0, 0, 2, 'x'}},
		{"bad codec", []byte{2, 0, 0, 0, 0}},
		{"truncated", append([]byte{1}, encoded[:len(encoded)-1]...)},
		{"trailing zlib", append(append([]byte{1}, encoded...), 0)},
		{"trailing names", append([]byte{1}, compressNames([]byte{0, 0, 0, 0, 0})...)},
		{"oversized", oversized},
		{"bad count", []byte{0, 0xff, 0xff, 0xff, 0xff}},
		{"bad id", []byte{0, 0, 0, 0, 0}},
		{"not negotiated", []byte{0, 0, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &fakeSFTPServer{
				extensions: readdirExtensions("1"),
				batches:    [][]fakeSFTPEntry{{{name: "ignored"}}},
				nameReply: func(name []byte) []byte {
					h := append([]byte{fxpExtendedReply}, name[1:5]...)
					if tc.name == "bad id" {
						h[4]++
					}
					if tc.name != "truncated cursor" {
						h = append(h, 0, 0, 0, 0)
					}
					return append(h, tc.reply...)
				},
			}
			if tc.name == "not negotiated" {
				srv.extensions = nil
			}
			_, err := NewSFTPClient(startFakeSFTP(t, srv)).ReadDir(".")
			if CodeOf(err) != CodeSFTPProtocolError || (srv.sawClose == 1) != (tc.name == "not negotiated") {
				t.Fatalf("invalid reply: %v, close count %d", err, srv.sawClose)
			}
		})
	}
}

func TestSFTPReadDirMultiBatchAndFiltering(t *testing.T) {
	srv := &fakeSFTPServer{
		batches: [][]fakeSFTPEntry{
			{
				{name: ".", mode: sftpModeDir | 0o755},
				{name: "..", mode: sftpModeDir | 0o755},
				{name: "zebra.txt", size: 42, mode: sftpModeRegular | 0o644, mtime: 1000},
				{name: ".ssh", mode: sftpModeDir | 0o700},
				{name: ".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef", size: 9, mode: sftpModeRegular | 0o600},
				{name: ".ownmesh-trash", mode: sftpModeDir | 0o700},
				{name: "link", size: 5, mode: sftpModeSymlink | 0o777},
			},
			{
				{name: "Docs", size: 0, mode: sftpModeDir | 0o755, mtime: 2000, ext: [][2]string{{"k", "v"}}},
				{name: "alpha.bin", size: 128, mode: sftpModeRegular | 0o640, mtime: 1500},
			},
		},
	}
	conn := startFakeSFTP(t, srv)
	c := NewSFTPClient(conn)
	got, err := c.ReadDir("Shared/Folder")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	want := []DirEntry{
		{Name: "Docs", Kind: "dir", IsDirectory: true, Size: 0, Mtime: 2000},
		{Name: "alpha.bin", Kind: "file", IsDirectory: false, Size: 128, Mtime: 1500},
		{Name: "zebra.txt", Kind: "file", IsDirectory: false, Size: 42, Mtime: 1000},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %+v, want %+v", got, want)
	}
	if !srv.sawInit || !reflect.DeepEqual(srv.sawOpendir, []string{"Shared/Folder"}) || srv.sawReaddir != 3 || srv.sawClose != 1 {
		t.Fatalf("unexpected server trace: init=%v opendir=%v readdir=%d close=%d", srv.sawInit, srv.sawOpendir, srv.sawReaddir, srv.sawClose)
	}
	wantOps := []byte{fxpInit, fxpOpendir, fxpReaddir, fxpReaddir, fxpReaddir, fxpClose}
	if !bytes.Equal(srv.gotOps, wantOps) {
		t.Fatalf("ops = %v, want %v", srv.gotOps, wantOps)
	}
}

func TestSFTPReadDirRootAndRejections(t *testing.T) {
	// Root "" and "." both map to "." on wire.
	for _, input := range []string{"", "."} {
		srv := &fakeSFTPServer{}
		conn := startFakeSFTP(t, srv)
		ents, err := NewSFTPClient(conn).ReadDir(input)
		if err != nil || len(ents) != 0 {
			t.Fatalf("ReadDir(%q) = %+v, err=%v", input, ents, err)
		}
		if !reflect.DeepEqual(srv.sawOpendir, []string{"."}) {
			t.Fatalf("ReadDir(%q) wire path = %v, want [.]", input, srv.sawOpendir)
		}
	}

	// Unsafe paths fail before sending a single byte.
	for _, bad := range []string{
		"..", "../secret", "a/../b", "/etc", "a\\b", ".ssh", "sub/.ssh",
		".ownmesh-part-01234567-89ab-cdef-0123-456789abcdef", ".ownmesh-trash", "a/./b",
	} {
		var buf bytes.Buffer
		_, err := NewSFTPClient(&buf).ReadDir(bad)
		if CodeOf(err) != CodePathInvalid {
			t.Errorf("ReadDir(%q) err = %v, want %s", bad, err, CodePathInvalid)
		}
		if buf.Len() != 0 {
			t.Errorf("ReadDir(%q) wrote %d bytes on invalid path", bad, buf.Len())
		}
	}

	// Server status mappings and protocol errors.
	cases := []struct {
		name string
		srv  fakeSFTPServer
		code string
	}{
		{"not found", fakeSFTPServer{errCode: sftpStatusNoSuchFile}, CodeSFTPNotFound},
		{"permission denied", fakeSFTPServer{errCode: sftpStatusPermissionDenied}, CodeSFTPPermissionDenied},
		{"bad version", fakeSFTPServer{version: 2}, CodeSFTPUnsupported},
		{"response id mismatch", fakeSFTPServer{badID: true}, CodeSFTPProtocolError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.srv
			conn := startFakeSFTP(t, &s)
			_, err := NewSFTPClient(conn).ReadDir("Docs")
			if CodeOf(err) != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
}
