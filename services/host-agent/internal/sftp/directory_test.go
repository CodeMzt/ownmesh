// SPDX-License-Identifier: GPL-3.0-or-later

package sftp

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ownmesh/services/host-agent/internal/pathsafe"
)

// A large photo folder must be enumerable in bounded replies. Keep the
// exact number of round trips visible in regressions on high-latency links.
func TestPhotoDirectoryBatches(t *testing.T) {
	t.Run("album", func(t *testing.T) {
		checkDirectoryBatches(t, "Photo ", 1024, 1)
	})
	t.Run("long UTF-8 names", func(t *testing.T) {
		// A full 240-byte name fills a 512-byte v3 entry. Even two
		// pages would exceed the packet limit with the NAME header.
		checkDirectoryBatches(t, strings.Repeat("图", 76)+"page", 513, 3)
	})
}

func checkDirectoryBatches(t *testing.T, prefix string, files, maxBatches int) {
	root := t.TempDir()
	for i := 0; i < files; i++ {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("%s%04d.jpg", prefix, i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := pathsafe.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s := Server{Root: r, handles: map[string]*fileHandle{}}
	defer s.closeAll()
	request := func(kind byte, args ...string) []byte {
		var w payloadWriter
		for _, arg := range args {
			w.str(arg)
		}
		b, _ := s.handleRequest(kind, 1, &payloadReader{b: w.buf})
		if len(b) > maxPacketBytes {
			t.Fatalf("oversized %d-byte reply", len(b))
		}
		return b
	}
	h := request(fxpOpendir, ".")
	if h[0] != fxpHandle {
		t.Fatal("open failed")
	}
	handle := string(h[9:])
	count, batches := 0, 0
	var cursor string
	for {
		packet := request(fxpReaddir, handle)
		if packet[0] == fxpStatus && binary.BigEndian.Uint32(packet[5:9]) == statusEOF {
			break
		}
		if packet[0] != fxpName {
			t.Fatal("read failed")
		}
		// Each page, including the last short page, is independently decodable.
		var reply []byte
		if batches == 0 {
			reply = request(fxpExtended, listdir, ".")
		} else if cursor != "" {
			reply = request(fxpExtended, listdir, "", cursor)
		}
		if len(reply) < 10 {
			t.Fatal("missing LISTDIR page")
		}
		if len(reply) > maxPacketBytes || reply[0] != fxpExtendedReply || !bytes.Equal(reply[1:5], packet[1:5]) {
			t.Fatal("bad extended reply header")
		}
		page := payloadReader{b: reply[5:]}
		cursor, err = page.str()
		if err != nil || len(page.b) <= page.off {
			t.Fatal("bad cursor")
		}
		codec := page.b[page.off]
		body := page.b[page.off+1:]
		if codec == 1 {
			zr, err := zlib.NewReader(bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			body, err = io.ReadAll(io.LimitReader(zr, maxPacketBytes+1))
			if err != nil || zr.Close() != nil || len(reply) >= len(packet) {
				t.Fatal("invalid or ineffective compression")
			}
		} else if codec != 0 || len(packet[5:]) >= 4096 {
			t.Fatal("expected compressed album or raw short page")
		}
		if !bytes.Equal(body, packet[5:]) {
			t.Fatal("compressed directory changed names or metadata")
		}
		// In v3 the display name is still required; fabricating a listing
		// adds wire bytes and suggests a bogus owner and timestamp.
		if cap(packet) != len(packet) {
			t.Fatalf("oversized NAME buffer: len=%d cap=%d", len(packet), cap(packet))
		}
		reader := payloadReader{b: packet[9:]}
		name, err := reader.str()
		if err != nil {
			t.Fatal(err)
		}
		display, err := reader.str()
		if err != nil || display != name {
			t.Fatal("expected the unadorned v3 display name")
		}
		flags, err := reader.u32()
		if err != nil || flags != attrSize|attrPermissions|attrACModTime {
			t.Fatalf("unexpected directory attribute flags: %#x", flags)
		}
		n := int(binary.BigEndian.Uint32(packet[5:9]))
		if n < 1 || count+n > files+2 {
			t.Fatal("empty or duplicate batch")
		}
		count += n
		batches++
	}
	t.Logf("directory returned %d names in %d batches", count, batches)
	if count != files+2 || batches > maxBatches {
		t.Fatalf("rows=%d requests=%d", count, batches)
	}
	request(fxpClose, handle)
	if cursor != "" || len(s.handles) != 0 {
		t.Fatal("directory left open")
	}
	if batches > 1 {
		checkRevokedContinuation(t, r)
	}
}

func checkRevokedContinuation(t *testing.T, root *pathsafe.Root) {
	t.Helper()
	var in, out bytes.Buffer
	s := Server{Root: root}
	s.Authorize = func() bool { return len(s.handles) == 0 }
	for _, packet := range [][]byte{{fxpInit, 0, 0, 0, 3}, listRequest(1, "."), listRequest(2, "", "revoked")} {
		if err := writePacket(&in, packet); err != nil {
			t.Fatal(err)
		}
	}
	if s.Serve(&in, &out) == nil || len(s.handles) != 0 {
		t.Fatal("revocation must stop the stream and close its pending directory")
	}
	pr := packetReader{r: &out}
	_, _, _ = pr.readPacket() // VERSION
	if typ, _, err := pr.readPacket(); err != nil || typ != fxpExtendedReply {
		t.Fatal("missing first page")
	}
	typ, data, err := pr.readPacket()
	if err != nil || typ != fxpStatus || len(data) < 8 || binary.BigEndian.Uint32(data[4:]) != statusPermissionDenied {
		t.Fatal("next page bypassed authorization")
	}
}

func TestReadDirectoryExtension(t *testing.T) {
	root, err := pathsafe.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	s := Server{Root: root, handles: make(map[string]*fileHandle)}
	defer s.closeAll()
	request := func(typ byte, args ...string) []byte {
		var w payloadWriter
		for _, arg := range args {
			w.str(arg)
		}
		out, _ := s.handleRequest(typ, 7, &payloadReader{b: w.buf})
		return out
	}
	h := request(fxpOpendir, ".")
	if h[0] != fxpHandle {
		t.Fatal("open directory")
	}
	handle := string(h[9:])
	file := s.newHandle(&fileHandle{kind: 'f'})
	status := func(reply []byte, want uint32) {
		t.Helper()
		if reply[0] != fxpStatus || binary.BigEndian.Uint32(reply[5:9]) != want {
			t.Fatalf("expected status %d", want)
		}
	}
	status(request(fxpExtended, "unknown", handle), statusOpUnsupported)
	status(request(fxpExtended, listdir, "", file), statusFailure)
	status(request(fxpExtended, listdir, "", handle), statusFailure)
	status(request(fxpExtended, listdir, ".", "extra"), statusBadMessage)
	status(request(fxpExtended, listdir, ".."), statusPermissionDenied)
	status(request(fxpExtended, listdir, ""), statusBadMessage)
	page := request(fxpExtended, listdir, ".")
	if page[0] != fxpExtendedReply || binary.BigEndian.Uint32(page[5:9]) != 0 ||
		page[9] != 0 || binary.BigEndian.Uint32(page[10:14]) != 2 {
		t.Fatal("small directory should use a single uncompressed extension reply")
	}
	if len(s.handles) != 2 {
		t.Fatal("unexpected cursor left open")
	}
}
