// SPDX-License-Identifier: GPL-3.0-or-later

package sftp

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestStatusIncludesLanguageTag(t *testing.T) {
	// A strict v3 reader expects two SSH strings, even at end of directory.
	want := []byte{101, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 3, 'e', 'o', 'f', 0, 0, 0, 0}
	if !bytes.Equal(encodeStatus(7, statusEOF, "eof"), want) {
		t.Fatal("incomplete SSH_FXP_STATUS response")
	}
}

func listRequest(id uint32, args ...string) []byte {
	var request payloadWriter
	request.byte(fxpExtended)
	request.u32(id)
	request.str("listdir@ownmesh.test")
	for _, arg := range args {
		request.str(arg)
	}
	return request.buf
}

func TestDirectoryExtensionAdvertisedAndAuthorized(t *testing.T) {
	var in, out bytes.Buffer
	for _, packet := range [][]byte{{fxpInit, 0, 0, 0, 3}, listRequest(8, ".")} {
		if err := writePacket(&in, packet); err != nil {
			t.Fatal(err)
		}
	}
	server := Server{Authorize: func() bool { return false }}
	if server.Serve(&in, &out) == nil {
		t.Fatal("extension bypassed revocation")
	}
	wire := packetReader{r: &out}
	typ, data, err := wire.readPacket()
	version := payloadReader{b: data}
	v, _ := version.u32()
	name, _ := version.str()
	value, _ := version.str()
	if err != nil || typ != fxpVersion || v != 3 || name != "listdir@ownmesh.test" || value != "1" {
		t.Fatal("missing extension in SFTP v3 negotiation")
	}
	typ, data, err = wire.readPacket()
	if err != nil || typ != fxpStatus || len(data) < 8 || binary.BigEndian.Uint32(data[4:]) != statusPermissionDenied {
		t.Fatal("expected ordinary permission denial")
	}
}

type packetSink struct {
	bytes.Buffer
	writes, maxWrite, shortAt int
}

func (s *packetSink) Write(b []byte) (int, error) {
	s.writes++
	s.maxWrite = max(s.maxWrite, len(b))
	if s.writes == s.shortAt {
		b = b[:len(b)-1]
	}
	return s.Buffer.Write(b)
}

func TestNamePacketProgress(t *testing.T) {
	for _, typ := range []byte{fxpName, fxpExtendedReply} {
		checkPacketProgress(t, typ)
	}
}

func checkPacketProgress(t *testing.T, typ byte) {
	t.Helper()
	payload := bytes.Repeat([]byte("directory"), 6800)
	payload[0] = typ
	var sink packetSink
	if err := writePacket(&sink, payload); err != nil {
		t.Fatal(err)
	}
	got := sink.Bytes()
	if sink.maxWrite > 4*1024 || len(got) != 4+len(payload) ||
		int(binary.BigEndian.Uint32(got)) != len(payload) || !bytes.Equal(got[4:], payload) {
		t.Fatalf("NAME framing changed or write too large: %d bytes, largest write %d", len(got), sink.maxWrite)
	}
	for _, shortAt := range []int{1, 3, sink.writes} {
		short := packetSink{shortAt: shortAt}
		if err := writePacket(&short, payload); err != io.ErrShortWrite || short.writes != shortAt {
			t.Fatalf("short write %d: got %v after %d writes", shortAt, err, short.writes)
		}
	}
}
