// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"testing"
)

const (
	testChallengeHex = "00112233445566778899aabbccddeeff"
	testCredential   = "pass1234"
)

func testChallenge() []byte {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(i * 0x11)
	}
	return b
}

// fakeConn is a synchronous in-memory duplex stream: the client reads from
// serverIn and writes to clientOut.
type fakeConn struct {
	serverIn  bytes.Buffer
	clientOut bytes.Buffer
}

func (f *fakeConn) Read(p []byte) (int, error)  { return f.serverIn.Read(p) }
func (f *fakeConn) Write(p []byte) (int, error) { return f.clientOut.Write(p) }

func (f *fakeConn) send(b []byte) {
	f.serverIn.Write(b)
}

func (f *fakeConn) takeOut() []byte {
	b := append([]byte(nil), f.clientOut.Bytes()...)
	f.clientOut.Reset()
	return b
}

func credProvider(cred string, calls *int) func() ([]byte, error) {
	return func() ([]byte, error) {
		if calls != nil {
			*calls++
		}
		return []byte(cred), nil
	}
}

func encodeServerInit(w, h int, pf PixelFormat, name []byte, declaredLen int) []byte {
	var b bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(w))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(h))
	b.Write(hdr[:])
	p := pf.Marshal()
	b.Write(p[:])
	var nl [4]byte
	binary.BigEndian.PutUint32(nl[:], uint32(declaredLen))
	b.Write(nl[:])
	b.Write(name)
	return b.Bytes()
}

func handshakeTranscript(secTypes []byte, result uint32, failReason string, serverInit []byte) []byte {
	var b bytes.Buffer
	b.WriteString(ProtocolVersionString)
	if secTypes == nil {
		// 0 types + u32 reason length + reason
		b.WriteByte(0)
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(failReason)))
		b.Write(l[:])
		b.WriteString(failReason)
		return b.Bytes()
	}
	b.WriteByte(byte(len(secTypes)))
	b.Write(secTypes)
	b.Write(testChallenge())
	var rb [4]byte
	binary.BigEndian.PutUint32(rb[:], result)
	b.Write(rb[:])
	if result != SecurityResultOK && failReason != "" {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(failReason)))
		b.Write(l[:])
		b.WriteString(failReason)
	}
	if result == SecurityResultOK {
		b.Write(serverInit)
	}
	return b.Bytes()
}

func defaultServerInit() []byte {
	return encodeServerInit(64, 48, CanonicalPixelFormat(), []byte("Test Desktop"), 12)
}

func newTestClient(secTypes []byte, result uint32, failReason string, init []byte, opts Options) (*Client, *fakeConn) {
	conn := &fakeConn{}
	conn.send(handshakeTranscript(secTypes, result, failReason, init))
	if opts.Credential == nil {
		opts.Credential = credProvider(testCredential, nil)
	}
	return NewClient(conn, opts), conn
}

func controlPolicy(control, clipboard bool) Policy {
	if control {
		return Policy{Remote: "control", Clipboard: clipboard}
	}
	return Policy{Remote: "view", Clipboard: clipboard}
}

func mustHandshake(t *testing.T, opts Options) (*Client, *fakeConn, *ServerInit) {
	t.Helper()
	c, conn := newTestClient([]byte{SecurityTypeNone, SecurityTypeVncAuth}, SecurityResultOK, "", defaultServerInit(), opts)
	init, err := c.Handshake()
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	return c, conn, init
}

// --- Server message builders ---

func u16b(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return b[:]
}

func u32b(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func rectHeader(x, y, w, h int, enc int32) []byte {
	var b [12]byte
	binary.BigEndian.PutUint16(b[0:2], uint16(x))
	binary.BigEndian.PutUint16(b[2:4], uint16(y))
	binary.BigEndian.PutUint16(b[4:6], uint16(w))
	binary.BigEndian.PutUint16(b[6:8], uint16(h))
	binary.BigEndian.PutUint32(b[8:12], uint32(enc))
	return b[:]
}

func fbUpdate(rects ...[]byte) []byte {
	var b bytes.Buffer
	b.WriteByte(ServerMsgFramebufferUpdate)
	b.WriteByte(0)
	b.Write(u16b(uint16(len(rects))))
	for _, r := range rects {
		b.Write(r)
	}
	return b.Bytes()
}

// fbUpdateMulti builds a FramebufferUpdate for count rectangles whose encoded
// bytes are concatenated in stream.
func fbUpdateMulti(count int, stream []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(ServerMsgFramebufferUpdate)
	b.WriteByte(0)
	b.Write(u16b(uint16(count)))
	b.Write(stream)
	return b.Bytes()
}

func rawRect(x, y, w, h int, pixels []byte) []byte {
	var b bytes.Buffer
	b.Write(rectHeader(x, y, w, h, EncodingRaw))
	b.Write(pixels)
	return b.Bytes()
}

func copyRectMsg(x, y, w, h, sx, sy int) []byte {
	var b bytes.Buffer
	b.Write(rectHeader(x, y, w, h, EncodingCopyRect))
	b.Write(u16b(uint16(sx)))
	b.Write(u16b(uint16(sy)))
	return b.Bytes()
}

// canonPixel returns canonical little-endian [B,G,R,0] for an RGB colour.
func canonPixel(r, g, b byte) []byte { return []byte{b, g, r, 0} }

// rgbToPixelData builds canonical 4-byte pixels from a list of RGB triples.
func rgbToPixelData(rgbs ...[3]byte) []byte {
	out := make([]byte, 0, len(rgbs)*4)
	for _, c := range rgbs {
		out = append(out, c[2], c[1], c[0], 0)
	}
	return out
}

// --- Tight encoding helpers for synthetic server frames ---

// tightEncoder produces Tight basic-compression payloads with a persistent
// zlib stream (Z_SYNC_FLUSH segments) like TigerVNC/TightVNC encoders.
type tightEncoder struct {
	buf bytes.Buffer
	zw  *zlib.Writer
	n   int
}

func newTightEncoder(level int) *tightEncoder {
	e := &tightEncoder{}
	zw, err := zlib.NewWriterLevel(&e.buf, level)
	if err != nil {
		panic(err)
	}
	e.zw = zw
	return e
}

// segment compresses data and returns the bytes produced since the last
// segment (the first segment includes the zlib header).
func (e *tightEncoder) segment(data []byte) []byte {
	start := e.buf.Len()
	if _, err := e.zw.Write(data); err != nil {
		panic(err)
	}
	if err := e.zw.Flush(); err != nil {
		panic(err)
	}
	out := append([]byte(nil), e.buf.Bytes()[start:]...)
	return out
}

func compactLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x4000 {
		return []byte{byte(n&0x7f) | 0x80, byte(n >> 7)}
	}
	return []byte{byte(n&0x7f) | 0x80, byte((n>>7)&0x7f) | 0x80, byte(n >> 14)}
}

func compressedBasicPayload(seg []byte) []byte {
	out := append([]byte(nil), compactLength(len(seg))...)
	return append(out, seg...)
}

func zlibSegment(data []byte) []byte {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write(data)
	_ = zw.Close()
	return buf.Bytes()
}

// parseClientMessages parses a stream of client-to-server RFB messages and
// returns their type bytes and raw message slices. Used to assert exact wire
// bytes and the absence of EnableContinuousUpdates (150).
func parseClientMessages(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var msgs [][]byte
	r := bytes.NewReader(b)
	for r.Len() > 0 {
		typ, _ := r.ReadByte()
		rest := b[len(b)-r.Len():]
		switch typ {
		case ClientMsgSetPixelFormat:
			need := 19
			if r.Len() < need {
				t.Fatalf("truncated SetPixelFormat")
			}
			msg := append([]byte{typ}, rest[:need]...)
			_, _ = r.Seek(int64(need), io.SeekCurrent)
			msgs = append(msgs, msg)
		case ClientMsgSetEncodings:
			if r.Len() < 3 {
				t.Fatalf("truncated SetEncodings")
			}
			hdr := make([]byte, 3)
			_, _ = io.ReadFull(r, hdr)
			count := int(binary.BigEndian.Uint16(hdr[1:3]))
			body := make([]byte, count*4)
			if _, err := io.ReadFull(r, body); err != nil {
				t.Fatalf("truncated SetEncodings body")
			}
			msg := append([]byte{typ}, hdr...)
			msg = append(msg, body...)
			msgs = append(msgs, msg)
		case ClientMsgFramebufferUpdateRequest:
			body := make([]byte, 9)
			if _, err := io.ReadFull(r, body); err != nil {
				t.Fatalf("truncated FramebufferUpdateRequest")
			}
			msgs = append(msgs, append([]byte{typ}, body...))
		case ClientMsgKeyEvent:
			body := make([]byte, 7)
			if _, err := io.ReadFull(r, body); err != nil {
				t.Fatalf("truncated KeyEvent")
			}
			msgs = append(msgs, append([]byte{typ}, body...))
		case ClientMsgPointerEvent:
			body := make([]byte, 5)
			if _, err := io.ReadFull(r, body); err != nil {
				t.Fatalf("truncated PointerEvent")
			}
			msgs = append(msgs, append([]byte{typ}, body...))
		case ClientMsgClientCutText:
			body := make([]byte, 7)
			if _, err := io.ReadFull(r, body); err != nil {
				t.Fatalf("truncated ClientCutText")
			}
			l := int32(binary.BigEndian.Uint32(body[3:7]))
			var data []byte
			if l >= 0 {
				data = make([]byte, l)
				if _, err := io.ReadFull(r, data); err != nil {
					t.Fatalf("truncated ClientCutText data")
				}
			} else {
				data = make([]byte, -int64(l))
				if _, err := io.ReadFull(r, data); err != nil {
					t.Fatalf("truncated extended ClientCutText data")
				}
			}
			msg := append([]byte{typ}, body...)
			msg = append(msg, data...)
			msgs = append(msgs, msg)
		case ClientMsgClientFence:
			body := make([]byte, 8)
			if _, err := io.ReadFull(r, body); err != nil {
				t.Fatalf("truncated ClientFence header")
			}
			n := int(body[7])
			data := make([]byte, n)
			if _, err := io.ReadFull(r, data); err != nil {
				t.Fatalf("truncated ClientFence data")
			}
			msg := append([]byte{typ}, body...)
			msg = append(msg, data...)
			msgs = append(msgs, msg)
		case ClientMsgEnableContinuousUpdates:
			t.Fatalf("forbidden EnableContinuousUpdates (150) was sent by the client")
		default:
			t.Fatalf("unexpected client message type %d", typ)
		}
	}
	return msgs
}

func parseSetEncodings(msg []byte) []int32 {
	count := int(binary.BigEndian.Uint16(msg[2:4]))
	out := make([]int32, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, int32(binary.BigEndian.Uint32(msg[4+4*i:])))
	}
	return out
}

func expectCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", code)
	}
	if CodeOf(err) != code {
		t.Fatalf("error = %v, want code %q", err, code)
	}
}
