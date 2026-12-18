// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/vnc"
)

type vectorCorner struct {
	X   int   `json:"x"`
	Y   int   `json:"y"`
	RGB []int `json:"rgb"`
}

type vectorGradient struct {
	Y      int `json:"y"`
	X      int `json:"x"`
	YMin   int `json:"y_min"`
	RMult  int `json:"r_mult"`
	GMult  int `json:"g_mult"`
	BBase  int `json:"b_base"`
	BMult  int `json:"b_mult"`
	Mask   int `json:"mask"`
	Unused int `json:"-"`
}

type vectorExpected struct {
	Width       int                `json:"width"`
	Height      int                `json:"height"`
	RGB         []int              `json:"rgb"`
	RGBA        []int              `json:"rgba"`
	Alpha       int                `json:"alpha"`
	Center      struct{ X, Y int } `json:"center"`
	Corners     []vectorCorner     `json:"corners"`
	GradientRow vectorGradient     `json:"gradient_row"`
	GradientCol vectorGradient     `json:"gradient_col"`
	Encodings   []int              `json:"encodings"`
	Forbidden   []int              `json:"forbidden_messages"`
	FrameCRC32  string             `json:"frame_crc32"`
	Fixture     struct {
		TargetID        string `json:"target_id"`
		DesktopPassword string `json:"desktop_password"`
		Host            string `json:"host"`
		Port            int    `json:"port"`
		Transport       string `json:"transport"`
	} `json:"fixture"`
}

func vectorPath(name string) string {
	return filepath.Join("testdata", "vectors", name)
}

func readVector(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(vectorPath(name))
	if err != nil {
		t.Fatalf("read vector %s: %v", name, err)
	}
	return data
}

func readHexVector(t *testing.T, name string) []byte {
	t.Helper()
	raw := strings.TrimSpace(string(readVector(t, name)))
	out, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatalf("decode hex vector %s: %v", name, err)
	}
	return out
}

func loadExpected(t *testing.T) vectorExpected {
	t.Helper()
	var e vectorExpected
	if err := json.Unmarshal(readVector(t, "expected.json"), &e); err != nil {
		t.Fatalf("parse expected.json: %v", err)
	}
	return e
}

func expectedPixelsFromVectors(t *testing.T, e vectorExpected) []byte {
	t.Helper()
	out := make([]byte, 0, e.Width*e.Height*4)
	corners := map[[2]int][3]byte{}
	for _, c := range e.Corners {
		corners[[2]int{c.X, c.Y}] = [3]byte{byte(c.RGB[0]), byte(c.RGB[1]), byte(c.RGB[2])}
	}
	bg := [3]byte{byte(e.RGB[0]), byte(e.RGB[1]), byte(e.RGB[2])}
	for y := 0; y < e.Height; y++ {
		for x := 0; x < e.Width; x++ {
			var rgb [3]byte
			switch {
			case func() bool { _, ok := corners[[2]int{x, y}]; return ok }():
				rgb = corners[[2]int{x, y}]
			case y == e.GradientRow.Y:
				m := e.GradientRow.Mask
				rgb = [3]byte{
					byte((x * e.GradientRow.RMult) & m),
					byte((x * e.GradientRow.GMult) & m),
					byte((e.GradientRow.BBase - x*e.GradientRow.BMult) & m),
				}
			case x == e.GradientCol.X && y >= e.GradientCol.YMin:
				m := e.GradientCol.Mask
				rgb = [3]byte{
					byte((y * e.GradientCol.RMult) & m),
					byte((y * e.GradientCol.GMult) & m),
					byte((e.GradientCol.BBase - y*e.GradientCol.BMult) & m),
				}
			default:
				rgb = bg
			}
			out = append(out, rgb[0], rgb[1], rgb[2], byte(e.Alpha))
		}
	}
	return out
}

type loopbackSession struct {
	t          *testing.T
	client     *Client
	clientConn net.Conn
	serverDone chan error
	mu         sync.Mutex
	messages   [][]byte
	typeCounts map[int]int
}

func (s *loopbackSession) record(msg []byte) {
	s.mu.Lock()
	s.messages = append(s.messages, append([]byte(nil), msg...))
	if len(msg) > 0 {
		s.typeCounts[int(msg[0])]++
	}
	s.mu.Unlock()
}

func (s *loopbackSession) messageSnapshot() ([][]byte, map[int]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	msgs := make([][]byte, len(s.messages))
	for i := range s.messages {
		msgs[i] = append([]byte(nil), s.messages[i]...)
	}
	counts := map[int]int{}
	for k, v := range s.typeCounts {
		counts[k] = v
	}
	return msgs, counts
}

func startLoopback(t *testing.T, responses [][]byte) *loopbackSession {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	s := &loopbackSession{t: t, clientConn: clientConn, serverDone: make(chan error, 1), typeCounts: map[int]int{}}
	go func() {
		err := serveLoopback(serverConn, responses, s)
		_ = serverConn.Close()
		s.serverDone <- err
	}()
	t.Cleanup(func() { _ = clientConn.Close() })
	s.client = NewClient(clientConn, Options{
		Credential: credProvider(testCredential, nil),
		Policy:     Policy{Remote: "view", Clipboard: false},
	})
	return s
}

func (s *loopbackSession) finish() {
	s.t.Helper()
	_ = s.clientConn.Close()
	select {
	case err := <-s.serverDone:
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			s.t.Fatalf("loopback server: %v", err)
		}
	case <-time.After(3 * time.Second):
		s.t.Fatal("loopback server did not exit")
	}
}

func serveLoopback(conn net.Conn, responses [][]byte, s *loopbackSession) error {
	readFull := func(buf []byte) error {
		_, err := io.ReadFull(conn, buf)
		return err
	}
	if _, err := conn.Write([]byte(ProtocolVersionString)); err != nil {
		return err
	}
	var ver [12]byte
	if err := readFull(ver[:]); err != nil {
		return err
	}
	if string(ver[:]) != ProtocolVersionString {
		return errors.New("bad client version")
	}
	if _, err := conn.Write([]byte{2, SecurityTypeNone, SecurityTypeVncAuth}); err != nil {
		return err
	}
	var sel [1]byte
	if err := readFull(sel[:]); err != nil {
		return err
	}
	if sel[0] != SecurityTypeVncAuth {
		return errors.New("client did not select VncAuth")
	}
	challenge := testChallenge()
	if _, err := conn.Write(challenge); err != nil {
		return err
	}
	var resp [16]byte
	if err := readFull(resp[:]); err != nil {
		return err
	}
	want, err := vnc.Response([]byte(testCredential), challenge)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(resp[:], want[:]) != 1 {
		return errors.New("bad VncAuth response")
	}
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return err
	}
	var ci [1]byte
	if err := readFull(ci[:]); err != nil {
		return err
	}
	if ci[0] != SharedExclusive {
		return errors.New("ClientInit shared flag not 0")
	}
	if _, err := conn.Write(defaultServerInit()); err != nil {
		return err
	}
	fbur := 0
	for {
		var typ [1]byte
		if _, err := io.ReadFull(conn, typ[:]); err != nil {
			return nil // client closed
		}
		var msg []byte
		switch typ[0] {
		case ClientMsgSetPixelFormat:
			rest := make([]byte, 19)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case ClientMsgSetEncodings:
			hdr := make([]byte, 3)
			if err := readFull(hdr); err != nil {
				return err
			}
			count := int(binary.BigEndian.Uint16(hdr[1:3]))
			body := make([]byte, count*4)
			if err := readFull(body); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, hdr...)
			msg = append(msg, body...)
		case ClientMsgFramebufferUpdateRequest:
			rest := make([]byte, 9)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
			s.record(msg)
			if fbur < len(responses) {
				if _, err := conn.Write(responses[fbur]); err != nil {
					return err
				}
			}
			fbur++
			continue
		case ClientMsgClientCutText:
			hdr := make([]byte, 7)
			if err := readFull(hdr); err != nil {
				return err
			}
			l := int32(binary.BigEndian.Uint32(hdr[3:7]))
			var data []byte
			if l >= 0 {
				data = make([]byte, l)
				if err := readFull(data); err != nil {
					return err
				}
			} else {
				data = make([]byte, -int64(l))
				if err := readFull(data); err != nil {
					return err
				}
			}
			msg = append(append([]byte{typ[0]}, hdr...), data...)
		case ClientMsgEnableContinuousUpdates:
			rest := make([]byte, 9)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case ClientMsgKeyEvent:
			rest := make([]byte, 7)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case ClientMsgPointerEvent:
			rest := make([]byte, 5)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case ClientMsgClientFence:
			hdr := make([]byte, 8)
			if err := readFull(hdr); err != nil {
				return err
			}
			data := make([]byte, int(hdr[7]))
			if err := readFull(data); err != nil {
				return err
			}
			msg = append(append([]byte{typ[0]}, hdr...), data...)
		default:
			return errors.New("unexpected client message type")
		}
		s.record(msg)
	}
}

func checkHandshakeVectors(t *testing.T, s *loopbackSession, exp vectorExpected) {
	t.Helper()
	msgs, counts := s.messageSnapshot()
	if len(msgs) < 2 {
		t.Fatalf("captured client messages = %d, want at least 2", len(msgs))
	}
	wantPF := readHexVector(t, "set_pixel_format.hex")
	canonicalPF := CanonicalSetPixelFormatMessage()
	if !bytes.Equal(wantPF, canonicalPF[:]) {
		t.Fatalf("set_pixel_format vector differs from canonical client bytes")
	}
	if !bytes.Equal(msgs[0], wantPF) {
		t.Fatalf("first client message = %x, want vector %x", msgs[0], wantPF)
	}
	wantSE := readHexVector(t, "set_encodings.hex")
	if !bytes.Equal(msgs[1], wantSE) {
		t.Fatalf("SetEncodings = %x, want vector %x", msgs[1], wantSE)
	}
	gotEncs := parseSetEncodings(msgs[1])
	wantEncs := make([]int32, len(exp.Encodings))
	for i, e := range exp.Encodings {
		wantEncs[i] = int32(e)
	}
	if len(gotEncs) != len(wantEncs) {
		t.Fatalf("encodings = %v, want %v", gotEncs, wantEncs)
	}
	for i := range gotEncs {
		if gotEncs[i] != wantEncs[i] {
			t.Fatalf("encodings[%d] = %d, want %d", i, gotEncs[i], wantEncs[i])
		}
	}
	for _, forbidden := range exp.Forbidden {
		if counts[forbidden] != 0 {
			t.Fatalf("forbidden client message type %d count = %d", forbidden, counts[forbidden])
		}
	}
}

func checkFramePixels(t *testing.T, fb *FrameBuffer, want []byte, width, height int) {
	t.Helper()
	if fb.Width != width || fb.Height != height {
		t.Fatalf("framebuffer = %dx%d, want %dx%d", fb.Width, fb.Height, width, height)
	}
	got := fb.Pixels()
	if len(got) != len(want) {
		t.Fatalf("pixel bytes = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pixel byte %d = %02x, want %02x", i, got[i], want[i])
		}
	}
}

func TestLoopbackRawVectorFirstFrame(t *testing.T) {
	exp := loadExpected(t)
	rawFrame := readHexVector(t, "first_frame_raw.hex")
	s := startLoopback(t, [][]byte{rawFrame})
	if _, err := s.client.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := s.client.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	ev, err := s.client.ReadMessage()
	if err != nil {
		t.Fatalf("read raw vector frame: %v", err)
	}
	if ev.Kind != EventFramebufferUpdate || ev.Rects != 1 || ev.Resized {
		t.Fatalf("event = %+v", ev)
	}
	want := expectedPixelsFromVectors(t, exp)
	checkFramePixels(t, s.client.FrameBuffer(), want, exp.Width, exp.Height)
	if got := crc32.ChecksumIEEE(s.client.FrameBuffer().Pixels()); got != mustCRC32(t, exp.FrameCRC32) {
		t.Fatalf("frame crc32 = %08x, expected.json = %s", got, exp.FrameCRC32)
	}
	checkHandshakeVectors(t, s, exp)
	s.finish()
}

func mustCRC32(t *testing.T, hexStr string) uint32 {
	t.Helper()
	var v uint32
	if _, err := fmtSscanHex(hexStr, &v); err != nil {
		t.Fatalf("bad expected crc32 %q: %v", hexStr, err)
	}
	return v
}

func fmtSscanHex(s string, out *uint32) (int, error) {
	var v uint64
	for i := 0; i < len(s); i++ {
		v <<= 4
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			v |= uint64(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint64(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			v |= uint64(c - 'A' + 10)
		default:
			return 0, errors.New("invalid hex")
		}
	}
	*out = uint32(v)
	return len(s), nil
}

func TestLoopbackTightVectorFirstFrame(t *testing.T) {
	exp := loadExpected(t)
	tightFrame := readHexVector(t, "first_frame_tight.hex")
	s := startLoopback(t, [][]byte{tightFrame})
	if _, err := s.client.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := s.client.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	ev, err := s.client.ReadMessage()
	if err != nil {
		t.Fatalf("read tight vector frame: %v", err)
	}
	if ev.Kind != EventFramebufferUpdate || ev.Rects != 1 || ev.Resized {
		t.Fatalf("event = %+v", ev)
	}
	want := expectedPixelsFromVectors(t, exp)
	checkFramePixels(t, s.client.FrameBuffer(), want, exp.Width, exp.Height)
	if got := crc32.ChecksumIEEE(s.client.FrameBuffer().Pixels()); got != mustCRC32(t, exp.FrameCRC32) {
		t.Fatalf("frame crc32 = %08x, expected.json = %s", got, exp.FrameCRC32)
	}
	checkHandshakeVectors(t, s, exp)
	s.finish()
}

func TestLoopbackRawCopyRectHextileAndResize(t *testing.T) {
	exp := loadExpected(t)
	// Frame 1: 4x2 raw rect followed by an overlapping CopyRect.
	raw := rgbToPixelData(
		[3]byte{255, 0, 0}, [3]byte{0, 255, 0},
		[3]byte{0, 0, 255}, [3]byte{255, 255, 255},
		[3]byte{1, 2, 3}, [3]byte{4, 5, 6},
		[3]byte{7, 8, 9}, [3]byte{10, 11, 12},
	)
	frame1 := fbUpdate(
		rawRect(0, 0, 4, 2, raw),
		copyRectMsg(1, 0, 3, 2, 0, 0),
	)
	// Frame 2: Hextile 17x1: first 16x1 tile raw, second 1x1 tile background-only.
	var hextile bytes.Buffer
	hextile.Write(rectHeader(0, 0, 17, 1, EncodingHextile))
	hextile.WriteByte(hexRaw)
	for i := 0; i < 16; i++ {
		hextile.Write(canonPixel(byte(i), byte(i+1), byte(i+2)))
	}
	hextile.WriteByte(hexBackground)
	hextile.Write(canonPixel(7, 8, 9))
	frame2 := fbUpdate(hextile.Bytes())
	// Frame 3: DesktopSize resize to 4x3 plus a raw rect in the new framebuffer.
	var resize bytes.Buffer
	resize.WriteByte(ServerMsgFramebufferUpdate)
	resize.WriteByte(0)
	resize.Write(u16b(2))
	resize.Write(rectHeader(0, 0, 4, 3, EncodingDesktopSize))
	resize.Write(rectHeader(1, 1, 2, 1, EncodingRaw))
	resize.Write(rgbToPixelData([3]byte{1, 2, 3}, [3]byte{4, 5, 6}))
	// Frame 4: empty update completes the full request after resize.
	frame4 := fbUpdate()
	s := startLoopback(t, [][]byte{frame1, frame2, resize.Bytes(), frame4})
	if _, err := s.client.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := s.client.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("frame1: %v", err)
	}
	fb := s.client.FrameBuffer()
	expectPixel(t, fb, 0, 0, 255, 0, 0)
	expectPixel(t, fb, 1, 0, 255, 0, 0) // copied from x=0
	expectPixel(t, fb, 2, 0, 0, 255, 0)
	expectPixel(t, fb, 3, 0, 0, 0, 255) // copied from x=2
	expectPixel(t, fb, 0, 1, 1, 2, 3)
	expectPixel(t, fb, 1, 1, 1, 2, 3) // copied from x=0
	expectPixel(t, fb, 2, 1, 4, 5, 6)
	expectPixel(t, fb, 3, 1, 7, 8, 9) // copied from x=2
	if err := s.client.RequestUpdate(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("frame2: %v", err)
	}
	fb = s.client.FrameBuffer()
	expectPixel(t, fb, 0, 0, 0, 1, 2)
	expectPixel(t, fb, 15, 0, 15, 16, 17)
	expectPixel(t, fb, 16, 0, 7, 8, 9)
	if err := s.client.RequestUpdate(true); err != nil {
		t.Fatal(err)
	}
	ev, err := s.client.ReadMessage()
	if err != nil {
		t.Fatalf("resize: %v", err)
	}
	if !ev.Resized || ev.Width != 4 || ev.Height != 3 || ev.Rects != 2 {
		t.Fatalf("resize event = %+v", ev)
	}
	if !s.client.ResizePending() {
		t.Fatal("input should be paused awaiting full frame after resize")
	}
	fb = s.client.FrameBuffer()
	expectPixel(t, fb, 1, 1, 1, 2, 3)
	expectPixel(t, fb, 2, 1, 4, 5, 6)
	if err := s.client.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("frame4: %v", err)
	}
	if s.client.ResizePending() {
		t.Fatal("resize pause not cleared by full frame")
	}
	checkHandshakeVectors(t, s, exp)
	s.finish()
}

func tightRect(x, y, w, h int, payload []byte) []byte {
	var b bytes.Buffer
	b.Write(rectHeader(x, y, w, h, EncodingTight))
	b.Write(payload)
	return b.Bytes()
}

// encodeTightGradient is an independent minimal Tight gradient-filter encoder
// used only to construct server test bytes (never derived from decoder output).
func encodeTightGradient(rgb []byte, w, h int) []byte {
	residual := make([]byte, w*h*3)
	prev := make([]byte, w*3)
	di := 0
	for yy := 0; yy < h; yy++ {
		cur := rgb[yy*w*3 : (yy+1)*w*3]
		var left [3]byte
		var upperleft [3]byte
		for xx := 0; xx < w; xx++ {
			for ch := 0; ch < 3; ch++ {
				var pred int
				if yy == 0 {
					pred = int(left[ch])
				} else {
					upper := int(prev[xx*3+ch])
					pred = int(left[ch]) + upper - int(upperleft[ch])
					if pred < 0 {
						pred = 0
					} else if pred > 255 {
						pred = 255
					}
					upperleft[ch] = byte(upper)
				}
				val := cur[xx*3+ch]
				residual[di] = byte(int(val) - pred)
				di++
				left[ch] = val
			}
		}
		copy(prev, cur)
	}
	return residual
}

func TestLoopbackTightFiltersFillCopyPaletteGradient(t *testing.T) {
	exp := loadExpected(t)
	// Fill: 4x3 filled with (200,100,50).
	var fillPayload bytes.Buffer
	fillPayload.WriteByte(TightFill << 4)
	fillPayload.Write([]byte{200, 100, 50})
	fillFrame := fbUpdate(tightRect(0, 0, 4, 3, fillPayload.Bytes()))
	// Copy (default filter, size 3 < 12 => uncompressed RGB).
	copyFrame := fbUpdate(tightRect(0, 0, 1, 1, []byte{0x00, 9, 8, 7}))
	// Palette (explicit filter id 1, 4 colors, 4x2 indices < 12 raw).
	pal := []byte{10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120}
	palPayload := []byte{0x41, TightFilterPalette, 3}
	palPayload = append(palPayload, pal...)
	palPayload = append(palPayload, 0, 1, 2, 3, 3, 2, 1, 0)
	paletteFrame := fbUpdate(tightRect(0, 0, 4, 2, palPayload))
	// Gradient (explicit filter id 2, 4x2 RGB compressed with zlib).
	targetRGB := make([]byte, 0, 4*2*3)
	for y := 0; y < 2; y++ {
		for x := 0; x < 4; x++ {
			targetRGB = append(targetRGB, byte(10+x*30), byte(20+y*50), byte(30+x*10+y*20))
		}
	}
	gradSeg := zlibSegment(encodeTightGradient(targetRGB, 4, 2))
	gradPayload := []byte{0x41, TightFilterGradient}
	gradPayload = append(gradPayload, compressedBasicPayload(gradSeg)...)
	gradientFrame := fbUpdate(tightRect(0, 0, 4, 2, gradPayload))
	s := startLoopback(t, [][]byte{fillFrame, copyFrame, paletteFrame, gradientFrame})
	if _, err := s.client.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := s.client.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("tight fill: %v", err)
	}
	fb := s.client.FrameBuffer()
	for y := 0; y < 3; y++ {
		for x := 0; x < 4; x++ {
			expectPixel(t, fb, x, y, 200, 100, 50)
		}
	}
	if err := s.client.RequestUpdate(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("tight copy: %v", err)
	}
	expectPixel(t, fb, 0, 0, 9, 8, 7)
	if err := s.client.RequestUpdate(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("tight palette: %v", err)
	}
	palPixels := [][3]byte{{10, 20, 30}, {40, 50, 60}, {70, 80, 90}, {100, 110, 120}}
	indices := []int{0, 1, 2, 3, 3, 2, 1, 0}
	for i, idx := range indices {
		x, y := i%4, i/4
		p := palPixels[idx]
		expectPixel(t, fb, x, y, p[0], p[1], p[2])
	}
	if err := s.client.RequestUpdate(true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.client.ReadMessage(); err != nil {
		t.Fatalf("tight gradient: %v", err)
	}
	for i := 0; i < 8; i++ {
		x, y := i%4, i/4
		r, g, b, a := fb.Pixel(x, y)
		wi := i * 3
		if r != targetRGB[wi] || g != targetRGB[wi+1] || b != targetRGB[wi+2] || a != 255 {
			t.Fatalf("gradient pixel(%d,%d) = %d,%d,%d,%d, want %d,%d,%d,255", x, y, r, g, b, a, targetRGB[wi], targetRGB[wi+1], targetRGB[wi+2])
		}
	}
	checkHandshakeVectors(t, s, exp)
	s.finish()
}
