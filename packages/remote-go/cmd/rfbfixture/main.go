// SPDX-License-Identifier: GPL-3.0-or-later

// Command rfbfixture is a scripted RFB 3.8 test server used by the mobile
// emulator evidence runs. It offers VncAuth, sends one non-uniform fixture
// frame (Raw or Tight copy) after the first FramebufferUpdateRequest, answers
// later requests with empty updates, records the client wire trace, and can
// verify the trace against the desktop e2e rules.
package main

import (
	"bytes"
	"compress/zlib"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/vnc"
)

const (
	// Fixture credentials are fixed by the 8.5b spec decision and mirrored in
	// internal/rfb/testdata/vectors/expected.json. The passphrase is longer
	// than 8 printable bytes so both sides exercise PBKDF2 (600,000 rounds).
	FixtureTargetID        = "fixture-target-01"
	FixtureDesktopPassword = "ownmesh-fixture-passphrase-v1"
)

type fixtureConfig struct {
	Width       int
	Height      int
	Encoding    string
	Trace       string
	Verify      bool
	Connections int
}

type traceMessage struct {
	Type int    `json:"type"`
	Ms   int64  `json:"ms"`
	Hex  string `json:"hex"`
}

type traceRecord struct {
	SetPixelFormatHex                  []string       `json:"set_pixel_format_hex"`
	SetEncodingsHex                    []string       `json:"set_encodings_hex"`
	ClipboardMessageTypeCounts         map[string]int `json:"clipboard_message_type_counts"`
	ContinuousUpdatesMessageTypeCounts map[string]int `json:"continuous_updates_message_type_counts"`
	FburMs                             []int64        `json:"fbur_ms"`
	Messages                           []traceMessage `json:"messages"`
}

func newTrace() *traceRecord {
	return &traceRecord{
		SetPixelFormatHex:                  []string{},
		SetEncodingsHex:                    []string{},
		ClipboardMessageTypeCounts:         map[string]int{"6": 0},
		ContinuousUpdatesMessageTypeCounts: map[string]int{"150": 0},
		FburMs:                             []int64{},
		Messages:                           []traceMessage{},
	}
}

func patternRGB(x, y, w, h int) (byte, byte, byte) {
	switch {
	case x == 0 && y == 0:
		return 255, 0, 0
	case x == w-1 && y == 0:
		return 0, 255, 128
	case x == 0 && y == h-1:
		return 64, 128, 255
	case x == w-1 && y == h-1:
		return 200, 100, 50
	case y == 1:
		return byte((x * 4) & 0xff), byte((x * 2) & 0xff), byte((255 - x*3) & 0xff)
	case x == 1:
		return byte((y * 5) & 0xff), byte((y * 3) & 0xff), byte((255 - y*5) & 0xff)
	default:
		return 16, 32, 48
	}
}

func patternStreams(w, h int) (rgba, rgb, raw []byte) {
	rgba = make([]byte, 0, w*h*4)
	rgb = make([]byte, 0, w*h*3)
	raw = make([]byte, 0, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r, g, b := patternRGB(x, y, w, h)
			rgba = append(rgba, r, g, b, 255)
			rgb = append(rgb, r, g, b)
			raw = append(raw, b, g, r, 0)
		}
	}
	return rgba, rgb, raw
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

func buildFixtureFrame(w, h int, encoding string) ([]byte, error) {
	_, rgb, raw := patternStreams(w, h)
	var payload []byte
	var enc int32
	switch encoding {
	case "raw":
		enc = rfb.EncodingRaw
		payload = raw
	case "tight":
		enc = rfb.EncodingTight
		var zb bytes.Buffer
		zw, err := zlib.NewWriterLevel(&zb, zlib.BestCompression)
		if err != nil {
			return nil, err
		}
		if _, err := zw.Write(rgb); err != nil {
			return nil, err
		}
		if err := zw.Close(); err != nil {
			return nil, err
		}
		comp := zb.Bytes()
		payload = append(payload, 0x00) // basic compression, stream 0, default copy filter
		payload = append(payload, compactLength(len(comp))...)
		payload = append(payload, comp...)
	default:
		return nil, fmt.Errorf("unsupported encoding %q", encoding)
	}
	msg := make([]byte, 0, 4+12+len(payload))
	msg = append(msg, rfb.ServerMsgFramebufferUpdate, 0, 0, 1)
	var rh [12]byte
	binary.BigEndian.PutUint16(rh[4:6], uint16(w))
	binary.BigEndian.PutUint16(rh[6:8], uint16(h))
	binary.BigEndian.PutUint32(rh[8:12], uint32(enc))
	msg = append(msg, rh[:]...)
	msg = append(msg, payload...)
	return msg, nil
}

func expectedSetPixelFormatHex() string {
	msg := rfb.CanonicalSetPixelFormatMessage()
	return hex.EncodeToString(msg[:])
}

func expectedSetEncodingsHex() string {
	encs := rfb.AllowedEncodings(false, false)
	msg := make([]byte, 4+4*len(encs))
	msg[0] = rfb.ClientMsgSetEncodings
	binary.BigEndian.PutUint16(msg[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(msg[4+4*i:], uint32(e))
	}
	return hex.EncodeToString(msg)
}

func (tr *traceRecord) verify() error {
	wantPF := expectedSetPixelFormatHex()
	if len(tr.SetPixelFormatHex) == 0 {
		return errors.New("no SetPixelFormat message recorded")
	}
	for _, got := range tr.SetPixelFormatHex {
		if got != wantPF {
			return fmt.Errorf("SetPixelFormat hex %s != expected %s", got, wantPF)
		}
	}
	wantSE := expectedSetEncodingsHex()
	if len(tr.SetEncodingsHex) == 0 {
		return errors.New("no SetEncodings message recorded")
	}
	for _, got := range tr.SetEncodingsHex {
		if got != wantSE {
			return fmt.Errorf("SetEncodings hex %s != expected %s", got, wantSE)
		}
	}
	if v, ok := tr.ClipboardMessageTypeCounts["6"]; !ok || v != 0 {
		return fmt.Errorf("forbidden ClientCutText (type 6) count = %d", v)
	}
	if v, ok := tr.ContinuousUpdatesMessageTypeCounts["150"]; !ok || v != 0 {
		return fmt.Errorf("forbidden EnableContinuousUpdates (type 150) count = %d", v)
	}
	if len(tr.FburMs) == 0 {
		return errors.New("fbur_ms is empty")
	}
	var prev int64
	for i, ms := range tr.FburMs {
		if ms <= 0 {
			return fmt.Errorf("fbur_ms[%d] = %d is not positive", i, ms)
		}
		if i > 0 && ms < prev {
			return fmt.Errorf("fbur_ms is not non-decreasing at %d: %d < %d", i, ms, prev)
		}
		prev = ms
	}
	return nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func recordMessage(tr *traceRecord, start time.Time, msg []byte) {
	ms := time.Since(start).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	tr.Messages = append(tr.Messages, traceMessage{Type: int(msg[0]), Ms: ms, Hex: hex.EncodeToString(msg)})
	switch msg[0] {
	case rfb.ClientMsgSetPixelFormat:
		tr.SetPixelFormatHex = append(tr.SetPixelFormatHex, hex.EncodeToString(msg))
	case rfb.ClientMsgSetEncodings:
		tr.SetEncodingsHex = append(tr.SetEncodingsHex, hex.EncodeToString(msg))
	case rfb.ClientMsgFramebufferUpdateRequest:
		tr.FburMs = append(tr.FburMs, ms)
	case rfb.ClientMsgClientCutText:
		tr.ClipboardMessageTypeCounts["6"]++
	case rfb.ClientMsgEnableContinuousUpdates:
		tr.ContinuousUpdatesMessageTypeCounts["150"]++
	}
}

func serveFixtureConn(conn net.Conn, cfg fixtureConfig, credential [vnc.CredentialBytes]byte, frame []byte, tr *traceRecord, start time.Time) error {
	readFull := func(buf []byte) error {
		_, err := io.ReadFull(conn, buf)
		return err
	}
	if err := writeAll(conn, []byte(rfb.ProtocolVersionString)); err != nil {
		return err
	}
	var ver [12]byte
	if err := readFull(ver[:]); err != nil {
		return err
	}
	if string(ver[:]) != rfb.ProtocolVersionString {
		return errors.New("client protocol version is not RFB 003.008")
	}
	if err := writeAll(conn, []byte{1, rfb.SecurityTypeVncAuth}); err != nil {
		return err
	}
	var sel [1]byte
	if err := readFull(sel[:]); err != nil {
		return err
	}
	if sel[0] != rfb.SecurityTypeVncAuth {
		return errors.New("client did not select VncAuth")
	}
	var challenge [vnc.ChallengeBytes]byte
	for i := range challenge {
		challenge[i] = byte(i * 0x11)
	}
	if err := writeAll(conn, challenge[:]); err != nil {
		return err
	}
	var response [vnc.ResponseBytes]byte
	if err := readFull(response[:]); err != nil {
		return err
	}
	want, err := vnc.Response(credential[:], challenge[:])
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(response[:], want[:]) != 1 {
		var fail [8]byte
		binary.BigEndian.PutUint32(fail[0:4], rfb.SecurityResultFailed)
		binary.BigEndian.PutUint32(fail[4:8], 11)
		_ = writeAll(conn, append(fail[:], []byte("auth failed")...))
		return errors.New("VncAuth response mismatch")
	}
	if err := writeAll(conn, []byte{0, 0, 0, rfb.SecurityResultOK}); err != nil {
		return err
	}
	var clientInit [1]byte
	if err := readFull(clientInit[:]); err != nil {
		return err
	}
	if clientInit[0] != rfb.SharedExclusive {
		return errors.New("ClientInit shared flag must be 0")
	}
	init := make([]byte, 0, 24+len("OwnMesh RFB Fixture"))
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(cfg.Width))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(cfg.Height))
	init = append(init, hdr[:]...)
	pf := rfb.CanonicalPixelFormat().Marshal()
	init = append(init, pf[:]...)
	name := []byte("OwnMesh RFB Fixture")
	var nl [4]byte
	binary.BigEndian.PutUint32(nl[:], uint32(len(name)))
	init = append(init, nl[:]...)
	init = append(init, name...)
	if err := writeAll(conn, init); err != nil {
		return err
	}
	frameSent := false
	for {
		var typ [1]byte
		if _, err := io.ReadFull(conn, typ[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil
			}
			return err
		}
		var msg []byte
		switch typ[0] {
		case rfb.ClientMsgSetPixelFormat:
			rest := make([]byte, 19)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case rfb.ClientMsgSetEncodings:
			hdr3 := make([]byte, 3)
			if err := readFull(hdr3); err != nil {
				return err
			}
			count := int(binary.BigEndian.Uint16(hdr3[1:3]))
			body := make([]byte, count*4)
			if err := readFull(body); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, hdr3...)
			msg = append(msg, body...)
		case rfb.ClientMsgFramebufferUpdateRequest:
			rest := make([]byte, 9)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
			recordMessage(tr, start, msg)
			if !frameSent {
				frameSent = true
				if err := writeAll(conn, frame); err != nil {
					return nil // client disconnected
				}
			} else {
				if err := writeAll(conn, []byte{0, 0, 0, 0}); err != nil {
					return nil // client disconnected
				}
			}
			continue
		case rfb.ClientMsgClientCutText:
			hdr7 := make([]byte, 7)
			if err := readFull(hdr7); err != nil {
				return err
			}
			l := int32(binary.BigEndian.Uint32(hdr7[3:7]))
			var data []byte
			if l >= 0 {
				data = make([]byte, l)
			} else {
				if -int64(l) > rfb.ClipboardCompressedMax {
					return errors.New("extended clipboard payload exceeds bound")
				}
				data = make([]byte, -int64(l))
			}
			if err := readFull(data); err != nil {
				return err
			}
			msg = append(append([]byte{typ[0]}, hdr7...), data...)
		case rfb.ClientMsgEnableContinuousUpdates:
			rest := make([]byte, 9)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case rfb.ClientMsgKeyEvent:
			rest := make([]byte, 7)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case rfb.ClientMsgPointerEvent:
			rest := make([]byte, 5)
			if err := readFull(rest); err != nil {
				return err
			}
			msg = append([]byte{typ[0]}, rest...)
		case rfb.ClientMsgClientFence:
			hdr8 := make([]byte, 8)
			if err := readFull(hdr8); err != nil {
				return err
			}
			data := make([]byte, int(hdr8[7]))
			if err := readFull(data); err != nil {
				return err
			}
			msg = append(append([]byte{typ[0]}, hdr8...), data...)
		default:
			return fmt.Errorf("unexpected client message type %d", typ[0])
		}
		recordMessage(tr, start, msg)
	}
}

func serveFixture(ln net.Listener, cfg fixtureConfig, credential [vnc.CredentialBytes]byte) (*traceRecord, error) {
	frame, err := buildFixtureFrame(cfg.Width, cfg.Height, cfg.Encoding)
	if err != nil {
		return nil, err
	}
	connections := cfg.Connections
	if connections <= 0 {
		connections = 1
	}
	tr := newTrace()
	var start time.Time
	for i := 0; i < connections; i++ {
		conn, err := ln.Accept()
		if err != nil {
			return tr, err
		}
		if start.IsZero() {
			start = time.Now()
		}
		err = serveFixtureConn(conn, cfg, credential, frame, tr, start)
		_ = conn.Close()
		if err != nil {
			return tr, err
		}
	}
	return tr, nil
}

func parseSize(s string) (int, int, error) {
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(s)), "x", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("size must be WIDTHxHEIGHT")
	}
	w, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid width")
	}
	h, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, fmt.Errorf("invalid height")
	}
	if w < 2 || h < 2 {
		return 0, 0, fmt.Errorf("width and height must be at least 2")
	}
	if err := rfb.ValidateDimensions(w, h); err != nil {
		return 0, 0, fmt.Errorf("dimensions out of range")
	}
	return w, h, nil
}

func main() {
	fs := flag.NewFlagSet("rfbfixture", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:5901", "listen address")
	size := fs.String("size", "64x48", "framebuffer size WIDTHxHEIGHT")
	encoding := fs.String("encoding", "raw", "raw or tight")
	tracePath := fs.String("trace", "", "write the client wire trace JSON to this path")
	verify := fs.Bool("verify", false, "verify the trace on exit and fail non-zero on mismatch")
	connections := fs.Int("connections", 1, "number of sequential client connections to serve before exiting")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	w, h, err := parseSize(*size)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rfbfixture:", err)
		os.Exit(2)
	}
	if *encoding != "raw" && *encoding != "tight" {
		fmt.Fprintln(os.Stderr, "rfbfixture: encoding must be raw or tight")
		os.Exit(2)
	}
	if *connections < 1 {
		fmt.Fprintln(os.Stderr, "rfbfixture: connections must be at least 1")
		os.Exit(2)
	}
	credential, err := vnc.DeriveCredentialBytes([]byte(FixtureDesktopPassword), FixtureTargetID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rfbfixture: fixture credentials invalid:", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rfbfixture: listen failed:", err)
		os.Exit(2)
	}
	cfg := fixtureConfig{Width: w, Height: h, Encoding: *encoding, Trace: *tracePath, Verify: *verify, Connections: *connections}
	fmt.Printf("rfbfixture listening on %s size=%dx%d encoding=%s\n", ln.Addr(), w, h, *encoding)
	tr, serveErr := serveFixture(ln, cfg, credential)
	_ = ln.Close()
	if tr != nil && *tracePath != "" {
		data, merr := json.MarshalIndent(tr, "", "  ")
		if merr == nil {
			data = append(data, '\n')
			if werr := os.WriteFile(*tracePath, data, 0o644); werr != nil {
				fmt.Fprintln(os.Stderr, "rfbfixture: write trace failed:", werr)
				if serveErr == nil {
					serveErr = werr
				}
			}
		}
	}
	if serveErr != nil {
		fmt.Fprintln(os.Stderr, "rfbfixture:", serveErr)
		os.Exit(1)
	}
	if *verify {
		if err := tr.verify(); err != nil {
			fmt.Fprintln(os.Stderr, "rfbfixture: verify failed:", err)
			os.Exit(1)
		}
		fmt.Printf("rfbfixture verify OK: pf=%s encodings=%s fbur=%d\n", tr.SetPixelFormatHex[0], tr.SetEncodingsHex[0], len(tr.FburMs))
	}
}
