// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/vnc"
)

var fixtureCredOnce = sync.OnceValues(func() ([vnc.CredentialBytes]byte, error) {
	return vnc.DeriveCredentialBytes([]byte(FixtureDesktopPassword), FixtureTargetID)
})

type fixtureExpected struct {
	Width  int   `json:"width"`
	Height int   `json:"height"`
	RGB    []int `json:"rgb"`
	Alpha  int   `json:"alpha"`
	Center struct {
		X int `json:"x"`
		Y int `json:"y"`
	} `json:"center"`
	Corners []struct {
		X   int   `json:"x"`
		Y   int   `json:"y"`
		RGB []int `json:"rgb"`
	} `json:"corners"`
	GradientRow struct {
		Y     int `json:"y"`
		RMult int `json:"r_mult"`
		GMult int `json:"g_mult"`
		BBase int `json:"b_base"`
		BMult int `json:"b_mult"`
		Mask  int `json:"mask"`
	} `json:"gradient_row"`
	GradientCol struct {
		X     int `json:"x"`
		YMin  int `json:"y_min"`
		RMult int `json:"r_mult"`
		GMult int `json:"g_mult"`
		BBase int `json:"b_base"`
		BMult int `json:"b_mult"`
		Mask  int `json:"mask"`
	} `json:"gradient_col"`
	FrameCRC32 string `json:"frame_crc32"`
	Fixture    struct {
		TargetID        string `json:"target_id"`
		DesktopPassword string `json:"desktop_password"`
	} `json:"fixture"`
}

func vectorDir() string {
	return filepath.Join("..", "..", "internal", "rfb", "testdata", "vectors")
}

func loadFixtureExpected(t *testing.T) fixtureExpected {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorDir(), "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var e fixtureExpected
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func expectedRGBAFromFixture(e fixtureExpected) []byte {
	corners := map[[2]int][3]byte{}
	for _, c := range e.Corners {
		corners[[2]int{c.X, c.Y}] = [3]byte{byte(c.RGB[0]), byte(c.RGB[1]), byte(c.RGB[2])}
	}
	bg := [3]byte{byte(e.RGB[0]), byte(e.RGB[1]), byte(e.RGB[2])}
	out := make([]byte, 0, e.Width*e.Height*4)
	for y := 0; y < e.Height; y++ {
		for x := 0; x < e.Width; x++ {
			var rgb [3]byte
			if c, ok := corners[[2]int{x, y}]; ok {
				rgb = c
			} else if y == e.GradientRow.Y {
				m := e.GradientRow.Mask
				rgb = [3]byte{
					byte((x * e.GradientRow.RMult) & m),
					byte((x * e.GradientRow.GMult) & m),
					byte((e.GradientRow.BBase - x*e.GradientRow.BMult) & m),
				}
			} else if x == e.GradientCol.X && y >= e.GradientCol.YMin {
				m := e.GradientCol.Mask
				rgb = [3]byte{
					byte((y * e.GradientCol.RMult) & m),
					byte((y * e.GradientCol.GMult) & m),
					byte((e.GradientCol.BBase - y*e.GradientCol.BMult) & m),
				}
			} else {
				rgb = bg
			}
			out = append(out, rgb[0], rgb[1], rgb[2], byte(e.Alpha))
		}
	}
	return out
}

type fixtureRun struct {
	trace *traceRecord
	err   error
}

func startFixtureForTest(t *testing.T, cfg fixtureConfig, cred [vnc.CredentialBytes]byte) (string, chan fixtureRun) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan fixtureRun, 1)
	go func() {
		tr, err := serveFixture(ln, cfg, cred)
		_ = ln.Close()
		ch <- fixtureRun{trace: tr, err: err}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), ch
}

func connectAndFirstFrame(t *testing.T, addr string, cred [vnc.CredentialBytes]byte) (*rfb.FrameBuffer, *rfb.ServerInit) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := rfb.NewClient(conn, rfb.Options{
		Credential: func() ([]byte, error) { return append([]byte(nil), cred[:]...), nil },
		Policy:     rfb.Policy{Remote: "view", Clipboard: false},
	})
	init, err := client.Handshake()
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := client.RequestUpdate(false); err != nil {
		t.Fatal(err)
	}
	ev, err := client.ReadMessage()
	if err != nil {
		t.Fatalf("read first frame: %v", err)
	}
	if ev.Kind != rfb.EventFramebufferUpdate || ev.Rects != 1 || ev.Resized {
		t.Fatalf("event = %+v", ev)
	}
	_ = client.Close()
	return client.FrameBuffer(), init
}

func TestFixtureConstantsMatchExpectedJSON(t *testing.T) {
	exp := loadFixtureExpected(t)
	if FixtureTargetID != "fixture-target-01" || FixtureTargetID != exp.Fixture.TargetID {
		t.Fatalf("target_id mismatch: fixture=%q expected=%q", FixtureTargetID, exp.Fixture.TargetID)
	}
	if FixtureDesktopPassword != exp.Fixture.DesktopPassword {
		t.Fatalf("password mismatch: fixture=%q expected=%q", FixtureDesktopPassword, exp.Fixture.DesktopPassword)
	}
	cred, err := fixtureCredOnce()
	if err != nil {
		t.Fatalf("fixture credential derivation rejected by validatePassphrase/derive: %v", err)
	}
	if cred == [vnc.CredentialBytes]byte{} {
		t.Fatal("derived fixture credential is all zero")
	}
	// The passphrase is not the 8-printable-byte compatibility form, so it
	// must equal the PBKDF2-derived credential.
	if string(cred[:]) == FixtureDesktopPassword[:8] {
		t.Fatal("fixture credential unexpectedly used the 8-byte pass-through path")
	}
}

func TestFixtureRawAndTightFirstFrameTrace(t *testing.T) {
	exp := loadFixtureExpected(t)
	cred, err := fixtureCredOnce()
	if err != nil {
		t.Fatal(err)
	}
	wantPixels := expectedRGBAFromFixture(exp)
	wantCRC := crc32.ChecksumIEEE(wantPixels)
	expectedCRC := parseHex32(t, exp.FrameCRC32)
	if wantCRC != expectedCRC {
		t.Fatalf("independent pattern crc %08x != expected.json %08x", wantCRC, expectedCRC)
	}
	pfVec := strings.TrimSpace(string(mustRead(t, filepath.Join(vectorDir(), "set_pixel_format.hex"))))
	seVec := strings.TrimSpace(string(mustRead(t, filepath.Join(vectorDir(), "set_encodings.hex"))))
	rawVectorHex := strings.TrimSpace(string(mustRead(t, filepath.Join(vectorDir(), "first_frame_raw.hex"))))
	rawVector, err := hex.DecodeString(rawVectorHex)
	if err != nil {
		t.Fatalf("decode first_frame_raw.hex: %v", err)
	}

	// Raw fixture frame bytes must equal the hand-written raw vector.
	rawFrame, err := buildFixtureFrame(exp.Width, exp.Height, "raw")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawFrame, rawVector) {
		t.Fatalf("fixture raw frame (%d bytes) differs from first_frame_raw.hex (%d bytes)", len(rawFrame), len(rawVector))
	}

	for _, encoding := range []string{"raw", "tight"} {
		t.Run(encoding, func(t *testing.T) {
			cfg := fixtureConfig{Width: exp.Width, Height: exp.Height, Encoding: encoding}
			addr, done := startFixtureForTest(t, cfg, cred)
			fb, init := connectAndFirstFrame(t, addr, cred)
			if init.Width != exp.Width || init.Height != exp.Height || init.Name != "OwnMesh RFB Fixture" {
				t.Fatalf("ServerInit = %+v", init)
			}
			if fb.Width != exp.Width || fb.Height != exp.Height {
				t.Fatalf("framebuffer = %dx%d", fb.Width, fb.Height)
			}
			if !bytes.Equal(fb.Pixels(), wantPixels) {
				for i := range wantPixels {
					if fb.Pixels()[i] != wantPixels[i] {
						t.Fatalf("pixel byte %d = %02x, want %02x", i, fb.Pixels()[i], wantPixels[i])
					}
				}
			}
			if got := crc32.ChecksumIEEE(fb.Pixels()); got != expectedCRC {
				t.Fatalf("frame crc32 = %08x, want %08x", got, expectedCRC)
			}
			var run fixtureRun
			select {
			case run = <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("fixture did not exit after client closed")
			}
			if run.err != nil {
				t.Fatalf("fixture error: %v", run.err)
			}
			if run.trace == nil {
				t.Fatal("fixture returned nil trace")
			}
			if err := run.trace.verify(); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if len(run.trace.SetPixelFormatHex) != 1 || run.trace.SetPixelFormatHex[0] != pfVec {
				t.Fatalf("trace SetPixelFormatHex = %v, vector = %s", run.trace.SetPixelFormatHex, pfVec)
			}
			if len(run.trace.SetEncodingsHex) != 1 || run.trace.SetEncodingsHex[0] != seVec {
				t.Fatalf("trace SetEncodingsHex = %v, vector = %s", run.trace.SetEncodingsHex, seVec)
			}
			if run.trace.ClipboardMessageTypeCounts["6"] != 0 || run.trace.ContinuousUpdatesMessageTypeCounts["150"] != 0 {
				t.Fatalf("forbidden message counts = %+v / %+v", run.trace.ClipboardMessageTypeCounts, run.trace.ContinuousUpdatesMessageTypeCounts)
			}
			if len(run.trace.FburMs) == 0 {
				t.Fatal("trace has no fbur_ms")
			}
			if len(run.trace.Messages) < 3 || run.trace.Messages[0].Type != rfb.ClientMsgSetPixelFormat ||
				run.trace.Messages[1].Type != rfb.ClientMsgSetEncodings ||
				run.trace.Messages[2].Type != rfb.ClientMsgFramebufferUpdateRequest {
				t.Fatalf("trace messages = %+v", run.trace.Messages)
			}
			// Trace JSON must carry the desktop-compatible keys.
			blob, err := json.Marshal(run.trace)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{
				`"set_pixel_format_hex"`, `"set_encodings_hex"`,
				`"clipboard_message_type_counts":{"6":0}`,
				`"continuous_updates_message_type_counts":{"150":0}`,
				`"fbur_ms"`,
			} {
				if !strings.Contains(string(blob), key) {
					t.Fatalf("trace JSON missing %s: %s", key, blob)
				}
			}
		})
	}
}

func TestTraceVerifyRejectsMismatches(t *testing.T) {
	valid := newTrace()
	valid.SetPixelFormatHex = []string{expectedSetPixelFormatHex()}
	valid.SetEncodingsHex = []string{expectedSetEncodingsHex()}
	valid.FburMs = []int64{1, 2, 2}
	if err := valid.verify(); err != nil {
		t.Fatalf("valid trace rejected: %v", err)
	}
	badPF := *valid
	badPF.SetPixelFormatHex = []string{"00"}
	if badPF.verify() == nil {
		t.Fatal("bad SetPixelFormat hex accepted")
	}
	badSE := *valid
	badSE.SetEncodingsHex = nil
	if badSE.verify() == nil {
		t.Fatal("missing SetEncodings accepted")
	}
	badClip := *valid
	badClip.ClipboardMessageTypeCounts = map[string]int{"6": 1}
	if badClip.verify() == nil {
		t.Fatal("nonzero type 6 count accepted")
	}
	badCont := *valid
	badCont.ContinuousUpdatesMessageTypeCounts = map[string]int{"150": 1}
	if badCont.verify() == nil {
		t.Fatal("nonzero type 150 count accepted")
	}
	badFburEmpty := *valid
	badFburEmpty.FburMs = nil
	if badFburEmpty.verify() == nil {
		t.Fatal("empty fbur_ms accepted")
	}
	badFburZero := *valid
	badFburZero.FburMs = []int64{0, 1}
	if badFburZero.verify() == nil {
		t.Fatal("zero fbur_ms accepted")
	}
	badFburOrder := *valid
	badFburOrder.FburMs = []int64{5, 4}
	if badFburOrder.verify() == nil {
		t.Fatal("decreasing fbur_ms accepted")
	}
}

func TestBuildFixtureFrameEncodings(t *testing.T) {
	if _, err := buildFixtureFrame(4, 4, "bogus"); err == nil {
		t.Fatal("unsupported encoding accepted")
	}
	tight, err := buildFixtureFrame(64, 48, "tight")
	if err != nil {
		t.Fatal(err)
	}
	if len(tight) <= 4+12 {
		t.Fatalf("tight frame too short: %d", len(tight))
	}
	if tight[0] != rfb.ServerMsgFramebufferUpdate || tight[3] != 1 {
		t.Fatalf("tight frame header = %x", tight[:4])
	}
	if _, _, err := parseSize("64x48"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"64", "1x48", "64x1", "9000x9000", "axb"} {
		if _, _, err := parseSize(bad); err == nil {
			t.Fatalf("bad size %q accepted", bad)
		}
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseHex32(t *testing.T, s string) uint32 {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 4 {
		t.Fatalf("bad crc32 %q: %v", s, err)
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
