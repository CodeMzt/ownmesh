// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/vectors"
)

type limitsFile struct {
	Rfb struct {
		PixelFormatMessageBytes int     `json:"pixel_format_message_bytes"`
		AllowedEncodings        []int32 `json:"allowed_encodings"`
		SetPixelFormat          struct {
			BitsPerPixel int  `json:"bits_per_pixel"`
			Depth        int  `json:"depth"`
			BigEndian    bool `json:"big_endian"`
			TrueColour   bool `json:"true_colour"`
			RedMax       int  `json:"red_max"`
			GreenMax     int  `json:"green_max"`
			BlueMax      int  `json:"blue_max"`
			RedShift     int  `json:"red_shift"`
			GreenShift   int  `json:"green_shift"`
			BlueShift    int  `json:"blue_shift"`
		} `json:"set_pixel_format"`
	} `json:"rfb"`
}

func TestContractRFBEncodingsAndPixelFormatMatchLimits(t *testing.T) {
	var limits limitsFile
	raw, err := os.ReadFile(filepath.Join(vectors.ProtocolDir(), "limits.json"))
	if err != nil {
		t.Fatalf("read limits.json: %v", err)
	}
	if err := json.Unmarshal(raw, &limits); err != nil {
		t.Fatalf("parse limits.json: %v", err)
	}
	gotEncs := rfb.AllowedEncodings(false, false)
	if !reflect.DeepEqual(gotEncs, limits.Rfb.AllowedEncodings) {
		t.Fatalf("AllowedEncodings(false,false) = %v, limits rfb.allowed_encodings = %v", gotEncs, limits.Rfb.AllowedEncodings)
	}
	pf := rfb.CanonicalPixelFormat()
	want := limits.Rfb.SetPixelFormat
	if pf.BitsPerPixel != uint8(want.BitsPerPixel) || pf.Depth != uint8(want.Depth) ||
		(pf.BigEndian != 0) != want.BigEndian || (pf.TrueColour != 0) != want.TrueColour ||
		int(pf.RedMax) != want.RedMax || int(pf.GreenMax) != want.GreenMax || int(pf.BlueMax) != want.BlueMax ||
		int(pf.RedShift) != want.RedShift || int(pf.GreenShift) != want.GreenShift || int(pf.BlueShift) != want.BlueShift {
		t.Fatalf("CanonicalPixelFormat = %+v, limits rfb.set_pixel_format = %+v", pf, want)
	}
	msg := rfb.CanonicalSetPixelFormatMessage()
	if len(msg) != limits.Rfb.PixelFormatMessageBytes || limits.Rfb.PixelFormatMessageBytes != 20 {
		t.Fatalf("SetPixelFormat length = %d, limits = %d", len(msg), limits.Rfb.PixelFormatMessageBytes)
	}
	expected := make([]byte, 20)
	expected[4] = byte(want.BitsPerPixel)
	expected[5] = byte(want.Depth)
	if want.BigEndian {
		expected[6] = 1
	}
	if want.TrueColour {
		expected[7] = 1
	}
	binary.BigEndian.PutUint16(expected[8:10], uint16(want.RedMax))
	binary.BigEndian.PutUint16(expected[10:12], uint16(want.GreenMax))
	binary.BigEndian.PutUint16(expected[12:14], uint16(want.BlueMax))
	expected[14] = byte(want.RedShift)
	expected[15] = byte(want.GreenShift)
	expected[16] = byte(want.BlueShift)
	t.Logf("set_pixel_format hex compare: canonical=%x limits=%x", msg[:], expected)
	if !bytes.Equal(msg[:], expected) {
		t.Fatalf("SetPixelFormat bytes mismatch: %x != %x", msg[:], expected)
	}
}
