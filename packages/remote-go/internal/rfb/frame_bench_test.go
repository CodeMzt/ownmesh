// SPDX-License-Identifier: GPL-3.0-or-later

package rfb

import (
	"bufio"
	"bytes"
	"testing"
)

// Use the real decoder and a reusable wire transcript, without socket latency.
func BenchmarkFramebufferUpdate(b *testing.B) {
	const w, h = 1920, 1080
	for _, tc := range []struct {
		name string
		rect []byte
	}{
		{"Scroll", copyRectMsg(0, 0, w, h-24, 0, 24)},
		{"Raw", rawRect(0, 0, w, h, make([]byte, w*h*4))},
		{"Window", rawRect(53, 20, 960, 540, make([]byte, 960*540*4))},
	} {
		b.Run(tc.name, func(b *testing.B) {
			update := fbUpdate(tc.rect)[1:]
			var input bytes.Reader
			fb, err := NewFrameBuffer(w, h)
			if err != nil {
				b.Fatal(err)
			}
			c := Client{br: bufio.NewReader(&input), fb: fb}
			input.Reset(update)
			if _, err := c.readFramebufferUpdate(); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				input.Reset(update)
				if _, err := c.readFramebufferUpdate(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
