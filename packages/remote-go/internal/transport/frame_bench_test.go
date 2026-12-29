// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import "testing"

// Measure one steady-state frame through both sides of the native bridge.
func BenchmarkFramePublishCopy(b *testing.B) {
	const w, h = 1920, 1080
	var f FrameStore
	src, dst := make([]byte, w*h*4), make([]byte, w*h*4)
	dirty := []Rect{{W: w, H: h}}
	if _, err := f.Publish(w, h, src, dirty); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src[0] = byte(i)
		seq, err := f.Publish(w, h, src, dirty)
		if err != nil {
			b.Fatal(err)
		}
		meta := f.Poll(seq - 1)
		if _, err = f.Copy(meta.Sequence, dst); err != nil || dst[0] != byte(i) {
			b.Fatalf("snapshot mismatch: %v", err)
		}
	}
}

// Compare the same snapshot API with and without the final platform copy.
// Use -benchtime=100x so full-frame copies are exercised on each run.
func BenchmarkFrameRegions(b *testing.B) {
	const w, h = 1920, 1080
	for _, tc := range []struct {
		name   string
		damage Rect
	}{
		{"Cursor", Rect{X: 950, Y: 400, W: 64, H: 64}},
		{"Window", Rect{X: 320, Y: 160, W: 960, H: 540}},
		{"Full", Rect{W: w, H: h}},
	} {
		for _, consume := range []bool{false, true} {
			name := tc.name
			if consume {
				name += "Copy"
			}
			b.Run(name, func(b *testing.B) {
				e := NewEngine()
				defer e.Destroy()
				handle, _ := e.Open(openReq(""), nil)
				src, dst := make([]byte, w*h*4), make([]byte, w*h*4)
				if _, err := e.PublishFrame(handle, w, h, src, nil); err != nil {
					b.Fatal(err)
				}
				r := tc.damage
				offset := (r.Y*w + r.X) * 4
				region := []Rect{r}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					src[offset] = byte(i)
					seq, err := e.PublishUpdate(handle, w, h, src, region)
					if err != nil {
						b.Fatal(err)
					}
					if consume {
						meta, err := e.PollFrame(handle, seq-1)
						if err != nil {
							b.Fatal(err)
						}
						if _, err = e.CopyFrame(handle, meta.Sequence, dst); err != nil || dst[offset] != byte(i) {
							b.Fatal("stale snapshot")
						}
					}
				}
			})
		}
	}
}
