// SPDX-License-Identifier: GPL-3.0-or-later

package transport

import "sync"

// Frame limits mirror the RFB framebuffer bounds (03 §6.1).
const (
	MinFrameDimension = 1
	MaxFrameDimension = 8192
	MaxFramePixels    = 9_000_000
)

// Rect is an inclusive-exclusive dirty rectangle in pixels.
type Rect struct {
	X int
	Y int
	W int
	H int
}

// FrameMeta describes the latest published frame sequence.
type FrameMeta struct {
	Sequence uint64
	Width    int
	Height   int
	Dirty    []Rect
	Pending  bool // true when Sequence > sinceSequence and pixels are available
}

// FrameStore holds one atomically published RGBA8888 frame snapshot. Pixels
// are published whole; Poll only reports metadata and Copy copies the snapshot
// identified by sequence, so partial/dirty publication cannot expose a torn
// frame.
type FrameStore struct {
	mu          sync.RWMutex
	seq         uint64
	width       int
	height      int
	pixels      []byte
	dirty       []Rect
	incremental bool
}

// Publish validates and atomically replaces the frame snapshot.
func (f *FrameStore) Publish(w, h int, rgba []byte, dirty []Rect) (uint64, error) {
	return f.publish(w, h, rgba, dirty, false)
}

func (f *FrameStore) publish(w, h int, rgba []byte, dirty []Rect, incremental bool) (uint64, error) {
	if w < MinFrameDimension || h < MinFrameDimension || w > MaxFrameDimension || h > MaxFrameDimension {
		return 0, fail(CodeFrameInvalid, "frame dimensions out of range")
	}
	if int64(w)*int64(h) > MaxFramePixels {
		return 0, fail(CodeFrameInvalid, "frame exceeds 9,000,000 pixels")
	}
	if len(rgba) != w*h*4 {
		return 0, fail(CodeFrameInvalid, "RGBA buffer length must be width*height*4")
	}
	for _, r := range dirty {
		if r.W < 0 || r.H < 0 || r.X < 0 || r.Y < 0 || r.X > w-r.W || r.Y > h-r.H {
			return 0, fail(CodeFrameInvalid, "dirty rectangle outside frame")
		}
	}

	// Readers copy under RLock and never retain this storage. Reuse it while
	// the frame size is stable and release oversized buffers on resize.
	f.mu.Lock()
	if len(f.pixels) != len(rgba) {
		f.pixels = make([]byte, len(rgba))
	}
	// Only the decoder knows which pixels changed. Copy the bounding box
	// under the same lock as the sequence update, never a list of overlapping
	// regions. First frames and changes of shape always replace every pixel.
	f.incremental = incremental
	switch {
	case !incremental || len(dirty) > 1:
		copy(f.pixels, rgba)
	case w != f.width || h != f.height:
		copy(f.pixels, rgba)
		dirty = []Rect{{W: w, H: h}}
	case len(dirty) == 1:
		r := dirty[0]
		start := (r.Y*w + r.X) * 4
		if r.W == w {
			end := start + r.H*w*4
			copy(f.pixels[start:end], rgba[start:end])
		} else {
			for range r.H {
				end := start + r.W*4
				copy(f.pixels[start:end], rgba[start:end])
				start += w * 4
			}
		}
	}
	f.dirty = append(f.dirty[:0], dirty...)
	f.seq++
	f.width, f.height = w, h
	seq := f.seq
	f.mu.Unlock()
	return seq, nil
}

// Poll returns metadata for the latest frame when its sequence is newer than
// sinceSequence.
func (f *FrameStore) Poll(sinceSequence uint64) FrameMeta {
	f.mu.RLock()
	defer f.mu.RUnlock()
	meta := FrameMeta{Sequence: f.seq, Width: f.width, Height: f.height}
	if f.seq == 0 || f.seq <= sinceSequence {
		return meta
	}
	meta.Pending = true
	if f.incremental && sinceSequence != f.seq-1 {
		// A slow reader may have missed earlier changes outside this region.
		meta.Dirty = []Rect{{W: f.width, H: f.height}}
	} else {
		meta.Dirty = append([]Rect(nil), f.dirty...)
	}
	return meta
}

// Copy copies the snapshot with the given sequence into dst. It returns the
// required byte length; when dst is too small it returns buffer_too_small
// without copying.
func (f *FrameStore) Copy(sequence uint64, dst []byte) (int, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.seq == 0 || sequence != f.seq {
		return 0, fail(CodeFrameUnavailable, "frame sequence is not the latest snapshot")
	}
	need := len(f.pixels)
	if len(dst) < need {
		return need, fail(CodeBufferTooSmall, "destination buffer is too small")
	}
	copy(dst[:need], f.pixels)
	return need, nil
}

// Size returns the latest frame byte size (width*height*4), or 0 when no frame
// has been published.
func (f *FrameStore) Size() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.pixels)
}
