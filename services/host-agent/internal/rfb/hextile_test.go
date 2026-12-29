package rfb

import (
	"bufio"
	"bytes"
	"testing"
)

type tileSink struct {
	data   bytes.Buffer
	writes int
}

func (s *tileSink) Write(p []byte) (int, error) {
	s.writes++
	return s.data.Write(p)
}

func (s *tileSink) Read(p []byte) (int, error) { return s.data.Read(p) }
func (*tileSink) Close() error                 { return nil }

func TestHextileRelayStopsAtRectangleBoundary(t *testing.T) {
	// One row of raw tiles, a coloured subrect, then a partial edge tile.
	frame := bytes.Repeat(append([]byte{1}, make([]byte, 16*16*4)...), 16)
	frame = append(frame, 0x1a, 1, 2, 3, 0, 1, 4, 5, 6, 0, 0, 0, 1)
	frame = append(frame, make([]byte, 3*16*4)...)
	sink := new(tileSink)
	g := &guard{toClient: bufio.NewWriterSize(sink, 16*1024), brS: bufio.NewReaderSize(bytes.NewReader(append(frame, 2)), 64*1024)}
	if v := g.parseHextile(17*16+3, 16, 4); v != nil {
		t.Fatal(v)
	}
	if err := g.toClient.Flush(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(frame, sink.data.Bytes()) || sink.writes > 2 {
		t.Fatalf("forwarded %d/%d bytes in %d writes", sink.data.Len(), len(frame), sink.writes)
	}
	if next, err := g.brS.ReadByte(); err != nil || next != 2 {
		t.Fatal("lost the following Bell message")
	}
}

// A 1920x1080 frame of small updates, with the last row only eight pixels tall.
func BenchmarkHextileRelay(b *testing.B) {
	tile := []byte{0x0e, 1, 2, 3, 0, 9, 8, 7, 0, 1, 0, 0}
	frame := bytes.Repeat(tile, 120*68)
	sink := new(tileSink)
	sink.data.Grow(len(frame))
	g := &guard{toClient: bufio.NewWriterSize(sink, 16*1024), brS: bufio.NewReaderSize(nil, 64*1024)}
	b.ReportAllocs()
	for b.Loop() {
		g.brS.Reset(bytes.NewReader(frame))
		sink.data.Reset()
		sink.writes = 0
		if v := g.parseHextile(1920, 1080, 4); v != nil {
			b.Fatal(v)
		}
		if err := g.toClient.Flush(); err != nil {
			b.Fatal(err)
		}
	}
	if !bytes.Equal(sink.data.Bytes(), frame) {
		b.Fatal("relayed pixels changed")
	}
	b.ReportMetric(float64(sink.writes), "writes/frame")
}
