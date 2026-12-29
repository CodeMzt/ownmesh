package rfb

import (
	"compress/zlib"
	"errors"
	"io"
	"sync"
)

var (
	errTightStreamClosed  = errors.New("tight zlib stream closed")
	errTightTooShort      = errors.New("tight zlib stream produced too little data")
	errTightTooLarge      = errors.New("tight zlib stream produced too much data")
	errTightStreamEnded   = errors.New("tight zlib stream already ended")
	errTightOutputPending = errors.New("tight zlib stream has unconsumed output")
)

// tightZlibStream validates one persistent Tight zlib stream (streams 0..3).
// The decoder goroutine is fed compressed chunks exactly as they arrive on the
// wire; it must produce exactly the expected number of bytes for each Tight
// rectangle, including across multiple FramebufferUpdate messages. A reset
// flag in the control byte closes the stream and discards its state.
type tightZlibStream struct {
	mu       sync.Mutex
	cond     *sync.Cond
	input    []byte
	out      []byte // only palette filters need the inflated bytes
	produced int
	limit    int
	err      error
	ended    bool
	closed   bool
	waiting  bool
	active   bool
	done     chan struct{}
}

func newTightZlibStream() *tightZlibStream {
	s := &tightZlibStream{}
	s.cond = sync.NewCond(&s.mu)
	return s
}

type tightZlibInput struct{ s *tightZlibStream }

func (r *tightZlibInput) Read(p []byte) (int, error) {
	return r.s.readInput(p)
}

func (r *tightZlibInput) ReadByte() (byte, error) {
	s := r.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.input) == 0 {
		if s.closed {
			return 0, errTightStreamClosed
		}
		s.waiting = true
		s.cond.Broadcast()
		s.cond.Wait()
	}
	if s.closed {
		return 0, errTightStreamClosed
	}
	b := s.input[0]
	s.input = s.input[1:]
	s.waiting = false
	return b, nil
}

func (s *tightZlibStream) readInput(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.input) == 0 {
		if s.closed {
			return 0, errTightStreamClosed
		}
		s.waiting = true
		s.cond.Broadcast()
		s.cond.Wait()
	}
	if s.closed {
		return 0, errTightStreamClosed
	}
	n := copy(p, s.input)
	s.input = s.input[n:]
	s.waiting = false
	return n, nil
}

func (s *tightZlibStream) launchLocked() {
	s.active = true
	s.done = make(chan struct{})
	done := s.done
	go s.decode(done)
}

func (s *tightZlibStream) decode(done chan struct{}) {
	defer close(done)
	zr, err := zlib.NewReader(&tightZlibInput{s: s})
	if err != nil {
		s.setDecoderResult(err)
		return
	}
	defer zr.Close()
	buf := make([]byte, 32*1024)
	for {
		n, err := zr.Read(buf)
		if n > 0 && !s.appendOutput(buf[:n]) {
			return
		}
		if err != nil {
			s.setDecoderResult(err)
			return
		}
	}
}

func (s *tightZlibStream) appendOutput(b []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.limit > 0 && s.produced+len(b) > s.limit {
		if s.err == nil {
			s.err = errTightTooLarge
		}
		s.cond.Broadcast()
		return false
	}
	s.produced += len(b)
	if s.out != nil {
		s.out = append(s.out, b...)
	}
	s.cond.Broadcast()
	return true
}

func (s *tightZlibStream) setDecoderResult(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if errors.Is(err, io.EOF) {
		s.ended = true
	} else if s.err == nil {
		s.err = err
	}
	s.cond.Broadcast()
}

// decodeChunk checks the exact inflated length of one Tight data chunk,
// retaining pixels only for palette validation. If
// the decoder consumes the chunk and still needs input, the rectangle is
// rejected as truncated instead of blocking the relay.
func (s *tightZlibStream) decodeChunk(chunk []byte, expected int, keepPixels bool) ([]byte, error) {
	if expected < 0 {
		return nil, errTightTooShort
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errTightStreamClosed
	}
	if s.err != nil {
		return nil, s.err
	}
	if s.ended {
		return nil, errTightStreamEnded
	}
	if s.produced != 0 {
		return nil, errTightOutputPending
	}
	if keepPixels {
		s.out = []byte{}
	}
	s.limit = expected + 1
	s.waiting = false
	s.input = chunk
	s.cond.Broadcast()
	if !s.active {
		s.launchLocked()
	}
	for {
		if s.closed {
			return nil, errTightStreamClosed
		}
		if s.err != nil {
			return nil, s.err
		}
		if s.produced > expected {
			return nil, errTightTooLarge
		}
		if s.waiting || s.ended {
			if s.produced == expected {
				out := s.out
				s.input = nil
				s.out = nil
				s.produced = 0
				s.limit = 0
				s.waiting = false
				return out, nil
			}
			return nil, errTightTooShort
		}
		s.cond.Wait()
	}
}

func (s *tightZlibStream) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cond.Broadcast()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}
