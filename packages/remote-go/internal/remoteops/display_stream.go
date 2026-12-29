// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// The first frame can span many reads on a relayed connection. After it
// arrives, a completely static desktop is a valid indefinite wait. In that
// case ask the authenticated SSH peer for a reply instead of forcing pixels.
type displayStream struct {
	io.ReadWriteCloser
	start          time.Time
	lastRead       atomic.Int64
	receivedPixels atomic.Bool
	done           chan struct{}
	closeOnce      sync.Once
}

func newDisplayStream(conn io.ReadWriteCloser) *displayStream {
	return &displayStream{ReadWriteCloser: conn, start: time.Now(), done: make(chan struct{})}
}

func (s *displayStream) Read(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(p)
	if n > 0 {
		s.lastRead.Store(int64(time.Since(s.start)))
	}
	return n, err
}

func (s *displayStream) Close() (err error) {
	s.closeOnce.Do(func() {
		close(s.done)
		err = s.ReadWriteCloser.Close()
	})
	return err
}

func (s *displayStream) idleRemaining(idle time.Duration) time.Duration {
	return idle - (time.Since(s.start) - time.Duration(s.lastRead.Load()))
}

func (s *displayStream) watch(idle, firstLimit time.Duration) {
	until := time.Now().Add(firstLimit)
	peer, canProbe := s.ReadWriteCloser.(interface{ keepAlive() error })
	var probe <-chan error
	var checked time.Time
	timer := time.NewTimer(min(idle, firstLimit))
	defer timer.Stop()
	for {
		select {
		case <-s.done:
			return
		case err := <-probe:
			if err != nil {
				_ = s.Close()
				return
			}
			probe = nil
			checked = time.Now()
		case <-timer.C:
		}
		first := !s.receivedPixels.Load()
		if first && !time.Now().Before(until) {
			_ = s.Close()
			return
		}
		wait := max(s.idleRemaining(idle), idle-time.Since(checked))
		if wait <= 0 {
			if !canProbe && !first {
				return // Plain fixtures can stay static after presenting.
			}
			if !canProbe || probe != nil {
				_ = s.Close()
				return
			}
			// A delayed first frame and a static desktop both need a
			// liveness check. Keep at most one probe outstanding. Pixel
			// traffic also proves progress while the SSH request is pending.
			reply := make(chan error, 1)
			probe = reply
			checked = time.Now()
			go func() { reply <- peer.keepAlive() }()
			wait = idle
		}
		if first {
			wait = min(wait, time.Until(until))
		}
		timer.Reset(wait)
	}
}
