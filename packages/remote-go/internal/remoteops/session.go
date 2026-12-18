// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

// rfbSession owns one authenticated RFB stream and its reader goroutine.
type rfbSession struct {
	handle   uint64
	engine   *transport.Engine
	publish  PublishFunc
	clock    Clock
	conn     io.ReadWriteCloser
	client   *rfb.Client
	pacer    *rfb.Pacing
	clientMu sync.Mutex // protects rfb.Client writes and awaitingFullFrame
	stopCh   chan struct{}
	stopOnce sync.Once
	doneCh   chan struct{}
	closed   atomic.Bool
}

func newRFBSession(handle uint64, engine *transport.Engine, announce PublishFunc, clock Clock, conn io.ReadWriteCloser, client *rfb.Client, pacer *rfb.Pacing) *rfbSession {
	return &rfbSession{
		handle: handle, engine: engine, publish: announce, clock: clock,
		conn: conn, client: client, pacer: pacer,
		stopCh: make(chan struct{}), doneCh: make(chan struct{}),
	}
}

func (st *rfbSession) isClosed() bool { return st.closed.Load() }

// close signals the reader and closes the underlying stream. It never joins
// the reader, so it is safe to call from a handler holding callMu or from the
// engine OnClose hook outside callMu.
func (st *rfbSession) close() {
	st.closed.Store(true)
	st.stopOnce.Do(func() { close(st.stopCh) })
	if st.conn != nil {
		_ = st.conn.Close()
	}
}

func (st *rfbSession) waitPacing() bool {
	for {
		if st.pacer.Due() {
			return true
		}
		wait := st.pacer.NextDue().Sub(st.clock.Now())
		if wait <= 0 {
			continue
		}
		const maxPoll = 10 * time.Millisecond
		if wait > maxPoll {
			wait = maxPoll
		}
		timer := time.NewTimer(wait)
		select {
		case <-st.stopCh:
			timer.Stop()
			return false
		case <-timer.C:
		}
		if st.isClosed() {
			return false
		}
	}
}
