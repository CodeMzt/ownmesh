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
// stateMu protects pacer and cached session metadata and is NEVER held across
// blocking ReadMessage or network Write calls.
type rfbSession struct {
	handle  uint64
	engine  *transport.Engine
	publish PublishFunc
	clock   Clock
	conn    io.ReadWriteCloser
	client  *rfb.Client
	policy  rfb.Policy

	stateMu            sync.Mutex
	pacer              *rfb.Pacing
	fbW                int
	fbH                int
	lastX              int
	lastY              int
	lastButtons        uint8
	screens            []rfb.Screen
	selectedDisplay    int
	clipboardText      string
	clipboardAvailable bool
	clipboardSeq       uint64

	stopCh   chan struct{}
	stopOnce sync.Once
	doneCh   chan struct{}
	closed   atomic.Bool
}

func newRFBSession(handle uint64, engine *transport.Engine, announce PublishFunc, clock Clock, conn io.ReadWriteCloser, client *rfb.Client, pacer *rfb.Pacing, policy rfb.Policy, w, h int) *rfbSession {
	return &rfbSession{
		handle: handle, engine: engine, publish: announce, clock: clock,
		conn: conn, client: client, policy: policy, pacer: pacer,
		fbW: w, fbH: h,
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
		st.stateMu.Lock()
		due := st.pacer.Due()
		var wait time.Duration
		if !due {
			wait = st.pacer.NextDue().Sub(st.clock.Now())
		}
		st.stateMu.Unlock()
		if due {
			return true
		}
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
