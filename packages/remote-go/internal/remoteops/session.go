// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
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
	conn    *displayStream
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

	// Only the reader owns paceTimer. Quality changes can wake it early.
	paceTimer   *time.Timer
	paceChanged chan struct{}
	stopCh      chan struct{}
	stopOnce    sync.Once
	doneCh      chan struct{}
	closed      atomic.Bool
}

func newRFBSession(handle uint64, engine *transport.Engine, announce PublishFunc, clock Clock, conn *displayStream, client *rfb.Client, pacer *rfb.Pacing, policy rfb.Policy, w, h int) *rfbSession {
	return &rfbSession{
		handle: handle, engine: engine, publish: announce, clock: clock,
		conn: conn, client: client, policy: policy, pacer: pacer,
		fbW: w, fbH: h,
		paceChanged: make(chan struct{}, 1), stopCh: make(chan struct{}), doneCh: make(chan struct{}),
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
		wait := st.pacer.NextDue().Sub(st.clock.Now())
		st.stateMu.Unlock()
		if wait <= 0 {
			return !st.isClosed()
		}
		if st.paceTimer == nil {
			st.paceTimer = time.NewTimer(wait)
		} else {
			st.paceTimer.Reset(wait)
		}
		select {
		case <-st.stopCh:
			st.paceTimer.Stop()
			return false
		case <-st.paceChanged:
			st.paceTimer.Stop()
		case <-st.paceTimer.C:
		}
	}
}
