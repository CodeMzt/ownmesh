// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"time"

	"ownmesh/remote-go/internal/transport"
)

// A saved password may only be read after SSH host verification. Keep the
// authenticated subsystem for the immediately following rfb.open on this
// handle, without sending a second dial or keeping a secret in this map.
type preparedStream struct {
	params openParams
	conn   io.ReadWriteCloser
	until  time.Time
	timer  *time.Timer
}

func (s *preparedStream) close() {
	if s != nil && s.conn != nil {
		_ = s.conn.Close()
	}
}

// Exactly one of open, timeout or session teardown takes the stream.
func (o *ops) takePrepared(sess *transport.Session) *preparedStream {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := o.prepared[sess]
	if s != nil {
		delete(o.prepared, sess)
		s.timer.Stop()
	}
	return s
}

func (o *ops) prepare(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	p, err := parseOpenParams(call.Params)
	if err != nil {
		return nil, err
	}
	if p.Transport != "ssh" || p.SSHHostFingerprint == "" || p.DesktopPassword != "" {
		return nil, invalidParam("rfb.prepare requires pinned SSH without a password")
	}
	sess := call.Session
	if !sess.ClaimOpen() {
		return nil, &transport.Error{Code: transport.CodeInvalidRequest, Message: "session is already open"}
	}
	// TCP, SSH and subsystem setup each have a stall limit. Allow
	// two phase budgets in total, never three independent full waits.
	conn, err := o.dial(ctx, sess, p, time.Now().Add(2*o.deps.HandshakeTimeout))
	if err != nil {
		return nil, err
	}
	o.installSessionCloseHook(sess)
	s := &preparedStream{params: *p, conn: conn, until: time.Now().Add(DefaultHandshakeTimeout)}
	o.mu.Lock()
	o.prepared[sess] = s
	s.timer = time.AfterFunc(time.Until(s.until), func() { o.takePrepared(sess).close() })
	o.mu.Unlock()
	return map[string]any{"prepared": true}, nil
}
