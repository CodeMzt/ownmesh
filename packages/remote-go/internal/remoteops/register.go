// SPDX-License-Identifier: GPL-3.0-or-later

// Package remoteops registers the 8.5b RFB operations (rfb.open and rfb.close)
// on the transport engine and drives the RFB reader loop behind the pull model.
package remoteops

import (
	"context"
	"io"
	"sync"
	"time"

	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/sshclient"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/vnc"
)

// DefaultHandshakeTimeout is the default rfb.open establish deadline and
// covers credential derivation (including PBKDF2), dialing and the RFB
// handshake. Override per registration with Deps.HandshakeTimeout (tests may
// raise it to 30 s).
const DefaultHandshakeTimeout = 8 * time.Second

// Clock is the pacing time source; rfb.Clock is the minimal interface it needs.
type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// PublishFunc forwards a decoded RGBA frame to the engine's frame store.
type PublishFunc func(handle uint64, w, h int, rgba []byte, dirty []transport.Rect) (uint64, error)

// DialParams describes the transport endpoint for Dialer.Dial.
type DialParams struct {
	Host               string
	Port               int
	TargetID           string
	HostKeyFingerprint string
	Timeout            time.Duration
}

// Dialer opens the RFB byte stream (the default implementation authenticates
// SSH and opens the ownmesh-rfb subsystem).
type Dialer interface {
	Dial(ctx context.Context, params DialParams) (io.ReadWriteCloser, error)
}

// Deps are the platform dependencies for RFB operations. Zero values get
// safe defaults: real clock, engine.PublishFrame, default SSH dialer (requires
// SSHKey), and 8 s handshake timeout.
type Deps struct {
	SSHKey           keystore.SSHKey
	CredentialVault  keystore.CredentialVault
	Dialer           Dialer
	Clock            Clock
	Publish          PublishFunc
	HandshakeTimeout time.Duration
}

type ops struct {
	engine   *transport.Engine
	deps     Deps
	mu       sync.Mutex
	sessions map[*transport.Session]*rfbSession
}

// Register installs rfb.open and rfb.close on e. Only those two ops are
// registered; input/clipboard/quality ops remain unknown.
func Register(e *transport.Engine, d Deps) error {
	return registerWith(newOps(e, d))
}

func newOps(e *transport.Engine, d Deps) *ops {
	if e == nil {
		return nil
	}
	if d.Clock == nil {
		d.Clock = realClock{}
	}
	if d.Publish == nil {
		d.Publish = e.PublishFrame
	}
	if d.HandshakeTimeout <= 0 {
		d.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if d.Dialer == nil {
		d.Dialer = &sshDialer{key: d.SSHKey, timeout: d.HandshakeTimeout}
	}
	return &ops{engine: e, deps: d, sessions: make(map[*transport.Session]*rfbSession)}
}

func registerWith(o *ops) error {
	if o == nil || o.engine == nil {
		return &transport.Error{Code: transport.CodeInvalidParams, Message: "engine is required"}
	}
	if err := o.engine.RegisterOp("rfb.open", o.open); err != nil {
		return err
	}
	if err := o.engine.RegisterOp("rfb.close", o.close); err != nil {
		return err
	}
	return nil
}

type sshConn struct {
	client *sshclient.Client
	sess   *sshclient.Session
}

func (c *sshConn) Read(p []byte) (int, error)  { return c.sess.Read(p) }
func (c *sshConn) Write(p []byte) (int, error) { return c.sess.Write(p) }
func (c *sshConn) Close() error {
	_ = c.sess.Close()
	return c.client.Close()
}

type sshDialer struct {
	key     keystore.SSHKey
	timeout time.Duration
}

func (d *sshDialer) Dial(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
	signer, err := sshclient.NewKeySigner(ctx, d.key)
	if err != nil {
		return nil, err
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = d.timeout
	}
	client, derr := sshclient.Dial(ctx, sshclient.DialConfig{
		Host:               p.Host,
		Port:               p.Port,
		User:               p.TargetID,
		HostKeyFingerprint: p.HostKeyFingerprint,
		Signer:             signer,
		Timeout:            timeout,
	})
	if derr != nil {
		return nil, derr
	}
	sess, oerr := client.OpenSubsystem(sshclient.SubsystemRFB)
	if oerr != nil {
		_ = client.Close()
		return nil, oerr
	}
	return &sshConn{client: client, sess: sess}, nil
}

func toTransportError(err error) *transport.Error {
	if err == nil {
		return nil
	}
	if e, ok := err.(*transport.Error); ok {
		return e
	}
	if c := rfb.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "RFB operation failed"}
	}
	if c := sshclient.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "SSH operation failed"}
	}
	if c := vnc.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "credential operation failed"}
	}
	return &transport.Error{Code: transport.CodeInternalError, Message: "remote operation failed"}
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (o *ops) resolveCredential(ctx context.Context, p *openParams) ([]byte, *transport.Error) {
	if p.DesktopPassword != "" {
		pass := []byte(p.DesktopPassword)
		defer zeroBytes(pass)
		cred, err := vnc.DeriveCredentialBytes(pass, p.TargetID)
		if err != nil {
			return nil, toTransportError(err)
		}
		out := append([]byte(nil), cred[:]...)
		cred = [vnc.CredentialBytes]byte{}
		return out, nil
	}
	if o.deps.CredentialVault != nil {
		cred, err := o.deps.CredentialVault.LoadDesktopCredential(ctx, p.TargetID)
		if err == nil && len(cred) == vnc.CredentialBytes {
			return cred, nil
		}
		if cred != nil {
			zeroBytes(cred)
		}
	}
	return nil, &transport.Error{Code: "password_required", Message: "desktop password is required"}
}

func handshakeTimeoutError() *transport.Error {
	return &transport.Error{Code: "handshake_timeout", Message: "RFB handshake timed out"}
}

func (o *ops) dial(ctx context.Context, sess *transport.Session, p *openParams, deadline time.Time) (io.ReadWriteCloser, *transport.Error) {
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if !time.Now().Before(deadline) {
		return nil, handshakeTimeoutError()
	}
	dialTimeout := time.Until(deadline)
	if dialTimeout <= 0 {
		return nil, handshakeTimeoutError()
	}
	watcherDone := make(chan struct{})
	go func() {
		select {
		case <-sess.Done():
			cancel()
		case <-dctx.Done():
		}
		close(watcherDone)
	}()

	type dialResult struct {
		conn io.ReadWriteCloser
		err  error
	}
	resultCh := make(chan dialResult, 1)
	go func() {
		if p.Transport == "tcp" {
			c, err := dialFixtureTransport(dctx, p.Host, p.Port)
			resultCh <- dialResult{conn: c, err: err}
			return
		}
		c, err := o.deps.Dialer.Dial(dctx, DialParams{
			Host: p.Host, Port: p.Port, TargetID: p.TargetID,
			HostKeyFingerprint: p.SSHHostFingerprint, Timeout: dialTimeout,
		})
		resultCh <- dialResult{conn: c, err: err}
	}()
	select {
	case <-sess.Done():
		go func() {
			r := <-resultCh
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		<-watcherDone
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
	case <-dctx.Done():
		go func() {
			r := <-resultCh
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		<-watcherDone
		if sessClosed(sess) {
			return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
		}
		if dctx.Err() == context.DeadlineExceeded || !time.Now().Before(deadline) {
			return nil, handshakeTimeoutError()
		}
		return nil, &transport.Error{Code: transport.CodeInternalError, Message: "dial cancelled"}
	case r := <-resultCh:
		cancel()
		<-watcherDone
		if r.err != nil {
			if r.conn != nil {
				_ = r.conn.Close()
			}
			if sessClosed(sess) {
				return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
			}
			if !time.Now().Before(deadline) {
				return nil, handshakeTimeoutError()
			}
			return nil, toTransportError(r.err)
		}
		if r.conn == nil {
			return nil, &transport.Error{Code: transport.CodeInternalError, Message: "dialer returned no connection"}
		}
		select {
		case <-sess.Done():
			_ = r.conn.Close()
			return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
		default:
		}
		if !time.Now().Before(deadline) {
			_ = r.conn.Close()
			return nil, handshakeTimeoutError()
		}
		return r.conn, nil
	}
}

func handshakeWithTimeout(sess *transport.Session, conn io.Closer, client *rfb.Client, timeout time.Duration) (*rfb.ServerInit, *transport.Error) {
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	var mu sync.Mutex
	done := false
	timedOut := false
	cancelled := false
	stop := make(chan struct{})
	closerDone := make(chan struct{})
	timer := time.NewTimer(timeout)
	go func() {
		defer close(closerDone)
		defer timer.Stop()
		select {
		case <-stop:
		case <-timer.C:
			mu.Lock()
			if !done {
				done = true
				timedOut = true
				_ = conn.Close()
			}
			mu.Unlock()
		case <-sess.Done():
			mu.Lock()
			if !done {
				done = true
				cancelled = true
				_ = conn.Close()
			}
			mu.Unlock()
		}
	}()
	init, err := client.Handshake()
	mu.Lock()
	if !done {
		done = true
		close(stop)
	}
	wasTimedOut, wasCancelled := timedOut, cancelled
	mu.Unlock()
	<-closerDone
	if err != nil {
		if wasTimedOut {
			return nil, handshakeTimeoutError()
		}
		if wasCancelled || sessClosed(sess) {
			return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during handshake"}
		}
		return nil, toTransportError(err)
	}
	if wasTimedOut {
		_ = conn.Close()
		return nil, handshakeTimeoutError()
	}
	if wasCancelled || sessClosed(sess) {
		_ = conn.Close()
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during handshake"}
	}
	return init, nil
}

func sessClosed(sess *transport.Session) bool {
	select {
	case <-sess.Done():
		return true
	default:
		return false
	}
}

func (o *ops) open(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	if !call.Session.ClaimOpen() {
		return nil, &transport.Error{Code: transport.CodeInvalidRequest, Message: "session is already open"}
	}
	p, perr := parseOpenParams(call.Params)
	if perr != nil {
		return nil, perr
	}
	timeout := o.deps.HandshakeTimeout
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	openCtx, cancelOpen := context.WithDeadline(ctx, deadline)
	defer cancelOpen()
	if sessClosed(call.Session) {
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed before credential derivation"}
	}
	cred, cerr := o.resolveCredential(openCtx, p)
	if cerr != nil {
		if sessClosed(call.Session) {
			return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during credential derivation"}
		}
		if !time.Now().Before(deadline) {
			return nil, handshakeTimeoutError()
		}
		return nil, cerr
	}
	defer zeroBytes(cred)
	if sessClosed(call.Session) {
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during credential derivation"}
	}
	if !time.Now().Before(deadline) {
		return nil, handshakeTimeoutError()
	}
	credCopy := append([]byte(nil), cred...)
	defer zeroBytes(credCopy)

	conn, derr := o.dial(openCtx, call.Session, p, deadline)
	if derr != nil {
		return nil, derr
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		_ = conn.Close()
		return nil, handshakeTimeoutError()
	}
	opts := rfb.Options{
		Credential: func() ([]byte, error) {
			return append([]byte(nil), credCopy...), nil
		},
		Policy:              rfb.Policy{Remote: p.RemoteGrant, Clipboard: p.Clipboard},
		EnableTextExtension: p.Clipboard,
	}
	client := rfb.NewClient(conn, opts)
	init, herr := handshakeWithTimeout(call.Session, conn, client, remaining)
	if herr != nil {
		_ = conn.Close()
		_ = client.Close()
		return nil, herr
	}
	quality := rfb.QualityBalanced
	switch p.RequestedFPS {
	case 60:
		quality = rfb.QualitySmooth
	case 15:
		quality = rfb.QualityLow
	}
	pacer, err := rfb.NewPacing(o.deps.Clock, quality)
	if err != nil {
		_ = conn.Close()
		_ = client.Close()
		return nil, toTransportError(err)
	}
	st := newRFBSession(call.Session.Handle(), o.engine, o.deps.Publish, o.deps.Clock, conn, client, pacer)
	o.mu.Lock()
	o.sessions[call.Session] = st
	o.mu.Unlock()
	call.Session.SetOnClose(func() {
		o.removeSession(call.Session)
		st.close()
	})
	// Send the first non-incremental FramebufferUpdateRequest before returning.
	st.clientMu.Lock()
	rerr := st.client.RequestUpdate(false)
	if rerr == nil {
		st.pacer.MarkRequest()
	}
	st.clientMu.Unlock()
	if rerr != nil {
		o.removeSession(call.Session)
		call.Session.SetOnClose(nil)
		st.close()
		_ = client.Close()
		return nil, toTransportError(rerr)
	}
	if sessClosed(call.Session) {
		o.removeSession(call.Session)
		call.Session.SetOnClose(nil)
		st.close()
		_ = client.Close()
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during open"}
	}
	go st.run()
	return map[string]any{
		"opened": true,
		"width":  init.Width,
		"height": init.Height,
		"title":  init.Name,
	}, nil
}

func (o *ops) removeSession(sess *transport.Session) {
	o.mu.Lock()
	delete(o.sessions, sess)
	o.mu.Unlock()
}

func (o *ops) close(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	o.mu.Lock()
	st := o.sessions[call.Session]
	o.mu.Unlock()
	if st != nil {
		st.close()
	}
	return map[string]any{"closed": true}, nil
}
