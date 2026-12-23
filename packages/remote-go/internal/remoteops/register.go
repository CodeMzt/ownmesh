// SPDX-License-Identifier: GPL-3.0-or-later

// Package remoteops registers the RFB, read-only SFTP listing, and
// ownmesh-transfer operations on the transport engine and drives the RFB
// reader loop behind the pull model.
package remoteops

import (
	"context"
	"io"
	"sync"
	"time"

	"ownmesh/remote-go/internal/files"
	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transfer"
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

// Dialer opens the RFB byte stream. The default implementation authenticates
// SSH and opens the ownmesh-rfb subsystem when built with SSH support; platform
// builds without a keystore injection surface use a not_configured stub.
type Dialer interface {
	Dial(ctx context.Context, params DialParams) (io.ReadWriteCloser, error)
}

// Deps are the platform dependencies for remote operations. Zero values get
// safe defaults: real clock, engine.PublishFrame, default SSH dialers
// (requiring SSHKey under !ownmesh_no_ssh, reporting not_configured under
// ownmesh_no_ssh), and 8 s handshake timeout.
type Deps struct {
	SSHKey           keystore.SSHKey
	CredentialVault  keystore.CredentialVault
	Dialer           Dialer
	DialSubsystem    func(ctx context.Context, params DialParams, subsystem string) (io.ReadWriteCloser, error)
	Clock            Clock
	Publish          PublishFunc
	HandshakeTimeout time.Duration
}

type ops struct {
	engine    *transport.Engine
	deps      Deps
	mu        sync.Mutex
	sessions  map[*transport.Session]*rfbSession
	transfers map[*transport.Session]*transferState
}

// Register installs the RFB, files.list, and transfer.* operations on e.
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
		d.Dialer = newDefaultDialer(d.SSHKey, d.HandshakeTimeout)
	}
	if d.DialSubsystem == nil {
		d.DialSubsystem = newDefaultSubsystemDialer(d.SSHKey, d.HandshakeTimeout)
	}
	return &ops{
		engine:    e,
		deps:      d,
		sessions:  make(map[*transport.Session]*rfbSession),
		transfers: make(map[*transport.Session]*transferState),
	}
}

func registerWith(o *ops) error {
	if o == nil || o.engine == nil {
		return &transport.Error{Code: transport.CodeInvalidParams, Message: "engine is required"}
	}
	handlers := []struct {
		name string
		fn   transport.OpHandler
	}{
		{"rfb.open", o.open},
		{"rfb.close", o.close},
		{"rfb.pointer", o.pointer},
		{"rfb.key", o.key},
		{"rfb.clipboard.send", o.clipboardSend},
		{"rfb.clipboard.fetch", o.clipboardFetch},
		{"rfb.quality", o.quality},
		{"rfb.display", o.display},
		{"files.list", o.filesList},
		{"transfer.upload.begin", o.transferUploadBegin},
		{"transfer.upload.resume", o.transferUploadResume},
		{"transfer.upload.write", o.transferUploadWrite},
		{"transfer.upload.commit", o.transferUploadCommit},
		{"transfer.upload.abort", o.transferUploadAbort},
		{"transfer.upload.status", o.transferUploadStatus},
		{"transfer.download.begin", o.transferDownloadBegin},
		{"transfer.download.read", o.transferDownloadRead},
		{"transfer.download.close", o.transferDownloadClose},
	}
	for _, h := range handlers {
		if err := o.engine.RegisterOp(h.name, h.fn); err != nil {
			return err
		}
	}
	return nil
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
	if c := transfer.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "transfer operation failed"}
	}
	if c := files.CodeOf(err); c != "" {
		return &transport.Error{Code: c, Message: "file operation failed"}
	}
	if c := sshErrorCode(err); c != "" {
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
	policy := rfb.Policy{Remote: p.RemoteGrant, Clipboard: p.Clipboard}
	opts := rfb.Options{
		Credential: func() ([]byte, error) {
			return append([]byte(nil), credCopy...), nil
		},
		Policy:              policy,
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
	st := newRFBSession(call.Session.Handle(), o.engine, o.deps.Publish, o.deps.Clock, conn, client, pacer, policy, init.Width, init.Height)
	o.mu.Lock()
	o.sessions[call.Session] = st
	o.mu.Unlock()
	o.installSessionCloseHook(call.Session)
	// Send the first non-incremental FramebufferUpdateRequest before returning.
	rerr := st.client.RequestUpdate(false)
	if rerr == nil {
		st.stateMu.Lock()
		st.pacer.MarkRequest()
		st.stateMu.Unlock()
	}
	if rerr != nil {
		o.removeSession(call.Session)
		st.close()
		_ = client.Close()
		return nil, toTransportError(rerr)
	}
	if sessClosed(call.Session) {
		o.removeSession(call.Session)
		st.close()
		_ = client.Close()
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during open"}
	}
	resp := map[string]any{
		"opened": true,
		"width":  init.Width,
		"height": init.Height,
		"title":  init.Name,
	}
	go st.run()
	return resp, nil
}

func (o *ops) installSessionCloseHook(sess *transport.Session) {
	sess.SetOnClose(func() {
		o.mu.Lock()
		st := o.sessions[sess]
		delete(o.sessions, sess)
		ts := o.transfers[sess]
		delete(o.transfers, sess)
		o.mu.Unlock()
		if st != nil {
			st.close()
		}
		if ts != nil {
			ts.close()
		}
	})
}

func (o *ops) session(sess *transport.Session) *rfbSession {
	o.mu.Lock()
	st := o.sessions[sess]
	o.mu.Unlock()
	return st
}

func (o *ops) removeSession(sess *transport.Session) {
	o.mu.Lock()
	delete(o.sessions, sess)
	o.mu.Unlock()
}

func (o *ops) close(_ context.Context, call *transport.CallContext) (map[string]any, error) {
	if st := o.session(call.Session); st != nil {
		st.close()
	}
	return map[string]any{"closed": true}, nil
}
