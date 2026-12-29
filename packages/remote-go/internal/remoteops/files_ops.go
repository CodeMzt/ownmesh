//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"time"

	"ownmesh/remote-go/internal/files"
	"ownmesh/remote-go/internal/transport"
)

const (
	subsystemSFTP     = "sftp"
	subsystemTransfer = "ownmesh-transfer"
	fileDialTimeout   = 20 * time.Second
)

type subsystemConnParams struct {
	TargetID           string
	Host               string
	Port               int
	SSHHostFingerprint string
}

func parseSubsystemConnKey(p *subsystemConnParams, key string, raw any) (bool, *transport.Error) {
	switch key {
	case "target_id":
		s, ok := raw.(string)
		if !ok {
			return true, invalidParam("target_id must be a string")
		}
		p.TargetID = s
		return true, nil
	case "host":
		s, ok := raw.(string)
		if !ok {
			return true, invalidParam("host must be a string")
		}
		p.Host = s
		return true, nil
	case "port":
		n, ok := raw.(int64)
		if !ok || (n != 0 && n != defaultSSHPort) {
			return true, invalidParam("SSH port must be 0 or 22380")
		}
		p.Port = int(n)
		return true, nil
	case "ssh_host_fingerprint":
		s, ok := raw.(string)
		if !ok {
			return true, invalidParam("ssh_host_fingerprint must be a string")
		}
		p.SSHHostFingerprint = s
		return true, nil
	default:
		return false, nil
	}
}

func (o *ops) dialSubsystem(ctx context.Context, sess *transport.Session, p subsystemConnParams, subsystem string) (io.ReadWriteCloser, *transport.Error) {
	// TCP, SSH authentication and subsystem open each enforce their own
	// stall limit. Don't abort an active channel open at the TCP deadline.
	dctx, cancel := context.WithTimeout(ctx, fileDialTimeout)
	deadline, _ := dctx.Deadline()
	defer cancel()
	if sessClosed(sess) {
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed before dial"}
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
	resCh := make(chan dialResult, 1)
	go func() {
		c, err := o.deps.DialSubsystem(dctx, DialParams{
			Host:               p.Host,
			Port:               p.Port,
			TargetID:           p.TargetID,
			HostKeyFingerprint: p.SSHHostFingerprint,
			Timeout:            o.deps.HandshakeTimeout,
		}, subsystem)
		resCh <- dialResult{conn: c, err: err}
	}()

	select {
	case <-sess.Done():
		go func() {
			r := <-resCh
			if r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		<-watcherDone
		return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
	case <-dctx.Done():
		go func() {
			r := <-resCh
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
	case r := <-resCh:
		cancel()
		<-watcherDone
		if r.err != nil {
			if r.conn != nil {
				_ = r.conn.Close()
			}
			if sessClosed(sess) {
				return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
			}
			if r.err == context.DeadlineExceeded || !time.Now().Before(deadline) {
				return nil, handshakeTimeoutError()
			}
			return nil, toTransportError(r.err)
		}
		if r.conn == nil {
			return nil, &transport.Error{Code: transport.CodeInternalError, Message: "subsystem dialer returned no connection"}
		}
		if sessClosed(sess) {
			_ = r.conn.Close()
			return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "session closed during dial"}
		}
		return r.conn, nil
	}
}

type directoryStream struct {
	binding subsystemConnParams
	io.ReadWriteCloser
	progress chan struct{}
	client   *files.SFTPClient
	idle     *time.Timer
}

// The reader may be making progress for many round trips on large folders.
// Coalesce notifications so the packet reader never waits on the watchdog.
func (d *directoryStream) Read(p []byte) (int, error) {
	n, err := d.ReadWriteCloser.Read(p)
	if n > 0 {
		select {
		case d.progress <- struct{}{}:
		default:
		}
	}
	return n, err
}

func (d *directoryStream) closeIdle() {
	if d.idle.Stop() {
		_ = d.Close()
	}
}

// Engine serializes calls for a handle. Only idle streams are in the map.
// Never share a stream across handles or reuse a previous directory listing.
func (o *ops) listDirectory(ctx context.Context, sess *transport.Session, p subsystemConnParams, path string) ([]files.DirEntry, error) {
	o.mu.Lock()
	d := o.directories[sess]
	delete(o.directories, sess)
	o.mu.Unlock()
	if d != nil {
		if d.binding != p {
			d.closeIdle()
			d = nil
		} else if !d.idle.Stop() {
			d = nil // expiry already owns the connection
		}
	}

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		reused := d != nil
		if !reused {
			c, err := o.dialSubsystem(ctx, sess, p, subsystemSFTP)
			if err != nil {
				return nil, err
			}
			d = &directoryStream{binding: p, ReadWriteCloser: c, progress: make(chan struct{}, 1)}
			d.client = files.NewSFTPClient(d)
		}
		entries, err := d.read(ctx, sess.Done(), path, o.deps.HandshakeTimeout)
		if err == nil {
			d.idle = time.AfterFunc(time.Minute, func() { _ = d.Close() })
			o.mu.Lock()
			o.directories[sess] = d
			o.mu.Unlock()
			o.installSessionCloseHook(sess)
			return entries, nil
		}
		_ = d.Close()
		// One fresh attempt if an idle transport disappeared. Never retry
		// authorization, protocol, or path errors, or any write operation.
		if !reused || err != files.ErrSFTPStream || sessClosed(sess) || ctx.Err() != nil {
			return nil, err
		}
		d = nil
	}
}

func (d *directoryStream) read(ctx context.Context, closed <-chan struct{}, path string, stall time.Duration) ([]files.DirEntry, error) {
	// Close signals Done before waiting for the engine call lock. Returning
	// hands the connection back to listDirectory, which closes it to unblock I/O.
	type result struct {
		entries []files.DirEntry
		err     error
	}
	// A successful previous request may have completed with a coalesced
	// notification still queued. Only count bytes from this listing.
	select {
	case <-d.progress:
	default:
	}
	received := false
	done := make(chan result, 1)
	go func() {
		entries, err := d.client.ReadDir(path)
		done <- result{entries, err}
	}()
	timer := time.NewTimer(stall)
	defer timer.Stop()
	for {
		select {
		case <-closed:
			return nil, &transport.Error{Code: transport.CodeHandleStale, Message: "directory session closed"}
		case <-ctx.Done():
			return nil, &transport.Error{Code: files.CodeSFTPIOError, Message: "directory read timeout"}
		case <-timer.C:
			// A half-open idle stream looks writable, but never replies.
			// Use the same single reconnect as EOF, only before any reply.
			if !received {
				return nil, files.ErrSFTPStream
			}
			return nil, &transport.Error{Code: files.CodeSFTPIOError, Message: "directory read stalled"}
		case <-d.progress:
			received = true
			timer.Reset(stall)
		case r := <-done:
			return r.entries, r.err
		}
	}
}

func (o *ops) filesList(ctx context.Context, call *transport.CallContext) (map[string]any, error) {
	var (
		connParams subsystemConnParams
		relPath    string
	)
	for k, raw := range call.Params {
		handled, perr := parseSubsystemConnKey(&connParams, k, raw)
		if perr != nil {
			return nil, perr
		}
		if handled {
			continue
		}
		switch k {
		case "path":
			s, ok := raw.(string)
			if !ok {
				return nil, invalidParam("path must be a string")
			}
			relPath = s
		default:
			return nil, invalidParam("unknown files.list parameter")
		}
	}
	if connParams.TargetID == "" {
		return nil, invalidParam("target_id is required")
	}
	normalized := ""
	if relPath != "" && relPath != "." {
		if err := files.ValidateRelativePath(relPath); err != nil {
			return nil, toTransportError(err)
		}
		normalized = relPath
	}

	ents, err := o.listDirectory(ctx, call.Session, connParams, normalized)
	if err != nil {
		return nil, toTransportError(err)
	}
	out := make([]any, 0, len(ents))
	for _, e := range ents {
		out = append(out, map[string]any{
			"name":         e.Name,
			"kind":         e.Kind,
			"is_directory": e.IsDirectory,
			"size":         e.Size,
			"mtime":        e.Mtime,
		})
	}
	return map[string]any{
		"path":    normalized,
		"entries": out,
	}, nil
}
