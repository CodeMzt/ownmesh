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
	timeout := o.deps.HandshakeTimeout
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	deadline := time.Now().Add(timeout)
	dctx, cancel := context.WithDeadline(ctx, deadline)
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
			Timeout:            time.Until(deadline),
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

	conn, derr := o.dialSubsystem(ctx, call.Session, connParams, subsystemSFTP)
	if derr != nil {
		return nil, derr
	}
	defer conn.Close()

	ents, err := files.NewSFTPClient(conn).ReadDir(normalized)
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
