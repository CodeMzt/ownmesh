// Package proxyctl implements the TLS-reload control protocol spoken between
// egress-ctl (client, UID 10003) and egress-proxy (server, UID 10002) over
// /run/ownmesh/egress/proxy/control.sock.
//
// Wire format: one newline-terminated JSON request and one JSON response per
// connection. egress-proxy accepts only peers with UID 10003 (SO_PEERCRED);
// egress-ctl is the only client.
package proxyctl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

// Commands understood by egress-proxy.
const (
	CmdReload = "reload"
	CmdPing   = "ping"
	CmdStatus = "status"
)

// Limits for the control protocol.
const (
	MaxRequestBytes  = 4096
	MaxResponseBytes = 64 * 1024
)

// Request is the single JSON request line.
type Request struct {
	Command string `json:"command"`
}

// ChildStatus reports one supervised upstream process.
type ChildStatus struct {
	Name     string `json:"name"`
	Running  bool   `json:"running"`
	PID      int    `json:"pid,omitempty"`
	Restarts uint64 `json:"restarts"`
	LastExit string `json:"last_exit,omitempty"`
}

// Response is the single JSON response line.
type Response struct {
	OK         bool          `json:"ok"`
	Command    string        `json:"command"`
	Error      string        `json:"error,omitempty"`
	ReloadedAt string        `json:"reloaded_at,omitempty"`
	TLSPin     string        `json:"tls_pin,omitempty"`
	TLSNotAfter string       `json:"tls_not_after,omitempty"`
	Mode       string        `json:"mode,omitempty"`
	Children   []ChildStatus `json:"children,omitempty"`
}

// Handler implements command semantics for the proxy control server.
type Handler interface {
	// Handle executes command with a bounded context. Reload must validate
	// the new TLS material and signal/restart children as configured; on
	// failure the previously active material stays in use.
	Handle(ctx context.Context, command string) Response
}

// Server accepts control connections from a peer-UID-filtered listener.
type Server struct {
	Handler     Handler
	Logger      *logx.Logger
	ConnTimeout time.Duration
}

// Serve accepts connections until ctx is cancelled or the listener is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.ConnTimeout <= 0 {
		s.ConnTimeout = 10 * time.Second
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(parent context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.ConnTimeout))
	req, err := readRequest(conn)
	if err != nil {
		s.write(conn, Response{OK: false, Error: "bad_request"})
		return
	}
	var resp Response
	switch req.Command {
	case CmdPing:
		resp = Response{OK: true, Command: CmdPing}
	case CmdStatus:
		if s.Handler == nil {
			resp = Response{OK: false, Command: CmdStatus, Error: "unavailable"}
		} else {
			ctx, cancel := context.WithTimeout(parent, s.ConnTimeout)
			resp = s.Handler.Handle(ctx, CmdStatus)
			cancel()
			resp.Command = CmdStatus
		}
	case CmdReload:
		if s.Handler == nil {
			resp = Response{OK: false, Command: CmdReload, Error: "reload_unavailable"}
		} else {
			ctx, cancel := context.WithTimeout(parent, s.ConnTimeout)
			resp = s.Handler.Handle(ctx, CmdReload)
			cancel()
			resp.Command = CmdReload
		}
	default:
		resp = Response{OK: false, Command: req.Command, Error: "unknown_command"}
	}
	s.write(conn, resp)
}

func (s *Server) write(conn net.Conn, resp Response) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	data = append(data, '\n')
	if len(data) > MaxResponseBytes {
		return
	}
	_, _ = conn.Write(data)
}

func readRequest(r io.Reader) (Request, error) {
	var req Request
	br := bufio.NewReaderSize(r, MaxRequestBytes+1)
	line, err := readLineLimited(br, MaxRequestBytes)
	if err != nil {
		return req, err
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, err
	}
	if req.Command == "" {
		return req, errors.New("empty command")
	}
	return req, nil
}

func readLineLimited(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > max+1 {
			return nil, errors.New("line too long")
		}
		buf = append(buf, chunk...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			break
		}
		return nil, err
	}
	return bytes.TrimSpace(buf), nil
}

// Client is the egress-ctl side of the control socket.
type Client struct {
	Socket  string
	Timeout time.Duration
	// ServerUID optionally verifies the peer UID of the proxy server on the
	// connected socket (nil disables the check).
	ServerUID *uint32
	// Provider overrides peer credential lookup (tests).
	Provider uds.PeerUIDProvider
}

// Reload asks egress-proxy to validate and load the new TLS material.
func (c *Client) Reload(ctx context.Context) (Response, error) {
	return c.call(ctx, CmdReload)
}

// Ping checks that the proxy control socket is reachable.
func (c *Client) Ping(ctx context.Context) (Response, error) { return c.call(ctx, CmdPing) }

// Status fetches the proxy's process status.
func (c *Client) Status(ctx context.Context) (Response, error) { return c.call(ctx, CmdStatus) }

// ReloadAdapter returns a tlsmgr.ProxyReloader-compatible function.
func (c *Client) ReloadAdapter() func(ctx context.Context) error {
	return func(ctx context.Context) error {
		resp, err := c.Reload(ctx)
		if err != nil {
			return err
		}
		if !resp.OK {
			return fmt.Errorf("proxy reload rejected: %s", resp.Error)
		}
		return nil
	}
}

func (c *Client) call(ctx context.Context, command string) (Response, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	conn, err := uds.Dial(c.Socket, timeout)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}
	if c.ServerUID != nil {
		checker := uds.Checker{ExpectedUID: *c.ServerUID, Provider: c.Provider}
		if err := checker.Check(conn); err != nil {
			return Response{}, fmt.Errorf("proxy control socket peer check failed: %w", err)
		}
	}
	reqLine, err := json.Marshal(Request{Command: command})
	if err != nil {
		return Response{}, err
	}
	reqLine = append(reqLine, '\n')
	if _, err := conn.Write(reqLine); err != nil {
		return Response{}, fmt.Errorf("proxy control write: %w", err)
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	line, err := readLineLimited(br, MaxResponseBytes)
	if err != nil {
		return Response{}, fmt.Errorf("proxy control read: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("proxy control response malformed: %v", err)
	}
	if !resp.OK {
		msg := resp.Error
		if msg == "" {
			msg = "error"
		}
		return resp, fmt.Errorf("proxy control %s failed: %s", command, strings.TrimSpace(msg))
	}
	return resp, nil
}
