// SPDX-License-Identifier: GPL-3.0-or-later

package sshclient

import (
	"io"

	"golang.org/x/crypto/ssh"
)

// Host-agent SSH endpoint and allowlisted channel requests (03 §2.5, §7).
const (
	DefaultHostAgentPort = 22380

	ChannelTypeSession = "session"

	SubsystemSFTP     = "sftp"
	SubsystemRFB      = "ownmesh-rfb"
	SubsystemTransfer = "ownmesh-transfer"

	ExecFileOp           = "ownmesh-fileop-v1"
	ExecClipboard        = "ownmesh-clipboard-v1"
	ExecPasswordRotation = "ownmesh-rotate-v1"
)

var allowedSubsystems = map[string]struct{}{
	SubsystemSFTP: {}, SubsystemRFB: {}, SubsystemTransfer: {},
}

var allowedFixedExec = map[string]struct{}{
	ExecFileOp: {}, ExecClipboard: {}, ExecPasswordRotation: {},
}

// IsAllowedSubsystem reports whether name is one of the allowlisted SSH
// subsystems.
func IsAllowedSubsystem(name string) bool {
	_, ok := allowedSubsystems[name]
	return ok
}

// IsAllowedFixedExec reports whether name is one of the fixed exec request
// names.
func IsAllowedFixedExec(name string) bool {
	_, ok := allowedFixedExec[name]
	return ok
}

// Session is an allowlisted SSH channel (subsystem or fixed exec) plus the
// request kind that opened it. It implements io.ReadWriteCloser.
type Session struct {
	channel ssh.Channel
	kind    string
	name    string
}

// Read implements io.Reader.
func (s *Session) Read(p []byte) (int, error) { return s.channel.Read(p) }

// Write implements io.Writer.
func (s *Session) Write(p []byte) (int, error) { return s.channel.Write(p) }

// Close closes the channel.
func (s *Session) Close() error { return s.channel.Close() }

// CloseWrite sends EOF on the channel write side.
func (s *Session) CloseWrite() error { return s.channel.CloseWrite() }

// Kind returns "subsystem" or "exec".
func (s *Session) Kind() string { return s.kind }

// Name returns the allowlisted subsystem or fixed exec name.
func (s *Session) Name() string { return s.name }

// OpenSubsystem opens a session channel and requests one of the allowlisted
// subsystems. Any other subsystem name is rejected locally before a channel is
// opened.
func (c *Client) OpenSubsystem(name string) (*Session, error) {
	if !IsAllowedSubsystem(name) {
		return nil, fail(CodeSubsystemNotAllowed, "subsystem is not in the host-agent allowlist")
	}
	ch, reqs, err := c.openSessionChannel()
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	ok, rerr := ch.SendRequest("subsystem", true, ssh.Marshal(&struct{ Name string }{Name: name}))
	if rerr != nil || !ok {
		_ = ch.Close()
		return nil, fail(CodeSubsystemNotAllowed, "host rejected subsystem request")
	}
	return &Session{channel: ch, kind: "subsystem", name: name}, nil
}

// ExecFixed opens a session channel and requests one of the fixed exec names
// ("ownmesh-fileop-v1", "ownmesh-clipboard-v1", "ownmesh-rotate-v1"). Arbitrary commands are never
// accepted: unknown names fail locally and no shell request is ever sent.
func (c *Client) ExecFixed(name string) (*Session, error) {
	if !IsAllowedFixedExec(name) {
		return nil, fail(CodeExecNotAllowed, "exec request is not in the fixed allowlist")
	}
	ch, reqs, err := c.openSessionChannel()
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	ok, rerr := ch.SendRequest("exec", true, ssh.Marshal(&struct{ Command string }{Command: name}))
	if rerr != nil || !ok {
		_ = ch.Close()
		return nil, fail(CodeExecNotAllowed, "host rejected fixed exec request")
	}
	return &Session{channel: ch, kind: "exec", name: name}, nil
}

func (c *Client) openSessionChannel() (ssh.Channel, <-chan *ssh.Request, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, nil, fail(CodeClientClosed, "SSH client is closed")
	}
	c.mu.Unlock()
	ch, reqs, err := c.inner.OpenChannel(ChannelTypeSession, nil)
	if err != nil {
		return nil, nil, fail(CodeChannelOpenFailed, "session channel open failed")
	}
	return ch, reqs, nil
}

// ReadWriter is satisfied by *Session (used by the RFB/transfer clients).
var _ io.ReadWriteCloser = (*Session)(nil)
