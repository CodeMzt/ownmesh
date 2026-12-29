//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/sshclient"
)

type sshConn struct {
	client *sshclient.Client
	sess   *sshclient.Session
}

func (c *sshConn) Read(p []byte) (int, error)  { return c.sess.Read(p) }
func (c *sshConn) Write(p []byte) (int, error) { return c.sess.Write(p) }
func (c *sshConn) keepAlive() error            { return c.client.KeepAlive() }
func (c *sshConn) Close() error {
	// Each dial owns its SSH connection. Do not wait for a channel close
	// packet to flush over a dead connection before interrupting I/O.
	return c.client.Close()
}

// defaultSSHHostKeyAlgorithms returns the allowed host-key algorithms in
// preference order for remote-go SSH connections to host-agent (Ed25519 first,
// preserving ECDSA P-256 from sshclient.AllowedHostKeyAlgorithms).
func defaultSSHHostKeyAlgorithms() []string {
	return []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
	}
}

type sshDialer struct {
	key     keystore.SSHKey
	timeout time.Duration
	dialFn  func(context.Context, sshclient.DialConfig) (*sshclient.Client, error)
}

func newDefaultDialer(key keystore.SSHKey, timeout time.Duration) Dialer {
	return &sshDialer{key: key, timeout: timeout}
}

func newDefaultSubsystemDialer(key keystore.SSHKey, timeout time.Duration) func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
	d := &sshDialer{key: key, timeout: timeout}
	return d.dialSubsystem
}

func sshErrorCode(err error) string { return sshclient.CodeOf(err) }

func (d *sshDialer) Dial(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
	return d.dialSubsystem(ctx, p, sshclient.SubsystemRFB)
}

func (d *sshDialer) dialSubsystem(ctx context.Context, p DialParams, subsystem string) (io.ReadWriteCloser, error) {
	if !sshclient.IsAllowedSubsystem(subsystem) {
		return nil, &sshclient.Error{Code: sshclient.CodeSubsystemNotAllowed, Message: "subsystem is not in the host-agent allowlist"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = d.timeout
	}
	// sshclient bounds TCP and key exchange independently. The caller
	// owns the absolute deadline for all phases, including the subsystem.
	signer, err := sshclient.NewKeySigner(ctx, d.key)
	if err != nil {
		return nil, err
	}
	dialFn := d.dialFn
	if dialFn == nil {
		dialFn = sshclient.Dial
	}
	client, derr := dialFn(ctx, sshclient.DialConfig{
		Host:               p.Host,
		Port:               p.Port,
		User:               p.TargetID,
		HostKeyFingerprint: p.HostKeyFingerprint,
		HostKeyAlgorithms:  defaultSSHHostKeyAlgorithms(),
		Signer:             signer,
		Timeout:            timeout,
	})
	if derr != nil {
		return nil, derr
	}
	// The TCP deadline is cleared after SSH authentication. A peer can still
	// stall in channel open or in the subsystem reply. Only the dial context
	// owns this hook; the returned session outlives it.
	openCtx, stopOpen := context.WithTimeout(ctx, timeout)
	defer stopOpen()
	stopClose := context.AfterFunc(openCtx, func() { _ = client.Close() })
	sess, oerr := client.OpenSubsystem(subsystem)
	if !stopClose() || openCtx.Err() != nil {
		_ = client.Close()
		return nil, openCtx.Err()
	}
	if oerr != nil {
		_ = client.Close()
		return nil, oerr
	}
	return &sshConn{client: client, sess: sess}, nil
}
