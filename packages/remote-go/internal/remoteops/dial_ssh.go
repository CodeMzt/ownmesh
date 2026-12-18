//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"time"

	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/sshclient"
)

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

func newDefaultDialer(key keystore.SSHKey, timeout time.Duration) Dialer {
	return &sshDialer{key: key, timeout: timeout}
}

func sshErrorCode(err error) string { return sshclient.CodeOf(err) }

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
