//go:build ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"time"

	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

// noSSHDialer keeps the platform JNI builds free of the unused SSH client
// stack until the platform can inject SSHKey/CredentialVault through the C ABI.
// Real targets are already rejected by the UI as not_configured.
type noSSHDialer struct{}

func newDefaultDialer(keystore.SSHKey, time.Duration) Dialer { return noSSHDialer{} }

func newDefaultSubsystemDialer(keystore.SSHKey, time.Duration) func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
	return func(context.Context, DialParams, string) (io.ReadWriteCloser, error) {
		return nil, &transport.Error{Code: rfb.ErrNotConfigured, Message: "real target SSH is not configured in this build"}
	}
}

func sshErrorCode(error) string { return "" }

func (noSSHDialer) Dial(context.Context, DialParams) (io.ReadWriteCloser, error) {
	return nil, &transport.Error{Code: rfb.ErrNotConfigured, Message: "real target SSH is not configured in this build"}
}
