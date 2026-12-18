//go:build ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"testing"
	"time"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/transport"
)

func TestNoSSHDefaultDialerReportsNotConfigured(t *testing.T) {
	d := newDefaultDialer(nil, time.Second)
	_, err := d.Dial(context.Background(), DialParams{})
	if err == nil || transport.CodeOf(err) != rfb.ErrNotConfigured {
		t.Fatalf("Dial() error = %v, want code %q", err, rfb.ErrNotConfigured)
	}
}
