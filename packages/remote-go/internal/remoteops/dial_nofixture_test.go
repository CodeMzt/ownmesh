//go:build !rfbfixture

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"testing"

	"ownmesh/remote-go/internal/transport"
)

func TestNoFixtureTCPTransportIsUnsupported(t *testing.T) {
	dialer := &fakeDialer{fn: func(ctx context.Context, p DialParams) (io.ReadWriteCloser, error) {
		t.Fatal("ssh dialer must not be called for tcp transport")
		return nil, nil
	}}
	e := transport.NewEngine()
	o := newOps(e, Deps{Dialer: dialer})
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	defer e.Destroy()
	h := mustOpenSession(t, e)
	params := baseOpenParams()
	params["transport"] = "tcp"
	params["host"] = "127.0.0.1"
	params["port"] = 5901
	raw := e.Call(h, rfbOpenRequest(params), nil)
	if envelopeCode(raw) != "unsupported" {
		t.Fatalf("no-fixture tcp code = %q raw=%s", envelopeCode(raw), raw)
	}
	if dialer.callCount() != 0 {
		t.Fatalf("dialer calls = %d, want 0", dialer.callCount())
	}
}
