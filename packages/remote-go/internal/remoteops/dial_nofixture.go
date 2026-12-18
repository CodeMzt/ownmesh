//go:build !rfbfixture

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"

	"ownmesh/remote-go/internal/transport"
)

// dialFixtureTransport is unavailable in production builds: tcp transport is
// an SSH bypass and only compiled with the rfbfixture build tag.
func dialFixtureTransport(_ context.Context, _ string, _ int) (io.ReadWriteCloser, error) {
	return nil, &transport.Error{Code: "unsupported", Message: "tcp transport is unavailable in production builds"}
}
