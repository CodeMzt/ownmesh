//go:build rfbfixture

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"context"
	"io"
	"net"
	"strconv"
	"time"

	"ownmesh/remote-go/internal/transport"
)

// fixtureBuildMarker is embedded only in rfbfixture builds. Release artifact
// checks scan libmeshremote.so for this marker and for "rfbfixture".
const fixtureBuildMarker = "ownmesh-rfbfixture-transport-tcp-v1"

func dialFixtureTransport(ctx context.Context, host string, port int) (io.ReadWriteCloser, error) {
	if host != "127.0.0.1" {
		return nil, &transport.Error{Code: transport.CodeInvalidRequest, Message: "tcp fixture transport only allows 127.0.0.1"}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, &transport.Error{Code: "tcp_dial_failed", Message: fixtureBuildMarker + ": cannot connect to RFB fixture"}
	}
	return conn, nil
}
