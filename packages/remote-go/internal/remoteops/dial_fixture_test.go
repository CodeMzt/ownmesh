//go:build rfbfixture

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"net"
	"testing"

	"ownmesh/remote-go/internal/transport"
)

func TestFixtureTCPTransportOpensLoopbackFixture(t *testing.T) {
	if fixtureBuildMarker == "" {
		t.Fatal("fixture build marker is empty")
	}
	cfg := &fakeServerConfig{
		credential:   []byte(testPassword),
		firstUpdate:  rawFrameMessage(testW, testH),
		w:            testW,
		h:            testH,
		emptyReplies: true,
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeRFB(t, conn, cfg)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	e := transport.NewEngine()
	o := newOps(e, Deps{})
	if err := registerWith(o); err != nil {
		t.Fatal(err)
	}
	defer e.Destroy()
	h := mustOpenSession(t, e)
	events := make(chan transport.CallbackEvent, 64)
	if !envelopeOK(e.SetCallback(h, func(ev transport.CallbackEvent) { events <- ev })) {
		t.Fatal("set callback failed")
	}
	params := baseOpenParams()
	params["transport"] = "tcp"
	params["host"] = "127.0.0.1"
	params["port"] = port
	raw := e.Call(h, rfbOpenRequest(params), nil)
	if !envelopeOK(raw) {
		t.Fatalf("fixture tcp rfb.open failed: %s", raw)
	}
	waitEvent(t, events, "first_frame")
	closeRaw := e.Call(h, []byte(`{"v":1,"op":"rfb.close"}`), nil)
	if !envelopeOK(closeRaw) {
		t.Fatalf("rfb.close failed: %s", closeRaw)
	}
}
