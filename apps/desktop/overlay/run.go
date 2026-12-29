// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"
)

type node struct {
	addresses []netip.Addr
	dial      dialFunc
	close     func() error
}

type ready struct {
	Port      int          `json:"port"`
	Addresses []netip.Addr `json:"addresses"`
}

// Checking the local route table sends no probes.
func waitControlRoute(ctx context.Context, control netip.Addr, routed func(netip.Addr) bool) error {
	for !routed(control) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return ctx.Err()
}

// The Rust parent owns this process. Its stdin pipe is the lifetime signal,
// including while registration is still pending.
func run(input io.Reader, output io.Writer, join func(context.Context, config) (node, error)) (announced bool) {
	// A backend panic must not disclose credentials or trigger a second reply.
	defer func() { _ = recover() }()
	reader := bufio.NewReaderSize(input, 16<<10)
	c, valid := readConfig(reader)
	if !valid {
		return false
	}

	life, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		_, _ = io.Copy(io.Discard, reader)
		stop()
	}()
	// The parent bounds first enrollment and can cancel a resume. Keep the
	// same node across the transport's own registration backoff.
	n, err := join(life, c)
	if err != nil {
		return false
	}
	defer n.close()
	if life.Err() != nil || len(n.addresses) == 0 {
		return false
	}
	for _, ip := range n.addresses {
		if !overlayIP(ip) {
			return false
		}
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer ln.Close()
	p := newProxy(life, c, n.dial)
	srv := &http.Server{
		Handler:           p,
		BaseContext:       func(net.Listener) context.Context { return life },
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	closeOnEOF := context.AfterFunc(life, func() { _ = srv.Close() })
	defer closeOnEOF()
	info := ready{Port: ln.Addr().(*net.TCPAddr).Port, Addresses: n.addresses}
	if json.NewEncoder(output).Encode(info) != nil {
		return false
	}
	announced = true
	_ = srv.Serve(ln)
	stop()
	p.drain()
	return announced
}
