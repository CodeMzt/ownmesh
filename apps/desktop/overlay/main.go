// SPDX-License-Identifier: GPL-3.0-or-later

//go:build ts_omit_logtail && ts_omit_netlog && ts_omit_oauthkey && ts_omit_portmapper

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

func main() {
	log.SetOutput(io.Discard)
	envknob.SetNoLogsNoSupport()
	// A missing auth key means resume only. Never pick up a host login.
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TSNET_FORCE_LOGIN"} {
		_ = os.Unsetenv(k)
	}
	if !run(os.Stdin, os.Stdout, joinOverlay) {
		fmt.Println(`{"error":"NETWORK_JOIN_FAILED"}`)
		os.Exit(1)
	}
}

func joinOverlay(ctx context.Context, c config) (node, error) {
	dir := filepath.Join(c.Dir, "ownmesh-tsnet")
	if err := privateDir(dir); err != nil {
		return node{}, err
	}
	state, err := os.Lstat(filepath.Join(dir, "tailscaled.state"))
	if err != nil {
		if !os.IsNotExist(err) || c.AuthKey == "" {
			return node{}, err
		}
	} else if !state.Mode().IsRegular() || state.Size() == 0 {
		return node{}, os.ErrInvalid
	}

	discard := func(string, ...any) {}
	s := &tsnet.Server{Dir: dir, Hostname: c.Hostname, ControlURL: c.ControlURL, AuthKey: c.AuthKey, Logf: discard, UserLogf: discard}
	_, err = s.Up(ctx)
	if err != nil {
		_ = s.Close()
		return node{}, err
	}
	// Server.Dial can fall back to the OS for an unrecognized peer. Use the
	// pinned version's userspace-only path, even if a peer disappears mid-dial.
	d := s.Sys().Dialer.Get()
	if d.NetstackDialTCP == nil || d.UseNetstackForIP == nil {
		_ = s.Close()
		return node{}, os.ErrPermission
	}
	// Up can report Running from a cached map before the control route
	// exists. Publish the current addresses only once that route is usable.
	if err := waitControlRoute(ctx, c.ControlIP, d.UseNetstackForIP); err != nil {
		_ = s.Close()
		return node{}, err
	}
	ip4, ip6 := s.TailscaleIPs()
	var ips []netip.Addr
	for _, ip := range []netip.Addr{ip4, ip6} {
		if ip.IsValid() {
			ips = append(ips, ip)
		}
	}
	dial := func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if !d.UseNetstackForIP(dst.Addr()) {
			return nil, os.ErrPermission
		}
		return d.NetstackDialTCP(ctx, dst)
	}
	return node{addresses: ips, dial: dial, close: s.Close}, nil
}

func privateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	stat, err := os.Lstat(dir)
	if err != nil || !stat.IsDir() {
		return os.ErrInvalid
	}
	return restrictDir(dir)
}
