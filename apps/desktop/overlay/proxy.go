// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type dialFunc func(context.Context, netip.AddrPort) (net.Conn, error)

// Bound a half-open HTTPS tunnel by inactivity, not total download time.
// The normal full-duplex path has no extra deadlines or timer goroutines.
type httpsReply struct {
	client, up net.Conn
	draining   atomic.Bool
}

func (w *httpsReply) refresh() {
	deadline := time.Now().Add(2 * time.Minute)
	_ = w.up.SetReadDeadline(deadline)
	_ = w.client.SetWriteDeadline(deadline)
}

func (w *httpsReply) Write(b []byte) (int, error) {
	if w.draining.Load() {
		w.refresh()
	}
	return w.client.Write(b)
}

type proxy struct {
	life    context.Context
	tunnels sync.RWMutex
	control netip.Addr
	domains []string
	auth    []byte
	dial    dialFunc
}

func newProxy(life context.Context, c config, dial dialFunc) *proxy {
	basic := base64.StdEncoding.EncodeToString([]byte("ownmesh:" + c.Password))
	return &proxy{life: life, control: c.ControlIP, domains: c.Domains, auth: []byte("Basic " + basic), dial: dial}
}

// Called after life is cancelled. No new tunnel can pass the check under
// RLock. Let in-flight closes reach the private stack before tearing it down.
func (p *proxy) drain() {
	done := make(chan struct{})
	go func() {
		p.tunnels.Lock()
		p.tunnels.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

// Only numeric endpoints reach the private stack. No CONNECT input is resolved
// by DNS, and the application still performs TLS for the original hostname.
func (p *proxy) target(authority string) (netip.AddrPort, bool) {
	host, port, err := net.SplitHostPort(authority)
	if err == nil && net.JoinHostPort(host, port) == authority {
		if port == "443" && domain(host) && slices.Contains(p.domains, strings.ToLower(host)) {
			return netip.AddrPortFrom(p.control, 443), true
		}
		if ip, err := netip.ParseAddr(host); err == nil && port == "22380" && overlayIP(ip) {
			return netip.AddrPortFrom(ip, 22380), true
		}
	}
	return netip.AddrPort{}, false
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.ProtoMajor != 1 {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	auth := r.Header.Values("Proxy-Authorization")
	if len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), p.auth) != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="OwnMesh"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
		return
	}
	dst, ok := p.target(r.RequestURI)
	if !ok || r.Host != r.RequestURI || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	p.tunnels.RLock()
	defer p.tunnels.RUnlock()
	if p.life.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	up, err := p.dial(ctx, dst)
	cancel()
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer up.Close()
	client, buffer, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	// net/http can cancel r.Context on a client half-close. Only parent
	// shutdown should interrupt an otherwise valid response after hijack.
	stop := context.AfterFunc(p.life, func() { client.Close(); up.Close() })
	defer stop()
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	reply := io.Writer(client)
	if dst.Port() == 443 {
		reply = &httpsReply{client: client, up: up}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Preserve application bytes already buffered with the HTTP request.
		_, err := io.Copy(up, buffer.Reader)
		tcp, ok := up.(interface{ CloseWrite() error })
		if err != nil || !ok || tcp.CloseWrite() != nil {
			_ = up.Close()
			return
		}
		// SSH channel EOF is in-band. A TCP FIN ends the transport, so
		// allow just the final reply. HTTPS may still have a large body.
		if body, ok := reply.(*httpsReply); ok {
			body.draining.Store(true)
			body.refresh()
		} else {
			deadline := time.Now().Add(2 * time.Second)
			_ = up.SetReadDeadline(deadline)
			_ = client.SetWriteDeadline(deadline)
		}
	}()
	_, _ = io.Copy(reply, up)
	_ = client.Close()
	_ = up.Close()
	<-done
}
