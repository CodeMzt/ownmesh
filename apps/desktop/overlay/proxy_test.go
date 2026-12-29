// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func example(t *testing.T) config {
	return config{Dir: t.TempDir(), ControlURL: "https://hs.example.test:443/", Hostname: "dev-unit", ControlIP: netip.MustParseAddr("100.73.6.1"),
		Domains: []string{"admin.example.test", "internal.example.test"}, Password: strings.Repeat("a", 43)}
}

func TestConfig(t *testing.T) {
	parse := func(c config) (config, bool) {
		data, _ := json.Marshal(c)
		return readConfig(bufio.NewReader(strings.NewReader(string(data) + "\n")))
	}
	c := example(t)
	if got, ok := parse(c); !ok || got.ControlURL != "https://hs.example.test:443" {
		t.Fatal("valid resume config rejected")
	}
	for _, change := range []func(*config){
		func(c *config) { c.Dir = "relative" },
		func(c *config) { c.Password = "short" },
		func(c *config) { c.Domains = []string{"*.example.test"} },
		func(c *config) { c.Domains = []string{"100.73.6.2"} },
		func(c *config) { c.ControlIP = netip.MustParseAddr("127.0.0.1") },
		func(c *config) { c.ControlURL = "http://hs.example.test" },
		func(c *config) { c.ControlURL = "https://hs.example.test/path" },
		func(c *config) { c.ControlURL = "https://user@hs.example.test" },
	} {
		bad := c
		change(&bad)
		if _, ok := parse(bad); ok {
			t.Fatal("invalid config accepted")
		}
	}
}

func TestConnectPolicy(t *testing.T) {
	p := newProxy(context.Background(), example(t), func(context.Context, netip.AddrPort) (net.Conn, error) {
		t.Fatal("denied request reached dialer")
		return nil, nil
	})
	for addr, want := range map[string]string{
		"admin.example.test:443":     "100.73.6.1:443",
		"internal.example.test:443":  "100.73.6.1:443",
		"100.64.0.1:22380":           "100.64.0.1:22380",
		"[fd7a:115c:a1e0::12]:22380": "[fd7a:115c:a1e0::12]:22380",
	} {
		if got, ok := p.target(addr); !ok || got.String() != want {
			t.Errorf("mapping failed for %s", addr)
		}
	}
	deny := func(method, addr string, values []string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := &http.Request{Method: method, ProtoMajor: 1, RequestURI: addr, Host: addr, Header: http.Header{"Proxy-Authorization": values}}
		p.ServeHTTP(w, r)
		if w.Code != status || w.Body.Len() != 0 {
			t.Errorf("unexpected %d for %s", w.Code, addr)
		}
	}
	auth := string(p.auth)
	const host = "admin.example.test:443"
	deny("GET", host, []string{auth}, 405)
	for _, values := range [][]string{nil, {"Basic bad"}, {auth, auth}, {"Basic " + strings.Repeat("z", len(auth)-6)}} {
		deny("CONNECT", host, values, 407)
	}
	for _, addr := range []string{
		"admin.example.test.evil:443", "sub.admin.example.test:443", "admin.example.test.:443",
		"admin.example.test:22380", "admin.example.test:0443", "admin.example.test:443/path", "[admin.example.test]:443",
		"100.73.6.1:443", "100.73.6.1:22", "100.63.255.255:22380", "100.128.0.1:22380", "127.0.0.1:22380",
		"[::1]:22380", "[::ffff:100.73.6.1]:22380", "[fd7a:115c:a1e0::12%eth0]:22380", "[fd7a:115c:a1e1::1]:22380",
	} {
		deny("CONNECT", addr, []string{auth}, 403)
	}
}

func TestCachedAddressDoesNotImplyControlRoute(t *testing.T) {
	control := example(t).ControlIP
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	checks := 0
	err := waitControlRoute(ctx, control, func(ip netip.Addr) bool {
		if ip != control {
			t.Fatal("checked the wrong route")
		}
		checks++
		return checks > 1
	})
	if err != nil || checks < 2 {
		t.Fatal("did not wait for the control route", err)
	}
	cancel()
	if err := waitControlRoute(ctx, control, func(netip.Addr) bool { return false }); err != context.Canceled {
		t.Fatal("route wait outlived join", err)
	}
}

func TestParentEOFInterruptsJoin(t *testing.T) {
	input, err := json.Marshal(example(t))
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	var interrupted bool
	ok := run(strings.NewReader(string(input)+"\n"), &output, func(ctx context.Context, _ config) (node, error) {
		<-ctx.Done()
		interrupted = ctx.Err() == context.Canceled
		return node{}, ctx.Err()
	})
	if ok || !interrupted || output.Len() != 0 {
		t.Fatal("EOF did not stop the pending registration")
	}
}

func halfClosedTunnel(t *testing.T, target string) (*bufio.Reader, net.Conn) {
	t.Helper()
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	p := newProxy(context.Background(), example(t), func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", backend.Addr().String())
	})
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	client, err := net.DialTimeout("tcp4", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	client.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", target, target, p.auth)
	br := bufio.NewReader(client)
	if resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != 200 {
		t.Fatal("CONNECT tunnel failed")
	}
	peer, err := backend.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	peer.SetDeadline(time.Now().Add(5 * time.Second))
	if err := client.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("FIN was not forwarded")
	}
	return br, peer
}

func TestSSHClientEOFLimitsReverseDrain(t *testing.T) {
	t.Parallel()
	br, peer := halfClosedTunnel(t, "100.73.6.1:22380")
	// Keep the return direction open. A final reply can still drain,
	// but an unresponsive peer cannot hold the tunnel indefinitely.
	if _, err := peer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, err := br.ReadByte(); err != nil || b != 'x' {
		t.Fatal("final response lost")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("stalled SSH tunnel was not reclaimed: %v", err)
	}
}

func TestHTTPSClientEOFStillDrainsLongResponse(t *testing.T) {
	t.Parallel()
	br, peer := halfClosedTunnel(t, "admin.example.test:443")
	time.Sleep(2200 * time.Millisecond) // Beyond the SSH transport drain limit.
	body := strings.Repeat("x", 512<<10)
	go func() {
		_, _ = io.WriteString(peer, body)
		peer.Close()
	}()
	got, err := io.ReadAll(io.LimitReader(br, int64(len(body))+1))
	if err != nil || string(got) != body {
		t.Fatalf("HTTPS reply truncated to %d bytes: %v", len(got), err)
	}
}

type slowClose struct {
	net.Conn
	closed chan struct{}
}

func (c *slowClose) Close() error {
	time.Sleep(30 * time.Millisecond)
	err := c.Conn.Close()
	select {
	case c.closed <- struct{}{}:
	default:
	}
	return err
}

// Only the loopback HTTP listener is real. The overlay peer uses net.Pipe.
func TestTunnelAndParentEOF(t *testing.T) {
	c := example(t)
	in, parent := io.Pipe()
	out, reply := io.Pipe()
	defer parent.Close()
	defer out.Close()
	done := make(chan bool, 1)
	closed := make(chan struct{})
	tunnelClosed := make(chan struct{}, 1)
	dial := func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
		if dst.String() != "100.73.6.1:443" {
			return nil, net.ErrClosed
		}
		conn, peer := net.Pipe()
		go func() { defer peer.Close(); _, _ = io.Copy(peer, peer) }()
		return &slowClose{conn, tunnelClosed}, nil
	}
	go func() {
		done <- run(in, reply, func(ctx context.Context, _ config) (node, error) {
			if _, ok := ctx.Deadline(); ok {
				t.Error("registration must follow the parent's lifetime")
			}
			return node{addresses: []netip.Addr{netip.MustParseAddr("100.73.6.2")}, dial: dial, close: func() error {
				select {
				case <-tunnelClosed:
				default:
					t.Error("overlay closed before the hijacked tunnel")
				}
				close(closed)
				return nil
			}}, nil
		})
		reply.Close()
	}()
	if err := json.NewEncoder(parent).Encode(c); err != nil {
		t.Fatal(err)
	}
	var readyMsg ready
	if err := json.NewDecoder(out).Decode(&readyMsg); err != nil || readyMsg.Port <= 0 || len(readyMsg.Addresses) != 1 {
		t.Fatal("missing readiness")
	}
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", readyMsg.Port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte("ownmesh:" + c.Password))
	_, err = fmt.Fprintf(conn, "CONNECT admin.example.test:443 HTTP/1.1\r\nHost: admin.example.test:443\r\nProxy-Authorization: Basic %s\r\n\r\nearly", auth)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("CONNECT failed")
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "early" {
		t.Fatal("buffered bytes lost")
	}
	parent.Close()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("unexpected failure after readiness")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("process did not stop on EOF")
	}
	select {
	case <-closed:
	default:
		t.Fatal("overlay not closed")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatal("active tunnel survived EOF")
	}
}
