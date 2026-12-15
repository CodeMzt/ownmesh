package uds

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
)

func shortSock(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(testutil.ShortDir(t, "omu-"), name)
}

func TestListenUnlinksStaleSocketAndRebinds(t *testing.T) {
	sock := shortSock(t, "auth.sock")
	ln1, err := Listen(sock, 0o660)
	if err != nil {
		t.Fatalf("first listen: %v", err)
	}
	// Simulate a crashed process: copy the socket path? Closing with
	// UnlinkOnClose removes it, so instead create and drop the listener
	// without closing to leave the socket file behind, then rebind.
	// We emulate a stale socket by creating a second socket file via a raw
	// listener that does not unlink on close.
	_ = ln1.Close()
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("expected socket unlinked on close, lstat err=%v", err)
	}
	raw, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	raw.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = raw.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatalf("stale socket should exist: %v", err)
	}
	ln2, err := Listen(sock, 0o660)
	if err != nil {
		t.Fatalf("rebind over stale socket: %v", err)
	}
	defer ln2.Close()
	conn, err := Dial(sock, time.Second)
	if err != nil {
		t.Fatalf("dial rebinding: %v", err)
	}
	_ = conn.Close()
	if runtime.GOOS != "windows" {
		// Linux-only: SO_PEERCRED test verifies the real credential path with
		// our own UID accepted and a different expected UID rejected.
		if err := checkOwnPeer(t, sock); err != nil {
			t.Fatalf("linux SO_PEERCRED check: %v", err)
		}
	}
}

func TestListenRefusesToRemoveRegularFile(t *testing.T) {
	sock := shortSock(t, "not-a-socket")
	if err := os.WriteFile(sock, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(sock, 0o660); err == nil {
		t.Fatal("Listen must refuse to unlink a non-socket file")
	}
	data, err := os.ReadFile(sock)
	if err != nil || string(data) != "keep me" {
		t.Fatalf("regular file was damaged: %v %q", err, data)
	}
}

func TestCheckerWithInjectedProvider(t *testing.T) {
	sock := shortSock(t, "check.sock")
	ln, err := Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var providerUID atomic.Uint32
	providerUID.Store(10002)
	checker := Checker{
		ExpectedUID: 10002,
		Provider: PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
			return providerUID.Load(), true, nil
		}),
	}
	var rejects atomic.Int32
	checker.RejectLog = func(reason string, uid uint32, known bool) { rejects.Add(1) }

	// Same UID -> accepted, payload flows.
	providerUID.Store(10002)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if err := checker.Check(c); err != nil {
			return
		}
		_, _ = c.Write([]byte("ok"))
	}()
	conn, err := Dial(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("same-uid peer should be accepted: %v %q", err, buf)
	}
	_ = conn.Close()
	<-done

	// Different UID -> rejected.
	providerUID.Store(10099)
	done = make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if err := checker.Check(c); err == nil {
			_, _ = c.Write([]byte("leak"))
		} else {
			_, _ = c.Write([]byte("no"))
		}
	}()
	conn, err = Dial(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := conn.Read(buf)
	_ = conn.Close()
	<-done
	if n > 0 && string(buf[:n]) == "leak" {
		t.Fatal("different uid must be rejected")
	}
	if rejects.Load() == 0 {
		t.Fatal("RejectLog was not called")
	}

	// Unsupported platform (ok=false) -> fail closed.
	unsupported := Checker{
		ExpectedUID: 10002,
		Provider:    PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return 0, false, ErrPeerUnsupported }),
	}
	conn, err = Dial(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := unsupported.Check(conn); !errors.Is(err, ErrPeerRejected) {
		t.Fatalf("unsupported peer credentials must reject, got %v", err)
	}
	_ = conn.Close()
}

func TestFilteredListenerDropsRejectedPeers(t *testing.T) {
	sock := shortSock(t, "filter.sock")
	ln, err := Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var uid atomic.Uint32
	uid.Store(10099)
	fl := NewFilteredListener(ln, Checker{
		ExpectedUID: 10002,
		Provider: PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
			return uid.Load(), true, nil
		}),
	})
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := fl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	// Rejected peer: connection is closed by the listener; no conn surfaces.
	bad, err := Dial(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = bad.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := bad.Read(buf); err == nil {
		t.Fatal("rejected peer should see EOF/error, not data")
	}
	_ = bad.Close()
	select {
	case c := <-accepted:
		_ = c.Close()
		t.Fatal("rejected peer must not be accepted")
	case <-time.After(100 * time.Millisecond):
	}

	// Accepted peer: surfaces.
	uid.Store(10002)
	good, err := Dial(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("matching peer was not accepted")
	}
}

func TestListenRejectsLongPath(t *testing.T) {
	name := "/tmp/"
	for i := 0; i < 120; i++ {
		name += "a"
	}
	if _, err := Listen(name+".sock", 0o660); err == nil {
		t.Fatal("expected socket path length error")
	}
}

func TestPeerProviderErrorsFailClosed(t *testing.T) {
	sock := shortSock(t, "err.sock")
	ln, err := Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			// hold until client closes
			buf := make([]byte, 1)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	conn, err := Dial(sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checker := Checker{ExpectedUID: 10002, Provider: PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
		return 0, false, errors.New("boom")
	})}
	if err := checker.Check(conn); !errors.Is(err, ErrPeerRejected) {
		t.Fatalf("provider error must reject, got %v", err)
	}
}
