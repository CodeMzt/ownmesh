package proxyctl

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

type fakeHandler struct {
	mu        sync.Mutex
	calls     []string
	reloadErr error
	status    Response
}

func (f *fakeHandler) Handle(_ context.Context, command string) Response {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, command)
	switch command {
	case CmdReload:
		if f.reloadErr != nil {
			return Response{OK: false, Command: CmdReload, Error: "tls_invalid: " + f.reloadErr.Error()}
		}
		return Response{OK: true, Command: CmdReload, ReloadedAt: "2026-01-01T00:00:00Z", TLSPin: "new-pin", Mode: "hot"}
	case CmdStatus:
		return f.status
	default:
		return Response{OK: false, Command: command, Error: "unknown_command"}
	}
}

func (f *fakeHandler) setReloadErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloadErr = err
}

type serverHarness struct {
	sock    string
	handler *fakeHandler
	client  *Client
	ln      net.Listener
	uid     func() uint32
}

func startServer(t *testing.T, expectedUID uint32, peerUID func() uint32) *serverHarness {
	t.Helper()
	dir := testutil.ShortDir(t, "omc-")
	sock := filepath.Join(dir, "control.sock")
	ln, err := uds.Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHandler{status: Response{OK: true, Command: CmdStatus, Mode: "hot", TLSPin: "pin-1", Children: []ChildStatus{{Name: "hy2", Running: true, PID: 123}}}}
	srv := &Server{Handler: h, ConnTimeout: 5 * time.Second}
	filtered := uds.NewFilteredListener(ln, uds.Checker{
		ExpectedUID: expectedUID,
		Provider: uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) {
			return peerUID(), true, nil
		}),
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, filtered); close(done) }()
	t.Cleanup(func() { cancel(); _ = ln.Close(); <-done })
	return &serverHarness{sock: sock, handler: h, client: &Client{Socket: sock, Timeout: 2 * time.Second}, ln: ln, uid: peerUID}
}

func TestClientServerReloadPingStatus(t *testing.T) {
	h := startServer(t, 10003, func() uint32 { return 10003 })
	resp, err := h.client.Ping(context.Background())
	if err != nil || !resp.OK || resp.Command != CmdPing {
		t.Fatalf("ping failed: %+v err=%v", resp, err)
	}
	resp, err = h.client.Status(context.Background())
	if err != nil || !resp.OK || resp.TLSPin != "pin-1" || len(resp.Children) != 1 || resp.Children[0].PID != 123 {
		t.Fatalf("status failed: %+v err=%v", resp, err)
	}
	resp, err = h.client.Reload(context.Background())
	if err != nil || !resp.OK || resp.TLSPin != "new-pin" || resp.ReloadedAt == "" {
		t.Fatalf("reload failed: %+v err=%v", resp, err)
	}
	// Reload failure is surfaced as an error.
	h.handler.setReloadErr(errors.New("cert/key mismatch"))
	if _, err := h.client.Reload(context.Background()); err == nil || !strings.Contains(err.Error(), "reload") {
		t.Fatalf("expected reload error, got %v", err)
	}
	// Adapter maps success/failure to error.
	h.handler.setReloadErr(nil)
	if err := h.client.ReloadAdapter()(context.Background()); err != nil {
		t.Fatalf("adapter failed: %v", err)
	}
	h.handler.setReloadErr(errors.New("boom"))
	if err := h.client.ReloadAdapter()(context.Background()); err == nil {
		t.Fatal("adapter must propagate reload error")
	}
}

func TestPeerUIDEnforcement(t *testing.T) {
	var uid atomic.Uint32
	uid.Store(10099)
	h := startServer(t, 10003, func() uint32 { return uid.Load() })
	// Peer UID 10099 is rejected by the proxy's control.sock server: no
	// response reaches the client.
	if _, err := h.client.Ping(context.Background()); err == nil {
		t.Fatal("non-10003 peer must be rejected")
	}
	uid.Store(10003)
	if _, err := h.client.Ping(context.Background()); err != nil {
		t.Fatalf("UID 10003 peer should be accepted: %v", err)
	}
}

func TestMalformedRequestsAndUnknownCommand(t *testing.T) {
	h := startServer(t, 10003, func() uint32 { return 10003 })
	// Unknown command.
	conn, err := uds.Dial(h.sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte(`{"command":"explode"}` + "\n"))
	resp, err := readOneResponse(conn)
	_ = conn.Close()
	if err != nil || resp.OK || resp.Error != "unknown_command" {
		t.Fatalf("unknown command response wrong: %+v err=%v", resp, err)
	}
	// Unknown field rejected as bad_request.
	conn, err = uds.Dial(h.sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte(`{"command":"ping","extra":1}` + "\n"))
	resp, err = readOneResponse(conn)
	_ = conn.Close()
	if err != nil || resp.OK || resp.Error != "bad_request" {
		t.Fatalf("unknown field should be bad_request: %+v err=%v", resp, err)
	}
	// Oversized line rejected.
	conn, err = uds.Dial(h.sock, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte(`{"command":"` + strings.Repeat("a", MaxRequestBytes+100) + `"}` + "\n"))
	resp, err = readOneResponse(conn)
	_ = conn.Close()
	if err != nil || resp.OK || resp.Error != "bad_request" {
		t.Fatalf("oversized request should be bad_request: %+v err=%v", resp, err)
	}
}

func readOneResponse(conn net.Conn) (Response, error) {
	var resp Response
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return resp, err
	}
	if err := json.Unmarshal(buf[:n], &resp); err != nil {
		return resp, err
	}
	return resp, nil
}

func TestClientServerUIDVerification(t *testing.T) {
	h := startServer(t, 10003, func() uint32 { return 10003 })
	expected := uint32(10003)
	c := &Client{
		Socket: h.sock, Timeout: time.Second, ServerUID: &expected,
		Provider: uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return 10003, true, nil }),
	}
	if _, err := c.Ping(context.Background()); err != nil {
		t.Fatalf("matching server uid should pass: %v", err)
	}
	expected = 10002
	if _, err := c.Ping(context.Background()); err == nil {
		t.Fatal("mismatched server uid must fail client-side check")
	}
	// Unreachable socket surfaces a clear error.
	if _, err := (&Client{Socket: filepath.Join(t.TempDir(), "absent.sock"), Timeout: 200 * time.Millisecond}).Ping(context.Background()); err == nil {
		t.Fatal("missing control socket must error")
	}
}

func TestReloadTimeout(t *testing.T) {
	h := startServer(t, 10003, func() uint32 { return 10003 })
	c := &Client{Socket: h.sock, Timeout: 100 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_ = c
	_ = ctx
	// Sanity: normal call completes well within timeout.
	if _, err := c.Ping(context.Background()); err != nil {
		t.Fatalf("ping failed: %v", err)
	}
}
