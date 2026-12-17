package authserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authclient"
	authproto "github.com/ownmesh/ownmesh/services/egress-agent/internal/gostplugin/authproto"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/testutil"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/uds"
)

const testGOSTService = "ownmesh-socks5"

type fakeControl struct {
	mu    sync.Mutex
	calls []authclient.AuthRequest
	fn    func(req authclient.AuthRequest) (authclient.AuthResult, error)
}

func (f *fakeControl) Auth(_ context.Context, protocol, username, password string) (authclient.AuthResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, authclient.AuthRequest{Protocol: protocol, Username: username, Password: password})
	fn := f.fn
	f.mu.Unlock()
	return fn(authclient.AuthRequest{Protocol: protocol, Username: username, Password: password})
}

type authHarness struct {
	sock   string
	client *http.Client
	api    *fakeControl
	logs   *bytes.Buffer
	logger *logx.Logger
	ln     net.Listener
}

func startAuthServer(t *testing.T, fn func(authclient.AuthRequest) (authclient.AuthResult, error), peerUID func() uint32, limits ServerLimits) *authHarness {
	t.Helper()
	dir := testutil.ShortDir(t, "oma-")
	sock := filepath.Join(dir, "auth.sock")
	ln, err := uds.Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeControl{fn: fn}
	if peerUID == nil {
		peerUID = func() uint32 { return 10002 }
	}
	var logs bytes.Buffer
	logger := logx.New(&logs, "egress-ctl", logx.LevelDebug)
	adapter := NewAuthHTTPServer(&ControlAuthorizer{API: api}, nil, logger, limits)
	srv := adapter.NewHTTPServer()
	filtered := uds.NewFilteredListener(ln, uds.Checker{
		ExpectedUID: 10002,
		Provider:    uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return peerUID(), true, nil }),
	})
	go func() { _ = srv.Serve(filtered) }()
	t.Cleanup(func() {
		shctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(shctx)
		_ = ln.Close()
	})
	return &authHarness{sock: sock, client: UDSHTTPClient(sock, 3*time.Second), api: api, logs: &logs, logger: logger, ln: ln}
}

func (h *authHarness) post(t *testing.T, path, contentType, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://unix"+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatalf("POST %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func TestAuthHTTPAdapterDecisions(t *testing.T) {
	h := startAuthServer(t, func(req authclient.AuthRequest) (authclient.AuthResult, error) {
		if req.Protocol == "hy2" && req.Username == "dev-1" && req.Password == "goodcred" {
			return authclient.AuthResult{OK: true, DeviceID: "dev-1", Epoch: 2}, nil
		}
		if req.Protocol == "socks5" && req.Username == "dev-2" && req.Password == "goodcred2" {
			return authclient.AuthResult{OK: true, DeviceID: "dev-2", Epoch: 5}, nil
		}
		if req.Username == "boom" {
			return authclient.AuthResult{}, errors.New("control unreachable")
		}
		return authclient.AuthResult{OK: false}, nil
	}, nil, DefaultLimits())

	// Allowed HY2.
	code, body := h.post(t, "/auth/hy2", "application/json", `{"protocol":"hy2","username":"dev-1","password":"goodcred"}`)
	if code != 200 || !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"id":"dev-1"`) {
		t.Fatalf("hy2 allow failed: %d %s", code, body)
	}
	// Allowed SOCKS5 (control protocol name is "socks5").
	code, body = h.post(t, "/auth/socks", "application/json", `{"protocol":"socks5","username":"dev-2","password":"goodcred2"}`)
	if code != 200 || !strings.Contains(body, `"id":"dev-2"`) {
		t.Fatalf("socks allow failed: %d %s", code, body)
	}
	// Wrong password -> 200 {ok:false}.
	code, body = h.post(t, "/auth/hy2", "application/json", `{"protocol":"hy2","username":"dev-1","password":"wrong"}`)
	if code != 200 || !strings.Contains(body, `"ok":false`) || strings.Contains(body, "id") {
		t.Fatalf("deny should be 200 ok=false without id: %d %s", code, body)
	}
	// Control error -> fail closed 200 {ok:false}.
	code, body = h.post(t, "/auth/socks", "application/json", `{"protocol":"socks5","username":"boom","password":"goodcred"}`)
	if code != 200 || !strings.Contains(body, `"ok":false`) {
		t.Fatalf("control failure must deny: %d %s", code, body)
	}
	// Confirm the adapter forwards protocol hy2 for /auth/hy2 and socks5 for /auth/socks.
	h.api.mu.Lock()
	if len(h.api.calls) < 4 || h.api.calls[0].Protocol != "hy2" || h.api.calls[1].Protocol != "socks5" {
		t.Fatalf("unexpected control calls: %+v", h.api.calls)
	}
	h.api.mu.Unlock()
}

func TestAuthHTTPAdapterRejectsBadRequests(t *testing.T) {
	h := startAuthServer(t, func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{OK: true, DeviceID: "should-not-happen"}, nil
	}, nil, DefaultLimits())
	cases := []struct {
		name, path, ct, body string
		want                 int
	}{
		{"oversized body", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u","password":"` + strings.Repeat("p", 4100) + `"}`, 400},
		{"empty body", "/auth/hy2", "application/json", "", 400},
		{"wrong content type", "/auth/hy2", "text/plain", `{"protocol":"hy2","username":"u","password":"p"}`, 415},
		{"missing content type", "/auth/hy2", "", `{"protocol":"hy2","username":"u","password":"p"}`, 415},
		{"protocol mismatch", "/auth/hy2", "application/json", `{"protocol":"socks5","username":"u","password":"p"}`, 400},
		{"socks path requires socks5", "/auth/socks", "application/json", `{"protocol":"socks","username":"u","password":"p"}`, 400},
		{"unknown field", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u","password":"p","extra":1}`, 400},
		{"trailing data", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u","password":"p"} {"a":1}`, 400},
		{"empty username", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"","password":"p"}`, 400},
		{"empty password", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u","password":""}`, 400},
		{"whitespace in username", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u u","password":"p"}`, 400},
		{"control chars in password", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u","password":"p\np"}`, 400},
		{"username too long", "/auth/hy2", "application/json", `{"protocol":"hy2","username":"` + strings.Repeat("u", 129) + `","password":"p"}`, 400},
		{"not json", "/auth/hy2", "application/json", `{"protocol":`, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := h.post(t, tc.path, tc.ct, tc.body)
			if code != tc.want {
				t.Fatalf("status = %d, want %d (body %s)", code, tc.want, body)
			}
			if strings.Contains(body, "should-not-happen") {
				t.Fatalf("bad request must never authorize: %s", body)
			}
		})
	}
	// Method and path allowlist.
	req, _ := http.NewRequest(http.MethodGet, "http://unix/auth/hy2", nil)
	resp, err := h.client.Do(req)
	if err != nil || resp.StatusCode != 405 {
		t.Fatalf("GET /auth/hy2 = %v %v, want 405", resp, err)
	}
	_ = resp.Body.Close()
	code, _ := h.post(t, "/auth/other", "application/json", `{"protocol":"hy2","username":"u","password":"p"}`)
	if code != 404 {
		t.Fatalf("unknown path = %d, want 404", code)
	}
	code, _ = h.post(t, "/", "application/json", `{}`)
	if code != 404 {
		t.Fatalf("root path = %d, want 404", code)
	}
	// A body beyond the bounded drain limit must still fail closed even if the
	// server closes the connection before the client finishes writing.
	huge := `{"protocol":"hy2","username":"u","password":"` +
		strings.Repeat("p", maxRejectBodyDrain+1024) + `"}`
	req, _ = http.NewRequest(http.MethodPost, "http://unix/auth/hy2", strings.NewReader(huge))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := h.client.Do(req); err == nil {
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || strings.Contains(string(data), `"ok":true`) {
			t.Fatalf("oversized body beyond drain bound was not rejected: %d %s", resp.StatusCode, data)
		}
	}
	// Chunked request (Transfer-Encoding) is rejected with 400.
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(`{"protocol":"hy2","username":"u","password":"p"}`))
		_ = pw.Close()
	}()
	req, _ = http.NewRequest(http.MethodPost, "http://unix/auth/hy2", pr)
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = -1
	resp, err = h.client.Do(req)
	if err == nil {
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == 200 && strings.Contains(string(data), "true") {
			t.Fatalf("chunked body must not be accepted: %s", data)
		}
	}
	// The control API was never asked to authorize any malformed request.
	h.api.mu.Lock()
	defer h.api.mu.Unlock()
	if len(h.api.calls) != 0 {
		t.Fatalf("malformed requests reached control: %+v", h.api.calls)
	}
}

func TestAuthAdapterLogsNeverContainCredentials(t *testing.T) {
	const username = "device-very-secret-name"
	const password = "CREDENTIAL-CANARY-9f8e7d6c5b4a"
	h := startAuthServer(t, func(req authclient.AuthRequest) (authclient.AuthResult, error) {
		if req.Password == password {
			return authclient.AuthResult{OK: true, DeviceID: "dev-clean", Epoch: 1}, nil
		}
		return authclient.AuthResult{OK: false}, nil
	}, nil, DefaultLimits())
	h.post(t, "/auth/hy2", "application/json", `{"protocol":"hy2","username":"`+username+`","password":"`+password+`"}`)
	h.post(t, "/auth/hy2", "application/json", `{"protocol":"hy2","username":"`+username+`","password":"`+password+`x"}`)
	h.post(t, "/auth/hy2", "application/json", `{"protocol":"hy2","username":"`+username+`","password":"`+password+`"}`)
	logs := h.logs.String()
	if logs == "" {
		t.Fatal("expected some audit log lines")
	}
	for _, secret := range []string{password, username} {
		if strings.Contains(logs, secret) {
			t.Fatalf("credential material %q leaked into logs: %s", secret, logs)
		}
	}
	if !strings.Contains(logs, "auth allowed") || !strings.Contains(logs, "dev-clean") {
		t.Fatalf("expected allowed audit log with device id: %s", logs)
	}
}

func TestAuthAdapterPeerUIDRejection(t *testing.T) {
	var uid atomic.Uint32
	uid.Store(10002)
	h := startAuthServer(t, func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{OK: true, DeviceID: "dev-1"}, nil
	}, func() uint32 { return uid.Load() }, DefaultLimits())
	// Same UID works.
	if code, body := h.post(t, "/auth/hy2", "application/json", `{"protocol":"hy2","username":"u","password":"p"}`); code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("peer 10002 should pass: %d %s", code, body)
	}
	// Different UID is dropped at accept (no HTTP response).
	uid.Store(10099)
	req, _ := http.NewRequest(http.MethodPost, "http://unix/auth/hy2", strings.NewReader(`{"protocol":"hy2","username":"u","password":"p"}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := h.client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("peer with wrong UID must be rejected")
	}
	uid.Store(10002)
}

func TestControlAuthorizerFailClosed(t *testing.T) {
	// nil API
	if _, err := (&ControlAuthorizer{}).Authorize(context.Background(), ProtocolHY2, "u", "p"); err == nil {
		t.Fatal("nil API must error")
	}
	// ok=true without device id is treated as an error (never allowed).
	api := &fakeControl{fn: func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{OK: true}, nil
	}}
	d, err := (&ControlAuthorizer{API: api}).Authorize(context.Background(), ProtocolHY2, "u", "p")
	if err == nil || d.Allowed {
		t.Fatalf("ok without device_id must fail closed: %+v %v", d, err)
	}
	// API error -> error, not allowed.
	api.fn = func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{}, errors.New("timeout")
	}
	if d, err := (&ControlAuthorizer{API: api}).Authorize(context.Background(), ProtocolSocks, "u", "p"); err == nil || d.Allowed {
		t.Fatalf("API error must fail closed: %+v %v", d, err)
	}
	// Unsupported protocol.
	api.fn = func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{OK: true, DeviceID: "x"}, nil
	}
	if _, err := (&ControlAuthorizer{API: api}).Authorize(context.Background(), "quic", "u", "p"); err == nil {
		t.Fatal("unsupported protocol must error")
	}
	// Normal deny.
	api.fn = func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{OK: false}, nil
	}
	if d, err := (&ControlAuthorizer{API: api}).Authorize(context.Background(), ProtocolHY2, "u", "p"); err != nil || d.Allowed {
		t.Fatalf("expected clean deny: %+v %v", d, err)
	}
}

func TestParseHY2AuthString(t *testing.T) {
	u, p, ok := ParseHY2AuthString("dev-1:cred_abc-123")
	if !ok || u != "dev-1" || p != "cred_abc-123" {
		t.Fatalf("parse failed: %q %q %v", u, p, ok)
	}
	// Only the first colon splits (credential may not contain whitespace).
	u, p, ok = ParseHY2AuthString("dev-1:part1:part2")
	if !ok || u != "dev-1" || p != "part1:part2" {
		t.Fatalf("multi-colon parse: %q %q %v", u, p, ok)
	}
	for _, bad := range []string{"", "nocolon", ":cred", "dev:", "dev:cr ed", "de v:cred", "dev:cr\ned"} {
		if _, _, ok := ParseHY2AuthString(bad); ok {
			t.Errorf("auth string %q must be rejected", bad)
		}
	}
}

func TestRunHY2Helper(t *testing.T) {
	var allowedPassword = "cred-good"
	h := startAuthServer(t, func(req authclient.AuthRequest) (authclient.AuthResult, error) {
		if req.Protocol == "hy2" && req.Username == "dev-1" && req.Password == allowedPassword {
			return authclient.AuthResult{OK: true, DeviceID: "dev-1", Epoch: 1}, nil
		}
		return authclient.AuthResult{OK: false}, nil
	}, nil, DefaultLimits())

	// Allowed: exit 0 + device id on stdout; args (addr, auth, tx) as Hysteria passes them.
	var stdout, stderr bytes.Buffer
	code := RunHY2Helper(context.Background(), h.sock, []string{"203.0.113.5:44556", "dev-1:" + allowedPassword, "123456"}, &stdout, &stderr)
	if code != 0 || strings.TrimSpace(stdout.String()) != "dev-1" {
		t.Fatalf("helper allow: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	// Denied credential: exit 1, no id on stdout, credential never echoed.
	stdout.Reset()
	stderr.Reset()
	code = RunHY2Helper(context.Background(), h.sock, []string{"addr", "dev-1:wrong-CANARY-credential", "0"}, &stdout, &stderr)
	if code == 0 || stdout.Len() != 0 {
		t.Fatalf("helper must reject denied credential: code=%d stdout=%q", code, stdout.String())
	}
	if strings.Contains(stderr.String(), "CANARY") || strings.Contains(stdout.String(), "CANARY") {
		t.Fatalf("helper leaked credential: %q %q", stdout.String(), stderr.String())
	}
	// Malformed auth payload.
	stdout.Reset()
	stderr.Reset()
	if code := RunHY2Helper(context.Background(), h.sock, []string{"addr", "nocolon", "0"}, &stdout, &stderr); code == 0 {
		t.Fatal("malformed auth string must be rejected")
	}
	// Wrong argument count (Hysteria contract: exactly addr auth tx).
	if code := RunHY2Helper(context.Background(), h.sock, []string{"only-one"}, &stdout, &stderr); code != 2 {
		t.Fatalf("wrong arg count exit = %d, want 2", code)
	}
	// Auth socket unreachable -> reject.
	stdout.Reset()
	stderr.Reset()
	missing := filepath.Join(t.TempDir(), "absent.sock")
	if code := RunHY2Helper(context.Background(), missing, []string{"addr", "dev-1:" + allowedPassword, "0"}, &stdout, &stderr); code == 0 {
		t.Fatal("unreachable auth socket must reject")
	}
	if strings.Contains(stderr.String(), allowedPassword) {
		t.Fatalf("helper leaked credential on error: %q", stderr.String())
	}
}

func startGostPlugin(t *testing.T, fn func(authclient.AuthRequest) (authclient.AuthResult, error), peerUID func() uint32, expectedService string) (string, *fakeControl) {
	t.Helper()
	dir := testutil.ShortDir(t, "omg-")
	sock := filepath.Join(dir, "gost-auth.sock")
	ln, err := uds.Listen(sock, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	if peerUID == nil {
		peerUID = func() uint32 { return 10002 }
	}
	api := &fakeControl{fn: fn}
	plugin := &GOSTPluginServer{
		Authorizer:      &ControlAuthorizer{API: api},
		ExpectedService: expectedService,
		Timeout:         time.Second,
	}
	gs := NewGOSTGRPCServer(plugin)
	authproto.RegisterAuthenticatorServer(gs, plugin)
	filtered := uds.NewFilteredListener(ln, uds.Checker{
		ExpectedUID: 10002,
		Provider:    uds.PeerUIDFunc(func(net.Conn) (uint32, bool, error) { return peerUID(), true, nil }),
	})
	go func() { _ = gs.Serve(filtered) }()
	t.Cleanup(func() { gs.Stop(); _ = ln.Close() })
	return sock, api
}

func grpcClient(t *testing.T, sock string) authproto.AuthenticatorClient {
	t.Helper()
	conn, err := grpc.NewClient(
		"passthrough:///ownmesh-gost-auth",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", sock)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return authproto.NewAuthenticatorClient(conn)
}

func TestGOSTRejectsInvalidClientFieldsAndDeviceID(t *testing.T) {
	var logs bytes.Buffer
	plugin := &GOSTPluginServer{
		Authorizer:      AutoApprove{DeviceID: "dev-1"},
		ExpectedService: testGOSTService,
		Logger:          logx.New(&logs, "test", logx.LevelInfo),
	}
	for _, req := range []*authproto.AuthenticateRequest{
		{Service: "UNTRUSTED-CANARY", Username: "dev-1", Password: "test"},
		{Service: testGOSTService, Username: "dev-1\n", Password: "test"},
		{Service: testGOSTService, Username: "dev-1", Password: "test\x00"},
	} {
		if res, err := plugin.Authenticate(context.Background(), req); err != nil || res.Ok {
			t.Fatal("invalid GOST fields must fail closed")
		}
	}
	if strings.Contains(logs.String(), "UNTRUSTED-CANARY") {
		t.Fatal("logged untrusted plugin service")
	}
	plugin.Authorizer = AutoApprove{DeviceID: "dev-1\nextra"}
	res, err := plugin.Authenticate(context.Background(), &authproto.AuthenticateRequest{Service: testGOSTService, Username: "dev-1", Password: "test"})
	if err != nil || res.Ok {
		t.Fatal("invalid authenticated device ID must fail closed")
	}
}

func TestGOSTGRPCPlugin(t *testing.T) {
	sock, api := startGostPlugin(t, func(req authclient.AuthRequest) (authclient.AuthResult, error) {
		if req.Protocol == "socks5" && req.Username == "dev-1" && req.Password == "goodcred" {
			return authclient.AuthResult{OK: true, DeviceID: "dev-1", Epoch: 4}, nil
		}
		if req.Username == "boom" {
			return authclient.AuthResult{}, errors.New("control down")
		}
		return authclient.AuthResult{OK: false}, nil
	}, nil, testGOSTService)
	cli := grpcClient(t, sock)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	reply, err := cli.Authenticate(ctx, &authproto.AuthenticateRequest{Service: testGOSTService, Username: "dev-1", Password: "goodcred", Client: "100.64.0.9:1234"})
	if err != nil || !reply.Ok || reply.Id != "dev-1" {
		t.Fatalf("gost allow failed: %+v err=%v", reply, err)
	}
	// Denied credential -> ok=false, no gRPC error.
	reply, err = cli.Authenticate(ctx, &authproto.AuthenticateRequest{Service: testGOSTService, Username: "dev-1", Password: "wrong"})
	if err != nil || reply.Ok {
		t.Fatalf("gost deny wrong: %+v err=%v", reply, err)
	}
	// Control failure -> ok=false.
	reply, err = cli.Authenticate(ctx, &authproto.AuthenticateRequest{Service: testGOSTService, Username: "boom", Password: "x"})
	if err != nil || reply.Ok {
		t.Fatalf("gost control failure must deny: %+v err=%v", reply, err)
	}
	// Unexpected service name -> rejected without calling control.
	api.mu.Lock()
	before := len(api.calls)
	api.mu.Unlock()
	reply, err = cli.Authenticate(ctx, &authproto.AuthenticateRequest{Service: "other-service", Username: "dev-1", Password: "goodcred"})
	if err != nil || reply.Ok {
		t.Fatalf("unexpected service must be rejected: %+v err=%v", reply, err)
	}
	api.mu.Lock()
	after := len(api.calls)
	api.mu.Unlock()
	if after != before {
		t.Fatal("request for another service reached control")
	}
	// Empty credentials -> rejected.
	reply, err = cli.Authenticate(ctx, &authproto.AuthenticateRequest{Service: testGOSTService})
	if err != nil || reply.Ok {
		t.Fatalf("empty credentials must be rejected: %+v err=%v", reply, err)
	}
}

func TestGOSTGRPCPluginPeerRejection(t *testing.T) {
	var uid atomic.Uint32
	uid.Store(10099)
	sock, _ := startGostPlugin(t, func(authclient.AuthRequest) (authclient.AuthResult, error) {
		return authclient.AuthResult{OK: true, DeviceID: "dev-1"}, nil
	}, func() uint32 { return uid.Load() }, testGOSTService)
	cli := grpcClient(t, sock)
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	if reply, err := cli.Authenticate(ctx, &authproto.AuthenticateRequest{Service: testGOSTService, Username: "u", Password: "p"}); err == nil && reply.Ok {
		t.Fatal("peer with wrong UID must not be able to authenticate")
	}
	// With the expected UID the same socket works (fresh client: the previous
	// transport was closed by the peer rejection).
	uid.Store(10002)
	cli = grpcClient(t, sock)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	reply, err := cli.Authenticate(ctx2, &authproto.AuthenticateRequest{Service: testGOSTService, Username: "u", Password: "p"})
	if err != nil || !reply.Ok || reply.Id != "dev-1" {
		t.Fatalf("expected allow with matching uid: %+v err=%v", reply, err)
	}
}

func TestGOSTGRPCPluginTimeoutFailsClosed(t *testing.T) {
	sock, _ := startGostPlugin(t, func(authclient.AuthRequest) (authclient.AuthResult, error) {
		time.Sleep(1500 * time.Millisecond)
		return authclient.AuthResult{OK: true, DeviceID: "late"}, nil
	}, nil, "")
	cli := grpcClient(t, sock)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reply, err := cli.Authenticate(ctx, &authproto.AuthenticateRequest{Username: "u", Password: "p"})
	if err != nil {
		// A gRPC deadline error is also fail-closed; the important part is no allow.
		return
	}
	if reply.Ok {
		t.Fatalf("slow control response must not authorize: %+v", reply)
	}
}

var _ = json.Marshal
