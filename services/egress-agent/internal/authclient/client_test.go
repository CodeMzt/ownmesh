package authclient

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testServiceToken = "svc-token-0123456789abcdef0123456789abcdef"

type recordedRequest struct {
	Path string
	Auth string
	UA   string
	Body map[string]any
}

func newMockControl(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, body map[string]any)) (*httptest.Server, *[]recordedRequest, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var recs []recordedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var body map[string]any
		_ = json.Unmarshal(data, &body)
		mu.Lock()
		recs = append(recs, recordedRequest{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), UA: r.Header.Get("User-Agent"), Body: body})
		mu.Unlock()
		handler(w, r, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &recs, &mu
}

func newClient(t *testing.T, base string, opts ...func(*Options)) *Client {
	t.Helper()
	o := Options{BaseURL: base, ServiceToken: testServiceToken, AuthTimeout: 300 * time.Millisecond, RequestTimeout: 2 * time.Second, UserAgent: "ownmesh-egress-ctl/test"}
	for _, f := range opts {
		f(&o)
	}
	c, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestAuthSuccessAndDeny(t *testing.T) {
	srv, recs, mu := newMockControl(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		if body["protocol"] == "hy2" && body["password"] == "good" {
			w.Header().Set("X-OwnMesh-Egress-Generation", "5")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "device_id": "dev-1", "epoch": 3})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false})
	})
	c := newClient(t, srv.URL)
	res, err := c.Auth(context.Background(), "hy2", "dev-1", "good")
	if err != nil || !res.OK || res.DeviceID != "dev-1" || res.Epoch != 3 || res.Generation != 5 {
		t.Fatalf("unexpected allow result: %+v err=%v", res, err)
	}
	res, err = c.Auth(context.Background(), "socks5", "dev-1", "bad")
	if err != nil || res.OK {
		t.Fatalf("expected clean deny with 200 ok=false, got %+v err=%v", res, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*recs) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(*recs))
	}
	r0 := (*recs)[0]
	if r0.Path != PathAuth || r0.Auth != "Bearer "+testServiceToken || r0.UA != "ownmesh-egress-ctl/test" {
		t.Fatalf("unexpected request metadata: %+v", r0)
	}
	if r0.Body["protocol"] != "hy2" || r0.Body["username"] != "dev-1" || r0.Body["password"] != "good" {
		t.Fatalf("unexpected auth body: %+v", r0.Body)
	}
}

func TestAuthFailureModesAreErrors(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		opts    []func(*Options)
		wantErr string
	}{
		{"401", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"service_auth_failed"}`))
		}, nil, "service_auth_failed"},
		{"500", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }, nil, "HTTP 500"},
		{"429", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, nil, "HTTP 429"},
		{"malformed json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("{oops")) }, nil, "malformed"},
		{"ok without device id", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ok":true,"epoch":1}`))
		}, nil, "without device_id"},
		{"oversized body", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ok":true,"device_id":"` + strings.Repeat("x", maxResponseBytes+10) + `"}`))
		}, nil, "exceeds"},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(1200 * time.Millisecond)
			_, _ = w.Write([]byte(`{"ok":true,"device_id":"late"}`))
		}, []func(*Options){func(o *Options) { o.AuthTimeout = 120 * time.Millisecond }}, "timed out"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c := newClient(t, srv.URL, tc.opts...)
			res, err := c.Auth(context.Background(), "hy2", "dev-1", "pw")
			if err == nil {
				t.Fatalf("expected error, got result %+v", res)
			}
			if res.OK {
				t.Fatal("failed call must never report ok")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
			if strings.Contains(err.Error(), "pw") && tc.name == "timeout" {
				t.Fatalf("error leaked credential: %v", err)
			}
		})
	}
}

func TestRedirectsNotFollowed(t *testing.T) {
	var targetHit bool
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		_, _ = w.Write([]byte(`{"ok":true,"device_id":"evil"}`))
	}))
	defer dest.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, dest.URL+PathAuth, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := newClient(t, srv.URL)
	res, err := c.Auth(context.Background(), "hy2", "dev-1", "pw")
	if err == nil || res.OK {
		t.Fatalf("redirect must fail closed, got res=%+v err=%v", res, err)
	}
	if targetHit {
		t.Fatal("redirect target must not be contacted")
	}
}

func TestProxyEnvironmentIgnored(t *testing.T) {
	srv, recs, mu := newMockControl(t, func(w http.ResponseWriter, r *http.Request, body map[string]any) {
		_, _ = w.Write([]byte(`{"ok":true,"device_id":"dev-1","epoch":1}`))
	})
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	c := newClient(t, srv.URL)
	if _, err := c.Auth(context.Background(), "hy2", "dev-1", "pw"); err != nil {
		t.Fatalf("request should bypass proxy env: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(*recs) != 1 {
		t.Fatalf("expected direct request, recorded %d", len(*recs))
	}
}

func writeCertPEM(t *testing.T, cert *x509.Certificate, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "ca.pem")
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(p, pemData, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTLSVerificationWithCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"device_id":"dev-tls","epoch":2}`))
	}))
	defer srv.Close()
	ca := writeCertPEM(t, srv.Certificate(), t.TempDir())
	c := newClient(t, srv.URL, func(o *Options) { o.CAFile = ca })
	res, err := c.Auth(context.Background(), "hy2", "dev-1", "pw")
	if err != nil || !res.OK || res.DeviceID != "dev-tls" {
		t.Fatalf("TLS with CA file failed: %+v err=%v", res, err)
	}
	// Without the CA the self-signed certificate must be rejected.
	cBad := newClient(t, srv.URL)
	if _, err := cBad.Auth(context.Background(), "hy2", "dev-1", "pw"); err == nil {
		t.Fatal("untrusted TLS server must be rejected")
	}
}

func TestRegisterAndTLSFlow(t *testing.T) {
	var mu sync.Mutex
	var gotRegister map[string]any
	var tlsActions []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+testServiceToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		data, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(data, &body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case PathRegister:
			gotRegister = body
			if body["join_token"] != "join-1" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"join_token_invalid"}`))
				return
			}
			_, _ = w.Write([]byte(`{"phase":"active","subscription_rev":7,"metrics_url":"https://100.64.0.5:9100/metrics"}`))
		case PathTLS:
			tlsActions = append(tlsActions, body)
			if body["action"] == "stage" {
				_, _ = w.Write([]byte(`{"pin_set":["` + body["spki_sha256"].(string) + `","oldpin"],"subscription_rev":8}`))
			} else {
				_, _ = w.Write([]byte(`{"pin_set":["` + body["spki_sha256"].(string) + `"],"subscription_rev":9}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newClient(t, srv.URL)
	req := RegisterRequest{
		JoinToken: "join-1", NodeID: "egress-1", Addresses: Addresses{IPv4: "100.64.0.5", IPv6: "fd7a:115c:a1e0::5"},
		MetricsPort: 9100, SPKISHA256: "metrics-pin", CertificatePEM: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
		Transport: "single-host",
	}
	res, err := c.Register(context.Background(), req)
	if err != nil || res.Phase != "active" || res.SubscriptionRev != 7 || res.MetricsURL != "https://100.64.0.5:9100/metrics" {
		t.Fatalf("register failed: %+v err=%v", res, err)
	}
	mu.Lock()
	body := gotRegister
	mu.Unlock()
	for _, k := range []string{"join_token", "node_id", "addresses", "metrics_port", "spki_sha256", "certificate_pem", "transport"} {
		if _, ok := body[k]; !ok {
			t.Errorf("register body missing %q: %v", k, body)
		}
	}
	addr, _ := body["addresses"].(map[string]any)
	if addr["ipv4"] != "100.64.0.5" || addr["ipv6"] != "fd7a:115c:a1e0::5" {
		t.Errorf("register addresses wrong: %v", addr)
	}
	// Wrong join token -> 403 join_token_invalid.
	if _, err := c.Register(context.Background(), RegisterRequest{JoinToken: "bad", NodeID: "n"}); err == nil || !strings.Contains(err.Error(), "join_token_invalid") {
		t.Fatalf("expected join_token_invalid, got %v", err)
	}
	// TLS stage/retire.
	st, err := c.TLSStage(context.Background(), "newpin")
	if err != nil || st.SubscriptionRev != 8 || len(st.PinSet) != 2 || st.PinSet[0] != "newpin" {
		t.Fatalf("stage failed: %+v err=%v", st, err)
	}
	rt, err := c.TLSRetire(context.Background(), "oldpin")
	if err != nil || rt.SubscriptionRev != 9 || len(rt.PinSet) != 1 {
		t.Fatalf("retire failed: %+v err=%v", rt, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tlsActions) != 2 || tlsActions[0]["action"] != "stage" || tlsActions[0]["spki_sha256"] != "newpin" ||
		tlsActions[1]["action"] != "retire" || tlsActions[1]["spki_sha256"] != "oldpin" {
		t.Fatalf("unexpected tls actions: %v", tlsActions)
	}
}

func TestRegisterMalformedAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"phase":"pending","subscription_rev":1}`))
	}))
	defer srv.Close()
	c := newClient(t, srv.URL)
	if _, err := c.Register(context.Background(), RegisterRequest{JoinToken: "j"}); err == nil {
		t.Fatal("registration response with phase!=active must be rejected")
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pin_set":null,"subscription_rev":1}`))
	}))
	defer srv2.Close()
	if _, err := newClient(t, srv2.URL).TLSStage(context.Background(), "p"); !errors.Is(err, ErrMalformedResponse) {
		t.Fatalf("expected malformed response error, got %v", err)
	}
}
