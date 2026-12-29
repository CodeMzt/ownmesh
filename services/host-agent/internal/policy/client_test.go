package policy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestPolicyOriginHTTPS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		if host != "example.com" || r.TLS.ServerName != host {
			t.Error("original Host and TLS server name must reach the control plane")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		if r.URL.Path != "/internal/v1/host-policy" {
			t.Errorf("unexpected policy route %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		now := time.Now()
		payload := rebootPolicyPayload(r.URL.Query().Get("nonce"), 1, now, now.Add(time.Minute),
			rebootOldPeerID, rebootOldName, "100.64.0.10", rebootDevicePublicKey(0x44),
			"control", "read", false, []rebootTestKey{rebootHostK0}, []rebootTestKey{rebootTicketK0})
		body, err := rebootSignEnvelope(payload, rebootHostK0)
		if err != nil {
			t.Error(err)
			http.Error(w, "signing failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer server.Close()
	ip, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	addr := netip.MustParseAddr(ip)
	origin := "https://example.com:" + port
	other := "https://unrelated.invalid:" + port
	root := x509.NewCertPool()
	root.AddCert(server.Certificate())
	connect := func(url string) *http.Client {
		c, err := NewOriginClient(url, &addr)
		if err != nil {
			t.Fatal(err)
		}
		tr := c.Transport.(originTransport)
		if tr.Proxy != nil || tr.DialContext == nil {
			t.Fatal("expected direct dialing without DNS or a proxy")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: root}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	client := connect(origin)
	hostKeys, ticketKeys := rebootInitialBindings(t)
	store, err := OpenStateStore(filepath.Join(t.TempDir(), "policy-keys.json"), hostKeys, ticketKeys)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(ManagerConfig{Origin: origin, TargetID: rebootTargetID,
		TargetName: rebootTargetName, MaxTTL: 120 * time.Second, Client: client}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.FetchOnce(t.Context()); err != nil || manager.Current() == nil {
		t.Fatalf("missing verified policy lease: %v", err)
	}
	response, err := client.Get(origin + "/redirect")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatal("policy client followed redirect")
	}
	if _, err := client.Get(other); err == nil {
		t.Fatal("policy client accepted another origin")
	}
	var mismatch x509.HostnameError
	if _, err := connect(other).Get(other); !errors.As(err, &mismatch) {
		t.Fatalf("expected certificate name mismatch, got %v", err)
	}
}
