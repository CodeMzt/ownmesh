package agent_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/services/host-agent/internal/agent"
	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/canonjson"
	"ownmesh/services/host-agent/internal/config"
	"ownmesh/services/host-agent/internal/execops"
	"ownmesh/services/host-agent/internal/identity"
	"ownmesh/services/host-agent/internal/policy"
)

// ---- fake suspend-inclusive clock ----

type fakeClock struct {
	mu        sync.Mutex
	now       time.Duration
	err       error
	inclusive bool
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Second, inclusive: true} }
func (c *fakeClock) Elapsed() (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now, c.err
}
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now += d
	c.mu.Unlock()
}
func (c *fakeClock) setInclusive(inclusive bool) {
	c.mu.Lock()
	c.inclusive = inclusive
	c.mu.Unlock()
}
func (c *fakeClock) SuspendInclusive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inclusive
}
func (c *fakeClock) Name() string { return "fake-clock" }

// ---- keys ----

type testSigningKey struct {
	kid  string
	priv ed25519.PrivateKey
	pub  string
	obj  policy.KeyObject
}

func newTestSigningKey(seedByte byte, kid, purpose string) testSigningKey {
	seed := bytes.Repeat([]byte{seedByte}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	return testSigningKey{kid: kid, priv: priv, pub: pub, obj: policy.KeyObject{
		Kid: kid, Purpose: purpose, PublicKey: pub,
		NotBefore: "2025-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z",
	}}
}

type device struct {
	ID, Name, Pub string
	signer        ssh.Signer
}

func newEdDevice(id, name string) device {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	return device{ID: id, Name: name, Pub: base64.RawURLEncoding.EncodeToString(pub), signer: signer}
}

func newP256Device(id, name string) device {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	raw := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	return device{ID: id, Name: name, Pub: base64.RawURLEncoding.EncodeToString(raw), signer: signer}
}

type grant struct {
	ID, Name, Pub string
	Remote, Files string
	Clipboard     bool
}

// ---- fake clipboard & rotator ----

type memClipboard struct {
	mu    sync.Mutex
	text  []byte
	calls int
}

func (m *memClipboard) Get(ctx context.Context) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.text == nil {
		return nil, errors.New("clipboard empty")
	}
	return append([]byte(nil), m.text...), nil
}
func (m *memClipboard) Set(ctx context.Context, text []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.text = append([]byte(nil), text...)
	return nil
}

type fakeRotator struct {
	mu      sync.Mutex
	creds   [][]byte
	calls   int
	failErr error
}

func (f *fakeRotator) Rotate(ctx context.Context, credential []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failErr != nil {
		return f.failErr
	}
	f.creds = append(f.creds, append([]byte(nil), credential...))
	return nil
}

// ---- harness ----

type harness struct {
	t         *testing.T
	dir       string
	stateDir  string
	rootDir   string
	cfg       *config.Config
	hostKey   *identity.HostKey
	clock     *fakeClock
	wallMu    sync.Mutex
	wallT     time.Time
	grantsMu  sync.Mutex
	grants    []grant
	revision  int64
	failCode  int
	hold      <-chan struct{}
	policyTTL time.Duration
	policySrv *httptest.Server
	hpKey     testSigningKey
	ptKey     testSigningKey
	manager   *policy.Manager
	ag        *agent.Agent
	ln        net.Listener
	audit     *audit.Logger
	vnc       *fakeVNC
	trace     *rfbTraceRecorder
	clipboard *memClipboard
	rotator   *fakeRotator
	devA      device
	devB      device
	devC      device
	devEvil   device
	fetches   atomic.Int64
}

var noncePattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type harnessOptions struct {
	configure        func(*config.Config)
	policyTTL        time.Duration
	pollInterval     time.Duration
	watchdog         time.Duration
	suspendInclusive bool
	// clipboard replaces the in-memory fake (for example with a real helper).
	clipboard execops.ClipboardHelper
}

func newHarness(t *testing.T, opts *vncOpts) *harness {
	t.Helper()
	return newHarnessWithBackend(t, opts, "")
}

func newHarnessWithBackend(t *testing.T, opts *vncOpts, backend string) *harness {
	t.Helper()
	return newHarnessWithOptions(t, opts, backend, harnessOptions{
		policyTTL: 120 * time.Second, pollInterval: 200 * time.Millisecond, suspendInclusive: true,
	})
}

func newHarnessWithOptions(t *testing.T, opts *vncOpts, backend string, ho harnessOptions) *harness {
	t.Helper()
	if ho.policyTTL <= 0 {
		ho.policyTTL = 120 * time.Second
	}
	if ho.pollInterval <= 0 {
		ho.pollInterval = 200 * time.Millisecond
	}
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	rootDir := filepath.Join(dir, "root")
	if err := os.MkdirAll(filepath.Join(rootDir, "Documents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", "hello.txt"), []byte("hello sftp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(rootDir, "Documents", "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "Documents", "subdir", "nested.txt"), []byte("nested"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Internal/hidden files that must never be visible or addressable.
	_ = os.WriteFile(filepath.Join(rootDir, "Documents", ".ownmesh-part-deadbeef"), []byte("internal-temp"), 0o600)
	_ = os.MkdirAll(filepath.Join(rootDir, "Documents", ".ownmesh-trash"), 0o700)
	_ = os.WriteFile(filepath.Join(rootDir, "Documents", ".ownmesh-trash", "x"), []byte("trash"), 0o600)
	_ = os.MkdirAll(filepath.Join(rootDir, ".ssh"), 0o700)
	_ = os.WriteFile(filepath.Join(rootDir, ".ssh", "authorized_keys"), []byte("nope"), 0o600)
	_ = os.WriteFile(filepath.Join(rootDir, "outside.txt"), []byte("outside-root-file"), 0o644)

	v := defaultVNCOpts()
	if opts != nil {
		v = *opts
	}
	h := &harness{
		t: t, dir: dir, stateDir: stateDir, rootDir: rootDir,
		clock: newFakeClock(), wallT: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		policyTTL: ho.policyTTL,
		revision:  1, hpKey: newTestSigningKey(0x20, "hp_k0", policy.PurposeHostPolicy),
		ptKey:     newTestSigningKey(0x30, "pt_k0", policy.PurposePasswordTicket),
		clipboard: &memClipboard{}, rotator: &fakeRotator{},
		devA: newEdDevice("dev_phone_a", "phone-a"), devB: newEdDevice("dev_phone_b", "phone-b"),
		devC: newP256Device("dev_tablet_c", "tablet-c"), devEvil: newEdDevice("dev_evil", "evil"),
	}
	h.clock.setInclusive(ho.suspendInclusive)
	if backend == "" {
		h.vnc = startFakeVNC(t, v)
		backend = "tcp://" + h.vnc.addr
	}
	traceProxy := startRFBTraceProxy(t, backend)
	h.trace = traceProxy.recorder
	backend = traceProxy.addr
	h.grants = []grant{
		{ID: h.devA.ID, Name: h.devA.Name, Pub: h.devA.Pub, Remote: "control", Files: "write", Clipboard: true},
		{ID: h.devB.ID, Name: h.devB.Name, Pub: h.devB.Pub, Remote: "view", Files: "write", Clipboard: false},
		{ID: h.devC.ID, Name: h.devC.Name, Pub: h.devC.Pub, Remote: "control", Files: "read", Clipboard: false},
	}
	h.policySrv = httptest.NewServer(http.HandlerFunc(h.handlePolicy))
	t.Cleanup(h.policySrv.Close)

	hostKey, err := identity.LoadOrCreate(filepath.Join(dir, "host_key"))
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	h.hostKey = hostKey
	cfg := &config.Config{
		Listen: "127.0.0.1:0", HostKeyPath: filepath.Join(dir, "host_key"), StateDir: stateDir,
		PolicyKeysFile: filepath.Join(stateDir, "policy-keys.json"), InternalOrigin: h.policySrv.URL,
		TargetID: "dev_work_pc", TargetName: "work-pc", VNCBackend: backend,
		FilesRoot: rootDir, FilesAccount: "alice",
		InitialPins: config.InitialPins{
			HostPolicyKeys:     []config.KeyObject{{Kid: h.hpKey.kid, Purpose: policy.PurposeHostPolicy, PublicKey: h.hpKey.pub, NotBefore: h.hpKey.obj.NotBefore, NotAfter: h.hpKey.obj.NotAfter}},
			PasswordTicketKeys: []config.KeyObject{{Kid: h.ptKey.kid, Purpose: policy.PurposePasswordTicket, PublicKey: h.ptKey.pub, NotBefore: h.ptKey.obj.NotBefore, NotAfter: h.ptKey.obj.NotAfter}},
		},
		PollInterval: ho.pollInterval.String(), MaxPolicyTTL: ho.policyTTL.String(), WallSkew: "5m", MaxConnections: 8,
		HandshakeTimeout: "5s", IdleTimeout: "2m", MaxSessionDuration: "1h", TransferTTL: "1h",
		MaxActiveTransfers: 2, MaxClipboardBytes: 65536, MaxSFTPReadBytes: 1 << 20, PolicyHTTPTimeout: "5s",
	}
	if err := cfg.Finalize(); err != nil {
		t.Fatalf("config: %v", err)
	}
	if ho.configure != nil {
		ho.configure(cfg)
	}
	h.cfg = cfg
	hk, _ := policy.ParseKeyBinding(h.hpKey.obj, policy.PurposeHostPolicy)
	tk, _ := policy.ParseKeyBinding(h.ptKey.obj, policy.PurposePasswordTicket)
	store, err := policy.OpenStateStore(cfg.PolicyKeysFile, []policy.KeyBinding{hk}, []policy.KeyBinding{tk})
	if err != nil {
		t.Fatalf("state store: %v", err)
	}
	h.audit = audit.New(nil, cfg.TargetID)
	pm, err := policy.NewManager(policy.ManagerConfig{
		Origin: cfg.InternalOrigin, TargetID: cfg.TargetID, TargetName: cfg.TargetName,
		MaxTTL: cfg.PolicyTTL, Skew: cfg.Skew, PollInterval: cfg.Poll, HTTPTimeout: cfg.PolicyHTTPDeadline,
		MaxBodyBytes: cfg.MaxPolicyBodyBytes, Watchdog: ho.watchdog, Clock: h.clock, Now: h.now, Audit: h.audit,
	}, store)
	if err != nil {
		t.Fatalf("policy manager: %v", err)
	}
	h.manager = pm
	var clipboardHelper execops.ClipboardHelper = h.clipboard
	if ho.clipboard != nil {
		clipboardHelper = ho.clipboard
	}
	ag, err := agent.New(agent.Options{
		Config: cfg, HostKey: hostKey, Manager: pm, Audit: h.audit, Clipboard: clipboardHelper, Rotator: h.rotator, Now: h.now,
	})
	if err != nil {
		t.Fatalf("agent: %v", err)
	}
	h.ag = ag
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	h.ln = ln
	go func() { _ = ag.Serve(ln) }()
	t.Cleanup(func() { _ = ag.Close() })
	return h
}

func (h *harness) now() time.Time {
	h.wallMu.Lock()
	defer h.wallMu.Unlock()
	return h.wallT
}

func (h *harness) advanceWall(d time.Duration) {
	h.wallMu.Lock()
	h.wallT = h.wallT.Add(d)
	h.wallMu.Unlock()
}

func (h *harness) setFail(status int) {
	h.grantsMu.Lock()
	h.failCode = status
	h.grantsMu.Unlock()
}

func (h *harness) updateGrant(id string, fn func(g *grant)) {
	h.grantsMu.Lock()
	for i := range h.grants {
		if h.grants[i].ID == id {
			fn(&h.grants[i])
		}
	}
	h.revision++
	h.grantsMu.Unlock()
}

func (h *harness) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/internal/v1/host-policy" {
		http.NotFound(w, r)
		return
	}
	nonce := r.URL.Query().Get("nonce")
	if !noncePattern.MatchString(nonce) {
		http.Error(w, "bad nonce", http.StatusBadRequest)
		return
	}
	h.fetches.Add(1)
	h.grantsMu.Lock()
	fail := h.failCode
	hold := h.hold
	grants := append([]grant(nil), h.grants...)
	rev := h.revision
	h.grantsMu.Unlock()
	if fail != 0 {
		w.WriteHeader(fail)
		return
	}
	issued := h.now().UTC().Truncate(time.Second)
	peers := []any{}
	grantsOut := []any{}
	seen := map[string]bool{}
	for _, g := range grants {
		if !seen[g.ID] {
			seen[g.ID] = true
			peers = append(peers, map[string]any{"addresses": []string{"100.64.0.10"}, "id": g.ID, "name": g.Name})
		}
		grantsOut = append(grantsOut, map[string]any{
			"clipboard": g.Clipboard, "files": g.Files, "name": g.Name, "public_key": g.Pub,
			"remote": g.Remote, "source_id": g.ID,
		})
	}
	payload := map[string]any{
		"v": 1, "target_id": "dev_work_pc", "target": "work-pc", "nonce": nonce,
		"issued_at": issued.Format(time.RFC3339), "expires_at": issued.Add(h.policyTTL).Format(time.RFC3339),
		"policy_revision": rev, "peers": peers, "grants": grantsOut,
		"host_policy_keys":     []any{h.hpKey.obj},
		"password_ticket_keys": []any{h.ptKey.obj},
	}
	canon, err := canonjson.MarshalCanonical(payload)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	sig := ed25519.Sign(h.hpKey.priv, append([]byte(policy.HostPolicyPrefix), canon...))
	env, _ := json.Marshal(map[string]any{
		"payload":    json.RawMessage(canon),
		"signatures": []map[string]any{{"kid": h.hpKey.kid, "signature": base64.RawURLEncoding.EncodeToString(sig)}},
	})
	if hold != nil {
		select {
		case <-hold:
		case <-r.Context().Done():
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(env)
}

func (h *harness) fetch() {
	h.t.Helper()
	if err := h.manager.FetchOnce(context.Background()); err != nil {
		h.t.Fatalf("FetchOnce: %v", err)
	}
}

func (h *harness) tryFetch() error {
	return h.manager.FetchOnce(context.Background())
}

func (h *harness) clientConfig(dev device) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: "ownmesh", Auth: []ssh.AuthMethod{ssh.PublicKeys(dev.signer)},
		HostKeyCallback: ssh.FixedHostKey(h.hostKey.PublicKey()), Timeout: 5 * time.Second,
	}
}

func (h *harness) dial(dev device) *ssh.Client {
	h.t.Helper()
	client, err := h.dialDev(dev)
	if err != nil {
		h.t.Fatalf("dial %s: %v", dev.ID, err)
	}
	h.t.Cleanup(func() { _ = client.Close() })
	return client
}

func (h *harness) dialDev(dev device) (*ssh.Client, error) {
	return h.dialConfig(h.clientConfig(dev))
}

func (h *harness) dialConfig(cfg *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", h.ln.Addr().String(), 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	c, chans, reqs, err := ssh.NewClientConn(conn, h.ln.Addr().String(), cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// openSubsystem opens a session channel and requests an allowlisted subsystem.
func openSubsystem(client *ssh.Client, name string) (ssh.Channel, error) {
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(&struct{ Name string }{name}))
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	if !ok {
		_ = ch.Close()
		return nil, fmt.Errorf("subsystem %q rejected", name)
	}
	return ch, nil
}

// execCall sends one fixed exec command with a JSON request and parses the
// canonical JSON response.
func execCall(client *ssh.Client, cmd string, req any) (map[string]any, error) {
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	ok, err := ch.SendRequest("exec", true, ssh.Marshal(&struct{ Command string }{cmd}))
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	if !ok {
		_ = ch.Close()
		return nil, fmt.Errorf("exec %q rejected", cmd)
	}
	var payload []byte
	if raw, isRaw := req.([]byte); isRaw {
		payload = raw
	} else {
		payload, err = canonjson.MarshalCanonical(req)
		if err != nil {
			_ = ch.Close()
			return nil, err
		}
	}
	if _, err := ch.Write(payload); err != nil {
		_ = ch.Close()
		return nil, err
	}
	_ = ch.CloseWrite()
	type res struct {
		data []byte
		err  error
	}
	done := make(chan res, 1)
	go func() {
		data, rerr := io.ReadAll(io.LimitReader(ch, 1<<20))
		done <- res{data, rerr}
	}()
	var out []byte
	select {
	case r := <-done:
		if r.err != nil {
			_ = ch.Close()
			return nil, r.err
		}
		out = r.data
	case <-time.After(8 * time.Second):
		_ = ch.Close()
		return nil, errors.New("exec response timeout")
	}
	_ = ch.Close()
	out = bytes.TrimSpace(out)
	var resp map[string]any
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("decode exec response %q: %w", out, err)
	}
	return resp, nil
}

func execPayload(t *testing.T, client *ssh.Client, cmd string, req any) []byte {
	t.Helper()
	resp, err := execCall(client, cmd, req)
	if err != nil {
		t.Fatalf("exec %s: %v", cmd, err)
	}
	out, _ := json.Marshal(resp)
	return out
}

func respOK(resp map[string]any) bool {
	ok, _ := resp["ok"].(bool)
	return ok
}

func respCode(resp map[string]any) string {
	if e, ok := resp["error"].(map[string]any); ok {
		code, _ := e["code"].(string)
		return code
	}
	return ""
}

func respResult(resp map[string]any) map[string]any {
	r, _ := resp["result"].(map[string]any)
	return r
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// waitAudit waits briefly for asynchronous audit events (e.g. events emitted
// by connection goroutines after the client observed a failure).
func waitAudit(t *testing.T, al *audit.Logger, event, code string) bool {
	t.Helper()
	for i := 0; i < 200; i++ {
		if al.HasMatch(event, code) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// ---- transfer RPC test client ----

type transferClient struct {
	t    *testing.T
	ch   ssh.Channel
	id   int64
	code string
}

func openTransfer(t *testing.T, client *ssh.Client) (*transferClient, error) {
	ch, err := openSubsystem(client, "ownmesh-transfer")
	if err != nil {
		return nil, err
	}
	return &transferClient{t: t, ch: ch, id: 1}, nil
}

func (c *transferClient) close() { _ = c.ch.Close() }

func (c *transferClient) readResp() map[string]any {
	c.t.Helper()
	for {
		typ, payload, pe, eof := transferReadFrame(c.ch)
		if eof || pe != nil {
			c.t.Fatalf("transfer read: eof=%v pe=%v", eof, pe)
		}
		if typ != 2 {
			c.t.Fatalf("transfer expected response frame, got %d", typ)
		}
		var resp map[string]any
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.UseNumber()
		if err := dec.Decode(&resp); err != nil {
			c.t.Fatalf("decode transfer response: %v (%s)", err, payload)
		}
		c.id++
		return resp
	}
}

func (c *transferClient) call(op string, params any) map[string]any {
	c.t.Helper()
	payload, err := canonjson.MarshalCanonical(map[string]any{"id": c.id, "op": op, "params": params})
	if err != nil {
		c.t.Fatalf("marshal transfer request: %v", err)
	}
	if err := transferWriteFrame(c.ch, 1, payload); err != nil {
		c.t.Fatalf("write request frame: %v", err)
	}
	return c.readResp()
}

func (c *transferClient) write(transferID string, offset int64, data []byte) map[string]any {
	c.t.Helper()
	payload, err := canonjson.MarshalCanonical(map[string]any{
		"id": c.id, "op": "write",
		"params": map[string]any{"transfer_id": transferID, "offset": offset, "length": len(data)},
	})
	if err != nil {
		c.t.Fatalf("marshal write: %v", err)
	}
	if err := transferWriteFrame(c.ch, 1, payload); err != nil {
		c.t.Fatalf("write request frame: %v", err)
	}
	if err := transferWriteFrame(c.ch, 3, data); err != nil {
		c.t.Fatalf("write data frame: %v", err)
	}
	return c.readResp()
}

func transferErrCode(resp map[string]any) string {
	if ok, _ := resp["ok"].(bool); ok {
		return ""
	}
	if e, ok := resp["error"].(map[string]any); ok {
		code, _ := e["code"].(string)
		return code
	}
	return ""
}

var _ = strings.TrimSpace
