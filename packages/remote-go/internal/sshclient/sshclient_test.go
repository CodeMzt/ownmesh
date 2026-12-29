// SPDX-License-Identifier: GPL-3.0-or-later

package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/remote-go/internal/keystore"
)

// fakeSSHKey is a keystore.SSHKey backed by an in-memory stdlib ECDSA key for
// loopback tests. mode selects DER/P1363 output or invalid signature cases.
type fakeSSHKey struct {
	priv        *ecdsa.PrivateKey
	alg         string
	mode        string
	pubOverride []byte
	pubErr      error
	signErr     error
	mu          sync.Mutex
	calls       int
}

func newFakeSSHKey(t *testing.T) *fakeSSHKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSSHKey{priv: priv}
}

func (k *fakeSSHKey) Algorithm() string {
	if k.alg == "" {
		return keystore.AlgECDSAP256
	}
	return k.alg
}

func (k *fakeSSHKey) PublicKeySEC1(ctx context.Context) ([]byte, error) {
	if k.pubErr != nil {
		return nil, k.pubErr
	}
	if k.pubOverride != nil {
		return append([]byte(nil), k.pubOverride...), nil
	}
	out := make([]byte, 65)
	out[0] = 0x04
	k.priv.X.FillBytes(out[1:33])
	k.priv.Y.FillBytes(out[33:65])
	return out, nil
}

func (k *fakeSSHKey) SignSHA256(ctx context.Context, digest [32]byte) ([]byte, error) {
	k.mu.Lock()
	k.calls++
	k.mu.Unlock()
	if k.signErr != nil {
		return nil, k.signErr
	}
	switch k.mode {
	case "p1363":
		r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	case "zero":
		return make([]byte, 64), nil
	case "garbage":
		return []byte{1, 2, 3}, nil
	case "highs":
		r, _, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		// s == N is out of range and must be rejected.
		bad := new(big.Int).Set(elliptic.P256().Params().N)
		bad.FillBytes(out[32:])
		return out, nil
	default: // DER
		return ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	}
}

// --- loopback SSH server fixture (never touches real hosts) ---

type testSSHServer struct {
	t          *testing.T
	ln         net.Listener
	hostSigner ssh.Signer
	authorized []ssh.PublicKey

	mu              sync.Mutex
	authMethods     []string
	pubKeyOffered   []string
	acceptedSubsys  []string
	acceptedExecs   []string
	rejectedReq     []string
	rejectedChan    []string
	acceptedSession int
	subsysHandler   func(ch ssh.Channel, name string) bool
}

var allowedTestSubsys = map[string]bool{"sftp": true, "ownmesh-rfb": true, "ownmesh-transfer": true}
var allowedTestExecs = map[string]bool{"ownmesh-fileop-v1": true, "ownmesh-clipboard-v1": true, "ownmesh-rotate-v1": true}

func startTestSSHServer(t *testing.T, hostKey any, authorized []ssh.PublicKey) *testSSHServer {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &testSSHServer{t: t, ln: ln, hostSigner: signer, authorized: authorized}
	go s.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testSSHServer) addr() string { return s.ln.Addr().String() }

func (s *testSSHServer) setSubsystemHandler(fn func(ch ssh.Channel, name string) bool) {
	s.mu.Lock()
	s.subsysHandler = fn
	s.mu.Unlock()
}

func (s *testSSHServer) fingerprint() string {
	return ssh.FingerprintSHA256(s.hostSigner.PublicKey())
}

func (s *testSSHServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *testSSHServer) handleConn(conn net.Conn) {
	defer conn.Close()
	cfg := &ssh.ServerConfig{
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, _ error) {
			s.mu.Lock()
			s.authMethods = append(s.authMethods, method)
			s.mu.Unlock()
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			s.pubKeyOffered = append(s.pubKeyOffered, key.Type())
			s.mu.Unlock()
			for _, a := range s.authorized {
				if bytes.Equal(a.Marshal(), key.Marshal()) {
					return &ssh.Permissions{}, nil
				}
			}
			return nil, errors.New("public key not authorized")
		},
	}
	cfg.AddHostKey(s.hostSigner)
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)
	for newChannel := range chans {
		s.mu.Lock()
		s.recordChannelType(newChannel.ChannelType())
		s.mu.Unlock()
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.Prohibited, "channel type not allowed")
			continue
		}
		ch, requests, aerr := newChannel.Accept()
		if aerr != nil {
			continue
		}
		s.mu.Lock()
		s.acceptedSession++
		s.mu.Unlock()
		go s.handleSession(ch, requests)
	}
}

func (s *testSSHServer) recordChannelType(typ string) {
	if typ != "session" {
		s.rejectedChan = append(s.rejectedChan, typ)
	}
}

func (s *testSSHServer) handleSession(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	for req := range requests {
		switch req.Type {
		case "subsystem":
			var payload struct{ Name string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || !allowedTestSubsys[payload.Name] {
				s.mu.Lock()
				s.rejectedReq = append(s.rejectedReq, "subsystem:"+payload.Name)
				s.mu.Unlock()
				_ = req.Reply(false, nil)
				continue
			}
			s.mu.Lock()
			s.acceptedSubsys = append(s.acceptedSubsys, payload.Name)
			handler := s.subsysHandler
			s.mu.Unlock()
			_ = req.Reply(true, nil)
			if handler != nil && handler(ch, payload.Name) {
				continue
			}
			go echoSession(ch, "sub:"+payload.Name)
		case "exec":
			var payload struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || !allowedTestExecs[payload.Command] {
				s.mu.Lock()
				s.rejectedReq = append(s.rejectedReq, "exec:"+payload.Command)
				s.mu.Unlock()
				_ = req.Reply(false, nil)
				continue
			}
			s.mu.Lock()
			s.acceptedExecs = append(s.acceptedExecs, payload.Command)
			s.mu.Unlock()
			_ = req.Reply(true, nil)
			go echoSession(ch, "exec:"+payload.Command)
		default:
			s.mu.Lock()
			s.rejectedReq = append(s.rejectedReq, req.Type)
			s.mu.Unlock()
			_ = req.Reply(false, nil)
		}
	}
}

func echoSession(ch ssh.Channel, label string) {
	defer ch.Close()
	buf := make([]byte, 512)
	n, err := ch.Read(buf)
	if err == nil && n > 0 {
		_, _ = ch.Write(append([]byte(label+":"), buf[:n]...))
	}
	_ = ch.CloseWrite()
}

func roundTrip(t *testing.T, sess *Session, msg string) string {
	t.Helper()
	if _, err := sess.Write([]byte(msg)); err != nil {
		t.Fatalf("session write: %v", err)
	}
	buf := make([]byte, 256)
	n, err := sess.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("session read: %v", err)
	}
	return string(buf[:n])
}

func newTestSigner(t *testing.T, key *fakeSSHKey) *KeySigner {
	t.Helper()
	s, err := NewKeySigner(context.Background(), key)
	if err != nil {
		t.Fatalf("NewKeySigner: %v", err)
	}
	return s
}

func testDial(t *testing.T, srv *testSSHServer, signer *KeySigner, algorithms []string) (*Client, error) {
	t.Helper()
	if algorithms == nil {
		algorithms = []string{ssh.KeyAlgoECDSA256}
	}
	cfg := DialConfig{
		Host: "127.0.0.1", User: "dev_phone_a", Timeout: 3 * time.Second,
		HostKeyFingerprint: srv.fingerprint(), HostKeyAlgorithms: algorithms, Signer: signer,
	}
	return dialTo(context.Background(), &cfg, algorithms, srv.addr())
}

func TestSlowTCPConnectKeepsFirstSocket(t *testing.T) {
	// Model a three-second VPN connect without sleeping. A shorter per-attempt
	// deadline would abandon the first socket before it can complete.
	start := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), start.Add(7*time.Second))
	defer cancel()
	first, peer := net.Pipe()
	defer first.Close()
	defer peer.Close()
	attempts := 0
	conn, err := dialTCP(ctx, "127.0.0.1:22380", 8*time.Second,
		func(attempt context.Context, _, _ string) (net.Conn, error) {
			attempts++
			deadline, ok := attempt.Deadline()
			if !ok || deadline.Before(start.Add(3*time.Second)) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}
			}
			return first, nil
		})
	if err != nil || conn != first || attempts != 1 {
		t.Fatalf("slow connect: error=%v, attempts=%d, want one successful dial", err, attempts)
	}
}

func TestTCPRetrySharesDeadline(t *testing.T) {
	timeout := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ETIMEDOUT}
	for _, tc := range []struct {
		name     string
		budget   time.Duration
		failure  error
		cancel   bool
		attempts int
	}{
		{"one retry on early OS timeout", 7 * time.Second, timeout, false, 2},
		{"no retry on context deadline", 7 * time.Second, &net.OpError{Op: "dial", Err: context.DeadlineExceeded}, false, 1},
		{"short deadline stays intact", time.Second, timeout, false, 1},
		{"no retry after cancellation", 7 * time.Second, timeout, true, 1},
		{"no retry on refusal", 7 * time.Second, &net.OpError{Op: "dial", Err: errors.New("refused")}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), tc.budget)
			defer cancel()
			end, _ := ctx.Deadline()
			attempts := 0
			_, err := dialTCP(ctx, "127.0.0.1:22380", 8*time.Second,
				func(attempt context.Context, network, addr string) (net.Conn, error) {
					attempts++
					if network != "tcp" || addr != "127.0.0.1:22380" {
						t.Fatalf("dial changed endpoint: %s %s", network, addr)
					}
					deadline, ok := attempt.Deadline()
					if !ok || !deadline.Equal(end) {
						t.Fatal("dial did not preserve the caller's deadline")
					}
					if tc.cancel {
						cancel()
					}
					return nil, tc.failure
				})
			if err != tc.failure || attempts != tc.attempts {
				t.Fatalf("got err=%v, attempts=%d; want %v, %d", err, attempts, tc.failure, tc.attempts)
			}
		})
	}
}

// A local VPN can accept TCP while the route to the peer is still warming up.
// Exercise the real client and a real second handshake, without a second login.
func TestUnansweredVPNConnectionReplacedWithinCallerDeadline(t *testing.T) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer := newTestSigner(t, newFakeSSHKey(t))
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{signer.PublicKey()})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		first, err := ln.Accept()
		if err != nil {
			return
		}
		defer first.Close()
		second, err := ln.Accept()
		if err == nil {
			srv.handleConn(second)
		}
	}()
	cfg := DialConfig{Host: "127.0.0.1", User: "dev_phone_a", Signer: signer,
		Timeout: 300 * time.Millisecond, HostKeyFingerprint: srv.fingerprint()}
	// rfb.prepare allows exactly two idle intervals, including TCP setup.
	ctx, cancel := context.WithTimeout(context.Background(), 2*cfg.Timeout)
	defer cancel()
	client, err := DialLoopbackTest(ctx, cfg, ln.Addr().String())
	if err != nil {
		t.Fatalf("no response from first socket: %v", err)
	}
	defer client.Close()
	if err := client.KeepAlive(); err != nil {
		t.Fatal(err)
	}
}

type pacedHandshake struct{ net.Conn }

func (c pacedHandshake) Write(p []byte) (int, error) {
	// Every reply arrives well inside the idle budget, but the full
	// exchange takes longer than a single round trip.
	time.Sleep(120 * time.Millisecond)
	return c.Conn.Write(p)
}

func TestSSHProgressUsesCallerBudget(t *testing.T) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer := newTestSigner(t, newFakeSSHKey(t))
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{signer.PublicKey()})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			srv.handleConn(pacedHandshake{c})
		}
	}()
	cfg := DialConfig{Host: "127.0.0.1", User: "dev_phone_a", Signer: signer,
		Timeout: 450 * time.Millisecond, HostKeyFingerprint: srv.fingerprint()}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client, err := DialLoopbackTest(ctx, cfg, ln.Addr().String())
	if err != nil {
		t.Fatalf("SSH was answering: %v", err)
	}
	defer client.Close()
	time.Sleep(cfg.Timeout)
	if err := client.KeepAlive(); err != nil {
		t.Fatalf("handshake deadline leaked to active session: %v", err)
	}
}

func TestCancelDuringSSHHandshake(t *testing.T) {
	// Accept TCP and read the version, but never reply. Cancellation must
	// release the caller immediately, without waiting for the SSH deadline.
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	signer := newTestSigner(t, newFakeSSHKey(t))
	cfg := DialConfig{Host: "127.0.0.1", User: "dev_phone_a", Signer: signer, HostKeyFingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := DialLoopbackTest(ctx, cfg, ln.Addr().String())
		done <- err
	}()
	_ = ln.SetDeadline(time.Now().Add(2 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if CodeOf(err) != CodeSSHHandshakeFailed {
			t.Fatalf("unexpected handshake result: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt the SSH handshake")
	}
}

func TestPublicKeyAndSignatureConversion(t *testing.T) {
	key := newFakeSSHKey(t)
	sec1, _ := key.PublicKeySEC1(context.Background())
	pub, err := PublicKeyFromSEC1(sec1)
	if err != nil || pub.Type() != "ecdsa-sha2-nistp256" {
		t.Fatalf("PublicKeyFromSEC1: %v %v", pub, err)
	}
	// Invalid SEC1 points.
	if _, err := PublicKeyFromSEC1(sec1[:64]); err == nil {
		t.Fatal("short SEC1 point accepted")
	}
	badPrefix := append([]byte(nil), sec1...)
	badPrefix[0] = 0x02
	if _, err := PublicKeyFromSEC1(badPrefix); err == nil {
		t.Fatal("compressed prefix accepted")
	}
	offCurve := append([]byte(nil), sec1...)
	offCurve[64] ^= 0x01
	if _, err := PublicKeyFromSEC1(offCurve); err == nil {
		t.Fatal("off-curve point accepted")
	}
	// Signature parsing: DER, P1363 and invalid forms.
	msg := sha256.Sum256([]byte("sign me"))
	der, _ := ecdsa.SignASN1(rand.Reader, key.priv, msg[:])
	r, s, perr := parseECDSASignature(der)
	if perr != nil || r.Sign() <= 0 || s.Sign() <= 0 {
		t.Fatalf("DER parse: %v", perr)
	}
	p1363 := make([]byte, 64)
	r.FillBytes(p1363[:32])
	s.FillBytes(p1363[32:])
	r2, s2, perr := parseECDSASignature(p1363)
	if perr != nil || r2.Cmp(r) != 0 || s2.Cmp(s) != 0 {
		t.Fatalf("P1363 parse mismatch: %v", perr)
	}
	for _, bad := range [][]byte{
		make([]byte, 64),
		append(append([]byte(nil), p1363[:32]...), make([]byte, 32)...),
		[]byte{1, 2, 3},
		append(append([]byte(nil), der...), 0),
	} {
		if _, _, err := parseECDSASignature(bad); CodeOf(err) != CodeInvalidSignature {
			t.Errorf("invalid signature accepted: %x (%v)", bad, err)
		}
	}
	trunc := struct{ R, S *big.Int }{new(big.Int), new(big.Int).Set(elliptic.P256().Params().N)}
	badDER, _ := asn1.Marshal(trunc)
	if _, _, err := parseECDSASignature(badDER); CodeOf(err) != CodeInvalidSignature {
		t.Errorf("s == N accepted: %v", err)
	}

	// NewKeySigner validation.
	if _, err := NewKeySigner(context.Background(), nil); CodeOf(err) != CodeInvalidConfig {
		t.Fatalf("nil key: %v", err)
	}
	wrongAlg := newFakeSSHKey(t)
	wrongAlg.alg = "ssh-ed25519"
	if _, err := NewKeySigner(context.Background(), wrongAlg); CodeOf(err) != CodeUnsupportedKeyAlgorithm {
		t.Fatalf("wrong algorithm: %v", err)
	}
	badPub := newFakeSSHKey(t)
	badPub.pubOverride = []byte{1, 2, 3}
	if _, err := NewKeySigner(context.Background(), badPub); CodeOf(err) != CodeInvalidPublicKey {
		t.Fatalf("bad public key: %v", err)
	}
	// Signing failures are mapped to stable codes without leaking details.
	for _, tc := range []struct {
		key  *fakeSSHKey
		code string
	}{
		{&fakeSSHKey{priv: key.priv, signErr: errors.New("vault secret detail")}, CodeSignFailed},
		{&fakeSSHKey{priv: key.priv, mode: "zero"}, CodeInvalidSignature},
		{&fakeSSHKey{priv: key.priv, mode: "garbage"}, CodeInvalidSignature},
		{&fakeSSHKey{priv: key.priv, mode: "highs"}, CodeInvalidSignature},
	} {
		ks, err := NewKeySigner(context.Background(), tc.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.Sign(nil, []byte("data")); CodeOf(err) != tc.code {
			t.Errorf("sign err = %v, want %s", err, tc.code)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("sign error leaked keystore detail: %v", err)
		}
	}
}

func TestLoopbackDialAllAllowlistedChannels(t *testing.T) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	deviceKey := newFakeSSHKey(t)
	deviceSigner := newTestSigner(t, deviceKey)
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{deviceSigner.PublicKey()})
	client, err := testDial(t, srv, deviceSigner, nil)
	if err != nil {
		t.Fatalf("dial loopback server: %v", err)
	}
	defer client.Close()
	if client.User() != "dev_phone_a" {
		t.Fatalf("user = %q", client.User())
	}
	// Only publickey auth is ever used; no password/keyboard-interactive.
	srv.mu.Lock()
	methods := append([]string(nil), srv.authMethods...)
	offered := append([]string(nil), srv.pubKeyOffered...)
	srv.mu.Unlock()
	sawPublicKey := false
	for _, m := range methods {
		if m == "publickey" {
			sawPublicKey = true
		}
		if m == "password" || m == "keyboard-interactive" {
			t.Fatalf("client offered forbidden auth method %q (all: %v)", m, methods)
		}
	}
	if !sawPublicKey || len(offered) == 0 || offered[0] != "ecdsa-sha2-nistp256" {
		t.Fatalf("publickey auth not used: methods=%v offered=%v", methods, offered)
	}
	if deviceKey.calls == 0 {
		t.Fatal("keystore signing callback was not invoked")
	}
	// Every allowlisted subsystem works.
	for _, name := range []string{SubsystemSFTP, SubsystemRFB, SubsystemTransfer} {
		sess, err := client.OpenSubsystem(name)
		if err != nil {
			t.Fatalf("OpenSubsystem(%s): %v", name, err)
		}
		if got := roundTrip(t, sess, "ping"); got != "sub:"+name+":ping" {
			t.Fatalf("subsystem %s echo = %q", name, got)
		}
		_ = sess.Close()
		if sess.Kind() != "subsystem" || sess.Name() != name {
			t.Fatalf("session metadata = %s/%s", sess.Kind(), sess.Name())
		}
	}
	// Every fixed exec works.
	for _, name := range []string{ExecFileOp, ExecClipboard, ExecPasswordRotation} {
		sess, err := client.ExecFixed(name)
		if err != nil {
			t.Fatalf("ExecFixed(%s): %v", name, err)
		}
		if got := roundTrip(t, sess, "ping"); got != "exec:"+name+":ping" {
			t.Fatalf("exec %s echo = %q", name, got)
		}
		_ = sess.Close()
	}
	// Client-side allowlist rejects anything else before opening a channel.
	for _, bad := range []string{"shell", "bash", "", SubsystemTransfer + " ", SubsystemTransfer + "\n", "ownmesh-rfb2", "exec"} {
		if _, err := client.OpenSubsystem(bad); CodeOf(err) != CodeSubsystemNotAllowed {
			t.Errorf("OpenSubsystem(%q) = %v, want subsystem_not_allowed", bad, err)
		}
	}
	for _, bad := range []string{"sh", "sh -c id", "shell", "file-op ", "", "file_op", "password-rotation; id"} {
		if _, err := client.ExecFixed(bad); CodeOf(err) != CodeExecNotAllowed {
			t.Errorf("ExecFixed(%q) = %v, want exec_not_allowed", bad, err)
		}
	}
	srv.mu.Lock()
	acceptedSub := append([]string(nil), srv.acceptedSubsys...)
	acceptedEx := append([]string(nil), srv.acceptedExecs...)
	rejected := append([]string(nil), srv.rejectedReq...)
	rejectedChan := append([]string(nil), srv.rejectedChan...)
	srv.mu.Unlock()
	if len(acceptedSub) != 3 || len(acceptedEx) != 3 || len(rejected) != 0 || len(rejectedChan) != 0 {
		t.Fatalf("unexpected server request log: subsys=%v execs=%v rejected=%v channels=%v", acceptedSub, acceptedEx, rejected, rejectedChan)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := client.OpenSubsystem(SubsystemTransfer); CodeOf(err) != CodeClientClosed {
		t.Fatalf("open after close: %v", err)
	}
}

func TestLoopbackP1363AndEd25519HostKey(t *testing.T) {
	// P1363 signature callback works end to end against x/crypto/ssh server.
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key := newFakeSSHKey(t)
	key.mode = "p1363"
	signer := newTestSigner(t, key)
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{signer.PublicKey()})
	client, err := testDial(t, srv, signer, nil)
	if err != nil {
		t.Fatalf("P1363 signer dial: %v", err)
	}
	sess, err := client.OpenSubsystem(SubsystemRFB)
	if err != nil {
		t.Fatal(err)
	}
	if got := roundTrip(t, sess, "x"); got != "sub:ownmesh-rfb:x" {
		t.Fatalf("echo = %q", got)
	}
	_ = sess.Close()
	_ = client.Close()
	if key.calls == 0 {
		t.Fatal("P1363 signing callback not used")
	}

	// Ed25519 host key is only accepted when explicitly configured in the
	// pinned algorithm allowlist.
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	key2 := newFakeSSHKey(t)
	signer2 := newTestSigner(t, key2)
	srv2 := startTestSSHServer(t, edPriv, []ssh.PublicKey{signer2.PublicKey()})
	if _, err := testDial(t, srv2, signer2, []string{ssh.KeyAlgoECDSA256}); err == nil {
		t.Fatal("ed25519 host key accepted while only ecdsa was allowed")
	}
	client2, err := testDial(t, srv2, signer2, []string{ssh.KeyAlgoECDSA256, ssh.KeyAlgoED25519})
	if err != nil {
		t.Fatalf("ed25519 host key with explicit allowlist: %v", err)
	}
	_ = client2.Close()
}

func TestPinnedHostKeyFingerprintFormatsAndValidation(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signerKey := newTestSigner(t, newFakeSSHKey(t))
	srv := startTestSSHServer(t, edPriv, []ssh.PublicKey{signerKey.PublicKey()})

	sum := sha256.Sum256(srv.hostSigner.PublicKey().Marshal())
	paddedFP := "SHA256:" + base64.StdEncoding.EncodeToString(sum[:])      // FingerprintPolicy()
	unpaddedFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]) // FingerprintOpenSSH()
	if !strings.HasSuffix(paddedFP, "=") || strings.HasSuffix(unpaddedFP, "=") {
		t.Fatalf("unexpected fingerprint padding: padded=%q unpadded=%q", paddedFP, unpaddedFP)
	}

	// Both padded policy and unpadded OpenSSH fingerprints pass strict parsing and SSH handshake.
	for _, tc := range []struct {
		name string
		fp   string
	}{
		{"padded policy fingerprint", paddedFP},
		{"unpadded openssh fingerprint", unpaddedFP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digest, ok := parseSHA256Fingerprint(tc.fp)
			if !ok || digest != sum {
				t.Fatalf("parseSHA256Fingerprint(%q) = (%x, %v), want %x", tc.fp, digest, ok, sum)
			}
			algs := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256}
			cfg := DialConfig{
				Host: "127.0.0.1", User: "dev_phone_a", Timeout: 3 * time.Second,
				HostKeyFingerprint: tc.fp, HostKeyAlgorithms: algs, Signer: signerKey,
			}
			client, err := dialTo(context.Background(), &cfg, algs, srv.addr())
			if err != nil {
				t.Fatalf("dialTo with %s failed: %v", tc.name, err)
			}
			_ = client.Close()
		})
	}

	// Wrong 32-byte digest passes syntax validation but fails pinning with CodeHostKeyMismatch.
	wrongSum := sum
	wrongSum[0] ^= 0xff
	wrongPadded := "SHA256:" + base64.StdEncoding.EncodeToString(wrongSum[:])
	wrongUnpadded := "SHA256:" + base64.RawStdEncoding.EncodeToString(wrongSum[:])
	for _, tc := range []struct {
		name string
		fp   string
	}{
		{"wrong digest padded", wrongPadded},
		{"wrong digest unpadded", wrongUnpadded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			algs := []string{ssh.KeyAlgoED25519}
			cfg := DialConfig{
				Host: "127.0.0.1", User: "dev_phone_a", Timeout: 3 * time.Second,
				HostKeyFingerprint: tc.fp, HostKeyAlgorithms: algs, Signer: signerKey,
			}
			if _, err := dialTo(context.Background(), &cfg, algs, srv.addr()); CodeOf(err) != CodeHostKeyMismatch {
				t.Fatalf("err = %v, want %s", err, CodeHostKeyMismatch)
			}
		})
	}

	// Malformed fingerprints are rejected by both parseSHA256Fingerprint and DialConfig validation.
	short31 := make([]byte, 31)
	long33 := make([]byte, 33)
	// Flip a non-zero padding bit on the last base64 character before "=".
	nonCanonical := []byte(paddedFP)
	nonCanonical[len(nonCanonical)-2] = 'B' // forces low pad bit non-zero if original was 'A'
	if string(nonCanonical) == paddedFP {
		nonCanonical[len(nonCanonical)-2] = 'C'
	}
	malformed := []struct {
		name string
		fp   string
	}{
		{"empty", ""},
		{"wrong prefix MD5", "MD5:" + base64.StdEncoding.EncodeToString(sum[:])},
		{"lowercase prefix", "sha256:" + base64.StdEncoding.EncodeToString(sum[:])},
		{"missing prefix", base64.StdEncoding.EncodeToString(sum[:])},
		{"trailing newline", paddedFP + "\n"},
		{"trailing crlf", paddedFP + "\r\n"},
		{"trailing space", paddedFP + " "},
		{"leading space", " " + paddedFP},
		{"embedded space", "SHA256: " + base64.StdEncoding.EncodeToString(sum[:])},
		{"embedded newline", paddedFP[:20] + "\n" + paddedFP[20:]},
		{"invalid base64 char", "SHA256:" + strings.Repeat("!", 43) + "="},
		{"url-safe base64 char", "SHA256:" + strings.Repeat("-", 43) + "="},
		{"double padding mixed", "SHA256:" + strings.Repeat("A", 42) + "=="},
		{"padding at length 43", "SHA256:" + strings.Repeat("A", 42) + "="},
		{"no padding at length 44", "SHA256:" + strings.Repeat("A", 44)},
		{"padding in middle", "SHA256:" + strings.Repeat("A", 20) + "=" + strings.Repeat("A", 23)},
		{"31-byte digest padded", "SHA256:" + base64.StdEncoding.EncodeToString(short31)},
		{"31-byte digest unpadded", "SHA256:" + base64.RawStdEncoding.EncodeToString(short31)},
		{"33-byte digest padded", "SHA256:" + base64.StdEncoding.EncodeToString(long33)},
		{"33-byte digest unpadded", "SHA256:" + base64.RawStdEncoding.EncodeToString(long33)},
		{"non-canonical trailing bits", string(nonCanonical)},
	}
	for _, tc := range malformed {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			if _, ok := parseSHA256Fingerprint(tc.fp); ok {
				t.Fatalf("parseSHA256Fingerprint(%q) accepted invalid input", tc.fp)
			}
			cfg := DialConfig{
				Host: "100.64.0.10", User: "dev_phone_a",
				HostKeyFingerprint: tc.fp, Signer: signerKey,
			}
			if _, err := Dial(context.Background(), cfg); CodeOf(err) != CodeInvalidConfig {
				t.Fatalf("Dial(%q) err = %v, want %s", tc.fp, err, CodeInvalidConfig)
			}
			var recorded error
			cb := pinnedHostKeyCallback(tc.fp, []string{ssh.KeyAlgoED25519}, &recorded)
			if err := cb("127.0.0.1:22380", nil, srv.hostSigner.PublicKey()); CodeOf(err) != CodeHostKeyMismatch {
				t.Fatalf("callback(%q) err = %v, want %s", tc.fp, err, CodeHostKeyMismatch)
			}
		})
	}
}

func TestLoopbackWrongHostKeyAndWrongDeviceKey(t *testing.T) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	deviceKey := newFakeSSHKey(t)
	deviceSigner := newTestSigner(t, deviceKey)
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{deviceSigner.PublicKey()})

	// Wrong pinned host key: hard failure before user auth, no "trust anyway".
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherKey)
	wrongFP := ssh.FingerprintSHA256(otherSigner.PublicKey())
	algs := []string{ssh.KeyAlgoECDSA256}
	cfg := DialConfig{Host: "127.0.0.1", User: "dev_phone_a", Timeout: 3 * time.Second, HostKeyFingerprint: wrongFP, HostKeyAlgorithms: algs, Signer: deviceSigner}
	if _, err := dialTo(context.Background(), &cfg, algs, srv.addr()); CodeOf(err) != CodeHostKeyMismatch {
		t.Fatalf("wrong host key error = %v, want host_key_mismatch", err)
	}
	time.Sleep(20 * time.Millisecond)
	srv.mu.Lock()
	methodsAfterWrongHost := append([]string(nil), srv.authMethods...)
	offeredAfterWrongHost := len(srv.pubKeyOffered)
	srv.mu.Unlock()
	if len(methodsAfterWrongHost) != 0 || offeredAfterWrongHost != 0 {
		t.Fatalf("authentication proceeded despite host key mismatch: methods=%v offered=%d", methodsAfterWrongHost, offeredAfterWrongHost)
	}

	// Unauthorized device key: publickey rejected, no fallback to password.
	badDevice := newFakeSSHKey(t)
	badSigner := newTestSigner(t, badDevice)
	if _, err := testDial(t, srv, badSigner, algs); CodeOf(err) != CodeSSHAuthFailed {
		t.Fatalf("unauthorized key error = %v, want ssh_auth_failed", err)
	}
	time.Sleep(20 * time.Millisecond)
	srv.mu.Lock()
	methods := append([]string(nil), srv.authMethods...)
	srv.mu.Unlock()
	sawRejectedPub := false
	for _, m := range methods {
		if m == "password" || m == "keyboard-interactive" {
			t.Fatalf("forbidden auth method attempted: %v", methods)
		}
		if m == "publickey" {
			sawRejectedPub = true
		}
	}
	if !sawRejectedPub {
		t.Fatalf("publickey attempt not observed: %v", methods)
	}
}

func TestDialConfigValidation(t *testing.T) {
	key := newFakeSSHKey(t)
	signer := newTestSigner(t, key)
	validFP := "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	base := func() DialConfig {
		return DialConfig{Host: "100.64.0.10", User: "dev_phone_a", HostKeyFingerprint: validFP, Signer: signer}
	}
	// Exported Dial validates before any network operation.
	if _, err := Dial(context.Background(), DialConfig{}); CodeOf(err) != CodeEndpointNotAllowed {
		t.Fatalf("empty host: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*DialConfig)
		code string
	}{
		{"hostname instead of overlay address", func(c *DialConfig) { c.Host = "example.test" }, CodeEndpointNotAllowed},
		{"scheme in host", func(c *DialConfig) { c.Host = "ssh://100.64.0.10" }, CodeEndpointNotAllowed},
		{"userinfo in host", func(c *DialConfig) { c.Host = "user@100.64.0.10" }, CodeEndpointNotAllowed},
		{"port 22", func(c *DialConfig) { c.Port = 22 }, CodeEndpointNotAllowed},
		{"port 2222", func(c *DialConfig) { c.Port = 2222 }, CodeEndpointNotAllowed},
		{"missing user", func(c *DialConfig) { c.User = "" }, CodeInvalidConfig},
		{"user with space", func(c *DialConfig) { c.User = "dev phone" }, CodeInvalidConfig},
		{"missing fingerprint", func(c *DialConfig) { c.HostKeyFingerprint = "" }, CodeInvalidConfig},
		{"bad fingerprint prefix", func(c *DialConfig) { c.HostKeyFingerprint = "MD5:abcd" }, CodeInvalidConfig},
		{"nil signer", func(c *DialConfig) { c.Signer = nil }, CodeInvalidConfig},
		{"negative timeout", func(c *DialConfig) { c.Timeout = -time.Second }, CodeInvalidConfig},
		{"excessive timeout", func(c *DialConfig) { c.Timeout = 10 * time.Minute }, CodeInvalidConfig},
		{"ssh-rsa host key algorithm", func(c *DialConfig) { c.HostKeyAlgorithms = []string{ssh.KeyAlgoRSA} }, CodeUnsupportedHostKeyAlgo},
		{"ssh-dss host key algorithm", func(c *DialConfig) { c.HostKeyAlgorithms = []string{ssh.KeyAlgoDSA} }, CodeUnsupportedHostKeyAlgo},
		{"unknown host key algorithm", func(c *DialConfig) { c.HostKeyAlgorithms = []string{"ssh-ed25519-cert-v01@openssh.com"} }, CodeUnsupportedHostKeyAlgo},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.mut(&cfg)
			_, err := Dial(context.Background(), cfg)
			if CodeOf(err) != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
	if _, err := validateDialConfig(nil); CodeOf(err) != CodeInvalidConfig {
		t.Fatalf("nil config: %v", err)
	}
}

// TestRawSSHClientDisallowedRequestsRejected proves the loopback server fixture
// enforces the same allowlist a real host agent must enforce, and that generic
// raw SSH clients cannot open shell/direct-tcpip/forwarding on it.
func TestRawSSHClientDisallowedRequestsRejected(t *testing.T) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	deviceKey := newFakeSSHKey(t)
	deviceSigner := newTestSigner(t, deviceKey)
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{deviceSigner.PublicKey()})
	cfg := &ssh.ClientConfig{
		User:              "dev_phone_a",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(deviceSigner)},
		HostKeyCallback:   ssh.FixedHostKey(srv.hostSigner.PublicKey()),
		HostKeyAlgorithms: []string{ssh.KeyAlgoECDSA256},
		Timeout:           3 * time.Second,
	}
	raw, err := ssh.Dial("tcp", srv.addr(), cfg)
	if err != nil {
		t.Fatalf("raw ssh dial: %v", err)
	}
	defer raw.Close()
	ch, reqs, err := raw.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	go ssh.DiscardRequests(reqs)
	for _, req := range []struct {
		typ     string
		payload []byte
	}{
		{"shell", nil},
		{"exec", ssh.Marshal(struct{ Command string }{"sh -c id"})},
		{"exec", ssh.Marshal(struct{ Command string }{"file-op --evil"})},
		{"subsystem", ssh.Marshal(struct{ Name string }{"bash"})},
		{"subsystem", ssh.Marshal(struct{ Name string }{"ownmesh-transfer2"})},
		{"pty-req", nil},
		{"x11-req", nil},
		{"auth-agent-req@openssh.com", nil},
		{"env", ssh.Marshal(struct{ Name, Value string }{"LD_PRELOAD", "/tmp/x"})},
	} {
		ok, rerr := ch.SendRequest(req.typ, true, req.payload)
		if rerr != nil || ok {
			t.Errorf("disallowed request %s accepted (ok=%v err=%v)", req.typ, ok, rerr)
		}
	}
	_ = ch.Close()
	for _, typ := range []string{"direct-tcpip", "forwarded-tcpip", "x11", "auth-agent@openssh.com"} {
		if c, _, err := raw.OpenChannel(typ, nil); err == nil {
			_ = c.Close()
			t.Errorf("disallowed channel type %s accepted", typ)
		}
	}
	// Allowlisted requests still succeed on the raw client (server fixture sanity).
	ch2, reqs2, err := raw.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs2)
	if ok, err := ch2.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"ownmesh-transfer"})); err != nil || !ok {
		t.Fatalf("allowlisted subsystem rejected: %v %v", ok, err)
	}
	if got := roundTrip(t, &Session{channel: ch2}, "ok"); got != "sub:ownmesh-transfer:ok" {
		t.Fatalf("echo = %q", got)
	}
	_ = ch2.Close()
	srv.mu.Lock()
	rejectedReq := append([]string(nil), srv.rejectedReq...)
	rejectedChan := append([]string(nil), srv.rejectedChan...)
	srv.mu.Unlock()
	if len(rejectedReq) < 9 {
		t.Fatalf("server did not observe rejected requests: %v", rejectedReq)
	}
	for _, c := range rejectedChan {
		if c == "session" {
			t.Fatalf("unexpected rejected session channel")
		}
	}
	if len(rejectedChan) < 4 {
		t.Fatalf("server did not reject non-session channels: %v", rejectedChan)
	}
	_ = fmt.Sprintf
}
