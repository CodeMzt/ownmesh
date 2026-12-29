// SPDX-License-Identifier: GPL-3.0-or-later

package sshclient

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// AllowedHostKeyAlgorithms is the narrow set of host-key algorithms the client
// may negotiate. RSA/SHA-1 and all other algorithms are never offered.
var AllowedHostKeyAlgorithms = []string{
	ssh.KeyAlgoECDSA256, // ecdsa-sha2-nistp256
	ssh.KeyAlgoED25519,  // ssh-ed25519
}

// DialConfig configures the pinned, publickey-only client connection to one
// verified managed-host target. Host/port come only from the verified signed
// target certificate; callers must not pass user-supplied endpoints.
type DialConfig struct {
	Host               string
	Port               int // 0 or 22380 only
	User               string
	HostKeyFingerprint string   // "SHA256:<base64>" pinned from the target certificate
	HostKeyAlgorithms  []string // optional; default ["ecdsa-sha2-nistp256"]
	Signer             *KeySigner
	Timeout            time.Duration // default 8 s
}

// Client is an authenticated SSH connection to the host agent. Its only
// channel surface is OpenSubsystem and ExecFixed over the allowlists.
type Client struct {
	inner  *ssh.Client
	cfg    DialConfig
	mu     sync.Mutex
	closed bool
}

func normalizeHostKeyAlgos(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{ssh.KeyAlgoECDSA256}, nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool)
	for _, a := range in {
		allowed := false
		for _, ok := range AllowedHostKeyAlgorithms {
			if a == ok {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fail(CodeUnsupportedHostKeyAlgo, "host key algorithm is not in the pinned allowlist")
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, nil
}

// parseSHA256Fingerprint parses a pinned host-key fingerprint into its 32-byte
// SHA-256 digest. It requires the "SHA256:" prefix and accepts strictly valid
// standard base64 in either padded form (44 chars, single trailing "=") or
// unpadded OpenSSH form (43 chars, no "="). Whitespace, URL-safe alphabet,
// mixed padding, non-canonical trailing bits, and non-32-byte digests are
// rejected.
func parseSHA256Fingerprint(fp string) ([32]byte, bool) {
	var out [32]byte
	b64, ok := strings.CutPrefix(fp, "SHA256:")
	if !ok {
		return out, false
	}
	for i := 0; i < len(b64); i++ {
		c := b64[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
			return out, false
		}
	}
	var (
		decoded []byte
		err     error
	)
	switch len(b64) {
	case 44:
		if !strings.HasSuffix(b64, "=") || strings.Count(b64, "=") != 1 {
			return out, false
		}
		decoded, err = base64.StdEncoding.Strict().DecodeString(b64)
	case 43:
		if strings.ContainsRune(b64, '=') {
			return out, false
		}
		decoded, err = base64.RawStdEncoding.Strict().DecodeString(b64)
	default:
		return out, false
	}
	if err != nil || len(decoded) != 32 {
		return out, false
	}
	copy(out[:], decoded)
	return out, true
}

func validateDialConfig(cfg *DialConfig) (algorithms []string, err error) {
	if cfg == nil {
		return nil, fail(CodeInvalidConfig, "dial config is required")
	}
	if cfg.Host == "" || strings.ContainsAny(cfg.Host, "/\\@ \t\r\n") || strings.Contains(cfg.Host, "://") {
		return nil, fail(CodeEndpointNotAllowed, "host must be a bare overlay address")
	}
	if net.ParseIP(cfg.Host) == nil {
		return nil, fail(CodeEndpointNotAllowed, "host must be a literal overlay IP address")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultHostAgentPort
	}
	if cfg.Port != DefaultHostAgentPort {
		return nil, fail(CodeEndpointNotAllowed, "the host agent is reachable only on port 22380")
	}
	if cfg.User == "" || strings.ContainsAny(cfg.User, " \t\r\n@") {
		return nil, fail(CodeInvalidConfig, "SSH user (device principal) is required")
	}
	if _, ok := parseSHA256Fingerprint(cfg.HostKeyFingerprint); !ok {
		return nil, fail(CodeInvalidConfig, "pinned SHA256 host-key fingerprint is required")
	}
	if cfg.Signer == nil {
		return nil, fail(CodeInvalidConfig, "keystore-backed signer is required (publickey auth only)")
	}
	algorithms, err = normalizeHostKeyAlgos(cfg.HostKeyAlgorithms)
	if err != nil {
		return nil, err
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 8 * time.Second
	}
	if cfg.Timeout < 0 || cfg.Timeout > 60*time.Second {
		return nil, fail(CodeInvalidConfig, "timeout out of range")
	}
	return algorithms, nil
}

type hostKeyError struct {
	code string
	msg  string
}

func (e *hostKeyError) Error() string { return e.code + ": " + e.msg }

func pinnedHostKeyCallback(pinned string, algorithms []string, recorded *error) ssh.HostKeyCallback {
	allowed := make(map[string]bool, len(algorithms))
	for _, a := range algorithms {
		allowed[a] = true
	}
	expectedDigest, expectedOK := parseSHA256Fingerprint(pinned)
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if key == nil {
			err := fail(CodeHostKeyAlgoDisallowed, "server presented no host key")
			*recorded = err
			return err
		}
		if !allowed[key.Type()] {
			err := fail(CodeHostKeyAlgoDisallowed, "server host key algorithm is not in the configured allowlist")
			*recorded = err
			return err
		}
		if !expectedOK {
			err := fail(CodeHostKeyMismatch, "server host key does not match the pinned target certificate fingerprint")
			*recorded = err
			return err
		}
		gotDigest := sha256.Sum256(key.Marshal())
		if subtle.ConstantTimeCompare(gotDigest[:], expectedDigest[:]) != 1 {
			err := fail(CodeHostKeyMismatch, "server host key does not match the pinned target certificate fingerprint")
			*recorded = err
			return err
		}
		return nil
	}
}

// Dial connects to the host agent at <Host>:22380 with publickey-only auth
// and strict host-key pinning. No password, keyboard-interactive, agent or
// "none" auth methods are configured, and no "trust anyway" path exists.
func Dial(ctx context.Context, cfg DialConfig) (*Client, error) {
	algorithms, err := validateDialConfig(&cfg)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	return dialTo(ctx, &cfg, algorithms, addr)
}

// DialLoopbackTest connects to an ephemeral 127.0.0.1:<port> loopback listener
// for cross-package integration tests while still enforcing full DialConfig
// validation (including Port == 0 or 22380) and pinned host-key verification.
// Only literal 127.0.0.1:<port> addresses are accepted.
func DialLoopbackTest(ctx context.Context, cfg DialConfig, loopbackAddr string) (*Client, error) {
	if cfg.Host != "127.0.0.1" {
		return nil, fail(CodeEndpointNotAllowed, "loopback test dialer only allows host 127.0.0.1")
	}
	host, portStr, err := net.SplitHostPort(loopbackAddr)
	if err != nil || host != "127.0.0.1" {
		return nil, fail(CodeEndpointNotAllowed, "loopback test address must be 127.0.0.1:<port>")
	}
	port, perr := strconv.Atoi(portStr)
	if perr != nil || port < 1 || port > 65535 {
		return nil, fail(CodeEndpointNotAllowed, "loopback test port out of range")
	}
	algorithms, verr := validateDialConfig(&cfg)
	if verr != nil {
		return nil, verr
	}
	return dialTo(ctx, &cfg, algorithms, net.JoinHostPort(host, strconv.Itoa(port)))
}

// Allow time to establish a replacement without demanding an entire
// second idle interval after TCP setup has already used part of the budget.
func minRetryBudget(idle time.Duration) time.Duration { return min(2*time.Second, idle/2) }

// A VPN may still be establishing the upstream connection. Give the first
// socket the full deadline. Retry once only on an early network timeout,
// before SSH starts and without extending the original budget.
func dialTCP(ctx context.Context, addr string, timeout time.Duration, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dial(ctx, "tcp", addr)
	if err == nil || ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return conn, err
	}
	deadline, _ := ctx.Deadline()
	if e, ok := err.(net.Error); ok && e.Timeout() && time.Until(deadline) >= minRetryBudget(timeout) {
		return dial(ctx, "tcp", addr)
	}
	return conn, err
}

// dialTo performs the loopback/testable connection to an explicit TCP address
// with already-validated algorithms. Dial is the only exported entry point and
// restricts the address to <verified target>:22380; package tests use dialTo
// with an ephemeral loopback listener so they never touch real hosts or ports.
func dialTo(ctx context.Context, cfg *DialConfig, algorithms []string, addr string) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 8 * time.Second
	}
	dialer := net.Dialer{Timeout: cfg.Timeout}
	attempts := 0
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts++
		return dialer.DialContext(ctx, network, address)
	}
	raw, err := dialTCP(ctx, addr, cfg.Timeout, dial)
	for {
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				return nil, fail(CodeHandshakeTimeout, "host agent dial timed out")
			}
			return nil, fail(CodeSSHDialFailed, "cannot connect to host agent")
		}
		// The caller caps the whole operation. A single round-trip budget
		// should not also cap a multi-round-trip SSH handshake.
		end, bounded := ctx.Deadline()
		if !bounded {
			end = time.Now().Add(cfg.Timeout)
		}
		conn := &greetingConn{Conn: raw, stall: cfg.Timeout, end: end}
		// Reserve at least half the remaining caller budget for the
		// exchange after the banner. A second silent socket must not
		// consume the time needed for authentication and channel open.
		banner := cfg.Timeout
		if bounded {
			banner = min(banner, time.Until(end)/2)
		}
		conn.arm(banner)
		client, err := authenticate(ctx, cfg, algorithms, addr, conn)
		received := conn.finish(err == nil)
		// The local VPN can accept TCP before the peer is reachable. Only
		// replace a silent socket, before any server input or authentication.
		// TCP's early retry and this one share a single replacement.
		if err == nil || attempts != 1 || !bounded || ctx.Err() != nil || time.Until(end) < minRetryBudget(cfg.Timeout) ||
			received || CodeOf(err) != CodeHandshakeTimeout {
			return client, err
		}
		raw, err = dial(ctx, "tcp", addr)
	}
}

type greetingConn struct {
	net.Conn
	mu       sync.Mutex
	stall    time.Duration
	end      time.Time
	received bool
}

func (c *greetingConn) arm(idle time.Duration) {
	deadline := time.Now().Add(idle)
	if c.end.Before(deadline) {
		deadline = c.end
	}
	_ = c.SetDeadline(deadline)
}

func (c *greetingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.stall > 0 {
			c.received = true
			c.arm(c.stall)
		}
		c.mu.Unlock()
	}
	return n, err
}

// NewClientConn starts its reader before returning. A concurrent final
// read must never reinstall a deadline on the authenticated connection.
func (c *greetingConn) finish(ok bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stall = 0
	if ok {
		_ = c.SetDeadline(time.Time{})
	}
	return c.received
}

func authenticate(ctx context.Context, cfg *DialConfig, algorithms []string, addr string, conn net.Conn) (*Client, error) {
	var hostKeyErr error
	sshCfg := &ssh.ClientConfig{
		User:              cfg.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(cfg.Signer)},
		HostKeyCallback:   pinnedHostKeyCallback(cfg.HostKeyFingerprint, algorithms, &hostKeyErr),
		HostKeyAlgorithms: algorithms,
		Timeout:           cfg.Timeout,
	}
	// NewClientConn has no context. Interrupt a pending handshake on cancellation,
	// then detach this hook before handing the authenticated socket to the caller.
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	sshConn, chans, reqs, herr := ssh.NewClientConn(conn, addr, sshCfg)
	if !stopClose() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, fail(CodeSSHHandshakeFailed, "SSH handshake cancelled")
	}
	if herr != nil {
		_ = conn.Close()
		if hostKeyErr != nil {
			if se, ok := hostKeyErr.(*Error); ok {
				return nil, se
			}
			return nil, fail(CodeHostKeyMismatch, "host key verification failed")
		}
		var netErr net.Error
		if errors.As(herr, &netErr) && netErr.Timeout() {
			return nil, fail(CodeHandshakeTimeout, "host agent handshake timed out")
		}
		if strings.Contains(herr.Error(), "unable to authenticate") || strings.Contains(herr.Error(), "no supported methods remain") {
			return nil, fail(CodeSSHAuthFailed, "publickey authentication was rejected by the host agent")
		}
		return nil, fail(CodeSSHHandshakeFailed, "SSH handshake failed")
	}
	return &Client{inner: ssh.NewClient(sshConn, chans, reqs), cfg: *cfg}, nil
}

// KeepAlive checks the existing authenticated connection. A negative SSH
// request reply is also proof of life. The owner bounds the call via Close.
func (c *Client) KeepAlive() error {
	_, _, err := c.inner.SendRequest("keepalive@openssh.com", true, nil)
	return err
}

// Close closes the SSH connection and all its channels.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	return c.inner.Close()
}

// User returns the authenticated SSH principal (device id).
func (c *Client) User() string { return c.cfg.User }
