// Package agent wires the embedded SSH server, verified policy leases, the
// path-confined SFTP server, ownmesh-transfer, the RFB policy guard, and the
// fixed exec handlers into the OwnMesh host agent.
package agent

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/config"
	"ownmesh/services/host-agent/internal/execops"
	"ownmesh/services/host-agent/internal/identity"
	"ownmesh/services/host-agent/internal/pathsafe"
	"ownmesh/services/host-agent/internal/policy"
	"ownmesh/services/host-agent/internal/transfer"
)

// Options configures the agent. Config, HostKey, and Manager are required.
type Options struct {
	Config    *config.Config
	HostKey   *identity.HostKey
	Manager   *policy.Manager
	Audit     *audit.Logger
	Transfer  *transfer.Manager // optional; created from Config when nil
	Clipboard execops.ClipboardHelper
	Rotator   execops.PasswordRotator
	Now       func() time.Time
	Rand      io.Reader
}

// Agent is the shared OwnMesh host agent.
type Agent struct {
	cfg      *config.Config
	hostKey  *identity.HostKey
	policy   *policy.Manager
	audit    *audit.Logger
	registry *Registry

	transfer    *transfer.Manager
	ownTransfer bool
	filesRoot   *pathsafe.Root
	fileOp      *execops.FileOp
	clipboard   *execops.ClipboardOp
	rotate      *execops.RotateOp

	serverConfig *ssh.ServerConfig
	now          func() time.Time
	rand         io.Reader

	mu      sync.Mutex
	ln      net.Listener
	conns   map[net.Conn]struct{}
	closed  bool
	wg      sync.WaitGroup
	chanSeq atomic.Uint64
}

// New constructs the agent and wires the policy manager's revoker to the
// channel registry. Call Serve to start accepting SSH connections.
func New(opts Options) (*Agent, error) {
	if opts.Config == nil || opts.HostKey == nil || opts.Manager == nil {
		return nil, errors.New("agent: config, host key, and policy manager are required")
	}
	cfg := opts.Config
	al := opts.Audit
	if al == nil {
		al = audit.New(nil, cfg.TargetID)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rnd := opts.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	if err := os.MkdirAll(cfg.FilesRoot, 0o700); err != nil {
		return nil, fmt.Errorf("agent: create files root: %w", err)
	}
	root, err := pathsafe.Open(cfg.FilesRoot)
	if err != nil {
		return nil, fmt.Errorf("agent: open files root: %w", err)
	}
	a := &Agent{
		cfg: cfg, hostKey: opts.HostKey, policy: opts.Manager, audit: al, registry: NewRegistry(opts.Manager),
		filesRoot: root, now: nowFn, rand: rnd, conns: make(map[net.Conn]struct{}),
	}
	a.transfer = opts.Transfer
	if a.transfer == nil {
		tm, terr := transfer.NewManager(transfer.ManagerConfig{
			StateDir: cfg.StateDir, RootDir: cfg.FilesRoot, Account: cfg.FilesAccount,
			DeviceID: cfg.TargetID, TargetID: cfg.TargetID, TTL: cfg.TransferLifetime,
			MaxTransferBytes: cfg.MaxTransferBytes, MaxActivePerDevice: cfg.MaxActiveTransfers,
			Now: nowFn, Audit: al, Rand: rnd,
		})
		if terr != nil {
			_ = root.Close()
			return nil, fmt.Errorf("agent: transfer manager: %w", terr)
		}
		a.transfer = tm
		a.ownTransfer = true
	}

	// FileOp/ClipboardOp are cloned per exec channel with a per-channel
	// Authorize callback and principal; RotateOp shares synchronized state and
	// receives the principal/authorize callback per request.
	a.fileOp = &execops.FileOp{Root: root, Now: nowFn, Rand: rnd, Audit: al, MaxCopyBytes: cfg.MaxTransferBytes}

	clipHelper := opts.Clipboard
	if clipHelper == nil {
		if cfg.ClipboardHelper != "" {
			clipHelper = &execops.CommandClipboard{Path: cfg.ClipboardHelper, Timeout: 10 * time.Second, MaxBytes: cfg.MaxClipboardBytes}
		} else {
			clipHelper = execops.UnavailableClipboard{}
		}
	}
	a.clipboard = &execops.ClipboardOp{Helper: clipHelper, MaxBytes: cfg.MaxClipboardBytes, Timeout: 10 * time.Second, Audit: al}

	rotator := opts.Rotator
	if rotator == nil {
		if cfg.RotateHelper != "" {
			rotator = &execops.CommandRotator{Path: cfg.RotateHelper, Timeout: 10 * time.Second}
		} else {
			rotator = execops.UnavailableRotator{}
		}
	}
	a.rotate = &execops.RotateOp{
		TargetID: cfg.TargetID, Rotator: rotator, Now: nowFn, Rand: rnd, Audit: al,
		Pins:         func() *policy.PinState { return a.policy.Store().State() },
		ChallengeTTL: 5 * time.Minute, TicketMaxTTL: policy.TicketTTLMax, TicketSkew: cfg.Skew, RotateTimeout: 10 * time.Second,
	}

	a.policy.SetRevoker(a.registry)

	a.serverConfig = &ssh.ServerConfig{
		ServerVersion:               "SSH-2.0-OwnMeshHostAgent",
		MaxAuthTries:                3,
		PublicKeyCallback:           a.publicKeyCallback,
		NoClientAuth:                false,
		PasswordCallback:            nil,
		KeyboardInteractiveCallback: nil,
	}
	signer, err := opts.HostKey.Signer()
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("agent: host key signer: %w", err)
	}
	a.serverConfig.AddHostKey(signer)
	return a, nil
}

// Registry exposes the channel registry (diagnostics/tests).
func (a *Agent) Registry() *Registry { return a.registry }

// Policy exposes the policy manager.
func (a *Agent) Policy() *policy.Manager { return a.policy }

// Audit exposes the audit logger.
func (a *Agent) Audit() *audit.Logger { return a.audit }

// Transfer exposes the transfer manager.
func (a *Agent) Transfer() *transfer.Manager { return a.transfer }

func canonicalDevicePublicKey(key ssh.PublicKey) (string, bool) {
	cpk, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return "", false
	}
	switch k := cpk.CryptoPublicKey().(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return "", false
		}
		return base64.RawURLEncoding.EncodeToString(k), true
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() || k.X == nil || k.Y == nil {
			return "", false
		}
		raw := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
		if len(raw) != 65 || raw[0] != 0x04 {
			return "", false
		}
		return base64.RawURLEncoding.EncodeToString(raw), true
	default:
		return "", false
	}
}

// publicKeyCallback implements publickey-only authentication: only device
// keys (Ed25519 or P-256) holding an active grant in the current verified
// lease are accepted. Password and keyboard-interactive auth have no callback.
func (a *Agent) publicKeyCallback(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	canon, ok := canonicalDevicePublicKey(key)
	if !ok {
		return nil, errors.New("unsupported public key type (only Ed25519 and P-256 are accepted)")
	}
	lease := a.policy.Current()
	if lease == nil {
		return nil, errors.New("no active verified policy lease")
	}
	grant := lease.Policy.GrantForPublicKey(canon)
	if grant == nil {
		return nil, errors.New("public key is not authorized by the current lease")
	}
	peer := lease.Policy.PeerByID(grant.SourceID)
	if peer == nil || peer.Name != grant.Name {
		return nil, errors.New("grant peer binding mismatch")
	}
	return &ssh.Permissions{Extensions: map[string]string{
		"principal":  grant.SourceID,
		"device_key": canon,
	}}, nil
}

func (a *Agent) currentGrant(pub, principal string) (*policy.Lease, *policy.Grant, bool) {
	lease := a.policy.Current()
	if lease == nil {
		return nil, nil, false
	}
	grant := lease.Policy.GrantForPublicKey(pub)
	if grant == nil {
		return lease, nil, false
	}
	if principal != "" && grant.SourceID != principal {
		return lease, nil, false
	}
	if lease.Policy.PeerByID(grant.SourceID) == nil {
		return lease, nil, false
	}
	return lease, grant, true
}

// Serve accepts SSH connections on ln until Close is called.
func (a *Agent) Serve(ln net.Listener) error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return errors.New("agent: closed")
	}
	a.ln = ln
	a.mu.Unlock()
	for {
		conn, err := ln.Accept()
		if err != nil {
			a.mu.Lock()
			closed := a.closed
			a.mu.Unlock()
			if closed {
				return nil
			}
			return err
		}
		if !a.trackConn(conn) {
			continue
		}
	}
}

// trackConn enforces the connection limit and starts the connection handler.
func (a *Agent) trackConn(conn net.Conn) bool {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		_ = conn.Close()
		return false
	}
	if len(a.conns) >= a.cfg.MaxConnections {
		a.mu.Unlock()
		a.audit.Log(audit.Event{Event: "session_limit", Code: "max_connections", RemoteAddr: conn.RemoteAddr().String()})
		_ = conn.Close()
		return false
	}
	a.conns[conn] = struct{}{}
	a.wg.Add(1)
	a.mu.Unlock()
	go func() {
		defer a.wg.Done()
		a.handleConn(conn)
		a.mu.Lock()
		delete(a.conns, conn)
		a.mu.Unlock()
	}()
	return true
}

type idleConn struct {
	net.Conn
	idle   time.Duration
	active *atomic.Bool
}

func (c *idleConn) Read(p []byte) (int, error) {
	if c.active.Load() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(p)
}

func (a *Agent) handleConn(raw net.Conn) {
	remote := raw.RemoteAddr().String()
	sessID := a.newSessionID()
	deadline := time.Now().Add(a.cfg.Handshake)
	_ = raw.SetDeadline(deadline)
	cfg := *a.serverConfig
	if a.cfg.HandshakeTimeout == "" {
		// Only completed key exchange and service negotiation earn a second
		// budget. Dribbling bytes or repeating auth cannot renew it. An
		// explicit handshake_timeout remains a hard end-to-end limit.
		cfg.PreAuthConnCallback = func(ssh.ServerPreAuthConn) {
			if now := time.Now(); now.Before(deadline) {
				_ = raw.SetDeadline(now.Add(a.cfg.Handshake))
			}
		}
	}
	active := &atomic.Bool{}
	ic := &idleConn{Conn: raw, idle: a.cfg.Idle, active: active}
	sshConn, chans, reqs, err := ssh.NewServerConn(ic, &cfg)
	if err != nil {
		a.audit.Log(audit.Event{Event: "auth_failure", Code: "auth_failed", Session: sessID, Reason: sanitizeReason(err), RemoteAddr: remote})
		_ = raw.Close()
		return
	}
	// The SSH reader may already be blocked waiting for the first channel.
	_ = raw.SetReadDeadline(time.Now().Add(a.cfg.Idle))
	_ = raw.SetWriteDeadline(time.Time{})
	active.Store(true)
	lifetime := time.AfterFunc(a.cfg.SessionMax, func() {
		a.audit.Log(audit.Event{Event: "session_timeout", Code: "max_session_duration", Session: sessID, RemoteAddr: remote})
		_ = raw.Close()
	})
	defer lifetime.Stop()
	defer sshConn.Close()

	principal := sshConn.Permissions.Extensions["principal"]
	pub := sshConn.Permissions.Extensions["device_key"]
	a.audit.Log(audit.Event{
		Event: "auth_success", Code: "ok", Principal: principal, Session: sessID, RemoteAddr: remote,
		Detail: "key=" + shortKey(pub),
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		a.handleGlobalRequests(reqs, sessID, principal)
	}()
	go func() {
		defer wg.Done()
		a.handleChannels(chans, sessID, principal, pub)
	}()
	_ = sshConn.Wait()
	_ = raw.Close()
	wg.Wait()
}

func (a *Agent) handleGlobalRequests(reqs <-chan *ssh.Request, sessID, principal string) {
	for req := range reqs {
		// An empty keepalive requests no capability. Keep replying false
		// for compatibility, without reporting ordinary idle checks as forwarding.
		if req.Type == "keepalive@openssh.com" && req.WantReply && len(req.Payload) == 0 {
			_ = req.Reply(false, nil)
			continue
		}
		a.audit.Log(audit.Event{Event: "forwarding_denied", Code: "global_request_denied", Principal: principal, Session: sessID, Reason: "unsupported_global_request"})
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

func (a *Agent) handleChannels(chans <-chan ssh.NewChannel, sessID, principal, pub string) {
	for nc := range chans {
		if nc.ChannelType() != "session" {
			a.audit.Log(audit.Event{Event: "channel_denied", Code: "channel_type_denied", Principal: principal, Session: sessID, Reason: "unsupported_channel"})
			_ = nc.Reject(ssh.UnknownChannelType, "channel type not allowed")
			continue
		}
		if _, _, ok := a.currentGrant(pub, principal); !ok {
			a.audit.Log(audit.Event{Event: "channel_denied", Code: "no_active_grant", Principal: principal, Session: sessID, Reason: "session open without valid lease/grant"})
			_ = nc.Reject(ssh.Prohibited, "no active grant or lease")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go a.handleSessionChannel(ch, chReqs, sessID, principal, pub)
	}
}

// Close stops the listener, closes all SSH connections/channels, and waits
// for connection goroutines to finish.
func (a *Agent) Close() error {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil
	}
	a.closed = true
	ln := a.ln
	conns := make([]net.Conn, 0, len(a.conns))
	for c := range a.conns {
		conns = append(conns, c)
	}
	a.mu.Unlock()
	a.registry.CloseAll("agent_shutdown")
	for _, c := range conns {
		_ = c.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	a.wg.Wait()
	var firstErr error
	if a.ownTransfer {
		if err := a.transfer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if a.filesRoot != nil {
		if err := a.filesRoot.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (a *Agent) newSessionID() string {
	b := make([]byte, 8)
	if _, err := io.ReadFull(a.rand, b); err != nil {
		return fmt.Sprintf("sess-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func (a *Agent) newChannelID() string {
	n := a.chanSeq.Add(1)
	return fmt.Sprintf("ch-%d", n)
}

func shortKey(pub string) string {
	if len(pub) > 12 {
		return pub[:12] + "..."
	}
	return pub
}

func sanitizeReason(err error) string {
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.ReplaceAll(msg, "\r", " ")
	return msg
}
