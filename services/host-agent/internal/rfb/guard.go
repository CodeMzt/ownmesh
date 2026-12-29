package rfb

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"ownmesh/services/host-agent/internal/audit"
)

// Access is the current verified policy decision for the channel owner.
type Access struct {
	Remote    string // "view" or "control"
	Clipboard bool
	Revision  int64
}

// Config configures one RFB guard relay.
type Config struct {
	Backend     string // tcp://host:port or unix:///path
	DialTimeout time.Duration
	Audit       *audit.Logger
	TargetID    string
	Principal   string
	Session     string
	Channel     string
	Initial     Access
	// Current returns the current access for this channel. When ok is false
	// the channel is no longer authorized and is closed.
	Current func() (Access, bool)
	// Revoked is closed by the session registry when the lease expires or the
	// channel is revoked. RevokeReason reports the code/reason to audit.
	Revoked      <-chan struct{}
	ClientClosed <-chan struct{} // SSH channel/transport closed independently of policy
	RevokeReason func() string
	MaxClipboard int
}

type violation struct {
	code   string
	reason string
}

func (v *violation) Error() string { return v.code + ": " + v.reason }

func viol(code, format string, args ...any) *violation {
	return &violation{code: code, reason: fmt.Sprintf(format, args...)}
}

type guard struct {
	cfg          Config
	client       io.ReadWriteCloser
	backend      net.Conn
	brC          *bufio.Reader
	brS          *bufio.Reader
	toClient     *bufio.Writer // owned by serverLoop after the handshake
	fbW, fbH     int
	srvPF        pixelFormat
	maxClipboard int
	tightStreams [4]*tightZlibStream

	// stateMu protects the server pixel format and framebuffer dimensions,
	// which are updated by one relay direction and read by the other. Hold it
	// only for short snapshots/updates, never across blocking I/O.
	stateMu sync.RWMutex

	mu        sync.Mutex
	closeCode string
	closeWhy  string
	done      chan struct{}
}

func (g *guard) snapshotServerState() (pixelFormat, int, int) {
	g.stateMu.RLock()
	defer g.stateMu.RUnlock()
	return g.srvPF, g.fbW, g.fbH
}

func (g *guard) setServerState(pf pixelFormat, width, height int) {
	g.stateMu.Lock()
	g.srvPF = pf
	g.fbW = width
	g.fbH = height
	g.stateMu.Unlock()
}

func (g *guard) setServerPixelFormat(pf pixelFormat) {
	g.stateMu.Lock()
	g.srvPF = pf
	g.stateMu.Unlock()
}

func (g *guard) framebufferSize() (int, int) {
	g.stateMu.RLock()
	defer g.stateMu.RUnlock()
	return g.fbW, g.fbH
}

func (g *guard) setFramebufferSize(width, height int) {
	g.stateMu.Lock()
	g.fbW = width
	g.fbH = height
	g.stateMu.Unlock()
}

// RunGuard relays one ownmesh-rfb subsystem channel to the local VNC backend
// with the strict RFB 3.8 policy guard. It always returns with both sides
// closed and audit records emitted.
func RunGuard(client io.ReadWriteCloser, cfg Config) {
	if cfg.MaxClipboard <= 0 {
		cfg.MaxClipboard = MaxClipboardBytes
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.Audit == nil {
		cfg.Audit = audit.New(nil, cfg.TargetID)
	}
	g := &guard{cfg: cfg, client: client, maxClipboard: cfg.MaxClipboard, done: make(chan struct{})}
	g.run()
}

func (g *guard) run() {
	defer close(g.done)
	defer g.client.Close()
	backend, err := dialBackend(g.cfg.Backend, g.cfg.DialTimeout)
	if err != nil {
		g.emit("rfb_violation", "backend_unavailable", err.Error())
		g.emit("rfb_close", "backend_unavailable", err.Error())
		return
	}
	g.backend = backend
	defer backend.Close()

	// Revocation/lease-expiry watcher closes both sides immediately, which
	// unblocks handshake or relay reads before any further I/O.
	if g.cfg.Revoked != nil || g.cfg.ClientClosed != nil {
		go func() {
			select {
			case <-g.cfg.Revoked:
				code := "channel_revoked"
				if g.cfg.RevokeReason != nil {
					if r := g.cfg.RevokeReason(); r != "" {
						code = r
					}
				}
				g.closeWith(code, "policy revoked or lease expired")
			case <-g.cfg.ClientClosed:
				g.closeWith("closed", "SSH channel closed")
			case <-g.done:
			}
		}()
	}

	g.brC = bufio.NewReaderSize(g.client, 64*1024)
	g.brS = bufio.NewReaderSize(backend, 64*1024)

	if v := g.handshake(); v != nil {
		g.recordClose(v.code, v.reason)
		g.closeSides()
		if g.code() != "closed" {
			g.emit("rfb_violation", g.code(), g.why())
		}
		g.emit("rfb_close", g.code(), g.why())
		return
	}
	g.emit("rfb_open", "ok", g.cfg.Backend)

	type loopResult struct {
		client bool
		err    error
	}
	results := make(chan loopResult, 2)
	go func() { results <- loopResult{true, g.clientLoop()} }()
	go func() { results <- loopResult{false, g.serverLoop()} }()

	first := <-results
	if v, ok := first.err.(*violation); ok {
		g.recordClose(v.code, v.reason)
	} else {
		code, why := describeIO(first.err)
		g.recordClose(code, why)
	}
	// Closing both sides unblocks the other direction.
	g.closeSides()
	if v, ok := first.err.(*violation); ok && g.code() != "closed" {
		g.emit("rfb_violation", v.code, v.reason)
	}
	<-results

	g.emit("rfb_close", g.code(), g.why())
}

func describeIO(err error) (string, string) {
	if err == nil {
		return "closed", "peer closed connection"
	}
	if v, ok := err.(*violation); ok {
		return v.code, v.reason
	}
	msg := err.Error()
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return "closed", "peer closed connection"
	}
	low := strings.ToLower(msg)
	for _, s := range []string{"closed", "reset", "pipe", "aborted", "forcibly"} {
		if strings.Contains(low, s) {
			return "closed", "peer closed connection"
		}
	}
	return "io_error", msg
}

func (g *guard) closeSides() {
	if g.backend != nil {
		_ = g.backend.Close()
	}
	if g.client != nil {
		_ = g.client.Close()
	}
}

// recordClose records the first close reason without closing the sockets.
func (g *guard) recordClose(code, reason string) {
	if code == "" {
		code = "closed"
	}
	g.mu.Lock()
	if g.closeCode == "" {
		g.closeCode = code
		g.closeWhy = reason
	}
	g.mu.Unlock()
}

// closeWith records the first close reason and immediately closes both sides.
func (g *guard) closeWith(code, reason string) {
	g.recordClose(code, reason)
	g.closeSides()
}

func (g *guard) code() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closeCode == "" {
		return ""
	}
	return g.closeCode
}

func (g *guard) why() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closeWhy
}

func (g *guard) emit(event, code, detail string) {
	a, _ := g.accessNoViolation()
	g.cfg.Audit.Log(audit.Event{
		Event: event, Code: code, Reason: detail, Detail: detail,
		TargetID: g.cfg.TargetID, Principal: g.cfg.Principal, Session: g.cfg.Session, Channel: g.cfg.Channel,
		Remote: a.Remote, Revision: a.Revision,
	})
}

func (g *guard) accessNoViolation() (Access, bool) {
	if g.cfg.Current == nil {
		return g.cfg.Initial, true
	}
	a, ok := g.cfg.Current()
	return a, ok
}

// checkAccess returns the current access or a violation when the grant was
// revoked or the lease expired.
func (g *guard) checkAccess() (Access, *violation) {
	a, ok := g.accessNoViolation()
	if !ok {
		code := "policy_revoked"
		if g.cfg.RevokeReason != nil {
			if r := g.cfg.RevokeReason(); r != "" {
				code = r
			}
		}
		return Access{}, viol(code, "grant or lease no longer authorizes this channel")
	}
	return a, nil
}

func (g *guard) recordedClose() (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closeCode, g.closeCode != ""
}

func dialBackend(backend string, timeout time.Duration) (net.Conn, error) {
	switch {
	case strings.HasPrefix(backend, "tcp://"):
		addr := strings.TrimPrefix(backend, "tcp://")
		return net.DialTimeout("tcp", addr, timeout)
	case strings.HasPrefix(backend, "unix://"):
		path := strings.TrimPrefix(backend, "unix://")
		return net.DialTimeout("unix", path, timeout)
	default:
		return nil, fmt.Errorf("unsupported vnc backend %q", backend)
	}
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
