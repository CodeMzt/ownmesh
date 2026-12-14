// Package uds contains helpers for OwnMesh egress Unix-domain sockets:
// stale-socket safe creation, peer-UID verification and filtered listeners.
//
// Linux uses SO_PEERCRED (via golang.org/x/sys/unix). Other platforms do not
// implement peer credential checks; production code fails closed there while
// tests may inject a synthetic PeerUIDProvider.
package uds

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// ErrPeerUnsupported is returned by the default provider on platforms without
// SO_PEERCRED support (non-Linux).
var ErrPeerUnsupported = errors.New("uds: peer credential lookup unsupported on this platform")

// ErrPeerRejected is returned when the connecting peer is not allowed.
var ErrPeerRejected = errors.New("uds: peer uid rejected")

// PeerUIDProvider resolves the effective UID of the process that connected on
// the peer end of a Unix stream socket. ok is false when the platform cannot
// provide the credential.
type PeerUIDProvider interface {
	PeerUID(conn net.Conn) (uid uint32, ok bool, err error)
}

// PeerUIDFunc adapts a function to PeerUIDProvider (tests).
type PeerUIDFunc func(conn net.Conn) (uint32, bool, error)

// PeerUID implements PeerUIDProvider.
func (f PeerUIDFunc) PeerUID(conn net.Conn) (uint32, bool, error) { return f(conn) }

// DefaultPeerUIDProvider returns the platform provider (SO_PEERCRED on Linux,
// unsupported elsewhere).
func DefaultPeerUIDProvider() PeerUIDProvider { return defaultPeerUIDProvider{} }

// Checker enforces the expected peer UID on accepted Unix connections.
type Checker struct {
	// ExpectedUID is the only accepted peer UID.
	ExpectedUID uint32
	// AllowAny disables the check. It exists only for tests on platforms
	// without peer credentials and is never set by production configuration.
	AllowAny bool
	// Provider overrides the platform credential lookup (tests).
	Provider PeerUIDProvider
	// RejectLog is called with a human-readable reason when a peer is
	// rejected. It must not include credential material.
	RejectLog func(reason string, uid uint32, known bool)
}

// Check verifies the peer of conn. Any lookup error, unsupported platform or
// mismatching UID rejects the connection (fail closed).
func (c Checker) Check(conn net.Conn) error {
	if c.AllowAny {
		return nil
	}
	provider := c.Provider
	if provider == nil {
		provider = defaultPeerUIDProvider{}
	}
	uid, ok, err := provider.PeerUID(conn)
	if err != nil || !ok {
		if c.RejectLog != nil {
			c.RejectLog("peer credentials unavailable", uid, false)
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrPeerRejected, err)
		}
		return ErrPeerRejected
	}
	if uid != c.ExpectedUID {
		if c.RejectLog != nil {
			c.RejectLog("peer uid mismatch", uid, true)
		}
		return fmt.Errorf("%w: got %d want %d", ErrPeerRejected, uid, c.ExpectedUID)
	}
	return nil
}

// FilteredListener wraps a net.Listener, validates peer credentials before a
// connection is handed to the caller and silently closes rejected peers.
type FilteredListener struct {
	net.Listener
	checker Checker
	// Accepted counts connections that passed the peer check.
	Accepted func()
}

// NewFilteredListener wraps ln with the given checker.
func NewFilteredListener(ln net.Listener, checker Checker) *FilteredListener {
	return &FilteredListener{Listener: ln, checker: checker}
}

// Accept implements net.Listener.
func (l *FilteredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := l.checker.Check(conn); err != nil {
			_ = conn.Close()
			continue
		}
		if l.Accepted != nil {
			l.Accepted()
		}
		return conn, nil
	}
}

// maxSocketPathLen is the portable-ish limit for sockaddr_un.sun_path (108 on
// Linux including the NUL terminator).
const maxSocketPathLen = 100

// Listen creates a Unix stream listener at path. A stale socket file left by a
// previous run is unlinked first; any other kind of existing file is never
// removed (it is an error). The socket is chmod'ed to mode.
func Listen(path string, mode os.FileMode) (*net.UnixListener, error) {
	if path == "" {
		return nil, errors.New("uds: empty socket path")
	}
	if len(path) > maxSocketPathLen {
		return nil, fmt.Errorf("uds: socket path too long (%d > %d bytes): %s", len(path), maxSocketPathLen, path)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("uds: refusing to remove non-socket path %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("uds: unlink stale socket %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("uds: stat %s: %w", path, err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("uds: listen %s: %w", path, err)
	}
	ul, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return nil, fmt.Errorf("uds: unexpected listener type %T", ln)
	}
	// Best effort cleanup on close is handled by the caller; keep the socket
	// path removable by setting UnlinkOnClose true so restarts rebind cleanly.
	ul.SetUnlinkOnClose(true)
	if mode != 0 {
		if err := os.Chmod(path, mode); err != nil {
			_ = ul.Close()
			return nil, fmt.Errorf("uds: chmod socket %s: %w", path, err)
		}
	}
	return ul, nil
}

// Dial connects to a Unix stream socket with a bounded timeout.
func Dial(path string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, fmt.Errorf("uds: dial %s: %w", path, err)
	}
	return conn, nil
}

// MaxListeners is the backlog used by net.Listen("unix") on Go; exported only
// for documentation purposes.
const MaxListeners = 4096
