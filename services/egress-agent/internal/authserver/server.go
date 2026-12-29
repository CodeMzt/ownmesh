// Package authserver implements egress-ctl's credential verification path:
//
//	egress-proxy (HY2 command helper / GOST gRPC plugin)
//	    -> UDS auth.sock (/auth/hy2, /auth/socks) or gost-auth.sock (gRPC)
//	    -> egress-ctl authorizer
//	    -> control-plane POST /internal/v1/egress/auth (Bearer service token)
//
// Only a positive ok=true decision from control authorizes a client. Any
// timeout, transport error, malformed response or non-200 status denies.
// Credentials are never logged, never cached and never written to disk.
package authserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/authclient"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
)

// Protocol identifiers passed to control /internal/v1/egress/auth.
const (
	ProtocolHY2   = "hy2"
	ProtocolSocks = "socks5"
)

// Field length bounds for credential material.
const (
	MaxUsernameLen = 128
	MaxPasswordLen = 512
)

// Decision is the outcome of an authorization check.
type Decision struct {
	Allowed    bool
	DeviceID   string
	Epoch      int64
	Generation int64
}

// SessionID is local to the proxies. A delayed kick must not end a fresh
// connection after a password rotation or a rapid disable/enable.
func (d Decision) SessionID() string {
	if d.Generation > 0 {
		return fmt.Sprintf("%s~%d", d.DeviceID, d.Generation)
	}
	return d.DeviceID
}

// Authorizer verifies a proxy credential. It must fail closed.
type Authorizer interface {
	Authorize(ctx context.Context, protocol, username, password string) (Decision, error)
}

// ControlAPI is the subset of authclient.Client used by ControlAuthorizer.
type ControlAPI interface {
	Auth(ctx context.Context, protocol, username, password string) (authclient.AuthResult, error)
}

// ControlAuthorizer delegates every decision to the control plane.
type ControlAuthorizer struct {
	API ControlAPI
}

// Authorize calls control and allows only a 200/ok=true answer for the
// requested protocol with a non-empty device id.
func (c *ControlAuthorizer) Authorize(ctx context.Context, protocol, username, password string) (Decision, error) {
	if c.API == nil {
		return Decision{}, errors.New("auth: control API not configured")
	}
	want := ProtocolHY2
	if protocol == ProtocolSocks {
		want = ProtocolSocks
	} else if protocol != ProtocolHY2 {
		return Decision{}, fmt.Errorf("auth: unsupported protocol %q", protocol)
	}
	res, err := c.API.Auth(ctx, want, username, password)
	if err != nil {
		return Decision{}, err
	}
	if !res.OK {
		return Decision{Allowed: false}, nil
	}
	if res.DeviceID == "" {
		// Defensive: a malformed positive answer must not authorize.
		return Decision{}, errors.New("auth: control allowed without device_id")
	}
	return Decision{Allowed: true, DeviceID: res.DeviceID, Epoch: res.Epoch, Generation: res.Generation}, nil
}

// Observer receives auth outcome counters. Implementations must be safe for
// concurrent use.
type Observer interface {
	AuthAttempt(protocol, outcome string, latency time.Duration)
}

// Outcomes recorded with Observer.
const (
	OutcomeAllowed  = "allowed"
	OutcomeDenied   = "denied"
	OutcomeError    = "error"
	OutcomeRejected = "bad_request"
)

// ServerLimits configures HTTP body limits for the auth adapter.
type ServerLimits struct {
	MaxBody    int64
	MaxUserLen int
	MaxPassLen int
	// Timeout bounds one authorization call (must be <= control timeout + slack).
	Timeout time.Duration
}

// maxRejectBodyDrain bounds how much of a rejected request body the server
// may discard so a local HTTP client can finish writing a small malformed
// request and observe the deterministic rejection response. Bodies above this
// bound are rejected without draining; the connection may close early, which
// is still fail-closed because authorization is never attempted.
const maxRejectBodyDrain = 64 << 10

func drainRejectedRequestBody(r *http.Request) {
	if r.ContentLength <= 0 || r.ContentLength > maxRejectBodyDrain {
		return
	}
	_, _ = io.CopyN(io.Discard, r.Body, r.ContentLength)
}

// DefaultLimits returns the protocol limits (body 1..4096 bytes).
func DefaultLimits() ServerLimits {
	return ServerLimits{MaxBody: 4096, MaxUserLen: MaxUsernameLen, MaxPassLen: MaxPasswordLen, Timeout: 2 * time.Second}
}

// AuthHTTPServer serves POST /auth/hy2 and POST /auth/socks over a Unix socket.
type AuthHTTPServer struct {
	Authorizer Authorizer
	Observer   Observer
	Logger     *logx.Logger
	Limits     ServerLimits
}

// NewAuthHTTPServer builds the auth adapter HTTP handler.
func NewAuthHTTPServer(authorizer Authorizer, observer Observer, logger *logx.Logger, limits ServerLimits) *AuthHTTPServer {
	if logger == nil {
		logger = logx.New(nil, "egress-ctl", logx.LevelInfo)
	}
	if limits.MaxBody <= 0 {
		limits.MaxBody = 4096
	}
	if limits.MaxBody > 4096 {
		limits.MaxBody = 4096
	}
	if limits.MaxUserLen <= 0 {
		limits.MaxUserLen = MaxUsernameLen
	}
	if limits.MaxPassLen <= 0 {
		limits.MaxPassLen = MaxPasswordLen
	}
	if limits.Timeout <= 0 {
		limits.Timeout = 2 * time.Second
	}
	return &AuthHTTPServer{Authorizer: authorizer, Observer: observer, Logger: logger, Limits: limits}
}

type authRequestBody struct {
	Protocol string `json:"protocol"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type authResponseBody struct {
	OK bool   `json:"ok"`
	ID string `json:"id,omitempty"`
}

// NewServeMux returns the HTTP mux with exactly two POST routes.
func (s *AuthHTTPServer) NewServeMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/auth/hy2", s.handle(ProtocolHY2))
	mux.HandleFunc("/auth/socks", s.handle(ProtocolSocks))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, authResponseBody{OK: false})
	})
	return mux
}

// HTTPHandler returns the handler with method enforcement.
func (s *AuthHTTPServer) HTTPHandler() http.Handler {
	mux := s.NewServeMux()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/hy2" && r.URL.Path != "/auth/socks" {
			writeJSON(w, http.StatusNotFound, authResponseBody{OK: false})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, authResponseBody{OK: false})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// NewHTTPServer returns an http.Server with conservative timeouts for use with
// a Unix listener. net/http's own error log is discarded so malformed request
// lines (which could contain credential-like text from a misbehaving client)
// are never written to stderr.
func (s *AuthHTTPServer) NewHTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.HTTPHandler(),
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       3 * time.Second,
		WriteTimeout:      3 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 * 1024,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

func (s *AuthHTTPServer) handle(pathProtocol string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		protocol := protocolLabel(pathProtocol)

		reject := func(status int, outcome string) {
			drainRejectedRequestBody(r)
			s.record(pathProtocol, outcome, start)
			writeJSON(w, status, authResponseBody{OK: false})
		}

		// Strict transport/body constraints: JSON only, Content-Length in
		// 1..MaxBody, no chunked transfer encoding, no content encoding.
		if len(r.TransferEncoding) > 0 {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}
		if ce := r.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
			reject(http.StatusUnsupportedMediaType, OutcomeRejected)
			return
		}
		ct := r.Header.Get("Content-Type")
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json") {
			reject(http.StatusUnsupportedMediaType, OutcomeRejected)
			return
		}
		if r.ContentLength <= 0 || r.ContentLength > s.Limits.MaxBody {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.Limits.MaxBody))
		if err != nil || len(body) == 0 {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}

		var req authRequestBody
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}
		if dec.More() {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}
		// Reject trailing data after the JSON object.
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}
		if req.Protocol != pathProtocol {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}
		if !validUsername(req.Username) || !validSecret(req.Password, s.Limits.MaxPassLen) {
			reject(http.StatusBadRequest, OutcomeRejected)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), s.Limits.Timeout)
		defer cancel()
		decCh := make(chan struct {
			d   Decision
			err error
		}, 1)
		go func() {
			d, aerr := s.Authorizer.Authorize(ctx, pathProtocol, req.Username, req.Password)
			decCh <- struct {
				d   Decision
				err error
			}{d, aerr}
		}()
		var res struct {
			d   Decision
			err error
		}
		select {
		case res = <-decCh:
		case <-ctx.Done():
			res.err = ctx.Err()
		}
		if res.err != nil {
			// Fail closed. Log only the protocol and error class, never the
			// credential.
			s.Logger.Warn("auth denied: control check failed", "protocol", protocol, "error", res.err.Error())
			s.record(pathProtocol, OutcomeError, start)
			writeJSON(w, http.StatusOK, authResponseBody{OK: false})
			return
		}
		if !res.d.Allowed {
			s.record(pathProtocol, OutcomeDenied, start)
			s.Logger.Info("auth denied", "protocol", protocol)
			writeJSON(w, http.StatusOK, authResponseBody{OK: false})
			return
		}
		s.record(pathProtocol, OutcomeAllowed, start)
		s.Logger.Info("auth allowed", "protocol", protocol, "device_id", res.d.DeviceID, "epoch", res.d.Epoch)
		writeJSON(w, http.StatusOK, authResponseBody{OK: true, ID: res.d.SessionID()})
	}
}

func protocolLabel(p string) string {
	if p == ProtocolSocks {
		return "socks"
	}
	return p
}

func (s *AuthHTTPServer) record(protocol, outcome string, start time.Time) {
	if s.Observer != nil {
		s.Observer.AuthAttempt(protocolLabel(protocol), outcome, time.Since(start))
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// validUsername accepts 1..max printable non-space ASCII characters.
func validUsername(u string) bool {
	return validTokenish(u, MaxUsernameLen)
}

func validSecret(p string, max int) bool {
	return validTokenish(p, max)
}

func validTokenish(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// ParseHY2AuthString splits the Hysteria auth string "<device_id>:<credential>"
// (docs/design/03 §3.2: HY2 password is device_id + ":" + credential).
func ParseHY2AuthString(auth string) (username, password string, ok bool) {
	idx := strings.IndexByte(auth, ':')
	if idx <= 0 || idx == len(auth)-1 {
		return "", "", false
	}
	username, password = auth[:idx], auth[idx+1:]
	if !validUsername(username) || !validSecret(password, MaxPasswordLen) {
		return "", "", false
	}
	if strings.ContainsAny(password, "\r\n") {
		return "", "", false
	}
	return username, password, true
}

// AutoApprove is an Authorizer for tests only. Production wiring always uses
// ControlAuthorizer.
type AutoApprove struct {
	DeviceID string
}

// Authorize implements Authorizer (tests only).
func (a AutoApprove) Authorize(context.Context, string, string, string) (Decision, error) {
	id := a.DeviceID
	if id == "" {
		id = "device-test"
	}
	return Decision{Allowed: true, DeviceID: id}, nil
}
