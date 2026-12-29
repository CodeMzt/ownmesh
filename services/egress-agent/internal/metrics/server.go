package metrics

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/logx"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/stats"
)

// CertReloader serves the metrics certificate and supports reloading it after
// same-key renewal.
type CertReloader struct {
	mu       sync.RWMutex
	certFile string
	keyFile  string
	cert     *tls.Certificate
}

// NewCertReloader loads the initial certificate/key pair.
func NewCertReloader(certFile, keyFile string) (*CertReloader, error) {
	r := &CertReloader{certFile: certFile, keyFile: keyFile}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload re-reads the certificate and key files.
func (r *CertReloader) Reload() error {
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("metrics: load TLS pair: %w", err)
	}
	r.mu.Lock()
	r.cert = &cert
	r.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, errors.New("metrics: no certificate loaded")
	}
	return r.cert, nil
}

// Leaf returns the currently loaded leaf certificate.
func (r *CertReloader) Leaf() (*x509.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil || len(r.cert.Certificate) == 0 {
		return nil, errors.New("metrics: no certificate loaded")
	}
	return x509.ParseCertificate(r.cert.Certificate[0])
}

// TokenAuthorized reports whether the Authorization header carries one of the
// configured bearer tokens. Tokens are compared in constant time via SHA-256
// digests and every configured token is checked (no early exit).
func TokenAuthorized(header string, tokens []string) bool {
	const prefix = "Bearer "
	if len(tokens) == 0 || !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := strings.TrimSpace(header[len(prefix):])
	if provided == "" {
		return false
	}
	ph := sha256.Sum256([]byte(provided))
	var match int
	for _, t := range tokens {
		th := sha256.Sum256([]byte(t))
		match |= subtle.ConstantTimeCompare(ph[:], th[:])
	}
	return match == 1
}

// ServerConfig configures the HTTPS metrics/health server.
type ServerConfig struct {
	// Bind is the validated ip:port (adopted overlay address or, in tests,
	// loopback). It is re-validated here so a wildcard bind can never happen.
	Bind            string
	CertFile        string
	KeyFile         string
	MetricsTokens   []string
	Kick            func(context.Context, []string) error
	Registry        *Registry
	Logger          *logx.Logger
	Version         string
	Now             func() time.Time
	OverlayPrefixes []netip.Prefix
}

// Server is the egress-ctl metrics/health HTTPS server.
type Server struct {
	cfg       ServerConfig
	reloader  *CertReloader
	tlsConfig *tls.Config
	http      *http.Server
	log       *logx.Logger
	now       func() time.Time

	mu       sync.Mutex
	ln       net.Listener
	serving  bool
	stopOnce sync.Once
}

// NewServer validates cfg and builds the server (not yet listening).
func NewServer(cfg ServerConfig) (*Server, error) {
	hostStr, _, err := net.SplitHostPort(cfg.Bind)
	if err != nil {
		return nil, fmt.Errorf("metrics: invalid bind address %q: %v", cfg.Bind, err)
	}
	ip := net.ParseIP(hostStr)
	if ip == nil {
		return nil, fmt.Errorf("metrics: bind host %q must be an IP literal", hostStr)
	}
	if ip.IsUnspecified() {
		return nil, fmt.Errorf("metrics: refusing wildcard bind %q (adopted overlay address required)", cfg.Bind)
	}
	if !ip.IsLoopback() {
		// Non-loopback binds must be an adopted overlay address inside the
		// canonical OwnMesh overlay ranges; public/private/LAN binds are refused.
		if !isOverlayIP(ip) {
			return nil, fmt.Errorf("metrics: bind %q is neither an OwnMesh overlay address nor loopback", cfg.Bind)
		}
		if len(cfg.OverlayPrefixes) > 0 {
			addr, _ := netip.AddrFromSlice(ip)
			addr = addr.Unmap()
			ok := false
			for _, p := range cfg.OverlayPrefixes {
				if p.Contains(addr) {
					ok = true
					break
				}
			}
			if !ok {
				return nil, fmt.Errorf("metrics: bind %q is outside the configured overlay prefixes", cfg.Bind)
			}
		}
	}
	if len(cfg.MetricsTokens) == 0 {
		return nil, errors.New("metrics: at least one metrics token is required")
	}
	if cfg.Registry == nil {
		return nil, errors.New("metrics: registry is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = logx.New(nil, "egress-ctl", logx.LevelInfo)
	}
	reloader, err := NewCertReloader(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	s := &Server{cfg: cfg, reloader: reloader, log: logger, now: now}
	s.tlsConfig = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: reloader.GetCertificate,
	}
	s.http = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		TLSConfig:         s.tlsConfig,
		// Discard net/http's built-in error log (handshake errors etc.); the
		// registry/server exposes health through /metrics instead of stderr noise.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return s, nil
}

// isOverlayIP reports whether ip is inside the canonical OwnMesh overlay ranges.
func isOverlayIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.MustParsePrefix("100.64.0.0/10").Contains(addr)
	}
	return netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(addr)
}

// ReloadCert reloads the TLS certificate from disk (after renewal).
func (s *Server) ReloadCert() error { return s.reloader.Reload() }

// Leaf returns the currently served metrics certificate.
func (s *Server) Leaf() (*x509.Certificate, error) { return s.reloader.Leaf() }

// Handler returns the HTTP handler (exposed for tests).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/traffic", s.handleTraffic)
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not_found")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/kick" {
			s.handleKick(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

var sessionID = regexp.MustCompile("^dev_[a-zA-Z0-9_-]{1,96}(~[1-9][0-9]{0,18})?$")

func (s *Server) handleKick(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !s.requireMetricsToken(w, r) {
		return
	}
	var ids []string
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil || json.Unmarshal(body, &ids) != nil || len(ids) == 0 || len(ids) > 64 {
		writeJSONError(w, http.StatusBadRequest, "invalid_kick")
		return
	}
	for _, id := range ids {
		if !sessionID.MatchString(id) {
			writeJSONError(w, http.StatusBadRequest, "invalid_kick")
			return
		}
	}
	if s.cfg.Kick == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "kick_unavailable")
		return
	}
	if err := s.cfg.Kick(r.Context(), ids); errors.Is(err, stats.ErrKickPending) {
		writeJSONError(w, http.StatusAccepted, "kick_pending")
		return
	} else if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "kick_unconfirmed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, "{\"ok\":true}")
}

func (s *Server) requireMetricsToken(w http.ResponseWriter, r *http.Request) bool {
	if TokenAuthorized(r.Header.Get("Authorization"), s.cfg.MetricsTokens) {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="ownmesh-egress-metrics"`)
	w.Header().Set("Cache-Control", "no-store")
	writeJSONError(w, http.StatusUnauthorized, "unauthorized")
	return false
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.requireMetricsToken(w, r) {
		return
	}
	body := s.cfg.Registry.Render()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(body))
	}
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	if !s.requireMetricsToken(w, r) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if s.cfg.Registry.State == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "traffic_unavailable")
		return
	}
	pkt, err := s.cfg.Registry.State.TrafficPacket(s.now())
	if err != nil {
		if errors.Is(err, stats.ErrNoSamples) {
			writeJSONError(w, http.StatusServiceUnavailable, "no_samples_yet")
			return
		}
		writeJSONError(w, http.StatusServiceUnavailable, "traffic_unavailable")
		return
	}
	if pkt.Earlier == nil {
		pkt.Earlier = []stats.Sample{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(pkt)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Lightweight liveness: no token, no dependency checks, no secrets.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "ok",
			"service": "egress-ctl",
			"version": s.cfg.Version,
		})
	}
}

// Listen binds the configured address (TLS handshake happens per connection).
func (s *Server) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return errors.New("metrics: already listening")
	}
	ln, err := net.Listen("tcp", s.cfg.Bind)
	if err != nil {
		return fmt.Errorf("metrics: listen %s: %w", s.cfg.Bind, err)
	}
	s.ln = ln
	return nil
}

// Addr returns the bound listener address (after Listen).
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Serve accepts TLS connections until Shutdown. It calls Listen if needed.
func (s *Server) Serve() error {
	s.mu.Lock()
	if s.ln == nil {
		ln, err := net.Listen("tcp", s.cfg.Bind)
		if err != nil {
			s.mu.Unlock()
			return fmt.Errorf("metrics: listen %s: %w", s.cfg.Bind, err)
		}
		s.ln = ln
	}
	ln := s.ln
	s.serving = true
	s.mu.Unlock()
	tlsLn := tls.NewListener(ln, s.tlsConfig)
	err := s.http.Serve(tlsLn)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	var err error
	s.stopOnce.Do(func() { err = s.http.Shutdown(ctx) })
	return err
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// ServePprof starts an optional admin pprof listener. The bind address must be
// loopback; pprof is disabled unless explicitly configured.
func ServePprof(ctx context.Context, bind string, logger *logx.Logger) error {
	host, _, err := net.SplitHostPort(bind)
	if err != nil {
		return fmt.Errorf("pprof: invalid bind %q: %v", bind, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("pprof: bind %q must be loopback", bind)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	ln, err := net.Listen("tcp", bind)
	if err != nil {
		return fmt.Errorf("pprof: listen %q: %w", bind, err)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	go func() {
		<-ctx.Done()
		shctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shctx)
	}()
	if logger != nil {
		logger.Info("pprof admin listener enabled (loopback only)", "bind", ln.Addr().String())
	}
	go func() {
		if serr := srv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) && logger != nil {
			logger.Warn("pprof listener stopped", "error", serr.Error())
		}
	}()
	return nil
}
