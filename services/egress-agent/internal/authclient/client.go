// Package authclient is the HTTP client egress-ctl uses to talk to the
// control-plane egress-service endpoints (/internal/v1/egress/auth,
// /register, /tls).
//
// The client is fail closed: only HTTP 200 with a well-formed body is a
// success, redirects are never followed, proxy environment variables are
// ignored, responses are size-capped and credentials/tokens are never logged.
package authclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Paths of the control-plane egress-service endpoints.
const (
	PathAuth     = "/internal/v1/egress/auth"
	PathRegister = "/internal/v1/egress/register"
	PathTLS      = "/internal/v1/egress/tls"

	maxResponseBytes = 64 * 1024
)

// Options configures a Client. BaseURL must already be validated
// (config.ValidateControlBaseURL).
type Options struct {
	BaseURL        string
	ServiceToken   string
	AuthTimeout    time.Duration
	RequestTimeout time.Duration
	CAFile         string
	ServerName     string
	UserAgent      string
	RetryMin       time.Duration
	RetryMax       time.Duration
	// DialContext overrides the dialer (tests: map internal.<domain> to a
	// local listener). The production dialer has no proxy and bounded
	// keep-alive settings.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Client is a safe, bounded control-plane client.
type Client struct {
	baseURL        string
	serviceToken   string
	authTimeout    time.Duration
	requestTimeout time.Duration
	userAgent      string
	httpClient     *http.Client
}

// New builds a Client from options.
func New(opts Options) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		return nil, errors.New("authclient: base URL required")
	}
	if _, err := url.Parse(base); err != nil {
		return nil, fmt.Errorf("authclient: invalid base URL: %v", err)
	}
	if opts.ServiceToken == "" {
		return nil, errors.New("authclient: service token required")
	}
	authTimeout := opts.AuthTimeout
	if authTimeout <= 0 {
		authTimeout = time.Second
	}
	reqTimeout := opts.RequestTimeout
	if reqTimeout <= 0 {
		reqTimeout = 5 * time.Second
	}
	transport := &http.Transport{
		Proxy:                 nil, // never honour HTTP_PROXY/HTTPS_PROXY
		DialContext:           opts.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: reqTimeout,
		ExpectContinueTimeout: time.Second,
	}
	if transport.DialContext == nil {
		dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
		transport.DialContext = dialer.DialContext
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		pemData, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("authclient: read ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("authclient: ca_file contains no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if opts.ServerName != "" {
		tlsCfg.ServerName = opts.ServerName
	}
	transport.TLSClientConfig = tlsCfg

	ua := opts.UserAgent
	if ua == "" {
		ua = "ownmesh-egress-ctl"
	}
	hc := &http.Client{
		Transport: transport,
		// Redirects are never followed: a 3xx is an error.
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{
		baseURL:        base,
		serviceToken:   opts.ServiceToken,
		authTimeout:    authTimeout,
		requestTimeout: reqTimeout,
		userAgent:      ua,
		httpClient:     hc,
	}, nil
}

// APIError is returned for non-200 responses. It never contains request
// credentials or response bodies (only a bounded, scrubbed detail).
type APIError struct {
	Status int
	Code   string
	Path   string
	Detail string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("control-plane %s returned HTTP %d (%s)", e.Path, e.Status, e.Code)
	}
	return fmt.Sprintf("control-plane %s returned HTTP %d", e.Path, e.Status)
}

// ErrMalformedResponse marks a 200 response with an invalid body.
var ErrMalformedResponse = errors.New("authclient: malformed control-plane response")

// AuthRequest is the body of POST /internal/v1/egress/auth.
type AuthRequest struct {
	Protocol string `json:"protocol"` // "hy2" | "socks5"
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthResult is the bounded control-plane authorization decision.
type AuthResult struct {
	OK         bool   `json:"ok"`
	DeviceID   string `json:"device_id"`
	Epoch      int64  `json:"epoch"`
	Generation int64  `json:"-"`
	Quota      any    `json:"quota,omitempty"`
}

// Auth calls the egress auth endpoint. A 200 response with ok=false is a
// normal deny (result.OK=false, err=nil). Any transport error, timeout,
// non-200 status or malformed body returns an error and the caller must deny.
func (c *Client) Auth(ctx context.Context, protocol, username, password string) (AuthResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.authTimeout)
	defer cancel()
	reqBody := AuthRequest{Protocol: protocol, Username: username, Password: password}
	var res AuthResult
	if err := c.postJSON(ctx, PathAuth, reqBody, &res, c.authTimeout); err != nil {
		return AuthResult{}, err
	}
	if res.OK && res.DeviceID == "" {
		return AuthResult{}, fmt.Errorf("%w: ok=true without device_id", ErrMalformedResponse)
	}
	return res, nil
}

// Addresses is the adopted overlay address pair submitted at registration.
type Addresses struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6,omitempty"`
}

// RegisterRequest is the body of POST /internal/v1/egress/register.
type RegisterRequest struct {
	JoinToken      string    `json:"join_token"`
	NodeID         string    `json:"node_id"`
	Addresses      Addresses `json:"addresses"`
	MetricsPort    int       `json:"metrics_port"`
	SPKISHA256     string    `json:"spki_sha256"`
	CertificatePEM string    `json:"certificate_pem"`
	Transport      string    `json:"transport,omitempty"`
}

// RegisterResult is the body returned by /internal/v1/egress/register.
type RegisterResult struct {
	Phase           string `json:"phase"`
	SubscriptionRev int64  `json:"subscription_rev"`
	MetricsURL      string `json:"metrics_url"`
}

// Register performs the authenticated egress registration.
func (c *Client) Register(ctx context.Context, req RegisterRequest) (RegisterResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	var res RegisterResult
	if err := c.postJSON(ctx, PathRegister, req, &res, c.requestTimeout); err != nil {
		return RegisterResult{}, err
	}
	if res.Phase != "active" {
		return RegisterResult{}, fmt.Errorf("%w: registration returned phase %q", ErrMalformedResponse, res.Phase)
	}
	return res, nil
}

// tlsRequest is the body of POST /internal/v1/egress/tls.
type tlsRequest struct {
	Action     string `json:"action"` // stage | retire
	SPKISHA256 string `json:"spki_sha256"`
}

// TLSResult is the body returned by /internal/v1/egress/tls.
type TLSResult struct {
	PinSet          []string `json:"pin_set"`
	SubscriptionRev int64    `json:"subscription_rev"`
}

// TLSStage adds pin to the control-plane subscription pin set.
func (c *Client) TLSStage(ctx context.Context, pin string) (TLSResult, error) {
	return c.tlsAction(ctx, "stage", pin)
}

// TLSRetire removes pin from the control-plane subscription pin set.
func (c *Client) TLSRetire(ctx context.Context, pin string) (TLSResult, error) {
	return c.tlsAction(ctx, "retire", pin)
}

func (c *Client) tlsAction(ctx context.Context, action, pin string) (TLSResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	var res TLSResult
	if err := c.postJSON(ctx, PathTLS, tlsRequest{Action: action, SPKISHA256: pin}, &res, c.requestTimeout); err != nil {
		return TLSResult{}, err
	}
	if res.PinSet == nil {
		return TLSResult{}, fmt.Errorf("%w: tls %s response missing pin_set", ErrMalformedResponse, action)
	}
	return res, nil
}

// postJSON sends body as JSON with bearer authentication and decodes a bounded
// JSON response into out.
func (c *Client) postJSON(ctx context.Context, path string, body any, out any, timeout time.Duration) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("authclient: marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("authclient: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Authorization", "Bearer "+c.serviceToken)
	// Deliberately no X-Forwarded-* and no cookies.

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("authclient: %s timed out after %s", path, timeout)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("authclient: %s timed out after %s", path, timeout)
		}
		return fmt.Errorf("authclient: %s request failed: %v", path, scrubTransportError(err))
	}
	defer resp.Body.Close()
	limited := io.LimitReader(resp.Body, maxResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("authclient: read %s response: %v", path, err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("authclient: %s response exceeds %d bytes", path, maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		apiErr := &APIError{Status: resp.StatusCode, Path: path}
		var problem struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		if json.Unmarshal(data, &problem) == nil {
			apiErr.Code = sanitizeCode(problem.Code)
		}
		return apiErr
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("%w: empty body", ErrMalformedResponse)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("%w: %v", ErrMalformedResponse, err)
	}
	if result, ok := out.(*AuthResult); ok && result.OK {
		// Legacy control planes do not tag their proxy sessions.
		if raw := resp.Header.Get("X-OwnMesh-Egress-Generation"); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 1 {
				return ErrMalformedResponse
			}
			result.Generation = n
		}
	}
	// Reject trailing garbage after the first JSON value.
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrMalformedResponse)
	}
	return nil
}

// scrubTransportError keeps URL/userinfo out of transport errors.
func scrubTransportError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "timeout"
		}
		return ue.Err.Error()
	}
	return err.Error()
}

func sanitizeCode(code string) string {
	if len(code) > 64 {
		code = code[:64]
	}
	for _, r := range code {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return ""
		}
	}
	return code
}
