// Package config loads and validates the host-agent JSON configuration file.
package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"ownmesh/services/host-agent/internal/canonjson"
)

// KeyObject is an announced host-policy or password-ticket public key.
type KeyObject struct {
	Kid       string `json:"kid"`
	Purpose   string `json:"purpose"`
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// InitialPins are installation-time trust pins, used only on genuine first
// boot when no persisted policy-keys.json (or initialization marker) exists.
type InitialPins struct {
	HostPolicyKeys     []KeyObject `json:"host_policy_keys"`
	PasswordTicketKeys []KeyObject `json:"password_ticket_keys"`
}

// Config is the on-disk host-agent configuration. Durations are strings such
// as "15s" or "3m"; parsed values are stored in the non-serialized fields.
type Config struct {
	Listen          string      `json:"listen"`
	HostKeyPath     string      `json:"host_key_path"`
	StateDir        string      `json:"state_dir"`
	PolicyKeysFile  string      `json:"policy_keys_file,omitempty"`
	InternalOrigin  string      `json:"internal_origin"`
	InternalAddress *netip.Addr `json:"internal_address,omitempty"`
	TargetID        string      `json:"target_id"`
	TargetName      string      `json:"target_name"`
	AuditFile       string      `json:"audit_file,omitempty"`
	VNCBackend      string      `json:"vnc_backend"`
	VNCPasswordFile string      `json:"vnc_password_file,omitempty"`
	FilesRoot       string      `json:"files_root"`
	FilesAccount    string      `json:"files_account,omitempty"`
	ClipboardHelper string      `json:"clipboard_helper,omitempty"`
	RotateHelper    string      `json:"rotate_helper,omitempty"`
	InitialPins     InitialPins `json:"initial_pins"`

	PollInterval        string `json:"poll_interval,omitempty"`
	MaxPolicyTTL        string `json:"max_policy_ttl,omitempty"`
	WallSkew            string `json:"wall_skew,omitempty"`
	MaxConnections      int    `json:"max_connections,omitempty"`
	HandshakeTimeout    string `json:"handshake_timeout,omitempty"`
	IdleTimeout         string `json:"idle_timeout,omitempty"`
	MaxSessionDuration  string `json:"max_session_duration,omitempty"`
	MaxTransferBytes    int64  `json:"max_transfer_bytes,omitempty"`
	TransferTTL         string `json:"transfer_ttl,omitempty"`
	MaxActiveTransfers  int    `json:"max_active_transfers,omitempty"`
	MaxClipboardBytes   int    `json:"max_clipboard_bytes,omitempty"`
	MaxSFTPReadBytes    int    `json:"max_sftp_read_bytes,omitempty"`
	MaxPolicyBodyBytes  int64  `json:"max_policy_body_bytes,omitempty"`
	PolicyHTTPTimeout   string `json:"policy_http_timeout,omitempty"`
	AllowInsecureTarget bool   `json:"allow_insecure_internal_origin,omitempty"`

	// Parsed values (not serialized).
	Poll               time.Duration `json:"-"`
	PolicyTTL          time.Duration `json:"-"`
	Skew               time.Duration `json:"-"`
	Handshake          time.Duration `json:"-"`
	Idle               time.Duration `json:"-"`
	SessionMax         time.Duration `json:"-"`
	TransferLifetime   time.Duration `json:"-"`
	PolicyHTTPDeadline time.Duration `json:"-"`
}

const (
	DefaultPollInterval  = 15 * time.Second
	MaxPollInterval      = 30 * time.Second
	DefaultPolicyTTL     = 120 * time.Second
	AbsMaxPolicyTTL      = 300 * time.Second
	DefaultWallSkew      = 5 * time.Minute
	DefaultMaxConns      = 8
	DefaultHandshake     = 10 * time.Second
	DefaultIdle          = 3 * time.Minute
	DefaultSessionMax    = 8 * time.Hour
	DefaultTransferTTL   = 24 * time.Hour
	DefaultMaxTransfers  = 2
	DefaultMaxClipboard  = 65536
	DefaultMaxSFTPRead   = 1 << 20
	DefaultMaxPolicyBody = 1 << 20
	DefaultPolicyHTTP    = 15 * time.Second
	DefaultMaxTransferSz = int64(64) << 30
)

var (
	deviceIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	deviceNmRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
)

// Load reads, strictly decodes, applies defaults, resolves relative paths
// against the config file directory, and validates the configuration.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, fmt.Errorf("config: %s must be a regular file <= 1 MiB", abs)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := canonjson.DecodeStrict(data, cfg); err != nil {
		return nil, fmt.Errorf("config: parse %s: %w", abs, err)
	}
	base := filepath.Dir(abs)
	cfg.resolvePaths(base)
	if err := cfg.Finalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) resolvePaths(base string) {
	absOr := func(p string) string {
		if p == "" {
			return ""
		}
		if filepath.IsAbs(p) {
			return filepath.Clean(p)
		}
		return filepath.Join(base, p)
	}
	c.HostKeyPath = absOr(c.HostKeyPath)
	c.StateDir = absOr(c.StateDir)
	c.PolicyKeysFile = absOr(c.PolicyKeysFile)
	c.AuditFile = absOr(c.AuditFile)
	c.VNCPasswordFile = absOr(c.VNCPasswordFile)
	c.ClipboardHelper = absOr(c.ClipboardHelper)
	c.RotateHelper = absOr(c.RotateHelper)
	c.FilesRoot = absOr(c.FilesRoot)
}

func parseDur(name, s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("config: invalid %s: %w", name, err)
	}
	return d, nil
}

// Finalize applies defaults and validates all fields.
func (c *Config) Finalize() error {
	if c.Listen == "" {
		return fmt.Errorf("config: listen is required")
	}
	if host, port, err := net.SplitHostPort(c.Listen); err != nil || host == "" || port == "" {
		return fmt.Errorf("config: listen must be host:port, got %q", c.Listen)
	}
	if c.TargetID == "" || !deviceIDRe.MatchString(c.TargetID) {
		return fmt.Errorf("config: invalid target_id %q", c.TargetID)
	}
	if c.TargetName == "" || !deviceNmRe.MatchString(c.TargetName) {
		return fmt.Errorf("config: invalid target_name %q", c.TargetName)
	}
	if c.InternalOrigin == "" {
		return fmt.Errorf("config: internal_origin is required")
	}
	u, err := url.Parse(c.InternalOrigin)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("config: internal_origin must be an http(s) origin without query, fragment, or userinfo")
	}
	if ip := c.InternalAddress; ip != nil {
		if u.Scheme != "https" || !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("config: internal_address requires an IP address without a port or zone and an HTTPS internal_origin")
		}
	}
	if u.Scheme == "http" && !c.AllowInsecureTarget {
		// Plain http is only permitted for loopback test/dev usage or with
		// the explicit allow_insecure_internal_origin flag.
		h := u.Hostname()
		if h != "127.0.0.1" && h != "::1" && h != "localhost" {
			return fmt.Errorf("config: internal_origin must use https (set allow_insecure_internal_origin only for testing)")
		}
	}
	if c.TargetName == "" {
		return fmt.Errorf("config: target_name is required")
	}
	if c.HostKeyPath == "" {
		return fmt.Errorf("config: host_key_path is required")
	}
	if c.StateDir == "" {
		return fmt.Errorf("config: state_dir is required")
	}
	if c.PolicyKeysFile == "" {
		c.PolicyKeysFile = DefaultPolicyKeysPath(c.StateDir)
	}
	if c.VNCBackend == "" {
		return fmt.Errorf("config: vnc_backend is required")
	}
	if err := validateBackend(c.VNCBackend); err != nil {
		return err
	}
	if c.FilesRoot == "" {
		return fmt.Errorf("config: files_root is required")
	}
	if !filepath.IsAbs(c.FilesRoot) {
		return fmt.Errorf("config: files_root must be absolute")
	}
	if c.FilesAccount == "" {
		c.FilesAccount = c.TargetID
	}
	if c.Poll, err = parseDur("poll_interval", c.PollInterval, DefaultPollInterval); err != nil {
		return err
	}
	if c.Poll <= 0 || c.Poll > MaxPollInterval {
		return fmt.Errorf("config: poll_interval must be > 0 and <= %s, got %s", MaxPollInterval, c.Poll)
	}
	if c.PolicyTTL, err = parseDur("max_policy_ttl", c.MaxPolicyTTL, DefaultPolicyTTL); err != nil {
		return err
	}
	if c.PolicyTTL <= 0 || c.PolicyTTL > AbsMaxPolicyTTL {
		return fmt.Errorf("config: max_policy_ttl must be > 0 and <= %s, got %s", AbsMaxPolicyTTL, c.PolicyTTL)
	}
	if c.Skew, err = parseDur("wall_skew", c.WallSkew, DefaultWallSkew); err != nil {
		return err
	}
	if c.Skew < 0 || c.Skew > 10*time.Minute {
		return fmt.Errorf("config: wall_skew must be between 0 and 10m")
	}
	if c.Handshake, err = parseDur("handshake_timeout", c.HandshakeTimeout, DefaultHandshake); err != nil {
		return err
	}
	if c.Handshake <= 0 || c.Handshake > 2*time.Minute {
		return fmt.Errorf("config: handshake_timeout out of range")
	}
	if c.Idle, err = parseDur("idle_timeout", c.IdleTimeout, DefaultIdle); err != nil {
		return err
	}
	if c.Idle <= 0 || c.Idle > time.Hour {
		return fmt.Errorf("config: idle_timeout out of range")
	}
	if c.SessionMax, err = parseDur("max_session_duration", c.MaxSessionDuration, DefaultSessionMax); err != nil {
		return err
	}
	if c.SessionMax <= 0 || c.SessionMax > 24*time.Hour {
		return fmt.Errorf("config: max_session_duration out of range")
	}
	if c.TransferLifetime, err = parseDur("transfer_ttl", c.TransferTTL, DefaultTransferTTL); err != nil {
		return err
	}
	if c.TransferLifetime <= 0 || c.TransferLifetime > 30*24*time.Hour {
		return fmt.Errorf("config: transfer_ttl out of range")
	}
	if c.PolicyHTTPDeadline, err = parseDur("policy_http_timeout", c.PolicyHTTPTimeout, DefaultPolicyHTTP); err != nil {
		return err
	}
	if c.PolicyHTTPDeadline <= 0 || c.PolicyHTTPDeadline > time.Minute {
		return fmt.Errorf("config: policy_http_timeout out of range")
	}
	if c.MaxConnections == 0 {
		c.MaxConnections = DefaultMaxConns
	}
	if c.MaxConnections < 1 || c.MaxConnections > 64 {
		return fmt.Errorf("config: max_connections out of range")
	}
	if c.MaxTransferBytes == 0 {
		c.MaxTransferBytes = DefaultMaxTransferSz
	}
	if c.MaxTransferBytes < 0 || c.MaxTransferBytes > int64(1)<<50 {
		return fmt.Errorf("config: max_transfer_bytes out of range")
	}
	if c.MaxActiveTransfers == 0 {
		c.MaxActiveTransfers = DefaultMaxTransfers
	}
	if c.MaxActiveTransfers < 1 || c.MaxActiveTransfers > 32 {
		return fmt.Errorf("config: max_active_transfers out of range")
	}
	if c.MaxClipboardBytes == 0 {
		c.MaxClipboardBytes = DefaultMaxClipboard
	}
	if c.MaxClipboardBytes < 1024 || c.MaxClipboardBytes > 1<<20 {
		return fmt.Errorf("config: max_clipboard_bytes out of range")
	}
	if c.MaxSFTPReadBytes == 0 {
		c.MaxSFTPReadBytes = DefaultMaxSFTPRead
	}
	if c.MaxSFTPReadBytes < 4096 || c.MaxSFTPReadBytes > 4<<20 {
		return fmt.Errorf("config: max_sftp_read_bytes out of range")
	}
	if c.MaxPolicyBodyBytes == 0 {
		c.MaxPolicyBodyBytes = DefaultMaxPolicyBody
	}
	if c.MaxPolicyBodyBytes < 1024 || c.MaxPolicyBodyBytes > 4<<20 {
		return fmt.Errorf("config: max_policy_body_bytes out of range")
	}
	for _, k := range c.InitialPins.HostPolicyKeys {
		if k.Purpose != "host-policy" {
			return fmt.Errorf("config: initial host policy key %q has purpose %q", k.Kid, k.Purpose)
		}
	}
	for _, k := range c.InitialPins.PasswordTicketKeys {
		if k.Purpose != "password-ticket" {
			return fmt.Errorf("config: initial password ticket key %q has purpose %q", k.Kid, k.Purpose)
		}
	}
	return nil
}

func validateBackend(backend string) error {
	switch {
	case strings.HasPrefix(backend, "tcp://"):
		addr := strings.TrimPrefix(backend, "tcp://")
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("config: vnc_backend tcp address invalid: %w", err)
		}
		return nil
	case strings.HasPrefix(backend, "unix://"):
		p := strings.TrimPrefix(backend, "unix://")
		if p == "" || !strings.HasPrefix(p, "/") && !filepath.IsAbs(p) {
			return fmt.Errorf("config: vnc_backend unix path must be absolute")
		}
		return nil
	default:
		return fmt.Errorf("config: vnc_backend must be tcp://host:port or unix:///path")
	}
}

// FileTransferTTL is a convenience alias for TransferLifetime.
func (c *Config) FileTransferTTL() time.Duration { return c.TransferLifetime }
