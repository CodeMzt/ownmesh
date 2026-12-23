// Package config defines and validates the runtime configuration for
// egress-ctl and egress-proxy. Secrets are never embedded in these files:
// tokens and join material are referenced by file path only.
package config

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// Fixed service identities from docs/design/10 §1.1 (egress split, G3-04/G4-01).
const (
	DefaultCtlUID   = 10003
	DefaultCtlGID   = 10003
	DefaultProxyUID = 10002
	DefaultProxyGID = 10002

	DefaultRuntimeDir     = "/run/ownmesh/egress"
	DefaultTLSDir         = "/var/lib/ownmesh/egress-tls"
	DefaultStateDir       = "/var/lib/ownmesh/egress-state"
	DefaultMetricsPort    = 9100
	DefaultSOCKSPort      = 21080
	DefaultRelayPortMin   = 21100
	DefaultRelayPortMax   = 21199
	DefaultHY2PublicPort  = 443
	DefaultHY2StatsBind   = "127.0.0.1:21090"
	DefaultGOSTStatsBind  = "127.0.0.1:21091"
	DefaultControlBaseURL = "http://127.0.0.1:8002"
	DefaultEgressResolver = "1.1.1.1:53"
	DefaultVersion        = "1.0.0"

	MinTokenBytes = 32
	MaxAuthBody   = 4096
	MaxAuthTimeoutMS = 2000
)

// canonicalOverlayV4 / V6 are the only overlay ranges OwnMesh supports.
var (
	canonicalOverlayV4 = netip.MustParsePrefix("100.64.0.0/10")
	canonicalOverlayV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// DefaultOverlayPrefixes returns the default adopted-overlay prefix set.
func DefaultOverlayPrefixes() []string {
	return []string{canonicalOverlayV4.String(), canonicalOverlayV6.String()}
}

var (
	nodeIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// LoadTOMLStrict decodes path into v and rejects unknown keys.
func LoadTOMLStrict(path string, v any) error {
	_, err := loadHashedTOML(path, v)
	return err
}

// Hash exactly the bytes decoded, never a second read of a potentially
// replaced configuration path. These files contain paths, never secrets.
func loadHashedTOML(path string, v any) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	const maxConfig = 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxConfig {
		return "", errors.New("config: TOML exceeds 1 MiB")
	}
	if err = decodeTOML(path, body, v); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(body)), nil
}

func decodeTOML(path string, body []byte, v any) error {
	md, err := toml.Decode(string(body), v)
	if err != nil {
		return fmt.Errorf("config: parse %s: %w", path, err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return fmt.Errorf("config: unknown keys in %s: %s", path, strings.Join(keys, ", "))
	}
	return nil
}

// ParsePrefixes parses overlay prefixes and enforces that each lies inside the
// canonical OwnMesh overlay ranges (IPv4 100.64.0.0/10, IPv6 fd7a:115c:a1e0::/48).
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	if len(list) == 0 {
		return nil, errors.New("overlay_prefixes must not be empty")
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, raw := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid overlay prefix %q: %v", raw, err)
		}
		if p.Addr().Is4() {
			if !p.Addr().Is4In6() && !canonicalOverlayV4.Contains(p.Addr()) {
				return nil, fmt.Errorf("overlay prefix %q is outside 100.64.0.0/10", raw)
			}
			if p.Bits() < canonicalOverlayV4.Bits() || p.Bits() > 24 {
				return nil, fmt.Errorf("overlay prefix %q must be /10../24", raw)
			}
			out = append(out, p.Masked())
			continue
		}
		if !canonicalOverlayV6.Contains(p.Addr()) {
			return nil, fmt.Errorf("overlay prefix %q is outside fd7a:115c:a1e0::/48", raw)
		}
		if p.Bits() < canonicalOverlayV6.Bits() || p.Bits() > 64 {
			return nil, fmt.Errorf("overlay prefix %q must be /48../64", raw)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// InPrefixes reports whether addr lies inside one of prefixes.
func InPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsWildcardIP reports whether ip is an unspecified (wildcard) address.
func IsWildcardIP(ip net.IP) bool { return ip == nil || ip.IsUnspecified() }

// IsPublicUnicastIP reports whether ip is a globally routable unicast address.
// Loopback, private, link-local, CGNAT/overlay, multicast, documentation and
// unspecified ranges are rejected.
func IsPublicUnicastIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() {
		if canonicalOverlayV4.Contains(addr) || addr.IsLinkLocalUnicast() {
			return false
		}
		for _, p := range nonPublicV4 {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	if canonicalOverlayV6.Contains(addr) {
		return false
	}
	for _, p := range nonPublicV6 {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// NonPublicV4 and NonPublicV6 are the destination ranges that egress components
// must never reach. They are shared by config validation, generated Hysteria
// ACLs and the firewall plan.
var NonPublicV4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
}

// NonPublicV6 lists IPv6 ranges denied for egress traffic.
var NonPublicV6 = []string{
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
	"100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
}

var (
	nonPublicV4 []netip.Prefix
	nonPublicV6 []netip.Prefix
)

func init() {
	for _, s := range NonPublicV4 {
		nonPublicV4 = append(nonPublicV4, netip.MustParsePrefix(s))
	}
	for _, s := range NonPublicV6 {
		nonPublicV6 = append(nonPublicV6, netip.MustParsePrefix(s))
	}
}

// ValidateAdoptedOverlayIP checks that raw is an IP literal, not a wildcard,
// and lies inside one of the configured overlay prefixes.
func ValidateAdoptedOverlayIP(raw string, prefixes []netip.Prefix) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP literal %q: %v", raw, err)
	}
	if addr.Is4In6() || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("IP %q must be a plain IPv4 or IPv6 literal", raw)
	}
	if addr.IsUnspecified() || addr.IsLoopback() {
		return netip.Addr{}, fmt.Errorf("IP %q must be an adopted overlay address, not loopback/wildcard", raw)
	}
	if !InPrefixes(addr, prefixes) {
		return netip.Addr{}, fmt.Errorf("IP %q is not inside the configured overlay prefixes", raw)
	}
	return addr, nil
}

// ParseHostPort parses a host:port string. Host may be empty only when
// allowEmptyHost is true. It rejects zones and malformed ports.
func ParseHostPort(raw string, allowEmptyHost bool) (host net.IP, port int, err error) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return nil, 0, fmt.Errorf("invalid host:port %q: %v", raw, err)
	}
	port, err = ParsePort(p)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid port in %q: %v", raw, err)
	}
	if h == "" {
		if !allowEmptyHost {
			return nil, 0, fmt.Errorf("missing host in %q", raw)
		}
		return nil, port, nil
	}
	if strings.Contains(h, "%") {
		return nil, 0, fmt.Errorf("zone identifiers are not allowed in %q", raw)
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return nil, 0, fmt.Errorf("host in %q must be an IP literal", raw)
	}
	return ip, port, nil
}

// ParsePort parses a decimal TCP/UDP port in 1..65535.
func ParsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q out of range 1..65535", s)
	}
	return n, nil
}

// ValidatePort validates an integer port.
func ValidatePort(name string, n int) error {
	if n < 1 || n > 65535 {
		return fmt.Errorf("%s must be in 1..65535 (got %d)", name, n)
	}
	return nil
}

// LoadTokenFile reads a token file containing one or more lines. Empty lines
// and lines starting with '#' are ignored. At least minLen bytes per token are
// required. The first line is the current token; additional lines are overlap
// values accepted during rotation.
func LoadTokenFile(path string, minLen int) ([]string, error) {
	if path == "" {
		return nil, errors.New("token file path is empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open token file %s: %w", path, err)
	}
	defer f.Close()
	return ReadTokens(f, minLen)
}

// ReadTokens parses token lines from r (see LoadTokenFile).
func ReadTokens(r *os.File, minLen int) ([]string, error) {
	var tokens []string
	seen := map[string]struct{}{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) < minLen {
			return nil, fmt.Errorf("token in %s is shorter than %d bytes", r.Name(), minLen)
		}
		if _, dup := seen[line]; dup {
			continue
		}
		seen[line] = struct{}{}
		tokens = append(tokens, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read token file %s: %w", r.Name(), err)
	}
	if len(tokens) == 0 {
		return nil, fmt.Errorf("token file %s contains no tokens", r.Name())
	}
	return tokens, nil
}

// TokenDigest returns the SHA-256 digest of a token (used for constant-time
// comparisons without length leakage).
func TokenDigest(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// BaseURL validates and normalises a control-plane base URL.
//
// Single-host deployments use a loopback http origin (http://127.0.0.1:8002 or
// http://[::1]:8002). Split deployments use an https DNS origin such as
// https://internal.example.test (no IP literals, userinfo, query or fragment).
func ValidateControlBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("control.base_url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("control.base_url invalid: %v", err)
	}
	if u.User != nil {
		return "", errors.New("control.base_url must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("control.base_url must not contain query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("control.base_url must not contain a path")
	}
	if u.Host == "" {
		return "", errors.New("control.base_url must contain a host")
	}
	host := u.Hostname()
	switch u.Scheme {
	case "http":
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", fmt.Errorf("control.base_url http origin must be loopback, got host %q", host)
		}
		if u.Port() == "" {
			return "", errors.New("control.base_url http origin must include an explicit port")
		}
	case "https":
		if net.ParseIP(host) != nil {
			return "", fmt.Errorf("control.base_url https origin must be a DNS name, got IP %q", host)
		}
		if !hostnameRe.MatchString(host) {
			return "", fmt.Errorf("control.base_url https host %q is not a valid lowercase DNS name", host)
		}
	case "":
		return "", errors.New("control.base_url must include a scheme")
	default:
		return "", fmt.Errorf("control.base_url scheme %q is not allowed", u.Scheme)
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host, "/"), nil
}

// IsLoopbackBaseURL reports whether the validated base URL uses loopback http.
func IsLoopbackBaseURL(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	return u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback()
}

// Endpoint returns base + path and guards against path joining mistakes.
func Endpoint(base, path string) string {
	return strings.TrimRight(base, "/") + path
}

// PinFromSPKI returns the unpadded base64url SHA-256 of a SPKI DER blob.
func PinFromSPKI(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// IsCanonicalPin reports whether s is an unpadded base64url SHA-256 pin.
func IsCanonicalPin(s string) bool {
	if len(s) != 43 {
		return false
	}
	for _, r := range s {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// ValidateNodeID validates an egress node identifier.
func ValidateNodeID(id string) error {
	if !nodeIDRe.MatchString(id) {
		return fmt.Errorf("node_id %q must match %s", id, nodeIDRe.String())
	}
	return nil
}

// joinPath joins path elements. It preserves POSIX separators when base is a
// POSIX absolute path (so example configs validate identically on Windows test
// hosts) and otherwise uses the native separator.
func joinPath(base string, elems ...string) string {
	if strings.HasPrefix(base, "/") {
		out := strings.TrimRight(base, "/")
		for _, e := range elems {
			out += "/" + strings.Trim(e, "/")
		}
		return out
	}
	return filepath.Join(append([]string{base}, elems...)...)
}

// isAbsPath accepts POSIX absolute paths and, on Windows tests, native drive
// paths. Production deployments use POSIX paths exclusively.
func isAbsPath(p string) bool {
	return strings.HasPrefix(p, "/") || (len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
}

// slashClean returns a slash-normalised cleaned path for lexical comparisons.
func slashClean(p string) string {
	c := strings.ReplaceAll(p, "\\", "/")
	for strings.Contains(c, "//") {
		c = strings.ReplaceAll(c, "//", "/")
	}
	for len(c) > 1 && strings.HasSuffix(c, "/") {
		c = strings.TrimSuffix(c, "/")
	}
	return c
}

// within reports whether path lies strictly inside dir.
func within(path, dir string) bool {
	p := slashClean(path)
	d := slashClean(dir)
	return strings.HasPrefix(p, d+"/") && len(p) > len(d)+1
}

func absPath(name, p string) error {
	if p == "" {
		return fmt.Errorf("%s is required", name)
	}
	if !isAbsPath(p) {
		return fmt.Errorf("%s must be an absolute path (got %q)", name, p)
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%s contains invalid characters (got %q)", name, p)
	}
	return nil
}

func canonicalGIDOrZero(name string, gid int) error {
	if gid < 0 || gid > 0xffffffff {
		return fmt.Errorf("%s out of range: %d", name, gid)
	}
	return nil
}

// CtlConfig is the egress-ctl runtime configuration (egress-ctl.toml).
type CtlConfig struct {
	Identity     CtlIdentity     `toml:"identity"`
	Paths        CtlPaths        `toml:"paths"`
	Secrets      CtlSecrets      `toml:"secrets"`
	Control      CtlControl      `toml:"control"`
	Egress       CtlEgress       `toml:"egress"`
	Registration Registration    `toml:"registration"`
	TLS          CtlTLS          `toml:"tls"`
	Stats        CtlStats        `toml:"stats"`
	Debug        CtlDebug        `toml:"debug"`
}

// CtlIdentity holds UID/GID expectations. The container/Compose `user:` sets
// the real UID; the code never calls setuid/setgid and only checks the
// configured values for consistency.
type CtlIdentity struct {
	CtlUID      int `toml:"ctl_uid"`
	CtlGID      int `toml:"ctl_gid"`
	ProxyUID    int `toml:"proxy_uid"`
	ProxyGID    int `toml:"proxy_gid"`
	EgressGID   int `toml:"egress_gid"` // GID of ownmesh-egress (allocated at install); 0 skips chown
}

// CtlPaths holds filesystem locations used by egress-ctl.
type CtlPaths struct {
	RuntimeDir       string `toml:"runtime_dir"`
	AuthSocket       string `toml:"auth_socket"`
	ProxyStatsSocket string `toml:"proxy_stats_socket"`
	GOSTAuthSocket   string `toml:"gost_auth_socket"`
	ControlSocket    string `toml:"control_socket"`
	TLSDir           string `toml:"tls_dir"`
	StateDir         string `toml:"state_dir"`
	StatsAuthFile    string `toml:"stats_auth_file"`
}

// CtlSecrets references read-only secret files. egress-ctl is the only egress
// process that holds these tokens; egress-proxy never receives them.
type CtlSecrets struct {
	ServiceTokenFile string `toml:"service_token_file"`
	MetricsTokenFile string `toml:"metrics_token_file"`
	JoinTokenFile    string `toml:"join_token_file"`
}

// CtlControl configures the control-plane egress-service endpoint.
type CtlControl struct {
	BaseURL          string `toml:"base_url"`
	AuthTimeoutMS    int    `toml:"auth_timeout_ms"`
	RequestTimeoutMS int    `toml:"request_timeout_ms"`
	CAFile           string `toml:"ca_file"`
	ServerName       string `toml:"server_name"`
}

// CtlEgress describes this egress node's adopted identity and listener plan.
type CtlEgress struct {
	NodeID                 string   `toml:"node_id"`
	Version                string   `toml:"version"`
	// Profile is the deployment profile: single-host | split. It selects the
	// control-plane origin style and the firewall allowlist shape.
	Profile string `toml:"profile"`
	// Transport is submitted as `transport` in POST /internal/v1/egress/register:
	// both | hy2 | socks5 (what this egress node serves; matches control-plane
	// validation and defaults to "both" because OwnMesh egress always runs both).
	Transport              string   `toml:"transport"`
	// HY2Host is the optional public DNS name advertised for Hysteria 2
	// (matching control-plane egress.hy2_host). When set, newly generated and
	// renewed self-signed HY2 leaf certificates include it as a DNS SAN.
	HY2Host                string   `toml:"hy2_host"`
	OverlayIPv4            string   `toml:"overlay_ipv4"`
	OverlayIPv6            string   `toml:"overlay_ipv6"`
	OverlayPrefixes        []string `toml:"overlay_prefixes"`
	MetricsPort            int      `toml:"metrics_port"`
	MetricsBind            string   `toml:"metrics_bind"`
	AllowLoopbackMetrics   bool     `toml:"allow_loopback_metrics_for_tests"`
	SOCKSPort              int      `toml:"socks_port"`
	RelayPortMin           int      `toml:"relay_port_min"`
	RelayPortMax           int      `toml:"relay_port_max"`
	HY2PublicPort          int      `toml:"hy2_public_port"`
	BlockedPorts           []int    `toml:"blocked_ports"`
}

// Registration configures retry behaviour for pending registration.
type Registration struct {
	RetryMinMS int `toml:"retry_min_ms"`
	RetryMaxMS int `toml:"retry_max_ms"`
}

// CtlTLS configures certificate lifetime and pin-staged renewal.
type CtlTLS struct {
	CertValidityDays      int    `toml:"cert_validity_days"`
	RenewBeforeDays       int    `toml:"renew_before_days"`
	RenewCheckIntervalS   int    `toml:"renew_check_interval_s"`
	DrainMode             string `toml:"drain_mode"` // wait | operator-confirm
	DrainWaitS            int    `toml:"drain_wait_s"`
	OperatorConfirmFile   string `toml:"operator_confirm_file"`
	ReloadTimeoutMS       int    `toml:"reload_timeout_ms"`
}

// CtlStats configures polling of the proxy-local stats APIs and sampling.
type CtlStats struct {
	HY2PollURL        string `toml:"hy2_poll_url"`
	GOSTPollURL       string `toml:"gost_poll_url"`
	PollTimeoutMS     int    `toml:"poll_timeout_ms"`
	SampleIntervalMS  int    `toml:"sample_interval_ms"`
	StaleAfterS       int    `toml:"stale_after_s"`
	RingSize          int    `toml:"ring_size"`
}

// CtlDebug configures optional debugging endpoints. pprof is off by default
// and, when enabled, is bound to loopback only.
type CtlDebug struct {
	PprofBind string `toml:"pprof_bind"`
}

// DefaultCtlConfig returns a CtlConfig populated with defaults.
func DefaultCtlConfig() *CtlConfig {
	return &CtlConfig{
		Identity: CtlIdentity{
			CtlUID: DefaultCtlUID, CtlGID: DefaultCtlGID,
			ProxyUID: DefaultProxyUID, ProxyGID: DefaultProxyGID,
		},
		Paths: CtlPaths{
			RuntimeDir: DefaultRuntimeDir,
			TLSDir:     DefaultTLSDir,
			StateDir:   DefaultStateDir,
		},
		Control: CtlControl{
			BaseURL:          DefaultControlBaseURL,
			AuthTimeoutMS:    1000,
			RequestTimeoutMS: 5000,
		},
		Egress: CtlEgress{
			Version:         DefaultVersion,
			Profile:         "single-host",
			Transport:       "both",
			OverlayPrefixes: DefaultOverlayPrefixes(),
			MetricsPort:     DefaultMetricsPort,
			SOCKSPort:       DefaultSOCKSPort,
			RelayPortMin:    DefaultRelayPortMin,
			RelayPortMax:    DefaultRelayPortMax,
			HY2PublicPort:   DefaultHY2PublicPort,
			BlockedPorts:    []int{25, 465, 587},
		},
		Registration: Registration{RetryMinMS: 1000, RetryMaxMS: 30000},
		TLS: CtlTLS{
			CertValidityDays:    365,
			RenewBeforeDays:     30,
			RenewCheckIntervalS: 3600,
			DrainMode:           "wait",
			DrainWaitS:          3600,
			ReloadTimeoutMS:     3000,
		},
		Stats: CtlStats{
			HY2PollURL:       "http://" + DefaultHY2StatsBind + "/traffic",
			GOSTPollURL:      "http://" + DefaultGOSTStatsBind + "/metrics",
			PollTimeoutMS:    1500,
			SampleIntervalMS: 2000,
			StaleAfterS:      8,
			RingSize:         8,
		},
	}
}

// LoadCtlConfig loads, fills defaults and validates an egress-ctl TOML file.
func LoadCtlConfig(path string) (*CtlConfig, error) {
	cfg, _, err := LoadCtlWithDigest(path)
	return cfg, err
}

// LoadCtlWithDigest validates a file and returns its exact wire digest.
func LoadCtlWithDigest(path string) (*CtlConfig, string, error) {
	cfg := DefaultCtlConfig()
	digest, err := loadHashedTOML(path, cfg)
	if err != nil {
		return nil, "", err
	}
	cfg.ApplyDerived()
	if err := cfg.Validate(); err != nil {
		return nil, "", err
	}
	return cfg, digest, nil
}

// ApplyDerived fills path fields derived from runtime_dir and defaults that
// depend on other fields.
func (c *CtlConfig) ApplyDerived() {
	if c.Paths.RuntimeDir == "" {
		c.Paths.RuntimeDir = DefaultRuntimeDir
	}
	rt := c.Paths.RuntimeDir
	if c.Paths.AuthSocket == "" {
		c.Paths.AuthSocket = joinPath(rt, "auth.sock")
	}
	if c.Paths.ProxyStatsSocket == "" {
		c.Paths.ProxyStatsSocket = joinPath(rt, "proxy-stats.sock")
	}
	if c.Paths.GOSTAuthSocket == "" {
		c.Paths.GOSTAuthSocket = joinPath(rt, "gost-auth.sock")
	}
	if c.Paths.ControlSocket == "" {
		c.Paths.ControlSocket = joinPath(rt, "proxy", "control.sock")
	}
	if c.Paths.StatsAuthFile == "" {
		c.Paths.StatsAuthFile = joinPath(rt, "stats-auth.json")
	}
	if c.Paths.TLSDir == "" {
		c.Paths.TLSDir = DefaultTLSDir
	}
	if c.Paths.StateDir == "" {
		c.Paths.StateDir = DefaultStateDir
	}
	if c.Egress.MetricsBind == "" && c.Egress.OverlayIPv4 != "" {
		c.Egress.MetricsBind = c.Egress.OverlayIPv4
	}
	if c.TLS.OperatorConfirmFile == "" && c.Paths.StateDir != "" {
		c.TLS.OperatorConfirmFile = joinPath(c.Paths.StateDir, "renewal.confirm")
	}
	if c.TLS.OperatorConfirmFile != "" && !isAbsPath(c.TLS.OperatorConfirmFile) && c.Paths.StateDir != "" {
		c.TLS.OperatorConfirmFile = joinPath(c.Paths.StateDir, c.TLS.OperatorConfirmFile)
	}
	if len(c.Egress.OverlayPrefixes) == 0 {
		c.Egress.OverlayPrefixes = DefaultOverlayPrefixes()
	}
}

// Prefixes parses the configured overlay prefixes.
func (c *CtlConfig) Prefixes() ([]netip.Prefix, error) { return ParsePrefixes(c.Egress.OverlayPrefixes) }

// HY2DNSNames returns the DNS SAN slice for self-signed HY2 leaf certificates
// when egress.hy2_host is configured, or nil when omitted/empty.
func (c *CtlConfig) HY2DNSNames() []string {
	if h := strings.TrimSpace(c.Egress.HY2Host); h != "" {
		return []string{h}
	}
	return nil
}

// Validate checks all egress-ctl configuration invariants.
func (c *CtlConfig) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	// Identity.
	if c.Identity.CtlUID <= 0 || c.Identity.ProxyUID <= 0 {
		add("identity: ctl_uid and proxy_uid must be positive non-root UIDs")
	}
	if c.Identity.CtlUID == c.Identity.ProxyUID {
		add("identity: ctl_uid and proxy_uid must differ")
	}
	if c.Identity.CtlUID == 0 || c.Identity.ProxyUID == 0 {
		add("identity: UID 0 is not allowed")
	}
	if err := canonicalGIDOrZero("identity.egress_gid", c.Identity.EgressGID); err != nil {
		add("%v", err)
	}

	// Paths.
	for name, p := range map[string]string{
		"paths.runtime_dir":        c.Paths.RuntimeDir,
		"paths.auth_socket":        c.Paths.AuthSocket,
		"paths.proxy_stats_socket": c.Paths.ProxyStatsSocket,
		"paths.gost_auth_socket":   c.Paths.GOSTAuthSocket,
		"paths.control_socket":     c.Paths.ControlSocket,
		"paths.tls_dir":            c.Paths.TLSDir,
		"paths.state_dir":          c.Paths.StateDir,
		"paths.stats_auth_file":    c.Paths.StatsAuthFile,
	} {
		if err := absPath(name, p); err != nil {
			add("%v", err)
		}
	}
	rt := c.Paths.RuntimeDir
	for name, p := range map[string]string{
		"paths.auth_socket":        c.Paths.AuthSocket,
		"paths.proxy_stats_socket": c.Paths.ProxyStatsSocket,
		"paths.gost_auth_socket":   c.Paths.GOSTAuthSocket,
		"paths.control_socket":     c.Paths.ControlSocket,
		"paths.stats_auth_file":    c.Paths.StatsAuthFile,
	} {
		if !within(p, rt) {
			add("%s (%s) must be inside runtime_dir (%s)", name, p, rt)
		}
	}
	sockets := []string{c.Paths.AuthSocket, c.Paths.ProxyStatsSocket, c.Paths.GOSTAuthSocket, c.Paths.ControlSocket}
	for i := range sockets {
		if runtime.GOOS == "linux" && len(sockets[i]) > 100 {
			add("socket path too long (%d bytes): %s", len(sockets[i]), sockets[i])
		}
		for j := i + 1; j < len(sockets); j++ {
			if sockets[i] == sockets[j] {
				add("socket paths must be distinct: %s", sockets[i])
			}
		}
	}
	if !within(c.Paths.ControlSocket, slashClean(rt)+"/proxy") {
		add("paths.control_socket must be inside the provider-created proxy/ subdirectory")
	}
	if c.Paths.TLSDir == c.Paths.StateDir {
		add("paths.tls_dir and paths.state_dir must differ")
	}

	// Secrets.
	if c.Secrets.ServiceTokenFile == "" {
		add("secrets.service_token_file is required")
	} else if err := absPath("secrets.service_token_file", c.Secrets.ServiceTokenFile); err != nil {
		add("%v", err)
	}
	if c.Secrets.MetricsTokenFile == "" {
		add("secrets.metrics_token_file is required")
	} else if err := absPath("secrets.metrics_token_file", c.Secrets.MetricsTokenFile); err != nil {
		add("%v", err)
	}
	if c.Secrets.ServiceTokenFile != "" && c.Secrets.ServiceTokenFile == c.Secrets.MetricsTokenFile {
		add("secrets: service and metrics tokens must be distinct files")
	}
	if c.Secrets.JoinTokenFile != "" {
		if err := absPath("secrets.join_token_file", c.Secrets.JoinTokenFile); err != nil {
			add("%v", err)
		}
	}

	// Control.
	base, err := ValidateControlBaseURL(c.Control.BaseURL)
	if err != nil {
		add("%v", err)
	} else {
		c.Control.BaseURL = base
	}
	if c.Control.AuthTimeoutMS <= 0 || c.Control.AuthTimeoutMS > MaxAuthTimeoutMS {
		add("control.auth_timeout_ms must be in 1..%d", MaxAuthTimeoutMS)
	}
	if c.Control.RequestTimeoutMS < c.Control.AuthTimeoutMS || c.Control.RequestTimeoutMS > 60000 {
		add("control.request_timeout_ms must be >= auth_timeout_ms and <= 60000")
	}
	if c.Control.CAFile != "" {
		if err := absPath("control.ca_file", c.Control.CAFile); err != nil {
			add("%v", err)
		}
	}
	if c.Control.ServerName != "" && !hostnameRe.MatchString(c.Control.ServerName) {
		add("control.server_name must be a lowercase DNS name")
	}

	// Egress identity.
	if err := ValidateNodeID(c.Egress.NodeID); err != nil {
		add("egress.node_id: %v", err)
	}
	if c.Egress.Profile != "single-host" && c.Egress.Profile != "split" {
		add("egress.profile must be single-host or split")
	}
	switch c.Egress.Transport {
	case "both", "hy2", "socks5":
	default:
		add("egress.transport must be both, hy2 or socks5 (registration transport; deployment profile is egress.profile)")
	}
	if c.Egress.HY2Host != "" {
		if len(c.Egress.HY2Host) > 253 || net.ParseIP(c.Egress.HY2Host) != nil || !hostnameRe.MatchString(c.Egress.HY2Host) {
			add("egress.hy2_host must be a valid lowercase DNS name")
		}
	}
	// The deployment profile and the control origin style must agree.
	if u, uerr := url.Parse(c.Control.BaseURL); uerr == nil {
		if c.Egress.Profile == "single-host" && u.Scheme == "https" {
			add("egress.profile single-host expects a loopback http:// control.base_url (split uses https://internal.<domain>)")
		}
		if c.Egress.Profile == "split" && u.Scheme == "http" {
			add("egress.profile split expects https://internal.<domain> as control.base_url")
		}
	}
	prefixes, perr := c.Prefixes()
	if perr != nil {
		add("egress.overlay_prefixes: %v", perr)
	}
	if strings.TrimSpace(c.Egress.OverlayIPv4) == "" {
		add("egress.overlay_ipv4 (adopted overlay IP) is required")
	} else if prefixes != nil {
		ip, err := ValidateAdoptedOverlayIP(c.Egress.OverlayIPv4, prefixes)
		if err != nil {
			add("egress.overlay_ipv4: %v", err)
		} else if !ip.Is4() {
			add("egress.overlay_ipv4 must be an IPv4 overlay address")
		}
	}
	if c.Egress.OverlayIPv6 != "" && prefixes != nil {
		ip, err := ValidateAdoptedOverlayIP(c.Egress.OverlayIPv6, prefixes)
		if err != nil {
			add("egress.overlay_ipv6: %v", err)
		} else if ip.Is4() {
			add("egress.overlay_ipv6 must be an IPv6 overlay address")
		}
	}
	if err := ValidatePort("egress.metrics_port", c.Egress.MetricsPort); err != nil {
		add("%v", err)
	}
	if err := validateMetricsBind(c, prefixes); err != nil {
		add("%v", err)
	}
	if strings.EqualFold(strings.TrimSpace(c.Egress.OverlayIPv4), strings.TrimSpace(c.Egress.MetricsBind)) && c.Egress.MetricsPort == c.Egress.HY2PublicPort {
		// Not a realistic conflict (different L4 protocol), only sanity.
		_ = c
	}
	for _, p := range []struct {
		name string
		v    int
	}{{"egress.socks_port", c.Egress.SOCKSPort}, {"egress.relay_port_min", c.Egress.RelayPortMin},
		{"egress.relay_port_max", c.Egress.RelayPortMax}, {"egress.hy2_public_port", c.Egress.HY2PublicPort}} {
		if err := ValidatePort(p.name, p.v); err != nil {
			add("%v", err)
		}
	}
	if c.Egress.RelayPortMin > c.Egress.RelayPortMax {
		add("egress.relay_port_min must be <= relay_port_max")
	}
	if c.Egress.RelayPortMax-c.Egress.RelayPortMin > 1000 {
		add("egress relay port range must not span more than 1000 ports")
	}
	for _, p := range c.Egress.BlockedPorts {
		if err := ValidatePort("egress.blocked_ports", p); err != nil {
			add("%v", err)
		}
	}
	if strings.TrimSpace(c.Egress.Version) == "" {
		c.Egress.Version = DefaultVersion
	}

	// Registration.
	if c.Registration.RetryMinMS < 10 || c.Registration.RetryMaxMS < c.Registration.RetryMinMS || c.Registration.RetryMaxMS > 600000 {
		add("registration.retry_min_ms/retry_max_ms must satisfy 10 <= min <= max <= 600000")
	}

	// TLS renewal.
	if c.TLS.CertValidityDays < 1 || c.TLS.CertValidityDays > 397 {
		add("tls.cert_validity_days must be in 1..397")
	}
	if c.TLS.RenewBeforeDays < 1 || c.TLS.RenewBeforeDays >= c.TLS.CertValidityDays {
		add("tls.renew_before_days must be >=1 and < cert_validity_days")
	}
	if c.TLS.RenewCheckIntervalS < 1 {
		add("tls.renew_check_interval_s must be >= 1")
	}
	if c.TLS.DrainWaitS < 0 || c.TLS.DrainWaitS > 30*86400 {
		add("tls.drain_wait_s must be in 0..2592000")
	}
	if c.TLS.DrainMode != "wait" && c.TLS.DrainMode != "operator-confirm" {
		add("tls.drain_mode must be wait or operator-confirm")
	}
	if c.TLS.DrainMode == "wait" && c.TLS.DrainWaitS == 0 {
		// Explicitly allowed only for tests; production values are expected
		// to exceed profiles.refresh_interval.
	}
	if c.TLS.ReloadTimeoutMS < 100 || c.TLS.ReloadTimeoutMS > 60000 {
		add("tls.reload_timeout_ms must be in 100..60000")
	}
	if c.TLS.OperatorConfirmFile != "" {
		if err := absPath("tls.operator_confirm_file", c.TLS.OperatorConfirmFile); err != nil {
			add("%v", err)
		}
	}

	// Stats polling URLs: plain http on loopback 127.0.0.1 only.
	if err := validatePollURL("stats.hy2_poll_url", c.Stats.HY2PollURL, "/traffic"); err != nil {
		add("%v", err)
	}
	if err := validatePollURL("stats.gost_poll_url", c.Stats.GOSTPollURL, "/metrics"); err != nil {
		add("%v", err)
	}
	if c.Stats.HY2PollURL == c.Stats.GOSTPollURL {
		add("stats.hy2_poll_url and stats.gost_poll_url must differ")
	}
	if c.Stats.PollTimeoutMS < 100 || c.Stats.PollTimeoutMS > 5000 {
		add("stats.poll_timeout_ms must be in 100..5000")
	}
	if c.Stats.SampleIntervalMS < 100 || c.Stats.SampleIntervalMS > 60000 {
		add("stats.sample_interval_ms must be in 100..60000")
	}
	if c.Stats.StaleAfterS < 1 || c.Stats.StaleAfterS > 300 {
		add("stats.stale_after_s must be in 1..300")
	}
	if c.Stats.RingSize < 1 || c.Stats.RingSize > 32 {
		add("stats.ring_size must be in 1..32")
	}

	// Debug: pprof off by default; if enabled must be loopback.
	if c.Debug.PprofBind != "" {
		host, _, err := ParseHostPort(c.Debug.PprofBind, false)
		if err != nil || !host.IsLoopback() {
			add("debug.pprof_bind must be a loopback ip:port when set")
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("config: invalid egress-ctl configuration: %w", errors.Join(errs...))
	}
	return nil
}

func validateMetricsBind(c *CtlConfig, prefixes []netip.Prefix) error {
	raw := strings.TrimSpace(c.Egress.MetricsBind)
	if raw == "" {
		return errors.New("egress.metrics_bind (adopted overlay IP) is required")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return fmt.Errorf("egress.metrics_bind must be an IP literal: %v", err)
	}
	if addr.IsUnspecified() {
		return errors.New("egress.metrics_bind must not be a wildcard address (0.0.0.0/::)")
	}
	if addr.IsLoopback() {
		if !c.Egress.AllowLoopbackMetrics {
			return errors.New("egress.metrics_bind loopback is only allowed with egress.allow_loopback_metrics_for_tests=true (tests only)")
		}
		return nil
	}
	if prefixes == nil || !InPrefixes(addr, prefixes) {
		return fmt.Errorf("egress.metrics_bind %q is not an adopted overlay address", raw)
	}
	// It must be the node's own adopted overlay IP, not an arbitrary overlay address.
	own4 := strings.TrimSpace(c.Egress.OverlayIPv4)
	own6 := strings.TrimSpace(c.Egress.OverlayIPv6)
	if raw != own4 && (own6 == "" || raw != own6) {
		return fmt.Errorf("egress.metrics_bind %q must equal the adopted overlay IP (%s)", raw, own4)
	}
	return nil
}

func validatePollURL(name, raw, wantPath string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%s invalid: %v", name, err)
	}
	if u.Scheme != "http" {
		return fmt.Errorf("%s must use plain http on 127.0.0.1", name)
	}
	if u.Hostname() != "127.0.0.1" || u.Port() == "" {
		return fmt.Errorf("%s must target 127.0.0.1 with an explicit port", name)
	}
	if _, err := ParsePort(u.Port()); err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s must not contain userinfo, query or fragment", name)
	}
	if u.Path != wantPath {
		return fmt.Errorf("%s path must be %s", name, wantPath)
	}
	return nil
}

// StatsPollEndpoints returns the loopback host:port pairs that egress-ctl is
// allowed to reach for stats polling.
func (c *CtlConfig) StatsPollEndpoints() ([]string, error) {
	out := make([]string, 0, 2)
	for _, raw := range []string{c.Stats.HY2PollURL, c.Stats.GOSTPollURL} {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, u.Host)
	}
	return out, nil
}

// HY2PollURLHost returns the loopback host:port of the HY2 stats poll URL.
func (s CtlStats) HY2PollURLHost() string { return urlHost(s.HY2PollURL) }

// GOSTPollURLHost returns the loopback host:port of the GOST stats poll URL.
func (s CtlStats) GOSTPollURLHost() string { return urlHost(s.GOSTPollURL) }

func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

// MetricsBindAddr returns the ip:port the metrics/health HTTPS server binds.
func (c *CtlConfig) MetricsBindAddr() string {
	host := c.Egress.MetricsBind
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil && !strings.Contains(host, "[") {
		host = "[" + host + "]"
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(c.Egress.MetricsPort))
}
