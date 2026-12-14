package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
)

// ProxyConfig is the egress-proxy runtime configuration (egress-proxy.toml).
// egress-proxy never holds control-plane service/metrics tokens, join tokens
// or any other control credential.
type ProxyConfig struct {
	Identity       ProxyIdentity  `toml:"identity"`
	Paths          ProxyPaths     `toml:"paths"`
	Binaries       ProxyBinaries  `toml:"binaries"`
	Listeners      ProxyListeners `toml:"listeners"`
	Stats          ProxyStats     `toml:"stats"`
	EgressResolver string         `toml:"egress_resolver"`
	Reload         ReloadConfig   `toml:"reload"`
}

// ProxyIdentity holds the numeric identities expected for the split processes.
type ProxyIdentity struct {
	ProxyUID  int `toml:"proxy_uid"`
	ProxyGID  int `toml:"proxy_gid"`
	CtlUID    int `toml:"ctl_uid"`
	EgressGID int `toml:"egress_gid"` // GID of ownmesh-egress; used for group-readable runtime files
}

// ProxyPaths holds filesystem locations used by egress-proxy.
type ProxyPaths struct {
	RuntimeDir       string `toml:"runtime_dir"`
	ProxyDir         string `toml:"proxy_dir"`
	ControlSocket    string `toml:"control_socket"`
	AuthSocket       string `toml:"auth_socket"`
	GOSTAuthSocket   string `toml:"gost_auth_socket"`
	ProxyStatsSocket string `toml:"proxy_stats_socket"`
	StatsAuthFile    string `toml:"stats_auth_file"`
	ConfigDir        string `toml:"config_dir"`
	HY2CertFile      string `toml:"hy2_cert_file"`
	HY2KeyFile       string `toml:"hy2_key_file"`
}

// ProxyBinaries points at the pinned upstream executables. They are validated
// for existence at startup, not at config parse time.
type ProxyBinaries struct {
	HY2        string `toml:"hy2"`
	GOST       string `toml:"gost"`
	AuthHelper string `toml:"auth_helper"` // optional; defaults to the egress-proxy executable
}

// ProxyListeners configures the listeners owned by egress-proxy.
type ProxyListeners struct {
	OverlayIP     string `toml:"overlay_ip"`
	HY2Listen     string `toml:"hy2_listen"` // public wildcard, default 0.0.0.0:443
	SOCKSPort     int    `toml:"socks_port"`
	RelayPortMin  int    `toml:"relay_port_min"`
	RelayPortMax  int    `toml:"relay_port_max"`
	BlockedPorts  []int  `toml:"blocked_ports"`
}

// ProxyStats configures the loopback-only stats APIs polled by egress-ctl.
type ProxyStats struct {
	HY2StatsBind    string `toml:"hy2_stats_bind"`  // 127.0.0.1:21090
	GOSTStatsBind   string `toml:"gost_stats_bind"` // 127.0.0.1:21091
	StatsAuthWaitS  int    `toml:"stats_auth_wait_s"`
}

// ReloadConfig controls how the proxy handles a TLS reload command.
type ReloadConfig struct {
	// Mode is one of:
	//   hot    - Hysteria re-reads cert/key on every handshake; reload only
	//            validates and records the new pair (default)
	//   signal - additionally send SIGHUP to running children
	//   restart - stop and restart children
	Mode string `toml:"mode"`
}

// DefaultProxyConfig returns a ProxyConfig populated with defaults.
func DefaultProxyConfig() *ProxyConfig {
	return &ProxyConfig{
		Identity: ProxyIdentity{ProxyUID: DefaultProxyUID, ProxyGID: DefaultProxyGID, CtlUID: DefaultCtlUID},
		Paths: ProxyPaths{
			RuntimeDir:    DefaultRuntimeDir,
			HY2CertFile:   DefaultTLSDir + "/hy2/cert.pem",
			HY2KeyFile:    DefaultTLSDir + "/hy2/key.pem",
		},
		Listeners: ProxyListeners{
			HY2Listen:    "0.0.0.0:443",
			SOCKSPort:    DefaultSOCKSPort,
			RelayPortMin: DefaultRelayPortMin,
			RelayPortMax: DefaultRelayPortMax,
			BlockedPorts: []int{25, 465, 587},
		},
		Stats: ProxyStats{
			HY2StatsBind:   DefaultHY2StatsBind,
			GOSTStatsBind:  DefaultGOSTStatsBind,
			StatsAuthWaitS: 30,
		},
		EgressResolver: DefaultEgressResolver,
		Reload:         ReloadConfig{Mode: "hot"},
	}
}

// LoadProxyConfig loads, fills defaults and validates an egress-proxy TOML file.
func LoadProxyConfig(path string) (*ProxyConfig, error) {
	cfg := DefaultProxyConfig()
	if err := LoadTOMLStrict(path, cfg); err != nil {
		return nil, err
	}
	cfg.ApplyDerived()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ApplyDerived fills path fields derived from runtime_dir/proxy_dir.
func (p *ProxyConfig) ApplyDerived() {
	if p.Paths.RuntimeDir == "" {
		p.Paths.RuntimeDir = DefaultRuntimeDir
	}
	rt := p.Paths.RuntimeDir
	if p.Paths.ProxyDir == "" {
		p.Paths.ProxyDir = joinPath(rt, "proxy")
	}
	pd := p.Paths.ProxyDir
	if p.Paths.ControlSocket == "" {
		p.Paths.ControlSocket = joinPath(pd, "control.sock")
	}
	if p.Paths.ConfigDir == "" {
		p.Paths.ConfigDir = joinPath(pd, "generated")
	}
	if p.Paths.AuthSocket == "" {
		p.Paths.AuthSocket = joinPath(rt, "auth.sock")
	}
	if p.Paths.GOSTAuthSocket == "" {
		p.Paths.GOSTAuthSocket = joinPath(rt, "gost-auth.sock")
	}
	if p.Paths.ProxyStatsSocket == "" {
		p.Paths.ProxyStatsSocket = joinPath(rt, "proxy-stats.sock")
	}
	if p.Paths.StatsAuthFile == "" {
		p.Paths.StatsAuthFile = joinPath(rt, "stats-auth.json")
	}
	if p.Paths.HY2CertFile == "" {
		p.Paths.HY2CertFile = joinPath(DefaultTLSDir, "hy2", "cert.pem")
	}
	if p.Paths.HY2KeyFile == "" {
		p.Paths.HY2KeyFile = joinPath(DefaultTLSDir, "hy2", "key.pem")
	}
	if p.Reload.Mode == "" {
		p.Reload.Mode = "hot"
	}
}

// Validate checks all egress-proxy configuration invariants.
func (p *ProxyConfig) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if p.Identity.ProxyUID <= 0 || p.Identity.CtlUID <= 0 {
		add("identity: proxy_uid and ctl_uid must be positive non-root UIDs")
	}
	if p.Identity.ProxyUID == p.Identity.CtlUID {
		add("identity: proxy_uid and ctl_uid must differ")
	}
	if err := canonicalGIDOrZero("identity.proxy_gid", p.Identity.ProxyGID); err != nil {
		add("%v", err)
	}
	if err := canonicalGIDOrZero("identity.egress_gid", p.Identity.EgressGID); err != nil {
		add("%v", err)
	}

	for name, path := range map[string]string{
		"paths.runtime_dir":        p.Paths.RuntimeDir,
		"paths.proxy_dir":          p.Paths.ProxyDir,
		"paths.control_socket":     p.Paths.ControlSocket,
		"paths.config_dir":         p.Paths.ConfigDir,
		"paths.auth_socket":        p.Paths.AuthSocket,
		"paths.gost_auth_socket":   p.Paths.GOSTAuthSocket,
		"paths.proxy_stats_socket": p.Paths.ProxyStatsSocket,
		"paths.stats_auth_file":    p.Paths.StatsAuthFile,
		"paths.hy2_cert_file":      p.Paths.HY2CertFile,
		"paths.hy2_key_file":       p.Paths.HY2KeyFile,
	} {
		if err := absPath(name, path); err != nil {
			add("%v", err)
		}
	}
	rt := p.Paths.RuntimeDir
	pd := p.Paths.ProxyDir
	if !within(pd, rt) {
		add("paths.proxy_dir (%s) must be a subdirectory of runtime_dir (%s)", pd, rt)
	}
	if !within(p.Paths.ControlSocket, pd) {
		add("paths.control_socket must be inside proxy_dir")
	}
	if !within(p.Paths.ConfigDir, pd) {
		add("paths.config_dir must be inside proxy_dir (the only writable mount of egress-proxy)")
	}
	for name, s := range map[string]string{
		"paths.auth_socket":        p.Paths.AuthSocket,
		"paths.gost_auth_socket":   p.Paths.GOSTAuthSocket,
		"paths.proxy_stats_socket": p.Paths.ProxyStatsSocket,
		"paths.stats_auth_file":    p.Paths.StatsAuthFile,
	} {
		if !within(s, rt) || within(s, pd) {
			add("%s (%s) must be in runtime_dir but outside proxy_dir", name, s)
		}
	}
	if runtime.GOOS == "linux" && len(p.Paths.ControlSocket) > 100 {
		add("paths.control_socket too long (%d bytes)", len(p.Paths.ControlSocket))
	}
	if p.Paths.HY2CertFile == p.Paths.HY2KeyFile {
		add("paths.hy2_cert_file and paths.hy2_key_file must differ")
	}

	for name, b := range map[string]string{"binaries.hy2": p.Binaries.HY2, "binaries.gost": p.Binaries.GOST} {
		if b == "" {
			add("%s is required", name)
		} else if err := absPath(name, b); err != nil {
			add("%v", err)
		}
	}
	if p.Binaries.AuthHelper != "" {
		if err := absPath("binaries.auth_helper", p.Binaries.AuthHelper); err != nil {
			add("%v", err)
		}
	}

	// Overlay IP: must be an adopted overlay address inside canonical ranges.
	canonical, _ := ParsePrefixes(DefaultOverlayPrefixes())
	overlay, err := ValidateAdoptedOverlayIP(p.Listeners.OverlayIP, canonical)
	if err != nil {
		add("listeners.overlay_ip: %v", err)
	} else if !overlay.Is4() {
		// GOST SOCKS listener is specified for the IPv4 adopted overlay address.
		add("listeners.overlay_ip must be the IPv4 adopted overlay address")
	}

	// HY2 public wildcard listener: wildcard or public unicast IP only.
	if err := ValidateHY2Listen(p.Listeners.HY2Listen); err != nil {
		add("listeners.hy2_listen: %v", err)
	}
	if err := ValidatePort("listeners.socks_port", p.Listeners.SOCKSPort); err != nil {
		add("%v", err)
	}
	if err := ValidatePort("listeners.relay_port_min", p.Listeners.RelayPortMin); err != nil {
		add("%v", err)
	}
	if err := ValidatePort("listeners.relay_port_max", p.Listeners.RelayPortMax); err != nil {
		add("%v", err)
	}
	if p.Listeners.RelayPortMin > p.Listeners.RelayPortMax {
		add("listeners.relay_port_min must be <= relay_port_max")
	}
	if p.Listeners.RelayPortMax-p.Listeners.RelayPortMin > 1000 {
		add("listeners relay port range must not span more than 1000 ports")
	}
	for _, port := range p.Listeners.BlockedPorts {
		if err := ValidatePort("listeners.blocked_ports", port); err != nil {
			add("%v", err)
		}
	}

	// Stats APIs must bind loopback 127.0.0.1 on fixed distinct ports.
	hy2Port, err := ParseLoopbackStatsBind("stats.hy2_stats_bind", p.Stats.HY2StatsBind)
	if err != nil {
		add("%v", err)
	}
	gostPort, err := ParseLoopbackStatsBind("stats.gost_stats_bind", p.Stats.GOSTStatsBind)
	if err != nil {
		add("%v", err)
	}
	if hy2Port != 0 && hy2Port == gostPort {
		add("stats.hy2_stats_bind and stats.gost_stats_bind must use different ports")
	}
	if p.Stats.StatsAuthWaitS < 1 || p.Stats.StatsAuthWaitS > 300 {
		add("stats.stats_auth_wait_s must be in 1..300")
	}

	// Resolver for SOCKS/HY2 domain targets: public unicast port 53 only.
	if err := ValidatePublicResolver(p.EgressResolver); err != nil {
		add("egress_resolver: %v", err)
	}

	switch p.Reload.Mode {
	case "hot", "signal", "restart":
	default:
		add("reload.mode must be one of hot, signal, restart")
	}

	if len(errs) > 0 {
		return fmt.Errorf("config: invalid egress-proxy configuration: %w", errors.Join(errs...))
	}
	return nil
}

// ValidateHY2Listen validates the public Hysteria listen address: a wildcard
// (0.0.0.0 / ::) or a public unicast IP literal, never loopback, RFC1918,
// link-local, CGNAT/overlay or multicast.
func ValidateHY2Listen(raw string) error {
	host, _, err := ParseHostPort(raw, false)
	if err != nil {
		return err
	}
	if host.IsUnspecified() {
		return nil // 0.0.0.0 or :: wildcard
	}
	if !IsPublicUnicastIP(host) {
		return fmt.Errorf("hy2 listen host %s must be a public unicast IP (or wildcard); private/loopback/overlay binds are forbidden", host)
	}
	return nil
}

// ParseLoopbackStatsBind validates that raw is 127.0.0.1:<port> and returns
// the port.
func ParseLoopbackStatsBind(name, raw string) (int, error) {
	host, port, err := ParseHostPort(raw, false)
	if err != nil {
		return 0, fmt.Errorf("%s: %v", name, err)
	}
	if !host.Equal(net.IPv4(127, 0, 0, 1)) {
		return 0, fmt.Errorf("%s must bind 127.0.0.1:<port>, got %q", name, raw)
	}
	return port, nil
}

// ValidatePublicResolver validates a public-Internet DNS resolver ip:53.
func ValidatePublicResolver(raw string) error {
	host, port, err := ParseHostPort(raw, false)
	if err != nil {
		return err
	}
	if !IsPublicUnicastIP(host) {
		return fmt.Errorf("resolver %s must be a public unicast IP (host loopback stub and private resolvers are forbidden)", host)
	}
	if port != 53 {
		return fmt.Errorf("resolver %s must use port 53", raw)
	}
	return nil
}

// OverlayAddr returns the adopted overlay IP as netip.Addr.
func (p *ProxyConfig) OverlayAddr() (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(p.Listeners.OverlayIP))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid overlay_ip: %w", err)
	}
	return addr, nil
}

// SOCKSBind returns the overlay-only SOCKS5 TCP listen address.
func (p *ProxyConfig) SOCKSBind() string {
	return net.JoinHostPort(p.Listeners.OverlayIP, fmt.Sprint(p.Listeners.SOCKSPort))
}

// HY2StatsAddr and GOSTStatsAddr return the loopback stats API addresses.
func (p *ProxyConfig) HY2StatsAddr() string  { return p.Stats.HY2StatsBind }
func (p *ProxyConfig) GOSTStatsAddr() string { return p.Stats.GOSTStatsBind }
