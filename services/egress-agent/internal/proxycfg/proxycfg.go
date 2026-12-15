// Package proxycfg renders and validates the upstream configurations owned by
// egress-proxy (Hysteria 2 server config and GOST v3 config).
//
// The isolated dual-TUN smoke runs both servers against the generated
// configs, including their authentication and traffic accounting paths.
package proxycfg

import (
	"errors"
	"fmt"
	"net"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/config"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/fsutil"
	"github.com/ownmesh/ownmesh/services/egress-agent/internal/tlsmgr"
)

// Names used in the generated configs.
const (
	HY2AuthHelperName = "ownmesh-hy2-auth"
	HY2AuthSocketEnv  = "OWNMESH_HY2_AUTH_SOCKET"
	HY2ConfigName     = "hysteria.yaml"
	GOSTConfigName    = "gost.yaml"
	GOSTServiceName   = "ownmesh-socks5"
	GOSTAutherName    = "ownmesh-auther"
	GOSTResolverName  = "ownmesh-resolver"
)

// Rendered holds the generated artifacts and ephemeral secrets metadata.
type Rendered struct {
	HY2ConfigPath  string
	GOSTConfigPath string
	HY2YAML        []byte
	GOSTYAML       []byte
	// GostGRPCAddr is the unix:// plugin address written into GOST's config.
	GostGRPCAddr string
	// HY2StatsSecret is the trafficStats Authorization secret (redacted in logs).
	HY2StatsSecret string
}

// ChildSpec describes how to launch one upstream process.
type ChildSpec struct {
	Name string
	Path string
	Args []string
	Env  []string
	Dir  string
}

// HY2ConfigPath returns the generated Hysteria config path.
func HY2ConfigPath(cfg *config.ProxyConfig) string {
	return filepath.Join(cfg.Paths.ConfigDir, HY2ConfigName)
}

// GOSTConfigPath returns the generated GOST config path.
func GOSTConfigPath(cfg *config.ProxyConfig) string {
	return filepath.Join(cfg.Paths.ConfigDir, GOSTConfigName)
}

// Render produces two upstream configs. The command path is the installed
// alias of egress-proxy, verified by the launcher before rendering.
func Render(cfg *config.ProxyConfig, statsAuth *config.StatsAuth, helperBin string) (*Rendered, error) {
	if cfg == nil {
		return nil, errors.New("proxycfg: nil config")
	}
	if statsAuth == nil {
		return nil, errors.New("proxycfg: stats-auth descriptor required")
	}
	if err := statsAuth.Validate(); err != nil {
		return nil, fmt.Errorf("proxycfg: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if statsAuth.HY2.Listen != cfg.Stats.HY2StatsBind || statsAuth.GOST.Listen != cfg.Stats.GOSTStatsBind {
		return nil, fmt.Errorf("proxycfg: stats-auth listeners (%s, %s) do not match proxy stats binds (%s, %s)",
			statsAuth.HY2.Listen, statsAuth.GOST.Listen, cfg.Stats.HY2StatsBind, cfg.Stats.GOSTStatsBind)
	}
	if !path.IsAbs(helperBin) || path.Clean(helperBin) != helperBin || path.Base(helperBin) != HY2AuthHelperName {
		return nil, errors.New("proxycfg: expected absolute path to the installed HY2 auth helper")
	}

	r := &Rendered{
		HY2ConfigPath:  HY2ConfigPath(cfg),
		GOSTConfigPath: GOSTConfigPath(cfg),
		GostGRPCAddr:   "unix://" + cfg.Paths.GOSTAuthSocket,
		HY2StatsSecret: statsAuth.HY2.Secret,
	}

	hy2, err := renderHY2(cfg, statsAuth, helperBin)
	if err != nil {
		return nil, err
	}
	gost, err := renderGOST(cfg, statsAuth)
	if err != nil {
		return nil, err
	}
	r.HY2YAML = hy2
	r.GOSTYAML = gost

	// Fail closed: never hand upstream a config whose authentication is not
	// forced through our adapter.
	if err := ValidateHY2Config(hy2, helperBin, cfg); err != nil {
		return nil, err
	}
	if err := ValidateGOSTConfig(gost, cfg, r.GostGRPCAddr); err != nil {
		return nil, err
	}
	return r, nil
}

// HY2ACLMatch builds the Hysteria 2.14 ACL expression rejecting all non-public
// destinations and blocked ports.
func HY2ACLMatch(blockedPorts []int) []string {
	var cidrExprs []string
	for _, c := range config.NonPublicV4 {
		cidrExprs = append(cidrExprs, fmt.Sprintf("cidr(%q)", c))
	}
	for _, c := range config.NonPublicV6 {
		// Hysteria 2.14's cidr matcher uses net.IPNet.Contains. That
		// interprets ::ffff:0:0/96 as IPv4 /0, rejecting every IPv4
		// destination. Match mapped literals before and after normalization.
		// The ordinary IPv4 rules above still cover normalized addresses.
		if c == "::ffff:0:0/96" {
			cidrExprs = append(cidrExprs, `((dst.host contains ":" && cidr("0.0.0.0/0")) || dst.ipv6 contains ".")`)
			continue
		}
		cidrExprs = append(cidrExprs, fmt.Sprintf("cidr(%q)", c))
	}
	addrExpr := strings.Join(cidrExprs, " || ")
	var portExprs []string
	for _, p := range blockedPorts {
		portExprs = append(portExprs, fmt.Sprintf("dst.port == %d", p))
	}
	portExpr := strings.Join(portExprs, " || ")
	if portExpr == "" {
		portExpr = "false"
	}
	return []string{addrExpr, portExpr}
}

func renderHY2(cfg *config.ProxyConfig, statsAuth *config.StatsAuth, helperBin string) ([]byte, error) {
	acl := HY2ACLMatch(cfg.Listeners.BlockedPorts)
	doc := map[string]any{
		"listen": cfg.Listeners.HY2Listen,
		"tls": map[string]any{
			"cert":     cfg.Paths.HY2CertFile,
			"key":      cfg.Paths.HY2KeyFile,
			"sniGuard": "disable",
		},
		"auth": map[string]any{
			"type":    "command",
			"command": helperBin,
		},
		"trafficStats": map[string]any{
			"listen": statsAuth.HY2.Listen,
			"secret": statsAuth.HY2.Secret,
		},
		"resolver": map[string]any{
			"type": "udp",
			"udp": map[string]any{
				"addr":    cfg.EgressResolver,
				"timeout": "4s",
			},
		},
		"outbounds": []any{
			map[string]any{"name": "direct", "type": "direct"},
		},
		"acl": map[string]any{
			"rules": []any{
				map[string]any{"outbound": "reject", "match": acl[0]},
				map[string]any{"outbound": "reject", "match": acl[1]},
				map[string]any{"outbound": "direct"},
			},
		},
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("proxycfg: marshal hysteria config: %w", err)
	}
	header := "# Generated by egress-proxy. Upstream pin: Hysteria 2.14.0 (app/v2.14.0).\n# Authentication is forced to the command helper; do not edit by hand.\n"
	return append([]byte(header), out...), nil
}

func renderGOST(cfg *config.ProxyConfig, statsAuth *config.StatsAuth) ([]byte, error) {
	overlay, err := cfg.OverlayAddr()
	if err != nil {
		return nil, fmt.Errorf("proxycfg: %w", err)
	}
	overlayStr := overlay.String()
	doc := map[string]any{
		"services": []any{
			map[string]any{
				"name":     GOSTServiceName,
				"addr":     net.JoinHostPort(overlayStr, fmt.Sprint(cfg.Listeners.SOCKSPort)),
				"resolver": GOSTResolverName,
				"handler": map[string]any{
					"type":   "socks5",
					"auther": GOSTAutherName,
					"metadata": map[string]any{
						"udp":               true,
						"bind":              false,
						"publicAddr":        overlayStr,
						"udp.bindRange.min": cfg.Listeners.RelayPortMin,
						"udp.bindRange.max": cfg.Listeners.RelayPortMax,
						"udpBufferSize":     65535,
					},
				},
				"listener": map[string]any{
					"type": "tcp",
				},
			},
		},
		"authers": []any{
			map[string]any{
				"name": GOSTAutherName,
				"plugin": map[string]any{
					"type": "grpc",
					"addr": "unix://" + cfg.Paths.GOSTAuthSocket,
				},
			},
		},
		"resolvers": []any{
			map[string]any{
				"name": GOSTResolverName,
				"nameservers": []any{
					map[string]any{
						"addr":    cfg.EgressResolver,
						"timeout": "4s",
					},
				},
			},
		},
		"metrics": map[string]any{
			"addr": statsAuth.GOST.Listen,
			"path": "/metrics",
			"auth": map[string]any{
				"username": statsAuth.GOST.Username,
				"password": statsAuth.GOST.Password,
			},
		},
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("proxycfg: marshal gost config: %w", err)
	}
	header := "# Generated by egress-proxy. Upstream pin: GOST 3.3.3 (go-gost/x v0.28.1).\n# SOCKS5 authentication is forced to the UDS gRPC auther plugin; do not edit by hand.\n"
	return append([]byte(header), out...), nil
}

// ValidateHY2Config asserts the rendered Hysteria config enforces our command
// authentication and references the installed helper and TLS files.
func ValidateHY2Config(data []byte, wantHelper string, cfg *config.ProxyConfig) error {
	var doc struct {
		Listen string `yaml:"listen"`
		TLS    struct {
			Cert string `yaml:"cert"`
			Key  string `yaml:"key"`
		} `yaml:"tls"`
		Auth struct {
			Type    string `yaml:"type"`
			Command string `yaml:"command"`
		} `yaml:"auth"`
		TrafficStats struct {
			Listen string `yaml:"listen"`
			Secret string `yaml:"secret"`
		} `yaml:"trafficStats"`
		ACL struct {
			Rules []map[string]any `yaml:"rules"`
		} `yaml:"acl"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("proxycfg: invalid rendered hysteria config: %w", err)
	}
	if doc.Auth.Type != "command" {
		return fmt.Errorf("proxycfg: hysteria config must use auth.type=command, got %q", doc.Auth.Type)
	}
	if doc.Auth.Command != wantHelper {
		return fmt.Errorf("proxycfg: hysteria auth.command %q != expected helper %q", doc.Auth.Command, wantHelper)
	}
	if doc.Listen != cfg.Listeners.HY2Listen {
		return fmt.Errorf("proxycfg: hysteria listen %q != configured %q", doc.Listen, cfg.Listeners.HY2Listen)
	}
	if doc.TLS.Cert != cfg.Paths.HY2CertFile || doc.TLS.Key != cfg.Paths.HY2KeyFile {
		return errors.New("proxycfg: hysteria TLS paths do not match configured hy2 cert/key")
	}
	if doc.TrafficStats.Listen != cfg.Stats.HY2StatsBind {
		return fmt.Errorf("proxycfg: hysteria trafficStats.listen %q != %q", doc.TrafficStats.Listen, cfg.Stats.HY2StatsBind)
	}
	if doc.TrafficStats.Secret == "" {
		return errors.New("proxycfg: hysteria trafficStats.secret must be set")
	}
	rules := doc.ACL.Rules
	if len(rules) != 3 || rules[2]["outbound"] != "direct" || len(rules[2]) != 1 {
		return errors.New("proxycfg: invalid hysteria ACL fallback")
	}
	for i, match := range HY2ACLMatch(cfg.Listeners.BlockedPorts) {
		if rules[i]["outbound"] != "reject" || rules[i]["match"] != match || len(rules[i]) != 2 {
			return errors.New("proxycfg: hysteria ACL must reject private addresses and blocked ports first")
		}
	}
	return nil
}

// ValidateGOSTConfig asserts the rendered GOST config forces the UDS gRPC
// auther plugin and never binds SOCKS/metrics on a wildcard address.
func ValidateGOSTConfig(data []byte, cfg *config.ProxyConfig, wantGRPCAddr string) error {
	var doc struct {
		Services []struct {
			Name    string `yaml:"name"`
			Addr    string `yaml:"addr"`
			Handler struct {
				Type     string         `yaml:"type"`
				Auther   string         `yaml:"auther"`
				Authers  []string       `yaml:"authers"`
				Metadata map[string]any `yaml:"metadata"`
			} `yaml:"handler"`
			Listener struct {
				Type string `yaml:"type"`
			} `yaml:"listener"`
		} `yaml:"services"`
		Authers []struct {
			Name   string `yaml:"name"`
			Plugin struct {
				Type string `yaml:"type"`
				Addr string `yaml:"addr"`
			} `yaml:"plugin"`
		} `yaml:"authers"`
		Metrics struct {
			Addr string `yaml:"addr"`
			Path string `yaml:"path"`
			Auth struct {
				Username string `yaml:"username"`
				Password string `yaml:"password"`
			} `yaml:"auth"`
		} `yaml:"metrics"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("proxycfg: invalid rendered gost config: %w", err)
	}
	if len(doc.Services) != 1 {
		return fmt.Errorf("proxycfg: gost config must define exactly one service, got %d", len(doc.Services))
	}
	svc := doc.Services[0]
	if svc.Name != GOSTServiceName || svc.Handler.Type != "socks5" || svc.Listener.Type != "tcp" {
		return errors.New("proxycfg: gost service must be tcp socks5 named " + GOSTServiceName)
	}
	if svc.Handler.Auther != GOSTAutherName || len(svc.Handler.Authers) != 0 {
		return errors.New("proxycfg: gost socks5 handler must force auther " + GOSTAutherName)
	}
	wantAddr := net.JoinHostPort(cfg.Listeners.OverlayIP, fmt.Sprint(cfg.Listeners.SOCKSPort))
	if svc.Addr != wantAddr {
		return fmt.Errorf("proxycfg: gost listen addr %q != overlay-only %q", svc.Addr, wantAddr)
	}
	host, _, err := net.SplitHostPort(svc.Addr)
	if err != nil || host == "" || net.ParseIP(host).IsUnspecified() {
		return errors.New("proxycfg: gost SOCKS listener must not bind a wildcard address")
	}
	md := svc.Handler.Metadata
	if md["udp"] != true || md["bind"] != false || md["publicAddr"] != cfg.Listeners.OverlayIP ||
		md["udp.bindRange.min"] != cfg.Listeners.RelayPortMin || md["udp.bindRange.max"] != cfg.Listeners.RelayPortMax ||
		len(md) != 6 || md["udpBufferSize"] != 65535 {
		return errors.New("proxycfg: unexpected GOST SOCKS options or UDP relay range")
	}
	if len(doc.Authers) != 1 {
		return errors.New("proxycfg: expected exactly one GOST authenticator")
	}
	foundAuther := false
	for _, a := range doc.Authers {
		if a.Name == GOSTAutherName {
			foundAuther = true
			if a.Plugin.Type != "grpc" || a.Plugin.Addr != wantGRPCAddr {
				return fmt.Errorf("proxycfg: gost auther plugin must be grpc at %s, got type=%q addr=%q", wantGRPCAddr, a.Plugin.Type, a.Plugin.Addr)
			}
		}
	}
	if !foundAuther {
		return errors.New("proxycfg: gost auther " + GOSTAutherName + " missing")
	}
	if doc.Metrics.Path != "/metrics" || doc.Metrics.Auth.Username == "" || doc.Metrics.Auth.Password == "" {
		return errors.New("proxycfg: GOST /metrics must require Basic authentication")
	}
	if doc.Metrics.Addr != cfg.Stats.GOSTStatsBind {
		return fmt.Errorf("proxycfg: gost metrics addr %q != %q", doc.Metrics.Addr, cfg.Stats.GOSTStatsBind)
	}
	mhost, _, err := net.SplitHostPort(doc.Metrics.Addr)
	if err != nil || mhost != "127.0.0.1" {
		return errors.New("proxycfg: gost metrics must bind 127.0.0.1 only")
	}
	return nil
}

// ChildSpecs builds the upstream process launch specs.
func ChildSpecs(cfg *config.ProxyConfig, r *Rendered) []ChildSpec {
	return []ChildSpec{
		{Name: "hy2", Path: cfg.Binaries.HY2, Args: []string{"server", "-c", r.HY2ConfigPath}, Dir: cfg.Paths.ProxyDir,
			Env: []string{"HYSTERIA_DISABLE_UPDATE_CHECK=true", "HYSTERIA_LOG_LEVEL=warn", HY2AuthSocketEnv + "=" + cfg.Paths.AuthSocket}},
		{Name: "gost", Path: cfg.Binaries.GOST, Args: []string{"-C", r.GOSTConfigPath}, Dir: cfg.Paths.ProxyDir},
	}
}

// WriteArtifacts durably writes both config
// files (0400: owner-read-only, only the proxy UID may read) into the
// proxy-owned generated directory (0700). Config files contain only the
// ephemeral stats API secrets, never control credentials.
func WriteArtifacts(cfg *config.ProxyConfig, r *Rendered) error {
	if err := fsutil.EnsureDir(cfg.Paths.ConfigDir, 0o700, -1, -1); err != nil {
		return err
	}
	if err := fsutil.AtomicWrite(r.HY2ConfigPath, r.HY2YAML, fsutil.AtomicWriteOptions{Mode: 0o400, UID: -1, GID: -1, SyncDir: false}); err != nil {
		return fmt.Errorf("proxycfg: write hysteria config: %w", err)
	}
	if err := fsutil.AtomicWrite(r.GOSTConfigPath, r.GOSTYAML, fsutil.AtomicWriteOptions{Mode: 0o400, UID: -1, GID: -1, SyncDir: true}); err != nil {
		return fmt.Errorf("proxycfg: write gost config: %w", err)
	}
	return nil
}

// CheckHY2KeyReadable verifies the proxy can read and parse the HY2 pair
// before starting Hysteria (fail fast with a clear error).
func CheckHY2KeyReadable(cfg *config.ProxyConfig) (*tlsmgr.Pair, error) {
	p, err := tlsmgr.LoadPair(cfg.Paths.HY2CertFile, cfg.Paths.HY2KeyFile)
	if err != nil {
		return nil, fmt.Errorf("proxycfg: hy2 TLS material unreadable by egress-proxy: %w", err)
	}
	if !p.IsP256() {
		return nil, errors.New("proxycfg: hy2 certificate is not P-256")
	}
	return p, nil
}
