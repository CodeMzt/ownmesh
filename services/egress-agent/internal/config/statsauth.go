package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/fsutil"
)

// StatsAuth is the runtime descriptor of the provider-local stats APIs.
//
// egress-proxy binds Hysteria's trafficStats API and GOST's metrics service to
// 127.0.0.1 only and protects each with an independent random secret.
// egress-ctl (UID 10003) is the only poller: it generates this file, writes it
// to the shared runtime directory (0640, owner ctl, group ownmesh-egress) and
// reads the same secrets for polling. egress-proxy reads it (group traversal)
// and copies the secrets into its 0400 generated configs. Secrets never cross
// the network and are never logged.
type StatsAuth struct {
	Schema int           `json:"schema"`
	HY2    HY2StatsAuth  `json:"hy2"`
	GOST   GOSTStatsAuth `json:"gost"`
}

// HY2StatsAuth describes the Hysteria trafficStats loopback API.
type HY2StatsAuth struct {
	Listen string `json:"listen"` // 127.0.0.1:21090
	Secret string `json:"secret"` // sent verbatim in the Authorization header
}

// GOSTStatsAuth describes the GOST metrics loopback API (HTTP Basic auth).
type GOSTStatsAuth struct {
	Listen   string `json:"listen"` // 127.0.0.1:21091
	Username string `json:"username"`
	Password string `json:"password"`
}

const (
	StatsAuthSchema   = 1
	statsSecretHexLen = 64 // 32 random bytes hex encoded
)

// Validate checks structural invariants of a StatsAuth descriptor.
func (s *StatsAuth) Validate() error {
	if s == nil {
		return errors.New("stats-auth: nil descriptor")
	}
	if s.Schema != StatsAuthSchema {
		return fmt.Errorf("stats-auth: unsupported schema %d", s.Schema)
	}
	for name, raw := range map[string]string{"hy2.listen": s.HY2.Listen, "gost.listen": s.GOST.Listen} {
		host, _, err := ParseHostPort(raw, false)
		if err != nil {
			return fmt.Errorf("stats-auth: %s: %v", name, err)
		}
		if host.String() != "127.0.0.1" {
			return fmt.Errorf("stats-auth: %s must bind 127.0.0.1, got %q", name, raw)
		}
	}
	if s.HY2.Listen == s.GOST.Listen {
		return errors.New("stats-auth: hy2 and gost stats listeners must differ")
	}
	if err := validateStatsSecret("hy2.secret", s.HY2.Secret); err != nil {
		return err
	}
	if err := validateStatsSecret("gost.password", s.GOST.Password); err != nil {
		return err
	}
	if s.GOST.Username == "" || len(s.GOST.Username) > 64 {
		return errors.New("stats-auth: gost.username must be 1..64 characters")
	}
	if s.HY2.Secret == s.GOST.Password {
		return errors.New("stats-auth: hy2 and gost secrets must be independent")
	}
	return nil
}

func validateStatsSecret(name, v string) error {
	if len(v) < statsSecretHexLen {
		return fmt.Errorf("stats-auth: %s must be at least %d hex characters", name, statsSecretHexLen)
	}
	if _, err := hex.DecodeString(v); err != nil {
		return fmt.Errorf("stats-auth: %s must be hex encoded", name)
	}
	return nil
}

func randomSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("stats-auth: random secret: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// LoadStatsAuth reads and validates a stats-auth descriptor file.
func LoadStatsAuth(path string) (*StatsAuth, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("stats-auth: read %s: %w", path, err)
	}
	var s StatsAuth
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("stats-auth: parse %s: %w", path, err)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%w (%s)", err, path)
	}
	return &s, nil
}

// EnsureStatsAuth loads path when it already matches the configured listen
// addresses, otherwise generates fresh independent secrets and writes the file
// atomically with mode 0640. On Linux the group is set to egressGID when > 0.
// It returns the descriptor and whether it was (re)generated.
func EnsureStatsAuth(path, hy2Listen, gostListen string, egressGID int) (*StatsAuth, bool, error) {
	if existing, err := LoadStatsAuth(path); err == nil {
		if existing.HY2.Listen == hy2Listen && existing.GOST.Listen == gostListen {
			// Re-apply the intended mode/ownership in case the file was
			// recreated with different permissions.
			if err := os.Chmod(path, 0o640); err != nil {
				return nil, false, fmt.Errorf("stats-auth: chmod %s: %w", path, err)
			}
			if err := applyGroup(path, egressGID); err != nil {
				return nil, false, err
			}
			return existing, false, nil
		}
	}
	hy2Secret, err := randomSecret()
	if err != nil {
		return nil, false, err
	}
	gostSecret, err := randomSecret()
	if err != nil {
		return nil, false, err
	}
	s := &StatsAuth{
		Schema: StatsAuthSchema,
		HY2:    HY2StatsAuth{Listen: hy2Listen, Secret: hy2Secret},
		GOST:   GOSTStatsAuth{Listen: gostListen, Username: "ownmesh", Password: gostSecret},
	}
	if err := s.Validate(); err != nil {
		return nil, false, err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, false, err
	}
	data = append(data, '\n')
	opts := fsutil.AtomicWriteOptions{Mode: 0o640, UID: -1, GID: -1, SyncDir: true}
	if egressGID > 0 {
		opts.GID = egressGID
	}
	if err := fsutil.AtomicWrite(path, data, opts); err != nil {
		return nil, false, fmt.Errorf("stats-auth: write %s: %w", path, err)
	}
	return s, true, nil
}

func applyGroup(path string, gid int) error {
	if gid <= 0 {
		return nil
	}
	return chownGroup(path, gid)
}

// StatsAuthMatchesConfig reports whether s matches the configured endpoints.
func (s *StatsAuth) StatsAuthMatchesConfig(hy2Listen, gostListen string) bool {
	return s != nil && s.HY2.Listen == hy2Listen && s.GOST.Listen == gostListen && s.Validate() == nil
}

// Redacted returns a log-safe copy with secrets removed.
func (s *StatsAuth) Redacted() StatsAuth {
	out := StatsAuth{Schema: s.Schema}
	out.HY2.Listen = s.HY2.Listen
	out.GOST.Listen = s.GOST.Listen
	out.GOST.Username = s.GOST.Username
	if s.HY2.Secret != "" {
		out.HY2.Secret = "[REDACTED]"
	}
	if s.GOST.Password != "" {
		out.GOST.Password = "[REDACTED]"
	}
	return out
}

// ParseStatsAuthJSON parses a descriptor from raw bytes (tests/tools).
func ParseStatsAuthJSON(data []byte) (*StatsAuth, error) {
	var s StatsAuth
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}
