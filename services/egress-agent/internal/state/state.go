// Package state persists egress-ctl's local lifecycle state (registration
// progress and TLS pin tracking) in egress-state/state.json.
//
// The state file contains no secret material: no tokens, no private keys and no
// proxy credentials. Only public SPKI pins, addresses and status flags are
// stored.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ownmesh/ownmesh/services/egress-agent/internal/fsutil"
)

const Schema = 1

// Registration phases tracked locally by egress-ctl. The control plane owns
// the authoritative egress_registration.phase (pending/active/degraded); the
// local view distinguishes "registered and pins staged" from pending/failed.
const (
	RegPhasePending    = "pending"
	RegPhaseRegistered = "registered"
	RegPhaseFailed     = "failed"
)

// State is the persisted egress-ctl state document.
type State struct {
	Schema       int               `json:"schema"`
	UpdatedAt    string            `json:"updated_at,omitempty"`
	Registration RegistrationState `json:"registration"`
	TLS          TLSState          `json:"tls"`
}

// RegistrationState records registration and pin-staging progress.
type RegistrationState struct {
	Phase           string `json:"phase"`
	Active          bool   `json:"active"`
	NodeID          string `json:"node_id,omitempty"`
	OverlayIPv4     string `json:"overlay_ipv4,omitempty"`
	OverlayIPv6     string `json:"overlay_ipv6,omitempty"`
	MetricsPort     int    `json:"metrics_port,omitempty"`
	MetricsPin      string `json:"metrics_pin,omitempty"`
	HY2PinStaged    bool   `json:"hy2_pin_staged,omitempty"`
	MetricsURL      string `json:"metrics_url,omitempty"`
	SubscriptionRev int64  `json:"subscription_rev,omitempty"`
	RegisteredAt    string `json:"registered_at,omitempty"`
	LastAttemptAt   string `json:"last_attempt_at,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	Attempts        uint64 `json:"attempts,omitempty"`
}

// TLSState records active/staged public SPKI pins and certificate expiry.
type TLSState struct {
	HY2Pin            string   `json:"hy2_pin,omitempty"`
	HY2NotAfter       string   `json:"hy2_not_after,omitempty"`
	MetricsPin        string   `json:"metrics_pin,omitempty"`
	MetricsNotAfter   string   `json:"metrics_not_after,omitempty"`
	StagedHY2Pin      string   `json:"staged_hy2_pin,omitempty"`
	PendingRetire     []string `json:"pending_retire,omitempty"`
	PendingConfirm    bool     `json:"pending_confirm,omitempty"`
	LastRenewalAt     string   `json:"last_renewal_at,omitempty"`
	LastRenewalError  string   `json:"last_renewal_error,omitempty"`
	LastRenewalResult string   `json:"last_renewal_result,omitempty"`
}

// New returns an empty pending state.
func New() *State {
	return &State{Schema: Schema, Registration: RegistrationState{Phase: RegPhasePending, Active: false}}
}

// Load reads path. A missing file returns a fresh pending state. A corrupt or
// unsupported file is an error (fail closed rather than guessing).
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return New(), nil
		}
		return nil, fmt.Errorf("state: read %s: %w", path, err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state: parse %s: %w", path, err)
	}
	if st.Schema != Schema {
		return nil, fmt.Errorf("state: unsupported schema %d in %s", st.Schema, path)
	}
	if st.Registration.Phase == "" {
		st.Registration.Phase = RegPhasePending
	}
	switch st.Registration.Phase {
	case RegPhasePending, RegPhaseRegistered, RegPhaseFailed:
	default:
		return nil, fmt.Errorf("state: invalid registration phase %q", st.Registration.Phase)
	}
	return &st, nil
}

// Save atomically persists st to path with mode 0600.
func Save(path string, st *State) error {
	st.Schema = Schema
	st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("state: marshal: %w", err)
	}
	data = append(data, '\n')
	if err := fsutil.AtomicWrite(path, data, fsutil.AtomicWriteOptions{Mode: 0o600, UID: -1, GID: -1, SyncDir: true}); err != nil {
		return fmt.Errorf("state: save %s: %w", path, err)
	}
	return nil
}

// RegistrationMatches reports whether the persisted active registration
// matches the current node identity and metrics pin.
func (st *State) RegistrationMatches(nodeID, overlayV4, overlayV6 string, metricsPort int, metricsPin string) bool {
	r := st.Registration
	return r.Active && r.Phase == RegPhaseRegistered && r.NodeID == nodeID &&
		r.OverlayIPv4 == overlayV4 && r.OverlayIPv6 == overlayV6 &&
		r.MetricsPort == metricsPort && r.MetricsPin == metricsPin
}

// Clone returns a deep copy (safe for concurrent readers).
func (st *State) Clone() *State {
	if st == nil {
		return nil
	}
	cp := *st
	cp.TLS.PendingRetire = append([]string(nil), st.TLS.PendingRetire...)
	return &cp
}
