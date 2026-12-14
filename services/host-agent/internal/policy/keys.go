package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"ownmesh/services/host-agent/internal/canonjson"
	"ownmesh/services/host-agent/internal/store"
)

const (
	markerFileName = "policy-keys.initialized"
	maxStateBytes  = 256 * 1024
)

var (
	// ErrStateMissingInitialized means the persisted state file is absent but
	// the initialization marker exists: never fall back to installation pins.
	ErrStateMissingInitialized = errors.New("policy: persisted policy key state is missing after initialization; re-enrollment required")
	// ErrStateCorrupt means the persisted state file is unreadable or invalid.
	ErrStateCorrupt = errors.New("policy: persisted policy key state is corrupt")
	// ErrNoInitialPins means first boot has no usable installation pins.
	ErrNoInitialPins = errors.New("policy: no initial host-policy key pins configured for first boot")
)

// StateStore owns the persisted pin state file and its initialization marker.
type StateStore struct {
	path       string
	markerPath string
	mu         sync.RWMutex
	state      *PinState
}

// OpenStateStore loads persisted pin state or, only on genuine first boot
// (no state file AND no initialization marker), initializes it from the
// installation pins and persists it atomically.
func OpenStateStore(path string, initialHost, initialTicket []KeyBinding) (*StateStore, error) {
	if path == "" {
		return nil, errors.New("policy: empty state path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	path = abs
	markerPath := filepath.Join(filepath.Dir(path), markerFileName)
	s := &StateStore{path: path, markerPath: markerPath}

	if _, statErr := os.Stat(path); statErr == nil {
		data, err := store.ReadFileStrict(path, maxStateBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrStateCorrupt, err)
		}
		st, err := parsePinState(data)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrStateCorrupt, err)
		}
		s.state = st
		if _, merr := os.Stat(markerPath); errors.Is(merr, os.ErrNotExist) {
			// The state file itself proves initialization; repair the marker.
			_ = writeMarker(markerPath)
		}
		return s, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %v", ErrStateCorrupt, statErr)
	}

	// State file is absent. If the marker exists, this is NOT first boot.
	if _, merr := os.Stat(markerPath); merr == nil {
		return nil, ErrStateMissingInitialized
	} else if !errors.Is(merr, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: marker: %v", ErrStateCorrupt, merr)
	}

	// Genuine first boot: initial pins are mandatory.
	if len(initialHost) == 0 {
		return nil, ErrNoInitialPins
	}
	st := &PinState{
		SchemaVersion:      SchemaVersion,
		HostPolicyKeys:     make([]KeyBinding, 0, len(initialHost)),
		PasswordTicketKeys: make([]KeyBinding, 0, len(initialTicket)),
		LastPolicyRevision: 0,
	}
	seen := make(map[string]string)
	add := func(list []KeyBinding, purpose string) ([]KeyBinding, error) {
		out := make([]KeyBinding, 0, len(list))
		for _, in := range list {
			kb, err := ParseKeyBinding(KeyObject{
				Kid: in.Kid, Purpose: purpose, PublicKey: in.PublicKey, NotBefore: in.NotBefore, NotAfter: in.NotAfter,
			}, purpose)
			if err != nil {
				return nil, err
			}
			if prev, dup := seen[kb.Kid]; dup {
				return nil, errf("invalid_key", "duplicate kid %q across %s and %s", kb.Kid, prev, purpose)
			}
			seen[kb.Kid] = purpose
			out = append(out, kb)
		}
		return out, nil
	}
	if st.HostPolicyKeys, err = add(initialHost, PurposeHostPolicy); err != nil {
		return nil, fmt.Errorf("policy: initial host-policy keys: %w", err)
	}
	if st.PasswordTicketKeys, err = add(initialTicket, PurposePasswordTicket); err != nil {
		return nil, fmt.Errorf("policy: initial password-ticket keys: %w", err)
	}
	if err := store.EnsureDir(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("policy: create state dir: %w", err)
	}
	if err := persistPinState(path, st); err != nil {
		return nil, fmt.Errorf("policy: persist initial state: %w", err)
	}
	if err := writeMarker(markerPath); err != nil {
		return nil, fmt.Errorf("policy: write initialization marker: %w", err)
	}
	s.state = st
	return s, nil
}

func writeMarker(path string) error {
	content := []byte("{\"schema_version\":1,\"initialized\":true}\n")
	return store.WriteFileAtomic(path, content, 0o600)
}

func parsePinState(data []byte) (*PinState, error) {
	st := &PinState{}
	if err := canonjson.DecodeStrict(data, st); err != nil {
		return nil, err
	}
	if st.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported schema_version %d", st.SchemaVersion)
	}
	if st.LastPolicyRevision < 0 {
		return nil, fmt.Errorf("negative last_policy_revision")
	}
	if st.HostPolicyKeys == nil {
		st.HostPolicyKeys = []KeyBinding{}
	}
	if st.PasswordTicketKeys == nil {
		st.PasswordTicketKeys = []KeyBinding{}
	}
	seen := make(map[string]string)
	hydrate := func(list []KeyBinding, purpose string) error {
		for i := range list {
			if err := list[i].hydrate(purpose); err != nil {
				return err
			}
			if prev, dup := seen[list[i].Kid]; dup {
				return fmt.Errorf("duplicate kid %q across %s and %s", list[i].Kid, prev, purpose)
			}
			seen[list[i].Kid] = purpose
		}
		return nil
	}
	if err := hydrate(st.HostPolicyKeys, PurposeHostPolicy); err != nil {
		return nil, err
	}
	if err := hydrate(st.PasswordTicketKeys, PurposePasswordTicket); err != nil {
		return nil, err
	}
	return st, nil
}

func persistPinState(path string, st *PinState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return store.WriteFileAtomic(path, data, 0o600)
}

// Path returns the persisted state file path.
func (s *StateStore) Path() string { return s.path }

// MarkerPath returns the initialization marker path.
func (s *StateStore) MarkerPath() string { return s.markerPath }

// State returns a deep copy of the current persisted state.
func (s *StateStore) State() *PinState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return clonePinState(s.state)
}

func clonePinState(in *PinState) *PinState {
	if in == nil {
		return nil
	}
	out := &PinState{
		SchemaVersion:      in.SchemaVersion,
		HostPolicyKeys:     append([]KeyBinding(nil), in.HostPolicyKeys...),
		PasswordTicketKeys: append([]KeyBinding(nil), in.PasswordTicketKeys...),
		LastPolicyRevision: in.LastPolicyRevision,
	}
	return out
}

func keyListsEqual(a, b []KeyBinding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if !x.SameBinding(y) || x.Status != y.Status || x.Tombstone != y.Tombstone {
			return false
		}
	}
	return true
}

// statesEqual compares persisted content.
func statesEqual(a, b *PinState) bool {
	return a.SchemaVersion == b.SchemaVersion &&
		a.LastPolicyRevision == b.LastPolicyRevision &&
		keyListsEqual(a.HostPolicyKeys, b.HostPolicyKeys) &&
		keyListsEqual(a.PasswordTicketKeys, b.PasswordTicketKeys)
}

// Commit atomically persists newState if it differs from the current state.
// It serialises concurrent writers and returns whether a write occurred.
func (s *StateStore) Commit(newState *PinState) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if statesEqual(s.state, newState) {
		return false, nil
	}
	// Never allow an older revision to overwrite a newer one.
	if newState.LastPolicyRevision < s.state.LastPolicyRevision {
		return false, errf("revision_regression", "refusing to persist revision %d below %d", newState.LastPolicyRevision, s.state.LastPolicyRevision)
	}
	if err := persistPinState(s.path, newState); err != nil {
		return false, err
	}
	if _, err := os.Stat(s.markerPath); errors.Is(err, os.ErrNotExist) {
		if err := writeMarker(s.markerPath); err != nil {
			return true, fmt.Errorf("policy: state persisted but marker write failed: %w", err)
		}
	}
	s.state = clonePinState(newState)
	return true, nil
}
