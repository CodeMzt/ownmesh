// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// Host-side pin status values (persisted policy-keys.json).
const (
	PinActive  = "active"
	PinRetired = "retired"
)

// PinnedKey is one immutable pinned public binding with its local status.
// Removed/retired kids are kept forever as tombstones.
type PinnedKey struct {
	Kid       string
	Purpose   string
	PublicKey string
	NotBefore string
	NotAfter  string
	Status    string
}

// Binding returns the immutable KeyBinding part.
func (p PinnedKey) Binding() KeyBinding {
	return KeyBinding{Kid: p.Kid, Purpose: p.Purpose, PublicKey: p.PublicKey, NotBefore: p.NotBefore, NotAfter: p.NotAfter}
}

// PinnedFromBinding builds a pinned key from an immutable binding and status.
func PinnedFromBinding(kb KeyBinding, status string) PinnedKey {
	return PinnedKey{
		Kid: kb.Kid, Purpose: kb.Purpose, PublicKey: kb.PublicKey,
		NotBefore: kb.NotBefore, NotAfter: kb.NotAfter, Status: status,
	}
}

// PinState is the host-side durable key pin document (policy-keys.json). It
// contains public bindings, status/tombstones and the last verified
// policy_revision for display only. No secret key material, grants, peers or
// lease deadlines are stored.
type PinState struct {
	Version            int
	HostPolicyKeys     []PinnedKey
	PasswordTicketKeys []PinnedKey
	LastPolicyRevision uint64
}

// NewPinState returns an empty version-1 pin state.
func NewPinState() *PinState { return &PinState{Version: 1} }

// Clone deep-copies the pin state.
func (p *PinState) Clone() *PinState {
	if p == nil {
		return nil
	}
	out := &PinState{Version: p.Version, LastPolicyRevision: p.LastPolicyRevision}
	out.HostPolicyKeys = append(out.HostPolicyKeys, p.HostPolicyKeys...)
	out.PasswordTicketKeys = append(out.PasswordTicketKeys, p.PasswordTicketKeys...)
	return out
}

func parsePinnedKeys(v any, wantPurpose string) ([]PinnedKey, *Error) {
	arr, e := asArray(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	out := make([]PinnedKey, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		obj, e := asObject(item, CodeInvalidKey)
		if e != nil {
			return nil, e
		}
		if e := rejectUnknownFields(obj, "kid", "purpose", "public_key", "not_before", "not_after", "status"); e != nil {
			return nil, e
		}
		// Status is optional in fixture pin sets and defaults to active.
		status := PinActive
		if sv, ok := obj["status"]; ok {
			s, e := asString(sv, CodeInvalidKey)
			if e != nil {
				return nil, e
			}
			if s != PinActive && s != PinRetired {
				return nil, newError(CodeInvalidKey, "invalid pin status %q", s)
			}
			status = s
		}
		// Validate the plain key binding strictly (without status).
		plain := make(map[string]any, len(obj))
		for k, val := range obj {
			if k == "status" {
				continue
			}
			plain[k] = val
		}
		kb, e := ParsePlainKey(plain, wantPurpose)
		if e != nil {
			return nil, e
		}
		if _, dup := seen[kb.Kid]; dup {
			return nil, newError(CodeDuplicateKid, "duplicate pinned kid %q", kb.Kid).withKid(kb.Kid)
		}
		seen[kb.Kid] = struct{}{}
		out = append(out, PinnedKey{
			Kid: kb.Kid, Purpose: kb.Purpose, PublicKey: kb.PublicKey,
			NotBefore: kb.NotBefore, NotAfter: kb.NotAfter, Status: status,
		})
	}
	return out, nil
}

func pinnedKeyValue(p PinnedKey) map[string]any {
	return map[string]any{
		"kid": p.Kid, "purpose": p.Purpose, "public_key": p.PublicKey,
		"not_before": p.NotBefore, "not_after": p.NotAfter, "status": p.Status,
	}
}

// UnmarshalPinState parses a persisted pin document or vector pin fixture.
// Unknown fields, duplicates, invalid key objects and invalid statuses fail
// closed.
func UnmarshalPinState(data []byte) (*PinState, error) {
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	obj, e := asObject(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(obj, "version", "host_policy_keys", "password_ticket_keys", "last_policy_revision"); e != nil {
		return nil, e
	}
	ps := &PinState{Version: 1}
	if vv, ok := obj["version"]; ok {
		n, e := asInt(vv, CodeInvalidPayload)
		if e != nil || n != 1 {
			return nil, newError(CodeInvalidPayload, "unsupported pin state version")
		}
	}
	if hv, ok := obj["last_policy_revision"]; ok {
		n, e := asInt(hv, CodeInvalidPayload)
		if e != nil || n < 0 {
			return nil, newError(CodeInvalidPayload, "invalid last_policy_revision")
		}
		ps.LastPolicyRevision = uint64(n)
	}
	var hk, pk []PinnedKey
	if hv, ok := obj["host_policy_keys"]; ok {
		hk, e = parsePinnedKeys(hv, PurposeHostPolicy)
		if e != nil {
			return nil, e
		}
	}
	if pv, ok := obj["password_ticket_keys"]; ok {
		pk, e = parsePinnedKeys(pv, PurposePasswordTicket)
		if e != nil {
			return nil, e
		}
	}
	ps.HostPolicyKeys = hk
	ps.PasswordTicketKeys = pk
	return ps, nil
}

// MarshalPinState renders the pin state as canonical JSON.
func MarshalPinState(ps *PinState) ([]byte, error) {
	if ps == nil {
		return nil, newError(CodeInvalidPayload, "nil pin state")
	}
	hk := make([]any, len(ps.HostPolicyKeys))
	for i, k := range ps.HostPolicyKeys {
		hk[i] = pinnedKeyValue(k)
	}
	pk := make([]any, len(ps.PasswordTicketKeys))
	for i, k := range ps.PasswordTicketKeys {
		pk[i] = pinnedKeyValue(k)
	}
	obj := map[string]any{
		"version":              int64(1),
		"host_policy_keys":     hk,
		"password_ticket_keys": pk,
	}
	if ps.LastPolicyRevision > 0 {
		obj["last_policy_revision"] = int64(ps.LastPolicyRevision)
	}
	return EncodeCanonical(obj)
}

// LoadPinState reads and strictly parses a pin state file. A missing file
// returns an error wrapping os.ErrNotExist; callers must only seed initial
// installation pins on genuine first boot and must fail closed on corrupt
// state after initialization.
func LoadPinState(path string) (*PinState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return UnmarshalPinState(data)
}

// SavePinStateAtomic writes the pin state with temp+fsync+atomic rename and
// directory fsync (best effort on platforms where directory fsync is not
// supported). File mode is 0600.
func SavePinStateAtomic(path string, ps *PinState) error {
	data, err := MarshalPinState(ps)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".policy-keys-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// ErrPinStateMissing reports a missing policy-keys.json (distinguished from
// corrupt state).
var ErrPinStateMissing = errors.New("pin state file missing")
