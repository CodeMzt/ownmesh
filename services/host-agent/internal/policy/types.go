// Package policy implements host-policy lease fetching, signature
// verification under persisted pre-existing pins, durable pin state, and
// password-rotation ticket verification for the OwnMesh host agent.
package policy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"time"
)

const (
	HostPolicyPrefix      = "OwnMesh host policy v1\n"
	TicketPrefix          = "OwnMesh desktop password v1\n"
	SigningPrefix         = HostPolicyPrefix
	SchemaVersion         = 1
	PurposeHostPolicy     = "host-policy"
	PurposePasswordTicket = "password-ticket"
	StatusPinned          = "pinned"
	StatusRetired         = "retired"
	MaxPolicyBodyDefault  = 1 << 20
	HardMaxTTLSeconds     = 300
	TicketTTLDefault      = 45 * time.Second
	TicketTTLMax          = 120 * time.Second
	TicketTTLMin          = 30 * time.Second
)

var (
	kidRe          = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	deviceIDRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	deviceNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	nonceRe        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	challengeHexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Error is a stable verification failure with a machine-readable code.
type Error struct {
	Code    string
	Message string
	Kid     string
	Field   string
}

func (e *Error) Error() string {
	if e.Kid != "" {
		return fmt.Sprintf("policy: %s (kid=%s): %s", e.Code, e.Kid, e.Message)
	}
	if e.Field != "" {
		return fmt.Sprintf("policy: %s (field=%s): %s", e.Code, e.Field, e.Message)
	}
	return fmt.Sprintf("policy: %s: %s", e.Code, e.Message)
}

func errf(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// KeyBinding is an immutable public key pin for a host-policy or
// password-ticket key. Status/tombstone records are forward-only.
type KeyBinding struct {
	Kid       string `json:"kid"`
	Purpose   string `json:"purpose"`
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	Status    string `json:"status"`
	Tombstone bool   `json:"tombstone,omitempty"`

	// Parsed fields (not serialized).
	pub       ed25519.PublicKey `json:"-"`
	notBefore time.Time         `json:"-"`
	notAfter  time.Time         `json:"-"`
}

// PinState is the persisted node-local key state (policy-keys.json). It holds
// public pins, status/tombstones, and the last verified revision for display
// only; it never contains grants, peers, lease deadlines, or secret keys.
type PinState struct {
	SchemaVersion      int          `json:"schema_version"`
	HostPolicyKeys     []KeyBinding `json:"host_policy_keys"`
	PasswordTicketKeys []KeyBinding `json:"password_ticket_keys"`
	LastPolicyRevision int64        `json:"last_policy_revision"`
}

// Peer is a display/identity record from the signed policy.
type Peer struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

// Grant is a directional authorization bound to a source device public key.
type Grant struct {
	SourceID  string `json:"source_id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Remote    string `json:"remote"`
	Files     string `json:"files"`
	Clipboard bool   `json:"clipboard"`
}

// HostPolicy is the signed host-policy payload (no kid field).
type HostPolicy struct {
	V                  int         `json:"v"`
	TargetID           string      `json:"target_id"`
	Target             string      `json:"target"`
	Nonce              string      `json:"nonce"`
	IssuedAt           string      `json:"issued_at"`
	ExpiresAt          string      `json:"expires_at"`
	PolicyRevision     int64       `json:"policy_revision"`
	Peers              []Peer      `json:"peers"`
	Grants             []Grant     `json:"grants"`
	HostPolicyKeys     []KeyObject `json:"host_policy_keys"`
	PasswordTicketKeys []KeyObject `json:"password_ticket_keys"`

	issuedAt  time.Time
	expiresAt time.Time
}

// KeyObject is a canonical announced key object without signer status.
type KeyObject struct {
	Kid       string `json:"kid"`
	Purpose   string `json:"purpose"`
	PublicKey string `json:"public_key"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// GrantForPublicKey returns the grant matching a canonical device public key,
// or nil.
func (p *HostPolicy) GrantForPublicKey(canonicalKey string) *Grant {
	if p == nil {
		return nil
	}
	for i := range p.Grants {
		if p.Grants[i].PublicKey == canonicalKey {
			return &p.Grants[i]
		}
	}
	return nil
}

// PeerByID returns the peer with the given id, or nil.
func (p *HostPolicy) PeerByID(id string) *Peer {
	if p == nil {
		return nil
	}
	for i := range p.Peers {
		if p.Peers[i].ID == id {
			return &p.Peers[i]
		}
	}
	return nil
}

// GrantForSource returns the grant for a source device id, or nil.
func (p *HostPolicy) GrantForSource(sourceID string) *Grant {
	if p == nil {
		return nil
	}
	for i := range p.Grants {
		if p.Grants[i].SourceID == sourceID {
			return &p.Grants[i]
		}
	}
	return nil
}

// ParseRFC3339UTC parses a canonical UTC RFC3339 timestamp (second precision,
// trailing Z).
func ParseRFC3339UTC(s string) (time.Time, error) {
	if len(s) < 20 || s[len(s)-1] != 'Z' {
		return time.Time{}, fmt.Errorf("timestamp %q must be canonical UTC RFC3339 (Z suffix)", s)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid timestamp %q: %w", s, err)
	}
	if t.UTC().Format(time.RFC3339) != s {
		return time.Time{}, fmt.Errorf("timestamp %q is not canonical RFC3339", s)
	}
	return t.UTC(), nil
}

// ParseKeyBinding validates an announced key object for the expected purpose
// and returns a normalised binding.
func ParseKeyBinding(k KeyObject, purpose string) (KeyBinding, error) {
	if !kidRe.MatchString(k.Kid) {
		return KeyBinding{}, errf("invalid_key", "kid %q does not match %s", k.Kid, kidRe.String())
	}
	if k.Purpose != purpose {
		return KeyBinding{}, errf("invalid_key", "key %q purpose %q does not match %q", k.Kid, k.Purpose, purpose)
	}
	if len(k.PublicKey) != 43 {
		return KeyBinding{}, errf("invalid_key", "key %q public_key must be 43 characters of unpadded base64url", k.Kid)
	}
	pub, err := base64.RawURLEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return KeyBinding{}, errf("invalid_key", "key %q public_key is not an Ed25519 key", k.Kid)
	}
	if base64.RawURLEncoding.EncodeToString(pub) != k.PublicKey {
		return KeyBinding{}, errf("invalid_key", "key %q public_key is not canonical base64url", k.Kid)
	}
	nb, err := ParseRFC3339UTC(k.NotBefore)
	if err != nil {
		return KeyBinding{}, errf("invalid_key", "key %q not_before: %v", k.Kid, err)
	}
	na, err := ParseRFC3339UTC(k.NotAfter)
	if err != nil {
		return KeyBinding{}, errf("invalid_key", "key %q not_after: %v", k.Kid, err)
	}
	if !nb.Before(na) {
		return KeyBinding{}, errf("invalid_key", "key %q not_before must precede not_after", k.Kid)
	}
	return KeyBinding{
		Kid:       k.Kid,
		Purpose:   k.Purpose,
		PublicKey: k.PublicKey,
		NotBefore: k.NotBefore,
		NotAfter:  k.NotAfter,
		Status:    StatusPinned,
		pub:       ed25519.PublicKey(pub),
		notBefore: nb,
		notAfter:  na,
	}, nil
}

// hydrate fills parsed fields on a binding loaded from disk.
func (k *KeyBinding) hydrate(purpose string) error {
	if k.Purpose != purpose {
		return fmt.Errorf("key %q has purpose %q, expected %q", k.Kid, k.Purpose, purpose)
	}
	if k.Status != StatusPinned && k.Status != StatusRetired {
		return fmt.Errorf("key %q has invalid status %q", k.Kid, k.Status)
	}
	if k.Tombstone && k.Status != StatusRetired {
		return fmt.Errorf("key %q tombstone must be retired", k.Kid)
	}
	normalized, err := ParseKeyBinding(KeyObject{
		Kid: k.Kid, Purpose: k.Purpose, PublicKey: k.PublicKey, NotBefore: k.NotBefore, NotAfter: k.NotAfter,
	}, purpose)
	if err != nil {
		return err
	}
	k.pub = normalized.pub
	k.notBefore = normalized.notBefore
	k.notAfter = normalized.notAfter
	return nil
}

// SameBinding reports whether two bindings pin the same kid material and
// validity.
func (k KeyBinding) SameBinding(o KeyBinding) bool {
	return k.Kid == o.Kid && k.Purpose == o.Purpose && k.PublicKey == o.PublicKey &&
		k.NotBefore == o.NotBefore && k.NotAfter == o.NotAfter
}

// Eligible reports whether the key may authenticate documents at time now.
func (k KeyBinding) Eligible(now time.Time) bool {
	if k.Tombstone || k.Status != StatusPinned || k.Purpose == "" {
		return false
	}
	return !now.Before(k.notBefore) && !now.After(k.notAfter)
}

// ParseDevicePublicKey validates a grant device public key (Ed25519 32 bytes
// or uncompressed P-256 65 bytes, both unpadded base64url).
func ParseDevicePublicKey(s string) (any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url")
	}
	if base64.RawURLEncoding.EncodeToString(raw) != s {
		return nil, fmt.Errorf("non-canonical base64url")
	}
	switch len(raw) {
	case ed25519.PublicKeySize:
		return ed25519.PublicKey(raw), nil
	case 65:
		if raw[0] != 0x04 {
			return nil, fmt.Errorf("invalid P-256 point prefix")
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), raw)
		if x == nil || y == nil {
			return nil, fmt.Errorf("invalid P-256 point")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	default:
		return nil, fmt.Errorf("unsupported device key length %d", len(raw))
	}
}

func validatePeer(p Peer, index int) error {
	if !deviceIDRe.MatchString(p.ID) {
		return errf("invalid_peers", "peers[%d].id %q is invalid", index, p.ID)
	}
	if !deviceNameRe.MatchString(p.Name) {
		return errf("invalid_peers", "peers[%d].name %q is invalid", index, p.Name)
	}
	if len(p.Addresses) == 0 || len(p.Addresses) > 64 {
		return errf("invalid_peers", "peers[%d] must have 1..64 addresses", index)
	}
	for _, a := range p.Addresses {
		if net.ParseIP(a) == nil {
			return errf("invalid_peers", "peers[%d] address %q is not an IP address", index, a)
		}
	}
	return nil
}

func validateGrant(g Grant, peers map[string]Peer, index int) error {
	if !deviceIDRe.MatchString(g.SourceID) {
		return errf("invalid_grants", "grants[%d].source_id %q is invalid", index, g.SourceID)
	}
	peer, ok := peers[g.SourceID]
	if !ok {
		return errf("invalid_grants", "grants[%d].source_id %q has no peer entry", index, g.SourceID)
	}
	if g.Name != peer.Name {
		return errf("invalid_grants", "grants[%d].name %q does not match peer name %q", index, g.Name, peer.Name)
	}
	if _, err := ParseDevicePublicKey(g.PublicKey); err != nil {
		return errf("invalid_grants", "grants[%d].public_key: %v", index, err)
	}
	switch g.Remote {
	case "deny", "view", "control":
	default:
		return errf("invalid_grants", "grants[%d].remote %q is invalid", index, g.Remote)
	}
	switch g.Files {
	case "deny", "read", "write":
	default:
		return errf("invalid_grants", "grants[%d].files %q is invalid", index, g.Files)
	}
	if g.Clipboard && g.Remote != "control" {
		return errf("invalid_grants", "grants[%d] clipboard requires control", index)
	}
	if g.Files == "deny" && g.Remote == "deny" {
		return errf("invalid_grants", "grants[%d] has no permitted channel", index)
	}
	return nil
}
