// SPDX-License-Identifier: GPL-3.0-or-later

// Package remote is the public Go API of the shared OwnMesh remote engine. It
// re-exports the bounded C-ABI engine core and the trust/VncAuth helpers used
// by platform adapters (NAPI/JNI) and host tools. Internal packages stay
// internal; platform code imports only this package.
package remote

import (
	"time"

	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/remoteops"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/trust"
	"ownmesh/remote-go/internal/vnc"
)

// Engine boundary types and constructors (C ABI core).
type (
	Engine        = transport.Engine
	CallbackEvent = transport.CallbackEvent
	Callback      = transport.Callback
	OpHandler     = transport.OpHandler
	CallContext   = transport.CallContext
	BorrowedFD    = transport.BorrowedFD
	FDBorrower    = transport.FDBorrower
	OSFDBorrower  = transport.OSFDBorrower
	FrameMeta     = transport.FrameMeta
	Rect          = transport.Rect
	EngineError   = transport.Error
)

// Engine constants.
const (
	EngineVersion   = transport.EngineVersion
	EnvelopeVersion = transport.EnvelopeVersion
	MaxRequestJSON  = transport.MaxRequestJSON
	MaxSessions     = transport.MaxSessions
)

// NewEngine creates the pure-Go engine core (max 4 active sessions).
func NewEngine(opts ...transport.EngineOption) *Engine { return transport.NewEngine(opts...) }

// WithFDBorrower injects a custom fd duplication backend.
func WithFDBorrower(b transport.FDBorrower) transport.EngineOption {
	return transport.WithFDBorrower(b)
}

// Version returns the engine version string used by mesh_version.
func Version() string { return transport.EngineVersion }

// Trust verification surface (signed documents, vectors, monotonic lease).
type (
	Bundle                = trust.Bundle
	BundleOptions         = trust.BundleOptions
	TrustState            = trust.TrustState
	ParsedLocator         = trust.ParsedLocator
	PinState              = trust.PinState
	PinnedKey             = trust.PinnedKey
	InventoryOptions      = trust.InventoryOptions
	InventoryResult       = trust.InventoryResult
	HostPolicyOptions     = trust.HostPolicyOptions
	HostPolicyResult      = trust.HostPolicyResult
	PasswordTicketOptions = trust.PasswordTicketOptions
	PasswordTicketResult  = trust.PasswordTicketResult
	Lease                 = trust.Lease
	LeaseTracker          = trust.LeaseTracker
	MonotonicClock        = trust.MonotonicClock
	TrustError            = trust.Error
)

// VerifyBundle validates a signed bootstrap bundle at the given clock.
func VerifyBundle(data []byte, now time.Time) (*Bundle, error) {
	return trust.VerifyBundle(data, trust.BundleOptions{Now: now})
}

// ParseLocator strictly parses an ownmesh://join/v1 locator.
func ParseLocator(raw string) (*ParsedLocator, error) {
	loc, e := trust.ParseLocator(raw)
	if e != nil {
		return nil, e
	}
	return loc, nil
}

// BuildLocator builds the canonical locator for a binding.
func BuildLocator(portalOrigin, bootstrapID, fingerprint string) (string, error) {
	loc, e := trust.BuildLocator(portalOrigin, bootstrapID, fingerprint)
	if e != nil {
		return "", e
	}
	return loc, nil
}

// VerifyLocatorBundle checks the s/b/f binding between locator and bundle.
func VerifyLocatorBundle(loc *ParsedLocator, b *Bundle) error {
	if e := trust.VerifyLocatorBundle(loc, b); e != nil {
		return e
	}
	return nil
}

// TrustStateFromBundle seeds initial client trust state from a verified bundle.
func TrustStateFromBundle(b *Bundle) *TrustState { return trust.TrustStateFromBundle(b) }

// PinStateFromBundle seeds initial host key pins from a verified bundle.
func PinStateFromBundle(b *Bundle) *PinState { return trust.PinStateFromBundle(b) }

// UnmarshalTrustState strictly parses persisted trust state.
func UnmarshalTrustState(data []byte) (*TrustState, error) { return trust.UnmarshalTrustState(data) }

// UnmarshalPinState strictly parses persisted host pin state.
func UnmarshalPinState(data []byte) (*PinState, error) { return trust.UnmarshalPinState(data) }

// VerifyInventory verifies a signed inventory envelope under pre-existing trust.
func VerifyInventory(envelope []byte, state *TrustState, opts InventoryOptions) (*InventoryResult, error) {
	return trust.VerifyInventory(envelope, state, opts)
}

// VerifyHostPolicy verifies a host-policy response and computes the monotonic lease deadline.
func VerifyHostPolicy(envelope []byte, opts HostPolicyOptions) (*HostPolicyResult, error) {
	return trust.VerifyHostPolicy(envelope, opts)
}

// VerifyPasswordTicket verifies a desktop password-rotation ticket response.
func VerifyPasswordTicket(response []byte, opts PasswordTicketOptions) (*PasswordTicketResult, error) {
	return trust.VerifyPasswordTicket(response, opts)
}

// NewLeaseTracker creates an empty monotonic lease tracker (deny until verified).
func NewLeaseTracker(clock trust.MonotonicClock) *LeaseTracker {
	return trust.NewLeaseTracker(clock)
}

// CodeOf returns the stable error code of a trust/engine error, or "".
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	if c := trust.CodeOf(err); c != "" {
		return c
	}
	if c := transport.CodeOf(err); c != "" {
		return c
	}
	return vnc.CodeOf(err)
}

// VncAuth / desktop credential helpers (engine-internal credential handling).
// DeriveDesktopCredential implements 03 §6.2 (8 printable ASCII bytes pass
// through; otherwise PBKDF2-HMAC-SHA256 600000 iterations, 6-byte key rendered
// as 8 base64url characters).
func DeriveDesktopCredential(passphrase, peerID string) ([vnc.CredentialBytes]byte, error) {
	return vnc.DeriveCredential(passphrase, peerID)
}

// VncAuthResponse computes the 16-byte DES challenge response for an 8-byte
// credential. Callers must zeroize credential buffers after use.
func VncAuthResponse(credential, challenge []byte) ([vnc.ResponseBytes]byte, error) {
	return vnc.Response(credential, challenge)
}

// RFB platform operation registration surface (8.5b rfb.open/rfb.close).
type (
	RFBDeps         = remoteops.Deps
	RFBDialer       = remoteops.Dialer
	RFBDialParams   = remoteops.DialParams
	RFBClock        = remoteops.Clock
	RFBPublishFunc  = remoteops.PublishFunc
	SSHKey          = keystore.SSHKey
	CredentialVault = keystore.CredentialVault
)

// RegisterRemoteOps installs the shared RFB operations (rfb.open, rfb.close)
// on an engine. Platform adapters supply keystore key/vault implementations in
// deps; the C ABI uses zero deps and the default SSH dialer.
func RegisterRemoteOps(e *Engine, deps RFBDeps) error {
	return remoteops.Register(e, deps)
}
