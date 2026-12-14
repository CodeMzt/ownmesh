// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"regexp"
	"time"
)

// Signing prefixes registered in 04 §3.3. No trailing newline is appended to
// the canonical payload beyond the prefix's own newline.
const (
	PrefixInventory       = "OwnMesh inventory v1\n"
	PrefixTargetCert      = "OwnMesh target-certificate v1\n"
	PrefixHostPolicy      = "OwnMesh host policy v1\n"
	PrefixDesktopPassword = "OwnMesh desktop password v1\n"
	PrefixBootstrapFP     = "OwnMesh bootstrap v1\n"
)

// Purposes.
const (
	PurposeTargetAuthority = "target-authority"
	PurposeHostPolicy      = "host-policy"
	PurposePasswordTicket  = "password-ticket"
)

// Authority key statuses.
const (
	StatusActive     = "active"
	StatusNext       = "next"
	StatusRetiring   = "retiring"
	StatusVerifyOnly = "verify_only"
	StatusRetired    = "retired"
)

var kidPattern = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)

// ValidKID reports whether kid matches the contract pattern.
func ValidKID(kid string) bool { return kidPattern.MatchString(kid) }

func validStatus(s string) bool {
	switch s {
	case StatusActive, StatusNext, StatusRetiring, StatusVerifyOnly, StatusRetired:
		return true
	}
	return false
}

// KeyBinding is the immutable public binding of a signing key. NotBefore and
// NotAfter are the exact signed timestamp strings. Status is empty for key
// objects that do not carry a signer status (host-policy / password-ticket).
type KeyBinding struct {
	Kid       string `json:"kid"`
	NotAfter  string `json:"not_after"`
	NotBefore string `json:"not_before"`
	PublicKey string `json:"public_key"`
	Purpose   string `json:"purpose"`
	Status    string `json:"status,omitempty"`
}

// Pub decodes and returns the Ed25519 public key.
func (k KeyBinding) Pub() (ed25519.PublicKey, error) {
	return k.pub()
}

func (k KeyBinding) pub() (ed25519.PublicKey, error) {
	b, err := DecodeBase64URL(k.PublicKey, ed25519.PublicKeySize)
	if err != nil {
		return nil, newError(CodeInvalidKey, "key %q: invalid public_key", k.Kid).withKid(k.Kid)
	}
	return ed25519.PublicKey(b), nil
}

func (k KeyBinding) times() (time.Time, time.Time, error) {
	nb, err := ParseTimestamp(k.NotBefore)
	if err != nil {
		return time.Time{}, time.Time{}, newError(CodeInvalidKey, "key %q: invalid not_before", k.Kid).withKid(k.Kid)
	}
	na, err := ParseTimestamp(k.NotAfter)
	if err != nil {
		return time.Time{}, time.Time{}, newError(CodeInvalidKey, "key %q: invalid not_after", k.Kid).withKid(k.Kid)
	}
	if !na.After(nb) {
		return time.Time{}, time.Time{}, newError(CodeInvalidKey, "key %q: not_after must be after not_before", k.Kid).withKid(k.Kid)
	}
	return nb, na, nil
}

// SameBinding reports whether two bindings are byte-for-byte identical on the
// immutable fields (kid, purpose, public key, validity).
func (k KeyBinding) SameBinding(o KeyBinding) bool {
	return k.Kid == o.Kid && k.Purpose == o.Purpose && k.PublicKey == o.PublicKey &&
		k.NotBefore == o.NotBefore && k.NotAfter == o.NotAfter
}

// ValidAt reports whether the key validity window covers now (inclusive).
func (k KeyBinding) ValidAt(now time.Time) bool {
	nb, na, err := k.times()
	if err != nil {
		return false
	}
	return !now.Before(nb) && !now.After(na)
}

var authorityKeyFields = []string{"kid", "purpose", "public_key", "not_before", "not_after", "status"}
var plainKeyFields = []string{"kid", "purpose", "public_key", "not_before", "not_after"}

// ParseAuthorityKey parses a status-bearing target-authority key object.
func ParseAuthorityKey(v any) (KeyBinding, *Error) {
	obj, e := asObject(v, CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if e := rejectUnknownFields(obj, authorityKeyFields...); e != nil {
		return KeyBinding{}, e
	}
	if e := requireFields(obj, authorityKeyFields, CodeInvalidKey); e != nil {
		return KeyBinding{}, e
	}
	kid, e := asString(obj["kid"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if !ValidKID(kid) {
		return KeyBinding{}, newError(CodeInvalidKey, "invalid kid").withKid(kid).withField("kid")
	}
	purpose, e := asString(obj["purpose"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if purpose != PurposeTargetAuthority {
		return KeyBinding{}, newError(CodeInvalidKey, "authority key %q must have purpose target-authority", kid).withKid(kid)
	}
	pub, e := asString(obj["public_key"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	nb, e := asString(obj["not_before"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	na, e := asString(obj["not_after"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	status, e := asString(obj["status"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if !validStatus(status) {
		return KeyBinding{}, newError(CodeInvalidKey, "invalid authority key status %q", status).withKid(kid)
	}
	k := KeyBinding{Kid: kid, Purpose: purpose, PublicKey: pub, NotBefore: nb, NotAfter: na, Status: status}
	if _, err := k.pub(); err != nil {
		return KeyBinding{}, err.(*Error)
	}
	if _, _, err := k.times(); err != nil {
		return KeyBinding{}, err.(*Error)
	}
	return k, nil
}

// ParsePlainKey parses a host-policy or password-ticket key object (no
// signer-status field). purpose must equal wantPurpose.
func ParsePlainKey(v any, wantPurpose string) (KeyBinding, *Error) {
	obj, e := asObject(v, CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if e := rejectUnknownFields(obj, plainKeyFields...); e != nil {
		return KeyBinding{}, e
	}
	if e := requireFields(obj, plainKeyFields, CodeInvalidKey); e != nil {
		return KeyBinding{}, e
	}
	kid, e := asString(obj["kid"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if !ValidKID(kid) {
		return KeyBinding{}, newError(CodeInvalidKey, "invalid kid").withKid(kid).withField("kid")
	}
	purpose, e := asString(obj["purpose"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	if purpose != wantPurpose {
		return KeyBinding{}, newError(CodeInvalidKey, "key %q must have purpose %s", kid, wantPurpose).withKid(kid)
	}
	pub, e := asString(obj["public_key"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	nb, e := asString(obj["not_before"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	na, e := asString(obj["not_after"], CodeInvalidKey)
	if e != nil {
		return KeyBinding{}, e
	}
	k := KeyBinding{Kid: kid, Purpose: purpose, PublicKey: pub, NotBefore: nb, NotAfter: na}
	if _, err := k.pub(); err != nil {
		return KeyBinding{}, err.(*Error)
	}
	if _, _, err := k.times(); err != nil {
		return KeyBinding{}, err.(*Error)
	}
	return k, nil
}

// ParseAuthorityKeys parses an authority key array, rejecting duplicate kids
// and non-array input.
func ParseAuthorityKeys(v any) ([]KeyBinding, *Error) {
	arr, e := asArray(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	out := make([]KeyBinding, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		k, e := ParseAuthorityKey(item)
		if e != nil {
			return nil, e
		}
		if _, dup := seen[k.Kid]; dup {
			return nil, newError(CodeDuplicateKid, "duplicate authority key kid %q", k.Kid).withKid(k.Kid)
		}
		seen[k.Kid] = struct{}{}
		out = append(out, k)
	}
	return out, nil
}

// ParsePlainKeys parses a host-policy/password-ticket key array with a fixed
// purpose, rejecting duplicates.
func ParsePlainKeys(v any, wantPurpose string) ([]KeyBinding, *Error) {
	arr, e := asArray(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	out := make([]KeyBinding, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		k, e := ParsePlainKey(item, wantPurpose)
		if e != nil {
			return nil, e
		}
		if _, dup := seen[k.Kid]; dup {
			return nil, newError(CodeDuplicateKid, "duplicate key kid %q", k.Kid).withKid(k.Kid)
		}
		seen[k.Kid] = struct{}{}
		out = append(out, k)
	}
	return out, nil
}

// SigningInput returns prefix || canonical payload bytes.
func SigningInput(prefix string, canonicalPayload []byte) []byte {
	in := make([]byte, 0, len(prefix)+len(canonicalPayload))
	in = append(in, prefix...)
	in = append(in, canonicalPayload...)
	return in
}

// VerifyEd25519 verifies a raw 64-byte Ed25519 signature over msg.
func VerifyEd25519(pub ed25519.PublicKey, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}
