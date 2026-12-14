package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"ownmesh/services/host-agent/internal/canonjson"
)

type rawSignature struct {
	Kid       string `json:"kid"`
	Signature string `json:"signature"`
}

type rawEnvelope struct {
	Payload    json.RawMessage `json:"payload"`
	Signatures *[]rawSignature `json:"signatures"`
}

// VerifyOptions configures host-policy verification.
type VerifyOptions struct {
	TargetID   string
	TargetName string
	Nonce      string
	Now        time.Time
	MaxTTL     time.Duration
	Skew       time.Duration
}

// VerifyResult is a fully verified host-policy response together with the
// pin state it implies (not yet persisted).
type VerifyResult struct {
	Payload            *HostPolicy
	NewState           *PinState
	Changed            bool
	AuthenticatedKids  []string
	IgnoredWitnessKids []string
	SignedDuration     time.Duration
	SigningInput       []byte
	CanonicalPayload   []byte
}

func classifyDecodeErr(err error) *Error {
	if errors.Is(err, canonjson.ErrDuplicateKey) {
		return errf("duplicate_field", "duplicate JSON object key: %v", err)
	}
	msg := err.Error()
	if strings.Contains(msg, "unknown field") {
		field := ""
		if i := strings.Index(msg, `unknown field "`); i >= 0 {
			rest := msg[i+len(`unknown field "`):]
			if j := strings.Index(rest, `"`); j >= 0 {
				field = rest[:j]
			}
		}
		e := errf("unknown_field", "%v", err)
		e.Field = field
		return e
	}
	if errors.Is(err, canonjson.ErrFloat) || errors.Is(err, canonjson.ErrIntegerRange) {
		return errf("invalid_number", "%v", err)
	}
	return errf("malformed_json", "%v", err)
}

func isJSONObject(raw []byte) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{'
}

func decodeEnvelope(data []byte, prefix string) (payloadRaw json.RawMessage, sigs []rawSignature, signingInput []byte, canonicalPayload []byte, verr *Error) {
	env := rawEnvelope{}
	if err := canonjson.DecodeStrict(data, &env); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			e := classifyDecodeErr(err)
			e.Code = "unknown_field"
			return nil, nil, nil, nil, e
		}
		if errors.Is(err, canonjson.ErrDuplicateKey) {
			return nil, nil, nil, nil, errf("duplicate_field", "%v", err)
		}
		return nil, nil, nil, nil, errf("malformed_envelope", "%v", err)
	}
	if len(env.Payload) == 0 || bytes.Equal(bytes.TrimSpace(env.Payload), []byte("null")) {
		return nil, nil, nil, nil, errf("malformed_envelope", "missing payload object")
	}
	if !isJSONObject(env.Payload) {
		return nil, nil, nil, nil, errf("malformed_envelope", "payload must be a JSON object")
	}
	if env.Signatures == nil {
		return nil, nil, nil, nil, errf("malformed_envelope", "missing signatures array")
	}
	canon, err := canonjson.Canonical(env.Payload)
	if err != nil {
		e := classifyDecodeErr(err)
		e.Code = "malformed_payload"
		return nil, nil, nil, nil, e
	}
	signingInput = make([]byte, 0, len(prefix)+len(canon))
	signingInput = append(signingInput, prefix...)
	signingInput = append(signingInput, canon...)
	return env.Payload, *env.Signatures, signingInput, canon, nil
}

// verifyEnvelopeSignatures applies the unified host acceptance rule:
//   - well-formed signature entries only (kid pattern, canonical unpadded
//     base64url of exactly 64 bytes)
//   - duplicate kids fail closed
//   - at least one valid signature under a pre-existing pinned, eligible key
//   - unknown/unpinned witness signatures are ignored
//   - a known pinned kid with a non-verifying signature fails closed
func verifyEnvelopeSignatures(sigs []rawSignature, pinned []KeyBinding, purpose, prefix string, signingInput []byte, now time.Time) (authenticated []string, ignored []string, verr *Error) {
	type decodedSig struct {
		kid string
		sig []byte
	}
	decoded := make([]decodedSig, 0, len(sigs))
	seen := make(map[string]struct{}, len(sigs))
	for _, s := range sigs {
		if !kidRe.MatchString(s.Kid) {
			return nil, nil, errf("invalid_signature_encoding", "malformed kid %q", s.Kid)
		}
		if len(s.Signature) != 86 {
			return nil, nil, errf("invalid_signature_encoding", "signature for kid %q must be 86 base64url characters", s.Kid)
		}
		rawSig, err := base64.RawURLEncoding.DecodeString(s.Signature)
		if err != nil || len(rawSig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(rawSig) != s.Signature {
			return nil, nil, errf("invalid_signature_encoding", "signature for kid %q is not canonical unpadded base64url of 64 bytes", s.Kid)
		}
		if _, dup := seen[s.Kid]; dup {
			e := errf("duplicate_kid", "duplicate signature kid %q", s.Kid)
			e.Kid = s.Kid
			return nil, nil, e
		}
		seen[s.Kid] = struct{}{}
		decoded = append(decoded, decodedSig{kid: s.Kid, sig: rawSig})
	}
	pinnedByKid := make(map[string]KeyBinding, len(pinned))
	for _, kb := range pinned {
		pinnedByKid[kb.Kid] = kb
	}
	for _, ds := range decoded {
		kb, known := pinnedByKid[ds.kid]
		if !known {
			ignored = append(ignored, ds.kid)
			continue
		}
		if kb.Purpose != purpose || kb.Tombstone || kb.Status != StatusPinned {
			e := errf("key_not_eligible", "pinned kid %q is retired or not eligible for %s", ds.kid, purpose)
			e.Kid = ds.kid
			return nil, nil, e
		}
		if !now.Before(kb.notBefore) && !now.After(kb.notAfter) {
			// eligible within its validity window
		} else {
			e := errf("key_not_eligible", "pinned kid %q is outside its validity window at verification time", ds.kid)
			e.Kid = ds.kid
			return nil, nil, e
		}
		if !ed25519.Verify(kb.pub, signingInput, ds.sig) {
			e := errf("signature_verification_failed", "signature by pinned kid %q does not verify", ds.kid)
			e.Kid = ds.kid
			return nil, nil, e
		}
		authenticated = append(authenticated, ds.kid)
	}
	if len(authenticated) == 0 {
		return nil, ignored, errf("no_pinned_signature", "no valid signature under a pre-existing pinned %s key", purpose)
	}
	return authenticated, ignored, nil
}

// VerifyHostPolicy verifies a host-policy response envelope against the
// pre-existing persisted pin state and computes the updated state. The caller
// MUST persist NewState (StateStore.Commit) before applying the new lease.
func VerifyHostPolicy(raw []byte, state *PinState, opts VerifyOptions) (*VerifyResult, error) {
	if state == nil {
		return nil, errf("no_pins", "no persisted policy key state")
	}
	if opts.MaxTTL <= 0 || opts.MaxTTL > HardMaxTTLSeconds*time.Second {
		return nil, errf("invalid_config", "max_policy_ttl must be in (0, 300s]")
	}
	if opts.Skew < 0 {
		return nil, errf("invalid_config", "negative wall skew")
	}
	if !nonceRe.MatchString(opts.Nonce) {
		return nil, errf("invalid_nonce", "expected nonce must be 32 lowercase hex characters")
	}
	// 1. Envelope shape (strict, unknown fields rejected).
	payloadRaw, sigs, signingInput, canonPayload, verr := decodeEnvelope(raw, HostPolicyPrefix)
	if verr != nil {
		return nil, verr
	}
	// 2. Payload strict decode (unknown fields fail closed).
	payload := &HostPolicy{}
	if err := canonjson.DecodeStrict(payloadRaw, payload); err != nil {
		return nil, classifyDecodeErr(err)
	}
	// 3. Signatures under pre-existing pins.
	auth, ignored, verr := verifyEnvelopeSignatures(sigs, state.HostPolicyKeys, PurposeHostPolicy, HostPolicyPrefix, signingInput, opts.Now)
	if verr != nil {
		return nil, verr
	}
	// 4. Payload semantic validation.
	if payload.V != 1 {
		return nil, errf("unsupported_version", "payload v=%d, want 1", payload.V)
	}
	if payload.TargetID != opts.TargetID {
		e := errf("target_mismatch", "payload target_id %q does not match configured %q", payload.TargetID, opts.TargetID)
		e.Field = "target_id"
		return nil, e
	}
	if payload.Target != opts.TargetName {
		e := errf("target_mismatch", "payload target %q does not match configured %q", payload.Target, opts.TargetName)
		e.Field = "target"
		return nil, e
	}
	if subtle.ConstantTimeCompare([]byte(payload.Nonce), []byte(opts.Nonce)) != 1 {
		e := errf("nonce_mismatch", "response nonce does not match request nonce")
		e.Field = "nonce"
		return nil, e
	}
	issued, err := ParseRFC3339UTC(payload.IssuedAt)
	if err != nil {
		e := errf("invalid_timestamp", "issued_at: %v", err)
		e.Field = "issued_at"
		return nil, e
	}
	expires, err := ParseRFC3339UTC(payload.ExpiresAt)
	if err != nil {
		e := errf("invalid_timestamp", "expires_at: %v", err)
		e.Field = "expires_at"
		return nil, e
	}
	dur := expires.Sub(issued)
	if dur <= 0 || dur > opts.MaxTTL || dur > HardMaxTTLSeconds*time.Second {
		e := errf("invalid_duration", "signed duration %s must satisfy 0 < duration <= max_ttl (%s) <= 300s", dur, opts.MaxTTL)
		e.Field = "expires_at"
		return nil, e
	}
	if issued.After(opts.Now.Add(opts.Skew)) {
		e := errf("issued_in_future", "issued_at %s is more than %s in the future", payload.IssuedAt, opts.Skew)
		e.Field = "issued_at"
		return nil, e
	}
	if opts.Now.After(expires.Add(opts.Skew)) {
		e := errf("expired_payload", "payload expired at %s (skew %s)", payload.ExpiresAt, opts.Skew)
		e.Field = "expires_at"
		return nil, e
	}
	if payload.PolicyRevision < 0 {
		return nil, errf("invalid_payload", "policy_revision must be >= 0")
	}
	if payload.PolicyRevision < state.LastPolicyRevision {
		e := errf("revision_regression", "policy_revision %d is below last applied %d", payload.PolicyRevision, state.LastPolicyRevision)
		e.Field = "policy_revision"
		return nil, e
	}
	payload.issuedAt = issued
	payload.expiresAt = expires

	// 5. Peers and grants.
	if len(payload.Peers) > 1024 {
		return nil, errf("invalid_peers", "too many peers (%d)", len(payload.Peers))
	}
	peersByID := make(map[string]Peer, len(payload.Peers))
	for i, p := range payload.Peers {
		if err := validatePeer(p, i); err != nil {
			return nil, err
		}
		if _, dup := peersByID[p.ID]; dup {
			return nil, errf("invalid_peers", "duplicate peer id %q", p.ID)
		}
		peersByID[p.ID] = p
	}
	if len(payload.Grants) > 1024 {
		return nil, errf("invalid_grants", "too many grants (%d)", len(payload.Grants))
	}
	grantSeen := make(map[string]struct{}, len(payload.Grants))
	keySeen := make(map[string]struct{}, len(payload.Grants))
	for i, g := range payload.Grants {
		if err := validateGrant(g, peersByID, i); err != nil {
			return nil, err
		}
		if _, dup := grantSeen[g.SourceID]; dup {
			return nil, errf("invalid_grants", "duplicate grant for source_id %q", g.SourceID)
		}
		grantSeen[g.SourceID] = struct{}{}
		if _, dup := keySeen[g.PublicKey]; dup {
			return nil, errf("invalid_grants", "duplicate grant public_key for source %q", g.SourceID)
		}
		keySeen[g.PublicKey] = struct{}{}
	}

	// 6. Announced keys.
	if len(payload.HostPolicyKeys) == 0 {
		return nil, errf("invalid_key", "host_policy_keys must not be empty")
	}
	if len(payload.HostPolicyKeys) > 64 || len(payload.PasswordTicketKeys) > 64 {
		return nil, errf("invalid_key", "too many announced keys")
	}
	announcedHost, verr := parseAnnounced(payload.HostPolicyKeys, PurposeHostPolicy)
	if verr != nil {
		return nil, verr
	}
	announcedTicket, verr := parseAnnounced(payload.PasswordTicketKeys, PurposePasswordTicket)
	if verr != nil {
		return nil, verr
	}
	// 7. Compute new pin state; tombstones are permanent, bindings immutable.
	newState, verr := applyAnnouncements(state, announcedHost, announcedTicket, payload.PolicyRevision)
	if verr != nil {
		return nil, verr
	}
	return &VerifyResult{
		Payload:            payload,
		NewState:           newState,
		Changed:            !statesEqual(state, newState),
		AuthenticatedKids:  auth,
		IgnoredWitnessKids: ignored,
		SignedDuration:     dur,
		SigningInput:       signingInput,
		CanonicalPayload:   canonPayload,
	}, nil
}

func parseAnnounced(objs []KeyObject, purpose string) ([]KeyBinding, *Error) {
	out := make([]KeyBinding, 0, len(objs))
	seen := make(map[string]struct{}, len(objs))
	for _, o := range objs {
		kb, err := ParseKeyBinding(o, purpose)
		if err != nil {
			if pe, ok := err.(*Error); ok {
				return nil, pe
			}
			return nil, errf("invalid_key", "%v", err)
		}
		if _, dup := seen[kb.Kid]; dup {
			e := errf("invalid_key", "duplicate announced kid %q in %s array", kb.Kid, purpose)
			e.Kid = kb.Kid
			return nil, e
		}
		seen[kb.Kid] = struct{}{}
		out = append(out, kb)
	}
	return out, nil
}

func applyAnnouncements(old *PinState, announcedHost, announcedTicket []KeyBinding, revision int64) (*PinState, *Error) {
	// A kid may not be reused across purposes.
	hostKids := make(map[string]struct{})
	ticketKids := make(map[string]struct{})
	for _, k := range announcedHost {
		hostKids[k.Kid] = struct{}{}
	}
	for _, k := range announcedTicket {
		if _, clash := hostKids[k.Kid]; clash {
			e := errf("key_binding_mismatch", "kid %q is announced for both host-policy and password-ticket", k.Kid)
			e.Kid = k.Kid
			return nil, e
		}
		ticketKids[k.Kid] = struct{}{}
	}
	apply := func(oldList, announced, otherOld, otherAnnounced []KeyBinding, purpose string) ([]KeyBinding, *Error) {
		newList := make([]KeyBinding, 0, len(oldList)+len(announced))
		oldByKid := make(map[string]KeyBinding, len(oldList))
		for _, kb := range oldList {
			oldByKid[kb.Kid] = kb
		}
		announcedByKid := make(map[string]KeyBinding, len(announced))
		for _, kb := range announced {
			announcedByKid[kb.Kid] = kb
		}
		// Existing keys: immutable bindings, forward-only retirement.
		for _, oldKB := range oldList {
			ann, present := announcedByKid[oldKB.Kid]
			if !present {
				retired := oldKB
				if retired.Status != StatusRetired || !retired.Tombstone {
					retired.Status = StatusRetired
					retired.Tombstone = true
				}
				newList = append(newList, retired)
				continue
			}
			if oldKB.Tombstone || oldKB.Status != StatusPinned {
				e := errf("key_resurrected", "tombstoned or retired kid %q cannot be re-announced or reactivated", oldKB.Kid)
				e.Kid = oldKB.Kid
				return nil, e
			}
			if !oldKB.SameBinding(ann) {
				e := errf("key_binding_mismatch", "announced key %q changes the immutable binding (material/purpose/validity)", oldKB.Kid)
				e.Kid = oldKB.Kid
				return nil, e
			}
			if oldKB.Purpose != purpose {
				e := errf("key_binding_mismatch", "kid %q purpose mismatch", oldKB.Kid)
				e.Kid = oldKB.Kid
				return nil, e
			}
			newList = append(newList, oldKB)
		}
		// New keys from the signed announcement arrays.
		for _, ann := range announced {
			if _, exists := oldByKid[ann.Kid]; exists {
				continue
			}
			for _, other := range append(append([]KeyBinding{}, otherOld...), otherAnnounced...) {
				if other.Kid == ann.Kid {
					e := errf("key_binding_mismatch", "kid %q cannot be reused across purposes", ann.Kid)
					e.Kid = ann.Kid
					return nil, e
				}
			}
			newList = append(newList, ann)
		}
		return newList, nil
	}
	newHost, verr := apply(old.HostPolicyKeys, announcedHost, old.PasswordTicketKeys, announcedTicket, PurposeHostPolicy)
	if verr != nil {
		return nil, verr
	}
	newTicket, verr := apply(old.PasswordTicketKeys, announcedTicket, old.HostPolicyKeys, announcedHost, PurposePasswordTicket)
	if verr != nil {
		return nil, verr
	}
	return &PinState{
		SchemaVersion:      SchemaVersion,
		HostPolicyKeys:     newHost,
		PasswordTicketKeys: newTicket,
		LastPolicyRevision: revision,
	}, nil
}
