// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"regexp"
	"sort"
	"time"
)

var (
	nonceHexRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	challengeHexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// PolicyPeer is one peer entry in a verified host policy.
type PolicyPeer struct {
	ID        string
	Name      string
	Addresses []string
}

// PolicyGrant is one directional local grant in a verified host policy.
type PolicyGrant struct {
	SourceID  string
	Name      string
	PublicKey string
	Remote    string
	Files     string
	Clipboard bool
}

// HostPolicy is a strictly parsed, verified host-policy payload.
type HostPolicy struct {
	V                  int
	TargetID           string
	Target             string
	Nonce              string
	IssuedAt           string
	ExpiresAt          string
	PolicyRevision     uint64
	Peers              []PolicyPeer
	Grants             []PolicyGrant
	HostPolicyKeys     []KeyBinding
	PasswordTicketKeys []KeyBinding
}

// HostPolicyOptions configures host-policy verification. Now, ExpectedNonce,
// ExpectedTargetID and Pins are required.
type HostPolicyOptions struct {
	Now                time.Time
	ExpectedNonce      string
	ExpectedTargetID   string
	ExpectedTargetName string
	Pins               *PinState
	MaxTTL             time.Duration // 0 => 300 s cap
	FetchStart         time.Duration // monotonic reading recorded before the fetch
}

// HostPolicyResult is the result of an accepted host-policy response.
type HostPolicyResult struct {
	Policy                    *HostPolicy
	AuthenticatedKids         []string
	IgnoredWitnessKids        []string
	SignedDuration            time.Duration
	LeaseDeadline             time.Duration
	UpdatedPins               *PinState
	LearnedHostPolicyKeys     []string
	LearnedPasswordTicketKeys []string
}

func verifyPinnedSignatures(env *Envelope, prefix string, pins []PinnedKey, now time.Time) (authenticated, ignored []string, firstKid string, err *Error) {
	if len(env.Signatures) > 0 {
		firstKid = env.Signatures[0].Kid
	}
	pinned := make(map[string]PinnedKey, len(pins))
	for _, p := range pins {
		pinned[p.Kid] = p
	}
	authSet := make(map[string]struct{})
	ignSet := make(map[string]struct{})
	input := SigningInput(prefix, env.PayloadCanonical)
	for _, sig := range env.Signatures {
		p, ok := pinned[sig.Kid]
		if !ok {
			// Unknown/unpinned witness signatures are ignored (never accepted,
			// never treated as malformed). Encoding was already validated.
			if _, seen := ignSet[sig.Kid]; !seen {
				ignSet[sig.Kid] = struct{}{}
				ignored = append(ignored, sig.Kid)
			}
			continue
		}
		if p.Status != PinActive {
			// Retired/tombstoned pins are not eligible; witness only.
			if _, seen := ignSet[sig.Kid]; !seen {
				ignSet[sig.Kid] = struct{}{}
				ignored = append(ignored, sig.Kid)
			}
			continue
		}
		kb := p.Binding()
		if !kb.ValidAt(now) {
			// Pinned key outside its validity window is not eligible; witness only.
			if _, seen := ignSet[sig.Kid]; !seen {
				ignSet[sig.Kid] = struct{}{}
				ignored = append(ignored, sig.Kid)
			}
			continue
		}
		pub, kerr := kb.Pub()
		if kerr != nil {
			return nil, nil, firstKid, kerr.(*Error)
		}
		if !VerifyEd25519(pub, input, sig.Raw) {
			return nil, nil, firstKid, newError(CodeSignatureVerification, "pinned key %q signature verification failed", sig.Kid).withKid(sig.Kid)
		}
		if _, seen := authSet[sig.Kid]; !seen {
			authSet[sig.Kid] = struct{}{}
			authenticated = append(authenticated, sig.Kid)
		}
	}
	sort.Strings(authenticated)
	sort.Strings(ignored)
	if len(authenticated) == 0 {
		e := newError(CodeNoPinnedSignature, "no valid signature under a persisted pre-existing pinned key")
		if firstKid != "" {
			e = e.withKid(firstKid)
		}
		return authenticated, ignored, firstKid, e
	}
	return authenticated, ignored, firstKid, nil
}

func parsePolicyPeers(v any) ([]PolicyPeer, *Error) {
	arr, e := asArray(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	out := make([]PolicyPeer, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		obj, e := asObject(item, CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		if e := rejectUnknownFields(obj, "id", "name", "addresses"); e != nil {
			return nil, e
		}
		if e := requireFields(obj, []string{"id", "name", "addresses"}, CodeInvalidPayload); e != nil {
			return nil, e
		}
		id, e := asString(obj["id"], CodeInvalidPayload)
		if e != nil || !deviceIDPattern.MatchString(id) {
			return nil, newError(CodeInvalidPayload, "invalid peer id")
		}
		if _, dup := seen[id]; dup {
			return nil, newError(CodeInvalidPayload, "duplicate peer id %q", id)
		}
		seen[id] = struct{}{}
		name, e := asString(obj["name"], CodeInvalidPayload)
		if e != nil || name == "" || len(name) > 128 {
			return nil, newError(CodeInvalidPayload, "invalid peer name")
		}
		addrs, e := parseAddressList(obj["addresses"])
		if e != nil {
			return nil, e
		}
		out = append(out, PolicyPeer{ID: id, Name: name, Addresses: addrs})
	}
	return out, nil
}

func parsePolicyGrants(v any) ([]PolicyGrant, *Error) {
	arr, e := asArray(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	out := make([]PolicyGrant, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for _, item := range arr {
		obj, e := asObject(item, CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		fields := []string{"source_id", "name", "public_key", "remote", "files", "clipboard"}
		if e := rejectUnknownFields(obj, fields...); e != nil {
			return nil, e
		}
		if e := requireFields(obj, fields, CodeInvalidPayload); e != nil {
			return nil, e
		}
		src, e := asString(obj["source_id"], CodeInvalidPayload)
		if e != nil || !deviceIDPattern.MatchString(src) {
			return nil, newError(CodeInvalidPayload, "invalid grant source_id")
		}
		if _, dup := seen[src]; dup {
			return nil, newError(CodeInvalidPayload, "duplicate grant source_id %q", src)
		}
		seen[src] = struct{}{}
		name, e := asString(obj["name"], CodeInvalidPayload)
		if e != nil || name == "" || len(name) > 128 {
			return nil, newError(CodeInvalidPayload, "invalid grant name")
		}
		pub, e := asString(obj["public_key"], CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		// The 32-byte legacy encoding is exclusively an Ed25519 public key.
		// New P-256 grants must be complete, valid uncompressed SEC1 points.
		dec, derr := DecodeBase64URL(pub, -1)
		if derr != nil || (len(dec) != ed25519.PublicKeySize && len(dec) != 65) {
			return nil, newError(CodeInvalidPayload, "invalid grant public_key")
		}
		if len(dec) == 65 {
			if _, err := ecdh.P256().NewPublicKey(dec); err != nil {
				return nil, newError(CodeInvalidPayload, "invalid P-256 grant point")
			}
		}
		remote, e := asString(obj["remote"], CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		switch remote {
		case "deny", "view", "control":
		default:
			return nil, newError(CodeInvalidPayload, "invalid grant remote %q", remote)
		}
		files, e := asString(obj["files"], CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		switch files {
		case "deny", "read", "write":
		default:
			return nil, newError(CodeInvalidPayload, "invalid grant files %q", files)
		}
		clip, e := asBool(obj["clipboard"], CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		if clip && remote != "control" {
			return nil, newError(CodeInvalidPayload, "grant clipboard=true requires remote=control")
		}
		if remote == "deny" && files == "deny" {
			return nil, newError(CodeInvalidPayload, "grant has no permitted channel")
		}
		out = append(out, PolicyGrant{
			SourceID: src, Name: name, PublicKey: pub, Remote: remote, Files: files, Clipboard: clip,
		})
	}
	return out, nil
}

func parseHostPolicyPayload(payload map[string]any) (*HostPolicy, *Error) {
	if e := rejectUnknownFields(payload, "v", "target_id", "target", "nonce", "issued_at", "expires_at",
		"policy_revision", "peers", "grants", "host_policy_keys", "password_ticket_keys"); e != nil {
		return nil, e
	}
	if e := requireFields(payload, []string{"v", "target_id", "target", "nonce", "issued_at", "expires_at",
		"policy_revision", "peers", "grants", "host_policy_keys", "password_ticket_keys"}, CodeInvalidPayload); e != nil {
		return nil, e
	}
	v, e := asInt(payload["v"], CodeInvalidPayload)
	if e != nil || v != 1 {
		return nil, newError(CodeInvalidPayload, "host policy v must be 1")
	}
	targetID, e := asString(payload["target_id"], CodeInvalidPayload)
	if e != nil || !deviceIDPattern.MatchString(targetID) {
		return nil, newError(CodeInvalidPayload, "invalid target_id")
	}
	target, e := asString(payload["target"], CodeInvalidPayload)
	if e != nil || target == "" || len(target) > 128 {
		return nil, newError(CodeInvalidPayload, "invalid target")
	}
	nonce, e := asString(payload["nonce"], CodeInvalidPayload)
	if e != nil || !nonceHexRe.MatchString(nonce) {
		return nil, newError(CodeInvalidPayload, "invalid nonce")
	}
	issuedStr, e := asString(payload["issued_at"], CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	expiresStr, e := asString(payload["expires_at"], CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	issuedAt, e := parseTimestampField(issuedStr, CodeInvalidPayload, "issued_at")
	if e != nil {
		return nil, e
	}
	expiresAt, e := parseTimestampField(expiresStr, CodeInvalidPayload, "expires_at")
	if e != nil {
		return nil, e
	}
	if !expiresAt.After(issuedAt) {
		return nil, newError(CodeInvalidPayload, "expires_at must be after issued_at")
	}
	rev, e := asInt(payload["policy_revision"], CodeInvalidPayload)
	if e != nil || rev < 0 {
		return nil, newError(CodeInvalidPayload, "invalid policy_revision")
	}
	peers, e := parsePolicyPeers(payload["peers"])
	if e != nil {
		return nil, e
	}
	grants, e := parsePolicyGrants(payload["grants"])
	if e != nil {
		return nil, e
	}
	peerNames := make(map[string]string, len(peers))
	for _, peer := range peers {
		peerNames[peer.ID] = peer.Name
	}
	grantKeys := make(map[string]struct{}, len(grants))
	for _, grant := range grants {
		if _, dup := grantKeys[grant.PublicKey]; dup || peerNames[grant.SourceID] != grant.Name {
			return nil, newError(CodeInvalidPayload, "ambiguous SSH key or peer binding")
		}
		grantKeys[grant.PublicKey] = struct{}{}
	}
	hkeys, e := ParsePlainKeys(payload["host_policy_keys"], PurposeHostPolicy)
	if e != nil {
		return nil, e
	}
	pkeys, e := ParsePlainKeys(payload["password_ticket_keys"], PurposePasswordTicket)
	if e != nil {
		return nil, e
	}
	return &HostPolicy{
		V: 1, TargetID: targetID, Target: target, Nonce: nonce, IssuedAt: issuedStr, ExpiresAt: expiresStr,
		PolicyRevision: uint64(rev), Peers: peers, Grants: grants,
		HostPolicyKeys: hkeys, PasswordTicketKeys: pkeys,
	}, nil
}

func applyKeyAnnouncements(existing []PinnedKey, announced []KeyBinding) ([]PinnedKey, []string, *Error) {
	announcedMap := make(map[string]KeyBinding, len(announced))
	for _, k := range announced {
		announcedMap[k.Kid] = k
	}
	out := make([]PinnedKey, 0, len(existing)+len(announced))
	existingSeen := make(map[string]struct{}, len(existing))
	for _, p := range existing {
		existingSeen[p.Kid] = struct{}{}
		ak, ok := announcedMap[p.Kid]
		if !ok {
			// Absent from the verified announcement: retire permanently as a tombstone.
			p.Status = PinRetired
			out = append(out, p)
			continue
		}
		if !p.Binding().SameBinding(ak) {
			return nil, nil, newError(CodeKeyBindingMismatch, "announced key %q changes an immutable pin binding", p.Kid).withKid(p.Kid)
		}
		if p.Status == PinRetired {
			return nil, nil, newError(CodeKeyStatusResurrection, "retired key %q cannot be re-announced", p.Kid).withKid(p.Kid)
		}
		p.Status = PinActive
		out = append(out, p)
	}
	var learned []string
	for _, k := range announced {
		if _, seen := existingSeen[k.Kid]; seen {
			continue
		}
		out = append(out, PinnedKey{
			Kid: k.Kid, Purpose: k.Purpose, PublicKey: k.PublicKey,
			NotBefore: k.NotBefore, NotAfter: k.NotAfter, Status: PinActive,
		})
		learned = append(learned, k.Kid)
	}
	sort.Strings(learned)
	return out, learned, nil
}

// VerifyHostPolicy verifies a `{payload, signatures}` host-policy response
// against the host's persisted pre-existing pins, validates the payload
// strictly, computes the monotonic lease deadline fetch_start + signed
// duration, and returns the updated pin state (including learned keys and
// tombstones) to persist atomically before applying authorization.
func VerifyHostPolicy(envelopeData []byte, opts HostPolicyOptions) (*HostPolicyResult, error) {
	if opts.Now.IsZero() {
		return nil, newError(CodeInvalidField, "host-policy verification requires an explicit clock")
	}
	if opts.Pins == nil {
		return nil, newError(CodeNoPinnedSignature, "no persisted pin state")
	}
	if opts.ExpectedNonce == "" {
		return nil, newError(CodeNonceMismatch, "expected nonce is required")
	}
	if opts.ExpectedTargetID == "" {
		return nil, newError(CodeTargetMismatch, "expected target_id is required")
	}
	env, err := ParseEnvelope(envelopeData)
	if err != nil {
		return nil, err
	}
	auth, ignored, _, verr := verifyPinnedSignatures(env, PrefixHostPolicy, opts.Pins.HostPolicyKeys, opts.Now)
	if verr != nil {
		return nil, verr
	}
	policy, perr := parseHostPolicyPayload(env.Payload)
	if perr != nil {
		return nil, perr
	}
	if policy.Nonce != opts.ExpectedNonce {
		return nil, newError(CodeNonceMismatch, "host policy nonce mismatch")
	}
	if policy.TargetID != opts.ExpectedTargetID {
		return nil, newError(CodeTargetMismatch, "host policy target_id mismatch")
	}
	if opts.ExpectedTargetName != "" && policy.Target != opts.ExpectedTargetName {
		return nil, newError(CodeTargetMismatch, "host policy target name mismatch")
	}
	issuedAt, _ := ParseTimestamp(policy.IssuedAt)
	expiresAt, _ := ParseTimestamp(policy.ExpiresAt)
	if issuedAt.After(opts.Now.Add(300 * time.Second)) {
		return nil, newError(CodePolicyNotYetValid, "host policy issued_at is in the future")
	}
	if !expiresAt.After(opts.Now) {
		return nil, newError(CodePolicyExpired, "host policy is expired")
	}
	duration := expiresAt.Sub(issuedAt)
	if err := ValidateLeaseDuration(duration); err != nil {
		return nil, err
	}
	maxTTL := opts.MaxTTL
	if maxTTL <= 0 || maxTTL > HostPolicyTTLMax {
		maxTTL = HostPolicyTTLMax
	}
	if duration > maxTTL {
		return nil, newError(CodePolicyTTLInvalid, "signed duration %s exceeds host_policy_ttl_s %s", duration, maxTTL)
	}
	if opts.Pins.LastPolicyRevision > 0 && policy.PolicyRevision < opts.Pins.LastPolicyRevision {
		return nil, newError(CodePolicyRevisionRollback, "policy_revision %d is lower than last applied %d", policy.PolicyRevision, opts.Pins.LastPolicyRevision)
	}
	updated := opts.Pins.Clone()
	hk, learnedHK, e := applyKeyAnnouncements(updated.HostPolicyKeys, policy.HostPolicyKeys)
	if e != nil {
		return nil, e
	}
	pk, learnedPK, e := applyKeyAnnouncements(updated.PasswordTicketKeys, policy.PasswordTicketKeys)
	if e != nil {
		return nil, e
	}
	updated.HostPolicyKeys = hk
	updated.PasswordTicketKeys = pk
	updated.LastPolicyRevision = policy.PolicyRevision
	lease, lerr := NewLease(opts.FetchStart, duration)
	if lerr != nil {
		return nil, lerr
	}
	return &HostPolicyResult{
		Policy: policy, AuthenticatedKids: auth, IgnoredWitnessKids: ignored,
		SignedDuration: duration, LeaseDeadline: lease.Deadline, UpdatedPins: updated,
		LearnedHostPolicyKeys: learnedHK, LearnedPasswordTicketKeys: learnedPK,
	}, nil
}

// PasswordTicket is a verified desktop password-rotation ticket payload.
type PasswordTicket struct {
	V         int
	SourceID  string
	TargetID  string
	Challenge string
	Expires   string
	IssuedAt  string
}

// PasswordTicketOptions configures ticket verification. Now, ExpectedTargetID
// and Pins (pinned password-ticket keys) are required.
type PasswordTicketOptions struct {
	Now              time.Time
	ExpectedTargetID string
	ExpectedSourceID string
	Pins             *PinState
}

// PasswordTicketResult is the result of an accepted ticket response. Ticket
// envelopes never add or change pinned keys.
type PasswordTicketResult struct {
	Ticket             *PasswordTicket
	AuthenticatedKids  []string
	IgnoredWitnessKids []string
	ExpiresAt          string
	SignedDuration     time.Duration
}

// VerifyPasswordTicket verifies `{ticket:{payload,signatures}, expires_at}`
// using the same pre-existing pinned-signature rule as host policy. Ticket
// envelopes never add or change pins.
func VerifyPasswordTicket(responseData []byte, opts PasswordTicketOptions) (*PasswordTicketResult, error) {
	if opts.Now.IsZero() {
		return nil, newError(CodeInvalidField, "ticket verification requires an explicit clock")
	}
	if opts.Pins == nil {
		return nil, newError(CodeNoPinnedSignature, "no persisted pin state")
	}
	if opts.ExpectedTargetID == "" {
		return nil, newError(CodeTargetMismatch, "expected target_id is required")
	}
	v, err := ParseJSON(responseData)
	if err != nil {
		return nil, err
	}
	obj, e := asObject(v, CodeInvalidEnvelope)
	if e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(obj, "ticket", "expires_at"); e != nil {
		e.Code = CodeInvalidEnvelope
		e.Message = "unknown ticket response field " + e.Field
		return nil, e
	}
	if e := requireFields(obj, []string{"ticket", "expires_at"}, CodeInvalidEnvelope); e != nil {
		return nil, e
	}
	topExpires, e := asString(obj["expires_at"], CodeInvalidEnvelope)
	if e != nil {
		return nil, e
	}
	ticketObj, e := asObject(obj["ticket"], CodeInvalidEnvelope)
	if e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(ticketObj, "payload", "signatures"); e != nil {
		e.Code = CodeInvalidEnvelope
		e.Message = "unknown ticket field " + e.Field
		return nil, e
	}
	if e := requireFields(ticketObj, []string{"payload", "signatures"}, CodeInvalidEnvelope); e != nil {
		return nil, e
	}
	ticketCanon, cerr := EncodeCanonical(ticketObj)
	if cerr != nil {
		return nil, newError(CodeInvalidEnvelope, "%s", cerr.Error())
	}
	env, err := ParseEnvelope(ticketCanon)
	if err != nil {
		return nil, err
	}
	auth, ignored, _, verr := verifyPinnedSignatures(env, PrefixDesktopPassword, opts.Pins.PasswordTicketKeys, opts.Now)
	if verr != nil {
		return nil, verr
	}
	payload := env.Payload
	if e := rejectUnknownFields(payload, "v", "source_id", "target_id", "challenge", "expires", "issued_at"); e != nil {
		return nil, e
	}
	if e := requireFields(payload, []string{"v", "source_id", "target_id", "challenge", "expires", "issued_at"}, CodeInvalidPayload); e != nil {
		return nil, e
	}
	ver, e := asInt(payload["v"], CodeInvalidPayload)
	if e != nil || ver != 1 {
		return nil, newError(CodeInvalidPayload, "ticket payload v must be 1")
	}
	sourceID, e := asString(payload["source_id"], CodeInvalidPayload)
	if e != nil || !deviceIDPattern.MatchString(sourceID) {
		return nil, newError(CodeInvalidPayload, "invalid source_id")
	}
	targetID, e := asString(payload["target_id"], CodeInvalidPayload)
	if e != nil || !deviceIDPattern.MatchString(targetID) {
		return nil, newError(CodeInvalidPayload, "invalid target_id")
	}
	challenge, e := asString(payload["challenge"], CodeInvalidPayload)
	if e != nil || !challengeHexRe.MatchString(challenge) {
		return nil, newError(CodeInvalidPayload, "challenge must be 64 lowercase hex characters")
	}
	issuedStr, e := asString(payload["issued_at"], CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	expiresStr, e := asString(payload["expires"], CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	issuedAt, e := parseTimestampField(issuedStr, CodeInvalidPayload, "issued_at")
	if e != nil {
		return nil, e
	}
	expiresAt, e := parseTimestampField(expiresStr, CodeInvalidPayload, "expires")
	if e != nil {
		return nil, e
	}
	if !expiresAt.After(issuedAt) {
		return nil, newError(CodeInvalidPayload, "expires must be after issued_at")
	}
	duration := expiresAt.Sub(issuedAt)
	if duration > 120*time.Second {
		return nil, newError(CodePolicyTTLInvalid, "password ticket lifetime exceeds 120 seconds")
	}
	if topExpires != expiresStr {
		return nil, newError(CodeInvalidPayload, "top-level expires_at must equal payload.expires")
	}
	if issuedAt.After(opts.Now.Add(300 * time.Second)) {
		return nil, newError(CodePolicyNotYetValid, "ticket issued_at is in the future")
	}
	if !expiresAt.After(opts.Now) {
		return nil, newError(CodePolicyExpired, "password ticket is expired")
	}
	if targetID != opts.ExpectedTargetID {
		return nil, newError(CodeTargetMismatch, "ticket target_id mismatch")
	}
	if opts.ExpectedSourceID != "" && sourceID != opts.ExpectedSourceID {
		return nil, newError(CodeSubjectMismatch, "ticket source_id mismatch")
	}
	return &PasswordTicketResult{
		Ticket: &PasswordTicket{
			V: 1, SourceID: sourceID, TargetID: targetID, Challenge: challenge,
			Expires: expiresStr, IssuedAt: issuedStr,
		},
		AuthenticatedKids: auth, IgnoredWitnessKids: ignored, ExpiresAt: topExpires,
		SignedDuration: duration,
	}, nil
}

var _ = ed25519.SignatureSize
