// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Inventory defaults from contracts/protocol/limits.json.
const (
	InventoryFutureIssuedSkew = 5 * time.Minute
	InventoryValidationWindow = 20 * time.Minute
)

var (
	deviceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	sha256HexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// TargetCertState records the last accepted certificate revision and
// canonical-document digest for one target (strict per-target revision rule).
type TargetCertState struct {
	Revision uint64 `json:"revision"`
	SHA256   string `json:"sha256"`
}

// TrustState is the persisted per-subject client trust state. It contains
// only public key bindings, counters and digests (never private material).
type TrustState struct {
	SubjectDeviceID   string                     `json:"subject_device_id,omitempty"`
	ContentDigest     string                     `json:"content_digest,omitempty"`
	HighestRevision   uint64                     `json:"highest_revision"`
	HighestSequence   uint64                     `json:"highest_sequence"`
	Keys              []KeyBinding               `json:"keys"`
	TargetCerts       map[string]TargetCertState `json:"target_certs,omitempty"`
	LastPayloadSHA256 string                     `json:"last_payload_sha256,omitempty"`
}

// UnmarshalTrustState parses a trust state fixture/persisted document
// strictly. Vector fixtures omit optional fields; content_digest may be null.
func UnmarshalTrustState(data []byte) (*TrustState, error) {
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	obj, e := asObject(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(obj, "content_digest", "highest_revision", "highest_sequence", "keys",
		"subject_device_id", "target_certs", "last_payload_sha256"); e != nil {
		return nil, e
	}
	if e := requireFields(obj, []string{"content_digest", "highest_revision", "highest_sequence", "keys"}, CodeInvalidPayload); e != nil {
		return nil, e
	}
	st := &TrustState{}
	if obj["content_digest"] != nil {
		cd, e := asString(obj["content_digest"], CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		st.ContentDigest = cd
	}
	hr, e := asInt(obj["highest_revision"], CodeInvalidPayload)
	if e != nil || hr < 0 {
		return nil, newError(CodeInvalidPayload, "invalid highest_revision")
	}
	hs, e := asInt(obj["highest_sequence"], CodeInvalidPayload)
	if e != nil || hs < 0 {
		return nil, newError(CodeInvalidPayload, "invalid highest_sequence")
	}
	st.HighestRevision = uint64(hr)
	st.HighestSequence = uint64(hs)
	keys, e := ParseAuthorityKeys(obj["keys"])
	if e != nil {
		return nil, e
	}
	st.Keys = keys
	if v, ok := obj["subject_device_id"]; ok {
		s, e := asString(v, CodeInvalidPayload)
		if e != nil || !deviceIDPattern.MatchString(s) {
			return nil, newError(CodeInvalidPayload, "invalid subject_device_id")
		}
		st.SubjectDeviceID = s
	}
	if v, ok := obj["last_payload_sha256"]; ok {
		s, e := asString(v, CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		st.LastPayloadSHA256 = s
	}
	if v, ok := obj["target_certs"]; ok {
		m, e := asObject(v, CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		st.TargetCerts = make(map[string]TargetCertState, len(m))
		for tid, cv := range m {
			if !deviceIDPattern.MatchString(tid) {
				return nil, newError(CodeInvalidPayload, "invalid target_certs target_id")
			}
			co, e := asObject(cv, CodeInvalidPayload)
			if e != nil {
				return nil, e
			}
			if e := rejectUnknownFields(co, "revision", "sha256"); e != nil {
				return nil, e
			}
			if e := requireFields(co, []string{"revision", "sha256"}, CodeInvalidPayload); e != nil {
				return nil, e
			}
			rev, e := asInt(co["revision"], CodeInvalidPayload)
			if e != nil || rev < 1 {
				return nil, newError(CodeInvalidPayload, "invalid target_certs revision")
			}
			sum, e := asString(co["sha256"], CodeInvalidPayload)
			if e != nil || !sha256HexPattern.MatchString(sum) {
				return nil, newError(CodeInvalidPayload, "invalid target_certs sha256")
			}
			st.TargetCerts[tid] = TargetCertState{Revision: uint64(rev), SHA256: sum}
		}
	}
	return st, nil
}

// Clone returns a deep copy.
func (s *TrustState) Clone() *TrustState {
	if s == nil {
		return nil
	}
	out := &TrustState{
		SubjectDeviceID: s.SubjectDeviceID, ContentDigest: s.ContentDigest,
		HighestRevision: s.HighestRevision, HighestSequence: s.HighestSequence,
		LastPayloadSHA256: s.LastPayloadSHA256,
		Keys:              append([]KeyBinding(nil), s.Keys...),
	}
	if s.TargetCerts != nil {
		out.TargetCerts = make(map[string]TargetCertState, len(s.TargetCerts))
		for k, v := range s.TargetCerts {
			out.TargetCerts[k] = v
		}
	}
	return out
}

// Key returns the key binding for kid from the state.
func (s *TrustState) Key(kid string) (KeyBinding, bool) {
	for _, k := range s.Keys {
		if k.Kid == kid {
			return k, true
		}
	}
	return KeyBinding{}, false
}

// KeyTransition records an applied forward authority-status transition.
type KeyTransition struct {
	Kid  string `json:"kid"`
	From string `json:"from"`
	To   string `json:"to"`
}

// LearnedKey records an unseen kid learned from an authenticated payload
// (G3-02 authenticated catch-up or an unseen retired tombstone).
type LearnedKey struct {
	Kid    string `json:"kid"`
	Status string `json:"status"`
	Via    string `json:"via"`
}

// TargetGrant is the directional grant carried by signed inventory.
type TargetGrant struct {
	Remote    string `json:"remote"`
	Files     string `json:"files"`
	Clipboard bool   `json:"clipboard"`
}

// VerifiedTarget is one target from a verified inventory payload.
type VerifiedTarget struct {
	TargetID           string
	Name               string
	Addresses          []string
	Transport          string
	SSHHostFingerprint string
	Grant              TargetGrant
	Certificate        *TargetCertificate
	CertificateKid     string
}

// InventoryResult is returned for an accepted inventory envelope. On error no
// key-state update is produced.
type InventoryResult struct {
	AuthenticatedKids  []string
	IgnoredWitnessKids []string
	KeyTransitions     []KeyTransition
	LearnedKeys        []LearnedKey
	ContentDigest      string
	SubjectDeviceID    string
	Sequence           uint64
	Revision           uint64
	Targets            []VerifiedTarget
	RevokedTargets     []string
	State              *TrustState
}

// InventoryOptions controls verification-time checks.
type InventoryOptions struct {
	Now              time.Time
	SubjectDeviceID  string
	FutureSkew       time.Duration
	ValidationWindow time.Duration
}

type parsedTarget struct {
	targetID, name, transport, fingerprint string
	addresses                              []string
	grant                                  TargetGrant
	cert                                   *TargetCertificate
	certKid                                string
	certSigRaw                             []byte
}

type parsedInventory struct {
	payloadCanonical []byte
	sequence         uint64
	revision         uint64
	issuedAt         time.Time
	expiresAt        time.Time
	subject          string
	authorityKeys    []KeyBinding
	targets          []parsedTarget
	// revoked holds target IDs in signed wire order; each wire entry was a
	// strict {target_id, revoked_at} object validated during parsing.
	revoked      []string
	targetsField []any
}

var inventoryPayloadFields = []string{
	"v", "sequence", "revision", "issued_at", "expires", "subject_device_id",
	"targets", "revoked_targets", "authority_keys", "host_policy_keys", "password_ticket_keys",
}

func parseInventoryPayload(p *map[string]any) (*parsedInventory, *Error) {
	obj := *p
	if e := rejectUnknownFields(obj, inventoryPayloadFields...); e != nil {
		return nil, e
	}
	if e := requireFields(obj, inventoryPayloadFields, CodeMissingField); e != nil {
		return nil, e
	}
	v, e := asInt(obj["v"], CodeInvalidPayload)
	if e != nil || v != 1 {
		return nil, newError(CodeInvalidPayload, "inventory v must be 1")
	}
	seq, e := asInt(obj["sequence"], CodeInvalidPayload)
	if e != nil || seq < 1 {
		return nil, newError(CodeInvalidPayload, "sequence must be a positive integer")
	}
	rev, e := asInt(obj["revision"], CodeInvalidPayload)
	if e != nil || rev < 0 {
		return nil, newError(CodeInvalidPayload, "revision must be a non-negative integer")
	}
	issuedStr, e := asString(obj["issued_at"], CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	expiresStr, e := asString(obj["expires"], CodeInvalidPayload)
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
	subject, e := asString(obj["subject_device_id"], CodeInvalidPayload)
	if e != nil || !deviceIDPattern.MatchString(subject) {
		return nil, newError(CodeInvalidPayload, "invalid subject_device_id")
	}
	authKeys, e := ParseAuthorityKeys(obj["authority_keys"])
	if e != nil {
		return nil, e
	}
	if _, e := ParsePlainKeys(obj["host_policy_keys"], PurposeHostPolicy); e != nil {
		return nil, e
	}
	if _, e := ParsePlainKeys(obj["password_ticket_keys"], PurposePasswordTicket); e != nil {
		return nil, e
	}
	targetsArr, e := asArray(obj["targets"], CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	targets := make([]parsedTarget, 0, len(targetsArr))
	seenTargetIDs := make(map[string]struct{}, len(targetsArr))
	for _, tv := range targetsArr {
		t, e := parseInventoryTarget(tv)
		if e != nil {
			return nil, e
		}
		targets = append(targets, t)
		seenTargetIDs[t.targetID] = struct{}{}
	}
	revokedArr, e := asArray(obj["revoked_targets"], CodeInvalidPayload)
	if e != nil {
		return nil, e.withField("revoked_targets")
	}
	revoked := make([]string, 0, len(revokedArr))
	seenRevokedIDs := make(map[string]struct{}, len(revokedArr))
	for _, rv := range revokedArr {
		revokedObj, e := asObject(rv, CodeInvalidPayload)
		if e != nil {
			return nil, newError(CodeInvalidPayload, "revoked_targets entries must be objects with target_id and revoked_at").withField("revoked_targets")
		}
		if e := rejectUnknownFields(revokedObj, "target_id", "revoked_at"); e != nil {
			return nil, e
		}
		if e := requireFields(revokedObj, []string{"target_id", "revoked_at"}, CodeMissingField); e != nil {
			return nil, e
		}
		targetID, e := asString(revokedObj["target_id"], CodeInvalidPayload)
		if e != nil || !deviceIDPattern.MatchString(targetID) {
			return nil, newError(CodeInvalidPayload, "revoked target_id is malformed").withField("target_id")
		}
		if _, both := seenTargetIDs[targetID]; both {
			return nil, newError(CodeInvalidPayload, "target is listed in both targets and revoked_targets").withField("revoked_targets")
		}
		if _, dup := seenRevokedIDs[targetID]; dup {
			return nil, newError(CodeInvalidPayload, "duplicate target_id in revoked_targets").withField("revoked_targets")
		}
		revokedAtStr, e := asString(revokedObj["revoked_at"], CodeInvalidTimestamp)
		if e != nil {
			return nil, newError(CodeInvalidTimestamp, "revoked_at must be a canonical UTC timestamp string").withField("revoked_at")
		}
		if _, e := parseTimestampField(revokedAtStr, CodeInvalidTimestamp, "revoked_at"); e != nil {
			return nil, e
		}
		seenRevokedIDs[targetID] = struct{}{}
		revoked = append(revoked, targetID)
	}
	canon, err := EncodeCanonical(obj)
	if err != nil {
		return nil, newError(CodeInvalidPayload, "%s", err.Error())
	}
	return &parsedInventory{
		payloadCanonical: canon, sequence: uint64(seq), revision: uint64(rev),
		issuedAt: issuedAt, expiresAt: expiresAt, subject: subject,
		authorityKeys: authKeys, targets: targets, revoked: revoked, targetsField: targetsArr,
	}, nil
}

func parseInventoryTarget(v any) (parsedTarget, *Error) {
	var out parsedTarget
	obj, e := asObject(v, CodeInvalidPayload)
	if e != nil {
		return out, e
	}
	fields := []string{"target_id", "name", "addresses", "transport", "ssh_host_fingerprint", "certificate", "grant"}
	if e := rejectUnknownFields(obj, fields...); e != nil {
		return out, e
	}
	if e := requireFields(obj, fields, CodeInvalidPayload); e != nil {
		return out, e
	}
	tid, e := asString(obj["target_id"], CodeInvalidPayload)
	if e != nil || !deviceIDPattern.MatchString(tid) {
		return out, newError(CodeInvalidPayload, "invalid target_id")
	}
	name, e := asString(obj["name"], CodeInvalidPayload)
	if e != nil || !deviceNamePattern.MatchString(name) {
		return out, newError(CodeInvalidPayload, "invalid target name")
	}
	addrs, e := parseAddressList(obj["addresses"])
	if e != nil {
		return out, e
	}
	transport, e := asString(obj["transport"], CodeInvalidPayload)
	if e != nil || (transport != TransportExchange && transport != TransportLinuxSSH) {
		return out, newError(CodeInvalidPayload, "invalid target transport")
	}
	fp, e := asString(obj["ssh_host_fingerprint"], CodeInvalidPayload)
	if e != nil || !validSSHHostFingerprint(fp) {
		return out, newError(CodeInvalidPayload, "invalid target ssh_host_fingerprint")
	}
	grant, e := parseGrant(obj["grant"])
	if e != nil {
		return out, e
	}
	certObj, e := asObject(obj["certificate"], CodeInvalidPayload)
	if e != nil {
		return out, e
	}
	if e := rejectUnknownFields(certObj, "document", "signature", "kid"); e != nil {
		return out, e
	}
	if e := requireFields(certObj, []string{"document", "signature", "kid"}, CodeInvalidPayload); e != nil {
		return out, e
	}
	certKid, e := asString(certObj["kid"], CodeInvalidPayload)
	if e != nil || !ValidKID(certKid) {
		return out, newError(CodeInvalidPayload, "invalid certificate kid")
	}
	certSig, e := asString(certObj["signature"], CodeInvalidPayload)
	if e != nil {
		return out, e
	}
	sigRaw, derr := DecodeBase64URL(certSig, ed25519.SignatureSize)
	if derr != nil {
		return out, newError(CodeInvalidCertificate, "certificate signature is not canonical 64-byte base64url")
	}
	cert, e := ParseTargetCertificate(certObj["document"])
	if e != nil {
		return out, e
	}
	out = parsedTarget{
		targetID: tid, name: name, transport: transport, fingerprint: fp, addresses: addrs,
		grant: grant, cert: cert, certKid: certKid, certSigRaw: sigRaw,
	}
	return out, nil
}

func parseAddressList(v any) ([]string, *Error) {
	arr, e := asArray(v, CodeInvalidPayload)
	if e != nil {
		return nil, e
	}
	if len(arr) == 0 {
		return nil, newError(CodeInvalidPayload, "addresses must not be empty")
	}
	out := make([]string, 0, len(arr))
	for _, a := range arr {
		s, e := asString(a, CodeInvalidPayload)
		if e != nil {
			return nil, e
		}
		if !validIP(s) {
			return nil, newError(CodeInvalidPayload, "invalid address %q", s)
		}
		out = append(out, s)
	}
	return out, nil
}

func parseGrant(v any) (TargetGrant, *Error) {
	var g TargetGrant
	obj, e := asObject(v, CodeInvalidPayload)
	if e != nil {
		return g, e
	}
	if e := rejectUnknownFields(obj, "remote", "files", "clipboard"); e != nil {
		return g, e
	}
	if e := requireFields(obj, []string{"remote", "files", "clipboard"}, CodeInvalidPayload); e != nil {
		return g, e
	}
	remote, e := asString(obj["remote"], CodeInvalidPayload)
	if e != nil {
		return g, e
	}
	switch remote {
	case "deny", "view", "control":
	default:
		return g, newError(CodeInvalidPayload, "invalid grant.remote %q", remote)
	}
	files, e := asString(obj["files"], CodeInvalidPayload)
	if e != nil {
		return g, e
	}
	switch files {
	case "deny", "read", "write":
	default:
		return g, newError(CodeInvalidPayload, "invalid grant.files %q", files)
	}
	clip, e := asBool(obj["clipboard"], CodeInvalidPayload)
	if e != nil {
		return g, e
	}
	if clip && remote != "control" {
		return g, newError(CodeInvalidPayload, "clipboard=true requires remote=control")
	}
	return TargetGrant{Remote: remote, Files: files, Clipboard: clip}, nil
}

// contentDigest computes SHA-256(canonical_json(payload without sequence,
// issued_at, expires)).
func contentDigest(payload map[string]any) (string, []byte, error) {
	reduced := make(map[string]any, len(payload))
	for k, v := range payload {
		switch k {
		case "sequence", "issued_at", "expires":
			continue
		}
		reduced[k] = v
	}
	canon, err := EncodeCanonical(reduced)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), canon, nil
}

// classifyTransition applies the forward-only authority key state machine.
func classifyTransition(from, to string) (ok bool, code string) {
	if from == to {
		return true, ""
	}
	if (from == StatusVerifyOnly || from == StatusRetired) &&
		(to == StatusActive || to == StatusNext || to == StatusRetiring) {
		return false, CodeKeyStatusResurrection
	}
	if to == StatusRetired {
		return true, ""
	}
	switch {
	case from == StatusNext && to == StatusActive:
		return true, ""
	case from == StatusActive && to == StatusRetiring:
		return true, ""
	case (from == StatusActive || from == StatusRetiring) && to == StatusVerifyOnly:
		return true, ""
	}
	return false, CodeForbiddenKeyTransition
}

// VerifyInventory verifies a signed inventory envelope against pre-existing
// trust state and returns updated state only when accepted. On any failure no
// key/trust state update is returned.
func VerifyInventory(envelopeData []byte, state *TrustState, opts InventoryOptions) (*InventoryResult, error) {
	if state == nil {
		state = &TrustState{}
	}
	env, err := ParseEnvelope(envelopeData)
	if err != nil {
		return nil, err
	}
	payload, e := parseInventoryPayload(&env.Payload)
	if e != nil {
		return nil, e
	}
	pre := make(map[string]KeyBinding, len(state.Keys))
	for _, k := range state.Keys {
		if _, dup := pre[k.Kid]; dup {
			return nil, newError(CodeDuplicateKid, "duplicate kid in trust state").withKid(k.Kid)
		}
		pre[k.Kid] = k
	}
	payloadKeys := make(map[string]KeyBinding, len(payload.authorityKeys))
	for _, k := range payload.authorityKeys {
		payloadKeys[k.Kid] = k
	}

	// Step 2: pre-existing eligible signer authentication. Signatures are
	// witnesses only; unauthorized/retired/verify-only/next signatures are
	// ignored whether valid or invalid and never expand trust.
	res := &InventoryResult{
		AuthenticatedKids: []string{}, IgnoredWitnessKids: []string{},
		KeyTransitions: []KeyTransition{}, LearnedKeys: []LearnedKey{},
		RevokedTargets: append([]string{}, payload.revoked...),
	}
	input := SigningInput(PrefixInventory, env.PayloadCanonical)
	authenticatedSet := make(map[string]struct{})
	seenIgnored := make(map[string]struct{})
	addIgnored := func(kid string) {
		if _, ok := seenIgnored[kid]; !ok {
			seenIgnored[kid] = struct{}{}
			res.IgnoredWitnessKids = append(res.IgnoredWitnessKids, kid)
		}
	}
	for _, sig := range env.Signatures {
		if key, ok := pre[sig.Kid]; ok {
			if key.Status == StatusActive || key.Status == StatusRetiring {
				pub, kerr := key.Pub()
				if kerr != nil {
					return nil, kerr
				}
				if !VerifyEd25519(pub, input, sig.Raw) {
					return nil, newError(CodeSignatureVerification, "signature verification failed").withKid(sig.Kid)
				}
				if _, seen := authenticatedSet[sig.Kid]; !seen {
					authenticatedSet[sig.Kid] = struct{}{}
					res.AuthenticatedKids = append(res.AuthenticatedKids, sig.Kid)
				}
				continue
			}
			// next / verify_only / retired: witness only.
			addIgnored(sig.Kid)
			continue
		}
		if key, ok := payloadKeys[sig.Kid]; ok {
			// Newly introduced kid: may witness the payload, never authenticate it.
			if key.Status != StatusRetired {
				pub, kerr := key.Pub()
				if kerr != nil {
					return nil, kerr
				}
				if !VerifyEd25519(pub, input, sig.Raw) {
					return nil, newError(CodeSignatureVerification, "signature verification failed for payload-introduced key").withKid(sig.Kid)
				}
			}
			addIgnored(sig.Kid)
			continue
		}
		return nil, newError(CodeUnknownKid, "signature kid %q has no key binding in trust state or payload", sig.Kid).withKid(sig.Kid)
	}
	if len(res.AuthenticatedKids) == 0 {
		return nil, newError(CodeNoPreExistingSigner, "no valid signature from a pre-existing active/retiring authority key")
	}
	sort.Strings(res.AuthenticatedKids)
	sort.Strings(res.IgnoredWitnessKids)

	// Step 3: payload rules (time, subject, window).
	now := opts.Now
	if now.IsZero() {
		return nil, newError(CodeInvalidField, "inventory verification requires an explicit clock")
	}
	skew := opts.FutureSkew
	if skew <= 0 {
		skew = InventoryFutureIssuedSkew
	}
	window := opts.ValidationWindow
	if window <= 0 {
		window = InventoryValidationWindow
	}
	if payload.issuedAt.After(now.Add(skew)) {
		return nil, newError(CodeInventoryNotYetValid, "issued_at is in the future")
	}
	if !payload.expiresAt.After(now) {
		return nil, newError(CodeInventoryExpired, "inventory document is expired")
	}
	if payload.expiresAt.Sub(payload.issuedAt) > window {
		return nil, newError(CodeInventoryWindowExceeded, "inventory validity exceeds validation window")
	}
	if state.SubjectDeviceID != "" {
		if !deviceIDPattern.MatchString(state.SubjectDeviceID) {
			return nil, newError(CodeInvalidPayload, "invalid trust state subject_device_id")
		}
		if payload.subject != state.SubjectDeviceID {
			return nil, newError(CodeSubjectMismatch, "inventory subject differs from persisted subject")
		}
	}
	if opts.SubjectDeviceID != "" {
		if payload.subject != opts.SubjectDeviceID {
			return nil, newError(CodeSubjectMismatch, "inventory subject does not match this device")
		}
		if state.SubjectDeviceID != "" && state.SubjectDeviceID != opts.SubjectDeviceID {
			return nil, newError(CodeSubjectMismatch, "inventory subject differs from persisted subject")
		}
	}

	// Step 4: monotonic counters and content digest.
	digest, _, derr := contentDigest(env.Payload)
	if derr != nil {
		return nil, newError(CodeInvalidPayload, "%s", derr.Error())
	}
	payloadHash := sha256.Sum256(env.PayloadCanonical)
	payloadHashHex := hex.EncodeToString(payloadHash[:])
	replay := false
	if payload.sequence < state.HighestSequence {
		return nil, newError(CodeSequenceRollback, "sequence %d is lower than persisted %d", payload.sequence, state.HighestSequence)
	}
	if payload.sequence == state.HighestSequence {
		if state.LastPayloadSHA256 != "" && state.LastPayloadSHA256 == payloadHashHex &&
			payload.revision == state.HighestRevision && state.ContentDigest == digest {
			replay = true
		} else {
			return nil, newError(CodeSequenceRollback, "sequence %d is not higher than persisted %d", payload.sequence, state.HighestSequence)
		}
	}
	if payload.revision < state.HighestRevision {
		return nil, newError(CodeRevisionRollback, "revision %d is lower than persisted %d", payload.revision, state.HighestRevision)
	}
	if payload.revision == state.HighestRevision {
		if state.ContentDigest == "" || state.ContentDigest != digest {
			return nil, newError(CodeContentDigestMismatch, "same revision with different content digest")
		}
	} else if payload.sequence <= state.HighestSequence && !replay {
		return nil, newError(CodeSequenceRollback, "higher revision requires a higher sequence")
	}

	// Step 5: key transitions only after the payload authenticated and counters passed.
	newState := state.Clone()
	newKeys := make(map[string]KeyBinding, len(newState.Keys)+len(payload.authorityKeys))
	order := make([]string, 0, len(newState.Keys)+len(payload.authorityKeys))
	for _, k := range newState.Keys {
		newKeys[k.Kid] = k
		order = append(order, k.Kid)
	}
	viaSigner := res.AuthenticatedKids[0]
	for _, pk := range payload.authorityKeys {
		existing, seen := newKeys[pk.Kid]
		if !seen {
			newKeys[pk.Kid] = pk
			order = append(order, pk.Kid)
			res.LearnedKeys = append(res.LearnedKeys, LearnedKey{
				Kid: pk.Kid, Status: pk.Status,
				Via: "authenticated catch-up from pre-existing eligible signer " + viaSigner,
			})
			continue
		}
		if !existing.SameBinding(pk) {
			return nil, newError(CodeKeyBindingMismatch, "key %q binding changed (public key, purpose or validity)", pk.Kid).withKid(pk.Kid)
		}
		ok, code := classifyTransition(existing.Status, pk.Status)
		if !ok {
			e := newError(code, "authority key %q transition %s -> %s is forbidden", pk.Kid, existing.Status, pk.Status).withKid(pk.Kid)
			if code == CodeKeyStatusResurrection {
				e.Message = "retired/verify_only tombstones are permanent; resurrection rejected (equivocation): " + e.Message
			}
			return nil, e
		}
		if existing.Status != pk.Status {
			updated := existing
			updated.Status = pk.Status
			newKeys[pk.Kid] = updated
			res.KeyTransitions = append(res.KeyTransitions, KeyTransition{Kid: pk.Kid, From: existing.Status, To: pk.Status})
		}
	}
	newState.Keys = make([]KeyBinding, 0, len(order))
	for _, kid := range order {
		newState.Keys = append(newState.Keys, newKeys[kid])
	}

	// Step 7: verify target certificates under the updated key set.
	if newState.TargetCerts == nil {
		newState.TargetCerts = make(map[string]TargetCertState)
	}
	revokedSet := make(map[string]struct{}, len(payload.revoked))
	for _, r := range payload.revoked {
		revokedSet[r] = struct{}{}
	}
	seenTargets := make(map[string]struct{}, len(payload.targets))
	for _, t := range payload.targets {
		if _, dup := seenTargets[t.targetID]; dup {
			return nil, newError(CodeInvalidPayload, "duplicate target %q", t.targetID)
		}
		seenTargets[t.targetID] = struct{}{}
		if _, rev := revokedSet[t.targetID]; rev {
			return nil, newError(CodeInvalidPayload, "target %q is listed in revoked_targets", t.targetID)
		}
		c := t.cert
		if c.TargetID != t.targetID {
			return nil, newError(CodeInvalidCertificate, "certificate target_id %q does not match target %q", c.TargetID, t.targetID)
		}
		if c.Transport != t.transport {
			return nil, newError(CodeInvalidCertificate, "certificate transport mismatch for target %q", t.targetID)
		}
		if c.SSHHostFingerprint != t.fingerprint {
			return nil, newError(CodeInvalidCertificate, "certificate ssh_host_fingerprint mismatch for target %q", t.targetID)
		}
		if len(c.Addresses) != len(t.addresses) {
			return nil, newError(CodeInvalidCertificate, "certificate addresses mismatch for target %q", t.targetID)
		}
		for i := range c.Addresses {
			if c.Addresses[i] != t.addresses[i] {
				return nil, newError(CodeInvalidCertificate, "certificate addresses mismatch for target %q", t.targetID)
			}
		}
		if _, e := VerifyCertificateSignature(c, t.certKid, t.certSigRaw, newKeys, now); e != nil {
			return nil, e
		}
		certSum := sha256.Sum256(c.Canonical)
		certHex := hex.EncodeToString(certSum[:])
		if prev, ok := newState.TargetCerts[t.targetID]; ok {
			if c.Revision < prev.Revision {
				return nil, newError(CodeCertificateRollback, "certificate revision %d is lower than accepted %d for target %q", c.Revision, prev.Revision, t.targetID)
			}
			if c.Revision == prev.Revision && prev.SHA256 != certHex {
				return nil, newError(CodeCertificateRollback, "same certificate revision %d with different document for target %q", c.Revision, t.targetID)
			}
		}
		newState.TargetCerts[t.targetID] = TargetCertState{Revision: c.Revision, SHA256: certHex}
		res.Targets = append(res.Targets, VerifiedTarget{
			TargetID: t.targetID, Name: t.name, Addresses: append([]string(nil), t.addresses...),
			Transport: t.transport, SSHHostFingerprint: t.fingerprint, Grant: t.grant,
			Certificate: c, CertificateKid: t.certKid,
		})
	}

	res.ContentDigest = digest
	res.SubjectDeviceID = payload.subject
	res.Sequence = payload.sequence
	res.Revision = payload.revision
	if newState.SubjectDeviceID == "" {
		newState.SubjectDeviceID = payload.subject
	}
	newState.HighestSequence = payload.sequence
	newState.HighestRevision = payload.revision
	newState.ContentDigest = digest
	newState.LastPayloadSHA256 = payloadHashHex
	res.State = newState
	return res, nil
}

// AuthorityKeyForCertificate returns the key used to verify a target
// certificate, if present in the trust state. Only active/retiring/verify_only
// keys are eligible.
func AuthorityKeyForCertificate(state *TrustState, kid string) (KeyBinding, bool) {
	k, ok := state.Key(kid)
	if !ok {
		return KeyBinding{}, false
	}
	switch k.Status {
	case StatusActive, StatusRetiring, StatusVerifyOnly:
		return k, true
	}
	return KeyBinding{}, false
}

// JoinStrings is a tiny helper for deterministic error context.
func JoinStrings(ss []string) string { return strings.Join(ss, ",") }
