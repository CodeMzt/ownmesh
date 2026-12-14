// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import "crypto/ed25519"

// Signature is one decoded envelope signature entry.
type Signature struct {
	Kid       string
	Signature string // canonical unpadded base64url
	Raw       []byte // 64 raw bytes
}

// Envelope is a strictly parsed `{payload:<object>, signatures:[{kid,signature}]}`
// envelope. Payload canonical bytes are computed once and reused for signing
// verification and `content_digest`.
type Envelope struct {
	Payload          map[string]any
	PayloadCanonical []byte
	Signatures       []Signature
	byKid            map[string]Signature
}

// ParseEnvelope parses and shape-validates a signed-document envelope.
// It rejects unknown envelope/signature fields, duplicate kids, malformed kid
// or base64url values, wrong signature lengths, and non-object payloads.
func ParseEnvelope(data []byte) (*Envelope, error) {
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	obj, e := asObject(v, CodeInvalidEnvelope)
	if e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(obj, "payload", "signatures"); e != nil {
		// Unknown envelope fields are malformed envelopes; keep the field detail.
		e.Code = CodeInvalidEnvelope
		e.Message = "unknown envelope field " + e.Field
		return nil, e
	}
	if e := requireFields(obj, []string{"payload", "signatures"}, CodeInvalidEnvelope); e != nil {
		return nil, e
	}
	payload, e := asObject(obj["payload"], CodeInvalidEnvelope)
	if e != nil {
		return nil, e
	}
	sigArr, e := asArray(obj["signatures"], CodeInvalidEnvelope)
	if e != nil {
		return nil, e
	}
	env := &Envelope{
		Payload: payload,
		byKid:   make(map[string]Signature, len(sigArr)),
	}
	canon, err := EncodeCanonical(payload)
	if err != nil {
		return nil, err
	}
	env.PayloadCanonical = canon
	for _, item := range sigArr {
		so, e := asObject(item, CodeInvalidEnvelope)
		if e != nil {
			return nil, e
		}
		if e := rejectUnknownFields(so, "kid", "signature"); e != nil {
			e.Code = CodeInvalidEnvelope
			e.Message = "unknown signature field " + e.Field
			return nil, e
		}
		if e := requireFields(so, []string{"kid", "signature"}, CodeInvalidEnvelope); e != nil {
			return nil, e
		}
		kid, e := asString(so["kid"], CodeInvalidEnvelope)
		if e != nil {
			return nil, e
		}
		if !ValidKID(kid) {
			return nil, newError(CodeInvalidEnvelope, "invalid signature kid").withKid(kid).withField("kid")
		}
		sigStr, e := asString(so["signature"], CodeInvalidEnvelope)
		if e != nil {
			return nil, e
		}
		raw, derr := DecodeBase64URL(sigStr, ed25519.SignatureSize)
		if derr != nil {
			return nil, newError(CodeMalformedSignature, "kid %q: signature is not canonical 64-byte base64url", kid).withKid(kid)
		}
		if _, dup := env.byKid[kid]; dup {
			return nil, newError(CodeDuplicateKid, "duplicate signature kid %q", kid).withKid(kid)
		}
		s := Signature{Kid: kid, Signature: sigStr, Raw: raw}
		env.Signatures = append(env.Signatures, s)
		env.byKid[kid] = s
	}
	return env, nil
}

// SignatureFor returns the signature entry for kid, if present.
func (e *Envelope) SignatureFor(kid string) (Signature, bool) {
	s, ok := e.byKid[kid]
	return s, ok
}
