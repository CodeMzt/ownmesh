package policy

import (
	"crypto/subtle"
	"encoding/json"
	"strings"
	"time"

	"ownmesh/services/host-agent/internal/canonjson"
)

// TicketExpect binds a password-rotation ticket to the expected target,
// authenticated source device, challenge, and verification time.
type TicketExpect struct {
	TargetID  string
	SourceID  string
	Challenge string
	Now       time.Time
	Skew      time.Duration
	MaxTTL    time.Duration
}

// Ticket is a verified password-rotation ticket.
type Ticket struct {
	V                  int
	SourceID           string
	TargetID           string
	Challenge          string
	IssuedAt           string
	Expires            string
	AuthenticatedKids  []string
	IgnoredWitnessKids []string
	SigningInput       []byte
	IssuedTime         time.Time
	ExpiresTime        time.Time
}

type ticketResponseRaw struct {
	Ticket    json.RawMessage `json:"ticket"`
	ExpiresAt string          `json:"expires_at"`
}

type ticketPayloadRaw struct {
	V         int    `json:"v"`
	SourceID  string `json:"source_id"`
	TargetID  string `json:"target_id"`
	Challenge string `json:"challenge"`
	Expires   string `json:"expires"`
	IssuedAt  string `json:"issued_at"`
}

// VerifyTicketResponse verifies the unified ticket envelope
// {ticket:{payload:<object>, signatures:[...]}, expires_at} using persisted,
// pre-existing password-ticket pins. Ticket envelopes never add or change pins.
func VerifyTicketResponse(raw []byte, state *PinState, expect TicketExpect) (*Ticket, error) {
	if state == nil {
		return nil, errf("no_pins", "no persisted policy key state")
	}
	if expect.Skew == 0 {
		expect.Skew = 5 * time.Minute
	}
	if expect.MaxTTL == 0 {
		expect.MaxTTL = TicketTTLMax
	}
	if expect.MaxTTL > TicketTTLMax || expect.MaxTTL <= 0 {
		return nil, errf("invalid_config", "ticket max ttl must be in (0, 120s]")
	}
	resp := ticketResponseRaw{}
	if err := canonjson.DecodeStrict(raw, &resp); err != nil {
		return nil, classifyDecodeErr(err)
	}
	if len(resp.Ticket) == 0 || !isJSONObject(resp.Ticket) {
		return nil, errf("malformed_ticket", "missing ticket envelope")
	}
	if resp.ExpiresAt == "" {
		return nil, errf("malformed_ticket", "missing expires_at")
	}
	topExpires, err := ParseRFC3339UTC(resp.ExpiresAt)
	if err != nil {
		return nil, errf("invalid_timestamp", "expires_at: %v", err)
	}

	payloadRaw, sigs, signingInput, _, verr := decodeEnvelope(resp.Ticket, TicketPrefix)
	if verr != nil {
		return nil, verr
	}
	var payload ticketPayloadRaw
	if err := canonjson.DecodeStrict(payloadRaw, &payload); err != nil {
		return nil, classifyDecodeErr(err)
	}
	auth, ignored, verr := verifyEnvelopeSignatures(sigs, state.PasswordTicketKeys, PurposePasswordTicket, TicketPrefix, signingInput, expect.Now)
	if verr != nil {
		return nil, verr
	}
	if payload.V != 1 {
		return nil, errf("unsupported_version", "ticket v=%d, want 1", payload.V)
	}
	if payload.TargetID != expect.TargetID {
		return nil, errf("target_mismatch", "ticket target_id %q does not match %q", payload.TargetID, expect.TargetID)
	}
	if expect.SourceID != "" && payload.SourceID != expect.SourceID {
		return nil, errf("source_mismatch", "ticket source_id %q does not match authenticated principal %q", payload.SourceID, expect.SourceID)
	}
	if !challengeHexRe.MatchString(payload.Challenge) {
		return nil, errf("invalid_ticket", "challenge must be 64 lowercase hex characters")
	}
	if expect.Challenge != "" && subtle.ConstantTimeCompare([]byte(payload.Challenge), []byte(expect.Challenge)) != 1 {
		return nil, errf("challenge_mismatch", "ticket challenge does not match the outstanding challenge")
	}
	if !challengeHexRe.MatchString(payload.Challenge) || !isLowerHex64(payload.Challenge) {
		return nil, errf("invalid_ticket", "invalid challenge encoding")
	}
	issued, err := ParseRFC3339UTC(payload.IssuedAt)
	if err != nil {
		return nil, errf("invalid_timestamp", "issued_at: %v", err)
	}
	expires, err := ParseRFC3339UTC(payload.Expires)
	if err != nil {
		return nil, errf("invalid_timestamp", "expires: %v", err)
	}
	if !topExpires.Equal(expires) {
		return nil, errf("expires_mismatch", "top-level expires_at must equal payload expires")
	}
	dur := expires.Sub(issued)
	if dur <= 0 || dur > expect.MaxTTL || dur > TicketTTLMax {
		return nil, errf("invalid_duration", "ticket duration %s must be > 0 and <= %s", dur, expect.MaxTTL)
	}
	if issued.After(expect.Now.Add(expect.Skew)) {
		return nil, errf("ticket_in_future", "ticket issued_at is in the future")
	}
	if expect.Now.After(expires) {
		return nil, errf("ticket_expired", "ticket expired at %s", payload.Expires)
	}
	return &Ticket{
		V:                  payload.V,
		SourceID:           payload.SourceID,
		TargetID:           payload.TargetID,
		Challenge:          payload.Challenge,
		IssuedAt:           payload.IssuedAt,
		Expires:            payload.Expires,
		AuthenticatedKids:  auth,
		IgnoredWitnessKids: ignored,
		SigningInput:       signingInput,
		IssuedTime:         issued,
		ExpiresTime:        expires,
	}, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	return strings.Trim(s, "0123456789abcdef") == ""
}
