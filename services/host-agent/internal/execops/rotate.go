package execops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/policy"
)

// PasswordRotator applies a new 8-byte VNC credential. Real deployments plug
// in a fixed OS helper; tests use an in-memory fake.
type PasswordRotator interface {
	Rotate(ctx context.Context, credential []byte) error
}

// UnavailableRotator rejects rotations when no helper is configured.
type UnavailableRotator struct{}

func (UnavailableRotator) Rotate(context.Context, []byte) error {
	return errors.New("password rotation helper is not configured")
}

// CommandRotator runs a fixed configured helper path with no arguments and
// passes the 8-byte credential only via stdin.
type CommandRotator struct {
	Path    string
	Timeout time.Duration
}

func (c *CommandRotator) Rotate(ctx context.Context, credential []byte) error {
	if c.Path == "" {
		return errors.New("empty rotation helper path")
	}
	if len(credential) != 8 {
		return errors.New("credential must be exactly 8 bytes")
	}
	t := c.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(rctx, c.Path)
	cmd.Stdin = bytes.NewReader(credential)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return errors.New("rotation helper failed")
	}
	return nil
}

type challengeRecord struct {
	principal string
	expires   time.Time
}

// RotateOp implements ownmesh-rotate-v1: host challenge generation and
// ticket-authorized password rotation with single-use challenges.
type RotateOp struct {
	TargetID      string
	Pins          func() *policy.PinState
	Rotator       PasswordRotator
	Now           func() time.Time
	Rand          io.Reader
	Audit         *audit.Logger
	ChallengeTTL  time.Duration
	TicketMaxTTL  time.Duration
	TicketSkew    time.Duration
	RotateTimeout time.Duration
	MaxChallenges int

	mu         sync.Mutex
	challenges map[string]challengeRecord
	used       map[string]time.Time
}

type rotateRequest struct {
	Op            string          `json:"op"`
	Ticket        json.RawMessage `json:"ticket"`
	CredentialB64 string          `json:"credential_b64"`
}

func (r *RotateOp) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *RotateOp) auditEvent(principal, event, code, detail string) {
	if r.Audit != nil {
		r.Audit.Log(audit.Event{Event: event, Code: code, Principal: principal, Detail: detail})
	}
}

// Handle executes one rotate-v1 request for the authenticated principal.
// authorize is re-checked at entry and immediately before invoking the VNC
// rotation helper.
func (r *RotateOp) Handle(principal string, authorize Authorize, data []byte) (map[string]any, *ErrObj) {
	if authorize != nil {
		if pe := authorize(); pe != nil {
			r.auditEvent(principal, "rotate_denied", pe.Code, pe.Message)
			return nil, pe
		}
	}
	req := rotateRequest{}
	if pe := DecodeRequest(data, &req); pe != nil {
		return nil, pe
	}
	switch req.Op {
	case "challenge":
		if len(req.Ticket) != 0 || req.CredentialB64 != "" {
			return nil, errObj("invalid_params", "challenge takes no ticket or credential")
		}
		return r.issueChallenge(principal)
	case "rotate":
		if len(req.Ticket) == 0 || req.CredentialB64 == "" {
			return nil, errObj("invalid_params", "rotate requires ticket and credential_b64")
		}
		return r.rotate(principal, authorize, req.Ticket, req.CredentialB64)
	default:
		return nil, errObj("invalid_params", "unknown rotate op %q", req.Op)
	}
}

func (r *RotateOp) issueChallenge(principal string) (map[string]any, *ErrObj) {
	ttl := r.ChallengeTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := r.now()
	ch, err := randomHex(r.Rand, 32)
	if err != nil {
		return nil, errObj("io_error", "random source failed")
	}
	r.mu.Lock()
	if r.challenges == nil {
		r.challenges = make(map[string]challengeRecord)
	}
	for k, v := range r.challenges {
		if !now.Before(v.expires) {
			delete(r.challenges, k)
		}
	}
	max := r.MaxChallenges
	if max <= 0 {
		max = 3
	}
	count := 0
	for _, v := range r.challenges {
		if v.principal == principal {
			count++
		}
	}
	if count >= max {
		r.mu.Unlock()
		return nil, errObj("invalid_state", "too many outstanding password-rotation challenges")
	}
	r.challenges[ch] = challengeRecord{principal: principal, expires: now.Add(ttl)}
	r.mu.Unlock()
	r.auditEvent(principal, "rotate_challenge", "ok", "")
	return map[string]any{
		"challenge":  ch,
		"expires_in": int(ttl / time.Second),
		"target_id":  r.TargetID,
	}, nil
}

func (r *RotateOp) rotate(principal string, authorize Authorize, ticketRaw []byte, credB64 string) (map[string]any, *ErrObj) {
	cred, derr := base64.RawURLEncoding.DecodeString(credB64)
	if derr != nil || len(cred) != 8 {
		return nil, errObj("invalid_params", "credential_b64 must be unpadded base64url of exactly 8 bytes")
	}
	defer func() {
		for i := range cred {
			cred[i] = 0
		}
	}()
	if r.TargetID == "" {
		return nil, errObj("invalid_state", "target_id is not configured")
	}
	var pins *policy.PinState
	if r.Pins != nil {
		pins = r.Pins()
	}
	if pins == nil {
		return nil, errObj("no_pins", "no persisted password-ticket pins")
	}
	now := r.now()
	maxTTL := r.TicketMaxTTL
	if maxTTL <= 0 {
		maxTTL = policy.TicketTTLMax
	}
	skew := r.TicketSkew
	if skew <= 0 {
		skew = 5 * time.Minute
	}
	tk, verr := policy.VerifyTicketResponse(ticketRaw, pins, policy.TicketExpect{
		TargetID: r.TargetID, SourceID: principal, Now: now, Skew: skew, MaxTTL: maxTTL,
	})
	if verr != nil {
		code := "invalid_ticket"
		msg := verr.Error()
		if pe, ok := verr.(*policy.Error); ok {
			code = pe.Code
			msg = pe.Message
		}
		r.auditEvent(principal, "rotate_denied", code, msg)
		return nil, &ErrObj{Code: code, Message: msg}
	}
	// Ticket signatures never add pins; verify the ticket did not mutate state.
	// (VerifyTicketResponse is pure.)
	ticketDigest := sha256.Sum256(tk.SigningInput)
	digestHex := string(ticketDigest[:])

	r.mu.Lock()
	if r.challenges == nil {
		r.challenges = make(map[string]challengeRecord)
	}
	if r.used == nil {
		r.used = make(map[string]time.Time)
	}
	for k, exp := range r.used {
		if now.After(exp.Add(skew)) {
			delete(r.used, k)
		}
	}
	if _, replayed := r.used[digestHex]; replayed {
		r.mu.Unlock()
		r.auditEvent(principal, "rotate_denied", "replay_rejected", "ticket already used")
		return nil, errObj("replay_rejected", "ticket has already been used")
	}
	ch, ok := r.challenges[tk.Challenge]
	if !ok || ch.principal != principal || !now.Before(ch.expires) {
		r.mu.Unlock()
		r.auditEvent(principal, "rotate_denied", "challenge_mismatch", "no outstanding challenge for ticket")
		return nil, errObj("challenge_mismatch", "ticket challenge does not match an outstanding challenge")
	}
	// Single use: consume challenge and mark ticket used before rotating so a
	// racing or replayed request cannot reuse it.
	delete(r.challenges, tk.Challenge)
	r.used[digestHex] = tk.ExpiresTime
	r.mu.Unlock()

	// Re-check authorization (control grant + verified lease) immediately
	// before invoking the VNC rotation helper.
	if authorize != nil {
		if pe := authorize(); pe != nil {
			r.auditEvent(principal, "rotate_denied", pe.Code, pe.Message)
			return nil, pe
		}
	}
	rotator := r.Rotator
	if rotator == nil {
		rotator = UnavailableRotator{}
	}
	timeout := r.RotateTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := rotator.Rotate(ctx, cred); err != nil {
		r.auditEvent(principal, "rotate_failed", "rotate_failed", err.Error())
		return nil, errObj("rotate_failed", "password rotation failed: %v", err)
	}
	r.auditEvent(principal, "rotate_ok", "ok", "kids="+joinStrings(tk.AuthenticatedKids))
	return map[string]any{
		"rotated":              true,
		"source_id":            tk.SourceID,
		"authenticated_kids":   tk.AuthenticatedKids,
		"ignored_witness_kids": tk.IgnoredWitnessKids,
	}, nil
}

func joinStrings(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ","
		}
		out += v
	}
	return out
}
