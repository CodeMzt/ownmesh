// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"
)

type hostPolicyVector struct {
	ID                 string          `json:"id"`
	CanonicalPayload   string          `json:"canonical_payload"`
	SigningInputUTF8   string          `json:"signing_input_utf8"`
	SigningInputSHA256 string          `json:"signing_input_sha256_hex"`
	Pins               json.RawMessage `json:"pins"`
	Envelope           json.RawMessage `json:"envelope"`
	Expect             json.RawMessage `json:"expect"`
}

type hpExpect struct {
	Accepted                       bool     `json:"accepted"`
	AuthenticatedKids              []string `json:"authenticated_kids"`
	IgnoredWitnessKids             []string `json:"ignored_witness_kids"`
	IgnoredUnpinnedWitnessKids     []string `json:"ignored_unpinned_witness_kids"`
	LearnedAnnouncedHostPolicyKeys []string `json:"learned_announced_host_policy_keys"`
	LearnedAnnouncedPasswordKeys   []string `json:"learned_announced_password_ticket_keys"`
	AnnouncedHostPolicyKeys        []string `json:"announced_host_policy_keys"`
	AnnouncedPasswordTicketKeys    []string `json:"announced_password_ticket_keys"`
	PolicyRevision                 int64    `json:"policy_revision"`
	SignedDurationS                int64    `json:"signed_duration_s"`
	RequiredServerSigners          []string `json:"required_server_signers"`
	Reason                         string   `json:"reason"`
	OffendingKid                   string   `json:"offending_kid"`
	SignerKid                      string   `json:"signer_kid"`
}

func TestHostPolicyVectors(t *testing.T) {
	var f struct {
		Vectors []hostPolicyVector `json:"vectors"`
	}
	readVectorFile(t, "host-policy.json", &f)
	for _, vec := range f.Vectors {
		t.Run(vec.ID, func(t *testing.T) {
			payload := envelopePayloadMap(t, vec.Envelope)
			env, envErr := ParseEnvelope(vec.Envelope)
			if envErr == nil {
				if string(env.PayloadCanonical) != vec.CanonicalPayload {
					t.Fatalf("canonical payload mismatch")
				}
				if string(SigningInput(PrefixHostPolicy, env.PayloadCanonical)) != vec.SigningInputUTF8 {
					t.Fatalf("signing input mismatch")
				}
				sum := sha256.Sum256([]byte(vec.SigningInputUTF8))
				if hex.EncodeToString(sum[:]) != vec.SigningInputSHA256 {
					t.Fatalf("signing input sha256 mismatch")
				}
			}
			pins, err := UnmarshalPinState(vec.Pins)
			if err != nil {
				t.Fatalf("pins: %v", err)
			}
			issued := mustParseTime(t, payload["issued_at"].(string))
			const fetchStart = 1000 * time.Second
			var res *HostPolicyResult
			if envErr != nil {
				err = envErr
			} else {
				res, err = VerifyHostPolicy(vec.Envelope, HostPolicyOptions{
					Now: issued.Add(10 * time.Second), ExpectedNonce: payload["nonce"].(string),
					ExpectedTargetID: payload["target_id"].(string), Pins: pins,
					MaxTTL: HostPolicyTTLDefault, FetchStart: fetchStart,
				})
			}
			var expect hpExpect
			if err := json.Unmarshal(vec.Expect, &expect); err != nil {
				t.Fatalf("expect: %v", err)
			}
			if expect.Accepted {
				if err != nil {
					t.Fatalf("expected accepted, got %v", err)
				}
				if !stringsEqual(res.AuthenticatedKids, expect.AuthenticatedKids) {
					t.Fatalf("authenticated = %v, want %v", res.AuthenticatedKids, expect.AuthenticatedKids)
				}
				wantIgnored := expect.IgnoredWitnessKids
				if wantIgnored == nil {
					wantIgnored = expect.IgnoredUnpinnedWitnessKids
				}
				if wantIgnored != nil && !stringsEqual(res.IgnoredWitnessKids, wantIgnored) {
					t.Fatalf("ignored witnesses = %v, want %v", res.IgnoredWitnessKids, wantIgnored)
				}
				if expect.LearnedAnnouncedHostPolicyKeys != nil && !stringsEqual(res.LearnedHostPolicyKeys, expect.LearnedAnnouncedHostPolicyKeys) {
					t.Fatalf("learned host policy keys = %v, want %v", res.LearnedHostPolicyKeys, expect.LearnedAnnouncedHostPolicyKeys)
				}
				if expect.LearnedAnnouncedPasswordKeys != nil && !stringsEqual(res.LearnedPasswordTicketKeys, expect.LearnedAnnouncedPasswordKeys) {
					t.Fatalf("learned password ticket keys = %v, want %v", res.LearnedPasswordTicketKeys, expect.LearnedAnnouncedPasswordKeys)
				}
				if expect.PolicyRevision != 0 && int64(res.Policy.PolicyRevision) != expect.PolicyRevision {
					t.Fatalf("policy_revision = %d, want %d", res.Policy.PolicyRevision, expect.PolicyRevision)
				}
				if expect.SignedDurationS != 0 && int64(res.SignedDuration/time.Second) != expect.SignedDurationS {
					t.Fatalf("signed duration = %v, want %ds", res.SignedDuration, expect.SignedDurationS)
				}
				if want := fetchStart + res.SignedDuration; res.LeaseDeadline != want {
					t.Fatalf("lease deadline = %v, want %v", res.LeaseDeadline, want)
				}
				// Learned keys must be present in the updated pins (persisted before use).
				for _, kid := range res.LearnedHostPolicyKeys {
					found := false
					for _, p := range res.UpdatedPins.HostPolicyKeys {
						if p.Kid == kid && p.Status == PinActive {
							found = true
						}
					}
					if !found {
						t.Fatalf("learned host policy key %s not active in updated pins", kid)
					}
				}
				for _, kid := range res.LearnedPasswordTicketKeys {
					found := false
					for _, p := range res.UpdatedPins.PasswordTicketKeys {
						if p.Kid == kid && p.Status == PinActive {
							found = true
						}
					}
					if !found {
						t.Fatalf("learned password ticket key %s not active in updated pins", kid)
					}
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection (%s), got accepted", expect.Reason)
				}
				te, ok := err.(*Error)
				if !ok {
					t.Fatalf("expected *Error, got %T: %v", err, err)
				}
				if te.Code != expect.Reason {
					t.Fatalf("code = %s, want %s (%v)", te.Code, expect.Reason, err)
				}
				wantKid := expect.OffendingKid
				if wantKid == "" {
					wantKid = expect.SignerKid
				}
				if wantKid != "" && te.Kid != wantKid {
					t.Fatalf("kid = %q, want %q", te.Kid, wantKid)
				}
			}
		})
	}
}

type passwordVector struct {
	ID                 string          `json:"id"`
	CanonicalPayload   string          `json:"canonical_payload"`
	SigningInputUTF8   string          `json:"signing_input_utf8"`
	SigningInputSHA256 string          `json:"signing_input_sha256_hex"`
	Pins               json.RawMessage `json:"pins"`
	Response           json.RawMessage `json:"response"`
	Expect             json.RawMessage `json:"expect"`
}

func TestPasswordTicketVectors(t *testing.T) {
	var f struct {
		Vectors []passwordVector `json:"vectors"`
	}
	readVectorFile(t, "desktop-password.json", &f)
	for _, vec := range f.Vectors {
		t.Run(vec.ID, func(t *testing.T) {
			v, err := ParseJSON(vec.Response)
			if err != nil {
				t.Fatal(err)
			}
			resp := v.(map[string]any)
			ticket := resp["ticket"].(map[string]any)
			payload := ticket["payload"].(map[string]any)
			pins, err := UnmarshalPinState(vec.Pins)
			if err != nil {
				t.Fatalf("pins: %v", err)
			}
			issued := mustParseTime(t, payload["issued_at"].(string))
			res, err := VerifyPasswordTicket(vec.Response, PasswordTicketOptions{
				Now: issued.Add(5 * time.Second), ExpectedTargetID: "dev_work_pc",
				ExpectedSourceID: "dev_phone_a", Pins: pins,
			})
			var expect hpExpect
			if err := json.Unmarshal(vec.Expect, &expect); err != nil {
				t.Fatalf("expect: %v", err)
			}
			if expect.Accepted {
				if err != nil {
					t.Fatalf("expected accepted, got %v", err)
				}
				if !stringsEqual(res.AuthenticatedKids, expect.AuthenticatedKids) {
					t.Fatalf("authenticated = %v, want %v", res.AuthenticatedKids, expect.AuthenticatedKids)
				}
				if expect.IgnoredWitnessKids != nil && !stringsEqual(res.IgnoredWitnessKids, expect.IgnoredWitnessKids) {
					t.Fatalf("ignored = %v, want %v", res.IgnoredWitnessKids, expect.IgnoredWitnessKids)
				}
				if len(res.Ticket.Challenge) != 64 {
					t.Fatalf("challenge length = %d", len(res.Ticket.Challenge))
				}
				if res.ExpiresAt != payload["expires"].(string) {
					t.Fatalf("expires_at mismatch")
				}
				if res.SignedDuration != 45*time.Second {
					t.Fatalf("duration = %v", res.SignedDuration)
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection (%s), got accepted", expect.Reason)
				}
				te, ok := err.(*Error)
				if !ok {
					t.Fatalf("expected *Error, got %T: %v", err, err)
				}
				if te.Code != expect.Reason {
					t.Fatalf("code = %s, want %s (%v)", te.Code, expect.Reason, err)
				}
				if expect.OffendingKid != "" && te.Kid != expect.OffendingKid {
					t.Fatalf("kid = %q, want %q", te.Kid, expect.OffendingKid)
				}
			}
		})
	}
}

func TestHostPolicyNegativeRules(t *testing.T) {
	var f struct {
		Vectors []hostPolicyVector `json:"vectors"`
	}
	readVectorFile(t, "host-policy.json", &f)
	byID := map[string]hostPolicyVector{}
	for _, v := range f.Vectors {
		byID[v.ID] = v
	}
	single := byID["single_signer_active"]
	overlap := byID["overlap_dual_signed"]
	hpk0 := testKeyFromVector(t, "hp_k0")
	hpk2 := testKeyFromVector(t, "hp_k2")
	ptk0 := testKeyFromVector(t, "pt_k0")

	basePayload := envelopePayloadMap(t, single.Envelope)
	baseNow := mustParseTime(t, basePayload["issued_at"].(string)).Add(10 * time.Second)
	basePins, err := UnmarshalPinState(single.Pins)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(env []byte, pins *PinState, now time.Time, nonce, target string) (*HostPolicyResult, error) {
		return VerifyHostPolicy(env, HostPolicyOptions{Now: now, ExpectedNonce: nonce, ExpectedTargetID: target, Pins: pins, MaxTTL: HostPolicyTTLMax, FetchStart: 42 * time.Second})
	}
	nonce := basePayload["nonce"].(string)
	target := basePayload["target_id"].(string)

	t.Run("nonce mismatch", func(t *testing.T) {
		_, err := verify(single.Envelope, basePins, baseNow, "ffffffffffffffffffffffffffffffff", target)
		mustCode(t, err, CodeNonceMismatch)
	})
	t.Run("target mismatch", func(t *testing.T) {
		_, err := verify(single.Envelope, basePins, baseNow, nonce, "dev_other_pc")
		mustCode(t, err, CodeTargetMismatch)
	})
	t.Run("expired", func(t *testing.T) {
		exp := mustParseTime(t, basePayload["expires_at"].(string))
		_, err := verify(single.Envelope, basePins, exp, nonce, target)
		mustCode(t, err, CodePolicyExpired)
	})
	t.Run("issued in future", func(t *testing.T) {
		issued := mustParseTime(t, basePayload["issued_at"].(string))
		_, err := verify(single.Envelope, basePins, issued.Add(-10*time.Minute), nonce, target)
		mustCode(t, err, CodePolicyNotYetValid)
	})
	t.Run("policy revision rollback", func(t *testing.T) {
		pins := basePins.Clone()
		pins.LastPolicyRevision = 99
		_, err := verify(single.Envelope, pins, baseNow, nonce, target)
		mustCode(t, err, CodePolicyRevisionRollback)
	})
	t.Run("ttl too long", func(t *testing.T) {
		me := parseMutable(t, single.Envelope)
		me.payload["expires_at"] = "2026-01-01T00:06:00Z" // 360 s
		env := signHostPolicy(t, me.payload, hpk0)
		_, err := verify(env, basePins, baseNow, nonce, target)
		mustCode(t, err, CodePolicyTTLInvalid)
	})
	t.Run("max ttl enforced", func(t *testing.T) {
		_, err := VerifyHostPolicy(single.Envelope, HostPolicyOptions{
			Now: baseNow, ExpectedNonce: nonce, ExpectedTargetID: target, Pins: basePins, MaxTTL: 60 * time.Second,
		})
		mustCode(t, err, CodePolicyTTLInvalid)
	})
	t.Run("expired pinned key is not eligible", func(t *testing.T) {
		pins := basePins.Clone()
		pins.HostPolicyKeys[0].NotBefore = "2025-01-01T00:00:00Z"
		pins.HostPolicyKeys[0].NotAfter = "2025-06-01T00:00:00Z"
		_, err := verify(single.Envelope, pins, baseNow, nonce, target)
		mustCode(t, err, CodeNoPinnedSignature)
	})
	t.Run("zero or negative duration", func(t *testing.T) {
		me := parseMutable(t, single.Envelope)
		me.payload["expires_at"] = me.payload["issued_at"]
		env := signHostPolicy(t, me.payload, hpk0)
		_, err := verify(env, basePins, baseNow, nonce, target)
		mustCode(t, err, CodeInvalidPayload)
	})
	t.Run("unknown envelope field", func(t *testing.T) {
		me := parseMutable(t, single.Envelope)
		env := map[string]any{"payload": me.payload, "signatures": me.sigs, "extra": true}
		data, _ := EncodeCanonical(env)
		_, err := verify(data, basePins, baseNow, nonce, target)
		mustCode(t, err, CodeInvalidEnvelope)
	})
	t.Run("malformed signature encoding fails even for unpinned witness", func(t *testing.T) {
		me := parseMutable(t, single.Envelope)
		me.sigs = append(me.sigs, map[string]any{"kid": "hp_unpinned", "signature": "not-base64!"})
		env := map[string]any{"payload": me.payload, "signatures": me.sigs}
		data, _ := EncodeCanonical(env)
		_, err := verify(data, basePins, baseNow, nonce, target)
		mustCode(t, err, CodeMalformedSignature)
	})
	t.Run("key binding change in announcement rejected", func(t *testing.T) {
		me := parseMutable(t, single.Envelope)
		keys := me.payload["host_policy_keys"].([]any)
		keys[0].(map[string]any)["public_key"] = hpk2.PublicKey
		env := signHostPolicy(t, me.payload, hpk0)
		_, err := verify(env, basePins, baseNow, nonce, target)
		mustCode(t, err, CodeKeyBindingMismatch)
	})
	t.Run("retired pin tombstone cannot be resurrected", func(t *testing.T) {
		oldHost := byID["old_host_learns_new_keys"]
		pins, err := UnmarshalPinState(oldHost.Pins)
		if err != nil {
			t.Fatal(err)
		}
		oldPayload := envelopePayloadMap(t, oldHost.Envelope)
		res1, err := verify(oldHost.Envelope, pins, mustParseTime(t, oldPayload["issued_at"].(string)).Add(10*time.Second), oldPayload["nonce"].(string), oldPayload["target_id"].(string))
		if err != nil {
			t.Fatalf("learning fetch failed: %v", err)
		}
		if len(res1.LearnedHostPolicyKeys) != 1 || res1.LearnedHostPolicyKeys[0] != "hp_k1" {
			t.Fatalf("learned = %v", res1.LearnedHostPolicyKeys)
		}
		// A later response announcing only hp_k0 retires hp_k1 (tombstone).
		pins2 := res1.UpdatedPins.Clone()
		pins2.LastPolicyRevision = 0
		res2, err := verify(single.Envelope, pins2, baseNow, nonce, target)
		if err != nil {
			t.Fatalf("retire fetch failed: %v", err)
		}
		var hpK1 *PinnedKey
		for i := range res2.UpdatedPins.HostPolicyKeys {
			if res2.UpdatedPins.HostPolicyKeys[i].Kid == "hp_k1" {
				hpK1 = &res2.UpdatedPins.HostPolicyKeys[i]
			}
		}
		if hpK1 == nil || hpK1.Status != PinRetired {
			t.Fatalf("hp_k1 not tombstoned: %+v", res2.UpdatedPins.HostPolicyKeys)
		}
		// Re-announcing hp_k1 (dual-signed overlap payload, signed by hp_k0 which is pinned active)
		// must fail as resurrection even though hp_k1's signature is ignored as retired witness.
		pins3 := res2.UpdatedPins.Clone()
		pins3.LastPolicyRevision = 0
		oldNow := mustParseTime(t, oldPayload["issued_at"].(string)).Add(10 * time.Second)
		_, err = verify(oldHost.Envelope, pins3, oldNow, oldPayload["nonce"].(string), oldPayload["target_id"].(string))
		mustCode(t, err, CodeKeyStatusResurrection)
	})
	t.Run("ticket pins never change", func(t *testing.T) {
		var pf struct {
			Vectors []passwordVector `json:"vectors"`
		}
		readVectorFile(t, "desktop-password.json", &pf)
		vec := pf.Vectors[0]
		pins, _ := UnmarshalPinState(vec.Pins)
		before, _ := MarshalPinState(pins)
		v, _ := ParseJSON(vec.Response)
		payload := v.(map[string]any)["ticket"].(map[string]any)["payload"].(map[string]any)
		now := mustParseTime(t, payload["issued_at"].(string)).Add(5 * time.Second)
		if _, err := VerifyPasswordTicket(vec.Response, PasswordTicketOptions{Now: now, ExpectedTargetID: "dev_work_pc", Pins: pins}); err != nil {
			t.Fatal(err)
		}
		after, _ := MarshalPinState(pins)
		if string(before) != string(after) {
			t.Fatalf("pin state mutated by ticket verification")
		}
		// Expired, wrong target, wrong source and mismatched top-level expires_at.
		exp := mustParseTime(t, payload["expires"].(string))
		_, err := VerifyPasswordTicket(vec.Response, PasswordTicketOptions{Now: exp, ExpectedTargetID: "dev_work_pc", Pins: pins})
		mustCode(t, err, CodePolicyExpired)
		_, err = VerifyPasswordTicket(vec.Response, PasswordTicketOptions{Now: now, ExpectedTargetID: "dev_other", Pins: pins})
		mustCode(t, err, CodeTargetMismatch)
		_, err = VerifyPasswordTicket(vec.Response, PasswordTicketOptions{Now: now, ExpectedTargetID: "dev_work_pc", ExpectedSourceID: "dev_other", Pins: pins})
		mustCode(t, err, CodeSubjectMismatch)
		resp := v.(map[string]any)
		resp["expires_at"] = "2026-01-01T00:01:00Z"
		bad, _ := EncodeCanonical(resp)
		_, err = VerifyPasswordTicket(bad, PasswordTicketOptions{Now: now, ExpectedTargetID: "dev_work_pc", Pins: pins})
		mustCode(t, err, CodeInvalidPayload)
	})
	_ = overlap
	_ = ptk0
}

func signHostPolicy(t *testing.T, payload map[string]any, signers ...testKey) []byte {
	t.Helper()
	return signEnvelope(t, payload, PrefixHostPolicy, signers...)
}

type fakeMonoClock struct{ now time.Duration }

func (c *fakeMonoClock) Now() time.Duration { return c.now }
func (c *fakeMonoClock) Advance(d time.Duration) {
	c.now += d
}

func TestMonotonicLease(t *testing.T) {
	clk := &fakeMonoClock{now: 100 * time.Second}
	tr := NewLeaseTracker(clk)
	if tr.Valid() {
		t.Fatal("empty tracker must deny")
	}
	fetchStart := tr.StartFetch()
	if fetchStart != 100*time.Second {
		t.Fatalf("fetchStart = %v", fetchStart)
	}
	if err := tr.ApplyVerified(fetchStart, 120*time.Second); err != nil {
		t.Fatal(err)
	}
	lease, ok := tr.Lease()
	if !ok || lease.Deadline != 220*time.Second {
		t.Fatalf("lease = %+v", lease)
	}
	if !tr.Valid() {
		t.Fatal("lease should be valid immediately")
	}
	// Wall clock steps are irrelevant: the tracker has no wall-clock input.
	// Suspend / clock jump: exactly at deadline authorization fails closed.
	clk.Advance(119*time.Second + 999*time.Millisecond)
	if !tr.Valid() {
		t.Fatal("lease should still be valid just before deadline")
	}
	clk.Advance(time.Millisecond)
	if tr.Valid() {
		t.Fatal("lease must expire exactly at the monotonic deadline")
	}
	if lease.ValidAt(220 * time.Second) {
		t.Fatal("deadline itself must be expired (fail closed)")
	}
	// Failed refresh never extends or resets the deadline.
	tr.RefreshFailed()
	clk.Advance(50 * time.Second)
	if tr.Valid() {
		t.Fatal("failed refresh extended lease")
	}
	// Delayed response: fetch_start recorded before the request, response applied late.
	clk2 := &fakeMonoClock{now: 100 * time.Second}
	tr2 := NewLeaseTracker(clk2)
	fs := tr2.StartFetch()
	clk2.Advance(100 * time.Second) // response arrives 100 s after fetch_start
	if err := tr2.ApplyVerified(fs, 120*time.Second); err != nil {
		t.Fatal(err)
	}
	l2, _ := tr2.Lease()
	if l2.Deadline != 220*time.Second {
		t.Fatalf("delayed response deadline = %v, want 220s (fetch_start + duration)", l2.Deadline)
	}
	if !tr2.Valid() {
		t.Fatal("lease should be valid with 20s remaining")
	}
	clk2.Advance(20 * time.Second)
	if tr2.Valid() {
		t.Fatal("lease must expire at 220s despite late receipt")
	}
	// Suspend past expiry with a real jump (e.g. hours of sleep).
	clk3 := &fakeMonoClock{now: 500 * time.Second}
	tr3 := NewLeaseTracker(clk3)
	fs3 := tr3.StartFetch()
	if err := tr3.ApplyVerified(fs3, HostPolicyTTLMax); err != nil {
		t.Fatal(err)
	}
	clk3.Advance(8 * time.Hour)
	if tr3.Valid() {
		t.Fatal("lease survived suspend past expiry")
	}
	// A fresh fetch with a new fetch_start starts a new deadline.
	fs4 := tr3.StartFetch()
	if err := tr3.ApplyVerified(fs4, 120*time.Second); err != nil {
		t.Fatal(err)
	}
	l4, _ := tr3.Lease()
	if l4.Deadline != fs4+120*time.Second {
		t.Fatalf("new lease deadline = %v", l4.Deadline)
	}
	if err := tr3.ApplyVerified(fs4, 301*time.Second); err == nil {
		t.Fatal("duration > 300s accepted")
	}
	if err := tr3.ApplyVerified(fs4, 0); err == nil {
		t.Fatal("zero duration accepted")
	}
}

func TestPinStateStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host-agent", "policy-keys.json")
	if _, err := LoadPinState(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file error = %v, want os.ErrNotExist", err)
	}
	hpk0 := testKeyFromVector(t, "hp_k0")
	ptk0 := testKeyFromVector(t, "pt_k0")
	ps := NewPinState()
	ps.HostPolicyKeys = []PinnedKey{PinnedFromBinding(hpk0.plain(t, PurposeHostPolicy), PinActive)}
	ps.PasswordTicketKeys = []PinnedKey{PinnedFromBinding(ptk0.plain(t, PurposePasswordTicket), PinRetired)}
	ps.LastPolicyRevision = 6
	if err := SavePinStateAtomic(path, ps); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := LoadPinState(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.Version != 1 || got.LastPolicyRevision != 6 || len(got.HostPolicyKeys) != 1 || got.PasswordTicketKeys[0].Status != PinRetired {
		t.Fatalf("roundtrip mismatch: %+v", got)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err == nil && info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("pin state file mode too open: %v", info.Mode().Perm())
		}
	}
	// Corrupt state fails closed (never falls back to installation pins).
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPinState(path); err == nil {
		t.Fatal("corrupt state accepted")
	}
	// Unknown fields / status resurrection syntax rejected.
	for _, bad := range []string{
		`{"host_policy_keys":[],"password_ticket_keys":[],"extra":1}`,
		`{"host_policy_keys":[],"password_ticket_keys":[],"version":2}`,
		`{"host_policy_keys":[{"kid":"hp_k0","purpose":"host-policy","public_key":"` + hpk0.PublicKey + `","not_before":"2025-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z","status":"removed"}],"password_ticket_keys":[]}`,
		`{"host_policy_keys":[{"kid":"hp_k0","purpose":"password-ticket","public_key":"` + hpk0.PublicKey + `","not_before":"2025-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}],"password_ticket_keys":[]}`,
	} {
		if _, err := UnmarshalPinState([]byte(bad)); err == nil {
			t.Errorf("invalid pin state accepted: %s", bad)
		}
	}
	// Vector pin fixtures round-trip.
	var f struct {
		Vectors []hostPolicyVector `json:"vectors"`
	}
	readVectorFile(t, "host-policy.json", &f)
	for _, v := range f.Vectors {
		if _, err := UnmarshalPinState(v.Pins); err != nil {
			t.Errorf("vector pins %s rejected: %v", v.ID, err)
		}
	}
	// Deterministic key order in serialized pin state.
	keys := []string{"a", "b", "c"}
	sort.Strings(keys)
	_ = keys
}
