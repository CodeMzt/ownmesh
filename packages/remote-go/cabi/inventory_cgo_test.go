// SPDX-License-Identifier: GPL-3.0-or-later

//go:build cgo && ownmesh_huks

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type testInventoryVector struct {
	ID         string          `json:"id"`
	TrustState json.RawMessage `json:"trust_state"`
	Envelope   json.RawMessage `json:"envelope"`
	Expect     struct {
		Accepted bool   `json:"accepted"`
		Reason   string `json:"reason"`
	} `json:"expect"`
}

type testInventoryHistory struct {
	SeedVectorID    string `json:"seed_vector_id"`
	SubjectDeviceID string `json:"subject_device_id"`
	TargetID        string `json:"target_id"`
	Steps           []struct {
		ID       string          `json:"id"`
		Envelope json.RawMessage `json:"envelope"`
		Expect   struct {
			Accepted        bool    `json:"accepted"`
			Reason          *string `json:"reason"`
			HighestSequence uint64  `json:"highest_sequence"`
			HighestRevision uint64  `json:"highest_revision"`
			TargetPresent   bool    `json:"target_present"`
		} `json:"expect"`
	} `json:"steps"`
}

type decodedABIResponse struct {
	OK      bool   `json:"ok"`
	Code    string `json:"code"`
	Payload string `json:"payload"`
}

type decodedABIPayload struct {
	State     map[string]any   `json:"state"`
	Targets   []map[string]any `json:"targets"`
	Revision  uint64           `json:"revision"`
	Sequence  uint64           `json:"sequence"`
	ExpiresAt string           `json:"expires_at"`
}

var testHistoryReasonMap = map[string]string{
	"certificate_revision_replay": "certificate_revision_rollback",
	"subject_mismatch":            "subject_mismatch",
}

func readVectorJSON(t *testing.T, name string, dst any) {
	t.Helper()
	path := filepath.Join("..", "..", "..", "contracts", "protocol", "vectors", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		t.Fatalf("unmarshal %s: %v", name, err)
	}
}

func loadVectors(t *testing.T) []testInventoryVector {
	t.Helper()
	var file struct {
		Vectors []testInventoryVector `json:"vectors"`
	}
	readVectorJSON(t, "inventory.json", &file)
	if len(file.Vectors) == 0 {
		t.Fatal("empty inventory vectors")
	}
	return file.Vectors
}

func findVector(t *testing.T, vs []testInventoryVector, id string) testInventoryVector {
	t.Helper()
	for _, v := range vs {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vector %q not found", id)
	return testInventoryVector{}
}

func envelopePayload(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var env struct {
		Payload map[string]any `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	return env.Payload
}

func withSubjectState(t *testing.T, stateRaw []byte, subject string) []byte {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(stateRaw, &obj); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	obj["subject_device_id"] = subject
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("encode state: %v", err)
	}
	return out
}

func parseABIEnvelope(t *testing.T, out string) (decodedABIResponse, map[string]any) {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("invalid ABI JSON %q: %v", out, err)
	}
	var resp decodedABIResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("decode ABI response %q: %v", out, err)
	}
	return resp, raw
}

func decodePayload(t *testing.T, s string) (decodedABIPayload, map[string]any) {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		t.Fatalf("invalid payload JSON %q: %v", s, err)
	}
	var p decodedABIPayload
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		t.Fatalf("decode payload %q: %v", s, err)
	}
	return p, raw
}

func mustTimeMS(t *testing.T, s string) int64 {
	t.Helper()
	tm, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		t.Fatalf("parse timestamp %q: %v", s, err)
	}
	return tm.UTC().UnixMilli()
}

func assertFailureExact(t *testing.T, out, wantCode string, forbidden ...string) {
	t.Helper()
	resp, raw := parseABIEnvelope(t, out)
	if len(raw) != 2 || resp.OK || resp.Code != wantCode {
		t.Fatalf("got %s, want {\"ok\":false,\"code\":%q}", out, wantCode)
	}
	if _, hasPayload := raw["payload"]; hasPayload {
		t.Fatalf("failure leaked payload: %s", out)
	}
	for _, needle := range forbidden {
		if needle != "" && strings.Contains(out, needle) {
			t.Fatalf("failure output leaked untrusted value %q: %s", needle, out)
		}
	}
}

func TestVerifyInventoryJSONVectors(t *testing.T) {
	for _, vec := range loadVectors(t) {
		t.Run(vec.ID, func(t *testing.T) {
			payload := envelopePayload(t, vec.Envelope)
			subject := payload["subject_device_id"].(string)
			state := withSubjectState(t, vec.TrustState, subject)
			nowMS := mustTimeMS(t, payload["issued_at"].(string)) + 1000
			out := verifyInventoryJSON(vec.Envelope, state, nowMS)
			if vec.Expect.Accepted {
				resp, raw := parseABIEnvelope(t, out)
				if len(raw) != 3 || !resp.OK || resp.Code != "ok" || resp.Payload == "" {
					t.Fatalf("unexpected success envelope: %s", out)
				}
				decoded, pRaw := decodePayload(t, resp.Payload)
				wantKeys := map[string]bool{
					"state": true, "targets": true, "revision": true, "sequence": true, "expires_at": true,
				}
				if len(pRaw) != len(wantKeys) {
					t.Fatalf("unexpected payload keys: %v", pRaw)
				}
				for k := range wantKeys {
					if _, ok := pRaw[k]; !ok {
						t.Fatalf("missing payload key %q", k)
					}
				}
				if decoded.ExpiresAt != payload["expires"].(string) {
					t.Fatalf("expires_at = %q, want %q", decoded.ExpiresAt, payload["expires"].(string))
				}
				if decoded.Revision != uint64(payload["revision"].(float64)) ||
					decoded.Sequence != uint64(payload["sequence"].(float64)) {
					t.Fatalf("rev/seq = %d/%d", decoded.Revision, decoded.Sequence)
				}
				if decoded.State["subject_device_id"] != subject {
					t.Fatalf("state subject = %v, want %q", decoded.State["subject_device_id"], subject)
				}
				if len(decoded.Targets) != 1 {
					t.Fatalf("targets len = %d, want 1", len(decoded.Targets))
				}
				tgt := decoded.Targets[0]
				if len(tgt) != 6 || tgt["target_id"] != "dev_work_pc" || tgt["name"] != "work-pc" ||
					tgt["transport"] != "exchange" {
					t.Fatalf("unexpected target shape: %+v", tgt)
				}
				grant, ok := tgt["grant"].(map[string]any)
				if !ok || !reflect.DeepEqual(grant, map[string]any{
					"remote": "control", "files": "read", "clipboard": true,
				}) {
					t.Fatalf("unexpected grant: %#v", tgt["grant"])
				}
			} else {
				assertFailureExact(t, out, vec.Expect.Reason, "work-pc", "100.64.0.10", "SHA256:")
			}
		})
	}
}

func TestVerifyInventoryJSONHistoryAndEmptyTargets(t *testing.T) {
	var history testInventoryHistory
	readVectorJSON(t, "inventory-history.json", &history)
	initial := findVector(t, loadVectors(t), history.SeedVectorID)
	seedIssued := envelopePayload(t, initial.Envelope)["issued_at"].(string)
	seedState := withSubjectState(t, initial.TrustState, history.SubjectDeviceID)

	seedOut := verifyInventoryJSON(initial.Envelope, seedState, mustTimeMS(t, seedIssued))
	seedResp, _ := parseABIEnvelope(t, seedOut)
	if !seedResp.OK {
		t.Fatalf("seed rejected: %s", seedOut)
	}
	seedPayload, _ := decodePayload(t, seedResp.Payload)
	currentState, err := json.Marshal(seedPayload.State)
	if err != nil {
		t.Fatal(err)
	}

	for _, step := range history.Steps {
		issued := envelopePayload(t, step.Envelope)["issued_at"].(string)
		out := verifyInventoryJSON(step.Envelope, currentState, mustTimeMS(t, issued))
		if step.Expect.Accepted {
			resp, _ := parseABIEnvelope(t, out)
			if !resp.OK || resp.Code != "ok" {
				t.Fatalf("step %s rejected: %s", step.ID, out)
			}
			p, _ := decodePayload(t, resp.Payload)
			if p.Sequence != step.Expect.HighestSequence || p.Revision != step.Expect.HighestRevision {
				t.Fatalf("step %s rev/seq = %d/%d", step.ID, p.Revision, p.Sequence)
			}
			if step.Expect.TargetPresent {
				if len(p.Targets) != 1 || p.Targets[0]["target_id"] != history.TargetID {
					t.Fatalf("step %s targets = %+v", step.ID, p.Targets)
				}
			} else {
				if !strings.Contains(resp.Payload, `"targets":[]`) {
					t.Fatalf("step %s expected empty JSON array targets:[], got %s", step.ID, resp.Payload)
				}
			}
			nextState, err := json.Marshal(p.State)
			if err != nil {
				t.Fatal(err)
			}
			currentState = nextState
		} else {
			wantCode := testHistoryReasonMap[*step.Expect.Reason]
			assertFailureExact(t, out, wantCode, "work-pc", "100.64.0.10", "SHA256:")
		}
	}
}

func TestVerifyInventoryJSONBoundariesAndSubjectBinding(t *testing.T) {
	initial := findVector(t, loadVectors(t), "initial_issuance")
	payload := envelopePayload(t, initial.Envelope)
	subject := payload["subject_device_id"].(string)
	state := withSubjectState(t, initial.TrustState, subject)
	issuedMS := mustTimeMS(t, payload["issued_at"].(string))
	expiresMS := mustTimeMS(t, payload["expires"].(string))

	// Exact expiry boundary.
	okResp, _ := parseABIEnvelope(t, verifyInventoryJSON(initial.Envelope, state, expiresMS-1))
	if !okResp.OK {
		t.Fatalf("expected accepted at expires-1ms")
	}
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, state, expiresMS), "inventory_expired", "work-pc")
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, state, issuedMS-300001), "inventory_not_yet_valid", "work-pc")

	// Missing and mismatched subject binding.
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, initial.TrustState, issuedMS+1000), "subject_mismatch", "work-pc")
	wrongSubject := withSubjectState(t, initial.TrustState, "dev_phone_b")
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, wrongSubject, issuedMS+1000), "subject_mismatch", "work-pc")

	// Unknown TS/Python trust state fields must be rejected.
	var badStateObj map[string]any
	if err := json.Unmarshal(state, &badStateObj); err != nil {
		t.Fatal(err)
	}
	badStateObj["target_revisions"] = map[string]any{}
	badState, _ := json.Marshal(badStateObj)
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, badState, issuedMS+1000), "unknown_field")

	// Replay and rollback after accepted state.
	accepted, _ := parseABIEnvelope(t, verifyInventoryJSON(initial.Envelope, state, issuedMS+1000))
	p, _ := decodePayload(t, accepted.Payload)
	nextState, _ := json.Marshal(p.State)
	replayResp, _ := parseABIEnvelope(t, verifyInventoryJSON(initial.Envelope, nextState, issuedMS+1000))
	if !replayResp.OK {
		t.Fatalf("expected identical replay accepted, got %+v", replayResp)
	}
	higherSeq := make(map[string]any, len(p.State))
	for k, v := range p.State {
		higherSeq[k] = v
	}
	higherSeq["highest_sequence"] = float64(43)
	higherSeqRaw, _ := json.Marshal(higherSeq)
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, higherSeqRaw, issuedMS+1000), "sequence_rollback")
	higherRev := make(map[string]any, len(p.State))
	for k, v := range p.State {
		higherRev[k] = v
	}
	higherRev["highest_sequence"] = float64(41)
	higherRev["highest_revision"] = float64(129)
	higherRevRaw, _ := json.Marshal(higherRev)
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, higherRevRaw, issuedMS+1000), "revision_rollback")
	tampered := strings.Replace(string(initial.Envelope), `"work-pc"`, `"hack-pc"`, 1)
	assertFailureExact(t, verifyInventoryJSON([]byte(tampered), nextState, issuedMS+1000), "signature_verification_failed", "hack-pc", "100.64.0.10")

	// Invalid inputs.
	assertFailureExact(t, verifyInventoryJSON(nil, state, issuedMS+1000), "invalid_input")
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, nil, issuedMS+1000), "invalid_input")
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, state, 0), "invalid_input")
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, state, inventoryMaxNowMS+1), "invalid_input")
	assertFailureExact(t, verifyInventoryJSON(make([]byte, inventoryMaxRawBytes+1), state, issuedMS+1000), "invalid_input")
	assertFailureExact(t, verifyInventoryJSON(initial.Envelope, make([]byte, inventoryMaxStateBytes+1), issuedMS+1000), "invalid_input")
}

func TestVerifyInventoryJSONBootstrapSeedRevisionBehavior(t *testing.T) {
	var keysFile struct {
		Keys []struct {
			Kid     string `json:"kid"`
			SeedHex string `json:"seed_hex"`
		} `json:"keys"`
	}
	readVectorJSON(t, "test-keys.json", &keysFile)
	var seedHex string
	for _, k := range keysFile.Keys {
		if k.Kid == "ta_k0" {
			seedHex = k.SeedHex
			break
		}
	}
	seedBytes, err := hex.DecodeString(seedHex)
	if err != nil || len(seedBytes) != ed25519.SeedSize {
		t.Fatalf("missing or invalid ta_k0 seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seedBytes)
	pub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	authKey := map[string]any{
		"kid":        "ta_k0",
		"not_after":  "2027-01-01T00:00:00Z",
		"not_before": "2025-01-01T00:00:00Z",
		"public_key": pub,
		"purpose":    "target-authority",
		"status":     "active",
	}
	bootstrapState, _ := json.Marshal(map[string]any{
		"subject_device_id": "dev_phone_a",
		"content_digest":    nil,
		"highest_revision":  0,
		"highest_sequence":  0,
		"keys":              []any{authKey},
	})
	makeEnv := func(rev int) []byte {
		payload := map[string]any{
			"authority_keys":       []any{authKey},
			"expires":              "2026-01-01T00:15:00Z",
			"host_policy_keys":     []any{},
			"issued_at":            "2026-01-01T00:00:00Z",
			"password_ticket_keys": []any{},
			"revision":             rev,
			"revoked_targets":      []any{},
			"sequence":             1,
			"subject_device_id":    "dev_phone_a",
			"targets":              []any{},
			"v":                    1,
		}
		canon, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, append([]byte("OwnMesh inventory v1\n"), canon...))
		env, _ := json.Marshal(map[string]any{
			"payload": payload,
			"signatures": []any{map[string]any{
				"kid":       "ta_k0",
				"signature": base64.RawURLEncoding.EncodeToString(sig),
			}},
		})
		return env
	}
	nowMS := mustTimeMS(t, "2026-01-01T00:00:01Z")
	// Revision 1 succeeds from bootstrap-seeded state (0, 0, null).
	okOut := verifyInventoryJSON(makeEnv(1), bootstrapState, nowMS)
	okResp, _ := parseABIEnvelope(t, okOut)
	if !okResp.OK {
		t.Fatalf("expected revision 1 accepted from bootstrap seed, got %s", okOut)
	}
	// Revision 0 fails closed in internal/trust when content_digest is null.
	assertFailureExact(t, verifyInventoryJSON(makeEnv(0), bootstrapState, nowMS), "content_digest_mismatch")
}
