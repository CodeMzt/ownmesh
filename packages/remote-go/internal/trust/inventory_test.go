// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

type inventoryVector struct {
	ID                    string          `json:"id"`
	Description           string          `json:"description"`
	CanonicalPayload      string          `json:"canonical_payload"`
	SigningInputUTF8      string          `json:"signing_input_utf8"`
	SigningInputSHA256    string          `json:"signing_input_sha256_hex"`
	ContentDigest         string          `json:"content_digest"`
	ContentDigestCanon    string          `json:"content_digest_canonical_utf8"`
	ContentDigestInputHex string          `json:"content_digest_sha256_input_hex"`
	TrustState            json.RawMessage `json:"trust_state"`
	Envelope              json.RawMessage `json:"envelope"`
	Expect                json.RawMessage `json:"expect"`
}

type invExpect struct {
	Accepted           bool     `json:"accepted"`
	AuthenticatedKids  []string `json:"authenticated_kids"`
	IgnoredWitnessKids []string `json:"ignored_witness_kids"`
	KeyTransitions     []struct {
		Kid  string `json:"kid"`
		From string `json:"from"`
		To   string `json:"to"`
	} `json:"key_transitions"`
	LearnedKeys []struct {
		Kid    string `json:"kid"`
		Status string `json:"status"`
		Via    string `json:"via"`
	} `json:"learned_keys"`
	CertificateVerified *struct {
		Kid      string `json:"kid"`
		Revision int64  `json:"revision"`
		TargetID string `json:"target_id"`
	} `json:"certificate_verified"`
	Reason       string `json:"reason"`
	OffendingKid string `json:"offending_kid"`
}

func loadInventoryVectors(t *testing.T) []inventoryVector {
	t.Helper()
	var f struct {
		Vectors []inventoryVector `json:"vectors"`
	}
	readVectorFile(t, "inventory.json", &f)
	if len(f.Vectors) == 0 {
		t.Fatal("no inventory vectors")
	}
	return f.Vectors
}

func vecByName(t *testing.T, vs []inventoryVector, id string) inventoryVector {
	t.Helper()
	for _, v := range vs {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("vector %q not found", id)
	return inventoryVector{}
}

func envelopePayloadMap(t *testing.T, envRaw []byte) map[string]any {
	t.Helper()
	v, err := ParseJSON(envRaw)
	if err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	obj, e := asObject(v, CodeInvalidEnvelope)
	if e != nil {
		t.Fatalf("envelope not object: %v", e)
	}
	payload, e := asObject(obj["payload"], CodeInvalidEnvelope)
	if e != nil {
		t.Fatalf("payload not object: %v", e)
	}
	return payload
}

func TestInventoryVectors(t *testing.T) {
	vs := loadInventoryVectors(t)
	for _, vec := range vs {
		t.Run(vec.ID, func(t *testing.T) {
			payload := envelopePayloadMap(t, vec.Envelope)
			// Exact canonical bytes, signing input and digest.
			canon, err := Canonicalize(vec.Envelope)
			if err != nil {
				t.Fatalf("canonicalize envelope: %v", err)
			}
			_ = canon
			env, err := ParseEnvelope(vec.Envelope)
			if err != nil {
				t.Fatalf("ParseEnvelope: %v", err)
			}
			if string(env.PayloadCanonical) != vec.CanonicalPayload {
				t.Fatalf("canonical payload mismatch:\n got %s\nwant %s", env.PayloadCanonical, vec.CanonicalPayload)
			}
			signIn := string(SigningInput(PrefixInventory, env.PayloadCanonical))
			if signIn != vec.SigningInputUTF8 {
				t.Fatalf("signing input mismatch")
			}
			sum := sha256.Sum256([]byte(signIn))
			if hex.EncodeToString(sum[:]) != vec.SigningInputSHA256 {
				t.Fatalf("signing input sha256 mismatch")
			}
			digest, digestCanon, derr := contentDigest(env.Payload)
			if derr != nil {
				t.Fatalf("contentDigest: %v", derr)
			}
			if digest != vec.ContentDigest {
				t.Fatalf("content digest = %s, want %s", digest, vec.ContentDigest)
			}
			if string(digestCanon) != vec.ContentDigestCanon {
				t.Fatalf("content digest canonical mismatch:\n got %s\nwant %s", digestCanon, vec.ContentDigestCanon)
			}

			state, err := UnmarshalTrustState(vec.TrustState)
			if err != nil {
				t.Fatalf("UnmarshalTrustState: %v", err)
			}
			issued := mustParseTime(t, payload["issued_at"].(string))
			subject := payload["subject_device_id"].(string)
			opts := InventoryOptions{Now: issued.Add(time.Second), SubjectDeviceID: subject}
			res, err := VerifyInventory(vec.Envelope, state, opts)

			var expect invExpect
			if err := json.Unmarshal(vec.Expect, &expect); err != nil {
				t.Fatalf("expect: %v", err)
			}
			if expect.Accepted {
				if err != nil {
					t.Fatalf("expected accepted, got %v", err)
				}
				if !stringsEqual(res.AuthenticatedKids, expect.AuthenticatedKids) {
					t.Fatalf("authenticated kids = %v, want %v", res.AuthenticatedKids, expect.AuthenticatedKids)
				}
				if expect.IgnoredWitnessKids != nil && !stringsEqual(res.IgnoredWitnessKids, expect.IgnoredWitnessKids) {
					t.Fatalf("ignored witness kids = %v, want %v", res.IgnoredWitnessKids, expect.IgnoredWitnessKids)
				}
				if len(res.KeyTransitions) != len(expect.KeyTransitions) {
					t.Fatalf("key transitions = %+v, want %+v", res.KeyTransitions, expect.KeyTransitions)
				}
				for i, kt := range expect.KeyTransitions {
					got := res.KeyTransitions[i]
					if got.Kid != kt.Kid || got.From != kt.From || got.To != kt.To {
						t.Fatalf("key transition %d = %+v, want %+v", i, got, kt)
					}
				}
				if len(expect.LearnedKeys) > 0 {
					if len(res.LearnedKeys) != len(expect.LearnedKeys) {
						t.Fatalf("learned keys = %+v, want %+v", res.LearnedKeys, expect.LearnedKeys)
					}
					for i, lk := range expect.LearnedKeys {
						if res.LearnedKeys[i].Kid != lk.Kid || res.LearnedKeys[i].Status != lk.Status {
							t.Fatalf("learned key %d = %+v, want %+v", i, res.LearnedKeys[i], lk)
						}
					}
				}
				if expect.CertificateVerified != nil {
					found := false
					for _, tg := range res.Targets {
						if tg.TargetID == expect.CertificateVerified.TargetID {
							found = true
							if int64(tg.Certificate.Revision) != expect.CertificateVerified.Revision {
								t.Fatalf("cert revision = %d, want %d", tg.Certificate.Revision, expect.CertificateVerified.Revision)
							}
							if tg.CertificateKid != expect.CertificateVerified.Kid {
								t.Fatalf("cert kid = %s, want %s", tg.CertificateKid, expect.CertificateVerified.Kid)
							}
						}
					}
					if !found {
						t.Fatalf("expected certificate target %s not verified", expect.CertificateVerified.TargetID)
					}
				}
				if res.ContentDigest != vec.ContentDigest {
					t.Fatalf("result digest mismatch")
				}
				// Resulting state must match the authority key statuses in the payload.
				for _, raw := range payload["authority_keys"].([]any) {
					km := raw.(map[string]any)
					kb, ok := res.State.Key(km["kid"].(string))
					if !ok {
						t.Fatalf("authority key %s missing from updated state", km["kid"])
					}
					if kb.Status != km["status"].(string) {
						t.Fatalf("updated status for %s = %s, want %s", kb.Kid, kb.Status, km["status"])
					}
				}
				// Updated state round-trips through JSON.
				b, jerr := json.Marshal(res.State)
				if jerr != nil {
					t.Fatalf("marshal state: %v", jerr)
				}
				if _, uerr := UnmarshalTrustState(b); uerr != nil {
					t.Fatalf("round-trip state: %v", uerr)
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
					t.Fatalf("error code = %s, want %s (%v)", te.Code, expect.Reason, err)
				}
				if expect.OffendingKid != "" && te.Kid != expect.OffendingKid {
					t.Fatalf("offending kid = %q, want %q", te.Kid, expect.OffendingKid)
				}
			}
		})
	}
}

// mutableEnvelope is a helper for synthesizing mutated inventory documents.
type mutableEnvelope struct {
	payload map[string]any
	sigs    []any
}

func parseMutable(t *testing.T, envRaw []byte) *mutableEnvelope {
	t.Helper()
	v, err := ParseJSON(envRaw)
	if err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	obj := v.(map[string]any)
	return &mutableEnvelope{
		payload: CanonicalClone(obj["payload"]).(map[string]any),
		sigs:    CanonicalClone(obj["signatures"]).([]any),
	}
}

func (m *mutableEnvelope) signed(t *testing.T, keys ...testKey) []byte {
	t.Helper()
	return signEnvelope(t, m.payload, PrefixInventory, keys...)
}

func (m *mutableEnvelope) authorityKey(t *testing.T, kid string) map[string]any {
	t.Helper()
	for _, raw := range m.payload["authority_keys"].([]any) {
		km := raw.(map[string]any)
		if km["kid"] == kid {
			return km
		}
	}
	t.Fatalf("authority key %s not in payload", kid)
	return nil
}

func (m *mutableEnvelope) target(t *testing.T) map[string]any {
	t.Helper()
	return m.payload["targets"].([]any)[0].(map[string]any)
}

func signCertDoc(t *testing.T, doc map[string]any, k testKey) string {
	t.Helper()
	canon, err := EncodeCanonical(doc)
	if err != nil {
		t.Fatalf("cert canonical: %v", err)
	}
	sig := ed25519.Sign(k.seed(t), SigningInput(PrefixTargetCert, canon))
	return EncodeBase64URL(sig)
}

func TestInventoryStrippedSignatures(t *testing.T) {
	vs := loadInventoryVectors(t)
	overlap := vecByName(t, vs, "overlap_dual_signed")
	payload := envelopePayloadMap(t, overlap.Envelope)
	now := mustParseTime(t, payload["issued_at"].(string)).Add(time.Second)
	subject := payload["subject_device_id"].(string)

	state, err := UnmarshalTrustState(overlap.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	// Strip the redundant retiring signature (k1): k0 (pre-existing active) still authenticates.
	me := parseMutable(t, overlap.Envelope)
	me.sigs = me.sigs[:1]
	res, err := VerifyInventory(me.signed(t, testKeyFromVector(t, "ta_k0")), state, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("stripped redundant signature rejected: %v", err)
	}
	if !stringsEqual(res.AuthenticatedKids, []string{"ta_k0"}) {
		t.Fatalf("authenticated = %v", res.AuthenticatedKids)
	}

	// Using the post-overlap state (k0 retiring, k1 active), a k1-only envelope
	// still verifies (strip k0).
	appended := vecByName(t, vs, "appended_retired_witness_signatures_ignored")
	state2, err := UnmarshalTrustState(appended.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	me2 := parseMutable(t, overlap.Envelope)
	me2.sigs = me2.sigs[1:]
	res, err = VerifyInventory(me2.signed(t, testKeyFromVector(t, "ta_k1")), state2, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("k1-only overlap envelope rejected: %v", err)
	}
	if !stringsEqual(res.AuthenticatedKids, []string{"ta_k1"}) {
		t.Fatalf("authenticated = %v", res.AuthenticatedKids)
	}

	// Removing every pre-existing eligible signature fails closed.
	me3 := parseMutable(t, overlap.Envelope)
	me3.sigs = nil
	_, err = VerifyInventory(me3.signed(t), state, InventoryOptions{Now: now, SubjectDeviceID: subject})
	mustCode(t, err, CodeNoPreExistingSigner)
}

func testKeyFromVector(t *testing.T, kid string) testKey {
	t.Helper()
	k, ok := loadTestKeys(t)[kid]
	if !ok {
		t.Fatalf("test key %s missing", kid)
	}
	return k
}

func TestInventoryNegativeRules(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	initialPayload := envelopePayloadMap(t, initial.Envelope)
	baseNow := mustParseTime(t, initialPayload["issued_at"].(string)).Add(time.Second)
	subject := initialPayload["subject_device_id"].(string)
	initialState, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	k0 := testKeyFromVector(t, "ta_k0")
	k1 := testKeyFromVector(t, "ta_k1")
	k2 := testKeyFromVector(t, "ta_k2")
	k3 := testKeyFromVector(t, "ta_k3")

	first, err := VerifyInventory(initial.Envelope, initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("initial issuance: %v", err)
	}
	if first.State.SubjectDeviceID != subject || first.State.ContentDigest != initial.ContentDigest {
		t.Fatalf("unexpected state after initial issuance: %+v", first.State)
	}

	t.Run("subject mismatch", func(t *testing.T) {
		_, err := VerifyInventory(initial.Envelope, initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: "dev_other"})
		mustCode(t, err, CodeSubjectMismatch)
	})
	t.Run("expired", func(t *testing.T) {
		exp := mustParseTime(t, initialPayload["expires"].(string))
		_, err := VerifyInventory(initial.Envelope, initialState, InventoryOptions{Now: exp, SubjectDeviceID: subject})
		mustCode(t, err, CodeInventoryExpired)
	})
	t.Run("future issued", func(t *testing.T) {
		_, err := VerifyInventory(initial.Envelope, initialState, InventoryOptions{Now: baseNow.Add(-10 * time.Minute), SubjectDeviceID: subject})
		mustCode(t, err, CodeInventoryNotYetValid)
	})

	t.Run("replay identical accepted idempotently", func(t *testing.T) {
		res, err := VerifyInventory(initial.Envelope, first.State, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		if err != nil {
			t.Fatalf("identical replay rejected: %v", err)
		}
		if !reflect.DeepEqual(res.State, first.State) {
			t.Fatalf("replay changed state")
		}
		// Same sequence with different payload is rejected.
		me := parseMutable(t, initial.Envelope)
		me.payload["revoked_targets"] = []any{map[string]any{
			"target_id": "dev_old", "revoked_at": "2026-01-01T00:00:00Z",
		}}
		_, err = VerifyInventory(me.signed(t, k0), first.State, InventoryOptions{Now: baseNow.Add(time.Second), SubjectDeviceID: subject})
		mustCode(t, err, CodeSequenceRollback)
	})

	t.Run("sequence rollback", func(t *testing.T) {
		expiry := vecByName(t, vs, "expiry_only_refresh")
		st, err := UnmarshalTrustState(expiry.TrustState) // highest_sequence 42
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyInventory(initial.Envelope, st, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeSequenceRollback)
	})

	t.Run("revision rollback", func(t *testing.T) {
		expiry := vecByName(t, vs, "expiry_only_refresh")
		st, err := UnmarshalTrustState(expiry.TrustState)
		if err != nil {
			t.Fatal(err)
		}
		st.HighestRevision = 129
		st.HighestSequence = 41
		_, err = VerifyInventory(expiry.Envelope, st, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:15:01Z"), SubjectDeviceID: subject})
		mustCode(t, err, CodeRevisionRollback)
	})

	t.Run("same revision different content digest", func(t *testing.T) {
		st := first.State.Clone()
		me := parseMutable(t, initial.Envelope)
		me.payload["sequence"] = int64(st.HighestSequence + 1)
		me.payload["revision"] = int64(st.HighestRevision)
		me.payload["issued_at"] = "2026-01-01T00:05:00Z"
		me.payload["expires"] = "2026-01-01T00:20:00Z"
		me.payload["revoked_targets"] = []any{map[string]any{
			"target_id": "dev_old", "revoked_at": "2026-01-01T00:00:00Z",
		}}
		_, err := VerifyInventory(me.signed(t, k0), st, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:05:01Z"), SubjectDeviceID: subject})
		mustCode(t, err, CodeContentDigestMismatch)
	})

	t.Run("validation window exceeded", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		me.payload["issued_at"] = "2026-01-01T00:00:00Z"
		me.payload["expires"] = "2026-01-01T00:25:00Z"
		_, err := VerifyInventory(me.signed(t, k0), initialState, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:00:10Z"), SubjectDeviceID: subject})
		mustCode(t, err, CodeInventoryWindowExceeded)
	})

	t.Run("key binding change rejected", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		k := me.authorityKey(t, "ta_k0")
		k["public_key"] = k2.PublicKey // same kid, different key material, still signed by real k0
		_, err := VerifyInventory(me.signed(t, k0), initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeKeyBindingMismatch)
	})

	t.Run("verify_only to active resurrection rejected", func(t *testing.T) {
		after := vecByName(t, vs, "k0_only_after_verify_only_rejected")
		st, err := UnmarshalTrustState(after.TrustState)
		if err != nil {
			t.Fatal(err)
		}
		me := parseMutable(t, after.Envelope)
		me.authorityKey(t, "ta_k0")["status"] = StatusActive
		_, err = VerifyInventory(me.signed(t, k1), st, InventoryOptions{Now: mustParseTime(t, "2026-01-01T01:15:01Z"), SubjectDeviceID: subject})
		te := mustCode(t, err, CodeKeyStatusResurrection)
		if te.Kid != "ta_k0" {
			t.Fatalf("offending kid = %q", te.Kid)
		}
	})

	t.Run("next to retiring forbidden", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		me.payload["sequence"] = int64(43)
		me.payload["revision"] = int64(129)
		me.payload["issued_at"] = "2026-01-01T00:05:00Z"
		me.payload["expires"] = "2026-01-01T00:20:00Z"
		me.authorityKey(t, "ta_k1")["status"] = StatusRetiring
		_, err := VerifyInventory(me.signed(t, k0), first.State, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:05:01Z"), SubjectDeviceID: subject})
		te := mustCode(t, err, CodeForbiddenKeyTransition)
		if te.Kid != "ta_k1" {
			t.Fatalf("offending kid = %q", te.Kid)
		}
	})

	t.Run("unknown kid signature rejected", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		me.sigs = append(me.sigs, map[string]any{"kid": "ta_zz", "signature": EncodeBase64URL(make([]byte, 64))})
		env := map[string]any{"payload": me.payload, "signatures": me.sigs}
		data, _ := EncodeCanonical(env)
		_, err := VerifyInventory(data, initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		te := mustCode(t, err, CodeUnknownKid)
		if te.Kid != "ta_zz" {
			t.Fatalf("unknown kid = %q", te.Kid)
		}
	})

	t.Run("duplicate signature kid rejected", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		me.sigs = append(me.sigs, me.sigs[0])
		env := map[string]any{"payload": me.payload, "signatures": me.sigs}
		data, _ := EncodeCanonical(env)
		_, err := VerifyInventory(data, initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeDuplicateKid)
	})

	t.Run("pre-existing eligible signer with bad signature fails closed", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		bad := CanonicalClone(me.sigs[0]).(map[string]any)
		sigBytes := make([]byte, 64)
		bad["signature"] = EncodeBase64URL(sigBytes)
		me.sigs = []any{bad}
		env := map[string]any{"payload": me.payload, "signatures": me.sigs}
		data, _ := EncodeCanonical(env)
		_, err := VerifyInventory(data, initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeSignatureVerification)
	})

	t.Run("unknown payload field rejected", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		me.payload["extra"] = true
		_, err := VerifyInventory(me.signed(t, k0), initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeUnknownField)
	})

	t.Run("verify_only key verifies only unexpired certificates", func(t *testing.T) {
		// Trust state: k0 verify_only, k1 active, k2 active; envelope signed by k1.
		st := &TrustState{Keys: []KeyBinding{
			k0.authority(t, StatusVerifyOnly), k1.authority(t, StatusActive), k2.authority(t, StatusActive),
		}}
		me := parseMutable(t, initial.Envelope)
		me.authorityKey(t, "ta_k0")["status"] = StatusVerifyOnly
		me.authorityKey(t, "ta_k1")["status"] = StatusActive
		cert := me.target(t)["certificate"].(map[string]any)
		cert["kid"] = k0.Kid
		// Shorten the certificate validity so it expires while the inventory
		// document itself is still within its 15-minute validity.
		cert["document"].(map[string]any)["not_after"] = "2026-01-01T00:05:00Z"
		cert["signature"] = signCertDoc(t, cert["document"].(map[string]any), k0)
		_, err := VerifyInventory(me.signed(t, k1), st, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		if err != nil {
			t.Fatalf("verify_only cert (unexpired) rejected: %v", err)
		}
		// After certificate expiry it is rejected.
		_, err = VerifyInventory(me.signed(t, k1), st, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:10:00Z"), SubjectDeviceID: subject})
		mustCode(t, err, CodeCertificateExpired)
	})

	t.Run("next and retired keys cannot verify certificates", func(t *testing.T) {
		for _, status := range []string{StatusNext, StatusRetired} {
			st := &TrustState{Keys: []KeyBinding{k0.authority(t, StatusActive), k2.authority(t, status)}}
			me := parseMutable(t, initial.Envelope)
			cert := me.target(t)["certificate"].(map[string]any)
			cert["kid"] = k2.Kid
			cert["signature"] = signCertDoc(t, cert["document"].(map[string]any), k2)
			_, err := VerifyInventory(me.signed(t, k0), st, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
			te := mustCode(t, err, CodeCertificateSignerInvalid)
			if te.Kid != k2.Kid {
				t.Fatalf("kid = %q", te.Kid)
			}
		}
	})

	t.Run("certificate signed by k3 with wrong key rejected", func(t *testing.T) {
		st := &TrustState{Keys: []KeyBinding{k0.authority(t, StatusActive), k3.authority(t, StatusActive)}}
		me := parseMutable(t, initial.Envelope)
		cert := me.target(t)["certificate"].(map[string]any)
		cert["kid"] = k3.Kid
		cert["signature"] = EncodeBase64URL(ed25519.Sign(k0.seed(t), []byte("wrong")))
		_, err := VerifyInventory(me.signed(t, k0), st, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeInvalidCertificate)
	})

	t.Run("certificate fields must match target", func(t *testing.T) {
		me := parseMutable(t, initial.Envelope)
		tg := me.target(t)
		tg["transport"] = TransportLinuxSSH
		_, err := VerifyInventory(me.signed(t, k0), initialState, InventoryOptions{Now: baseNow, SubjectDeviceID: subject})
		mustCode(t, err, CodeInvalidCertificate)
	})
}

func TestInventoryCertificateRevisionOrdering(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	overlap := vecByName(t, vs, "overlap_dual_signed")
	k0 := testKeyFromVector(t, "ta_k0")
	k1 := testKeyFromVector(t, "ta_k1")
	subject := "dev_phone_a"
	st, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := VerifyInventory(initial.Envelope, st, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:00:01Z"), SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("r7: %v", err)
	}
	r2, err := VerifyInventory(overlap.Envelope, r1.State, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:30:01Z"), SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("r8: %v", err)
	}
	if r2.State.TargetCerts["dev_work_pc"].Revision != 8 {
		t.Fatalf("target rev = %d", r2.State.TargetCerts["dev_work_pc"].Revision)
	}

	// Reissued r9 certificate, but payload reuses the old r7 certificate → rollback.
	me := parseMutable(t, overlap.Envelope)
	me.payload["sequence"] = int64(45)
	me.payload["revision"] = int64(130)
	me.payload["issued_at"] = "2026-01-01T01:00:00Z"
	me.payload["expires"] = "2026-01-01T01:15:00Z"
	initP := envelopePayloadMap(t, initial.Envelope)
	tg := me.target(t)
	oldCert := CanonicalClone(initP["targets"].([]any)[0].(map[string]any)["certificate"]).(map[string]any)
	tg["certificate"] = oldCert
	_, err = VerifyInventory(me.signed(t, k0, k1), r2.State, InventoryOptions{Now: mustParseTime(t, "2026-01-01T01:00:01Z"), SubjectDeviceID: subject})
	mustCode(t, err, CodeCertificateRollback)

	// Same revision 8 with a different certificate document → rollback.
	me2 := parseMutable(t, overlap.Envelope)
	me2.payload["sequence"] = int64(45)
	me2.payload["revision"] = int64(130)
	me2.payload["issued_at"] = "2026-01-01T01:00:00Z"
	me2.payload["expires"] = "2026-01-01T01:15:00Z"
	tg2 := me2.target(t)
	certObj := tg2["certificate"].(map[string]any)
	doc := certObj["document"].(map[string]any)
	doc["certificate_id"] = "ffffffffffffffffffffffffffffffff"
	certObj["signature"] = signCertDoc(t, doc, k1)
	_, err = VerifyInventory(me2.signed(t, k0, k1), r2.State, InventoryOptions{Now: mustParseTime(t, "2026-01-01T01:00:01Z"), SubjectDeviceID: subject})
	mustCode(t, err, CodeCertificateRollback)

	// Identical-document replay at revision 8 (same document digest) is accepted.
	if _, err := VerifyInventory(overlap.Envelope, r2.State, InventoryOptions{Now: mustParseTime(t, "2026-01-01T00:30:02Z"), SubjectDeviceID: subject}); err != nil {
		t.Fatalf("identical r8 replay rejected: %v", err)
	}
}
