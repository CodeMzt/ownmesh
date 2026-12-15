// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func trustStateMap(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	initial := vecByName(t, loadInventoryVectors(t), "initial_issuance")
	raw, err := ParseJSON(initial.TrustState)
	if err != nil {
		t.Fatalf("parse initial trust state: %v", err)
	}
	obj := CanonicalClone(raw).(map[string]any)
	mutate(obj)
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal trust state: %v", err)
	}
	return out
}

func TestUnmarshalTrustStateRejectsMalformedTargetCertsAndSubject(t *testing.T) {
	validSHA := strings.Repeat("a", 64)
	certCase := func(targetID string, rev any, sha any) []byte {
		return trustStateMap(t, func(obj map[string]any) {
			obj["target_certs"] = map[string]any{
				targetID: map[string]any{"revision": rev, "sha256": sha},
			}
		})
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{"empty sha", certCase("dev_work_pc", 1, "")},
		{"short sha", certCase("dev_work_pc", 1, validSHA[:63])},
		{"long sha", certCase("dev_work_pc", 1, validSHA+"0")},
		{"uppercase sha", certCase("dev_work_pc", 1, strings.ToUpper(validSHA))},
		{"non-hex sha", certCase("dev_work_pc", 1, strings.Repeat("g", 64))},
		{"empty target id", certCase("", 1, validSHA)},
		{"invalid target id", certCase("not a device id", 1, validSHA)},
		{"too-long target id", certCase(strings.Repeat("a", 65), 1, validSHA)},
		{"zero revision", certCase("dev_work_pc", 0, validSHA)},
		{"negative revision", certCase("dev_work_pc", -1, validSHA)},
		{
			"empty persisted subject",
			trustStateMap(t, func(obj map[string]any) { obj["subject_device_id"] = "" }),
		},
		{
			"malformed persisted subject",
			trustStateMap(t, func(obj map[string]any) { obj["subject_device_id"] = "not a device id" }),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UnmarshalTrustState(tc.raw); err == nil {
				t.Fatal("malformed persisted trust state was accepted")
			} else {
				mustCode(t, err, CodeInvalidPayload)
			}
		})
	}

	valid := trustStateMap(t, func(obj map[string]any) {
		obj["subject_device_id"] = "dev_phone_a"
		obj["target_certs"] = map[string]any{
			"dev_work_pc": map[string]any{"revision": 1, "sha256": validSHA},
		}
	})
	st, err := UnmarshalTrustState(valid)
	if err != nil {
		t.Fatalf("valid persisted state rejected: %v", err)
	}
	if st.SubjectDeviceID != "dev_phone_a" ||
		st.TargetCerts["dev_work_pc"] != (TargetCertState{Revision: 1, SHA256: validSHA}) {
		t.Fatalf("valid persisted state parsed unexpectedly: %+v", st)
	}
}

func TestInventoryMemoryTargetCertStateFailsClosedOnSameRevision(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	overlap := vecByName(t, vs, "overlap_dual_signed")
	initialPayload := envelopePayloadMap(t, initial.Envelope)
	subject := initialPayload["subject_device_id"].(string)
	base, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	r1, err := VerifyInventory(initial.Envelope, base, InventoryOptions{
		Now:             mustParseTime(t, initialPayload["issued_at"].(string)).Add(time.Second),
		SubjectDeviceID: subject,
	})
	if err != nil {
		t.Fatalf("initial issuance: %v", err)
	}
	incomplete := r1.State.Clone()
	incomplete.HighestSequence = 0
	incomplete.HighestRevision = 0
	incomplete.ContentDigest = ""
	incomplete.LastPayloadSHA256 = ""
	incomplete.TargetCerts["dev_work_pc"] = TargetCertState{Revision: 7, SHA256: ""}
	before := incomplete.Clone()
	now := mustParseTime(t, initialPayload["issued_at"].(string)).Add(time.Second)
	_, err = VerifyInventory(initial.Envelope, incomplete, InventoryOptions{Now: now, SubjectDeviceID: subject})
	mustCode(t, err, CodeCertificateRollback)
	if !reflect.DeepEqual(incomplete, before) {
		t.Fatal("rejected same-revision candidate mutated the input state")
	}
	_, err = VerifyInventory(overlap.Envelope, incomplete, InventoryOptions{
		Now:             mustParseTime(t, "2026-01-01T00:30:01Z"),
		SubjectDeviceID: subject,
	})
	if err != nil {
		t.Fatalf("strictly higher certificate revision rejected: %v", err)
	}
	if !reflect.DeepEqual(incomplete, before) {
		t.Fatal("accepted candidate mutated the input state")
	}

	r2, err := VerifyInventory(overlap.Envelope, r1.State, InventoryOptions{
		Now:             mustParseTime(t, "2026-01-01T00:30:01Z"),
		SubjectDeviceID: subject,
	})
	if err != nil {
		t.Fatalf("revision 8 baseline: %v", err)
	}
	for _, badSHA := range []string{"", "not-a-sha256", strings.Repeat("A", 64)} {
		incomplete8 := r2.State.Clone()
		incomplete8.TargetCerts["dev_work_pc"] = TargetCertState{Revision: 8, SHA256: badSHA}
		before8 := incomplete8.Clone()
		_, err = VerifyInventory(overlap.Envelope, incomplete8, InventoryOptions{
			Now:             mustParseTime(t, "2026-01-01T00:30:01Z"),
			SubjectDeviceID: subject,
		})
		mustCode(t, err, CodeCertificateRollback)
		if !reflect.DeepEqual(incomplete8, before8) {
			t.Fatalf("rejected same-revision candidate mutated state for sha %q", badSHA)
		}
	}
}

func TestInventorySubjectBindingPriorAndExternal(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	payload := envelopePayloadMap(t, initial.Envelope)
	subject := payload["subject_device_id"].(string)
	now := mustParseTime(t, payload["issued_at"].(string)).Add(time.Second)
	base, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	first, err := VerifyInventory(initial.Envelope, base, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("initial issuance: %v", err)
	}

	prior := first.State.Clone()
	prior.SubjectDeviceID = "dev_other"
	before := prior.Clone()
	_, err = VerifyInventory(initial.Envelope, prior, InventoryOptions{Now: now, SubjectDeviceID: subject})
	mustCode(t, err, CodeSubjectMismatch)
	if !reflect.DeepEqual(prior, before) {
		t.Fatal("prior subject mismatch mutated input state")
	}

	k0 := testKeyFromVector(t, "ta_k0")
	me := parseMutable(t, initial.Envelope)
	me.payload["subject_device_id"] = "dev_phone_b"
	other := me.signed(t, k0)
	_, err = VerifyInventory(other, first.State, InventoryOptions{Now: now, SubjectDeviceID: "dev_phone_b"})
	mustCode(t, err, CodeSubjectMismatch)
	_, err = VerifyInventory(initial.Envelope, first.State, InventoryOptions{Now: now, SubjectDeviceID: "dev_phone_b"})
	mustCode(t, err, CodeSubjectMismatch)

	malformed := first.State.Clone()
	malformed.SubjectDeviceID = "not a device id"
	beforeMalformed := malformed.Clone()
	_, err = VerifyInventory(initial.Envelope, malformed, InventoryOptions{Now: now, SubjectDeviceID: subject})
	mustCode(t, err, CodeInvalidPayload)
	if !reflect.DeepEqual(malformed, beforeMalformed) {
		t.Fatal("malformed prior subject mutated input state")
	}

	// Existing in-memory callers may have an unbound state (empty SubjectDeviceID).
	unbound := first.State.Clone()
	unbound.SubjectDeviceID = ""
	res, err := VerifyInventory(initial.Envelope, unbound, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("unbound in-memory state with external binding rejected: %v", err)
	}
	if unbound.SubjectDeviceID != "" || res.State.SubjectDeviceID != subject {
		t.Fatalf("subject binding not initialized safely: input=%q result=%q", unbound.SubjectDeviceID, res.State.SubjectDeviceID)
	}
	unboundLegacy := first.State.Clone()
	unboundLegacy.SubjectDeviceID = ""
	resLegacy, err := VerifyInventory(initial.Envelope, unboundLegacy, InventoryOptions{Now: now})
	if err != nil {
		t.Fatalf("legacy unbound in-memory API rejected: %v", err)
	}
	if resLegacy.State.SubjectDeviceID != subject {
		t.Fatalf("legacy unbound API did not bind subject: %q", resLegacy.State.SubjectDeviceID)
	}
	_, err = VerifyInventory(initial.Envelope, unbound, InventoryOptions{Now: now, SubjectDeviceID: "dev_other"})
	mustCode(t, err, CodeSubjectMismatch)
}
