// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"strings"
	"testing"
)

func revokedEntry(targetID, revokedAt string) map[string]any {
	return map[string]any{"target_id": targetID, "revoked_at": revokedAt}
}

func mutatedInitialInventory(t *testing.T, initial inventoryVector, k0 testKey, mutate func(map[string]any)) []byte {
	t.Helper()
	me := parseMutable(t, initial.Envelope)
	me.payload["sequence"] = int64(43)
	me.payload["revision"] = int64(129)
	me.payload["issued_at"] = "2026-01-01T00:30:00Z"
	me.payload["expires"] = "2026-01-01T00:45:00Z"
	mutate(me.payload)
	return me.signed(t, k0)
}

func TestInventoryRevokedTargetObjectsKeepActiveTargetsAndRawPayload(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	initialPayload := envelopePayloadMap(t, initial.Envelope)
	subject := initialPayload["subject_device_id"].(string)
	state, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	k0 := testKeyFromVector(t, "ta_k0")

	me := parseMutable(t, initial.Envelope)
	me.payload["sequence"] = int64(43)
	me.payload["revision"] = int64(129)
	me.payload["issued_at"] = "2026-01-01T00:30:00Z"
	me.payload["expires"] = "2026-01-01T00:45:00Z"
	wantRevoked := []string{"dev_old_target", "dev_other_revoked"}
	me.payload["revoked_targets"] = []any{
		revokedEntry("dev_old_target", "2026-01-01T00:29:00Z"),
		revokedEntry("dev_other_revoked", "2026-01-01T00:29:30Z"),
	}
	wantCanonical, cerr := EncodeCanonical(me.payload)
	if cerr != nil {
		t.Fatal(cerr)
	}
	wantDigest, _, derr := contentDigest(me.payload)
	if derr != nil {
		t.Fatal(derr)
	}
	if wantDigest == initial.ContentDigest {
		t.Fatal("revocation content digest did not change")
	}

	env := me.signed(t, k0)
	now := mustParseTime(t, "2026-01-01T00:30:01Z")
	res, err := VerifyInventory(env, state, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("valid revoked_targets rejected: %v", err)
	}
	if len(res.Targets) != 1 || res.Targets[0].TargetID != "dev_work_pc" {
		t.Fatalf("active targets = %+v, want only dev_work_pc", res.Targets)
	}
	if !stringsEqual(res.RevokedTargets, wantRevoked) {
		t.Fatalf("revoked targets = %v, want %v", res.RevokedTargets, wantRevoked)
	}
	if res.ContentDigest != wantDigest {
		t.Fatalf("content digest = %s, want %s", res.ContentDigest, wantDigest)
	}
	envParsed, err := ParseEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	if string(envParsed.PayloadCanonical) != string(wantCanonical) {
		t.Fatalf("canonical payload mutated:\n got %s\nwant %s", envParsed.PayloadCanonical, wantCanonical)
	}
	if !strings.Contains(string(envParsed.PayloadCanonical),
		`"revoked_targets":[{"revoked_at":"2026-01-01T00:29:00Z","target_id":"dev_old_target"},{"revoked_at":"2026-01-01T00:29:30Z","target_id":"dev_other_revoked"}]`) {
		t.Fatalf("canonical payload lost raw revocation objects: %s", envParsed.PayloadCanonical)
	}
	if res.Sequence != 43 || res.Revision != 129 ||
		res.State.HighestSequence != 43 || res.State.HighestRevision != 129 ||
		res.State.ContentDigest != wantDigest {
		t.Fatalf("unexpected accepted state/counters: %+v", res.State)
	}

	replay, err := VerifyInventory(env, res.State, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("exact replay rejected: %v", err)
	}
	if len(replay.Targets) != 1 || replay.Targets[0].TargetID != "dev_work_pc" ||
		!stringsEqual(replay.RevokedTargets, wantRevoked) {
		t.Fatalf("replay changed inventory view: targets=%+v revoked=%v", replay.Targets, replay.RevokedTargets)
	}

	// Revoking an active target in a later document is accepted, removes it from
	// the actionable target set, and still never returns it in Targets.
	me2 := parseMutable(t, initial.Envelope)
	me2.payload["sequence"] = int64(44)
	me2.payload["revision"] = int64(130)
	me2.payload["issued_at"] = "2026-01-01T00:30:00Z"
	me2.payload["expires"] = "2026-01-01T00:45:00Z"
	me2.payload["targets"] = []any{}
	me2.payload["revoked_targets"] = []any{
		revokedEntry("dev_work_pc", "2026-01-01T00:29:45Z"),
	}
	revokedRes, err := VerifyInventory(me2.signed(t, k0), res.State, InventoryOptions{
		Now: now.Add(1), SubjectDeviceID: subject,
	})
	if err != nil {
		t.Fatalf("revoking active target rejected: %v", err)
	}
	if len(revokedRes.Targets) != 0 {
		t.Fatalf("revoked target still actionable: %+v", revokedRes.Targets)
	}
	if !stringsEqual(revokedRes.RevokedTargets, []string{"dev_work_pc"}) {
		t.Fatalf("revoked targets = %v", revokedRes.RevokedTargets)
	}
}

func TestInventoryRevokedTargetsStrictValidation(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	initialPayload := envelopePayloadMap(t, initial.Envelope)
	subject := initialPayload["subject_device_id"].(string)
	state, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	k0 := testKeyFromVector(t, "ta_k0")
	now := mustParseTime(t, "2026-01-01T00:30:01Z")

	checkRejected := func(t *testing.T, mutate func(map[string]any), wantCode, wantField string) {
		t.Helper()
		env := mutatedInitialInventory(t, initial, k0, mutate)
		_, err := VerifyInventory(env, state, InventoryOptions{Now: now, SubjectDeviceID: subject})
		te := mustCode(t, err, wantCode)
		if te.Field != wantField {
			t.Fatalf("error field = %q, want %q (%v)", te.Field, wantField, err)
		}
	}

	t.Run("malformed revocation containers and legacy strings", func(t *testing.T) {
		cases := []struct {
			name string
			val  any
		}{
			{"top-level string", "dev_old_target"},
			{"top-level object", revokedEntry("dev_old_target", "2026-01-01T00:29:00Z")},
			{"legacy string entry", []any{"dev_old_target"}},
			{"numeric entry", []any{int64(7)}},
			{"null entry", []any{nil}},
			{"array entry", []any{[]any{"dev_old_target"}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				checkRejected(t, func(p map[string]any) { p["revoked_targets"] = tc.val },
					CodeInvalidPayload, "revoked_targets")
			})
		}
	})

	t.Run("missing fields", func(t *testing.T) {
		checkRejected(t, func(p map[string]any) {
			delete(p, "revoked_targets")
		}, CodeMissingField, "revoked_targets")
		checkRejected(t, func(p map[string]any) {
			p["revoked_targets"] = []any{map[string]any{"revoked_at": "2026-01-01T00:29:00Z"}}
		}, CodeMissingField, "target_id")
		checkRejected(t, func(p map[string]any) {
			p["revoked_targets"] = []any{map[string]any{"target_id": "dev_old_target"}}
		}, CodeMissingField, "revoked_at")
	})

	t.Run("unknown field", func(t *testing.T) {
		checkRejected(t, func(p map[string]any) {
			entry := revokedEntry("dev_old_target", "2026-01-01T00:29:00Z")
			entry["extra"] = "x"
			p["revoked_targets"] = []any{entry}
		}, CodeUnknownField, "extra")
	})

	t.Run("invalid target id", func(t *testing.T) {
		badIDs := []any{
			"", "bad id", "-leading", "dev/target", strings.Repeat("a", 65), "dev\x00x",
			int64(7), nil,
		}
		for _, id := range badIDs {
			checkRejected(t, func(p map[string]any) {
				p["revoked_targets"] = []any{map[string]any{
					"target_id": id, "revoked_at": "2026-01-01T00:29:00Z",
				}}
			}, CodeInvalidPayload, "target_id")
		}
	})

	t.Run("invalid revoked_at", func(t *testing.T) {
		badTimes := []any{
			int64(1735689600), nil, "", "not-a-time", "2026-01-01T00:00:00+00:00",
			"2026-01-01T00:00:00.000Z", "2026-02-30T00:00:00Z", "2026-01-01 00:00:00Z",
			"2026-1-01T00:00:00Z",
		}
		for _, ts := range badTimes {
			checkRejected(t, func(p map[string]any) {
				p["revoked_targets"] = []any{map[string]any{
					"target_id": "dev_old_target", "revoked_at": ts,
				}}
			}, CodeInvalidTimestamp, "revoked_at")
		}
	})

	t.Run("duplicate revocation rejected", func(t *testing.T) {
		checkRejected(t, func(p map[string]any) {
			p["revoked_targets"] = []any{
				revokedEntry("dev_old_target", "2026-01-01T00:29:00Z"),
				revokedEntry("dev_old_target", "2026-01-01T00:29:30Z"),
			}
		}, CodeInvalidPayload, "revoked_targets")
	})

	t.Run("revoked target cannot also be active", func(t *testing.T) {
		checkRejected(t, func(p map[string]any) {
			p["revoked_targets"] = []any{
				revokedEntry("dev_work_pc", "2026-01-01T00:29:00Z"),
			}
		}, CodeInvalidPayload, "revoked_targets")
	})
}

func TestInventoryRevokedTargetsProtectSignatureAndDigest(t *testing.T) {
	vs := loadInventoryVectors(t)
	initial := vecByName(t, vs, "initial_issuance")
	initialPayload := envelopePayloadMap(t, initial.Envelope)
	subject := initialPayload["subject_device_id"].(string)
	state, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatal(err)
	}
	k0 := testKeyFromVector(t, "ta_k0")
	now := mustParseTime(t, "2026-01-01T00:30:01Z")

	baselineEnv := mutatedInitialInventory(t, initial, k0, func(p map[string]any) {
		p["revoked_targets"] = []any{
			revokedEntry("dev_old_target", "2026-01-01T00:29:00Z"),
			revokedEntry("dev_other_revoked", "2026-01-01T00:29:30Z"),
		}
	})
	baseline, err := VerifyInventory(baselineEnv, state, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("baseline rejected: %v", err)
	}

	// Changing revoked_at without re-signing must fail signature verification:
	// the signature covers the raw payload object, not an ID-only projection.
	me := parseMutable(t, baselineEnv)
	me.payload["revoked_targets"] = []any{
		revokedEntry("dev_old_target", "2026-01-01T00:29:01Z"),
		revokedEntry("dev_other_revoked", "2026-01-01T00:29:30Z"),
	}
	tamperedCanonical, terr := EncodeCanonical(map[string]any{"payload": me.payload, "signatures": me.sigs})
	if terr != nil {
		t.Fatal(terr)
	}
	_, err = VerifyInventory(tamperedCanonical, state, InventoryOptions{Now: now, SubjectDeviceID: subject})
	mustCode(t, err, CodeSignatureVerification)

	// Re-signing the changed object list is accepted and changes the digest,
	// proving the digest covers raw object values rather than just target IDs.
	changedPayload := CanonicalClone(me.payload).(map[string]any)
	changedDigest, _, derr := contentDigest(changedPayload)
	if derr != nil {
		t.Fatal(derr)
	}
	if changedDigest == baseline.ContentDigest {
		t.Fatal("revoked_at change did not change content digest")
	}
	resigned := me.signed(t, k0)
	accepted, err := VerifyInventory(resigned, state, InventoryOptions{Now: now, SubjectDeviceID: subject})
	if err != nil {
		t.Fatalf("re-signed revocation change rejected: %v", err)
	}
	if accepted.ContentDigest != changedDigest {
		t.Fatalf("content digest = %s, want %s", accepted.ContentDigest, changedDigest)
	}
	if !stringsEqual(accepted.RevokedTargets, []string{"dev_old_target", "dev_other_revoked"}) {
		t.Fatalf("revoked targets = %v", accepted.RevokedTargets)
	}
	if len(accepted.Targets) != 1 || accepted.Targets[0].TargetID != "dev_work_pc" {
		t.Fatalf("active targets = %+v", accepted.Targets)
	}
}
