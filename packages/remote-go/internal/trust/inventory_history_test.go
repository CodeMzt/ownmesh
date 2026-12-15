// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

const (
	historyProtocol      = "ownmesh-inventory-history-v1"
	historyTrustedSubj   = "dev_phone_a"
	historyTrustedTarget = "dev_work_pc"
)

var historyLocalReasonCode = map[string]string{
	"certificate_revision_replay": CodeCertificateRollback,
	"subject_mismatch":            CodeSubjectMismatch,
}

type inventoryHistoryFile struct {
	Schema          int                    `json:"schema"`
	Protocol        string                 `json:"protocol"`
	SeedVectorID    string                 `json:"seed_vector_id"`
	SubjectDeviceID string                 `json:"subject_device_id"`
	TargetID        string                 `json:"target_id"`
	Steps           []inventoryHistoryStep `json:"steps"`
}

type inventoryHistoryStep struct {
	ID       string                 `json:"id"`
	Envelope json.RawMessage        `json:"envelope"`
	Expect   inventoryHistoryExpect `json:"expect"`
}

type inventoryHistoryExpect struct {
	Accepted            bool    `json:"accepted"`
	Reason              *string `json:"reason"`
	HighestSequence     uint64  `json:"highest_sequence"`
	HighestRevision     uint64  `json:"highest_revision"`
	CertificateRevision uint64  `json:"certificate_revision"`
	DocumentSHA256      string  `json:"document_sha256"`
	TargetPresent       bool    `json:"target_present"`
}

func historyEnvelopeIssuedAt(t *testing.T, envelope []byte) time.Time {
	t.Helper()
	payload := envelopePayloadMap(t, envelope)
	issued, ok := payload["issued_at"].(string)
	if !ok || issued == "" {
		t.Fatalf("inventory history envelope missing payload.issued_at")
	}
	return mustParseTime(t, issued)
}

func historyReasonLocalCode(t *testing.T, reason string) string {
	t.Helper()
	code, ok := historyLocalReasonCode[reason]
	if !ok || code == "" {
		t.Fatalf("unknown shared inventory-history reason %q", reason)
	}
	return code
}

func historyTargetVisible(result *InventoryResult, targetID string) bool {
	if result == nil {
		return false
	}
	for _, target := range result.Targets {
		if target.TargetID == targetID {
			return true
		}
	}
	return false
}

func historyVerifiedTarget(result *InventoryResult, targetID string) *VerifiedTarget {
	if result == nil {
		return nil
	}
	for i := range result.Targets {
		if result.Targets[i].TargetID == targetID {
			return &result.Targets[i]
		}
	}
	return nil
}

func TestInventoryHistorySequence(t *testing.T) {
	var history inventoryHistoryFile
	readVectorFile(t, "inventory-history.json", &history)
	if history.Schema != 1 || history.Protocol != historyProtocol {
		t.Fatalf("unexpected history header: schema=%d protocol=%q", history.Schema, history.Protocol)
	}
	if history.SeedVectorID == "" || history.SubjectDeviceID != historyTrustedSubj || history.TargetID != historyTrustedTarget {
		t.Fatalf("unexpected history binding: seed=%q subject=%q target=%q",
			history.SeedVectorID, history.SubjectDeviceID, history.TargetID)
	}
	if len(history.Steps) == 0 {
		t.Fatal("inventory history has no steps")
	}

	initial := vecByName(t, loadInventoryVectors(t), history.SeedVectorID)
	seedState, err := UnmarshalTrustState(initial.TrustState)
	if err != nil {
		t.Fatalf("seed trust state: %v", err)
	}
	seedPayload := envelopePayloadMap(t, initial.Envelope)
	seedIssued, ok := seedPayload["issued_at"].(string)
	if !ok || seedIssued == "" {
		t.Fatal("seed envelope missing payload.issued_at")
	}
	seed, err := VerifyInventory(initial.Envelope, seedState, InventoryOptions{
		Now:             mustParseTime(t, seedIssued),
		SubjectDeviceID: historyTrustedSubj,
	})
	if err != nil {
		t.Fatalf("seed vector %q rejected: %v", history.SeedVectorID, err)
	}
	if seed.State == nil || seed.ContentDigest != initial.ContentDigest {
		t.Fatalf("seed vector produced unexpected state/digest")
	}
	trustedState := seed.State
	lastAccepted := seed

	for _, step := range history.Steps {
		expect := step.Expect
		if len(expect.DocumentSHA256) != sha256.Size*2 {
			t.Fatalf("step %s: document_sha256 must be 64 hex chars, got %q", step.ID, expect.DocumentSHA256)
		}
		if _, err := hex.DecodeString(expect.DocumentSHA256); err != nil {
			t.Fatalf("step %s: document_sha256 is not hex: %v", step.ID, err)
		}
		if expect.Accepted && expect.Reason != nil {
			t.Fatalf("step %s: accepted step must have reason null, got %q", step.ID, *expect.Reason)
		}
		if !expect.Accepted && (expect.Reason == nil || *expect.Reason == "") {
			t.Fatalf("step %s: rejected step must name a reason", step.ID)
		}

		now := historyEnvelopeIssuedAt(t, step.Envelope)
		before := trustedState.Clone()
		res, err := VerifyInventory(step.Envelope, trustedState, InventoryOptions{
			Now:             now,
			SubjectDeviceID: historyTrustedSubj,
		})
		if !reflect.DeepEqual(trustedState, before) {
			t.Fatalf("step %s: verifier mutated its input trust state", step.ID)
		}

		accepted := err == nil
		if accepted != expect.Accepted {
			t.Fatalf("step %s: accepted=%v, want %v (err=%v)", step.ID, accepted, expect.Accepted, err)
		}
		if accepted {
			if res == nil || res.State == nil {
				t.Fatalf("step %s: accepted without result state", step.ID)
			}
			if res.Sequence != expect.HighestSequence || res.Revision != expect.HighestRevision {
				t.Fatalf("step %s: result seq/rev=%d/%d, want %d/%d",
					step.ID, res.Sequence, res.Revision, expect.HighestSequence, expect.HighestRevision)
			}
			trustedState = res.State
			lastAccepted = res
			if expect.TargetPresent {
				target := historyVerifiedTarget(res, historyTrustedTarget)
				if target == nil || target.Certificate == nil {
					t.Fatalf("step %s: accepted target missing from verified view", step.ID)
				}
				sum := sha256.Sum256(target.Certificate.Canonical)
				if hex.EncodeToString(sum[:]) != expect.DocumentSHA256 {
					t.Fatalf("step %s: certificate document sha256=%x, want %s",
						step.ID, sum, expect.DocumentSHA256)
				}
			}
		} else {
			if res != nil {
				t.Fatalf("step %s: rejected step returned a result", step.ID)
			}
			te, ok := err.(*Error)
			if !ok {
				t.Fatalf("step %s: expected *Error, got %T: %v", step.ID, err, err)
			}
			wantCode := historyReasonLocalCode(t, *expect.Reason)
			if te.Code != wantCode {
				t.Fatalf("step %s: error code=%q, want %q (shared reason %q)",
					step.ID, te.Code, wantCode, *expect.Reason)
			}
		}

		if trustedState.HighestSequence != expect.HighestSequence ||
			trustedState.HighestRevision != expect.HighestRevision {
			t.Fatalf("step %s: trusted state seq/rev=%d/%d, want %d/%d",
				step.ID, trustedState.HighestSequence, trustedState.HighestRevision,
				expect.HighestSequence, expect.HighestRevision)
		}
		if historyTargetVisible(lastAccepted, historyTrustedTarget) != expect.TargetPresent {
			t.Fatalf("step %s: target visible=%v, want %v",
				step.ID, historyTargetVisible(lastAccepted, historyTrustedTarget), expect.TargetPresent)
		}
		certState, ok := trustedState.TargetCerts[historyTrustedTarget]
		if !ok {
			t.Fatalf("step %s: trusted state missing certificate state for %s", step.ID, historyTrustedTarget)
		}
		if certState.Revision != expect.CertificateRevision {
			t.Fatalf("step %s: cert revision=%d, want %d",
				step.ID, certState.Revision, expect.CertificateRevision)
		}
		if certState.SHA256 != expect.DocumentSHA256 {
			t.Fatalf("step %s: cert digest=%s, want %s",
				step.ID, certState.SHA256, expect.DocumentSHA256)
		}
	}

	final := history.Steps[len(history.Steps)-1].Expect
	if trustedState.SubjectDeviceID != historyTrustedSubj {
		t.Fatalf("final trusted subject=%q, want %q", trustedState.SubjectDeviceID, historyTrustedSubj)
	}
	if trustedState.HighestSequence != final.HighestSequence || trustedState.HighestRevision != final.HighestRevision {
		t.Fatalf("final trusted state seq/rev=%d/%d, want %d/%d",
			trustedState.HighestSequence, trustedState.HighestRevision,
			final.HighestSequence, final.HighestRevision)
	}
	if historyTargetVisible(lastAccepted, historyTrustedTarget) != final.TargetPresent {
		t.Fatalf("final target visibility=%v, want %v",
			historyTargetVisible(lastAccepted, historyTrustedTarget), final.TargetPresent)
	}
	finalCert, ok := trustedState.TargetCerts[historyTrustedTarget]
	if !ok || finalCert.Revision != final.CertificateRevision || finalCert.SHA256 != final.DocumentSHA256 {
		t.Fatalf("final certificate state=%+v, want rev=%d sha=%s",
			finalCert, final.CertificateRevision, final.DocumentSHA256)
	}
}
