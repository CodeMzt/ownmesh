package tlsmgr

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestRenewHY2RecordsSubscriptionRevisionAroundStageAndRetire(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	api := &fakeAPI{pinSet: []string{oldPair.Pin}}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, events := newManager(hy2, metrics, api, reloader, drainer)
	var revs []int64
	m.Hooks.OnSubscriptionRev = func(rev int64) error {
		revs = append(revs, rev)
		*events = append(*events, "rev")
		return nil
	}

	res, err := m.RenewHY2(context.Background())
	if err != nil {
		t.Fatalf("renewal failed: %v", err)
	}
	if len(revs) != 2 || revs[0] <= 0 || revs[1] < revs[0] {
		t.Fatalf("subscription revisions = %v, want stage and retire revisions", revs)
	}
	wantEvents := []string{"rev", "staged", "rev", "retired", "installed"}
	if got := strings.Join(*events, ","); got != strings.Join(wantEvents, ",") {
		t.Fatalf("hook order = %s, want %s", got, strings.Join(wantEvents, ","))
	}
	if !res.Rotated || res.OldPin != oldPair.Pin || res.NewPin == oldPair.Pin {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestRenewHY2StageRevisionPersistFailureCompensates(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	oldCert, err := os.ReadFile(hy2.Cert)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := os.ReadFile(hy2.Key)
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{pinSet: []string{oldPair.Pin}}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, _ := newManager(hy2, metrics, api, reloader, drainer)
	stageRevCalls := 0
	m.Hooks.OnSubscriptionRev = func(rev int64) error {
		stageRevCalls++
		if stageRevCalls == 1 {
			return errors.New("state save failed")
		}
		return nil
	}

	if _, renewErr := m.RenewHY2(context.Background()); renewErr == nil {
		t.Fatal("subscription revision persistence failure must fail renewal")
	}
	if len(api.stages) != 1 || len(api.retires) != 1 || api.retires[0] != api.stages[0] {
		t.Fatalf("expected compensating retire of staged pin: stages=%v retires=%v", api.stages, api.retires)
	}
	if reloader.calls != 0 || len(drainer.calls) != 0 {
		t.Fatalf("no drain/reload should happen after stage revision failure: reload=%d drain=%v", reloader.calls, drainer.calls)
	}
	if !api.hasPin(oldPair.Pin) || api.hasPin(api.stages[0]) {
		t.Fatalf("pin set must keep only old pin: %v", api.pinSet)
	}
	assertFilesEqual(t, hy2, oldCert, oldKey)
}

func TestRetirePendingRecordsSubscriptionRevision(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	api := &fakeAPI{pinSet: []string{oldPair.Pin, "new-pin"}}
	m, _ := newManager(hy2, metrics, api, &fakeReloader{}, &fakeDrainer{})
	var revs []int64
	m.Hooks.OnSubscriptionRev = func(rev int64) error {
		revs = append(revs, rev)
		return nil
	}
	if remaining := m.RetirePending(context.Background(), []string{oldPair.Pin}); len(remaining) != 0 {
		t.Fatalf("retire pending failed: %v", remaining)
	}
	if len(revs) != 1 || revs[0] <= 0 {
		t.Fatalf("retire pending did not report subscription revision: %v", revs)
	}
}
