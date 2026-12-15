package tlsmgr

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeAPI struct {
	mu             sync.Mutex
	pinSet         []string
	stages         []string
	retires        []string
	failStage      error
	omitPinFromSet bool
	retireFailPin  string
}

func (f *fakeAPI) TLSStage(_ context.Context, pin string) ([]string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stages = append(f.stages, pin)
	if f.failStage != nil {
		return nil, 0, f.failStage
	}
	if !f.omitPinFromSet && !containsPin(f.pinSet, pin) {
		f.pinSet = append(f.pinSet, pin)
	}
	return append([]string(nil), f.pinSet...), int64(len(f.stages)), nil
}

func (f *fakeAPI) TLSRetire(_ context.Context, pin string) ([]string, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retires = append(f.retires, pin)
	if f.retireFailPin == pin {
		return nil, 0, errors.New("retire rejected (last pin or transient)")
	}
	kept := f.pinSet[:0]
	for _, p := range f.pinSet {
		if p != pin {
			kept = append(kept, p)
		}
	}
	f.pinSet = append([]string(nil), kept...)
	return append([]string(nil), f.pinSet...), int64(len(f.retires)), nil
}

func (f *fakeAPI) hasPin(pin string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return containsPin(f.pinSet, pin)
}

type fakeReloader struct {
	mu    sync.Mutex
	calls int
	fail  func(call int) error
}

func (f *fakeReloader) Reload(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.fail != nil {
		return f.fail(f.calls)
	}
	return nil
}

type fakeDrainer struct {
	calls []string
	err   error
}

func (f *fakeDrainer) Wait(_ context.Context, _ DrainConfig, stagedPin string) error {
	f.calls = append(f.calls, stagedPin)
	return f.err
}

func setupTLS(t *testing.T) (dir string, hy2, metrics Paths, hy2Pair, metricsPair *Pair) {
	t.Helper()
	dir = t.TempDir()
	now := time.Now()
	hp, mp, _, err := EnsureInitial(dir, 0, 365, now, []string{"egress.example.test"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hy2, metrics = DefaultPaths(dir, 0)
	return dir, hy2, metrics, hp, mp
}

func newManager(hy2, metrics Paths, api *fakeAPI, reloader *fakeReloader, drainer *fakeDrainer) (*RenewalManager, *[]string) {
	var events []string
	m := &RenewalManager{
		HY2Paths: hy2, MetricsPaths: metrics,
		CommonName: "ownmesh-egress-hy2", DNSNames: []string{"egress.example.test"},
		ValidDays: 365, RenewBefore: 30 * 24 * time.Hour,
		Drain: DrainConfig{Mode: "wait", Seconds: 0},
		API:   api, Reloader: reloader, Drainer: drainer,
		Hooks: Hooks{
			OnStaged:           func(string) error { events = append(events, "staged"); return nil },
			OnInstalled:        func(string, time.Time) error { events = append(events, "installed"); return nil },
			OnRetirePending:    func(string) { events = append(events, "retire_pending") },
			OnRetired:          func(string) { events = append(events, "retired") },
			OnFailed:           func(string, error) { events = append(events, "failed") },
			OnMetricsInstalled: func(string, time.Time) error { events = append(events, "metrics_installed"); return nil },
		},
	}
	return m, &events
}

func TestGeneratePairAndPin(t *testing.T) {
	now := time.Now()
	p, err := GeneratePair(DefaultOptions("ownmesh-egress-hy2", []string{"egress.example.test"}, 365, now))
	if err != nil {
		t.Fatal(err)
	}
	if !p.IsP256() {
		t.Fatal("generated key must be P-256")
	}
	sum := sha256.Sum256(p.Cert.RawSubjectPublicKeyInfo)
	wantPin := base64.RawURLEncoding.EncodeToString(sum[:])
	if p.Pin != wantPin || len(p.Pin) != 43 {
		t.Fatalf("pin mismatch: %q vs %q", p.Pin, wantPin)
	}
	days := p.NotAfter.Sub(p.NotBefore).Hours() / 24
	if days < 365 || days > 366.1 {
		t.Fatalf("validity %.2f days, want ~365", days)
	}
	parsed, err := ParsePair(p.CertPEM, p.KeyPEM)
	if err != nil || parsed.Pin != p.Pin {
		t.Fatalf("ParsePair mismatch: %v", err)
	}
	// Mismatched cert/key is rejected.
	other, _ := GeneratePair(DefaultOptions("other", nil, 30, now))
	if _, err := ParsePair(p.CertPEM, other.KeyPEM); err == nil {
		t.Fatal("mismatched cert/key must be rejected")
	}
	// Second generated pair is distinct.
	p2, _ := GeneratePair(DefaultOptions("ownmesh-egress-hy2", []string{"egress.example.test"}, 365, now))
	if p2.Pin == p.Pin {
		t.Fatal("two generated pairs must not share a key/pin")
	}
	// Same-key renewal keeps the pin and key while refreshing validity.
	renewed, err := RenewCertSameKey(p, DefaultOptions("ownmesh-egress-hy2", []string{"egress.example.test"}, 365, now.Add(24*time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	if renewed.Pin != p.Pin {
		t.Fatal("same-key renewal changed pin")
	}
	if string(renewed.KeyPEM) != string(p.KeyPEM) {
		t.Fatal("same-key renewal changed private key")
	}
	if !renewed.NotAfter.After(p.NotAfter) {
		t.Fatal("renewed certificate should expire later")
	}
	pinFromPEM, err := PinFromCertPEM(renewed.CertPEM)
	if err != nil || pinFromPEM != p.Pin {
		t.Fatalf("PinFromCertPEM mismatch: %v", err)
	}
}

func TestEnsureInitialLayoutAndModes(t *testing.T) {
	dir, hy2, metrics, hp, mp := setupTLS(t)
	if hp.Pin == "" || mp.Pin == "" || hp.Pin == mp.Pin {
		t.Fatal("expected two independent pins")
	}
	if runtime.GOOS != "windows" {
		checkMode := func(path string, want os.FileMode) {
			t.Helper()
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat %s: %v", path, err)
			}
			if fi.Mode().Perm() != want {
				t.Errorf("%s mode = %o, want %o", path, fi.Mode().Perm(), want)
			}
		}
		checkMode(dir, 0o750)
		checkMode(hy2.Dir, 0o750)
		checkMode(hy2.Cert, 0o644)
		checkMode(hy2.Key, 0o440)
		checkMode(metrics.Dir, 0o700)
		checkMode(metrics.Cert, 0o644)
		checkMode(metrics.Key, 0o400)
	}
	// Second call is stable.
	hp2, mp2, generated, err := EnsureInitial(dir, 0, 365, time.Now(), nil, nil)
	if err != nil || generated || hp2.Pin != hp.Pin || mp2.Pin != mp.Pin {
		t.Fatalf("EnsureInitial not idempotent: generated=%v err=%v", generated, err)
	}
	// Removing only the metrics key regenerates the metrics pair only.
	if err := os.Remove(metrics.Key); err != nil {
		t.Fatal(err)
	}
	hp3, mp3, generated, err := EnsureInitial(dir, 0, 365, time.Now(), nil, nil)
	if err != nil || !generated || hp3.Pin != hp.Pin || mp3.Pin == mp.Pin {
		t.Fatalf("expected only metrics pair regenerated: generated=%v err=%v", generated, err)
	}
	// Corrupting the HY2 certificate regenerates HY2.
	if err := os.WriteFile(hy2.Cert, []byte("garbage"), 0o644); err != nil {
		t.Fatal(err)
	}
	hp4, _, generated, err := EnsureInitial(dir, 0, 365, time.Now(), nil, nil)
	if err != nil || !generated || hp4.Pin == hp3.Pin {
		t.Fatalf("expected hy2 pair regenerated after corruption: generated=%v err=%v", generated, err)
	}
	entries, _ := os.ReadDir(hy2.Dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestInstallPairSnapshotAndRestore(t *testing.T) {
	_, hy2, _, oldPair, _ := setupTLS(t)
	now := time.Now()
	newPair, _ := GeneratePair(DefaultOptions("ownmesh-egress-hy2", nil, 365, now))
	snap, err := InstallPair(hy2, newPair)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := LoadPair(hy2.Cert, hy2.Key)
	if err != nil || cur.Pin != newPair.Pin {
		t.Fatalf("new pair not installed: %v", err)
	}
	if err := RestorePair(hy2, snap); err != nil {
		t.Fatal(err)
	}
	cur, err = LoadPair(hy2.Cert, hy2.Key)
	if err != nil || cur.Pin != oldPair.Pin {
		t.Fatalf("old pair not restored: %v", err)
	}
	// Installing an invalid pair is refused.
	if _, err := InstallPair(hy2, &Pair{CertPEM: []byte("x"), KeyPEM: []byte("y")}); err == nil {
		t.Fatal("invalid pair must be refused")
	}
}

func TestRenewHY2HappyPath(t *testing.T) {
	_, hy2, metrics, oldPair, confPair := setupTLS(t)
	_ = confPair
	api := &fakeAPI{pinSet: []string{oldPair.Pin}}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, events := newManager(hy2, metrics, api, reloader, drainer)
	res, err := m.RenewHY2(context.Background())
	if err != nil {
		t.Fatalf("renewal failed: %v", err)
	}
	if !res.Rotated || !res.Retired || res.OldPin != oldPair.Pin || res.NewPin == oldPair.Pin {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(api.stages) != 1 || api.stages[0] != res.NewPin {
		t.Fatalf("stage calls: %v", api.stages)
	}
	if len(api.retires) != 1 || api.retires[0] != res.OldPin {
		t.Fatalf("retire calls: %v (want exactly old pin)", api.retires)
	}
	if len(drainer.calls) != 1 || drainer.calls[0] != res.NewPin {
		t.Fatalf("drain calls: %v", drainer.calls)
	}
	if reloader.calls != 1 {
		t.Fatalf("reload calls: %d, want 1", reloader.calls)
	}
	if api.hasPin(res.OldPin) || !api.hasPin(res.NewPin) {
		t.Fatalf("pin set should contain only new pin: %v", api.pinSet)
	}
	cur, err := LoadPair(hy2.Cert, hy2.Key)
	if err != nil || cur.Pin != res.NewPin {
		t.Fatalf("installed pair pin = %v, want %s", err, res.NewPin)
	}
	// Order: stage pin -> install files -> proxy reload -> retire old pin ->
	// record the newly installed pin as active.
	wantEvents := []string{"staged", "retired", "installed"}
	if strings.Join(*events, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("hook order = %v, want %v", *events, wantEvents)
	}
}

func TestRenewHY2StageFailureKeepsOldPair(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	oldCert, _ := os.ReadFile(hy2.Cert)
	oldKey, _ := os.ReadFile(hy2.Key)
	api := &fakeAPI{pinSet: []string{oldPair.Pin}, failStage: errors.New("control 503")}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, _ := newManager(hy2, metrics, api, reloader, drainer)
	if _, err := m.RenewHY2(context.Background()); err == nil {
		t.Fatal("stage failure must fail renewal")
	}
	assertFilesEqual(t, hy2, oldCert, oldKey)
	if reloader.calls != 0 || len(drainer.calls) != 0 || len(api.retires) != 0 {
		t.Fatalf("no drain/reload/retire should happen on stage failure: reload=%d drain=%v retire=%v", reloader.calls, drainer.calls, api.retires)
	}
	if !api.hasPin(oldPair.Pin) || api.hasPin(api.stages[0]) {
		t.Fatalf("pin set must keep only old pin: %v", api.pinSet)
	}
}

func TestRenewHY2StageMissingPinCompensates(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	api := &fakeAPI{pinSet: []string{oldPair.Pin}, omitPinFromSet: true}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, _ := newManager(hy2, metrics, api, reloader, drainer)
	if _, err := m.RenewHY2(context.Background()); err == nil {
		t.Fatal("stage without pin in pin_set must fail")
	}
	if len(api.stages) != 1 || len(api.retires) != 1 || api.retires[0] != api.stages[0] {
		t.Fatalf("expected compensating retire of the new pin: stages=%v retires=%v", api.stages, api.retires)
	}
	if reloader.calls != 0 || len(drainer.calls) != 0 {
		t.Fatal("no reload/drain after pin_set verification failure")
	}
	cur, _ := LoadPair(hy2.Cert, hy2.Key)
	if cur.Pin != oldPair.Pin {
		t.Fatal("old pair must remain installed")
	}
}

func TestRenewHY2DrainFailureKeepsOldPair(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	api := &fakeAPI{pinSet: []string{oldPair.Pin}}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{err: context.DeadlineExceeded}
	m, _ := newManager(hy2, metrics, api, reloader, drainer)
	if _, err := m.RenewHY2(context.Background()); err == nil {
		t.Fatal("drain failure must fail renewal")
	}
	cur, _ := LoadPair(hy2.Cert, hy2.Key)
	if cur.Pin != oldPair.Pin {
		t.Fatal("old pair must stay installed on drain failure")
	}
	if reloader.calls != 0 {
		t.Fatal("listener must not be reloaded on drain failure")
	}
	if !api.hasPin(oldPair.Pin) || api.hasPin(api.stages[0]) {
		t.Fatalf("new pin must be compensated (retired), old kept: %v", api.pinSet)
	}
}

func TestRenewHY2ReloadFailureRestoresOldPair(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	oldCert, _ := os.ReadFile(hy2.Cert)
	oldKey, _ := os.ReadFile(hy2.Key)
	api := &fakeAPI{pinSet: []string{oldPair.Pin}}
	reloader := &fakeReloader{fail: func(call int) error {
		if call == 1 {
			return errors.New("control.sock unreachable")
		}
		return nil
	}}
	drainer := &fakeDrainer{}
	m, _ := newManager(hy2, metrics, api, reloader, drainer)
	if _, err := m.RenewHY2(context.Background()); err == nil {
		t.Fatal("reload failure must fail renewal")
	}
	assertFilesEqual(t, hy2, oldCert, oldKey)
	if reloader.calls != 2 {
		t.Fatalf("expected reload(new pair) then reload(restored old pair), got %d calls", reloader.calls)
	}
	if len(api.retires) != 1 || api.retires[0] != api.stages[0] {
		t.Fatalf("expected compensating retire of new pin only, got %v (old pin must stay active)", api.retires)
	}
	if !api.hasPin(oldPair.Pin) || api.hasPin(api.stages[0]) {
		t.Fatalf("pin set must keep old pin only: %v", api.pinSet)
	}
}

func TestRenewHY2RetireFailureRecordsPending(t *testing.T) {
	_, hy2, metrics, oldPair, _ := setupTLS(t)
	api := &fakeAPI{pinSet: []string{oldPair.Pin}, retireFailPin: oldPair.Pin}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, events := newManager(hy2, metrics, api, reloader, drainer)
	res, err := m.RenewHY2(context.Background())
	if err != nil {
		t.Fatalf("retire failure must not fail rotation: %v", err)
	}
	if !res.Rotated || res.Retired || res.PendingRetire != oldPair.Pin {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !api.hasPin(oldPair.Pin) || !api.hasPin(res.NewPin) {
		t.Fatalf("both pins should still be in pin_set until retirement succeeds: %v", api.pinSet)
	}
	if !strings.Contains(strings.Join(*events, ","), "retire_pending") {
		t.Fatalf("expected retire_pending hook: %v", *events)
	}
	// Retry once control accepts the retire.
	api.retireFailPin = ""
	remaining := m.RetirePending(context.Background(), []string{oldPair.Pin})
	if len(remaining) != 0 {
		t.Fatalf("pending retire should succeed, remaining=%v", remaining)
	}
	if api.hasPin(oldPair.Pin) || !api.hasPin(res.NewPin) {
		t.Fatalf("pin set after retry: %v", api.pinSet)
	}
}

func TestRenewMetricsSameKey(t *testing.T) {
	_, hy2, metrics, _, oldMetrics := setupTLS(t)
	api := &fakeAPI{}
	reloader := &fakeReloader{}
	drainer := &fakeDrainer{}
	m, _ := newManager(hy2, metrics, api, reloader, drainer)
	m.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	pin, notAfter, err := m.RenewMetricsSameKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pin != oldMetrics.Pin || !notAfter.After(oldMetrics.NotAfter) {
		t.Fatalf("same-key renewal changed pin or did not extend expiry: pin=%s notAfter=%v", pin, notAfter)
	}
	cur, _ := LoadPair(metrics.Cert, metrics.Key)
	if cur.Pin != oldMetrics.Pin || !cur.NotAfter.Equal(notAfter) {
		t.Fatal("metrics pair not installed")
	}
	if len(api.stages) != 0 || len(api.retires) != 0 || reloader.calls != 0 {
		t.Fatal("same-key metrics renewal must not call control pins or proxy reload")
	}
	// Hook failure rolls back the file change.
	var gotErr error
	m.Hooks.OnMetricsInstalled = func(string, time.Time) error { return errors.New("listener reload failed") }
	oldCert, _ := os.ReadFile(metrics.Cert)
	if _, _, err := m.RenewMetricsSameKey(context.Background()); err == nil {
		t.Fatal("hook failure must fail metrics renewal")
	}
	nowCert, _ := os.ReadFile(metrics.Cert)
	if string(nowCert) != string(oldCert) {
		t.Fatal("metrics cert not rolled back after listener failure")
	}
	gotErr = nil
	_ = gotErr
}

func TestDueDetection(t *testing.T) {
	_, hy2, metrics, _, _ := setupTLS(t)
	api := &fakeAPI{}
	m, _ := newManager(hy2, metrics, api, &fakeReloader{}, &fakeDrainer{})
	hy2Due, metricsDue, err := m.Due()
	if err != nil {
		t.Fatal(err)
	}
	if hy2Due || metricsDue {
		t.Fatal("fresh 365-day certs must not be due within 30 days")
	}
	m.RenewBefore = 366 * 24 * time.Hour
	hy2Due, metricsDue, err = m.Due()
	if err != nil || !hy2Due || !metricsDue {
		t.Fatalf("certs should be due when RenewBefore exceeds validity: %v %v %v", hy2Due, metricsDue, err)
	}
}

func TestRealDrainModes(t *testing.T) {
	// wait mode uses the configured duration and can be cancelled.
	var slept []time.Duration
	d := RealDrain{Sleep: func(_ context.Context, dur time.Duration) error { slept = append(slept, dur); return nil }}
	if err := d.Wait(context.Background(), DrainConfig{Mode: "wait", Seconds: 3600}, "pin"); err != nil {
		t.Fatal(err)
	}
	if len(slept) != 1 || slept[0] != 3600*time.Second {
		t.Fatalf("wait mode durations: %v", slept)
	}
	slept = nil
	if err := d.Wait(context.Background(), DrainConfig{Mode: "wait", Seconds: 0}, "pin"); err != nil || len(slept) != 0 {
		t.Fatalf("zero-second drain should return immediately: %v %v", err, slept)
	}
	// cancellation aborts the wait.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (RealDrain{}).Wait(ctx, DrainConfig{Mode: "wait", Seconds: 10, PollInterval: time.Millisecond}, "pin"); err == nil {
		t.Fatal("cancelled wait must fail")
	}
	// operator-confirm mode waits for the confirmation file to contain the staged pin.
	dir := t.TempDir()
	confirm := filepath.Join(dir, "renewal.confirm")
	go func() {
		time.Sleep(40 * time.Millisecond)
		_ = os.WriteFile(confirm, []byte("some-other-pin\n"), 0o600)
		time.Sleep(30 * time.Millisecond)
		_ = os.WriteFile(confirm, []byte("new-staged-pin\n"), 0o600)
	}()
	rd := RealDrain{}
	if err := rd.Wait(context.Background(), DrainConfig{Mode: "operator-confirm", ConfirmFile: confirm, PollInterval: 10 * time.Millisecond}, "new-staged-pin"); err != nil {
		t.Fatalf("operator-confirm wait failed: %v", err)
	}
	if err := rd.Wait(context.Background(), DrainConfig{Mode: "operator-confirm"}, "pin"); err == nil {
		t.Fatal("operator-confirm without file must fail")
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if err := rd.Wait(ctx2, DrainConfig{Mode: "operator-confirm", ConfirmFile: filepath.Join(dir, "missing.confirm"), PollInterval: 10 * time.Millisecond}, "pin"); err == nil {
		t.Fatal("missing confirmation must time out")
	}
}

func assertFilesEqual(t *testing.T, p Paths, cert, key []byte) {
	t.Helper()
	gotCert, err := os.ReadFile(p.Cert)
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := os.ReadFile(p.Key)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCert) != string(cert) || string(gotKey) != string(key) {
		t.Fatal("TLS pair files changed when they should have been preserved/restored")
	}
}

func TestBootstrapMetricsAdoptsAddressesWithoutRotatingPin(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	_, old, _, err := EnsureInitial(dir, 0, 365, now, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(old.KeyPEM)
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	_, paths := DefaultPaths(dir, 0)
	old.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})
	if _, err := InstallPair(paths, old); err != nil {
		t.Fatal(err)
	}
	ips := []net.IP{net.ParseIP("100.64.0.2"), net.ParseIP("fd7a:115c:a1e0::2")}
	_, leaf, changed, err := EnsureInitial(dir, 0, 365, now, nil, ips)
	if err != nil || !changed || leaf.Pin != old.Pin {
		t.Fatalf("adoption: %v", err)
	}
	for _, ip := range ips {
		if err := leaf.Cert.VerifyHostname(ip.String()); err != nil {
			t.Fatal(err)
		}
	}
	_, again, changed, err := EnsureInitial(dir, 0, 365, now, nil, ips)
	if err != nil || changed || again.Pin != leaf.Pin {
		t.Fatalf("restart: %v", err)
	}
}
