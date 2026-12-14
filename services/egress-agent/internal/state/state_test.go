package state

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadMissingReturnsPending(t *testing.T) {
	st, err := Load(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Schema != Schema || st.Registration.Phase != RegPhasePending || st.Registration.Active {
		t.Fatalf("unexpected fresh state: %+v", st)
	}
}

func TestSaveLoadRoundTripAndNoTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := New()
	st.Registration.Active = true
	st.Registration.Phase = RegPhaseRegistered
	st.Registration.NodeID = "egress-1"
	st.Registration.OverlayIPv4 = "100.64.0.5"
	st.Registration.MetricsPort = 9100
	st.Registration.MetricsPin = "pin-metrics"
	st.Registration.HY2PinStaged = true
	st.Registration.SubscriptionRev = 42
	st.TLS.HY2Pin = "pin-hy2"
	st.TLS.MetricsPin = "pin-metrics"
	st.TLS.PendingRetire = []string{"old-pin"}
	if err := Save(path, st); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.RegistrationMatches("egress-1", "100.64.0.5", "", 9100, "pin-metrics") {
		t.Fatalf("registration should match: %+v", loaded.Registration)
	}
	if loaded.RegistrationMatches("egress-2", "100.64.0.5", "", 9100, "pin-metrics") {
		t.Fatal("different node id must not match")
	}
	if loaded.RegistrationMatches("egress-1", "100.64.0.5", "", 9100, "other-pin") {
		t.Fatal("different metrics pin must not match")
	}
	if loaded.TLS.HY2Pin != "pin-hy2" || len(loaded.TLS.PendingRetire) != 1 {
		t.Fatalf("tls state lost: %+v", loaded.TLS)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// Clone must deep-copy slices.
	cp := loaded.Clone()
	cp.TLS.PendingRetire[0] = "mutated"
	if loaded.TLS.PendingRetire[0] != "old-pin" {
		t.Fatal("Clone did not deep copy PendingRetire")
	}
}

func TestCorruptOrUnsupportedStateFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("corrupt state must fail closed")
	}
	if err := os.WriteFile(path, []byte(`{"schema":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("unsupported schema must fail, got %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"schema":1,"registration":{"phase":"weird"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("invalid phase must fail")
	}
}

func TestStateContainsNoSecretFields(t *testing.T) {
	// Guard against accidentally persisting secret material in the state schema.
	p := filepath.Join(t.TempDir(), "state.json")
	if err := Save(p, New()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"service_token", "metrics_token", "join_token", "password", "private"} {
		if strings.Contains(string(b), `"`+forbidden) {
			t.Fatalf("state file must not contain field %q", forbidden)
		}
	}
}
