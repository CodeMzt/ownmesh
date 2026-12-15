package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/audit"
	"ownmesh/services/host-agent/internal/canonjson"
)

const vectorDir = "../../../../contracts/protocol/vectors"

type pinSet struct {
	HostPolicyKeys     []KeyObject `json:"host_policy_keys"`
	PasswordTicketKeys []KeyObject `json:"password_ticket_keys"`
}

type hpVectorExpect struct {
	Accepted                           bool     `json:"accepted"`
	Reason                             string   `json:"reason"`
	OffendingKid                       string   `json:"offending_kid"`
	Field                              string   `json:"field"`
	AuthenticatedKids                  []string `json:"authenticated_kids"`
	IgnoredWitnessKids                 []string `json:"ignored_witness_kids"`
	IgnoredUnpinnedWitnessKids         []string `json:"ignored_unpinned_witness_kids"`
	LearnedAnnouncedHostPolicyKeys     []string `json:"learned_announced_host_policy_keys"`
	LearnedAnnouncedPasswordTicketKeys []string `json:"learned_announced_password_ticket_keys"`
	PolicyRevision                     int64    `json:"policy_revision"`
	SignedDurationS                    int      `json:"signed_duration_s"`
}

type hpVector struct {
	ID                    string          `json:"id"`
	Description           string          `json:"description"`
	Envelope              json.RawMessage `json:"envelope"`
	Pins                  pinSet          `json:"pins"`
	Expect                hpVectorExpect  `json:"expect"`
	CanonicalPayload      string          `json:"canonical_payload"`
	SigningInputUTF8      string          `json:"signing_input_utf8"`
	SigningInputSHA256Hex string          `json:"signing_input_sha256_hex"`
}

type ticketVectorExpect struct {
	Accepted           bool     `json:"accepted"`
	Reason             string   `json:"reason"`
	OffendingKid       string   `json:"offending_kid"`
	AuthenticatedKids  []string `json:"authenticated_kids"`
	IgnoredWitnessKids []string `json:"ignored_witness_kids"`
	IgnoredUnpinned    []string `json:"ignored_unpinned_witness_kids"`
	TicketLifetimeS    int      `json:"ticket_lifetime_s"`
	PinsUnchanged      bool     `json:"pins_unchanged"`
}

type ticketVector struct {
	ID               string             `json:"id"`
	Description      string             `json:"description"`
	Response         json.RawMessage    `json:"response"`
	Pins             pinSet             `json:"pins"`
	Expect           ticketVectorExpect `json:"expect"`
	CanonicalPayload string             `json:"canonical_payload"`
	SigningInputUTF8 string             `json:"signing_input_utf8"`
}

type vectorFile[T any] struct {
	Vectors []T `json:"vectors"`
}

func loadVectors[T any](t *testing.T, name string) []T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatalf("read vector file %s: %v", name, err)
	}
	var f vectorFile[T]
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("parse vector file %s: %v", name, err)
	}
	if len(f.Vectors) == 0 {
		t.Fatalf("vector file %s has no vectors", name)
	}
	return f.Vectors
}

// Fixed public test-only seeds from contracts/protocol/vectors/test-keys.json.
func seedKey(b byte, kid, purpose string) KeyBinding {
	seed := bytes.Repeat([]byte{b}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	kb := KeyBinding{Kid: kid, Purpose: purpose, PublicKey: pub, NotBefore: "2025-01-01T00:00:00Z", NotAfter: "2027-01-01T00:00:00Z"}
	if kid == "hp_k1" || kid == "pt_k1" {
		kb.NotBefore = "2026-01-01T00:00:00Z"
		kb.NotAfter = "2028-01-01T00:00:00Z"
	}
	return kb
}

type testKey struct {
	kid, purpose string
	priv         ed25519.PrivateKey
	pub          string
	obj          KeyObject
}

func newTestKey(b byte, kid, purpose string) testKey {
	kb := seedKey(b, kid, purpose)
	seed := bytes.Repeat([]byte{b}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	if base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) != kb.PublicKey {
		panic("seed/public key mismatch")
	}
	return testKey{kid: kid, purpose: purpose, priv: priv, pub: kb.PublicKey, obj: KeyObject{
		Kid: kb.Kid, Purpose: kb.Purpose, PublicKey: kb.PublicKey, NotBefore: kb.NotBefore, NotAfter: kb.NotAfter,
	}}
}

var (
	keyHP0 = newTestKey(0x20, "hp_k0", PurposeHostPolicy)
	keyHP1 = newTestKey(0x21, "hp_k1", PurposeHostPolicy)
	keyHP2 = newTestKey(0x22, "hp_k2", PurposeHostPolicy)
	keyPT0 = newTestKey(0x30, "pt_k0", PurposePasswordTicket)
	keyPT1 = newTestKey(0x31, "pt_k1", PurposePasswordTicket)
	keyPT2 = newTestKey(0x32, "pt_k2", PurposePasswordTicket)
)

func initialBindings(objs []KeyObject, purpose string) []KeyBinding {
	out := make([]KeyBinding, 0, len(objs))
	for _, o := range objs {
		kb, err := ParseKeyBinding(o, purpose)
		if err != nil {
			panic(err)
		}
		out = append(out, kb)
	}
	return out
}

func newStore(t *testing.T, dir string, pins pinSet) (*StateStore, string) {
	t.Helper()
	path := filepath.Join(dir, "policy-keys.json")
	hostPins := pins.HostPolicyKeys
	if len(hostPins) == 0 {
		// Ticket-only vectors do not list host-policy pins; first boot needs at
		// least one installation host-policy pin.
		hostPins = []KeyObject{keyHP0.obj}
	}
	st, err := OpenStateStore(path, initialBindings(hostPins, PurposeHostPolicy), initialBindings(pins.PasswordTicketKeys, PurposePasswordTicket))
	if err != nil {
		t.Fatalf("OpenStateStore: %v", err)
	}
	return st, path
}

func testPins(keys ...testKey) pinSet {
	ps := pinSet{}
	for _, k := range keys {
		if k.purpose == PurposeHostPolicy {
			ps.HostPolicyKeys = append(ps.HostPolicyKeys, k.obj)
		} else {
			ps.PasswordTicketKeys = append(ps.PasswordTicketKeys, k.obj)
		}
	}
	return ps
}

func buildEnvelope(t *testing.T, prefix string, payload map[string]any, signers ...testKey) []byte {
	t.Helper()
	canon, err := canonjson.MarshalCanonical(payload)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	sigs := make([]map[string]any, 0, len(signers))
	for _, s := range signers {
		sig := ed25519.Sign(s.priv, append([]byte(prefix), canon...))
		sigs = append(sigs, map[string]any{"kid": s.kid, "signature": base64.RawURLEncoding.EncodeToString(sig)})
	}
	raw, err := json.Marshal(map[string]any{"payload": json.RawMessage(canon), "signatures": sigs})
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

func nonceOf(t *testing.T, envelopeRaw []byte) string {
	t.Helper()
	var env struct {
		Payload struct {
			Nonce string `json:"nonce"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(envelopeRaw, &env); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	return env.Payload.Nonce
}

var vectorNow = time.Date(2026, 1, 1, 0, 0, 30, 0, time.UTC)

func TestHostPolicyVectors(t *testing.T) {
	vectors := loadVectors[hpVector](t, "host-policy.json")
	if len(vectors) != 8 {
		t.Fatalf("expected 8 host-policy vectors, got %d", len(vectors))
	}
	for _, vec := range vectors {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			st, _ := newStore(t, t.TempDir(), vec.Pins)
			state := st.State()
			res, err := VerifyHostPolicy(vec.Envelope, state, VerifyOptions{
				TargetID:   "dev_work_pc",
				TargetName: "work-pc",
				Nonce:      nonceOf(t, vec.Envelope),
				Now:        vectorNow,
				MaxTTL:     120 * time.Second,
				Skew:       300 * time.Second,
			})
			if vec.Expect.Accepted {
				if err != nil {
					t.Fatalf("expected accept, got error: %v", err)
				}
				if !reflect.DeepEqual(res.AuthenticatedKids, vec.Expect.AuthenticatedKids) {
					t.Fatalf("authenticated kids = %v, want %v", res.AuthenticatedKids, vec.Expect.AuthenticatedKids)
				}
				if len(vec.Expect.IgnoredWitnessKids) > 0 && !reflect.DeepEqual(res.IgnoredWitnessKids, vec.Expect.IgnoredWitnessKids) {
					t.Fatalf("ignored witness kids = %v, want %v", res.IgnoredWitnessKids, vec.Expect.IgnoredWitnessKids)
				}
				if len(vec.Expect.IgnoredUnpinnedWitnessKids) > 0 && !reflect.DeepEqual(res.IgnoredWitnessKids, vec.Expect.IgnoredUnpinnedWitnessKids) {
					t.Fatalf("ignored unpinned witness kids = %v, want %v", res.IgnoredWitnessKids, vec.Expect.IgnoredUnpinnedWitnessKids)
				}
				if string(res.CanonicalPayload) != vec.CanonicalPayload {
					t.Fatalf("canonical payload mismatch:\n got %s\nwant %s", res.CanonicalPayload, vec.CanonicalPayload)
				}
				if string(res.SigningInput) != vec.SigningInputUTF8 {
					t.Fatalf("signing input mismatch")
				}
				sum := sha256.Sum256(res.SigningInput)
				if hex.EncodeToString(sum[:]) != vec.SigningInputSHA256Hex {
					t.Fatalf("signing input digest mismatch")
				}
				if vec.Expect.SignedDurationS > 0 && res.SignedDuration != time.Duration(vec.Expect.SignedDurationS)*time.Second {
					t.Fatalf("signed duration = %s", res.SignedDuration)
				}
				// Apply/persist and verify learned announcement keys.
				changed, cerr := st.Commit(res.NewState)
				if cerr != nil {
					t.Fatalf("Commit: %v", cerr)
				}
				if res.Changed && !changed {
					t.Fatalf("expected state change to persist")
				}
				got := st.State()
				hostKids := map[string]string{}
				for _, k := range got.HostPolicyKeys {
					hostKids[k.Kid] = k.Status
				}
				for _, learned := range vec.Expect.LearnedAnnouncedHostPolicyKeys {
					if hostKids[learned] != StatusPinned {
						t.Fatalf("expected learned host-policy key %s pinned, got %q", learned, hostKids[learned])
					}
				}
				ticketKids := map[string]string{}
				for _, k := range got.PasswordTicketKeys {
					ticketKids[k.Kid] = k.Status
				}
				for _, learned := range vec.Expect.LearnedAnnouncedPasswordTicketKeys {
					if ticketKids[learned] != StatusPinned {
						t.Fatalf("expected learned password-ticket key %s pinned, got %q", learned, ticketKids[learned])
					}
				}
				if got.LastPolicyRevision != res.Payload.PolicyRevision {
					t.Fatalf("persisted revision = %d, want %d", got.LastPolicyRevision, res.Payload.PolicyRevision)
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection, got accept")
				}
				pe, ok := err.(*Error)
				if !ok {
					t.Fatalf("expected *Error, got %T: %v", err, err)
				}
				if pe.Code != vec.Expect.Reason {
					t.Fatalf("error code = %q, want %q (%v)", pe.Code, vec.Expect.Reason, err)
				}
				if vec.Expect.OffendingKid != "" && pe.Kid != vec.Expect.OffendingKid {
					t.Fatalf("offending kid = %q, want %q", pe.Kid, vec.Expect.OffendingKid)
				}
				if vec.Expect.Field != "" && pe.Field != vec.Expect.Field {
					t.Fatalf("field = %q, want %q", pe.Field, vec.Expect.Field)
				}
				// Rejected envelopes must not change persisted pins.
				if !statesEqual(st.State(), state) {
					t.Fatalf("state changed on rejected envelope")
				}
			}
		})
	}
}

func TestVectorSignatureCrossCheckWithTestKeys(t *testing.T) {
	// Verify our understanding of the test keys matches the published vectors.
	vectors := loadVectors[hpVector](t, "host-policy.json")
	vec := vectors[1]
	if !strings.Contains(string(vec.Envelope), keyHP0.pub) || !strings.Contains(string(vec.Envelope), keyHP1.pub) {
		t.Fatalf("test key derivation does not match vector public keys")
	}
}

func TestPinStatePersistenceAndRestart(t *testing.T) {
	vectors := loadVectors[hpVector](t, "host-policy.json")
	var learnVec hpVector
	for _, v := range vectors {
		if v.ID == "old_host_learns_new_keys" {
			learnVec = v
		}
	}
	dir := t.TempDir()
	st, path := newStore(t, dir, learnVec.Pins)
	statePath := filepath.Join(dir, "policy-keys.json")
	if st.Path() != statePath {
		t.Fatalf("state path = %s", st.Path())
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("state mode = %o, want 0600", fi.Mode().Perm())
		}
		di, _ := os.Stat(dir)
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("state dir mode = %o, want 0700", di.Mode().Perm())
		}
	}
	res, err := VerifyHostPolicy(learnVec.Envelope, st.State(), VerifyOptions{
		TargetID: "dev_work_pc", TargetName: "work-pc", Nonce: nonceOf(t, learnVec.Envelope),
		Now: vectorNow, MaxTTL: 120 * time.Second, Skew: 300 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Commit(res.NewState); err != nil {
		t.Fatal(err)
	}
	_ = res
	// Restart with stale installation pins (only hp_k0): persisted pins win,
	// no rollback to installation pins.
	reopened, err := OpenStateStore(path, initialBindings(testPins(keyHP0).HostPolicyKeys, PurposeHostPolicy), nil)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got := reopened.State()
	if len(got.HostPolicyKeys) != 2 || len(got.PasswordTicketKeys) != 2 {
		t.Fatalf("persisted pins not preserved: host=%d ticket=%d", len(got.HostPolicyKeys), len(got.PasswordTicketKeys))
	}
	if got.HostPolicyKeys[1].Kid != "hp_k1" || got.PasswordTicketKeys[1].Kid != "pt_k1" {
		t.Fatalf("learned keys missing after restart: %+v", got)
	}
	// A payload now signed only by the old key still verifies while hp_k0 is
	// still announced; verify a payload that drops hp_k0 retires it.
	payload := basePayload("1123456789abcdef0123456789abcdef", 7, time.Date(2026, 1, 1, 0, 10, 0, 0, time.UTC), 120*time.Second, []KeyObject{keyHP1.obj}, []KeyObject{keyPT1.obj})
	env := buildEnvelope(t, HostPolicyPrefix, payload, keyHP0, keyHP1)
	rotIssued := time.Date(2026, 1, 1, 0, 10, 0, 0, time.UTC)
	rotNow := rotIssued.Add(30 * time.Second)
	res2, err := VerifyHostPolicy(env, got, VerifyOptions{
		TargetID: "dev_work_pc", TargetName: "work-pc", Nonce: "1123456789abcdef0123456789abcdef",
		Now: rotNow, MaxTTL: 120 * time.Second, Skew: 300 * time.Second,
	})
	if err != nil {
		t.Fatalf("rotation payload: %v", err)
	}
	if _, err := reopened.Commit(res2.NewState); err != nil {
		t.Fatal(err)
	}
	got = reopened.State()
	if !got.HostPolicyKeys[0].Tombstone || got.HostPolicyKeys[0].Status != StatusRetired {
		t.Fatalf("hp_k0 not tombstoned: %+v", got.HostPolicyKeys[0])
	}
	// Tombstone cannot be resurrected even by payloads signed by an eligible key.
	resurrect := basePayload("2123456789abcdef0123456789abcdef", 8, time.Date(2026, 1, 1, 0, 12, 0, 0, time.UTC), 120*time.Second, []KeyObject{keyHP0.obj, keyHP1.obj}, []KeyObject{keyPT0.obj, keyPT1.obj})
	env2 := buildEnvelope(t, HostPolicyPrefix, resurrect, keyHP1)
	_, err = VerifyHostPolicy(env2, got, VerifyOptions{
		TargetID: "dev_work_pc", TargetName: "work-pc", Nonce: "2123456789abcdef0123456789abcdef",
		Now: rotNow.Add(2 * time.Minute), MaxTTL: 120 * time.Second, Skew: 300 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "key_resurrected") {
		t.Fatalf("expected key_resurrected, got %v", err)
	}
	// Payload signed only by the retired key is rejected.
	oldOnly := basePayload("3123456789abcdef0123456789abcdef", 8, time.Date(2026, 1, 1, 0, 12, 0, 0, time.UTC), 120*time.Second, []KeyObject{keyHP1.obj}, []KeyObject{keyPT1.obj})
	env3 := buildEnvelope(t, HostPolicyPrefix, oldOnly, keyHP0)
	_, err = VerifyHostPolicy(env3, got, VerifyOptions{
		TargetID: "dev_work_pc", TargetName: "work-pc", Nonce: "3123456789abcdef0123456789abcdef",
		Now: rotNow.Add(2 * time.Minute), MaxTTL: 120 * time.Second, Skew: 300 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected retired-key-only payload to be rejected")
	}
	// Binding change (same kid, different key material) is rejected.
	changedKey := keyHP1.obj
	changedKey.PublicKey = keyHP2.pub
	changedKey.NotBefore = "2025-01-01T00:00:00Z"
	changedKey.NotAfter = "2028-01-01T00:00:00Z"
	// Use a payload announcing hp_k1 with hp_k2 material; signed by hp_k1 so
	// signature checks pass, then binding check must fail.
	badPayload := basePayload("4123456789abcdef0123456789abcdef", 9, time.Date(2026, 1, 1, 0, 14, 0, 0, time.UTC), 120*time.Second, []KeyObject{changedKey}, []KeyObject{keyPT1.obj})
	env4 := buildEnvelope(t, HostPolicyPrefix, badPayload, keyHP1)
	_, err = VerifyHostPolicy(env4, got, VerifyOptions{
		TargetID: "dev_work_pc", TargetName: "work-pc", Nonce: "4123456789abcdef0123456789abcdef",
		Now: rotNow.Add(4 * time.Minute), MaxTTL: 120 * time.Second, Skew: 300 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "key_binding_mismatch") {
		t.Fatalf("expected key_binding_mismatch, got %v", err)
	}

	// Corrupt state fails closed.
	corruptDir := t.TempDir()
	corruptPath := filepath.Join(corruptDir, "policy-keys.json")
	if err := os.WriteFile(corruptPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenStateStore(corruptPath, initialBindings(testPins(keyHP0).HostPolicyKeys, PurposeHostPolicy), nil); !errors.Is(err, ErrStateCorrupt) {
		t.Fatalf("corrupt state: got %v, want ErrStateCorrupt", err)
	}
	// Missing state with marker (already initialized) never falls back to pins.
	missingDir := t.TempDir()
	missingPath := filepath.Join(missingDir, "policy-keys.json")
	st2, _ := OpenStateStore(missingPath, initialBindings(testPins(keyHP0).HostPolicyKeys, PurposeHostPolicy), nil)
	_ = st2
	if err := os.Remove(missingPath); err != nil {
		t.Fatal(err)
	}
	_, err = OpenStateStore(missingPath, initialBindings(testPins(keyHP0).HostPolicyKeys, PurposeHostPolicy), nil)
	if !errors.Is(err, ErrStateMissingInitialized) {
		t.Fatalf("missing state after init: got %v, want ErrStateMissingInitialized", err)
	}
	// Missing state and no marker but no initial pins -> refuse first boot.
	if _, err := OpenStateStore(filepath.Join(t.TempDir(), "policy-keys.json"), nil, nil); !errors.Is(err, ErrNoInitialPins) {
		t.Fatalf("no pins: got %v, want ErrNoInitialPins", err)
	}
}

func grantObj(src, pub, remote, files string, clipboard bool) map[string]any {
	return map[string]any{"clipboard": clipboard, "files": files, "name": "phone-a", "public_key": pub, "remote": remote, "source_id": src}
}

func basePayload(nonce string, rev int64, issued time.Time, dur time.Duration, hostKeys, ticketKeys []KeyObject) map[string]any {
	peer := map[string]any{"addresses": []string{"100.64.0.10"}, "id": "dev_phone_a", "name": "phone-a"}
	grants := []any{grantObj("dev_phone_a", keyHP0pubUnused(), "control", "read", true)}
	hk := make([]any, 0, len(hostKeys))
	for _, k := range hostKeys {
		hk = append(hk, k)
	}
	tk := make([]any, 0, len(ticketKeys))
	for _, k := range ticketKeys {
		tk = append(tk, k)
	}
	return map[string]any{
		"v":                    1,
		"target_id":            "dev_work_pc",
		"target":               "work-pc",
		"nonce":                nonce,
		"issued_at":            issued.UTC().Format(time.RFC3339),
		"expires_at":           issued.Add(dur).UTC().Format(time.RFC3339),
		"policy_revision":      rev,
		"peers":                []any{peer},
		"grants":               grants,
		"host_policy_keys":     hk,
		"password_ticket_keys": tk,
	}
}

// keyHP0pubUnused returns a syntactically valid device key (not a signing key).
func keyHP0pubUnused() string {
	// Exercise the legacy Ed25519 path with an actual test-only public key.
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32)).Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(pub)
}

func TestGrantChannelMatrix(t *testing.T) {
	peer := Peer{ID: "dev_phone_a", Name: "phone-a"}
	peers := map[string]Peer{peer.ID: peer}
	for _, tc := range []struct {
		remote, files string
		clipboard, ok bool
	}{
		{"deny", "read", false, true}, {"deny", "write", false, true},
		{"view", "deny", false, true}, {"control", "deny", true, true},
		{"deny", "deny", false, false}, {"deny", "read", true, false},
		{"view", "write", true, false}, {"control", "none", false, false},
	} {
		g := Grant{SourceID: peer.ID, Name: peer.Name, PublicKey: keyHP0pubUnused(), Remote: tc.remote, Files: tc.files, Clipboard: tc.clipboard}
		if (validateGrant(g, peers, 0) == nil) != tc.ok {
			t.Fatalf("wrong verdict for %v", tc)
		}
	}
	for _, invalid := range []string{
		base64.RawURLEncoding.EncodeToString(append([]byte{4}, make([]byte, 64)...)),
		base64.RawURLEncoding.EncodeToString(append([]byte{2}, make([]byte, 32)...)),
		keyHP0pubUnused() + "=",
	} {
		if _, err := ParseDevicePublicKey(invalid); err == nil {
			t.Fatal("accepted invalid or ambiguous encoding")
		}
	}
}

// ---- fake clock & HTTP helpers ----

type fakeClock struct {
	mu        sync.Mutex
	now       time.Duration
	err       error
	inclusive bool
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Second, inclusive: true} }
func (c *fakeClock) Elapsed() (time.Duration, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now, c.err
}
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now += d
	c.mu.Unlock()
}
func (c *fakeClock) SuspendInclusive() bool { return c.inclusive }
func (c *fakeClock) Name() string           { return "fake-clock" }

type fakeRevoker struct {
	mu       sync.Mutex
	closed   []string
	rechecks int
}

func (r *fakeRevoker) CloseAll(reason string) {
	r.mu.Lock()
	r.closed = append(r.closed, reason)
	r.mu.Unlock()
}
func (r *fakeRevoker) Recheck() {
	r.mu.Lock()
	r.rechecks++
	r.mu.Unlock()
}
func (r *fakeRevoker) closeCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.closed)
}

type policyServer struct {
	mu       sync.Mutex
	nonce    string
	raw      []byte
	status   int
	handlers []func()
	calls    int32
}

func (s *policyServer) set(raw []byte, status int) {
	s.mu.Lock()
	s.raw = raw
	s.status = status
	s.mu.Unlock()
}

func (s *policyServer) responder(t *testing.T, prefix string, payloadFn func(nonce string) map[string]any, signers ...testKey) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&s.calls, 1)
		if r.URL.Path != "/internal/v1/host-policy" {
			http.NotFound(w, r)
			return
		}
		nonce := r.URL.Query().Get("nonce")
		if !nonceRe.MatchString(nonce) {
			http.Error(w, "bad nonce", http.StatusBadRequest)
			return
		}
		if len(signers) > 0 {
			env := buildEnvelope(t, prefix, payloadFn(nonce), signers...)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(env)
			return
		}
		s.mu.Lock()
		raw, status := s.raw, s.status
		hs := append([]func(){}, s.handlers...)
		s.mu.Unlock()
		for _, h := range hs {
			h()
		}
		if status == 0 {
			status = 200
		}
		if ct := w.Header(); raw != nil {
			ct.Set("Content-Type", "application/json")
		}
		w.WriteHeader(status)
		_, _ = w.Write(raw)
	}))
}

func managerForTest(t *testing.T, origin string, store *StateStore, clock Clock, wall func() time.Time, maxTTL time.Duration, revoker Revoker) (*Manager, *audit.Logger) {
	t.Helper()
	al := audit.New(nil, "dev_work_pc")
	m, err := NewManager(ManagerConfig{
		Origin: origin, TargetID: "dev_work_pc", TargetName: "work-pc",
		MaxTTL: maxTTL, Skew: 300 * time.Second, PollInterval: 15 * time.Second,
		HTTPTimeout: 5 * time.Second, MaxBodyBytes: 1 << 20,
		Clock: clock, Now: wall, Audit: al, Revoker: revoker,
	}, store)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return m, al
}

func TestManagerLeaseMonotonicAndPersistence(t *testing.T) {
	fc := newFakeClock()
	baseWall := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var wallNow atomic.Int64
	wallNow.Store(baseWall.Unix())
	wall := func() time.Time { return time.Unix(wallNow.Load(), 0).UTC() }

	issued := vectorNow.Add(-30 * time.Second) // 2026-01-01T00:00:00Z
	payloadFn := func(nonce string) map[string]any {
		return basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj, keyHP1.obj}, []KeyObject{keyPT0.obj})
	}
	srvState := &policyServer{}
	srv := srvState.responder(t, HostPolicyPrefix, payloadFn, keyHP0)
	defer srv.Close()

	dir := t.TempDir()
	store, path := newStore(t, dir, testPins(keyHP0, keyPT0))
	rev := &fakeRevoker{}
	m, al := managerForTest(t, srv.URL, store, fc, wall, 120*time.Second, rev)

	if err := m.FetchOnce(t.Context()); err != nil {
		t.Fatalf("FetchOnce: %v", err)
	}
	lease := m.Current()
	if lease == nil {
		t.Fatal("no lease after fetch")
	}
	fetchStart, _ := fc.Elapsed()
	if lease.Deadline != fetchStart+120*time.Second {
		t.Fatalf("deadline = %s, want %s", lease.Deadline, fetchStart+120*time.Second)
	}
	if lease.FetchStart != fetchStart {
		t.Fatalf("fetchStart = %s, want %s", lease.FetchStart, fetchStart)
	}
	if lease.PolicyRevision != 5 {
		t.Fatalf("revision = %d", lease.PolicyRevision)
	}
	if !reflect.DeepEqual(lease.AuthenticatedKids, []string{"hp_k0"}) {
		t.Fatalf("authenticated kids = %v", lease.AuthenticatedKids)
	}
	// Pins learned hp_k1 from the signed announcement and were persisted.
	st := store.State()
	if len(st.HostPolicyKeys) != 2 || st.HostPolicyKeys[1].Kid != "hp_k1" || st.HostPolicyKeys[1].Status != StatusPinned {
		t.Fatalf("learned pins wrong: %+v", st.HostPolicyKeys)
	}
	if st.PasswordTicketKeys[0].Kid != "pt_k0" {
		t.Fatalf("ticket pins wrong: %+v", st.PasswordTicketKeys)
	}
	if !al.HasMatch("policy_applied", "ok") {
		t.Fatalf("missing policy_applied audit")
	}
	stateBytes1, _ := os.ReadFile(path)
	_ = stateBytes1

	// Renewal with unchanged grants/pins must not rewrite the state file.
	fi1, _ := os.Stat(path)
	time.Sleep(20 * time.Millisecond)
	fc.Add(15 * time.Second)
	wallNow.Add(15)
	if err := m.FetchOnce(t.Context()); err != nil {
		t.Fatalf("renewal fetch: %v", err)
	}
	fi2, _ := os.Stat(path)
	if !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatalf("state file rewritten on unchanged renewal")
	}
	lease2 := m.Current()
	if lease2.Deadline != lease.Deadline+15*time.Second {
		t.Fatalf("renewed deadline = %s, want %s", lease2.Deadline, lease.Deadline+15*time.Second)
	}

	// Wall clock moves far forward/backward without monotonic time: lease
	// lifetime is unaffected, no close, clock step audited.
	wallNow.Add(3600)
	fc.Add(1 * time.Second)
	m.CheckDeadline()
	if m.Current() == nil {
		t.Fatalf("wall clock step expired lease")
	}
	if !al.HasMatch("clock_step_detected", "") {
		t.Fatalf("clock step not audited")
	}
	wallNow.Add(-7200)
	fc.Add(1 * time.Second)
	m.CheckDeadline()
	if m.Current() == nil {
		t.Fatalf("backward wall clock step expired lease")
	}
	// Failed refresh does not extend the lease, but the old lease remains
	// authoritative until its monotonic deadline.
	deadlineBefore := m.Current().Deadline
	srvState.set([]byte(`{"bad":"envelope"}`), 200)
	fc.Add(5 * time.Second)
	wallNow.Add(5)
	if err := m.FetchOnce(t.Context()); err == nil {
		t.Fatal("expected malformed envelope failure")
	}
	if cur := m.Current(); cur == nil || cur.Deadline != deadlineBefore {
		t.Fatalf("failed refresh altered lease: %+v", cur)
	}
	if !al.HasMatch("policy_verification_failed", "") && !al.HasMatch("policy_fetch_failed", "") {
		t.Fatalf("missing fetch failure audit")
	}
	// Advance monotonic clock to the exact deadline -> expired, all closed.
	fc.Add(deadlineBefore - mustElapsed(t, fc) + 0)
	m.CheckDeadline()
	if m.Current() != nil {
		t.Fatal("lease still current at deadline")
	}
	if rev.closeCount() == 0 {
		t.Fatal("CloseAll not called at deadline")
	}
	if !al.HasMatch("lease_expired", "lease_expired") {
		t.Fatalf("missing lease_expired audit")
	}
	// Once expired, new fetch requires a fresh verified response.
	srvState.set(nil, 0)
	// restore responder behavior by replacing server
	srv2 := srvState.responder(t, HostPolicyPrefix, func(nonce string) map[string]any {
		return basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj, keyHP1.obj}, []KeyObject{keyPT0.obj})
	}, keyHP0)
	defer srv2.Close()
	m2, _ := managerForTest(t, srv2.URL, store, fc, wall, 120*time.Second, rev)
	wallNow.Store(baseWall.Add(150 * time.Second).Unix())
	issued = vectorNow.Add(-150 * time.Second)
	if m2.Current() != nil {
		t.Fatal("fresh manager has lease before fetch")
	}
	if err := m2.FetchOnce(t.Context()); err != nil {
		t.Fatalf("post-expiry fetch: %v", err)
	}
	if m2.Current() == nil {
		t.Fatal("fresh lease not installed")
	}
}

func mustElapsed(t *testing.T, c Clock) time.Duration {
	t.Helper()
	d, err := c.Elapsed()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestManagerDelayedResponseAndValidation(t *testing.T) {
	fc := newFakeClock()
	baseWall := time.Date(2026, 1, 1, 0, 0, 30, 0, time.UTC)
	wall := func() time.Time { return baseWall }
	issued := vectorNow.Add(-30 * time.Second)

	// Delayed response: fetch_start recorded before send, response arrives
	// after the signed duration -> lease is already expired and never applied.
	store, _ := newStore(t, t.TempDir(), testPins(keyHP0, keyPT0))
	rev := &fakeRevoker{}
	var delay atomic.Int64
	delay.Store(int64(130 * time.Second))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		// Simulate transport delay on the suspend-inclusive monotonic clock.
		fc.Add(time.Duration(delay.Load()))
		env := buildEnvelope(t, HostPolicyPrefix, basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj}), keyHP0)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(env)
	}))
	defer srv.Close()
	m, al := managerForTest(t, srv.URL, store, fc, wall, 120*time.Second, rev)
	err := m.FetchOnce(t.Context())
	if !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("delayed fetch: got %v, want ErrLeaseExpired", err)
	}
	if m.Current() != nil {
		t.Fatal("delayed fetch installed a lease")
	}
	if !al.HasMatch("lease_expired", "") {
		t.Fatal("delayed fetch not audited")
	}

	// Non-canonical duration (> max_ttl), nonce mismatch, revision regression.
	cases := []struct {
		name    string
		payload func(nonce string) map[string]any
		want    string
	}{
		{"duration_too_long", func(nonce string) map[string]any {
			return basePayload(nonce, 5, issued, 121*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
		}, "invalid_duration"},
		{"duration_over_300", func(nonce string) map[string]any {
			return basePayload(nonce, 5, issued, 301*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
		}, "invalid_duration"},
		{"nonce_mismatch", func(nonce string) map[string]any {
			return basePayload("ffffffffffffffffffffffffffffffff", 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
		}, "nonce_mismatch"},
		{"revision_regression", func(nonce string) map[string]any {
			return basePayload(nonce, 4, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
		}, "revision_regression"},
		{"wrong_target", func(nonce string) map[string]any {
			p := basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
			p["target_id"] = "dev_other"
			return p
		}, "target_mismatch"},
		{"unknown_payload_field", func(nonce string) map[string]any {
			p := basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
			p["kid"] = "hp_k0"
			return p
		}, "unknown_field"},
		{"unknown_envelope_field", func(nonce string) map[string]any {
			p := basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj})
			p["unexpected"] = true
			return p
		}, "unknown_field"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc2 := newFakeClock()
			store2, _ := newStore(t, t.TempDir(), testPins(keyHP0, keyPT0))
			// Seed revision 5 in persisted state to test regression.
			if tc.name == "revision_regression" {
				st := store2.State()
				st.LastPolicyRevision = 5
				if _, err := store2.Commit(st); err != nil {
					t.Fatal(err)
				}
			}
			var srv2 *httptest.Server
			srv2 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nonce := r.URL.Query().Get("nonce")
				if tc.name == "unknown_envelope_field" {
					env := buildEnvelope(t, HostPolicyPrefix, tc.payload(nonce), keyHP0)
					var m map[string]any
					_ = json.Unmarshal(env, &m)
					m["extra"] = 1
					out, _ := json.Marshal(m)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(out)
					return
				}
				env := buildEnvelope(t, HostPolicyPrefix, tc.payload(nonce), keyHP0)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(env)
			}))
			defer srv2.Close()
			m2, al2 := managerForTest(t, srv2.URL, store2, fc2, wall, 120*time.Second, &fakeRevoker{})
			err := m2.FetchOnce(t.Context())
			if err == nil {
				t.Fatalf("expected rejection")
			}
			pe, ok := err.(*Error)
			if !ok {
				t.Fatalf("expected *Error, got %T %v", err, err)
			}
			if tc.name == "unknown_envelope_field" {
				// Extra top-level key in payload object -> unknown_field.
			}
			if pe.Code != tc.want {
				t.Fatalf("code = %s, want %s (%v)", pe.Code, tc.want, err)
			}
			if m2.Current() != nil {
				t.Fatal("rejected response installed a lease")
			}
			if !al2.HasMatch("policy_verification_failed", tc.want) {
				t.Fatalf("verification failure not audited with %s", tc.want)
			}
		})
	}
}

func TestNonSuspendInclusiveClockResumeFallback(t *testing.T) {
	fc := newFakeClock()
	fc.inclusive = false
	baseWall := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var wallNow atomic.Int64
	wallNow.Store(baseWall.Unix())
	wall := func() time.Time { return time.Unix(wallNow.Load(), 0).UTC() }
	issued := vectorNow.Add(-30 * time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		env := buildEnvelope(t, HostPolicyPrefix, basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj}), keyHP0)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(env)
	}))
	defer srv.Close()
	store, _ := newStore(t, t.TempDir(), testPins(keyHP0, keyPT0))
	rev := &fakeRevoker{}
	m, al := managerForTest(t, srv.URL, store, fc, wall, 120*time.Second, rev)
	if err := m.FetchOnce(t.Context()); err != nil {
		t.Fatalf("FetchOnce: %v", err)
	}
	if m.Current() == nil {
		t.Fatal("no lease")
	}
	// Simulate a suspend/resume on a platform whose clock excludes suspend:
	// wall time jumps an hour while the monotonic clock advances one second.
	wallNow.Add(3600)
	fc.Add(time.Second)
	m.CheckDeadline()
	if m.Current() != nil {
		t.Fatal("lease still valid after resume on a non-suspend-inclusive clock")
	}
	if rev.closeCount() == 0 {
		t.Fatal("CloseAll not called on resume fallback")
	}
	if !al.HasMatch("lease_expired", "resume_detected") {
		t.Fatalf("resume fallback not audited: %+v", al.Events())
	}
	// A fresh verified fetch restores authorization (wall clock corrected
	// after the simulated resume).
	wallNow.Store(baseWall.Add(125 * time.Second).Unix())
	if err := m.FetchOnce(t.Context()); err != nil {
		t.Fatalf("fetch after resume: %v", err)
	}
	if m.Current() == nil {
		t.Fatal("fresh lease not installed after resume refresh")
	}
}

func TestMonotonicClockAnomalyFailsClosed(t *testing.T) {
	fc := newFakeClock()
	wall := func() time.Time { return vectorNow }
	issued := vectorNow.Add(-30 * time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		env := buildEnvelope(t, HostPolicyPrefix, basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj}), keyHP0)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(env)
	}))
	defer srv.Close()
	store, _ := newStore(t, t.TempDir(), testPins(keyHP0, keyPT0))
	rev := &fakeRevoker{}
	m, al := managerForTest(t, srv.URL, store, fc, wall, 120*time.Second, rev)
	if err := m.FetchOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Monotonic clock moving backwards relative to fetch_start fails closed.
	fc.mu.Lock()
	fc.now = 0
	fc.mu.Unlock()
	if m.Current() != nil {
		t.Fatal("lease valid despite backwards monotonic clock")
	}
	if rev.closeCount() == 0 || !al.HasMatch("lease_expired", "clock_anomaly") {
		t.Fatalf("clock anomaly not handled fail-closed: %+v", al.Events())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDelayedResponseLateArrivalWithRealTransport(t *testing.T) {
	fc := newFakeClock()
	wall := func() time.Time { return vectorNow }
	issued := vectorNow.Add(-30 * time.Second)
	store, _ := newStore(t, t.TempDir(), testPins(keyHP0, keyPT0))
	rev := &fakeRevoker{}
	al := audit.New(nil, "dev_work_pc")
	m, err := NewManager(ManagerConfig{
		Origin: "https://internal.example", TargetID: "dev_work_pc", TargetName: "work-pc",
		MaxTTL: 120 * time.Second, Skew: 300 * time.Second, PollInterval: 15 * time.Second,
		Clock: fc, Now: wall, Audit: al, Revoker: rev,
		// Delay happens while the request is in flight; fetch_start (1s) was
		// recorded before sending, so deadline is 121s while now is 140s.
		Client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			fc.Add(139 * time.Second)
			nonce := r.URL.Query().Get("nonce")
			env := buildEnvelope(t, HostPolicyPrefix, basePayload(nonce, 5, issued, 120*time.Second, []KeyObject{keyHP0.obj}, []KeyObject{keyPT0.obj}), keyHP0)
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       ioNopCloser(env),
				Request:    r,
			}, nil
		})},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	err = m.FetchOnce(t.Context())
	if !errors.Is(err, ErrLeaseExpired) {
		t.Fatalf("late response: got %v, want ErrLeaseExpired", err)
	}
	if m.Current() != nil {
		t.Fatal("late response installed lease")
	}
	if !al.HasMatch("lease_expired", "lease_already_expired") && !al.HasMatch("lease_expired", "lease_expired") {
		t.Fatalf("late response not audited: %+v", al.Events())
	}
}

func TestSystemClock(t *testing.T) {
	c := SystemClock()
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		if !c.SuspendInclusive() {
			t.Fatalf("%s clock must be suspend-inclusive", runtime.GOOS)
		}
	}
	a, err := c.Elapsed()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	b, err := c.Elapsed()
	if err != nil {
		t.Fatal(err)
	}
	if b < a {
		t.Fatalf("clock went backwards: %s -> %s", a, b)
	}
	if runtime.GOOS == "windows" && c.Name() != "GetTickCount64" {
		t.Fatalf("windows clock = %s", c.Name())
	}
	if runtime.GOOS == "linux" && c.Name() != "CLOCK_BOOTTIME" {
		t.Fatalf("linux clock = %s", c.Name())
	}
}

func TestTicketVectors(t *testing.T) {
	vectors := loadVectors[ticketVector](t, "desktop-password.json")
	if len(vectors) != 5 {
		t.Fatalf("expected 5 ticket vectors, got %d", len(vectors))
	}
	for _, vec := range vectors {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			store, _ := newStore(t, t.TempDir(), vec.Pins)
			pre := store.State()
			var resp struct {
				Ticket struct {
					Payload struct {
						Challenge string `json:"challenge"`
					} `json:"payload"`
				} `json:"ticket"`
			}
			if err := json.Unmarshal(vec.Response, &resp); err != nil {
				t.Fatal(err)
			}
			tk, err := VerifyTicketResponse(vec.Response, pre, TicketExpect{
				TargetID:  "dev_work_pc",
				SourceID:  "dev_phone_a",
				Challenge: resp.Ticket.Payload.Challenge,
				Now:       time.Date(2026, 1, 1, 0, 0, 20, 0, time.UTC),
			})
			if vec.Expect.Accepted {
				if err != nil {
					t.Fatalf("expected accept, got %v", err)
				}
				if !reflect.DeepEqual(tk.AuthenticatedKids, vec.Expect.AuthenticatedKids) {
					t.Fatalf("auth kids = %v, want %v", tk.AuthenticatedKids, vec.Expect.AuthenticatedKids)
				}
				if len(vec.Expect.IgnoredWitnessKids) > 0 && !reflect.DeepEqual(tk.IgnoredWitnessKids, vec.Expect.IgnoredWitnessKids) {
					t.Fatalf("ignored = %v, want %v", tk.IgnoredWitnessKids, vec.Expect.IgnoredWitnessKids)
				}
				if len(vec.Expect.IgnoredUnpinned) > 0 && !reflect.DeepEqual(tk.IgnoredWitnessKids, vec.Expect.IgnoredUnpinned) {
					t.Fatalf("ignored unpinned = %v, want %v", tk.IgnoredWitnessKids, vec.Expect.IgnoredUnpinned)
				}
				if string(tk.SigningInput) != vec.SigningInputUTF8 {
					t.Fatalf("ticket signing input mismatch")
				}
				if !statesEqual(pre, store.State()) {
					t.Fatalf("ticket verification modified pins")
				}
				if tk.ExpiresTime.Sub(tk.IssuedTime) != 45*time.Second {
					t.Fatalf("ticket lifetime = %s", tk.ExpiresTime.Sub(tk.IssuedTime))
				}
			} else {
				if err == nil {
					t.Fatalf("expected rejection")
				}
				pe, ok := err.(*Error)
				if !ok {
					t.Fatalf("expected *Error, got %T %v", err, err)
				}
				if pe.Code != vec.Expect.Reason {
					t.Fatalf("code = %s, want %s (%v)", pe.Code, vec.Expect.Reason, err)
				}
				if vec.Expect.OffendingKid != "" && pe.Kid != vec.Expect.OffendingKid {
					t.Fatalf("offending kid = %q, want %q", pe.Kid, vec.Expect.OffendingKid)
				}
			}
		})
	}
}

func TestTicketRuntimeChecksAndExpiry(t *testing.T) {
	store, _ := newStore(t, t.TempDir(), testPins(keyPT0, keyPT1))
	now := time.Date(2026, 1, 1, 0, 0, 20, 0, time.UTC)
	challenge := strings.Repeat("ab", 32)
	payload := map[string]any{
		"v": 1, "source_id": "dev_phone_a", "target_id": "dev_work_pc", "challenge": challenge,
		"issued_at": "2026-01-01T00:00:00Z", "expires": "2026-01-01T00:00:45Z",
	}
	env := buildEnvelope(t, TicketPrefix, payload, keyPT0, keyPT1)
	response := append(append([]byte(`{"ticket":`), env...), []byte(`,"expires_at":"2026-01-01T00:00:45Z"}`)...)

	// Unknown witness signature is ignored.
	var parsed map[string]json.RawMessage
	_ = json.Unmarshal(env, &parsed)
	sigs := []map[string]any{}
	_ = json.Unmarshal(parsed["signatures"], &sigs)
	witness := map[string]any{"kid": keyPT2.kid, "signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(keyPT2.priv, append([]byte(TicketPrefix), canonjson.MustCanonical(mustMarshal(t, payload))...)))}
	sigs = append(sigs, witness)
	sigRaw, _ := json.Marshal(sigs)
	envWitness := []byte(`{"payload":` + string(parsed["payload"]) + `,"signatures":` + string(sigRaw) + `}`)
	responseWitness := append(append([]byte(`{"ticket":`), envWitness...), []byte(`,"expires_at":"2026-01-01T00:00:45Z"}`)...)
	tk, err := VerifyTicketResponse(responseWitness, store.State(), TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_phone_a", Challenge: challenge, Now: now})
	if err != nil {
		t.Fatalf("witness ticket: %v", err)
	}
	if len(tk.AuthenticatedKids) != 2 || len(tk.IgnoredWitnessKids) != 1 || tk.IgnoredWitnessKids[0] != "pt_k2" {
		t.Fatalf("witness handling wrong: %+v", tk)
	}
	// Wrong challenge, wrong source, wrong target, expired, wrong expires_at.
	bad := []struct {
		name string
		exp  TicketExpect
		code string
	}{
		{"challenge", TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_phone_a", Challenge: strings.Repeat("cd", 32), Now: now}, "challenge_mismatch"},
		{"source", TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_other", Challenge: challenge, Now: now}, "source_mismatch"},
		{"target", TicketExpect{TargetID: "dev_other", SourceID: "dev_phone_a", Challenge: challenge, Now: now}, "target_mismatch"},
		{"expired", TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_phone_a", Challenge: challenge, Now: time.Date(2026, 1, 1, 0, 0, 45, 1, time.UTC)}, "ticket_expired"},
	}
	for _, tc := range bad {
		_, err := VerifyTicketResponse(responseWitness, store.State(), tc.exp)
		if err == nil {
			t.Fatalf("%s: expected rejection", tc.name)
		}
		pe, ok := err.(*Error)
		if !ok || pe.Code != tc.code {
			t.Fatalf("%s: got %v, want code %s", tc.name, err, tc.code)
		}
	}
	// A ticket issued far in the future (verified with a key valid at that
	// earlier wall time) is rejected.
	envPT0 := buildEnvelope(t, TicketPrefix, payload, keyPT0)
	respPT0 := append(append([]byte(`{"ticket":`), envPT0...), []byte(`,"expires_at":"2026-01-01T00:00:45Z"}`)...)
	_, err = VerifyTicketResponse(respPT0, store.State(), TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_phone_a", Challenge: challenge, Now: time.Date(2025, 12, 31, 23, 50, 0, 0, time.UTC)})
	if err == nil {
		t.Fatalf("future ticket: expected rejection")
	}
	if pe, ok := err.(*Error); !ok || pe.Code != "ticket_in_future" {
		t.Fatalf("future ticket: got %v, want ticket_in_future", err)
	}
	// expires_at mismatch.
	mismatch := append(append([]byte(`{"ticket":`), envWitness...), []byte(`,"expires_at":"2026-01-01T00:00:46Z"}`)...)
	_, err = VerifyTicketResponse(mismatch, store.State(), TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_phone_a", Challenge: challenge, Now: now})
	if err == nil || !strings.Contains(err.Error(), "expires_mismatch") {
		t.Fatalf("expires mismatch: got %v", err)
	}
	// Unknown top-level field rejected.
	extra := append([]byte(`{"extra":1,`), response[1:]...)
	_, err = VerifyTicketResponse(extra, store.State(), TicketExpect{TargetID: "dev_work_pc", SourceID: "dev_phone_a", Challenge: challenge, Now: now})
	if err == nil {
		t.Fatalf("expected unknown field rejection")
	}
	// Ticket signatures never add keys to pins.
	if len(store.State().PasswordTicketKeys) != 2 {
		t.Fatalf("pins changed after ticket verification")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ioNopCloser(b []byte) io.ReadCloser {
	return io.NopCloser(bytes.NewReader(b))
}
