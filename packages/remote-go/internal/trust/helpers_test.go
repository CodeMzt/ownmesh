// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"ownmesh/remote-go/internal/vectors"
)

type testKey struct {
	Kid       string `json:"kid"`
	Purpose   string `json:"purpose"`
	PublicKey string `json:"public_key"`
	SeedHex   string `json:"seed_hex"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

func loadTestKeys(t *testing.T) map[string]testKey {
	t.Helper()
	raw := vectors.Read("test-keys.json")
	var f struct {
		Keys []testKey `json:"keys"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("test-keys.json: %v", err)
	}
	out := make(map[string]testKey, len(f.Keys))
	for _, k := range f.Keys {
		out[k.Kid] = k
	}
	return out
}

func (k testKey) seed(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	b, err := hex.DecodeString(k.SeedHex)
	if err != nil || len(b) != ed25519.SeedSize {
		t.Fatalf("bad seed for %s", k.Kid)
	}
	priv := ed25519.NewKeyFromSeed(b)
	pub := priv.Public().(ed25519.PublicKey)
	if EncodeBase64URL(pub) != k.PublicKey {
		t.Fatalf("seed/public mismatch for %s", k.Kid)
	}
	return priv
}

func (k testKey) authority(t *testing.T, status string) KeyBinding {
	t.Helper()
	return KeyBinding{
		Kid: k.Kid, Purpose: PurposeTargetAuthority, PublicKey: k.PublicKey,
		NotBefore: k.NotBefore, NotAfter: k.NotAfter, Status: status,
	}
}

func (k testKey) plain(t *testing.T, purpose string) KeyBinding {
	t.Helper()
	return KeyBinding{
		Kid: k.Kid, Purpose: purpose, PublicKey: k.PublicKey,
		NotBefore: k.NotBefore, NotAfter: k.NotAfter,
	}
}

// signEnvelope builds `{payload, signatures}` signed by the given test keys.
func signEnvelope(t *testing.T, payload map[string]any, prefix string, signers ...testKey) []byte {
	t.Helper()
	canon, err := EncodeCanonical(payload)
	if err != nil {
		t.Fatalf("canonical payload: %v", err)
	}
	input := SigningInput(prefix, canon)
	sigs := make([]any, 0, len(signers))
	for _, s := range signers {
		sig := ed25519.Sign(s.seed(t), input)
		sigs = append(sigs, map[string]any{"kid": s.Kid, "signature": EncodeBase64URL(sig)})
	}
	env := map[string]any{"payload": payload, "signatures": sigs}
	out, err := EncodeCanonical(env)
	if err != nil {
		t.Fatalf("canonical envelope: %v", err)
	}
	return out
}

func mustParseTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := ParseTimestamp(s)
	if err != nil {
		t.Fatalf("timestamp %q: %v", s, err)
	}
	return tm
}

func mustCanonicalJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := EncodeCanonical(v)
	if err != nil {
		t.Fatalf("EncodeCanonical: %v", err)
	}
	return b
}

func readVectorFile(t *testing.T, name string, out any) {
	t.Helper()
	raw, err := os.ReadFile(vectors.Path(name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("unmarshal %s: %v", name, err)
	}
}

func expectMap(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("expect decode: %v", err)
	}
	return m
}

func cloneJSONMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	v, err := ParseJSON(raw)
	if err != nil {
		t.Fatalf("parse json: %v", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected JSON object, got %T", v)
	}
	return CanonicalClone(obj).(map[string]any)
}

func asStringSlice(t *testing.T, v any) []string {
	t.Helper()
	arr, ok := v.([]any)
	if !ok {
		t.Fatalf("expected array, got %T", v)
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok {
			t.Fatalf("expected string element, got %T", x)
		}
		out = append(out, s)
	}
	return out
}

func stringsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mustCode(t *testing.T, err error, want string) *Error {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", want)
	}
	te, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected *Error %q, got %T: %v", want, err, err)
	}
	if te.Code != want {
		t.Fatalf("expected code %q, got %q (%v)", want, te.Code, err)
	}
	return te
}
