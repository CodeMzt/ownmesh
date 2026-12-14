// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

type targetCertVector struct {
	ID                 string          `json:"id"`
	Description        string          `json:"description"`
	Document           json.RawMessage `json:"document"`
	CanonicalDocument  string          `json:"canonical_document"`
	SigningInputUTF8   string          `json:"signing_input_utf8"`
	SigningInputSHA256 string          `json:"signing_input_sha256_hex"`
	Kid                string          `json:"kid"`
	PublicKey          string          `json:"public_key"`
	Signature          string          `json:"signature"`
	Expect             json.RawMessage `json:"expect"`
}

func TestTargetCertificateVectors(t *testing.T) {
	var f struct {
		Vectors []targetCertVector `json:"vectors"`
	}
	readVectorFile(t, "target-certificate.json", &f)
	keys := loadTestKeys(t)
	now := mustParseTime(t, "2026-02-01T00:00:00Z")
	for _, vec := range f.Vectors {
		t.Run(vec.ID, func(t *testing.T) {
			docMap := cloneJSONMap(t, vec.Document)
			cert, e := ParseTargetCertificate(docMap)
			if e != nil {
				t.Fatalf("ParseTargetCertificate: %v", e)
			}
			if string(cert.Canonical) != vec.CanonicalDocument {
				t.Fatalf("canonical document mismatch:\n got %s\nwant %s", cert.Canonical, vec.CanonicalDocument)
			}
			signIn := string(SigningInput(PrefixTargetCert, cert.Canonical))
			if signIn != vec.SigningInputUTF8 {
				t.Fatalf("signing input mismatch")
			}
			sum := sha256.Sum256([]byte(signIn))
			if hex.EncodeToString(sum[:]) != vec.SigningInputSHA256 {
				t.Fatalf("signing input sha256 mismatch")
			}
			var expect struct {
				Valid         bool   `json:"valid"`
				TargetID      string `json:"target_id"`
				Revision      int64  `json:"revision"`
				CertificateID string `json:"certificate_id"`
				SignerPurpose string `json:"signer_purpose"`
			}
			if err := json.Unmarshal(vec.Expect, &expect); err != nil {
				t.Fatal(err)
			}
			if expect.TargetID != cert.TargetID || expect.Revision != int64(cert.Revision) || expect.CertificateID != cert.CertificateID {
				t.Fatalf("parsed certificate does not match vector expect: %+v vs %+v", cert, expect)
			}
			tk := keys[vec.Kid]
			kb := tk.authority(t, StatusActive)
			if kb.PublicKey != vec.PublicKey {
				t.Fatalf("test key public key mismatch")
			}
			sigRaw, derr := DecodeBase64URL(vec.Signature, ed25519.SignatureSize)
			if derr != nil {
				t.Fatalf("signature decode: %v", derr)
			}
			if _, verr := VerifyCertificateSignature(cert, vec.Kid, sigRaw, map[string]KeyBinding{vec.Kid: kb}, now); verr != nil {
				t.Fatalf("certificate signature rejected: %v", verr)
			}
			// verify_only may verify unexpired certificates; next/retired may not.
			vo := tk.authority(t, StatusVerifyOnly)
			if _, verr := VerifyCertificateSignature(cert, vec.Kid, sigRaw, map[string]KeyBinding{vec.Kid: vo}, now); verr != nil {
				t.Fatalf("verify_only rejected valid certificate: %v", verr)
			}
			for _, st := range []string{StatusNext, StatusRetired} {
				k := tk.authority(t, st)
				_, verr := VerifyCertificateSignature(cert, vec.Kid, sigRaw, map[string]KeyBinding{vec.Kid: k}, now)
				mustCode(t, verr, CodeCertificateSignerInvalid)
			}
			// Tampered field fails.
			tampered := cloneJSONMap(t, vec.Document)
			tampered["addresses"] = []any{"100.64.0.11"}
			tc, e := ParseTargetCertificate(tampered)
			if e != nil {
				t.Fatalf("tampered parse: %v", e)
			}
			_, verr := VerifyCertificateSignature(tc, vec.Kid, sigRaw, map[string]KeyBinding{vec.Kid: kb}, now)
			mustCode(t, verr, CodeInvalidCertificate)
			// Expired certificate fails.
			_, verr = VerifyCertificateSignature(cert, vec.Kid, sigRaw, map[string]KeyBinding{vec.Kid: kb}, mustParseTime(t, "2026-07-01T00:00:00Z"))
			mustCode(t, verr, CodeCertificateExpired)
		})
	}
}

func TestTargetCertificateNegative(t *testing.T) {
	var f struct {
		Vectors []targetCertVector `json:"vectors"`
	}
	readVectorFile(t, "target-certificate.json", &f)
	base := cloneJSONMap(t, f.Vectors[0].Document)

	cases := []struct {
		name   string
		mutate func(m map[string]any)
		code   string
	}{
		{"version", func(m map[string]any) { m["v"] = int64(2) }, CodeInvalidCertificate},
		{"revision zero", func(m map[string]any) { m["revision"] = int64(0) }, CodeInvalidCertificate},
		{"revision negative", func(m map[string]any) { m["revision"] = int64(-1) }, CodeInvalidCertificate},
		{"certificate id uppercase", func(m map[string]any) { m["certificate_id"] = "9F2C1D7A4B6E8F0A1C3D5E7F9B2A4C6D" }, CodeInvalidCertificate},
		{"certificate id short", func(m map[string]any) { m["certificate_id"] = "9f2c" }, CodeInvalidCertificate},
		{"certificate id numeric", func(m map[string]any) { m["certificate_id"] = int64(123) }, CodeInvalidCertificate},
		{"transport", func(m map[string]any) { m["transport"] = "telnet" }, CodeInvalidCertificate},
		{"fingerprint", func(m map[string]any) { m["ssh_host_fingerprint"] = "MD5:abc" }, CodeInvalidCertificate},
		{"address", func(m map[string]any) { m["addresses"] = []any{"not-an-ip"} }, CodeInvalidCertificate},
		{"empty addresses", func(m map[string]any) { m["addresses"] = []any{} }, CodeInvalidCertificate},
		{"validity order", func(m map[string]any) { m["not_after"] = m["not_before"] }, CodeInvalidCertificate},
		{"validity too long", func(m map[string]any) { m["not_after"] = "2027-01-01T00:00:00Z" }, CodeInvalidCertificate},
		{"unknown field", func(m map[string]any) { m["name"] = "work-pc" }, CodeUnknownField},
		{"device_id instead of target_id", func(m map[string]any) { m["device_id"] = m["target_id"]; delete(m, "target_id") }, CodeInvalidCertificate},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := CanonicalClone(base).(map[string]any)
			c.mutate(m)
			_, e := ParseTargetCertificate(m)
			if e == nil {
				t.Fatalf("expected rejection")
			}
			if e.Code != c.code {
				t.Fatalf("code = %s, want %s", e.Code, c.code)
			}
		})
	}
	// Revision above 2^53-1 is rejected during strict JSON parsing.
	raw := []byte(`{"v":1,"target_id":"dev_work_pc","addresses":["100.64.0.10"],"transport":"exchange","ssh_host_fingerprint":"SHA256:esqOr1izuomIuejyf9GUEWNgWTw1ZaxCHkV6uq39rIU=","not_before":"2026-01-01T00:00:00Z","not_after":"2026-06-30T00:00:00Z","revision":9007199254740992,"certificate_id":"9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d"}`)
	_, err := ParseJSON(raw)
	mustCode(t, err, CodeIntegerOutOfRange)
	if !ValidCertificateID("9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d") {
		t.Fatal("valid certificate id rejected")
	}
	// Valid 180-day certificate is accepted.
	two := cloneJSONMap(t, f.Vectors[0].Document)
	two["not_after"] = "2026-06-30T00:00:00Z"
	if _, e := ParseTargetCertificate(two); e != nil {
		t.Fatalf("180-day certificate rejected: %v", e)
	}
}
