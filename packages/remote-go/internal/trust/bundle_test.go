// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type bundleVector struct {
	ID                           string          `json:"id"`
	Description                  string          `json:"description"`
	Bundle                       json.RawMessage `json:"bundle"`
	CanonicalSignedBundle        string          `json:"canonical_signed_bundle"`
	CanonicalSignedBundleBytes   int             `json:"canonical_signed_bundle_bytes"`
	CanonicalSignedBundleSHA256  string          `json:"canonical_signed_bundle_sha256"`
	SigningInputWithoutSignature string          `json:"signing_input_without_signature"`
	SigningInputSHA256Hex        string          `json:"signing_input_sha256_hex"`
	Fingerprint                  string          `json:"fingerprint"`
	FingerprintDisplay           string          `json:"fingerprint_display"`
	Locator                      string          `json:"locator"`
	LocatorBytes                 int             `json:"locator_bytes"`
	SignerKid                    string          `json:"signer_kid"`
	SignerStatus                 string          `json:"signer_status"`
	Expect                       json.RawMessage `json:"expect"`
}

type bootstrapFile struct {
	Vectors  []bundleVector `json:"vectors"`
	Locators struct {
		Valid []struct {
			ID      string          `json:"id"`
			Locator string          `json:"locator"`
			Expect  json.RawMessage `json:"expect"`
		} `json:"valid"`
		Invalid []struct {
			ID      string          `json:"id"`
			Locator string          `json:"locator"`
			Expect  json.RawMessage `json:"expect"`
		} `json:"invalid"`
	} `json:"locators"`
}

func loadBootstrap(t *testing.T) bootstrapFile {
	t.Helper()
	var f bootstrapFile
	readVectorFile(t, "bootstrap.json", &f)
	if len(f.Vectors) == 0 {
		t.Fatal("no bootstrap vectors")
	}
	return f
}

func bundleIssuedAt(t *testing.T, bundleRaw []byte) time.Time {
	t.Helper()
	var m struct {
		IssuedAt string `json:"issued_at"`
	}
	if err := json.Unmarshal(bundleRaw, &m); err != nil {
		t.Fatalf("bundle issued_at: %v", err)
	}
	return mustParseTime(t, m.IssuedAt)
}

func TestBootstrapVectors(t *testing.T) {
	f := loadBootstrap(t)
	for _, vec := range f.Vectors {
		t.Run(vec.ID, func(t *testing.T) {
			now := bundleIssuedAt(t, vec.Bundle).Add(time.Second)
			b, err := VerifyBundle(vec.Bundle, BundleOptions{Now: now})
			if err != nil {
				t.Fatalf("VerifyBundle: %v", err)
			}
			if string(b.CanonicalSigned) != vec.CanonicalSignedBundle {
				t.Fatalf("canonical signed bundle mismatch:\n got %s\nwant %s", b.CanonicalSigned, vec.CanonicalSignedBundle)
			}
			if len(b.CanonicalSigned) != vec.CanonicalSignedBundleBytes {
				t.Fatalf("bundle bytes = %d, want %d", len(b.CanonicalSigned), vec.CanonicalSignedBundleBytes)
			}
			if len(b.CanonicalSigned) > BundleMaxBytes {
				t.Fatalf("bundle exceeds 8192 bytes")
			}
			if b.SHA256 != vec.CanonicalSignedBundleSHA256 {
				t.Fatalf("sha256 = %s, want %s", b.SHA256, vec.CanonicalSignedBundleSHA256)
			}
			if string(b.SigningInput) != vec.SigningInputWithoutSignature {
				t.Fatalf("signing input mismatch")
			}
			if b.Fingerprint != vec.Fingerprint {
				t.Fatalf("fingerprint = %s, want %s", b.Fingerprint, vec.Fingerprint)
			}
			if b.FingerprintDisplay != vec.FingerprintDisplay {
				t.Fatalf("fingerprint display = %s, want %s", b.FingerprintDisplay, vec.FingerprintDisplay)
			}
			if b.SignerKid != vec.SignerKid || b.SignerStatus != vec.SignerStatus {
				t.Fatalf("signer = %s/%s, want %s/%s", b.SignerKid, b.SignerStatus, vec.SignerKid, vec.SignerStatus)
			}
			loc, lerr := BuildLocator(b.PortalOrigin, b.BootstrapID, b.Fingerprint)
			if lerr != nil {
				t.Fatalf("BuildLocator: %v", lerr)
			}
			if loc != vec.Locator {
				t.Fatalf("locator = %s, want %s", loc, vec.Locator)
			}
			if len(loc) != vec.LocatorBytes {
				t.Fatalf("locator bytes = %d, want %d", len(loc), vec.LocatorBytes)
			}
			parsed, perr := ParseLocator(vec.Locator)
			if perr != nil {
				t.Fatalf("ParseLocator: %v", perr)
			}
			if verr := VerifyLocatorBundle(parsed, b); verr != nil {
				t.Fatalf("VerifyLocatorBundle: %v", verr)
			}
			if b.Purpose == "reauth" && b.MembershipKey != "" {
				t.Fatalf("reauth bundle carries membership_key")
			}
			if b.Device.Kind == "proxy_only" && b.HeadscaleURL != "" {
				t.Fatalf("proxy_only bundle carries headscale_url")
			}
			// Initial trust seeds only active/retiring/next keys.
			st := TrustStateFromBundle(b)
			for _, k := range st.Keys {
				switch k.Status {
				case StatusActive, StatusRetiring, StatusNext:
				default:
					t.Fatalf("bundle seeded ineligible key status %s", k.Status)
				}
			}
			pins := PinStateFromBundle(b)
			if len(pins.HostPolicyKeys) != len(b.HostPolicyKeys) || len(pins.PasswordTicketKeys) != len(b.PasswordTicketKeys) {
				t.Fatalf("pin seed mismatch")
			}
			// Pin state learned from the bundle round-trips.
			raw, merr := MarshalPinState(pins)
			if merr != nil {
				t.Fatal(merr)
			}
			if _, uerr := UnmarshalPinState(raw); uerr != nil {
				t.Fatalf("bundle pin state does not round-trip: %v", uerr)
			}
		})
	}
}

func TestLocatorVectors(t *testing.T) {
	f := loadBootstrap(t)
	for _, v := range f.Locators.Valid {
		t.Run("valid_"+v.ID, func(t *testing.T) {
			loc, err := ParseLocator(v.Locator)
			if err != nil {
				t.Fatalf("valid locator rejected: %v", err)
			}
			var e struct {
				Valid       bool   `json:"valid"`
				S           string `json:"s"`
				B           string `json:"b"`
				F           string `json:"f"`
				Bytes       int    `json:"bytes"`
				Development bool   `json:"development_only"`
			}
			if err := json.Unmarshal(v.Expect, &e); err != nil {
				t.Fatal(err)
			}
			if !e.Valid || loc.PortalOrigin != e.S || loc.BootstrapID != e.B || loc.Fingerprint != e.F || loc.Bytes != e.Bytes || loc.Development != e.Development {
				t.Fatalf("parsed locator mismatch: %+v vs %+v", loc, e)
			}
			rebuilt, berr := BuildLocator(loc.PortalOrigin, loc.BootstrapID, loc.Fingerprint)
			if berr != nil || rebuilt != v.Locator {
				t.Fatalf("BuildLocator roundtrip failed: %q %v", rebuilt, berr)
			}
		})
	}
	for _, v := range f.Locators.Invalid {
		t.Run("invalid_"+v.ID, func(t *testing.T) {
			_, err := ParseLocator(v.Locator)
			if err == nil {
				t.Fatalf("invalid locator accepted: %s", v.Locator)
			}
			var e struct {
				Valid bool   `json:"valid"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(v.Expect, &e); err != nil {
				t.Fatal(err)
			}
			if e.Valid {
				t.Fatalf("fixture marked valid")
			}
			if err.Code != e.Error {
				t.Fatalf("error = %s, want %s (%v)", err.Code, e.Error, err)
			}
		})
	}
}

func TestBundleTamperAndBinding(t *testing.T) {
	f := loadBootstrap(t)
	vec := f.Vectors[0]
	now := bundleIssuedAt(t, vec.Bundle).Add(time.Second)

	base, err := VerifyBundle(vec.Bundle, BundleOptions{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("modified signed field fails signature", func(t *testing.T) {
		bundle := cloneJSONMap(t, vec.Bundle)
		bundle["device"].(map[string]any)["name"] = "workstation-2"
		// Keep the old signature.
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBootstrapSignature)
	})
	t.Run("wrong signature fails", func(t *testing.T) {
		bundle := cloneJSONMap(t, vec.Bundle)
		bundle["signature"] = EncodeBase64URL(make([]byte, 64))
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBootstrapSignature)
	})
	t.Run("signer status must be active or retiring", func(t *testing.T) {
		k0 := testKeyFromVector(t, "ta_k0")
		bundle := cloneJSONMap(t, vec.Bundle)
		for _, raw := range bundle["authority_keys"].([]any) {
			km := raw.(map[string]any)
			if km["kid"] == "ta_k0" {
				km["status"] = StatusNext
			}
		}
		unsigned := make(map[string]any)
		for k, v := range bundle {
			if k != "signature" {
				unsigned[k] = v
			}
		}
		uc, _ := EncodeCanonical(unsigned)
		bundle["signature"] = EncodeBase64URL(ed25519.Sign(k0.seed(t), uc))
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBootstrapSignature)
	})
	t.Run("unknown field rejected", func(t *testing.T) {
		bundle := cloneJSONMap(t, vec.Bundle)
		bundle["extra"] = true
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBundleInvalid)
	})
	t.Run("over 8192 bytes rejected", func(t *testing.T) {
		big := append(append([]byte{}, vec.Bundle...), []byte(strings.Repeat(" ", 9000))...)
		_, err := VerifyBundle(big, BundleOptions{Now: now})
		mustCode(t, err, CodeBundleInvalid)
	})
	t.Run("expired and future rejected", func(t *testing.T) {
		exp := mustParseTime(t, base.Expires)
		_, err := VerifyBundle(vec.Bundle, BundleOptions{Now: exp})
		mustCode(t, err, CodeBundleInvalid)
		_, err = VerifyBundle(vec.Bundle, BundleOptions{Now: now.Add(-10 * time.Minute)})
		mustCode(t, err, CodeBundleInvalid)
		_, err = VerifyBundle(vec.Bundle, BundleOptions{Now: time.Time{}})
		mustCode(t, err, CodeBundleInvalid)
	})
	t.Run("duplicate JSON key rejected", func(t *testing.T) {
		raw := strings.Replace(string(vec.CanonicalSignedBundle), `"v":1`, `"v":1,"v":1`, 1)
		_, err := VerifyBundle([]byte(raw), BundleOptions{Now: now})
		mustCode(t, err, CodeDuplicateKey)
	})
	t.Run("missing membership key rejected", func(t *testing.T) {
		bundle := cloneJSONMap(t, vec.Bundle)
		delete(bundle, "membership_key")
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBundleInvalid)
	})
	t.Run("origins must be distinct", func(t *testing.T) {
		bundle := cloneJSONMap(t, vec.Bundle)
		bundle["origin"] = bundle["portal_origin"]
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBundleInvalid)
	})
	t.Run("headscale_url must be https", func(t *testing.T) {
		bundle := cloneJSONMap(t, vec.Bundle)
		bundle["headscale_url"] = "http://127.0.0.1:8080"
		raw, _ := EncodeCanonical(bundle)
		_, err := VerifyBundle(raw, BundleOptions{Now: now})
		mustCode(t, err, CodeBundleInvalid)
	})
	t.Run("locator binding mismatch", func(t *testing.T) {
		other := f.Vectors[1]
		otherBundle, err := VerifyBundle(other.Bundle, BundleOptions{Now: bundleIssuedAt(t, other.Bundle).Add(time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		loc, _ := ParseLocator(vec.Locator)
		if err := VerifyLocatorBundle(loc, otherBundle); err == nil {
			t.Fatal("mismatched bootstrap_id accepted")
		} else if CodeOf(err) != CodeBindingMismatch {
			t.Fatalf("binding error = %v", err)
		}
		badLoc := *loc
		badLoc.Fingerprint = strings.Repeat("0", 64)
		if err := VerifyLocatorBundle(&badLoc, base); CodeOf(err) != CodeFingerprintMismatch {
			t.Fatalf("fingerprint error = %v", err)
		}
	})
	t.Run("locator canonical checks", func(t *testing.T) {
		loc, _ := ParseLocator(vec.Locator)
		httpLoc, berr := BuildLocator("http://127.0.0.1:8080", loc.BootstrapID, loc.Fingerprint)
		if berr != nil {
			t.Fatal(berr)
		}
		parsed, perr := ParseLocator(httpLoc)
		if perr != nil || !parsed.Development || parsed.PortalOrigin != "http://127.0.0.1:8080" {
			t.Fatalf("loopback dev locator rejected: %v %+v", perr, parsed)
		}
		if _, berr := BuildLocator("https://mesh.example.test/", loc.BootstrapID, loc.Fingerprint); berr == nil {
			t.Fatal("invalid origin accepted by BuildLocator")
		}
	})
}
