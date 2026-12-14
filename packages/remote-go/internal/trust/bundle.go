// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
)

var (
	base64url43Re  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	base64urlSigRe = regexp.MustCompile(`^[A-Za-z0-9_-]{86}$`)
	semverRe       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	instanceIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	membershipRe   = regexp.MustCompile(`^[!-~]{8,256}$`)
	base64urlAnyRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// BundleDevice is the device block of a bootstrap bundle.
type BundleDevice struct {
	ID   string
	Name string
	Kind string
}

// BundleDNSRule is one signed DNS rule.
type BundleDNSRule struct {
	Name    string
	Address string
}

// Bundle is a verified bootstrap bundle together with its canonical bytes.
type Bundle struct {
	Raw                map[string]any
	V                  int
	Purpose            string
	InstanceID         string
	HeadscaleURL       string
	Origin             string
	PortalOrigin       string
	InternalOrigin     string
	SubscriptionURL    string
	Token              string
	MembershipKey      string
	Device             BundleDevice
	AuthorityKeys      []KeyBinding
	HostPolicyKeys     []KeyBinding
	PasswordTicketKeys []KeyBinding
	DNSRules           []BundleDNSRule
	ControlCA          string
	BootstrapID        string
	IssuedAt           string
	Expires            string
	Signature          string
	HasDNSRules        bool
	HasControlCA       bool
	HasMetadata        bool
	CanonicalUnsigned  []byte
	CanonicalSigned    []byte
	SigningInput       []byte
	SHA256             string
	Fingerprint        string
	FingerprintDisplay string
	SignerKid          string
	SignerStatus       string
}

// BundleOptions controls bundle time validation. Now is required.
type BundleOptions struct {
	Now time.Time
}

// FingerprintDisplay renders the first 16 bytes of the fingerprint as 8 groups
// of 4 uppercase hex characters.
func FingerprintDisplay(fingerprint string) string {
	if len(fingerprint) < 32 {
		return ""
	}
	up := strings.ToUpper(fingerprint[:32])
	var b strings.Builder
	for i := 0; i < 32; i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(up[i : i+4])
	}
	return b.String()
}

// VerifyBundle validates a bootstrap bundle strictly (schema, semantics,
// signature under an included active/retiring authority key, 8 KiB bound,
// time window, and fingerprint).
func VerifyBundle(data []byte, opts BundleOptions) (*Bundle, error) {
	if len(data) > BundleMaxBytes {
		return nil, newError(CodeBundleInvalid, "bundle exceeds %d bytes", BundleMaxBytes)
	}
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	obj, e := asObject(v, CodeBundleInvalid)
	if e != nil {
		return nil, e
	}
	allowed := []string{"v", "purpose", "instance_id", "headscale_url", "origin", "portal_origin", "internal_origin",
		"subscription_url", "token", "membership_key", "device", "authority_keys", "host_policy_keys",
		"password_ticket_keys", "dns_rules", "control_ca", "bootstrap_id", "issued_at", "expires", "signature", "metadata"}
	if e := rejectUnknownFields(obj, allowed...); e != nil {
		e.Code = CodeBundleInvalid
		return nil, e
	}
	required := []string{"v", "purpose", "instance_id", "origin", "portal_origin", "internal_origin",
		"subscription_url", "token", "device", "authority_keys", "host_policy_keys", "password_ticket_keys",
		"bootstrap_id", "issued_at", "expires", "signature"}
	if e := requireFields(obj, required, CodeBundleInvalid); e != nil {
		return nil, e
	}
	b := &Bundle{Raw: obj}
	ver, e := asInt(obj["v"], CodeBundleInvalid)
	if e != nil || ver != 1 {
		return nil, newError(CodeBundleInvalid, "bundle v must be 1")
	}
	b.V = 1
	b.Purpose, e = asString(obj["purpose"], CodeBundleInvalid)
	if e != nil || (b.Purpose != "enroll" && b.Purpose != "reauth") {
		return nil, newError(CodeBundleInvalid, "purpose must be enroll or reauth")
	}
	b.InstanceID, e = asString(obj["instance_id"], CodeBundleInvalid)
	if e != nil || !instanceIDRe.MatchString(b.InstanceID) {
		return nil, newError(CodeBundleInvalid, "invalid instance_id")
	}
	// Device
	dobj, e := asObject(obj["device"], CodeBundleInvalid)
	if e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(dobj, "id", "name", "kind"); e != nil {
		e.Code = CodeBundleInvalid
		return nil, e
	}
	if e := requireFields(dobj, []string{"id", "name", "kind"}, CodeBundleInvalid); e != nil {
		return nil, e
	}
	b.Device.ID, e = asString(dobj["id"], CodeBundleInvalid)
	if e != nil || !deviceIDPattern.MatchString(b.Device.ID) {
		return nil, newError(CodeBundleInvalid, "invalid device.id")
	}
	b.Device.Name, e = asString(dobj["name"], CodeBundleInvalid)
	if e != nil || !deviceNamePattern.MatchString(b.Device.Name) {
		return nil, newError(CodeBundleInvalid, "invalid device.name")
	}
	b.Device.Kind, e = asString(dobj["kind"], CodeBundleInvalid)
	if e != nil {
		return nil, e
	}
	switch b.Device.Kind {
	case "client", "target", "infrastructure", "proxy_only":
	default:
		return nil, newError(CodeBundleInvalid, "invalid device.kind")
	}

	// Origins
	b.Origin, e = asString(obj["origin"], CodeBundleInvalid)
	if e != nil || !IsCanonicalOrigin(b.Origin) {
		return nil, newError(CodeBundleInvalid, "invalid origin")
	}
	b.PortalOrigin, e = asString(obj["portal_origin"], CodeBundleInvalid)
	if e != nil || !IsCanonicalOrigin(b.PortalOrigin) {
		return nil, newError(CodeBundleInvalid, "invalid portal_origin")
	}
	b.InternalOrigin, e = asString(obj["internal_origin"], CodeBundleInvalid)
	if e != nil || !IsCanonicalOrigin(b.InternalOrigin) {
		return nil, newError(CodeBundleInvalid, "invalid internal_origin")
	}
	_, hasHeadscale := obj["headscale_url"]
	if b.Device.Kind == "proxy_only" {
		if hasHeadscale {
			return nil, newError(CodeBundleInvalid, "headscale_url must be absent for proxy_only devices")
		}
	} else {
		if !hasHeadscale {
			return nil, newError(CodeBundleInvalid, "headscale_url is required for overlay devices")
		}
		b.HeadscaleURL, e = asString(obj["headscale_url"], CodeBundleInvalid)
		if e != nil || !IsHTTPSOrigin(b.HeadscaleURL) {
			return nil, newError(CodeBundleInvalid, "headscale_url must be a canonical https origin")
		}
	}
	origins := []string{b.Origin, b.PortalOrigin, b.InternalOrigin}
	if hasHeadscale {
		origins = append(origins, b.HeadscaleURL)
	}
	for i := 0; i < len(origins); i++ {
		for j := i + 1; j < len(origins); j++ {
			if origins[i] == origins[j] {
				return nil, newError(CodeBundleInvalid, "bundle origins must be distinct")
			}
		}
	}

	// Token and subscription URL
	b.Token, e = asString(obj["token"], CodeBundleInvalid)
	if e != nil || !base64url43Re.MatchString(b.Token) {
		return nil, newError(CodeBundleInvalid, "invalid token")
	}
	if _, derr := DecodeBase64URL(b.Token, 32); derr != nil {
		return nil, newError(CodeBundleInvalid, "token is not canonical base64url")
	}
	b.SubscriptionURL, e = asString(obj["subscription_url"], CodeBundleInvalid)
	if e != nil {
		return nil, e
	}
	prefix := b.PortalOrigin + "/sub/"
	if len(b.SubscriptionURL) > 512 || !strings.HasPrefix(b.SubscriptionURL, prefix) {
		return nil, newError(CodeBundleInvalid, "subscription_url must be on portal_origin ending in /sub/{token}")
	}
	urlToken := strings.TrimPrefix(b.SubscriptionURL, prefix)
	if !base64url43Re.MatchString(urlToken) || urlToken != b.Token {
		return nil, newError(CodeBundleInvalid, "subscription_url token must equal token")
	}

	// Membership key rules
	mkVal, hasMK := obj["membership_key"]
	overlayEnroll := b.Purpose == "enroll" && b.Device.Kind != "proxy_only"
	if overlayEnroll && !hasMK {
		return nil, newError(CodeBundleInvalid, "membership_key is required for overlay enroll bundles")
	}
	if !overlayEnroll && hasMK {
		return nil, newError(CodeBundleInvalid, "membership_key must be absent for reauth and proxy_only bundles")
	}
	if hasMK {
		b.MembershipKey, e = asString(mkVal, CodeBundleInvalid)
		if e != nil || !membershipRe.MatchString(b.MembershipKey) {
			return nil, newError(CodeBundleInvalid, "invalid membership_key")
		}
	}

	// Keys
	akeys, e := ParseAuthorityKeys(obj["authority_keys"])
	if e != nil {
		return nil, e
	}
	if len(akeys) == 0 || len(akeys) > 16 {
		return nil, newError(CodeBundleInvalid, "authority_keys must contain 1..16 keys")
	}
	b.AuthorityKeys = akeys
	hkeys, e := ParsePlainKeys(obj["host_policy_keys"], PurposeHostPolicy)
	if e != nil {
		return nil, e
	}
	if len(hkeys) == 0 || len(hkeys) > 16 {
		return nil, newError(CodeBundleInvalid, "host_policy_keys must contain 1..16 keys")
	}
	b.HostPolicyKeys = hkeys
	pkeys, e := ParsePlainKeys(obj["password_ticket_keys"], PurposePasswordTicket)
	if e != nil {
		return nil, e
	}
	if len(pkeys) == 0 || len(pkeys) > 16 {
		return nil, newError(CodeBundleInvalid, "password_ticket_keys must contain 1..16 keys")
	}
	b.PasswordTicketKeys = pkeys

	// Optional DNS rules
	if dv, ok := obj["dns_rules"]; ok {
		b.HasDNSRules = true
		arr, e := asArray(dv, CodeBundleInvalid)
		if e != nil {
			return nil, e
		}
		if len(arr) == 0 || len(arr) > 32 {
			return nil, newError(CodeBundleInvalid, "dns_rules must contain 1..32 entries")
		}
		for _, item := range arr {
			ro, e := asObject(item, CodeBundleInvalid)
			if e != nil {
				return nil, e
			}
			if e := rejectUnknownFields(ro, "name", "address"); e != nil {
				e.Code = CodeBundleInvalid
				return nil, e
			}
			if e := requireFields(ro, []string{"name", "address"}, CodeBundleInvalid); e != nil {
				return nil, e
			}
			name, e := asString(ro["name"], CodeBundleInvalid)
			if e != nil || len(name) > 253 || !dnsNameRe.MatchString(name) {
				return nil, newError(CodeBundleInvalid, "invalid dns_rules name")
			}
			addr, e := asString(ro["address"], CodeBundleInvalid)
			if e != nil || !validIP(addr) {
				return nil, newError(CodeBundleInvalid, "invalid dns_rules address")
			}
			b.DNSRules = append(b.DNSRules, BundleDNSRule{Name: name, Address: addr})
		}
	}
	if cv, ok := obj["control_ca"]; ok {
		b.HasControlCA = true
		b.ControlCA, e = asString(cv, CodeBundleInvalid)
		if e != nil || len(b.ControlCA) < 16 || len(b.ControlCA) > 4096 || !base64urlAnyRe.MatchString(b.ControlCA) {
			return nil, newError(CodeBundleInvalid, "invalid control_ca")
		}
		if _, derr := DecodeBase64URL(b.ControlCA, -1); derr != nil {
			return nil, newError(CodeBundleInvalid, "control_ca is not canonical base64url")
		}
	}
	if mv, ok := obj["metadata"]; ok {
		b.HasMetadata = true
		if e := validateBundleMetadata(mv); e != nil {
			return nil, e
		}
	}

	// IDs and time window
	b.BootstrapID, e = asString(obj["bootstrap_id"], CodeBundleInvalid)
	if e != nil || !bootstrapIDRe.MatchString(b.BootstrapID) {
		return nil, newError(CodeBundleInvalid, "bootstrap_id must be 32 lowercase hex characters")
	}
	b.IssuedAt, e = asString(obj["issued_at"], CodeBundleInvalid)
	if e != nil {
		return nil, e
	}
	b.Expires, e = asString(obj["expires"], CodeBundleInvalid)
	if e != nil {
		return nil, e
	}
	issued, e := parseTimestampField(b.IssuedAt, CodeBundleInvalid, "issued_at")
	if e != nil {
		return nil, e
	}
	expires, e := parseTimestampField(b.Expires, CodeBundleInvalid, "expires")
	if e != nil {
		return nil, e
	}
	if !expires.After(issued) {
		return nil, newError(CodeBundleInvalid, "expires must be after issued_at")
	}
	if expires.Sub(issued) > 900*time.Second {
		return nil, newError(CodeBundleInvalid, "bundle lifetime exceeds 900 seconds")
	}
	now := opts.Now
	if now.IsZero() {
		return nil, newError(CodeBundleInvalid, "bundle verification requires an explicit clock")
	}
	if issued.After(now.Add(300 * time.Second)) {
		return nil, newError(CodeBundleInvalid, "bundle issued_at is in the future")
	}
	if !expires.After(now) || now.After(issued.Add(1200*time.Second)) {
		return nil, newError(CodeBundleInvalid, "bundle is expired or outside the client validation window")
	}

	// Signature
	b.Signature, e = asString(obj["signature"], CodeBundleInvalid)
	if e != nil || !base64urlSigRe.MatchString(b.Signature) {
		return nil, newError(CodeBundleInvalid, "signature must be 86-character base64url")
	}
	sigRaw, derr := DecodeBase64URL(b.Signature, ed25519.SignatureSize)
	if derr != nil {
		return nil, newError(CodeBundleInvalid, "signature is not canonical base64url")
	}
	unsigned := make(map[string]any, len(obj))
	for k, val := range obj {
		if k == "signature" {
			continue
		}
		unsigned[k] = val
	}
	unsignedCanon, err := EncodeCanonical(unsigned)
	if err != nil {
		return nil, newError(CodeBundleInvalid, "%s", err.Error())
	}
	signedCanon, err := EncodeCanonical(obj)
	if err != nil {
		return nil, newError(CodeBundleInvalid, "%s", err.Error())
	}
	if len(signedCanon) > BundleMaxBytes {
		return nil, newError(CodeBundleInvalid, "canonical signed bundle exceeds %d bytes", BundleMaxBytes)
	}
	b.CanonicalUnsigned = unsignedCanon
	b.SigningInput = unsignedCanon
	b.CanonicalSigned = signedCanon
	sum := sha256.Sum256(signedCanon)
	b.SHA256 = hex.EncodeToString(sum[:])
	fpInput := SigningInput(PrefixBootstrapFP, signedCanon)
	fp := sha256.Sum256(fpInput)
	b.Fingerprint = hex.EncodeToString(fp[:])
	b.FingerprintDisplay = FingerprintDisplay(b.Fingerprint)

	signed := false
	for _, k := range b.AuthorityKeys {
		if k.Status != StatusActive && k.Status != StatusRetiring {
			continue
		}
		pub, kerr := k.Pub()
		if kerr != nil {
			return nil, kerr
		}
		if VerifyEd25519(pub, unsignedCanon, sigRaw) {
			b.SignerKid = k.Kid
			b.SignerStatus = k.Status
			signed = true
			break
		}
	}
	if !signed {
		return nil, newError(CodeBootstrapSignature, "bundle signature does not verify under any included active/retiring authority key")
	}
	return b, nil
}

func validateBundleMetadata(v any) *Error {
	obj, e := asObject(v, CodeBundleInvalid)
	if e != nil {
		return e
	}
	if e := rejectUnknownFields(obj, "min_client_version", "features", "gates"); e != nil {
		e.Code = CodeBundleInvalid
		return e
	}
	if mv, ok := obj["min_client_version"]; ok {
		s, e := asString(mv, CodeBundleInvalid)
		if e != nil || !semverRe.MatchString(s) {
			return newError(CodeBundleInvalid, "invalid metadata.min_client_version")
		}
	}
	for _, f := range []string{"features", "gates"} {
		if fv, ok := obj[f]; ok {
			m, e := asObject(fv, CodeBundleInvalid)
			if e != nil {
				return e
			}
			if len(m) > 64 {
				return newError(CodeBundleInvalid, "metadata.%s exceeds 64 entries", f)
			}
			for _, val := range m {
				if _, e := asBool(val, CodeBundleInvalid); e != nil {
					return newError(CodeBundleInvalid, "metadata.%s values must be booleans", f)
				}
			}
		}
	}
	return nil
}

// VerifyLocatorBundle checks the s/b/f binding between a parsed locator and a
// verified bundle.
func VerifyLocatorBundle(loc *ParsedLocator, b *Bundle) error {
	if loc.PortalOrigin != b.PortalOrigin {
		return newError(CodeBindingMismatch, "locator s does not match bundle.portal_origin")
	}
	if loc.BootstrapID != b.BootstrapID {
		return newError(CodeBindingMismatch, "locator b does not match bundle.bootstrap_id")
	}
	if loc.Fingerprint != b.Fingerprint {
		return newError(CodeFingerprintMismatch, "locator f does not match the full signed-bundle fingerprint")
	}
	return nil
}

// TrustStateFromBundle seeds initial client trust state from a verified bundle:
// included active/retiring/next authority keys are trusted; verify_only/retired
// keys are not seeded.
func TrustStateFromBundle(b *Bundle) *TrustState {
	st := &TrustState{SubjectDeviceID: b.Device.ID}
	for _, k := range b.AuthorityKeys {
		switch k.Status {
		case StatusActive, StatusRetiring, StatusNext:
			st.Keys = append(st.Keys, k)
		}
	}
	return st
}

// PinStateFromBundle seeds initial host key pins from a verified bundle.
func PinStateFromBundle(b *Bundle) *PinState {
	ps := NewPinState()
	for _, k := range b.HostPolicyKeys {
		ps.HostPolicyKeys = append(ps.HostPolicyKeys, PinnedFromBinding(k, PinActive))
	}
	for _, k := range b.PasswordTicketKeys {
		ps.PasswordTicketKeys = append(ps.PasswordTicketKeys, PinnedFromBinding(k, PinActive))
	}
	return ps
}
