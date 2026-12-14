// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"regexp"
	"strings"
	"time"
)

var (
	certificateIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	deviceIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
)

// Certificate transports (03 §2.5).
const (
	TransportExchange = "exchange"
	TransportLinuxSSH = "linux-ssh"
)

// MaxCertificateValidity is the signed-document certificate validity cap.
const MaxCertificateValidity = 180 * 24 * time.Hour

// TargetCertificate is one verified signed target certificate document.
type TargetCertificate struct {
	V                  int
	TargetID           string
	Addresses          []string
	Transport          string
	SSHHostFingerprint string
	NotBefore          string
	NotAfter           string
	Revision           uint64
	CertificateID      string
	NotBeforeT         time.Time
	NotAfterT          time.Time
	Canonical          []byte
}

// ValidCertificateID reports whether s is 32 lowercase hex characters.
func ValidCertificateID(s string) bool { return certificateIDPattern.MatchString(s) }

func validSSHHostFingerprint(s string) bool {
	if !strings.HasPrefix(s, "SHA256:") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, "SHA256:"))
	return err == nil && len(raw) == sha256.Size
}

// ParseTargetCertificate parses and strictly validates a target certificate
// document object. Unknown fields, out-of-range revisions, malformed
// certificate IDs, transports, addresses, fingerprints and validity windows
// are rejected.
func ParseTargetCertificate(v any) (*TargetCertificate, *Error) {
	obj, e := asObject(v, CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	if e := requireFields(obj, []string{"v", "target_id", "addresses", "transport", "ssh_host_fingerprint",
		"not_before", "not_after", "revision", "certificate_id"}, CodeInvalidCertificate); e != nil {
		return nil, e
	}
	if e := rejectUnknownFields(obj, "v", "target_id", "addresses", "transport", "ssh_host_fingerprint",
		"not_before", "not_after", "revision", "certificate_id"); e != nil {
		return nil, e
	}
	ver, e := asInt(obj["v"], CodeInvalidCertificate)
	if e != nil || ver != 1 {
		return nil, newError(CodeInvalidCertificate, "certificate v must be 1")
	}
	targetID, e := asString(obj["target_id"], CodeInvalidCertificate)
	if e != nil || !deviceIDPattern.MatchString(targetID) {
		return nil, newError(CodeInvalidCertificate, "invalid target_id")
	}
	addrArr, e := asArray(obj["addresses"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	if len(addrArr) == 0 || len(addrArr) > 16 {
		return nil, newError(CodeInvalidCertificate, "addresses must contain 1..16 entries")
	}
	addrs := make([]string, 0, len(addrArr))
	for _, a := range addrArr {
		s, e := asString(a, CodeInvalidCertificate)
		if e != nil {
			return nil, e
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, newError(CodeInvalidCertificate, "invalid certificate address %q", s)
		}
		addrs = append(addrs, s)
	}
	transport, e := asString(obj["transport"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	if transport != TransportExchange && transport != TransportLinuxSSH {
		return nil, newError(CodeInvalidCertificate, "unsupported transport %q", transport)
	}
	fp, e := asString(obj["ssh_host_fingerprint"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	if !validSSHHostFingerprint(fp) {
		return nil, newError(CodeInvalidCertificate, "invalid ssh_host_fingerprint")
	}
	nbStr, e := asString(obj["not_before"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	naStr, e := asString(obj["not_after"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	nb, e := parseTimestampField(nbStr, CodeInvalidCertificate, "not_before")
	if e != nil {
		return nil, e
	}
	na, e := parseTimestampField(naStr, CodeInvalidCertificate, "not_after")
	if e != nil {
		return nil, e
	}
	if !na.After(nb) {
		return nil, newError(CodeInvalidCertificate, "not_after must be after not_before")
	}
	if na.Sub(nb) > MaxCertificateValidity {
		return nil, newError(CodeInvalidCertificate, "certificate validity exceeds 180 days")
	}
	rev, e := asInt(obj["revision"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	if rev < 1 {
		return nil, newError(CodeInvalidCertificate, "certificate revision must be >= 1")
	}
	certID, e := asString(obj["certificate_id"], CodeInvalidCertificate)
	if e != nil {
		return nil, e
	}
	if !ValidCertificateID(certID) {
		return nil, newError(CodeInvalidCertificate, "certificate_id must be 32 lowercase hex characters")
	}
	canon, err := EncodeCanonical(obj)
	if err != nil {
		return nil, newError(CodeInvalidCertificate, "%s", err.Error())
	}
	return &TargetCertificate{
		V: 1, TargetID: targetID, Addresses: addrs, Transport: transport,
		SSHHostFingerprint: fp, NotBefore: nbStr, NotAfter: naStr,
		Revision: uint64(rev), CertificateID: certID,
		NotBeforeT: nb, NotAfterT: na, Canonical: canon,
	}, nil
}

// VerifyCertificateSignature verifies a parsed certificate against a set of
// authority key bindings. Signer status must be active, retiring or
// verify_only (never next or retired). Active/retiring keys must be valid at
// now; verify_only keys remain usable for unexpired certificates.
func VerifyCertificateSignature(cert *TargetCertificate, kid string, sigRaw []byte, keys map[string]KeyBinding, now time.Time) (KeyBinding, *Error) {
	key, ok := keys[kid]
	if !ok {
		return KeyBinding{}, newError(CodeCertificateSignerInvalid, "certificate signer %q is not a trusted authority key", kid).withKid(kid)
	}
	switch key.Status {
	case StatusActive, StatusRetiring:
		if !key.ValidAt(now) {
			return KeyBinding{}, newError(CodeCertificateSignerInvalid, "certificate signer %q is not currently valid", kid).withKid(kid)
		}
	case StatusVerifyOnly:
		// verify_only keys verify only unexpired certificates and never sign inventory.
	default:
		return KeyBinding{}, newError(CodeCertificateSignerInvalid, "certificate signer %q status %q cannot verify certificates", kid, key.Status).withKid(kid)
	}
	if len(sigRaw) != ed25519.SignatureSize {
		return KeyBinding{}, newError(CodeInvalidCertificate, "malformed certificate signature")
	}
	if !now.Before(cert.NotBeforeT) && !now.After(cert.NotAfterT) {
		// valid window
	} else {
		return KeyBinding{}, newError(CodeCertificateExpired, "certificate is not valid at verification time")
	}
	pub, err := key.Pub()
	if err != nil {
		return KeyBinding{}, err.(*Error)
	}
	input := SigningInput(PrefixTargetCert, cert.Canonical)
	if !VerifyEd25519(pub, input, sigRaw) {
		return KeyBinding{}, newError(CodeInvalidCertificate, "certificate signature verification failed").withKid(kid)
	}
	return key, nil
}
