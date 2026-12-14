// SPDX-License-Identifier: GPL-3.0-or-later

package trust

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	originHTTPSRe        = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[1-9][0-9]{0,4})?$`)
	originLoopbackHTTPRe = regexp.MustCompile(`^http://(127\.0\.0\.1|localhost|\[::1\])(:[1-9][0-9]{0,4})?$`)
	bootstrapIDRe        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	fingerprintRe        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostnameLabelRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	dnsNameRe            = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// Locator constants from contracts/protocol/limits.json.
const (
	LocatorMaxBytes       = 512
	BundleMaxBytes        = 8192
	LocatorPrefix         = "ownmesh://join/v1?"
	FingerprintHexChars   = 64
	BootstrapIDHexChars   = 32
	FingerprintDisplayLen = 16
)

func validPortSuffix(hostport string) bool {
	i := strings.LastIndexByte(hostport, ':')
	if i < 0 {
		return true
	}
	// IPv6 literal without port has no ':' after ']' except inside brackets.
	if strings.HasSuffix(hostport, "]") {
		return true
	}
	p := hostport[i+1:]
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// IsCanonicalOrigin reports whether s is a canonical https origin or the
// development-only canonical loopback http origin.
func IsCanonicalOrigin(s string) bool {
	if len(s) == 0 || len(s) > 512 {
		return false
	}
	if originHTTPSRe.MatchString(s) {
		return validPortSuffix(strings.TrimPrefix(s, "https://"))
	}
	if originLoopbackHTTPRe.MatchString(s) {
		return validPortSuffix(strings.TrimPrefix(s, "http://"))
	}
	return false
}

// IsHTTPSOrigin reports whether s is a canonical https origin (no loopback
// http development exception).
func IsHTTPSOrigin(s string) bool {
	return len(s) > 8 && originHTTPSRe.MatchString(s) && validPortSuffix(strings.TrimPrefix(s, "https://"))
}

func portalOriginError(s string) *Error {
	if IsCanonicalOrigin(s) {
		return nil
	}
	if strings.HasPrefix(s, "http://") {
		rest := strings.TrimPrefix(s, "http://")
		host := rest
		if i := strings.IndexAny(rest, "/:?#"); i >= 0 {
			if rest[i] != ':' {
				host = rest[:i]
			} else {
				// host:port — strip port for the loopback check
				host = rest[:i]
			}
		}
		if host == "127.0.0.1" || host == "localhost" || host == "[::1]" {
			return newError(CodeLocatorBadPortalOrigin, "portal origin is not canonical")
		}
		return newError(CodeLocatorNonHTTPS, "portal origin must be https (http allowed only for loopback development)")
	}
	return newError(CodeLocatorBadPortalOrigin, "portal origin is not canonical")
}

// EncodeOriginPercent percent-encodes a canonical origin using the canonical
// RFC 3986 encoding: unreserved bytes raw, every other byte as %XX uppercase.
func EncodeOriginPercent(origin string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(origin); i++ {
		c := origin[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

func decodeCanonicalPercent(s string) (string, *Error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if i+2 >= len(s) {
				return "", newError(CodeLocatorBadPercent, "truncated percent-encoding")
			}
			h1, ok1 := hexVal(s[i+1])
			h2, ok2 := hexVal(s[i+2])
			if !ok1 || !ok2 {
				return "", newError(CodeLocatorBadPercent, "invalid percent-encoding")
			}
			// Hex digits must be uppercase; hexVal accepts both, so check raw bytes.
			if !isUpperHex(s[i+1]) || !isUpperHex(s[i+2]) {
				return "", newError(CodeLocatorBadPercent, "percent-encoding must use uppercase hex")
			}
			dec := byte(h1<<4 | h2)
			if isUnreserved(dec) {
				return "", newError(CodeLocatorBadPercent, "unreserved byte must not be percent-encoded")
			}
			b.WriteByte(dec)
			i += 2
			continue
		}
		if c == '+' {
			return "", newError(CodeLocatorBadPercent, "form-style '+' is not allowed")
		}
		if !isUnreserved(c) {
			return "", newError(CodeLocatorBadPercent, "raw byte %q in s must be percent-encoded", c)
		}
		b.WriteByte(c)
	}
	return b.String(), nil
}

func isUpperHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')
}

// ParsedLocator is a validated bootstrap locator.
type ParsedLocator struct {
	Raw          string
	PortalOrigin string
	BootstrapID  string
	Fingerprint  string
	Bytes        int
	Development  bool
}

// ParseLocator strictly parses `ownmesh://join/v1?s=...&b=...&f=...`.
// Errors use the contract codes from the bootstrap locator vectors.
func ParseLocator(raw string) (*ParsedLocator, *Error) {
	if len(raw) > LocatorMaxBytes {
		return nil, newError(CodeLocatorTooLong, "locator exceeds %d bytes", LocatorMaxBytes)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] >= 0x80 {
			return nil, newError(CodeLocatorNonASCII, "locator must be ASCII")
		}
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c == 0x7f || c == '#' {
			return nil, newError(CodeLocatorUnexpectedChar, "unexpected character in locator")
		}
	}
	if !strings.HasPrefix(raw, LocatorPrefix) {
		return nil, newError(CodeLocatorBadPrefix, "locator must start with ownmesh://join/v1?")
	}
	query := raw[len(LocatorPrefix):]
	parts := strings.Split(query, "&")
	if len(parts) != 3 {
		return nil, newError(CodeLocatorWrongParamOrder, "query must be exactly s,b,f in order")
	}
	names := [3]string{"s", "b", "f"}
	var vals [3]string
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || eq == len(part)-1 || strings.Count(part, "=") != 1 {
			return nil, newError(CodeLocatorWrongParamOrder, "query parameters must be non-empty name=value pairs")
		}
		if part[:eq] != names[i] {
			return nil, newError(CodeLocatorWrongParamOrder, "query parameters must be exactly s,b,f in order")
		}
		vals[i] = part[eq+1:]
	}
	if !bootstrapIDRe.MatchString(vals[1]) {
		return nil, newError(CodeLocatorBadBootstrapID, "b must be 32 lowercase hex characters")
	}
	if !fingerprintRe.MatchString(vals[2]) {
		return nil, newError(CodeLocatorBadFingerprint, "f must be 64 lowercase hex characters")
	}
	origin, derr := decodeCanonicalPercent(vals[0])
	if derr != nil {
		return nil, derr
	}
	if oerr := portalOriginError(origin); oerr != nil {
		return nil, oerr
	}
	if EncodeOriginPercent(origin) != vals[0] {
		return nil, newError(CodeLocatorBadPercent, "s is not canonically percent-encoded")
	}
	return &ParsedLocator{
		Raw: raw, PortalOrigin: origin, BootstrapID: vals[1], Fingerprint: vals[2],
		Bytes: len(raw), Development: strings.HasPrefix(origin, "http://"),
	}, nil
}

// BuildLocator builds the canonical locator for the given binding.
func BuildLocator(portalOrigin, bootstrapID, fingerprint string) (string, error) {
	if err := portalOriginError(portalOrigin); err != nil {
		return "", err
	}
	if !bootstrapIDRe.MatchString(bootstrapID) {
		return "", newError(CodeLocatorBadBootstrapID, "b must be 32 lowercase hex characters")
	}
	if !fingerprintRe.MatchString(fingerprint) {
		return "", newError(CodeLocatorBadFingerprint, "f must be 64 lowercase hex characters")
	}
	loc := LocatorPrefix + "s=" + EncodeOriginPercent(portalOrigin) + "&b=" + bootstrapID + "&f=" + fingerprint
	if len(loc) > LocatorMaxBytes {
		return "", newError(CodeLocatorTooLong, "locator exceeds %d bytes", LocatorMaxBytes)
	}
	return loc, nil
}
