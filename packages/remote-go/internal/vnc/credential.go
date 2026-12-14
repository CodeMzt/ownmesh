// SPDX-License-Identifier: GPL-3.0-or-later

// Package vnc implements desktop credential derivation (03 §6.2) and the
// VncAuth DES challenge-response (RFB security type 2). The engine owns both;
// passphrases and derived credentials never cross into renderer/IPC layers.
package vnc

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

// Contract constants (03 §6.2, contracts/protocol/limits.json).
const (
	CredentialBytes       = 8
	PBKDF2Iterations      = 600000
	PBKDF2KeyLen          = 6
	MaxPassphraseBytes    = 1024
	DerivationLabelPrefix = "ownmesh/desktop/v1/"
)

// Error is a stable VNC-domain error code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Code + ": " + e.Message
	}
	return e.Code
}

func errf(code, msg string) *Error { return &Error{Code: code, Message: msg} }

// CodeOf returns the stable code of err ("" for non-vnc errors).
func CodeOf(err error) string {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

func validPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// ValidatePeerID checks the canonical target/peer id used as the derivation
// salt suffix. It is a non-empty token of [A-Za-z0-9_.-], max 128 bytes.
func ValidatePeerID(peerID string) error {
	if peerID == "" || len(peerID) > 128 {
		return errf("peer_id_invalid", "peer_id must be 1..128 characters")
	}
	for i := 0; i < len(peerID); i++ {
		c := peerID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-' {
			continue
		}
		return errf("peer_id_invalid", "peer_id contains an invalid character")
	}
	return nil
}

// validatePassphrase enforces 03 §6.2 input rules: valid UTF-8, <=1024 bytes,
// no NUL, non-blank after trimming.
func validatePassphrase(pass []byte) error {
	if !utf8.Valid(pass) {
		return errf("passphrase_invalid_utf8", "passphrase must be valid UTF-8")
	}
	if len(pass) > MaxPassphraseBytes {
		return errf("passphrase_too_long", "passphrase exceeds 1024 bytes")
	}
	for _, b := range pass {
		if b == 0 {
			return errf("passphrase_contains_nul", "passphrase must not contain NUL")
		}
	}
	if strings.TrimSpace(string(pass)) == "" {
		return errf("passphrase_blank", "passphrase must not be blank")
	}
	return nil
}

// DeriveCredentialBytes derives the 8-byte VncAuth credential from a
// passphrase and canonical peer (target) id. The input slice is never
// modified; the returned credential is caller-owned and should be zeroized
// after use.
func DeriveCredentialBytes(pass []byte, peerID string) ([CredentialBytes]byte, error) {
	var out [CredentialBytes]byte
	if err := ValidatePeerID(peerID); err != nil {
		return out, err
	}
	if err := validatePassphrase(pass); err != nil {
		return out, err
	}
	// Compatibility path: exactly 8 printable ASCII bytes are used unchanged.
	if len(pass) == CredentialBytes && validPrintableASCII(pass) {
		copy(out[:], pass)
		return out, nil
	}
	salt := []byte(DerivationLabelPrefix + peerID)
	dk, err := pbkdf2.Key(sha256.New, string(pass), salt, PBKDF2Iterations, PBKDF2KeyLen)
	if err != nil {
		return out, errf("derivation_failed", err.Error())
	}
	// 6 bytes -> exactly 8 characters of unpadded base64url (all printable ASCII).
	enc := base64.RawURLEncoding.EncodeToString(dk)
	if len(enc) != CredentialBytes {
		return out, errf("derivation_failed", "unexpected credential length")
	}
	copy(out[:], enc)
	return out, nil
}

// DeriveCredential derives the 8-byte VncAuth credential from a passphrase
// string. Callers that hold passphrases in mutable buffers should use
// DeriveCredentialBytes and zeroize.
func DeriveCredential(passphrase, peerID string) ([CredentialBytes]byte, error) {
	return DeriveCredentialBytes([]byte(passphrase), peerID)
}
