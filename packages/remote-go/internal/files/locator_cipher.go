// SPDX-License-Identifier: GPL-3.0-or-later

package files

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"strings"

	"ownmesh/remote-go/internal/trust"
)

// Journal locator encryption constants (03 §7.3, transfer-journal schema).
const (
	LocatorKeyBytes    = 32
	LocatorNonceBytes  = 12
	FieldLocalRelPath  = "local_rel_path"
	FieldRemoteRelPath = "remote_rel_path"
	locatorAADDomain   = "OwnMesh transfer-journal v1\n"
)

// LocatorCipher encrypts journal relative-path fields with AES-256-GCM. AAD
// binds journal id, root id and field name, so ciphertexts cannot be moved
// between journals, roots or fields. The key is app-local and held in the OS
// vault/keystore by platform adapters.
type LocatorCipher struct {
	aead cipher.AEAD
}

// NewLocatorCipher builds a locator cipher from a 32-byte key.
func NewLocatorCipher(key []byte) (*LocatorCipher, error) {
	if len(key) != LocatorKeyBytes {
		return nil, fail(CodeCryptoUnavailable, "journal locator key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fail(CodeCryptoUnavailable, "AES unavailable")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fail(CodeCryptoUnavailable, "AES-GCM unavailable")
	}
	return &LocatorCipher{aead: aead}, nil
}

func validAADPart(s string) bool {
	if s == "" {
		return false
	}
	return !strings.ContainsAny(s, "\r\n\x00")
}

func locatorAAD(journalID, rootID, field string) ([]byte, error) {
	if !validAADPart(journalID) || !validAADPart(rootID) || !validAADPart(field) {
		return nil, fail(CodeLocatorFailed, "journal id, root id and field must be non-empty without control characters")
	}
	return []byte(locatorAADDomain + journalID + "\n" + rootID + "\n" + field), nil
}

// Seal encrypts plaintext with a fresh 96-bit nonce and returns unpadded
// base64url(nonce || ciphertext || tag).
func (c *LocatorCipher) Seal(journalID, rootID, field string, plaintext []byte) (string, error) {
	aad, err := locatorAAD(journalID, rootID, field)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, LocatorNonceBytes, LocatorNonceBytes+len(plaintext)+c.aead.Overhead())
	if _, rerr := rand.Read(nonce[:LocatorNonceBytes]); rerr != nil {
		return "", fail(CodeCryptoUnavailable, "nonce RNG unavailable")
	}
	out := c.aead.Seal(nonce, nonce[:LocatorNonceBytes], plaintext, aad)
	return trust.EncodeBase64URL(out), nil
}

// Open decrypts a base64url(nonce || ciphertext || tag) locator field. Any
// malformed encoding, wrong journal/root/field AAD, tampering, or wrong key
// fails closed with locator_unavailable without distinguishing causes.
func (c *LocatorCipher) Open(journalID, rootID, field, encoded string) ([]byte, error) {
	aad, err := locatorAAD(journalID, rootID, field)
	if err != nil {
		return nil, err
	}
	raw, derr := trust.DecodeBase64URL(encoded, -1)
	if derr != nil || len(raw) < LocatorNonceBytes+c.aead.Overhead() {
		return nil, fail(CodeLocatorFailed, "locator ciphertext is malformed")
	}
	nonce := raw[:LocatorNonceBytes]
	ct := raw[LocatorNonceBytes:]
	pt, oerr := c.aead.Open(nil, nonce, ct, aad)
	if oerr != nil {
		return nil, fail(CodeLocatorFailed, "locator authentication failed")
	}
	return pt, nil
}
