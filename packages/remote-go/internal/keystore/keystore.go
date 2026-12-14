// SPDX-License-Identifier: GPL-3.0-or-later

// Package keystore defines the platform keystore interfaces injected into the
// Go remote engine. Private keys, VNC credentials, journal AEAD keys and root
// grants stay in OS/HUKS/Android Keystore-backed implementations; business
// packages never import platform UI or storage types.
package keystore

import "context"

// SSH key algorithm identifiers (OpenSSH wire names).
const (
	AlgECDSAP256 = "ecdsa-sha2-nistp256"
)

// SSHKey is a non-exportable P-256 SSH user key. Implementations sign inside
// HUKS / Android Keystore / OS vault; the private scalar never enters Go
// memory. SignSHA256 receives the SHA-256 digest of the RFC 4252 data to sign
// and returns either an ASN.1 DER ECDSA signature or a 64-byte P1363 r||s
// signature; the engine validates and converts it to the SSH signature blob.
type SSHKey interface {
	Algorithm() string
	// PublicKeySEC1 returns the 65-byte uncompressed SEC1 point (0x04 || X || Y).
	PublicKeySEC1(ctx context.Context) ([]byte, error)
	// SignSHA256 signs a 32-byte digest with ECDSA P-256/SHA-256.
	SignSHA256(ctx context.Context, digest [32]byte) ([]byte, error)
}

// CredentialVault stores the derived 8-byte VncAuth credential inside the
// platform keystore. Passphrases are never persisted; only vault implementations
// see the credential, and the engine zeroizes copies after use.
type CredentialVault interface {
	// LoadDesktopCredential returns a caller-owned 8-byte credential copy.
	LoadDesktopCredential(ctx context.Context, peerID string) ([]byte, error)
	// StoreDesktopCredential persists the derived 8-byte credential.
	StoreDesktopCredential(ctx context.Context, peerID string, credential []byte) error
	// DeleteDesktopCredential removes the credential for peerID.
	DeleteDesktopCredential(ctx context.Context, peerID string) error
}

// AEADKeyProvider supplies a 32-byte app-local key for journal locator
// encryption held in the OS vault/Keystore. The returned slice is caller-owned
// and should be zeroized by the caller after constructing the cipher.
type AEADKeyProvider interface {
	JournalLocatorKey(ctx context.Context) ([]byte, error)
}
