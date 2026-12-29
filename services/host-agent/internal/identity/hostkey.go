// Package identity manages the host agent's persistent Ed25519 SSH host key.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"ownmesh/services/host-agent/internal/store"
)

// HostKey is the host's SSH identity.
type HostKey struct {
	Private   ed25519.PrivateKey
	Public    ed25519.PublicKey
	Path      string
	Generated bool
}

// Load never replaces a missing identity on an initialized desktop.
func Load(path string) (*HostKey, error) {
	if path == "" {
		return nil, errors.New("identity: host key path is empty")
	}
	data, err := os.ReadFile(path)
	if err == nil {
		key, perr := parsePrivateKey(data)
		if perr != nil {
			return nil, fmt.Errorf("identity: parse host key %s: %w", path, perr)
		}
		return &HostKey{
			Private: key,
			Public:  key.Public().(ed25519.PublicKey),
			Path:    path,
		}, nil
	}
	return nil, fmt.Errorf("identity: read host key: %w", err)
}

// LoadOrCreate loads the Ed25519 host key from path or generates a new one
// (0600, Atomic write) on first start.
func LoadOrCreate(path string) (*HostKey, error) {
	key, err := Load(path)
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("identity: generate host key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "ownmesh-host-agent")
	if err != nil {
		return nil, fmt.Errorf("identity: marshal host key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	if err := store.EnsureDir(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("identity: create host key dir: %w", err)
	}
	if err := store.WriteFileAtomic(path, pemBytes, 0o600); err != nil {
		return nil, fmt.Errorf("identity: persist host key: %w", err)
	}
	// Refuse to clobber a key another process won the race to create.
	if existing, rerr := os.ReadFile(path); rerr == nil {
		if key, perr := parsePrivateKey(existing); perr == nil && !key.Public().(ed25519.PublicKey).Equal(pub) {
			return nil, errors.New("identity: host key was replaced concurrently")
		}
	}
	return &HostKey{Private: priv, Public: pub, Path: path, Generated: true}, nil
}

func parsePrivateKey(data []byte) (ed25519.PrivateKey, error) {
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, err
	}
	key, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		if k2, ok2 := raw.(ed25519.PrivateKey); ok2 {
			return k2, nil
		}
		return nil, fmt.Errorf("host key is %T, want Ed25519", raw)
	}
	return *key, nil
}

// Signer returns an ssh.Signer for the host key.
func (k *HostKey) Signer() (ssh.Signer, error) {
	return ssh.NewSignerFromKey(k.Private)
}

// PublicKey returns the ssh.PublicKey form.
func (k *HostKey) PublicKey() ssh.PublicKey {
	pk, err := ssh.NewPublicKey(k.Public)
	if err != nil {
		panic(err)
	}
	return pk
}

// FingerprintHex returns the lowercase hex SHA-256 of the SSH wire-format
// public key blob (64 hex characters).
func (k *HostKey) FingerprintHex() string {
	sum := sha256.Sum256(k.PublicKey().Marshal())
	return hex.EncodeToString(sum[:])
}

// FingerprintOpenSSH returns the OpenSSH-style "SHA256:<base64>" fingerprint.
func (k *HostKey) FingerprintOpenSSH() string {
	sum := sha256.Sum256(k.PublicKey().Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// FingerprintPolicy uses the padded standard base64 required by OwnMesh
// target registration and signed certificates. OpenSSH displays it unpadded.
func (k *HostKey) FingerprintPolicy() string {
	sum := sha256.Sum256(k.PublicKey().Marshal())
	return "SHA256:" + base64.StdEncoding.EncodeToString(sum[:])
}

// AuthorizedKey returns the OpenSSH authorized_keys line for the public key
// (useful for out-of-band fingerprint verification / enrollment).
func (k *HostKey) AuthorizedKey() string {
	return string(ssh.MarshalAuthorizedKey(k.PublicKey()))
}
