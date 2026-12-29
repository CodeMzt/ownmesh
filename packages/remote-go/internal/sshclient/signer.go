// SPDX-License-Identifier: GPL-3.0-or-later

package sshclient

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"io"
	"math/big"

	"golang.org/x/crypto/ssh"

	"ownmesh/remote-go/internal/keystore"
)

const sshECDSAP256 = "ecdsa-sha2-nistp256"

// ecdsaSignature is the SSH wire structure for ECDSA signatures: two mpints
// (r, s). ssh.Marshal serializes *big.Int fields as mpints.
type ecdsaSignature struct {
	R, S *big.Int
}

// PublicKeyFromSEC1 validates a 65-byte uncompressed P-256 point and returns
// the OpenSSH ecdsa-sha2-nistp256 public key.
func PublicKeyFromSEC1(sec1 []byte) (ssh.PublicKey, error) {
	if len(sec1) != 65 || sec1[0] != 0x04 {
		return nil, fail(CodeInvalidPublicKey, "SEC1 P-256 point must be 65 bytes starting with 0x04")
	}
	if _, err := ecdh.P256().NewPublicKey(sec1); err != nil {
		return nil, fail(CodeInvalidPublicKey, "point is not on P-256")
	}
	x := new(big.Int).SetBytes(sec1[1:33])
	y := new(big.Int).SetBytes(sec1[33:65])
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, fail(CodeInvalidPublicKey, "point is not on P-256")
	}
	out, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fail(CodeInvalidPublicKey, "cannot encode SSH public key")
	}
	return out, nil
}

// parseECDSASignature accepts either ASN.1 DER or 64-byte P1363 r||s and
// returns validated positive r, s below the P-256 group order.
func parseECDSASignature(sig []byte) (*big.Int, *big.Int, error) {
	n := elliptic.P256().Params().N
	var r, s *big.Int
	switch len(sig) {
	case 64:
		r = new(big.Int).SetBytes(sig[:32])
		s = new(big.Int).SetBytes(sig[32:])
	default:
		var parsed struct {
			R, S *big.Int
		}
		rest, err := asn1.Unmarshal(sig, &parsed)
		if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
			return nil, nil, fail(CodeInvalidSignature, "signature is neither 64-byte P1363 nor strict DER")
		}
		r, s = parsed.R, parsed.S
	}
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return nil, nil, fail(CodeInvalidSignature, "ECDSA r/s out of range")
	}
	return r, s, nil
}

// MessageSigner is an optional interface that a keystore.SSHKey may implement
// when its backing keystore hashes the raw RFC 4252 signing input internally
// (for example, OpenHarmony HUKS configured with OH_HUKS_DIGEST_SHA256). When
// implemented, KeySigner.Sign calls SignMessage with data directly so the input
// is never double-hashed; all other keys continue using SignSHA256.
type MessageSigner interface {
	SignMessage(ctx context.Context, data []byte) ([]byte, error)
}

// KeySigner adapts a keystore.SSHKey signing callback to ssh.Signer. By default
// it passes the SHA-256 digest of the RFC 4252 signing input to SignSHA256; if
// the key also implements MessageSigner, it passes the raw signing input to
// SignMessage instead. KeySigner validates the returned ECDSA signature and
// converts it to the SSH signature blob (ecdsa-sha2-nistp256 + mpint r + mpint s).
type KeySigner struct {
	key keystore.SSHKey
	pub ssh.PublicKey
	ctx context.Context
}

// NewKeySigner fetches and validates the public point from the keystore.
func NewKeySigner(ctx context.Context, key keystore.SSHKey) (*KeySigner, error) {
	if key == nil {
		return nil, fail(CodeInvalidConfig, "keystore SSH key is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if alg := key.Algorithm(); alg != keystore.AlgECDSAP256 {
		return nil, fail(CodeUnsupportedKeyAlgorithm, "only ecdsa-sha2-nistp256 keys are supported")
	}
	sec1, err := key.PublicKeySEC1(ctx)
	if err != nil {
		return nil, fail(CodeInvalidPublicKey, "keystore cannot export the public point")
	}
	pub, perr := PublicKeyFromSEC1(sec1)
	if perr != nil {
		return nil, perr
	}
	return &KeySigner{key: key, pub: pub, ctx: ctx}, nil
}

// PublicKey implements ssh.Signer.
func (s *KeySigner) PublicKey() ssh.PublicKey { return s.pub }

// Sign implements ssh.Signer. data is the RFC 4252 signing input. If the
// underlying key implements MessageSigner, data is forwarded as-is so the
// keystore hashes it once; otherwise its SHA-256 digest is passed to SignSHA256.
func (s *KeySigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	var (
		raw []byte
		err error
	)
	if ms, ok := s.key.(MessageSigner); ok {
		raw, err = ms.SignMessage(s.ctx, data)
	} else {
		digest := sha256.Sum256(data)
		raw, err = s.key.SignSHA256(s.ctx, digest)
	}
	if err != nil {
		return nil, fail(CodeSignFailed, "keystore signing callback failed")
	}
	r, ss, perr := parseECDSASignature(raw)
	if perr != nil {
		return nil, perr
	}
	blob := ssh.Marshal(&ecdsaSignature{R: r, S: ss})
	return &ssh.Signature{Format: sshECDSAP256, Blob: blob}, nil
}
