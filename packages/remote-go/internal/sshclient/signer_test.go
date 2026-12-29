// SPDX-License-Identifier: GPL-3.0-or-later

package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"ownmesh/remote-go/internal/keystore"
)

type fakeRawSSHKey struct {
	priv        *ecdsa.PrivateKey
	mode        string
	doubleHash  bool
	signErr     error
	mu          sync.Mutex
	rawCalls    int
	digestCalls int
	lastData    []byte
}

var (
	_ keystore.SSHKey = (*fakeRawSSHKey)(nil)
	_ MessageSigner   = (*fakeRawSSHKey)(nil)
)

func newFakeRawSSHKey(t *testing.T, mode string) *fakeRawSSHKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeRawSSHKey{priv: priv, mode: mode}
}

func (k *fakeRawSSHKey) Algorithm() string { return keystore.AlgECDSAP256 }

func (k *fakeRawSSHKey) PublicKeySEC1(context.Context) ([]byte, error) {
	out := make([]byte, 65)
	out[0] = 0x04
	k.priv.X.FillBytes(out[1:33])
	k.priv.Y.FillBytes(out[33:65])
	return out, nil
}

func (k *fakeRawSSHKey) SignSHA256(context.Context, [32]byte) ([]byte, error) {
	k.mu.Lock()
	k.digestCalls++
	k.mu.Unlock()
	return nil, errors.New("unexpected digest signing call")
}

func (k *fakeRawSSHKey) SignMessage(_ context.Context, data []byte) ([]byte, error) {
	k.mu.Lock()
	k.rawCalls++
	k.lastData = append([]byte(nil), data...)
	k.mu.Unlock()
	if k.signErr != nil {
		return nil, k.signErr
	}
	digest := sha256.Sum256(data)
	if k.doubleHash {
		digest = sha256.Sum256(digest[:])
	}
	switch k.mode {
	case "p1363":
		r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	case "invalid":
		return []byte{1, 2, 3}, nil
	default:
		return ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	}
}

func TestKeySignerMessageSignerRawAndNoDoubleHash(t *testing.T) {
	input := []byte("rfc4252-userauth-signing-input")
	for _, mode := range []string{"der", "p1363"} {
		t.Run(mode, func(t *testing.T) {
			key := newFakeRawSSHKey(t, mode)
			signer, err := NewKeySigner(context.Background(), key)
			if err != nil {
				t.Fatalf("NewKeySigner: %v", err)
			}
			sig, err := signer.Sign(rand.Reader, input)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := signer.PublicKey().Verify(input, sig); err != nil {
				t.Fatalf("SSH Verify failed: %v", err)
			}
			if key.rawCalls != 1 || key.digestCalls != 0 {
				t.Fatalf("calls raw=%d digest=%d, want 1/0", key.rawCalls, key.digestCalls)
			}
			if !bytes.Equal(key.lastData, input) {
				t.Fatalf("SignMessage received modified input")
			}
		})
	}

	// Prove a double-hashed signature fails real SSH verification.
	bad := newFakeRawSSHKey(t, "der")
	bad.doubleHash = true
	badSigner, err := NewKeySigner(context.Background(), bad)
	if err != nil {
		t.Fatalf("NewKeySigner(doubleHash): %v", err)
	}
	sig, err := badSigner.Sign(rand.Reader, input)
	if err != nil {
		t.Fatalf("Sign(doubleHash): %v", err)
	}
	if err := badSigner.PublicKey().Verify(input, sig); err == nil {
		t.Fatal("double-hashed signature unexpectedly verified")
	}

	// Errors are mapped without leaking backend details.
	for _, tc := range []struct {
		key  *fakeRawSSHKey
		code string
	}{
		{&fakeRawSSHKey{priv: bad.priv, signErr: errors.New("huks secret detail")}, CodeSignFailed},
		{&fakeRawSSHKey{priv: bad.priv, mode: "invalid"}, CodeInvalidSignature},
	} {
		ks, err := NewKeySigner(context.Background(), tc.key)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ks.Sign(rand.Reader, input)
		if CodeOf(err) != tc.code {
			t.Errorf("code = %q, want %q (err=%v)", CodeOf(err), tc.code, err)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("sign error leaked backend detail: %v", err)
		}
	}
}

func TestLoopbackMessageSignerRealSSHAuth(t *testing.T) {
	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"der", "p1363"} {
		t.Run(mode, func(t *testing.T) {
			key := newFakeRawSSHKey(t, mode)
			signer, err := NewKeySigner(context.Background(), key)
			if err != nil {
				t.Fatalf("NewKeySigner: %v", err)
			}
			srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{signer.PublicKey()})
			client, err := testDial(t, srv, signer, nil)
			if err != nil {
				t.Fatalf("SSH dial with MessageSigner (%s): %v", mode, err)
			}
			sess, err := client.OpenSubsystem(SubsystemRFB)
			if err != nil {
				_ = client.Close()
				t.Fatalf("OpenSubsystem: %v", err)
			}
			if got := roundTrip(t, sess, "hello"); got != "sub:ownmesh-rfb:hello" {
				_ = sess.Close()
				_ = client.Close()
				t.Fatalf("echo = %q", got)
			}
			_ = sess.Close()
			_ = client.Close()
			if key.rawCalls == 0 || key.digestCalls != 0 || len(key.lastData) == 0 {
				t.Fatalf("unexpected calls raw=%d digest=%d lastDataLen=%d", key.rawCalls, key.digestCalls, len(key.lastData))
			}
		})
	}

	// Digest-only keys keep their original SignSHA256 path.
	digestKey := newFakeSSHKey(t)
	digestSigner := newTestSigner(t, digestKey)
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{digestSigner.PublicKey()})
	client, err := testDial(t, srv, digestSigner, nil)
	if err != nil {
		t.Fatalf("SSH dial with digest key: %v", err)
	}
	_ = client.Close()
	if digestKey.calls == 0 {
		t.Fatal("digest-only SignSHA256 path was not invoked")
	}
}
