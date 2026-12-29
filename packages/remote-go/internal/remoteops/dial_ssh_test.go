//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/remote-go/internal/keystore"
	"ownmesh/remote-go/internal/sshclient"
)

type testP256SSHKey struct {
	priv *ecdsa.PrivateKey
}

func newTestP256SSHKey(t *testing.T) *testP256SSHKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testP256SSHKey{priv: priv}
}

func (k *testP256SSHKey) Algorithm() string { return keystore.AlgECDSAP256 }

func (k *testP256SSHKey) PublicKeySEC1(_ context.Context) ([]byte, error) {
	out := make([]byte, 65)
	out[0] = 0x04
	k.priv.X.FillBytes(out[1:33])
	k.priv.Y.FillBytes(out[33:65])
	return out, nil
}

func (k *testP256SSHKey) SignSHA256(_ context.Context, digest [32]byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
}

func (k *testP256SSHKey) publicKeyB64URL(t *testing.T) string {
	t.Helper()
	sec1, err := k.PublicKeySEC1(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(sec1)
}

func (k *testP256SSHKey) sshPublicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	sec1, err := k.PublicKeySEC1(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sshclient.PublicKeyFromSEC1(sec1)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestDefaultSSHHostKeyAlgorithmsIncludesEd25519First(t *testing.T) {
	algs := defaultSSHHostKeyAlgorithms()
	if len(algs) < 2 || algs[0] != ssh.KeyAlgoED25519 || algs[1] != ssh.KeyAlgoECDSA256 {
		t.Fatalf("defaultSSHHostKeyAlgorithms() = %v, want [%s %s]", algs, ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256)
	}
	allowed := make(map[string]bool, len(sshclient.AllowedHostKeyAlgorithms))
	for _, a := range sshclient.AllowedHostKeyAlgorithms {
		allowed[a] = true
	}
	for _, a := range algs {
		if !allowed[a] {
			t.Fatalf("algorithm %q is not in sshclient.AllowedHostKeyAlgorithms %v", a, sshclient.AllowedHostKeyAlgorithms)
		}
	}
}

func TestSSHDialerNegotiatesEd25519HostKey(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey := newTestP256SSHKey(t)
	devicePub := deviceKey.sshPublicKey(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	pending := make(chan struct{}, 1)

	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				cfg := &ssh.ServerConfig{
					PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
						if bytes.Equal(key.Marshal(), devicePub.Marshal()) {
							return &ssh.Permissions{}, nil
						}
						return nil, errors.New("unauthorized")
					},
				}
				cfg.AddHostKey(hostSigner)
				sc, chans, reqs, herr := ssh.NewServerConn(c, cfg)
				if herr != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.Prohibited, "denied")
						continue
					}
					ch, sreqs, serr := nc.Accept()
					if serr != nil {
						continue
					}
					go func(ch ssh.Channel, sreqs <-chan *ssh.Request) {
						defer ch.Close()
						for req := range sreqs {
							if req.Type == "subsystem" {
								var payload struct{ Name string }
								if ssh.Unmarshal(req.Payload, &payload) == nil {
									switch payload.Name {
									case sshclient.SubsystemRFB:
										if sc.User() == testTargetID {
											time.Sleep(300 * time.Millisecond)
										}
										_ = req.Reply(true, nil)
										_, _ = io.Copy(ch, ch)
										return
									case sshclient.SubsystemSFTP:
										pending <- struct{}{}
										continue // Deliberately never acknowledge this request.
									}
								}
							}
							_ = req.Reply(false, nil)
						}
					}(ch, sreqs)
				}
			}(conn)
		}
	}()

	sum := sha256.Sum256(hostSigner.PublicKey().Marshal())
	paddedFP := "SHA256:" + base64.StdEncoding.EncodeToString(sum[:])
	unpaddedFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	addr := ln.Addr().String()
	d := &sshDialer{
		key:     deviceKey,
		timeout: 3 * time.Second,
		dialFn: func(ctx context.Context, cfg sshclient.DialConfig) (*sshclient.Client, error) {
			return sshclient.DialLoopbackTest(ctx, cfg, addr)
		},
	}
	for _, tc := range []struct {
		name string
		fp   string
	}{
		{"padded policy fingerprint", paddedFP},
		{"unpadded openssh fingerprint", unpaddedFP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			conn, err := d.Dial(ctx, DialParams{
				Host:               "127.0.0.1",
				Port:               defaultSSHPort,
				TargetID:           "dev_home_pc",
				HostKeyFingerprint: tc.fp,
				Timeout:            3 * time.Second,
			})
			cancel() // remoteops stops its dial context immediately after handoff.
			if err != nil {
				t.Fatalf("sshDialer.Dial() failed: %v", err)
			}
			defer conn.Close()
			if err := conn.(*sshConn).keepAlive(); err != nil {
				t.Fatalf("a negative SSH keepalive reply proves liveness: %v", err)
			}
			if _, err := io.WriteString(conn, "ok"); err != nil {
				t.Fatalf("write after handoff: %v", err)
			}
			buf := make([]byte, 2)
			if _, err := io.ReadFull(conn, buf); err != nil {
				t.Fatalf("read subsystem reply: %v", err)
			}
			if string(buf) != "ok" {
				t.Fatalf("reply = %q, want ok", string(buf))
			}
		})
	}

	t.Run("prepare allows the subsystem reply after a slow authentication", func(t *testing.T) {
		// Model a slow path through the relay. Neither phase is stalled,
		// but their combined duration exceeds a single phase budget.
		delayed := *d
		delayed.dialFn = func(ctx context.Context, cfg sshclient.DialConfig) (*sshclient.Client, error) {
			cfg.Host = "127.0.0.1"
			cfg.HostKeyFingerprint = unpaddedFP
			time.Sleep(300 * time.Millisecond)
			return sshclient.DialLoopbackTest(ctx, cfg, addr)
		}
		h := newHarness(t, nil, Deps{Dialer: &delayed, HandshakeTimeout: 500 * time.Millisecond})
		defer h.engine.Destroy()
		if raw := h.prepare(); !envelopeOK(raw) {
			t.Fatalf("prepare: %s", envelopeCode(raw))
		}
	})

	t.Run("prepare bounds a silent SSH peer after TCP connects", func(t *testing.T) {
		silent, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		stalled := *d
		stalled.dialFn = func(ctx context.Context, cfg sshclient.DialConfig) (*sshclient.Client, error) {
			cfg.Host = "127.0.0.1"
			cfg.HostKeyFingerprint = unpaddedFP
			client, err := sshclient.DialLoopbackTest(ctx, cfg, silent.Addr().String())
			if ctx.Err() != nil {
				t.Error("silent peer used up the entire prepare budget")
			}
			return client, err
		}
		h := newHarness(t, nil, Deps{Dialer: &stalled, HandshakeTimeout: 300 * time.Millisecond})
		defer h.engine.Destroy()
		if code := envelopeCode(h.prepare()); code != "handshake_timeout" {
			t.Fatalf("stalled prepare: %s", code)
		}
	})

	t.Run("cancel a pending subsystem request", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() {
			_, err := d.dialSubsystem(ctx, DialParams{Host: "127.0.0.1", TargetID: "dev_home_pc", HostKeyFingerprint: unpaddedFP}, sshclient.SubsystemSFTP)
			done <- err
		}()
		select {
		case <-pending:
			cancel()
		case err := <-done:
			t.Fatalf("dial returned before subsystem request: %v", err)
		case <-time.After(3 * time.Second):
			t.Fatal("no subsystem request")
		}
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("on cancel: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancel did not interrupt subsystem open")
		}
	})

	// Default production sshDialer still rejects non-22380 ports.
	prod := newDefaultDialer(deviceKey, time.Second)
	if _, err := prod.Dial(context.Background(), DialParams{
		Host:               "127.0.0.1",
		Port:               2222,
		TargetID:           "dev_home_pc",
		HostKeyFingerprint: paddedFP,
		Timeout:            time.Second,
	}); sshclient.CodeOf(err) != sshclient.CodeEndpointNotAllowed {
		t.Fatalf("production dialer port 2222 err = %v, want %s", err, sshclient.CodeEndpointNotAllowed)
	}
}
