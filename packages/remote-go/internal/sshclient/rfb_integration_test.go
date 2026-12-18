// SPDX-License-Identifier: GPL-3.0-or-later

package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ownmesh/remote-go/internal/rfb"
	"ownmesh/remote-go/internal/vnc"
)

const sshRFBTestCredential = "pass1234"

func TestSSHLoopbackRFBSubsystemHandshake(t *testing.T) {
	hostKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceKey := newFakeSSHKey(t)
	deviceSigner := newTestSigner(t, deviceKey)
	srv := startTestSSHServer(t, hostKey, []ssh.PublicKey{deviceSigner.PublicKey()})
	srv.setSubsystemHandler(func(ch ssh.Channel, name string) bool {
		if name != SubsystemRFB {
			return false
		}
		serveSSHRFB(t, ch)
		return true
	})
	signer := newTestSigner(t, deviceKey)
	algorithms := []string{ssh.KeyAlgoECDSA256}
	cfg := DialConfig{
		Host: "127.0.0.1", User: "dev_phone_a", Timeout: 3 * time.Second,
		HostKeyFingerprint: srv.fingerprint(), HostKeyAlgorithms: algorithms, Signer: signer,
	}
	client, err := dialTo(context.Background(), &cfg, algorithms, srv.addr())
	if err != nil {
		t.Fatalf("dial loopback SSH: %v", err)
	}
	defer client.Close()
	stream, err := client.OpenSubsystem(SubsystemRFB)
	if err != nil {
		t.Fatalf("open ownmesh-rfb subsystem: %v", err)
	}
	defer stream.Close()
	credential := func() ([]byte, error) { return []byte(sshRFBTestCredential), nil }
	rfbClient := rfb.NewClient(stream, rfb.Options{
		Credential: credential,
		Policy:     rfb.Policy{Remote: "view", Clipboard: false},
	})
	init, err := rfbClient.Handshake()
	if err != nil {
		t.Fatalf("RFB handshake over SSH subsystem: %v", err)
	}
	if init.Width != 64 || init.Height != 48 || init.Name != "SSH Fixture" {
		t.Fatalf("ServerInit = %+v", init)
	}
	if err := rfbClient.RequestUpdate(false); err != nil {
		t.Fatalf("request first frame: %v", err)
	}
	ev, err := rfbClient.ReadMessage()
	if err != nil {
		t.Fatalf("read first frame: %v", err)
	}
	if ev.Kind != rfb.EventFramebufferUpdate || ev.Rects != 1 || ev.Width != 64 || ev.Height != 48 {
		t.Fatalf("frame event = %+v", ev)
	}
	fb := rfbClient.FrameBuffer()
	r, g, b, a := fb.Pixel(0, 0)
	if r != 16 || g != 32 || b != 48 || a != 255 {
		t.Fatalf("pixel(0,0) = %d,%d,%d,%d", r, g, b, a)
	}
	r, g, b, a = fb.Pixel(1, 0)
	if r != 255 || g != 0 || b != 0 || a != 255 {
		t.Fatalf("pixel(1,0) = %d,%d,%d,%d", r, g, b, a)
	}
	srv.mu.Lock()
	accepted := append([]string(nil), srv.acceptedSubsys...)
	srv.mu.Unlock()
	foundRFB := false
	for _, name := range accepted {
		if name == SubsystemRFB {
			foundRFB = true
		}
	}
	if !foundRFB {
		t.Fatalf("ownmesh-rfb subsystem was not accepted: %v", accepted)
	}
}

func serveSSHRFB(t *testing.T, conn ssh.Channel) {
	t.Helper()
	defer conn.Close()
	readFull := func(buf []byte) error {
		_, err := io.ReadFull(conn, buf)
		return err
	}
	if _, err := conn.Write([]byte(rfb.ProtocolVersionString)); err != nil {
		return
	}
	var ver [12]byte
	if err := readFull(ver[:]); err != nil || string(ver[:]) != rfb.ProtocolVersionString {
		return
	}
	if _, err := conn.Write([]byte{2, rfb.SecurityTypeNone, rfb.SecurityTypeVncAuth}); err != nil {
		return
	}
	var sel [1]byte
	if err := readFull(sel[:]); err != nil || sel[0] != rfb.SecurityTypeVncAuth {
		return
	}
	challenge := make([]byte, 16)
	for i := range challenge {
		challenge[i] = byte(i * 0x11)
	}
	if _, err := conn.Write(challenge); err != nil {
		return
	}
	var resp [16]byte
	if err := readFull(resp[:]); err != nil {
		return
	}
	want, err := vnc.Response([]byte(sshRFBTestCredential), challenge)
	if err != nil || subtle.ConstantTimeCompare(resp[:], want[:]) != 1 {
		t.Errorf("VncAuth response mismatch over SSH subsystem")
		return
	}
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return
	}
	var ci [1]byte
	if err := readFull(ci[:]); err != nil || ci[0] != 0 {
		return
	}
	init := make([]byte, 0, 24+11)
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], 64)
	binary.BigEndian.PutUint16(hdr[2:4], 48)
	init = append(init, hdr[:]...)
	pf := rfb.CanonicalPixelFormat().Marshal()
	init = append(init, pf[:]...)
	var nl [4]byte
	binary.BigEndian.PutUint32(nl[:], 11)
	init = append(init, nl[:]...)
	init = append(init, []byte("SSH Fixture")...)
	if _, err := conn.Write(init); err != nil {
		return
	}
	var setPF [20]byte
	if err := readFull(setPF[:]); err != nil {
		return
	}
	wantPF := rfb.CanonicalSetPixelFormatMessage()
	if !bytes.Equal(setPF[:], wantPF[:]) {
		t.Errorf("SetPixelFormat over SSH = %x, want %x", setPF, wantPF)
		return
	}
	var seHdr [4]byte
	if err := readFull(seHdr[:]); err != nil {
		return
	}
	count := int(binary.BigEndian.Uint16(seHdr[2:4]))
	body := make([]byte, count*4)
	if err := readFull(body); err != nil {
		return
	}
	if seHdr[0] != rfb.ClientMsgSetEncodings || count != 7 {
		t.Errorf("SetEncodings header = %x", seHdr)
		return
	}
	wantEncs := rfb.AllowedEncodings(false, false)
	for i, enc := range wantEncs {
		got := int32(binary.BigEndian.Uint32(body[i*4:]))
		if got != enc {
			t.Errorf("SetEncodings[%d] = %d, want %d", i, got, enc)
		}
	}
	// First non-incremental FramebufferUpdateRequest.
	var fbur [10]byte
	if err := readFull(fbur[:]); err != nil {
		return
	}
	if fbur[0] != rfb.ClientMsgFramebufferUpdateRequest || fbur[1] != 0 {
		t.Errorf("first FBUR = %x", fbur)
		return
	}
	// Send a 2x1 raw rect: #102030 and red.
	msg := []byte{0, 0, 0, 1}
	var rh [12]byte
	binary.BigEndian.PutUint16(rh[4:6], 2)
	binary.BigEndian.PutUint16(rh[6:8], 1)
	msg = append(msg, rh[:]...)
	msg = append(msg, 48, 32, 16, 0, 0, 0, 255, 0)
	_, _ = conn.Write(msg)
}
