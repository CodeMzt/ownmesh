package agent_test

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/audit"
)

// vncRx waits for the next post-auth client message received by the fake VNC
// backend and checks its type.
func vncRx(t *testing.T, h *harness, typ byte) []byte {
	t.Helper()
	select {
	case msg := <-h.vnc.rx:
		if len(msg) == 0 || msg[0] != typ {
			t.Fatalf("fake VNC received message type %v, want %d", msg, typ)
		}
		return msg
	case <-time.After(3 * time.Second):
		t.Fatalf("fake VNC did not receive message type %d; audit=%s", typ, dumpAudit(h))
		return nil
	}
}

func vncNoRx(t *testing.T, h *harness, d time.Duration) {
	t.Helper()
	select {
	case msg := <-h.vnc.rx:
		t.Fatalf("fake VNC unexpectedly received message type %d", msg[0])
	case <-time.After(d):
	}
}

func dumpAudit(h *harness) string {
	out := ""
	for _, ev := range h.audit.Events() {
		out += "[" + ev.Event + ":" + ev.Code + ":" + ev.Principal + ":" + ev.Reason + "]"
	}
	return out
}

func hasEvent(al *audit.Logger, event, code, principal string) bool {
	for _, ev := range al.Events() {
		if ev.Event == event && (code == "" || ev.Code == code) && (principal == "" || ev.Principal == principal) {
			return true
		}
	}
	return false
}

func waitEvent(t *testing.T, h *harness, event, code, principal string) bool {
	t.Helper()
	for i := 0; i < 400; i++ {
		if hasEvent(h.audit, event, code, principal) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func TestRFBTransportLossReleasesBackend(t *testing.T) {
	for _, phase := range []string{"waiting_for_banner", "after_frame", "half_close_unread_frame"} {
		t.Run(phase, func(t *testing.T) {
			opts := defaultVNCOpts()
			opts.width, opts.height = 1024, 768
			if phase == "waiting_for_banner" {
				// A single-viewer backend can accept TCP but delay its greeting.
				opts.version = ""
			}
			h := newHarness(t, &opts)
			h.fetch()
			client := h.dial(h.devA)
			ch, err := openSubsystem(client, "ownmesh-rfb")
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-h.vnc.accepted:
			case <-time.After(3 * time.Second):
				t.Fatal("backend did not accept the connection")
			}
			if phase != "waiting_for_banner" {
				rc := newRFBConn(t, ch)
				if err := rc.handshake(opts.password); err != nil {
					t.Fatal(err)
				}
				frame := rawRectUpdate(0, 0, 1, 1, 0, make([]byte, 4))
				h.vnc.send <- frame
				if got, err := rc.readFullTO(len(frame), 3*time.Second); err != nil || !bytes.Equal(got, frame) {
					t.Fatalf("frame not received: %v", err)
				}
				if phase == "half_close_unread_frame" {
					// Exceed the SSH channel window, then send EOF while the
					// next frame is in flight without consuming its payload.
					h.vnc.send <- rawRectUpdate(0, 0, 1024, 768, 0, make([]byte, 1024*768*4))
					if _, err := rc.readFullTO(16, 3*time.Second); err != nil {
						t.Fatal(err)
					}
				}
			}
			if phase == "half_close_unread_frame" {
				if err := ch.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			} else {
				// Drop the SSH transport without first closing the channel.
				_ = client.Close()
			}
			select {
			case <-h.vnc.lastDone:
			case <-time.After(2 * time.Second):
				t.Fatal("VNC socket still open after SSH transport loss")
			}
		})
	}
}

func TestRFBThroughSSHGuard(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()

	// ---- view-only device (devB) ----
	vncNoRx(t, h, 10*time.Millisecond)
	clientB := h.dial(h.devB)
	chB, err := openSubsystem(clientB, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open ownmesh-rfb (view): %v", err)
	}
	rcB := newRFBConn(t, chB)
	if err := rcB.handshake("password"); err != nil {
		t.Fatalf("view handshake: %v", err)
	}
	if rcB.w != 64 || rcB.h != 48 {
		t.Fatalf("ServerInit = %dx%d", rcB.w, rcB.h)
	}
	// Canonical SetPixelFormat, allowlisted SetEncodings, FBUR are relayed.
	if err := rcB.write(pfMsg()); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 0); !bytes.Equal(got, pfMsg()) {
		t.Fatalf("SetPixelFormat relayed mismatch")
	}
	encs := encMsg(0, 1, 5, 7, -223, -308, -312)
	if err := rcB.write(encs); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 2); !bytes.Equal(got, encs) {
		t.Fatalf("SetEncodings relayed mismatch")
	}
	fb := fbur(0, 0, 0, 64, 48)
	if err := rcB.write(fb); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 3); !bytes.Equal(got, fb) {
		t.Fatalf("FBUR relayed mismatch")
	}
	// Server framebuffer update reaches the client.
	frame := rawRectUpdate(0, 0, 2, 2, 0, bytes.Repeat([]byte{0x10, 0x20, 0x30, 0x40}, 4))
	h.vnc.send <- frame
	got, err := rcB.readFullTO(len(frame), 3*time.Second)
	if err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("client did not receive raw FB update: %v", err)
	}
	// View-only input is rejected and the relay closes with an audit event.
	if err := rcB.write(keyEv(1, 0x61)); err != nil {
		// The channel may already be closing; the outcome is checked below.
	}
	if !rcB.expectClosedTO(3 * time.Second) {
		t.Fatalf("view-only KeyEvent did not close the relay; audit=%s", dumpAudit(h))
	}
	if !waitEvent(t, h, "rfb_violation", "policy_violation", h.devB.ID) {
		t.Fatalf("view KeyEvent policy violation not audited: %s", dumpAudit(h))
	}
	vncNoRx(t, h, 80*time.Millisecond)

	// Pointer and clipboard from view-only device close the relay too.
	for _, tc := range []struct {
		name string
		msg  []byte
	}{
		{"pointer", ptrEv(1, 5, 5)},
		{"cut_text", cutText([]byte("nope"))},
		{"ext_cut_text", extCutText(1, []byte("nope"))},
	} {
		ch, err := openSubsystem(clientB, "ownmesh-rfb")
		if err != nil {
			t.Fatalf("view reconnect (%s): %v", tc.name, err)
		}
		rc := newRFBConn(t, ch)
		if err := rc.handshake("password"); err != nil {
			t.Fatalf("view handshake (%s): %v", tc.name, err)
		}
		_ = rc.write(tc.msg)
		if !rc.expectClosedTO(3 * time.Second) {
			t.Fatalf("view-only %s did not close the relay", tc.name)
		}
	}
	// View-only cannot offer the extended clipboard encoding.
	chV, _ := openSubsystem(clientB, "ownmesh-rfb")
	rcV := newRFBConn(t, chV)
	if err := rcV.handshake("password"); err != nil {
		t.Fatal(err)
	}
	_ = rcV.write(encMsg(0, -1063131698))
	if !rcV.expectClosedTO(3*time.Second) || !waitEvent(t, h, "rfb_violation", "unsupported_encoding", h.devB.ID) {
		t.Fatalf("view extended-clipboard encoding was not rejected: %s", dumpAudit(h))
	}

	// ---- control + clipboard device (devA) ----
	clientA := h.dial(h.devA)
	chA, err := openSubsystem(clientA, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open ownmesh-rfb (control): %v", err)
	}
	rcA := newRFBConn(t, chA)
	if err := rcA.handshake("password"); err != nil {
		t.Fatalf("control handshake: %v", err)
	}
	key := keyEv(1, 0x41)
	ptr := ptrEv(1, 10, 20)
	cut := cutText([]byte("hello clipboard"))
	ext := extCutText(1, []byte("ext-data"))
	if err := rcA.write(key); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 4); !bytes.Equal(got, key) {
		t.Fatalf("KeyEvent relayed mismatch")
	}
	if err := rcA.write(ptr); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 5); !bytes.Equal(got, ptr) {
		t.Fatalf("PointerEvent relayed mismatch")
	}
	encClip := encMsg(0, 1, 5, 7, -223, -308, -312, -1063131698)
	if err := rcA.write(encClip); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 2); !bytes.Equal(got, encClip) {
		t.Fatalf("extended clipboard encoding not forwarded for control+clipboard")
	}
	if err := rcA.write(cut); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 6); !bytes.Equal(got, cut) {
		t.Fatalf("ClientCutText relayed mismatch")
	}
	if err := rcA.write(ext); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 6); !bytes.Equal(got, ext) {
		t.Fatalf("extended ClientCutText relayed mismatch")
	}
	// ServerCutText is forwarded only for control+clipboard.
	sc := serverCutText([]byte("from-server"))
	h.vnc.send <- sc
	gotS, errS := rcA.readFullTO(len(sc), 3*time.Second)
	if errS != nil || !bytes.Equal(gotS, sc) {
		t.Fatalf("ServerCutText not forwarded: %v", errS)
	}
	extSrv := make([]byte, 8+4+4)
	extSrv[0] = 3
	neg := int32(-8)
	binary.BigEndian.PutUint32(extSrv[4:8], uint32(neg))
	binary.BigEndian.PutUint32(extSrv[8:12], 1)
	copy(extSrv[12:], []byte("srv!"))
	h.vnc.send <- extSrv
	gotS2, errS2 := rcA.readFullTO(len(extSrv), 3*time.Second)
	if errS2 != nil || !bytes.Equal(gotS2, extSrv) {
		t.Fatalf("extended ServerCutText not forwarded: %v", errS2)
	}

	// Malformed / disallowed client messages close the control relay.
	type badCase struct {
		name string
		msg  []byte
		code string
	}
	pfBad := pfMsg()
	pfBad[4+10] = 8 // red shift 8 instead of 16
	pfPad := pfMsg()
	pfPad[19] = 1
	enableCU := make([]byte, 10)
	enableCU[0] = 150
	enableCU[1] = 1
	bigCut := cutText(bytes.Repeat([]byte("a"), 65537))
	cases := []badCase{
		{"pixel_shift", pfBad, "unsupported_pixel_format"},
		{"pixel_padding", pfPad, "unsupported_pixel_format"},
		{"continuous_updates_encoding", encMsg(0, -313), "unsupported_encoding"},
		{"zrle_encoding", encMsg(0, 16), "unsupported_encoding"},
		{"enable_continuous_updates", enableCU, "unsupported_message"},
		{"unknown_message", []byte{200}, "unsupported_message"},
		{"cut_text_too_large", bigCut, "clipboard_too_large"},
		{"cut_text_invalid_utf8", cutText([]byte{0xff, 0xfe}), "invalid_clipboard"},
	}
	for _, tc := range cases {
		chX, err := openSubsystem(clientA, "ownmesh-rfb")
		if err != nil {
			t.Fatalf("reconnect (%s): %v", tc.name, err)
		}
		rcX := newRFBConn(t, chX)
		if err := rcX.handshake("password"); err != nil {
			t.Fatalf("handshake (%s): %v", tc.name, err)
		}
		_ = rcX.write(tc.msg)
		if !rcX.expectClosedTO(3 * time.Second) {
			t.Fatalf("%s did not close relay", tc.name)
		}
		if !waitEvent(t, h, "rfb_violation", tc.code, h.devA.ID) {
			t.Fatalf("%s: missing rfb_violation audit code %s: %s", tc.name, tc.code, dumpAudit(h))
		}
	}

	// ---- control without clipboard (devC, P-256) ----
	clientC := h.dial(h.devC)
	chC, err := openSubsystem(clientC, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open ownmesh-rfb (devC): %v", err)
	}
	rcC := newRFBConn(t, chC)
	if err := rcC.handshake("password"); err != nil {
		t.Fatalf("devC handshake: %v", err)
	}
	// Input is allowed for control.
	if err := rcC.write(keyEv(1, 0x42)); err != nil {
		t.Fatal(err)
	}
	if got := vncRx(t, h, 4); !bytes.Equal(got, keyEv(1, 0x42)) {
		t.Fatalf("devC KeyEvent relayed mismatch")
	}
	// ClientCutText is rejected because clipboard=false.
	_ = rcC.write(cutText([]byte("no clipboard")))
	if !rcC.expectClosedTO(3*time.Second) || !waitEvent(t, h, "rfb_violation", "policy_violation", h.devC.ID) {
		t.Fatalf("devC clipboard text was not rejected: %s", dumpAudit(h))
	}
	// ServerCutText is blocked for control without clipboard.
	chC2, _ := openSubsystem(clientC, "ownmesh-rfb")
	rcC2 := newRFBConn(t, chC2)
	if err := rcC2.handshake("password"); err != nil {
		t.Fatal(err)
	}
	h.vnc.send <- serverCutText([]byte("blocked"))
	if !rcC2.expectClosedTO(3 * time.Second) {
		t.Fatalf("ServerCutText was forwarded without clipboard grant")
	}
}

func TestRFBSecurityNoneRejected(t *testing.T) {
	opts := defaultVNCOpts()
	opts.securityTypes = []byte{1, 2}
	h := newHarness(t, &opts)
	h.fetch()
	client := h.dial(h.devA)
	ch, err := openSubsystem(client, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open rfb: %v", err)
	}
	rc := newRFBConn(t, ch)
	if err := rc.handshake("password"); err == nil {
		t.Fatalf("handshake succeeded despite server offering security type None")
	}
	if !waitEvent(t, h, "rfb_violation", "insecure_security_type", h.devA.ID) {
		t.Fatalf("None security type not audited: %s", dumpAudit(h))
	}
}

func TestRFBLeaseExpiryAndDowngrade(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	clientA := h.dial(h.devA)

	// Open a relay and confirm it is live.
	ch, err := openSubsystem(clientA, "ownmesh-rfb")
	if err != nil {
		t.Fatal(err)
	}
	rc := newRFBConn(t, ch)
	if err := rc.handshake("password"); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if err := rc.write(fbur(0, 0, 0, 64, 48)); err != nil {
		t.Fatal(err)
	}
	vncRx(t, h, 3)

	// Lease deadline passes while the relay is open and idle.
	h.clock.Add(121 * time.Second)
	h.advanceWall(121 * time.Second)
	h.manager.CheckDeadline()
	if !rc.expectClosedTO(3 * time.Second) {
		t.Fatalf("open relay was not closed at the monotonic lease deadline; audit=%s", dumpAudit(h))
	}
	if !waitEvent(t, h, "lease_expired", "lease_expired", "") {
		t.Fatalf("lease expiry not audited: %s", dumpAudit(h))
	}
	if !waitEvent(t, h, "rfb_close", "lease_expired", h.devA.ID) {
		t.Fatalf("relay close reason not audited: %s", dumpAudit(h))
	}
	// New authentication denied until a fresh lease is verified.
	if _, err := h.dialDev(h.devA); err == nil {
		t.Fatalf("auth accepted after expiry")
	}
	h.fetch()
	clientA2 := h.dial(h.devA)

	// Open relay under control+clipboard, then downgrade to view via a
	// policy_revision change; the existing relay must close immediately.
	ch2, err := openSubsystem(clientA2, "ownmesh-rfb")
	if err != nil {
		t.Fatal(err)
	}
	rc2 := newRFBConn(t, ch2)
	if err := rc2.handshake("password"); err != nil {
		t.Fatalf("handshake after fresh lease: %v", err)
	}
	h.updateGrant(h.devA.ID, func(g *grant) {
		g.Remote = "view"
		g.Clipboard = false
	})
	h.fetch()
	if !rc2.expectClosedTO(3 * time.Second) {
		t.Fatalf("relay not closed after grant downgrade; audit=%s", dumpAudit(h))
	}
	if !waitEvent(t, h, "rfb_close", "policy_downgraded", h.devA.ID) {
		t.Fatalf("downgrade close not audited: %s", dumpAudit(h))
	}
	// New relay under the downgraded view grant cannot inject input.
	ch3, err := openSubsystem(clientA2, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open relay under view grant: %v", err)
	}
	rc3 := newRFBConn(t, ch3)
	if err := rc3.handshake("password"); err != nil {
		t.Fatalf("view handshake: %v", err)
	}
	_ = rc3.write(keyEv(1, 0x43))
	if !rc3.expectClosedTO(3*time.Second) || !waitEvent(t, h, "rfb_violation", "policy_violation", h.devA.ID) {
		t.Fatalf("downgraded relay did not reject KeyEvent: %s", dumpAudit(h))
	}

	// Restore control+clipboard, open a relay, then revoke only clipboard.
	h.updateGrant(h.devA.ID, func(g *grant) {
		g.Remote = "control"
		g.Clipboard = true
	})
	h.fetch()
	ch4, err := openSubsystem(clientA2, "ownmesh-rfb")
	if err != nil {
		t.Fatal(err)
	}
	rc4 := newRFBConn(t, ch4)
	if err := rc4.handshake("password"); err != nil {
		t.Fatal(err)
	}
	h.updateGrant(h.devA.ID, func(g *grant) { g.Clipboard = false })
	h.fetch()
	if !rc4.expectClosedTO(3 * time.Second) {
		t.Fatalf("relay not closed after clipboard revocation: %s", dumpAudit(h))
	}
}
