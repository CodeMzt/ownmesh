// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// rfbTraceSnapshot is the test-only, secret-free wire trace exposed through
// the existing loopback peer control channel.
type rfbTraceSnapshot struct {
	SetPixelFormatHex                  []string       `json:"set_pixel_format_hex"`
	SetEncodingsHex                    []string       `json:"set_encodings_hex"`
	FBURMs                             []int64        `json:"fbur_ms"`
	ClipboardMessageTypeCounts         map[string]int `json:"clipboard_message_type_counts"`
	ContinuousUpdatesMessageTypeCounts map[string]int `json:"continuous_updates_message_type_counts"`
}

type rfbTraceRecorder struct {
	mu               sync.Mutex
	setPixelFormats  []string
	setEncodings     []string
	fburMs           []int64
	clipboardCounts  map[string]int
	continuousCounts map[string]int
	firstFBUROnce    sync.Once
	firstFBUR        chan struct{}
}

func newRFBTraceRecorder() *rfbTraceRecorder {
	return &rfbTraceRecorder{
		clipboardCounts:  map[string]int{"6": 0},
		continuousCounts: map[string]int{"150": 0},
		firstFBUR:        make(chan struct{}),
	}
}

func (r *rfbTraceRecorder) recordSetPixelFormat(raw []byte) {
	r.mu.Lock()
	r.setPixelFormats = append(r.setPixelFormats, hex.EncodeToString(raw))
	r.mu.Unlock()
}

func (r *rfbTraceRecorder) recordSetEncodings(raw []byte) {
	r.mu.Lock()
	r.setEncodings = append(r.setEncodings, hex.EncodeToString(raw))
	r.mu.Unlock()
}

func (r *rfbTraceRecorder) recordFBUR(at time.Time) {
	r.mu.Lock()
	r.fburMs = append(r.fburMs, at.UnixMilli())
	r.mu.Unlock()
	r.firstFBUROnce.Do(func() { close(r.firstFBUR) })
}

// waitForFirstFBUR lets the opt-in screen update fixture start only after the
// trace has observed a real client FramebufferUpdateRequest, without adding a
// field to the wire snapshot schema.
func (r *rfbTraceRecorder) waitForFirstFBUR(ctx context.Context) error {
	select {
	case <-r.firstFBUR:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *rfbTraceRecorder) recordMessageType(typ byte) {
	r.mu.Lock()
	switch typ {
	case 6:
		r.clipboardCounts["6"]++
	case 150:
		r.continuousCounts["150"]++
	}
	r.mu.Unlock()
}

func (r *rfbTraceRecorder) snapshot() rfbTraceSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	float := func(src []string) []string {
		out := make([]string, len(src))
		copy(out, src)
		return out
	}
	ms := make([]int64, len(r.fburMs))
	copy(ms, r.fburMs)
	clip := make(map[string]int, len(r.clipboardCounts))
	for k, v := range r.clipboardCounts {
		clip[k] = v
	}
	cont := make(map[string]int, len(r.continuousCounts))
	for k, v := range r.continuousCounts {
		cont[k] = v
	}
	return rfbTraceSnapshot{
		SetPixelFormatHex:                  float(r.setPixelFormats),
		SetEncodingsHex:                    float(r.setEncodings),
		FBURMs:                             ms,
		ClipboardMessageTypeCounts:         clip,
		ContinuousUpdatesMessageTypeCounts: cont,
	}
}

// rfbTraceProxy is a test-only pass-through between the production RFB guard
// and the synthetic or private Xtigervnc backend. It observes only bytes the
// guard has already validated and forwarded; it never logs auth or clipboard
// content and never changes production guard/client code.
type rfbTraceProxy struct {
	network  string
	target   string
	addr     string
	ln       net.Listener
	recorder *rfbTraceRecorder
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

func startRFBTraceProxy(t *testing.T, backend string) *rfbTraceProxy {
	t.Helper()
	var network, target, addr string
	var ln net.Listener
	switch {
	case strings.HasPrefix(backend, "tcp://"):
		network = "tcp"
		target = strings.TrimPrefix(backend, "tcp://")
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("trace proxy listen: %v", err)
		}
		ln = l
		addr = "tcp://" + l.Addr().String()
	case strings.HasPrefix(backend, "unix://"):
		network = "unix"
		target = strings.TrimPrefix(backend, "unix://")
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal("cannot protect trace proxy directory")
		}
		sock := filepath.Join(dir, "rfb-trace.sock")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatalf("trace proxy listen: %v", err)
		}
		if err := os.Chmod(sock, 0o600); err != nil {
			_ = l.Close()
			t.Fatal("cannot protect trace proxy socket")
		}
		info, err := os.Lstat(sock)
		if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
			_ = l.Close()
			t.Fatal("trace proxy did not create a private Unix socket")
		}
		ln = l
		addr = "unix://" + sock
	default:
		t.Fatalf("unsupported loopback VNC backend %q", backend)
	}
	p := &rfbTraceProxy{
		network: network, target: target, addr: addr, ln: ln,
		recorder: newRFBTraceRecorder(), conns: make(map[net.Conn]struct{}),
	}
	go p.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		for conn := range p.conns {
			_ = conn.Close()
		}
		p.mu.Unlock()
	})
	return p
}

func (p *rfbTraceProxy) acceptLoop() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		p.conns[conn] = struct{}{}
		p.mu.Unlock()
		go func(client net.Conn) {
			defer func() {
				p.mu.Lock()
				delete(p.conns, client)
				p.mu.Unlock()
				_ = client.Close()
			}()
			p.handle(client)
		}(conn)
	}
}

func (p *rfbTraceProxy) handle(client net.Conn) {
	backend, err := net.DialTimeout(p.network, p.target, 5*time.Second)
	if err != nil {
		return
	}
	defer backend.Close()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(client, backend)
		done <- struct{}{}
	}()
	go func() {
		_ = relayTraceClientToBackend(client, backend, p.recorder)
		done <- struct{}{}
	}()
	<-done
	_ = client.Close()
	_ = backend.Close()
	<-done
}

func forwardTraceExact(r io.Reader, w io.Writer, buf []byte) error {
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return writeAll(w, buf)
}

func relayTraceClientToBackend(client io.Reader, backend io.Writer, rec *rfbTraceRecorder) error {
	// RFB 3.8 VncAuth handshake client bytes: version, security selection,
	// 16-byte challenge response, ClientInit. None are recorded; the auth
	// response is zeroed immediately after forwarding.
	version := make([]byte, 12)
	if err := forwardTraceExact(client, backend, version); err != nil {
		return err
	}
	selection := make([]byte, 1)
	if err := forwardTraceExact(client, backend, selection); err != nil {
		return err
	}
	auth := make([]byte, 16)
	if err := forwardTraceExact(client, backend, auth); err != nil {
		for i := range auth {
			auth[i] = 0
		}
		return err
	}
	for i := range auth {
		auth[i] = 0
	}
	clientInit := make([]byte, 1)
	if err := forwardTraceExact(client, backend, clientInit); err != nil {
		return err
	}

	for {
		var typBuf [1]byte
		if _, err := io.ReadFull(client, typBuf[:]); err != nil {
			return err
		}
		typ := typBuf[0]
		switch typ {
		case 0: // SetPixelFormat: record exact 20-byte message.
			msg := make([]byte, 20)
			msg[0] = typ
			if _, err := io.ReadFull(client, msg[1:]); err != nil {
				return err
			}
			if err := writeAll(backend, msg); err != nil {
				return err
			}
			rec.recordSetPixelFormat(msg)
		case 2: // SetEncodings: record exact message bytes.
			hdr := make([]byte, 4)
			hdr[0] = typ
			if _, err := io.ReadFull(client, hdr[1:]); err != nil {
				return err
			}
			count := int(binary.BigEndian.Uint16(hdr[2:4]))
			if count > 64 {
				return fmt.Errorf("trace: unexpected SetEncodings count %d", count)
			}
			msg := make([]byte, 4+4*count)
			copy(msg, hdr)
			if count > 0 {
				if _, err := io.ReadFull(client, msg[4:]); err != nil {
					return err
				}
			}
			if err := writeAll(backend, msg); err != nil {
				return err
			}
			rec.recordSetEncodings(msg)
		case 3: // FramebufferUpdateRequest: timestamp only.
			msg := make([]byte, 10)
			msg[0] = typ
			if _, err := io.ReadFull(client, msg[1:]); err != nil {
				return err
			}
			at := time.Now()
			if err := writeAll(backend, msg); err != nil {
				return err
			}
			rec.recordFBUR(at)
		case 4: // KeyEvent
			msg := make([]byte, 8)
			msg[0] = typ
			if _, err := io.ReadFull(client, msg[1:]); err != nil {
				return err
			}
			if err := writeAll(backend, msg); err != nil {
				return err
			}
		case 5: // PointerEvent
			msg := make([]byte, 6)
			msg[0] = typ
			if _, err := io.ReadFull(client, msg[1:]); err != nil {
				return err
			}
			if err := writeAll(backend, msg); err != nil {
				return err
			}
		case 6: // ClientCutText: count message type only, stream payload unread/not retained.
			hdr := make([]byte, 8)
			hdr[0] = typ
			if _, err := io.ReadFull(client, hdr[1:]); err != nil {
				return err
			}
			rawLen := int32(binary.BigEndian.Uint32(hdr[4:8]))
			payloadLen := int64(rawLen)
			if payloadLen < 0 {
				payloadLen = -payloadLen
			}
			if err := writeAll(backend, hdr); err != nil {
				return err
			}
			rec.recordMessageType(typ)
			if payloadLen > 0 {
				if _, err := io.CopyN(backend, client, payloadLen); err != nil {
					return err
				}
			}
		case 248: // ClientFence
			hdr := make([]byte, 9)
			hdr[0] = typ
			if _, err := io.ReadFull(client, hdr[1:]); err != nil {
				return err
			}
			if err := writeAll(backend, hdr); err != nil {
				return err
			}
			if payloadLen := int64(hdr[8]); payloadLen > 0 {
				if _, err := io.CopyN(backend, client, payloadLen); err != nil {
					return err
				}
			}
		case 150: // EnableContinuousUpdates: count type only; guard normally rejects before here.
			msg := make([]byte, 10)
			msg[0] = typ
			if _, err := io.ReadFull(client, msg[1:]); err != nil {
				return err
			}
			if err := writeAll(backend, msg); err != nil {
				return err
			}
			rec.recordMessageType(typ)
		default:
			// Guard only forwards allowlisted messages; stay transparent if
			// anything unexpected appears.
			if err := writeAll(backend, typBuf[:]); err != nil {
				return err
			}
			_, err := io.Copy(backend, client)
			return err
		}
	}
}

func TestRFBTraceFixtureRecordsAllowedWireBytesAndCountsOnly(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	client := h.dial(h.devA)
	ch, err := openSubsystem(client, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open ownmesh-rfb: %v", err)
	}
	rc := newRFBConn(t, ch)
	if err := rc.handshake("password"); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	pf := pfMsg()
	enc := encMsg(0, 1, 5, 7, -223, -308, -312, -1062731778)
	fb1 := fbur(0, 0, 0, 64, 48)
	fb2 := fbur(1, 0, 0, 2, 2)
	cut := cutText([]byte("clipboard-trace-secret-never-record"))
	for _, item := range []struct {
		msg []byte
		typ byte
	}{
		{pf, 0}, {enc, 2}, {fb1, 3}, {fb2, 3}, {cut, 6},
	} {
		if err := rc.write(item.msg); err != nil {
			t.Fatalf("write message type %d: %v", item.typ, err)
		}
		if got := vncRx(t, h, item.typ); !bytesEqual(got, item.msg) {
			t.Fatalf("message type %d was not relayed intact", item.typ)
		}
	}

	snap := h.trace.snapshot()
	if !reflect.DeepEqual(snap.SetPixelFormatHex, []string{hex.EncodeToString(pf)}) {
		t.Fatalf("SetPixelFormat trace = %v", snap.SetPixelFormatHex)
	}
	if !reflect.DeepEqual(snap.SetEncodingsHex, []string{hex.EncodeToString(enc)}) {
		t.Fatalf("SetEncodings trace = %v", snap.SetEncodingsHex)
	}
	if len(snap.FBURMs) != 2 || snap.FBURMs[0] <= 0 || snap.FBURMs[1] < snap.FBURMs[0] {
		t.Fatalf("FBUR timestamps = %v", snap.FBURMs)
	}
	if snap.ClipboardMessageTypeCounts["6"] != 1 {
		t.Fatalf("clipboard message type count = %v", snap.ClipboardMessageTypeCounts)
	}
	if snap.ContinuousUpdatesMessageTypeCounts["150"] != 0 {
		t.Fatalf("Continuous Updates count = %v", snap.ContinuousUpdatesMessageTypeCounts)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal trace: %v", err)
	}
	for _, forbidden := range []string{
		"clipboard-trace-secret-never-record", "password", "credential", "principal", "identity",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("trace JSON leaked %q: %s", forbidden, raw)
		}
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal trace: %v", err)
	}
	if len(fields) != 5 {
		t.Fatalf("trace has unexpected fields: %v", fields)
	}
}

func TestRFBTraceFixtureExcludesGuardRejectedClientMessages(t *testing.T) {
	h := newHarness(t, nil)
	h.fetch()
	clientA := h.dial(h.devA)
	chA, err := openSubsystem(clientA, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open ownmesh-rfb: %v", err)
	}
	rcA := newRFBConn(t, chA)
	if err := rcA.handshake("password"); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	pf := pfMsg()
	if err := rcA.write(pf); err != nil {
		t.Fatal(err)
	}
	vncRx(t, h, 0)

	clientB := h.dial(h.devB)
	chB, err := openSubsystem(clientB, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open view relay: %v", err)
	}
	rcB := newRFBConn(t, chB)
	if err := rcB.handshake("password"); err != nil {
		t.Fatalf("view handshake: %v", err)
	}
	badPF := pfMsg()
	badPF[4+10] = 8
	_ = rcB.write(badPF)
	if !rcB.expectClosedTO(3 * time.Second) {
		t.Fatal("non-canonical SetPixelFormat did not close the relay")
	}
	if !waitEvent(t, h, "rfb_violation", "unsupported_pixel_format", h.devB.ID) {
		t.Fatalf("missing pixel format violation: %s", dumpAudit(h))
	}

	clientC := h.dial(h.devC)
	chC, err := openSubsystem(clientC, "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open no-clipboard relay: %v", err)
	}
	rcC := newRFBConn(t, chC)
	if err := rcC.handshake("password"); err != nil {
		t.Fatalf("no-clipboard handshake: %v", err)
	}
	_ = rcC.write(encMsg(0, -313))
	if !rcC.expectClosedTO(3 * time.Second) {
		t.Fatal("Continuous Updates encoding did not close the relay")
	}
	if !waitEvent(t, h, "rfb_violation", "unsupported_encoding", h.devC.ID) {
		t.Fatalf("missing encoding violation: %s", dumpAudit(h))
	}

	chCU, err := openSubsystem(h.dial(h.devA), "ownmesh-rfb")
	if err != nil {
		t.Fatalf("open CU relay: %v", err)
	}
	rcCU := newRFBConn(t, chCU)
	if err := rcCU.handshake("password"); err != nil {
		t.Fatalf("CU handshake: %v", err)
	}
	enableCU := make([]byte, 10)
	enableCU[0] = 150
	enableCU[1] = 1
	_ = rcCU.write(enableCU)
	if !rcCU.expectClosedTO(3 * time.Second) {
		t.Fatal("EnableContinuousUpdates did not close the relay")
	}
	if !waitEvent(t, h, "rfb_violation", "unsupported_message", h.devA.ID) {
		t.Fatalf("missing CU violation: %s", dumpAudit(h))
	}

	snap := h.trace.snapshot()
	if !reflect.DeepEqual(snap.SetPixelFormatHex, []string{hex.EncodeToString(pf)}) {
		t.Fatalf("rejected pixel format entered trace: %v", snap.SetPixelFormatHex)
	}
	if len(snap.SetEncodingsHex) != 0 {
		t.Fatalf("rejected SetEncodings entered trace: %v", snap.SetEncodingsHex)
	}
	if snap.ContinuousUpdatesMessageTypeCounts["150"] != 0 {
		t.Fatalf("rejected Continuous Updates counted: %v", snap.ContinuousUpdatesMessageTypeCounts)
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
