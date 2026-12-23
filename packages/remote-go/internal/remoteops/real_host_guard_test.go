//go:build !ownmesh_no_ssh

// SPDX-License-Identifier: GPL-3.0-or-later

package remoteops

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ownmesh/remote-go/internal/sshclient"
	"ownmesh/remote-go/internal/transport"
	"ownmesh/remote-go/internal/vnc"
)

const (
	realGuardTargetID = "dev_home_pc"
	realGuardPassword = "pass1234"
	realGuardWidth    = 640
	realGuardHeight   = 480
)

type rfbTraceSnapshot struct {
	SetPixelFormatHex                  []string       `json:"set_pixel_format_hex"`
	SetEncodingsHex                    []string       `json:"set_encodings_hex"`
	FBURMs                             []int64        `json:"fbur_ms"`
	ClipboardMessageTypeCounts         map[string]int `json:"clipboard_message_type_counts"`
	ContinuousUpdatesMessageTypeCounts map[string]int `json:"continuous_updates_message_type_counts"`
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type hostAgentPeer struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	lines  chan string
	stderr lockedBuffer
	mu     sync.Mutex
	closed bool
	waitCh chan error
}

func startHostAgentPeer(t *testing.T, pubB64URL string, credential []byte) (*hostAgentPeer, int, string) {
	t.Helper()
	bin := resolveHostAgentTestBinary(t)
	cmd := exec.Command(bin,
		"-test.run=^TestDesktopLoopbackPeer$",
		"-test.timeout=90s",
	)
	cmd.Env = append(os.Environ(),
		"OWNMESH_DESKTOP_LOOPBACK=1",
		"OWNMESH_DESKTOP_LOOPBACK_MOTION=0",
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("host-agent peer stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("host-agent peer stdout pipe: %v", err)
	}
	p := &hostAgentPeer{
		t:      t,
		cmd:    cmd,
		stdin:  stdin,
		lines:  make(chan string, 16),
		waitCh: make(chan error, 1),
	}
	cmd.Stderr = &p.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start host-agent loopback peer %s: %v", bin, err)
	}
	go func() {
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			p.lines <- scanner.Text()
		}
		close(p.lines)
	}()
	go func() {
		p.waitCh <- cmd.Wait()
	}()
	t.Cleanup(p.shutdown)

	var hello struct {
		Port        int    `json:"port"`
		Fingerprint string `json:"fingerprint"`
	}
	rawHello := p.exchange(map[string]any{
		"public":     pubB64URL,
		"credential": credential,
		"tigerVNC":   true,
	})
	if err := json.Unmarshal(rawHello, &hello); err != nil {
		t.Fatalf("decode peer hello %q: %v", string(rawHello), err)
	}
	if hello.Port < 1 || hello.Port > 65535 || hello.Fingerprint == "" {
		t.Fatalf("invalid peer hello: %+v", hello)
	}
	return p, hello.Port, hello.Fingerprint
}

func resolveHostAgentTestBinary(t *testing.T) string {
	t.Helper()
	if prebuilt := strings.TrimSpace(os.Getenv("OWNMESH_HOST_AGENT_TEST_BIN")); prebuilt != "" {
		info, err := os.Stat(prebuilt)
		if err != nil {
			t.Fatalf("OWNMESH_HOST_AGENT_TEST_BIN=%q unavailable: %v", prebuilt, err)
		}
		if info.IsDir() {
			t.Fatalf("OWNMESH_HOST_AGENT_TEST_BIN=%q is a directory", prebuilt)
		}
		return prebuilt
	}
	hostAgentDir := filepath.Clean(filepath.Join("..", "..", "..", "..", "services", "host-agent"))
	if info, err := os.Stat(hostAgentDir); err != nil || !info.IsDir() {
		t.Fatalf("host-agent directory %q not found: %v", hostAgentDir, err)
	}
	out := filepath.Join(t.TempDir(), "host-agent-agent.test")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-c", "-o", out, "./internal/agent")
	cmd.Dir = hostAgentDir
	combined, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("compile host-agent test binary failed: %v\n%s", err, string(combined))
	}
	return out
}

func (p *hostAgentPeer) exchange(req any) json.RawMessage {
	p.t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		p.t.Fatalf("marshal peer request: %v", err)
	}
	if _, err := p.stdin.Write(append(payload, '\n')); err != nil {
		p.t.Fatalf("write peer request %s: %v (stderr: %s)", string(payload), err, p.stderr.String())
	}
	select {
	case line, ok := <-p.lines:
		if !ok {
			p.t.Fatalf("host-agent peer closed stdout unexpectedly (stderr: %s)", p.stderr.String())
		}
		return json.RawMessage(line)
	case <-time.After(15 * time.Second):
		p.t.Fatalf("timed out waiting for host-agent peer reply to %s (stderr: %s)", string(payload), p.stderr.String())
		return nil
	}
}

func (p *hostAgentPeer) expectTrue(op string) {
	p.t.Helper()
	raw := p.exchange(op)
	var ok bool
	if err := json.Unmarshal(raw, &ok); err != nil || !ok {
		p.t.Fatalf("peer %q reply = %s, want true (stderr: %s)", op, string(raw), p.stderr.String())
	}
}

func (p *hostAgentPeer) trace() rfbTraceSnapshot {
	p.t.Helper()
	raw := p.exchange("trace")
	var snap rfbTraceSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		p.t.Fatalf("decode trace snapshot %s: %v", string(raw), err)
	}
	return snap
}

func (p *hostAgentPeer) shutdown() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.mu.Unlock()

	if p.stdin != nil {
		_, _ = io.WriteString(p.stdin, "\"quit\"\n")
		_ = p.stdin.Close()
	}
	select {
	case err := <-p.waitCh:
		if err != nil && !p.t.Failed() {
			p.t.Errorf("host-agent peer exited non-zero: %v (stderr: %s)", err, p.stderr.String())
		}
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.waitCh
		if !p.t.Failed() {
			p.t.Errorf("host-agent peer did not exit cleanly after quit (stderr: %s)", p.stderr.String())
		}
	}
}

func readHexVector(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "rfb", "testdata", "vectors", name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vector %s: %v", path, err)
	}
	return strings.TrimSpace(string(data))
}

func waitEventTimeout(t *testing.T, ch <-chan transport.CallbackEvent, kind string, timeout time.Duration, peer *hostAgentPeer) transport.CallbackEvent {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	var seen []string
	for {
		select {
		case ev := <-ch:
			seen = append(seen, fmt.Sprintf("%s(code=%q,w=%d,h=%d)", ev.Kind, ev.Code, ev.Width, ev.Height))
			if ev.Kind == kind {
				return ev
			}
			if kind != "closed" && (ev.Kind == "error" || ev.Kind == "closed") {
				t.Fatalf("unexpected %s while waiting for %q (seen=%v, stderr=%s)", ev.Kind, kind, seen, peer.stderr.String())
			}
		case <-timer.C:
			var traceInfo string
			if peer != nil {
				snap := peer.trace()
				b, _ := json.Marshal(snap)
				traceInfo = string(b)
			}
			t.Fatalf("timed out after %s waiting for event %q (seen=%v, trace=%s, stderr=%s)", timeout, kind, seen, traceInfo, peer.stderr.String())
		}
	}
}

func TestRealHostGuard(t *testing.T) {
	if os.Getenv("OWNMESH_REAL_HOST_GUARD") != "1" {
		t.Skip("set OWNMESH_REAL_HOST_GUARD=1 on Linux to run the real host-agent RFB guard integration test")
	}
	if runtime.GOOS != "linux" {
		t.Skip("real host-agent Xtigervnc integration test requires Linux")
	}
	for _, tool := range []string{"Xtigervnc", "tigervncpasswd", "xsetroot"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("required prerequisite %q not found in PATH: %v", tool, err)
		}
	}

	wantSetPFHex := readHexVector(t, "set_pixel_format.hex")
	wantSetEncHex := readHexVector(t, "set_encodings.hex")

	deviceKey := newTestP256SSHKey(t)
	pubB64URL := deviceKey.publicKeyB64URL(t)
	if len(pubB64URL) != 87 {
		t.Fatalf("unexpected P-256 SEC1 base64url length %d, want 87", len(pubB64URL))
	}
	cred, err := vnc.DeriveCredential(realGuardPassword, realGuardTargetID)
	if err != nil {
		t.Fatalf("derive credential: %v", err)
	}

	peer, peerPort, policyFP := startHostAgentPeer(t, pubB64URL, cred[:])
	// Verify we are genuinely exercising the padded policy fingerprint format.
	if !strings.HasPrefix(policyFP, "SHA256:") || !strings.HasSuffix(policyFP, "=") {
		t.Fatalf("expected padded policy fingerprint from host-agent, got %q", policyFP)
	}
	peer.expectTrue("remote")

	// Build expected 640x480 solid #102030ff frame and compute its CRC32.
	expectedFrame := bytes.Repeat([]byte{16, 32, 48, 255}, realGuardWidth*realGuardHeight)
	expectedCRC := crc32.ChecksumIEEE(expectedFrame)
	t.Logf("expected %dx%d solid RGB(16,32,48) RGBA CRC32=%08x", realGuardWidth, realGuardHeight, expectedCRC)

	loopbackAddr := fmt.Sprintf("127.0.0.1:%d", peerPort)
	// Narrow test-only dialer seam: rfb.open still enforces port 22380 and
	// sshclient.DialLoopbackTest still enforces full DialConfig validation
	// (including port 22380 and strict fingerprint pinning) while connecting to
	// the ephemeral 127.0.0.1 loopback listener.
	dialer := &sshDialer{
		key:     deviceKey,
		timeout: 15 * time.Second,
		dialFn: func(ctx context.Context, cfg sshclient.DialConfig) (*sshclient.Client, error) {
			return sshclient.DialLoopbackTest(ctx, cfg, loopbackAddr)
		},
	}

	fpsList := []int{60, 30, 15}
	for i, fps := range fpsList {
		t.Logf("session %d/%d: requested_fps=%d", i+1, len(fpsList), fps)
		e := transport.NewEngine()
		if err := Register(e, Deps{Dialer: dialer, HandshakeTimeout: 15 * time.Second}); err != nil {
			e.Destroy()
			t.Fatalf("Register: %v", err)
		}
		h := mustOpenSession(t, e)
		events := make(chan transport.CallbackEvent, 64)
		if !envelopeOK(e.SetCallback(h, func(ev transport.CallbackEvent) { events <- ev })) {
			e.Destroy()
			t.Fatal("SetCallback failed")
		}
		raw := e.Call(h, rfbOpenRequest(map[string]any{
			"target_id":            realGuardTargetID,
			"host":                 "127.0.0.1",
			"port":                 defaultSSHPort,
			"transport":            "ssh",
			"ssh_host_fingerprint": policyFP,
			"remote_grant":         "view",
			"clipboard":            false,
			"requested_fps":        fps,
			"desktop_password":     realGuardPassword,
		}), nil)
		if !envelopeOK(raw) {
			e.Destroy()
			t.Fatalf("session %d (fps=%d) rfb.open failed: %s", i+1, fps, string(raw))
		}
		var openResp struct {
			Result struct {
				Opened bool `json:"opened"`
				Width  int  `json:"width"`
				Height int  `json:"height"`
			} `json:"result"`
		}
		if err := json.Unmarshal(raw, &openResp); err != nil {
			e.Destroy()
			t.Fatalf("decode rfb.open response: %v", err)
		}
		if !openResp.Result.Opened || openResp.Result.Width != realGuardWidth || openResp.Result.Height != realGuardHeight {
			e.Destroy()
			t.Fatalf("unexpected rfb.open result: %s", string(raw))
		}

		firstEv := waitEventTimeout(t, events, "first_frame", 10*time.Second, peer)
		if firstEv.Width != realGuardWidth || firstEv.Height != realGuardHeight {
			e.Destroy()
			t.Fatalf("session %d first_frame size = %dx%d, want %dx%d", i+1, firstEv.Width, firstEv.Height, realGuardWidth, realGuardHeight)
		}
		meta, err := e.PollFrame(h, 0)
		if err != nil || !meta.Pending || meta.Width != realGuardWidth || meta.Height != realGuardHeight {
			e.Destroy()
			t.Fatalf("session %d PollFrame = %+v, err=%v", i+1, meta, err)
		}
		dst := make([]byte, realGuardWidth*realGuardHeight*4)
		n, err := e.CopyFrame(h, meta.Sequence, dst)
		if err != nil || n != len(dst) {
			e.Destroy()
			t.Fatalf("session %d CopyFrame n=%d err=%v", i+1, n, err)
		}
		gotCRC := crc32.ChecksumIEEE(dst)
		if gotCRC != expectedCRC || !bytes.Equal(dst, expectedFrame) {
			e.Destroy()
			t.Fatalf("session %d (fps=%d) first frame mismatch: got CRC32=%08x, want %08x (pixel0=%v)", i+1, fps, gotCRC, expectedCRC, dst[:4])
		}

		if i < len(fpsList)-1 {
			closeRaw := e.Call(h, []byte(`{"v":1,"op":"rfb.close"}`), nil)
			if !envelopeOK(closeRaw) {
				e.Destroy()
				t.Fatalf("session %d rfb.close failed: %s", i+1, string(closeRaw))
			}
			waitEventTimeout(t, events, "closed", 5*time.Second, peer)
			e.Destroy()
			continue
		}

		// Final session stays open: verify wire trace across all 3 sessions,
		// then verify host-agent revoke terminates the active ownmesh-rfb relay promptly.
		snap := peer.trace()
		if len(snap.SetPixelFormatHex) != len(fpsList) {
			e.Destroy()
			t.Fatalf("trace set_pixel_format_hex count = %d, want %d: %v", len(snap.SetPixelFormatHex), len(fpsList), snap.SetPixelFormatHex)
		}
		for j, got := range snap.SetPixelFormatHex {
			if got != wantSetPFHex {
				e.Destroy()
				t.Fatalf("session %d SetPixelFormat hex = %q, want vector %q", j+1, got, wantSetPFHex)
			}
		}
		if len(snap.SetEncodingsHex) != len(fpsList) {
			e.Destroy()
			t.Fatalf("trace set_encodings_hex count = %d, want %d: %v", len(snap.SetEncodingsHex), len(fpsList), snap.SetEncodingsHex)
		}
		for j, got := range snap.SetEncodingsHex {
			if got != wantSetEncHex {
				e.Destroy()
				t.Fatalf("session %d SetEncodings hex = %q, want vector %q", j+1, got, wantSetEncHex)
			}
		}
		if got := snap.ClipboardMessageTypeCounts["6"]; got != 0 {
			e.Destroy()
			t.Fatalf("unexpected clipboard messages (type 6) forwarded: %d", got)
		}
		if got := snap.ContinuousUpdatesMessageTypeCounts["150"]; got != 0 {
			e.Destroy()
			t.Fatalf("unexpected Continuous Updates messages (type 150) forwarded: %d", got)
		}
		if len(snap.FBURMs) < len(fpsList) {
			e.Destroy()
			t.Fatalf("expected at least %d fbur_ms timestamps, got %v", len(fpsList), snap.FBURMs)
		}
		for j, ts := range snap.FBURMs {
			if ts <= 0 {
				e.Destroy()
				t.Fatalf("invalid fbur_ms[%d] = %d (%v)", j, ts, snap.FBURMs)
			}
			if j > 0 && ts < snap.FBURMs[j-1] {
				e.Destroy()
				t.Fatalf("fbur_ms is not non-decreasing at index %d: %v", j, snap.FBURMs)
			}
		}

		revokeStart := time.Now()
		peer.expectTrue("revoke")
		waitEventTimeout(t, events, "closed", 5*time.Second, peer)
		t.Logf("revoke closed active ownmesh-rfb relay in %s", time.Since(revokeStart))
		e.Destroy()
	}
}
