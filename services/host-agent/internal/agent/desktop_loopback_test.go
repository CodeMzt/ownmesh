// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"testing"
	"time"

	"ownmesh/services/host-agent/internal/execops"
)

const desktopLoopbackClipboardEnv = "OWNMESH_DESKTOP_LOOPBACK_CLIPBOARD_HELPER"

// TestDesktopLoopbackPeer is the child process of the opt-in Rust integration
// test. The production SSH listener, lease verifier, RFB guard and SFTP server
// use isolated loopback fixtures. No system VNC or user files; the system
// clipboard is used only through an explicitly named helper.
func TestDesktopLoopbackPeer(t *testing.T) {
	if os.Getenv("OWNMESH_DESKTOP_LOOPBACK") != "1" {
		t.Skip("requires desktop loopback test driver")
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var init struct {
		Public     string
		Credential []byte
		TigerVNC   bool
	}
	if in.Decode(&init) != nil || len(init.Public) != 87 || len(init.Credential) != 8 {
		t.Fatal("invalid test setup")
	}
	opts := defaultVNCOpts()
	opts.width, opts.height = 640, 480
	opts.name, opts.password = []byte("fake-vnc"), string(init.Credential)
	var backend string
	var fixture *tigerVNCFixture
	if init.TigerVNC {
		f := newTigerVNCFixture(t, init.Credential)
		fixture = &f
		backend = f.backend
	}
	ho := harnessOptions{policyTTL: 120 * time.Second, pollInterval: 200 * time.Millisecond, suspendInclusive: true}
	// Opt-in only: the Rust driver names a freshly built helper that touches
	// the interactive desktop clipboard. Without it the fake stays in memory.
	if helper := os.Getenv(desktopLoopbackClipboardEnv); helper != "" {
		ho.clipboard = &execops.CommandClipboard{Path: helper, Timeout: 10 * time.Second, MaxBytes: 65536}
	}
	h := newHarnessWithOptions(t, &opts, backend, ho)
	if fixture != nil && os.Getenv(desktopLoopbackMotionEnv) == "1" {
		startControlledScreenUpdates(t, h.trace, *fixture)
	}
	const source = "dev_home_pc"
	h.grantsMu.Lock()
	h.grants = []grant{{ID: source, Name: "home-pc", Pub: init.Public, Remote: "deny", Files: "read"}}
	h.grantsMu.Unlock()
	h.fetch()
	if err := out.Encode(map[string]any{
		"port":        h.ln.Addr().(*net.TCPAddr).Port,
		"fingerprint": h.hostKey.FingerprintPolicy(),
	}); err != nil {
		t.Fatal("cannot publish loopback address")
	}
	for {
		var raw json.RawMessage
		if in.Decode(&raw) != nil {
			t.Fatal("loopback driver closed early")
		}
		var operation string
		if err := json.Unmarshal(raw, &operation); err != nil {
			var request struct {
				Op string `json:"op"`
			}
			if json.Unmarshal(raw, &request) != nil || request.Op == "" {
				t.Fatal("unexpected loopback operation")
			}
			operation = request.Op
		}
		switch operation {
		case "remote":
			h.updateGrant(source, func(g *grant) {
				g.Files, g.Remote = "deny", "control"
			})
			h.fetch()
		case "clipboard":
			h.updateGrant(source, func(g *grant) {
				g.Files, g.Remote, g.Clipboard = "deny", "control", true
			})
			h.fetch()
		case "clipboard-off":
			h.updateGrant(source, func(g *grant) { g.Clipboard = false })
			h.fetch()
		case "frame":
			if h.vnc == nil {
				t.Fatal("real TigerVNC produces its own frames")
			}
			for _, expected := range [][]byte{pfMsg(), encMsg(0, 1, 5, 7, -223, -308, -312), fbur(0, 0, 0, 640, 480)} {
				if !bytes.Equal(vncRx(t, h, expected[0]), expected) {
					t.Fatal("RFB negotiation differed on the VNC side")
				}
			}
			h.vnc.send <- rawRectUpdate(0, 0, 2, 2, 0, bytes.Repeat([]byte{16, 32, 48, 0}, 4))
		case "revoke":
			// Simulate key withdrawal at the same policy revision.
			h.grantsMu.Lock()
			h.grants = nil
			h.grantsMu.Unlock()
			h.fetch()
		case "trace":
			if out.Encode(h.trace.snapshot()) != nil {
				t.Fatal("cannot publish loopback trace")
			}
			continue
		case "quit":
			return
		default:
			t.Fatal("unexpected loopback operation")
		}
		if out.Encode(true) != nil {
			t.Fatal("cannot advance loopback driver")
		}
	}
}
