// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

package execops

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestWindowsClipboardHelper drives the real ownmesh-clipboard helper through
// CommandClipboard and ClipboardOp. It replaces the interactive user's text
// clipboard, so it only runs when OWNMESH_TEST_WINDOWS_CLIPBOARD=1.
func TestWindowsClipboardHelper(t *testing.T) {
	if os.Getenv("OWNMESH_TEST_WINDOWS_CLIPBOARD") != "1" {
		t.Skip("set OWNMESH_TEST_WINDOWS_CLIPBOARD=1 to replace the desktop clipboard text")
	}
	helper := filepath.Join(t.TempDir(), "ownmesh-clipboard.exe")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-H=windowsgui", "-o", helper, "../../cmd/ownmesh-clipboard")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v\n%s", err, out)
	}
	c := &CommandClipboard{Path: helper, MaxBytes: 65536, Timeout: 10 * time.Second}
	op := ClipboardOp{Helper: c, MaxBytes: 65536}
	text := "OwnMesh 剪贴板 ✓ 😀\r\nline 2"
	if res, pe := op.Handle([]byte(`{"op":"set","text":"OwnMesh 剪贴板 ✓ 😀\r\nline 2"}`)); pe != nil || res["bytes"] != len(text) {
		t.Fatalf("set: %v %v", res, pe)
	}
	res, pe := op.Handle([]byte(`{"op":"get"}`))
	if pe != nil || res["text"] != text {
		t.Fatalf("get did not return the stored text: %v", pe)
	}
	// Oversized text is rejected before the helper runs and leaves the value.
	big := make([]byte, 65537)
	for i := range big {
		big[i] = 'a'
	}
	if _, pe := op.Handle([]byte(`{"op":"set","text":"` + string(big) + `"}`)); pe == nil || pe.Code != "clipboard_too_large" {
		t.Fatalf("expected clipboard_too_large, got %v", pe)
	}
	if res, pe := op.Handle([]byte(`{"op":"get"}`)); pe != nil || res["text"] != text {
		t.Fatalf("rejected set changed the clipboard: %v", pe)
	}
}
