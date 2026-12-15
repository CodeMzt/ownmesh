// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newTigerVNC only ever starts its own disposable X server. There is no
// configured display, port, password file or backend URL to inherit or override.
func newTigerVNC(t *testing.T, credential []byte) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Fatal("the isolated TigerVNC fixture requires Linux")
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil {
		t.Fatal("cannot protect the TigerVNC fixture")
	}
	child := func(name string, args ...string) *exec.Cmd {
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "XDG_RUNTIME_DIR=" + dir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
		return cmd
	}
	pass := child("tigervncpasswd", "-f")
	pass.Stdin = bytes.NewReader(append(bytes.Clone(credential), '\n'))
	encoded, err := pass.Output()
	if err != nil || len(encoded) != 8 || os.WriteFile(filepath.Join(dir, "vnc"), encoded, 0o600) != nil {
		t.Fatal("cannot create the private TigerVNC fixture password")
	}
	// X authority record for the automatically allocated local display.
	// FamilyWild, empty address and number, MIT-MAGIC-COOKIE-1, random cookie.
	auth := append([]byte{255, 255, 0, 0, 0, 0, 0, 18}, []byte("MIT-MAGIC-COOKIE-1")...)
	auth = append(auth, 0, 16)
	var cookie [16]byte
	if _, err := rand.Read(cookie[:]); err != nil ||
		os.WriteFile(filepath.Join(dir, "Xauthority"), append(auth, cookie[:]...), 0o600) != nil {
		t.Fatal("cannot protect the local X display")
	}
	ready, signal, err := os.Pipe()
	if err != nil {
		t.Fatal("cannot create X server readiness pipe")
	}
	defer ready.Close()
	socket := filepath.Join(dir, "rfb.sock")
	server := child("Xtigervnc", "-displayfd", "3", "-nolisten", "tcp", "-auth", filepath.Join(dir, "Xauthority"),
		"-geometry", "640x480", "-depth", "24", "-wr", "-desktop", "fake-vnc",
		"-rfbport", "-1", "-rfbunixpath", socket, "-rfbunixmode", "0600",
		"-SecurityTypes", "VncAuth", "-PasswordFile", filepath.Join(dir, "vnc"),
		"-AcceptCutText=0", "-SendCutText=0", "-AcceptKeyEvents=0", "-AcceptPointerEvents=0",
		"-MaxDisconnectionTime", "25", "-MaxConnectionTime", "25")
	server.ExtraFiles = []*os.File{signal}
	err = server.Start()
	signal.Close()
	if err != nil {
		t.Fatal("cannot start a headless Xtigervnc")
	}
	done := make(chan error, 1)
	go func() { done <- server.Wait() }()
	t.Cleanup(func() {
		_ = server.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = server.Process.Kill()
			<-done
		}
	})
	if ready.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		t.Fatal("cannot bound Xtigervnc startup")
	}
	line, err := bufio.NewReader(ready).ReadString('\n')
	_, numberErr := strconv.ParseUint(strings.TrimSpace(line), 10, 16)
	if err != nil || numberErr != nil {
		t.Fatal("Xtigervnc failed to claim a new X display")
	}
	state, err := os.Lstat(socket)
	if err != nil || state.Mode()&os.ModeSocket == 0 || state.Mode().Perm() != 0o600 {
		t.Fatal("Xtigervnc did not create the private RFB socket")
	}
	return "unix://" + socket
}
