// SPDX-License-Identifier: GPL-3.0-or-later

package agent_test

import (
	"bufio"
	"bytes"
	"context"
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

type tigerVNCFixture struct {
	backend  string
	display  string
	authPath string
	dir      string
	baseEnv  []string
}

// newTigerVNC only ever starts its own disposable X server. There is no
// configured display, port, password file or backend URL to inherit or override.
func newTigerVNC(t *testing.T, credential []byte) string {
	t.Helper()
	return newTigerVNCFixture(t, credential).backend
}

func newTigerVNCFixture(t *testing.T, credential []byte) tigerVNCFixture {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Fatal("the isolated TigerVNC fixture requires Linux")
	}
	dir := t.TempDir()
	if os.Chmod(dir, 0o700) != nil {
		t.Fatal("cannot protect the TigerVNC fixture")
	}
	authPath := filepath.Join(dir, "Xauthority")
	vncPath := filepath.Join(dir, "vnc")
	baseEnv := []string{"HOME=" + dir, "XDG_RUNTIME_DIR=" + dir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	child := func(name string, args ...string) *exec.Cmd {
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = baseEnv
		return cmd
	}
	runBounded := func(env []string, stdin []byte, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = dir
		cmd.Env = env
		cmd.WaitDelay = 2 * time.Second
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		out, err := cmd.Output()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return out, err
	}
	encoded, err := runBounded(baseEnv, append(bytes.Clone(credential), '\n'), "tigervncpasswd", "-f")
	if err != nil || len(encoded) != 8 || os.WriteFile(vncPath, encoded, 0o600) != nil {
		t.Fatal("cannot create the private TigerVNC fixture password")
	}
	// X authority record for the automatically allocated local display.
	// FamilyWild, empty address and number, MIT-MAGIC-COOKIE-1, random cookie.
	auth := append([]byte{255, 255, 0, 0, 0, 0, 0, 18}, []byte("MIT-MAGIC-COOKIE-1")...)
	auth = append(auth, 0, 16)
	var cookie [16]byte
	if _, err := rand.Read(cookie[:]); err != nil ||
		os.WriteFile(authPath, append(auth, cookie[:]...), 0o600) != nil {
		t.Fatal("cannot protect the local X display")
	}
	t.Cleanup(func() {
		_ = os.Remove(authPath)
		_ = os.Remove(vncPath)
	})
	ready, signal, err := os.Pipe()
	if err != nil {
		t.Fatal("cannot create X server readiness pipe")
	}
	defer ready.Close()
	socket := filepath.Join(dir, "rfb.sock")
	// -noreset keeps the root background set below intact after the short-lived
	// xsetroot client exits and before the real RFB client requests its first frame.
	server := child("Xtigervnc", "-displayfd", "3", "-nolisten", "tcp", "-auth", authPath,
		"-noreset", "-geometry", "640x480", "-depth", "24", "-desktop", "fake-vnc",
		"-rfbport", "-1", "-rfbunixpath", socket, "-rfbunixmode", "0600",
		"-SecurityTypes", "VncAuth", "-PasswordFile", vncPath,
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
	displayNumber, numberErr := strconv.ParseUint(strings.TrimSpace(line), 10, 16)
	if err != nil || numberErr != nil {
		t.Fatal("Xtigervnc failed to claim a new X display")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.Mode().IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatal("TigerVNC fixture directory is not private")
	}
	authInfo, err := os.Lstat(authPath)
	if err != nil || !authInfo.Mode().IsRegular() || authInfo.Mode().Perm() != 0o600 || authInfo.Size() != 44 {
		t.Fatal("TigerVNC fixture Xauthority is not private")
	}
	passInfo, err := os.Lstat(vncPath)
	if err != nil || !passInfo.Mode().IsRegular() || passInfo.Mode().Perm() != 0o600 {
		t.Fatal("TigerVNC fixture password file is not private")
	}
	state, err := os.Lstat(socket)
	if err != nil || state.Mode()&os.ModeSocket == 0 || state.Mode().Perm() != 0o600 {
		t.Fatal("Xtigervnc did not create the private RFB socket")
	}
	display := ":" + strconv.FormatUint(displayNumber, 10)
	// Set a deterministic non-grey root on the fixture's own private display.
	// The environment is explicit so no host/user DISPLAY or XAUTHORITY leaks in.
	rootEnv := append(append([]string{}, baseEnv...),
		"DISPLAY="+display, "XAUTHORITY="+authPath,
	)
	if _, err := runBounded(rootEnv, nil, "xsetroot", "-solid", "#102030"); err != nil {
		t.Fatal("cannot set the private X fixture root colour")
	}
	return tigerVNCFixture{
		backend: "unix://" + socket, display: display, authPath: authPath,
		dir: dir, baseEnv: append([]string{}, baseEnv...),
	}
}
