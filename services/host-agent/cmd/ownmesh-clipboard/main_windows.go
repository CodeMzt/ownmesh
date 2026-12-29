// SPDX-License-Identifier: GPL-3.0-or-later
//go:build windows

// Command ownmesh-clipboard is an optional, explicitly configured clipboard
// helper for host-agent's CommandClipboard. It accepts exactly
// "--clipboard-stdio get" or "--clipboard-stdio set", handles UTF-8 text
// only, refuses session 0, and never writes diagnostics: the only output is
// the clipboard text on stdout for "get"; failures are signalled by exit code.
//
// Build without a console window:
//
//	go build -trimpath -ldflags "-H=windowsgui" ./cmd/ownmesh-clipboard
package main

import (
	"io"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

const (
	exitOK        = 0
	exitUsage     = 2
	exitSession   = 3
	exitInvalid   = 4
	exitClipboard = 5
	exitTimeout   = 6

	watchdog = 5 * time.Second // below host-agent's 10s default
)

func init() {
	// Clipboard ownership and the helper window are thread-affine.
	runtime.LockOSThread()
}

func main() {
	time.AfterFunc(watchdog, func() { os.Exit(exitTimeout) })
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout))
}

func run(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) != 2 || args[0] != "--clipboard-stdio" || (args[1] != "get" && args[1] != "set") {
		return exitUsage
	}
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil || sid == 0 {
		return exitSession
	}
	if args[1] == "set" {
		return runSet(stdin)
	}
	return runGet(stdout)
}

func runSet(stdin io.Reader) int {
	data, err := io.ReadAll(io.LimitReader(stdin, maxTextBytes+1))
	if err != nil {
		return exitInvalid
	}
	units, err := encodeUTF16(data)
	if err != nil {
		return exitInvalid
	}
	if err := writeClipboard(units); err != nil {
		return exitCode(err)
	}
	return exitOK
}

func runGet(stdout io.Writer) int {
	units, err := readClipboard()
	if err != nil {
		return exitCode(err)
	}
	if len(units) == 0 {
		// Nothing textual to copy. The host-agent reports an empty clipboard.
		return exitOK
	}
	text, err := decodeUTF16(units)
	if err != nil {
		return exitInvalid
	}
	if n, err := stdout.Write(text); err != nil || n != len(text) {
		return exitClipboard
	}
	return exitOK
}

func exitCode(err error) int {
	if err == errInvalidText {
		return exitInvalid
	}
	return exitClipboard
}
