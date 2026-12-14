//go:build windows

package proxy

import (
	"errors"
	"os"
	"os/exec"
)

// sigHUP has no Windows equivalent; signalProcess returns a clear error.
var sigHUP os.Signal = os.Interrupt

// signalProcess cannot deliver POSIX signals on Windows. Use reload.mode
// "restart" (or "hot" for Hysteria's per-handshake certificate reload) there.
func signalProcess(cmd *exec.Cmd, sig os.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	_ = sig
	return errors.New("POSIX signals are not supported on Windows; use reload.mode=restart or hot")
}
