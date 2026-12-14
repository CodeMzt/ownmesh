//go:build !windows

package proxy

import (
	"os"
	"os/exec"
	"syscall"
)

// sigHUP is SIGHUP on POSIX platforms.
var sigHUP os.Signal = syscall.SIGHUP

// signalProcess delivers sig to cmd (POSIX).
func signalProcess(cmd *exec.Cmd, sig os.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	return cmd.Process.Signal(sig)
}
