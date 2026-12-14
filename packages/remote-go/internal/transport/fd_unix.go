// SPDX-License-Identifier: GPL-3.0-or-later

//go:build unix

package transport

import (
	"os"

	"golang.org/x/sys/unix"
)

// dupFD duplicates rawFD with close-on-exec (F_DUPFD_CLOEXEC).
func dupFD(rawFD int) (*os.File, error) {
	nfd, err := unix.FcntlInt(uintptr(rawFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(nfd), "ownmesh-borrowed-fd"), nil
}
