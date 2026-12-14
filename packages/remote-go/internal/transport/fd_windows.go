// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package transport

import (
	"os"

	"golang.org/x/sys/windows"
)

// dupFD duplicates rawFD with DuplicateHandle(DUPLICATE_SAME_ACCESS).
func dupFD(rawFD int) (*os.File, error) {
	proc := windows.CurrentProcess()
	var dup windows.Handle
	if err := windows.DuplicateHandle(proc, windows.Handle(rawFD), proc, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(dup), "ownmesh-borrowed-fd"), nil
}
