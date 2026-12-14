// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !unix && !windows

package transport

import (
	"errors"
	"os"
)

func dupFD(rawFD int) (*os.File, error) {
	return nil, errors.New("fd duplication unsupported on this platform")
}
