// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !cgo

package main

import (
	"io"
	"os"
)

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxProfile+1))
	if err != nil {
		os.Exit(invalid)
	}
	os.Exit(checkConfig(raw))
}
