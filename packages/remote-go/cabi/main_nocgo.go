// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !cgo

// Command cabi is a placeholder when cgo is disabled: the C ABI shared library
// (main_cgo.go, include/ownmesh.h) requires a C compiler and
// -buildmode=c-shared. The pure-Go engine core behind the ABI is fully tested
// in internal/transport and pkg/remote without cgo.
package main

func main() {}
