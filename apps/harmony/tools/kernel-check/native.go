// SPDX-License-Identifier: GPL-3.0-or-later
//go:build openharmony && cgo

package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import "unsafe"

//export ownmesh_check_config
func ownmesh_check_config(input *C.uint8_t, length C.size_t) C.int {
	if input == nil || length == 0 || length > maxProfile {
		return invalid
	}
	return C.int(checkConfig(C.GoBytes(unsafe.Pointer(input), C.int(length))))
}

func main() {}
