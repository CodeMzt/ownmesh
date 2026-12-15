// SPDX-License-Identifier: GPL-3.0-or-later

//go:build android && cgo

package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"crypto/ed25519"
	"unsafe"
)

// Android-only JNI primitive. Bootstrap and inventory keep their own binding,
// canonicalization, freshness, pretrusted signer and revocation checks.
// The C buffers are private copies and are never retained by Go.
//
//export ownmesh_android_verify_ed25519
func ownmesh_android_verify_ed25519(key *C.uint8_t, keyLen C.size_t, message *C.uint8_t, n C.size_t, sig *C.uint8_t, sigLen C.size_t) (result C.int) {
	defer func() {
		if recover() != nil {
			result = -1
		}
	}()
	if key == nil || keyLen != ed25519.PublicKeySize || message == nil || n < 1 || n > 1<<20 ||
		sig == nil || sigLen != ed25519.SignatureSize {
		return 0
	}
	if ed25519.Verify(
		unsafe.Slice((*byte)(unsafe.Pointer(key)), int(keyLen)),
		unsafe.Slice((*byte)(unsafe.Pointer(message)), int(n)),
		unsafe.Slice((*byte)(unsafe.Pointer(sig)), int(sigLen)),
	) {
		return 1
	}
	return 0
}
