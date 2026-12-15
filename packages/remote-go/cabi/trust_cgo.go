// SPDX-License-Identifier: GPL-3.0-or-later

//go:build cgo

package main

/*
#include <stdint.h>
#include <stddef.h>
*/
import "C"

import (
	"crypto/subtle"
	"time"
	"unsafe"

	"ownmesh/remote-go/pkg/remote"
)

// No transport engine or session is created. No caller buffer is retained.
//
//export mesh_verify_bundle
func mesh_verify_bundle(raw *C.uint8_t, size C.size_t, expected *C.char, expectedSize C.size_t, nowMS C.int64_t) (out *C.char) {
	defer func() {
		if recover() != nil {
			out = encodeError("internal_error", "verification failed")
		}
	}()
	if raw == nil || size == 0 || size > 8192 || expected == nil || expectedSize != 64 || nowMS <= 0 || nowMS > 253402300799999 {
		return encodeError("bootstrap_invalid", "verification failed")
	}
	fingerprint := C.GoBytes(unsafe.Pointer(expected), C.int(expectedSize))
	for _, ch := range fingerprint {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return encodeError("bootstrap_invalid", "verification failed")
		}
	}
	data := C.GoBytes(unsafe.Pointer(raw), C.int(size))
	defer clear(data)
	bundle, err := remote.VerifyBundle(data, time.UnixMilli(int64(nowMS)))
	if err != nil || bundle == nil || bundle.SignerKid == "" ||
		(bundle.SignerStatus != "active" && bundle.SignerStatus != "retiring") ||
		subtle.ConstantTimeCompare(fingerprint, []byte(bundle.Fingerprint)) != 1 {
		return encodeError("bootstrap_invalid", "verification failed")
	}
	return encodeResult(map[string]any{
		"v": 1, "ok": true, "code": "", "result": map[string]string{"signer_kid": bundle.SignerKid},
	})
}
