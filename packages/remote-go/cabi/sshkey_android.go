// SPDX-License-Identifier: GPL-3.0-or-later

//go:build android && cgo && !ownmesh_no_ssh

package main

/*
#cgo CFLAGS: -DOWNMESH_ANDROID_SSH=1
#include <stdint.h>

// JNI copies the digest synchronously and never retains a Go pointer.
int ownmesh_android_ssh_public_key(uint8_t out[65]);
int ownmesh_android_ssh_sign_sha256(const uint8_t digest[32], uint8_t out[64]);
*/
import "C"

import (
	"context"
	"errors"
	"unsafe"

	"ownmesh/remote-go/pkg/remote"
)

// The same non-exportable key is used for every SSH subsystem. The shared
// SSH signer validates both the SEC1 point and P1363 scalar ranges.
type androidSSHKey struct{}

func defaultRFBDeps() remote.RFBDeps {
	return remote.RFBDeps{SSHKey: androidSSHKey{}}
}

func (androidSSHKey) Algorithm() string { return "ecdsa-sha2-nistp256" }

func (androidSSHKey) PublicKeySEC1(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var point [65]byte
	if C.ownmesh_android_ssh_public_key((*C.uint8_t)(unsafe.Pointer(&point[0]))) != 1 {
		return nil, errors.New("Android SSH public key unavailable")
	}
	return point[:], nil
}

// Android Keystore uses NONEwithECDSA, so only the digest crosses JNI.
func (androidSSHKey) SignSHA256(ctx context.Context, digest [32]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var signature [64]byte
	if C.ownmesh_android_ssh_sign_sha256(
		(*C.uint8_t)(unsafe.Pointer(&digest[0])),
		(*C.uint8_t)(unsafe.Pointer(&signature[0])),
	) != 1 {
		return nil, errors.New("Android SSH signature unavailable")
	}
	return signature[:], nil
}
