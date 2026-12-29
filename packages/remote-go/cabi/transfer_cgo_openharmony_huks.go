// SPDX-License-Identifier: GPL-3.0-or-later

//go:build openharmony && ownmesh_huks && cgo

package main

/*
#include <fcntl.h>
#include <stddef.h>

typedef int (*ownmesh_checkpoint_fn)(void *, int);

static inline int ownmesh_checkpoint(ownmesh_checkpoint_fn fn, void *context, int finishing) {
	return fn(context, finishing);
}

static inline int ownmesh_file_mode_ok(int fd, int upload) {
	int flags = fcntl(fd, F_GETFL);
	if (flags < 0) return 0;
	int mode = flags & O_ACCMODE;
	if (upload) return mode == O_RDONLY || mode == O_RDWR;
	return mode == O_RDWR && !(flags & O_APPEND);
}
*/
import "C"

import (
	"os"
	"unsafe"

	"ownmesh/remote-go/pkg/remote"
)

// mesh_transfer_file owns the NAPI worker's duplicate on entry. The original
// remains with ArkTS. No pointer or callback escapes the synchronous C call.
//
//export mesh_transfer_file
func mesh_transfer_file(request *C.char, size C.size_t, fd, upload C.int, checkpoint C.ownmesh_checkpoint_fn, context unsafe.Pointer) (out *C.char) {
	fail := func(code string) *C.char {
		return encodeResult(map[string]any{"ok": false, "code": code, "payload": ""})
	}
	defer func() {
		if recover() != nil {
			out = fail("internal_error")
		}
	}()
	file := os.NewFile(uintptr(fd), "ownmesh-transfer")
	if file == nil {
		return fail("fd_unavailable")
	}
	defer func() {
		if err := file.Close(); err != nil && out != nil {
			mesh_free(out)
			out = fail("fd_close_failed")
		}
	}()
	if request == nil || size == 0 || size > remote.MaxRequestJSON || checkpoint == nil {
		return fail("invalid_request")
	}
	if C.ownmesh_file_mode_ok(fd, upload) == 0 {
		return fail("fd_unavailable")
	}
	check := func(finishing bool) bool {
		var final C.int
		if finishing {
			final = 1
		}
		return C.ownmesh_checkpoint(checkpoint, context, final) != 0
	}
	payload, code := runFileTransfer(getEngine(), file, C.GoBytes(unsafe.Pointer(request), C.int(size)), upload != 0, check)
	if code != "" {
		return fail(code)
	}
	return encodeResult(map[string]any{"ok": true, "code": "ok", "payload": payload})
}
