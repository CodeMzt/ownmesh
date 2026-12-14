// SPDX-License-Identifier: GPL-3.0-or-later

//go:build cgo

// Command cabi exports the OwnMesh remote engine C ABI (include/ownmesh.h).
// It is built with `go build -buildmode=c-shared ./cabi` and requires a C
// compiler (gcc/mingw on Windows, clang/gcc on Linux, NDK clang for Android).
// See cabi/build-linux.sh and README.md.
package main

/*
#include <stdlib.h>
#include <stdint.h>

typedef void (*mesh_callback_t)(uint64_t session_id, const char *event_json, void *userdata);

static void ownmesh_invoke_callback(mesh_callback_t cb, uint64_t id, const char *json, void *userdata) {
	if (cb != NULL) {
		cb(id, json, userdata);
	}
}
*/
import "C"

import (
	"encoding/json"
	"sync"
	"unsafe"

	"ownmesh/remote-go/pkg/remote"
)

func main() {}

var (
	engineMu sync.Mutex
	engine   *remote.Engine
)

func getEngine() *remote.Engine {
	engineMu.Lock()
	defer engineMu.Unlock()
	if engine == nil {
		engine = remote.NewEngine()
	}
	return engine
}

func encodeResult(v any) *C.char {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"code":"internal_error","message":"encode failure","ok":false,"v":1}`)
	}
	return C.CString(string(b))
}

func encodeError(code, message string) *C.char {
	return encodeResult(map[string]any{"v": 1, "ok": false, "code": code, "message": message})
}

//export mesh_version
func mesh_version() *C.char {
	return C.CString(remote.Version())
}

//export mesh_free
func mesh_free(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

//export mesh_open
func mesh_open(requestJSON *C.char, fd C.int, outResult **C.char) C.uint64_t {
	var req []byte
	if requestJSON != nil {
		req = []byte(C.GoString(requestJSON))
	}
	var fdPtr *int
	if fd >= 0 {
		v := int(fd)
		fdPtr = &v
	}
	eng := getEngine()
	handle, result := eng.Open(req, fdPtr)
	if outResult != nil {
		*outResult = C.CString(string(result))
	}
	return C.uint64_t(handle)
}

//export mesh_call
func mesh_call(id C.uint64_t, requestJSON *C.char, fd C.int) *C.char {
	var req []byte
	if requestJSON != nil {
		req = []byte(C.GoString(requestJSON))
	}
	var fdPtr *int
	if fd >= 0 {
		v := int(fd)
		fdPtr = &v
	}
	eng := getEngine()
	return C.CString(string(eng.Call(uint64(id), req, fdPtr)))
}

//export mesh_set_callback
func mesh_set_callback(id C.uint64_t, cb C.mesh_callback_t, userdata unsafe.Pointer) *C.char {
	eng := getEngine()
	var goCb remote.Callback
	if cb != nil {
		goCb = func(ev remote.CallbackEvent) {
			payload, err := json.Marshal(map[string]any{
				"handle": ev.Handle, "kind": ev.Kind, "code": ev.Code,
				"sequence": ev.Sequence, "width": ev.Width, "height": ev.Height,
			})
			if err != nil {
				return
			}
			cjson := C.CString(string(payload))
			C.ownmesh_invoke_callback(cb, C.uint64_t(ev.Handle), cjson, userdata)
			C.free(unsafe.Pointer(cjson))
		}
	}
	return C.CString(string(eng.SetCallback(uint64(id), goCb)))
}

//export mesh_poll_frame
func mesh_poll_frame(id C.uint64_t, since C.uint64_t) *C.char {
	eng := getEngine()
	meta, err := eng.PollFrame(uint64(id), uint64(since))
	if err != nil {
		code := remote.CodeOf(err)
		if code == "" {
			code = "internal_error"
		}
		return encodeError(code, "poll frame failed")
	}
	dirty := make([]map[string]any, 0, len(meta.Dirty))
	for _, r := range meta.Dirty {
		dirty = append(dirty, map[string]any{"x": r.X, "y": r.Y, "w": r.W, "h": r.H})
	}
	return encodeResult(map[string]any{
		"v": 1, "ok": true, "code": "",
		"result": map[string]any{
			"pending": meta.Pending, "sequence": meta.Sequence,
			"width": meta.Width, "height": meta.Height, "size": meta.Width * meta.Height * 4,
			"dirty": dirty,
		},
	})
}

//export mesh_copy_frame
func mesh_copy_frame(id C.uint64_t, sequence C.uint64_t, buffer unsafe.Pointer, bufLen C.size_t, outRequired *C.size_t) C.int32_t {
	eng := getEngine()
	var dst []byte
	if buffer != nil && bufLen > 0 {
		dst = unsafe.Slice((*byte)(buffer), int(bufLen))
	}
	need, err := eng.CopyFrame(uint64(id), uint64(sequence), dst)
	if outRequired != nil {
		*outRequired = C.size_t(need)
	}
	if err == nil {
		return C.int32_t(0)
	}
	if remote.CodeOf(err) == "buffer_too_small" {
		return C.int32_t(-2)
	}
	return C.int32_t(-1)
}

//export mesh_close
func mesh_close(id C.uint64_t) *C.char {
	eng := getEngine()
	return C.CString(string(eng.Close(uint64(id))))
}

//export mesh_engine_destroy
func mesh_engine_destroy() {
	engineMu.Lock()
	eng := engine
	engine = nil
	engineMu.Unlock()
	if eng != nil {
		eng.Destroy()
	}
}
