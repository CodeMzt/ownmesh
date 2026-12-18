// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <napi/native_api.h>
#include <cstdint>
#include <string>

// XComponent surface presentation for the pull-model RFB first frame.
// A single producer thread owns the surface queue and copies RGBA rows pulled
// from mesh_poll_frame / mesh_copy_frame into an OHNativeWindow buffer
// (NATIVEBUFFER_PIXEL_FMT_RGBA_8888). ArkTS exchanges handles and frame
// statistics, never full desktop bitmaps, across the NAPI boundary.
struct PresenterFrameInfo {
    uint64_t session = 0;
    uint64_t sequence = 0;
    int32_t width = 0;
    int32_t height = 0;
    int32_t status = 0;  // >0 presented sequence, 0 no frame yet, <0 error
    uint32_t crc32 = 0;
    uint8_t center[4] = {0, 0, 0, 0};
    uint64_t copied_bytes = 0;
    bool presented = false;
    std::string error;
};

napi_value AttachSurface(napi_env env, napi_callback_info info);
napi_value SurfaceStatus(napi_env env, napi_callback_info info);
napi_value DetachSurface(napi_env env, napi_callback_info info);
napi_value RemoteFrameStats(napi_env env, napi_callback_info info);

// Stop any surface bound to the session and mark its frame statistics closed.
// Safe to call from the async close worker without blocking ArkUI.
void PresenterStopSession(uint64_t session);

// Copy current frame statistics for a session. Returns false when no surface
// has been attached for the session yet.
bool PresenterFrameInfoFor(uint64_t session, PresenterFrameInfo* out);
