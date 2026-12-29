// SPDX-License-Identifier: GPL-3.0-or-later
#include "presenter.h"
#include <native_buffer/native_buffer.h>
#include <native_window/external_window.h>
#include <poll.h>
#include <unistd.h>
#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include "ownmesh.h"
}

namespace {
using namespace std::chrono_literals;
constexpr int32_t kClosed = -1;
constexpr int32_t kFallback = -2;
constexpr int32_t kStopped = -3;
constexpr size_t kMaxFrameBytes = 64u * 1024u * 1024u;
constexpr int32_t kMaxDimension = 8192;
constexpr int64_t kMaxPixels = 9000000;

bool FindValue(const std::string& json, const char* key, size_t* out) {
    std::string needle = "\"";
    needle += key;
    needle += "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    size_t at = pos + needle.size();
    while (at < json.size() &&
           (json[at] == ' ' || json[at] == '\t' || json[at] == '\r' || json[at] == '\n')) {
        ++at;
    }
    if (at >= json.size()) return false;
    *out = at;
    return true;
}

bool GetU64(const std::string& json, const char* key, uint64_t* value) {
    size_t pos = 0;
    if (!FindValue(json, key, &pos)) return false;
    uint64_t parsed = 0;
    const auto result = std::from_chars(json.data() + pos, json.data() + json.size(), parsed);
    if (result.ec != std::errc()) return false;
    *value = parsed;
    return true;
}

bool GetI32(const std::string& json, const char* key, int32_t* value) {
    uint64_t parsed = 0;
    if (!GetU64(json, key, &parsed) || parsed > 0x7fffffffULL) return false;
    *value = static_cast<int32_t>(parsed);
    return true;
}

bool GetBool(const std::string& json, const char* key, bool* value) {
    size_t pos = 0;
    if (!FindValue(json, key, &pos)) return false;
    if (json.compare(pos, 4, "true") == 0) {
        *value = true;
        return true;
    }
    if (json.compare(pos, 5, "false") == 0) {
        *value = false;
        return true;
    }
    return false;
}

bool GetString(const std::string& json, const char* key, std::string* value) {
    size_t pos = 0;
    if (!FindValue(json, key, &pos) || json[pos] != '"') return false;
    ++pos;
    std::string out;
    while (pos < json.size()) {
        const char ch = json[pos++];
        if (ch == '"') {
            *value = std::move(out);
            return true;
        }
        if (ch == '\\') {
            if (pos >= json.size()) return false;
            const char esc = json[pos++];
            switch (esc) {
                case '"': out += '"'; break;
                case '\\': out += '\\'; break;
                case '/': out += '/'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'n': out += '\n'; break;
                case 'r': out += '\r'; break;
                case 't': out += '\t'; break;
                default: out += esc; break;
            }
        } else {
            out += ch;
        }
    }
    return false;
}

bool ParseHandle(const std::string& text, uint64_t* handle) {
    if (text.empty() || text.size() > 20) return false;
    for (char ch : text) {
        if (ch < '0' || ch > '9') return false;
    }
    uint64_t parsed = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
    if (result.ec != std::errc() || parsed == 0) return false;
    *handle = parsed;
    return true;
}

bool ParseSurfaceId(const std::string& text, uint64_t* id) {
    if (text.empty() || text.size() > 20) return false;
    uint64_t parsed = 0;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), parsed);
    if (result.ec != std::errc() || parsed == 0) return false;
    *id = parsed;
    return true;
}

// Only the emulator fixture compares the pixels. Keep that full-frame scan
// out of the window submission path in the app.
#ifdef OWNMESH_RFB_FIXTURE
uint32_t Crc32(const uint8_t* data, size_t length) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < length; ++i) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

std::string Hex32(uint32_t value) {
    static const char digits[] = "0123456789abcdef";
    std::string out(8, '0');
    for (int i = 7; i >= 0; --i) {
        out[static_cast<size_t>(i)] = digits[value & 0xfu];
        value >>= 4;
    }
    return out;
}

#endif

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (char ch : text) {
        const unsigned char u = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20) {
                    static const char digits[] = "0123456789abcdef";
                    out += "\\u00";
                    out += digits[(u >> 4) & 0xf];
                    out += digits[u & 0xf];
                } else {
                    out += ch;
                }
                break;
        }
    }
    return out;
}

std::string BridgeOk(const std::string& payload) {
    return "{\"ok\":true,\"code\":\"ok\",\"payload\":\"" + JsonEscape(payload) + "\"}";
}

std::string BridgeFail(const std::string& code) {
    return "{\"ok\":false,\"code\":\"" + JsonEscape(code) + "\",\"payload\":\"\"}";
}

struct Surface {
    uint64_t session = 0;
    uint64_t id = 0;
    int32_t width = 0;
    int32_t height = 0;
    int32_t handle = 0;
    std::atomic<int32_t> status{0};
    std::atomic<bool> stopped{false};
};

class Window {
public:
    Window(int32_t width, int32_t height) : width_(width), height_(height) {}
    ~Window() {
        if (window_ != nullptr) {
            OH_NativeWindow_DestroyNativeWindow(window_);
            if (referenced_) {
                OH_NativeWindow_NativeObjectUnreference(window_);
            }
            window_ = nullptr;
        }
    }
    Window(const Window&) = delete;
    Window& operator=(const Window&) = delete;

    bool Open(uint64_t surfaceId, const std::atomic<bool>& stopped) {
        if (stopped.load()) return false;
        if (OH_NativeWindow_CreateNativeWindowFromSurfaceId(surfaceId, &window_) != 0 || window_ == nullptr) {
            return false;
        }
        // external_window.h requires NativeObjectReference/Unreference when the
        // surface owner may destroy the window concurrently.
        if (OH_NativeWindow_NativeObjectReference(window_) != 0) {
            OH_NativeWindow_DestroyNativeWindow(window_);
            window_ = nullptr;
            return false;
        }
        referenced_ = true;
        if (stopped.load()) return false;
        return Configure(width_, height_);
    }

    bool Configure(int32_t width, int32_t height) {
        width_ = width;
        height_ = height;
        const uint64_t usage = NATIVEBUFFER_USAGE_CPU_WRITE | NATIVEBUFFER_USAGE_HW_TEXTURE;
        return OH_NativeWindow_NativeWindowHandleOpt(window_, SET_TIMEOUT, 100) == 0 &&
               OH_NativeWindow_NativeWindowHandleOpt(window_, SET_BUFFER_GEOMETRY, width, height) == 0 &&
               OH_NativeWindow_NativeWindowHandleOpt(window_, SET_FORMAT, NATIVEBUFFER_PIXEL_FMT_RGBA_8888) == 0 &&
               OH_NativeWindow_NativeWindowHandleOpt(window_, SET_USAGE, usage) == 0;
    }

    // Copies the RGBA source rows into one RGBA_8888 surface buffer honoring
    // the buffer stride and flushes it. Returns 0 on success, kFallback when
    // the surface buffer needs reconfiguration, kStopped when cancellation was
    // observed at any step, or kClosed otherwise.
    int32_t CopyAndFlush(const std::vector<uint8_t>& source, int32_t width, int32_t height,
                         const std::atomic<bool>& stopped) {
        const size_t row = static_cast<size_t>(width) * 4u;
        if (source.size() < row * static_cast<size_t>(height)) return kClosed;
        if (stopped.load()) return kStopped;
        OHNativeWindowBuffer* slot = nullptr;
        int fence = -1;
        if (OH_NativeWindow_NativeWindowRequestBuffer(window_, &slot, &fence) != 0 || slot == nullptr) {
            if (fence >= 0) close(fence);
            return stopped.load() ? kStopped : kFallback;
        }
        if (stopped.load()) {
            if (fence >= 0) close(fence);
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        bool available = true;
        if (fence >= 0) {
            pollfd request{fence, POLLIN, 0};
            available = poll(&request, 1, 120) == 1 && (request.revents & POLLIN);
            close(fence);
        }
        if (stopped.load()) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        if (!available) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kFallback;
        }
        BufferHandle* handle = OH_NativeWindow_GetBufferHandleFromNative(slot);
        if (stopped.load()) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        if (handle == nullptr || handle->format != NATIVEBUFFER_PIXEL_FMT_RGBA_8888 ||
            handle->width != width || handle->height != height ||
            handle->stride < static_cast<int32_t>(row) || handle->size <= 0 ||
            static_cast<size_t>(handle->size) > kMaxFrameBytes ||
            handle->size / height < handle->stride) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kFallback;
        }
        OH_NativeBuffer* buffer = nullptr;
        if (OH_NativeBuffer_FromNativeWindowBuffer(slot, &buffer) != 0 || buffer == nullptr) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return stopped.load() ? kStopped : kFallback;
        }
        if (stopped.load()) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        void* pixels = nullptr;
        if (OH_NativeBuffer_Map(buffer, &pixels) != 0 || pixels == nullptr) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return stopped.load() ? kStopped : kFallback;
        }
        if (stopped.load()) {
            (void)OH_NativeBuffer_Unmap(buffer);
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        auto* destination = static_cast<uint8_t*>(pixels);
        for (int32_t y = 0; y < height; ++y) {
            if (stopped.load()) {
                (void)OH_NativeBuffer_Unmap(buffer);
                OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
                return kStopped;
            }
            std::memcpy(destination + static_cast<size_t>(y) * static_cast<size_t>(handle->stride),
                        source.data() + static_cast<size_t>(y) * row, row);
        }
        if (stopped.load()) {
            (void)OH_NativeBuffer_Unmap(buffer);
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        const int unmap = OH_NativeBuffer_Unmap(buffer);
        if (stopped.load()) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        if (unmap != 0) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kFallback;
        }
        if (stopped.load()) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return kStopped;
        }
        if (OH_NativeWindow_NativeWindowFlushBuffer(window_, slot, -1, Region{}) != 0) {
            OH_NativeWindow_NativeWindowAbortBuffer(window_, slot);
            return stopped.load() ? kStopped : kFallback;
        }
        if (stopped.load()) return kStopped;
        return 0;
    }

private:
    OHNativeWindow* window_ = nullptr;
    bool referenced_ = false;
    int32_t width_ = 0;
    int32_t height_ = 0;
};

class Presenter {
public:
    Presenter() = default;
    ~Presenter() {
        std::lock_guard<std::mutex> lock(mutex_);
        StopCurrentLocked();
    }
    Presenter(const Presenter&) = delete;
    Presenter& operator=(const Presenter&) = delete;

    int32_t Start(const std::shared_ptr<Surface>& target) {
        std::lock_guard<std::mutex> lock(mutex_);
        StopCurrentLocked();
        if (counter_ == INT32_MAX) counter_ = 0;
        target->handle = ++counter_;
        target->stopped.store(false);
        target->status.store(0);
        current_ = target;
        {
            std::lock_guard<std::mutex> statsLock(stats_mutex_);
            PresenterFrameInfo info;
            info.session = target->session;
            info.width = target->width;
            info.height = target->height;
            info.status = 0;
            stats_[target->session] = info;
        }
        worker_ = std::thread([this, target] { RunSurface(target); });
        return target->handle;
    }

    int32_t Check(int32_t handle, bool stop) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!current_ || current_->handle != handle) return kClosed;
        if (!stop) return current_->status.load();
        const uint64_t session = current_->session;
        StopCurrentLocked();
        MarkClosed(session, "detached");
        return kClosed;
    }

    void StopSession(uint64_t session) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (current_ && current_->session == session) {
                StopCurrentLocked();
            }
        }
        {
            std::lock_guard<std::mutex> statsLock(stats_mutex_);
            stats_.erase(session);
        }
    }

    bool FrameInfo(uint64_t session, PresenterFrameInfo* out) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        const auto it = stats_.find(session);
        if (it == stats_.end()) return false;
        *out = it->second;
        return true;
    }

private:
    // Caller holds mutex_. The producer thread never locks mutex_, so joining
    // here is bounded by one stopped check plus the 120 ms fence wait.
    void StopCurrentLocked() {
        if (current_) {
            current_->stopped.store(true);
            current_->status.store(kClosed);
        }
        if (worker_.joinable()) worker_.join();
        current_.reset();
    }

    void SetStats(uint64_t session, const PresenterFrameInfo& info) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_[session] = info;
    }

    void FailStats(uint64_t session, int32_t status, const std::string& error) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        auto it = stats_.find(session);
        if (it == stats_.end()) {
            PresenterFrameInfo info;
            info.session = session;
            info.status = status;
            info.error = error;
            stats_[session] = info;
            return;
        }
        it->second.status = status;
        it->second.error = error;
        it->second.presented = false;
    }

    void MarkClosed(uint64_t session, const char* error) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        auto it = stats_.find(session);
        if (it == stats_.end()) return;
        it->second.status = kClosed;
        it->second.error = error;
        it->second.presented = false;
    }

    static std::string PollFrame(uint64_t session, uint64_t since) {
        char* raw = mesh_poll_frame(session, since);
        if (raw == nullptr) return {};
        std::string out(raw);
        mesh_free(raw);
        return out;
    }

    void RunSurface(const std::shared_ptr<Surface>& target) {
        if (target->stopped.load()) return;
        int32_t width = target->width;
        int32_t height = target->height;
        Window window(width, height);
        if (!window.Open(target->id, target->stopped)) {
            if (target->stopped.load()) return;
            target->status.store(kFallback);
            FailStats(target->session, kFallback, "surface_open_failed");
            return;
        }
        if (target->stopped.load()) return;
        std::vector<uint8_t> staging;
        uint64_t lastSequence = 0;
        auto lastFrameAt = std::chrono::steady_clock::now();
        int failures = 0;
        while (!target->stopped.load() && target->status.load() >= 0) {
            if (target->stopped.load()) return;
            const std::string poll = PollFrame(target->session, lastSequence);
            if (target->stopped.load()) return;
            bool pending = false;
            uint64_t sequence = 0;
            int32_t frameWidth = 0;
            int32_t frameHeight = 0;
            bool ok = false;
            if (poll.empty() || !GetBool(poll, "ok", &ok) || !ok || !GetBool(poll, "pending", &pending)) {
                std::string code;
                if (!poll.empty()) GetString(poll, "code", &code);
                if (code.empty()) code = "poll_failed";
                const int32_t status = (code == "invalid_handle" || code == "handle_stale" || code == "session_not_found")
                                           ? kClosed : kFallback;
                if (target->stopped.load()) return;
                target->status.store(status);
                FailStats(target->session, status, code);
                return;
            }
            GetU64(poll, "sequence", &sequence);
            GetI32(poll, "width", &frameWidth);
            GetI32(poll, "height", &frameHeight);
            if (pending && sequence != 0 && sequence != lastSequence) {
                if (target->stopped.load()) return;
                if (frameWidth > 0 && frameHeight > 0 && (frameWidth != width || frameHeight != height)) {
                    if (frameWidth > kMaxDimension || frameHeight > kMaxDimension ||
                        static_cast<int64_t>(frameWidth) * frameHeight > kMaxPixels) {
                        if (target->stopped.load()) return;
                        target->status.store(kFallback);
                        FailStats(target->session, kFallback, "frame_invalid");
                        return;
                    }
                    width = frameWidth;
                    height = frameHeight;
                    if (target->stopped.load()) return;
                    if (!window.Configure(width, height)) {
                        if (target->stopped.load()) return;
                        target->status.store(kFallback);
                        FailStats(target->session, kFallback, "surface_configure_failed");
                        return;
                    }
                    if (target->stopped.load()) return;
                }
                const size_t need = static_cast<size_t>(width) * static_cast<size_t>(height) * 4u;
                if (need == 0 || need > kMaxFrameBytes) {
                    if (target->stopped.load()) return;
                    target->status.store(kFallback);
                    FailStats(target->session, kFallback, "frame_invalid");
                    return;
                }
                if (staging.size() != need) staging.assign(need, 0);
                size_t required = 0;
                if (target->stopped.load()) return;
                int32_t rc = mesh_copy_frame(target->session, sequence, staging.data(), staging.size(), &required);
                if (rc == MESH_COPY_BUFFER_TOO_SMALL && required > 0 && required <= kMaxFrameBytes) {
                    staging.assign(required, 0);
                    if (target->stopped.load()) return;
                    rc = mesh_copy_frame(target->session, sequence, staging.data(), staging.size(), &required);
                }
                if (target->stopped.load()) return;
                if (rc == MESH_COPY_OK) {
                    PresenterFrameInfo info;
                    info.session = target->session;
                    info.sequence = sequence;
                    info.width = width;
                    info.height = height;
#ifdef OWNMESH_RFB_FIXTURE
                    info.crc32 = Crc32(staging.data(), need);
                    const size_t center = (static_cast<size_t>(height / 2) * static_cast<size_t>(width) +
                                           static_cast<size_t>(width / 2)) * 4u;
                    std::memcpy(info.center, staging.data() + center, 4);
#endif
                    info.copied_bytes = required >= need ? required : need;
                    info.status = sequence > 0x7fffffffULL ? 1 : static_cast<int32_t>(sequence);
                    if (target->stopped.load()) return;
                    const int32_t drawn = window.CopyAndFlush(staging, width, height, target->stopped);
                    if (drawn == kStopped || target->stopped.load()) return;
                    if (drawn == 0) {
                        failures = 0;
                        info.presented = true;
                        if (target->stopped.load()) return;
                        target->status.store(info.status);
                        if (target->stopped.load()) return;
                        SetStats(target->session, info);
                        lastSequence = sequence;
                        lastFrameAt = std::chrono::steady_clock::now();
                    } else if (drawn == kFallback && ++failures <= 5) {
                        if (target->stopped.load()) return;
                        window.Configure(width, height);
                    } else {
                        if (target->stopped.load()) return;
                        target->status.store(drawn);
                        FailStats(target->session, drawn, "surface_present_failed");
                        return;
                    }
                } else if (rc == MESH_COPY_ERROR) {
                    // Latest-wins snapshot copy rejected a stale sequence; re-poll.
                    std::this_thread::sleep_for(5ms);
                    continue;
                } else {
                    if (target->stopped.load()) return;
                    target->status.store(kClosed);
                    FailStats(target->session, kClosed, "copy_failed");
                    return;
                }
            }
            const auto elapsed = std::chrono::steady_clock::now() - lastFrameAt;
            const auto delay = elapsed > 1200ms ? 30ms : 12ms;
            std::this_thread::sleep_for(delay);
        }
    }

    std::mutex mutex_;
    std::shared_ptr<Surface> current_;
    int32_t counter_ = 0;
    std::thread worker_;

    std::mutex stats_mutex_;
    std::map<uint64_t, PresenterFrameInfo> stats_;
};

Presenter& Player() {
    static Presenter player;
    return player;
}

bool ReadString(napi_env env, napi_value value, std::string* out) {
    size_t length = 0;
    if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok || length > 256) return false;
    std::string buffer(length + 1, '\0');
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, value, buffer.data(), buffer.size(), &copied) != napi_ok ||
        copied != length) {
        return false;
    }
    buffer.resize(length);
    *out = std::move(buffer);
    return true;
}

napi_value Number(napi_env env, int32_t value) {
    napi_value result = nullptr;
    napi_create_int32(env, value, &result);
    return result;
}
}  // namespace

napi_value AttachSurface(napi_env env, napi_callback_info info) {
    napi_value args[4] = {};
    size_t count = 4;
    std::string sessionText;
    std::string surfaceText;
    int32_t width = 0;
    int32_t height = 0;
    uint64_t session = 0;
    uint64_t surfaceId = 0;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 4 ||
        !ReadString(env, args[0], &sessionText) || !ParseHandle(sessionText, &session) ||
        !ReadString(env, args[1], &surfaceText) || !ParseSurfaceId(surfaceText, &surfaceId) ||
        napi_get_value_int32(env, args[2], &width) != napi_ok ||
        napi_get_value_int32(env, args[3], &height) != napi_ok ||
        width <= 0 || height <= 0 || width > kMaxDimension || height > kMaxDimension ||
        static_cast<int64_t>(width) * height > kMaxPixels) {
        return Number(env, kClosed);
    }
    auto target = std::make_shared<Surface>();
    target->session = session;
    target->id = surfaceId;
    target->width = width;
    target->height = height;
    return Number(env, Player().Start(target));
}

napi_value SurfaceStatus(napi_env env, napi_callback_info info) {
    napi_value arg = nullptr;
    size_t count = 1;
    int32_t handle = 0;
    if (napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr) != napi_ok || count != 1 ||
        napi_get_value_int32(env, arg, &handle) != napi_ok || handle <= 0) {
        return Number(env, kClosed);
    }
    return Number(env, Player().Check(handle, false));
}

napi_value DetachSurface(napi_env env, napi_callback_info info) {
    napi_value arg = nullptr;
    size_t count = 1;
    int32_t handle = 0;
    if (napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr) != napi_ok || count != 1 ||
        napi_get_value_int32(env, arg, &handle) != napi_ok || handle <= 0) {
        return Number(env, kClosed);
    }
    return Number(env, Player().Check(handle, true));
}

napi_value RemoteFrameStats(napi_env env, napi_callback_info info) {
    napi_value arg = nullptr;
    size_t count = 1;
    std::string text;
    uint64_t session = 0;
    const auto fail = [&](const char* code) -> napi_value {
        const std::string out = BridgeFail(code);
        napi_value result = nullptr;
        napi_create_string_utf8(env, out.c_str(), out.size(), &result);
        return result;
    };
    if (napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr) != napi_ok || count != 1 ||
        !ReadString(env, arg, &text) || !ParseHandle(text, &session)) {
        return fail("invalid_request");
    }
    PresenterFrameInfo infoValue;
    if (!PresenterFrameInfoFor(session, &infoValue)) return fail("frame_not_available");
#ifdef OWNMESH_RFB_FIXTURE
    std::string centerHex(8, '0');
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 4; ++i) {
        centerHex[static_cast<size_t>(i * 2)] = digits[(infoValue.center[i] >> 4) & 0xf];
        centerHex[static_cast<size_t>(i * 2 + 1)] = digits[infoValue.center[i] & 0xf];
    }
#endif
    std::string payload = "{\"sequence\":" + std::to_string(infoValue.sequence) +
                          ",\"width\":" + std::to_string(infoValue.width) +
                          ",\"height\":" + std::to_string(infoValue.height) +
#ifdef OWNMESH_RFB_FIXTURE
                          ",\"crc32\":\"" + Hex32(infoValue.crc32) +
                          "\",\"center\":\"" + centerHex + "\"" +
#endif
                          ",\"copied_bytes\":" + std::to_string(infoValue.copied_bytes) +
                          ",\"presented\":" + (infoValue.presented ? "true" : "false") +
                          ",\"status\":" + std::to_string(infoValue.status) +
                          ",\"error\":\"" + JsonEscape(infoValue.error) + "\"}";
    const std::string out = BridgeOk(payload);
    napi_value result = nullptr;
    napi_create_string_utf8(env, out.c_str(), out.size(), &result);
    return result;
}

void PresenterStopSession(uint64_t session) {
    Player().StopSession(session);
}

bool PresenterFrameInfoFor(uint64_t session, PresenterFrameInfo* out) {
    return Player().FrameInfo(session, out);
}
