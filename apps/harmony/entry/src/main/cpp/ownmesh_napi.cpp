// SPDX-License-Identifier: GPL-3.0-or-later
// Thin C++ NAPI adapter over the shared Go remote engine C ABI (ownmesh.h).
// Control calls run on napi_async_work so the ArkTS UI thread never blocks in
// RFB handshakes; engine events cross to ArkTS through napi_threadsafe_function.
// First-frame pixels are pulled by the native presenter into an XComponent
// surface and never copied through JSON or the JS heap.
#include <napi/native_api.h>
#include "ownmesh.h"
#include "presenter.h"
#ifdef OWNMESH_HUKS
#include <fcntl.h>
#include <unistd.h>
extern "C" char* mesh_verify_inventory(const uint8_t* raw, size_t size,
                                       const uint8_t* state, size_t state_size,
                                       int64_t now_ms);
// Takes ownership of the duplicate. The checkpoint is synchronous and is never
// retained by Go after this call returns.
extern "C" char* mesh_transfer_file(const char* request, size_t size, int fd, int upload,
                                    int (*checkpoint)(void*, int), void* context);
#endif
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace {
constexpr uint64_t kMaxRequestJson = 65536;
constexpr size_t kMaxResponseJson = 1u << 20;
constexpr int32_t kMaxEncodings = 64;
constexpr const char* kCanonicalPixelFormatHex = "000000002018000100ff00ff00ff100800000000";
constexpr const char* kCanonicalEncodingsHex =
    "0200000700000000000000010000000500000007ffffff21fffffeccfffffec8";
constexpr int32_t kCanonicalEncodings[] = {0, 1, 5, 7, -223, -308, -312};

struct SessionRecord {
    uint64_t handle = 0;
    // Sanitized rfb.open params (desktop_password removed) while pending
    // password; cleared after open. Never stores a supplied password.
    std::string params;
    bool opened = false;
    bool opening = false;
    bool directory = false;
    int32_t requested_fps = 30;
};

std::mutex g_sessions_mu;
std::map<uint64_t, SessionRecord> g_sessions;

void ClearString(std::string* value) {
    if (value == nullptr) return;
    std::fill(value->begin(), value->end(), '\0');
    value->clear();
}

std::mutex g_tsfn_mu;
napi_threadsafe_function g_state_tsfn = nullptr;
napi_threadsafe_function g_clipboard_tsfn = nullptr;
bool g_cleanup_hook_added = false;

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

bool ParseHex4(const std::string& json, size_t pos, uint32_t* out) {
    if (pos + 4 > json.size()) return false;
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i) {
        const char c = json[pos + i];
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<uint32_t>(c - 'A' + 10);
        } else {
            return false;
        }
        value = (value << 4) | digit;
    }
    *out = value;
    return true;
}

void AppendUtf8(uint32_t cp, std::string* out) {
    if (cp < 0x80u) {
        out->push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out->push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out->push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out->push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out->push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

bool ParseJsonStringAt(const std::string& json, size_t quote, std::string* value, size_t* end) {
    if (quote >= json.size() || json[quote] != '"') return false;
    size_t pos = quote + 1;
    std::string out;
    while (pos < json.size()) {
        const char ch = json[pos++];
        if (ch == '"') {
            *value = std::move(out);
            *end = pos;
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
                case 'u': {
                    uint32_t unit = 0;
                    if (!ParseHex4(json, pos, &unit)) return false;
                    pos += 4;
                    if (unit >= 0xD800u && unit <= 0xDBFFu) {
                        if (pos + 2 > json.size() || json[pos] != '\\' || json[pos + 1] != 'u') {
                            return false;
                        }
                        uint32_t low = 0;
                        if (!ParseHex4(json, pos + 2, &low) || low < 0xDC00u || low > 0xDFFFu) {
                            return false;
                        }
                        pos += 6;
                        unit = 0x10000u + (((unit - 0xD800u) << 10) | (low - 0xDC00u));
                    } else if (unit >= 0xDC00u && unit <= 0xDFFFu) {
                        return false;
                    }
                    AppendUtf8(unit, &out);
                    break;
                }
                default: out += esc; break;
            }
        } else {
            out += ch;
        }
    }
    return false;
}

bool GetString(const std::string& json, const char* key, std::string* value, size_t* end = nullptr) {
    size_t pos = 0;
    if (!FindValue(json, key, &pos)) return false;
    size_t parsedEnd = 0;
    if (!ParseJsonStringAt(json, pos, value, &parsedEnd)) return false;
    if (end != nullptr) *end = parsedEnd;
    return true;
}

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 16);
    for (char ch : text) {
        const unsigned char value = static_cast<unsigned char>(ch);
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (value < 0x20) {
                    static const char digits[] = "0123456789abcdef";
                    out += "\\u00";
                    out += digits[(value >> 4) & 0xf];
                    out += digits[value & 0xf];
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

std::string BridgeFailPayload(const std::string& code, const std::string& payload) {
    return "{\"ok\":false,\"code\":\"" + JsonEscape(code) + "\",\"payload\":\"" + JsonEscape(payload) + "\"}";
}

std::string PayloadJson(uint64_t handle, int32_t width, int32_t height, const std::string& title) {
    return "{\"sessionId\":\"" + std::to_string(handle) + "\",\"width\":" + std::to_string(width) +
           ",\"height\":" + std::to_string(height) + ",\"title\":\"" + JsonEscape(title) + "\"}";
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

bool SessionExists(uint64_t handle, bool directory = false) {
    std::lock_guard<std::mutex> lock(g_sessions_mu);
    const auto it = g_sessions.find(handle);
    return it != g_sessions.end() && it->second.directory == directory;
}

bool ReadString(napi_env env, napi_value value, std::string* out, size_t limit = kMaxRequestJson) {
    size_t length = 0;
    if (napi_get_value_string_utf8(env, value, nullptr, 0, &length) != napi_ok || length > limit) return false;
    std::string buffer(length + 1, '\0');
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, value, buffer.data(), buffer.size(), &copied) != napi_ok ||
        copied != length) {
        return false;
    }
    if (memchr(buffer.data(), 0, length) != nullptr) return false;
    buffer.resize(length);
    *out = std::move(buffer);
    return true;
}

bool ReadBoolOrUndefined(napi_env env, napi_value value, bool* out) {
    napi_valuetype type = napi_undefined;
    if (napi_typeof(env, value, &type) != napi_ok) return false;
    if (type == napi_undefined || type == napi_null) {
        *out = false;
        return true;
    }
    bool parsed = false;
    if (napi_get_value_bool(env, value, &parsed) != napi_ok) return false;
    *out = parsed;
    return true;
}

bool FindTopLevelField(const std::string& json, const char* key, size_t* valueStart, size_t* valueEnd,
                       std::string* value, bool* present, bool* isString, size_t* keyStartOut = nullptr) {
    *present = false;
    *isString = false;
    size_t i = 0;
    while (i < json.size() && (json[i] == ' ' || json[i] == '\t' || json[i] == '\r' || json[i] == '\n')) ++i;
    if (i >= json.size() || json[i] != '{') return false;
    ++i;
    int depth = 1;
    const std::string wanted(key);
    while (i < json.size() && depth > 0) {
        const char ch = json[i];
        if (ch == '"') {
            const size_t tokenStart = i;
            std::string name;
            size_t nameEnd = 0;
            if (!ParseJsonStringAt(json, i, &name, &nameEnd)) return false;
            size_t j = nameEnd;
            while (j < json.size() && (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) ++j;
            if (depth == 1 && j < json.size() && json[j] == ':') {
                ++j;
                while (j < json.size() &&
                       (json[j] == ' ' || json[j] == '\t' || json[j] == '\r' || json[j] == '\n')) {
                    ++j;
                }
                if (name == wanted) {
                    *present = true;
                    *valueStart = j;
                    if (keyStartOut != nullptr) *keyStartOut = tokenStart;
                    if (j < json.size() && json[j] == '"') {
                        *isString = true;
                        std::string parsed;
                        size_t parsedEnd = 0;
                        if (!ParseJsonStringAt(json, j, &parsed, &parsedEnd)) return false;
                        *value = std::move(parsed);
                        *valueEnd = parsedEnd;
                        return true;
                    }
                    // Skip non-string value.
                    int valueDepth = 0;
                    size_t k = j;
                    bool inString = false;
                    while (k < json.size()) {
                        const char c = json[k];
                        if (inString) {
                            if (c == '\\') {
                                if (k + 1 >= json.size()) return false;
                                k += 2;
                                continue;
                            }
                            if (c == '"') inString = false;
                            ++k;
                            continue;
                        }
                        if (c == '"') {
                            inString = true;
                            ++k;
                            continue;
                        }
                        if (c == '{' || c == '[') {
                            ++valueDepth;
                        } else if (c == '}' || c == ']') {
                            if (valueDepth == 0) break;
                            --valueDepth;
                        } else if (c == ',' && valueDepth == 0) {
                            break;
                        }
                        ++k;
                    }
                    if (inString || valueDepth != 0) return false;
                    size_t trimmedEnd = k;
                    while (trimmedEnd > j &&
                           (json[trimmedEnd - 1] == ' ' || json[trimmedEnd - 1] == '\t' ||
                            json[trimmedEnd - 1] == '\r' || json[trimmedEnd - 1] == '\n')) {
                        --trimmedEnd;
                    }
                    *valueEnd = trimmedEnd;
                    value->assign(json, j, trimmedEnd - j);
                    return true;
                }
            }
            i = nameEnd;
            continue;
        }
        if (ch == '{' || ch == '[') {
            ++depth;
            ++i;
            continue;
        }
        if (ch == '}' || ch == ']') {
            --depth;
            ++i;
            continue;
        }
        ++i;
    }
    return true;
}

bool RemoveTopLevelStringField(const std::string& json, const char* key, std::string* out) {
    size_t keyStart = 0;
    size_t valueStart = 0;
    size_t valueEnd = 0;
    bool present = false;
    bool isString = false;
    std::string value;
    if (!FindTopLevelField(json, key, &valueStart, &valueEnd, &value, &present, &isString, &keyStart)) {
        return false;
    }
    if (!present) {
        *out = json;
        return true;
    }
    if (!isString) return false;
    size_t removeStart = keyStart;
    size_t removeEnd = valueEnd;
    size_t prev = keyStart;
    while (prev > 0 && (json[prev - 1] == ' ' || json[prev - 1] == '\t' ||
                        json[prev - 1] == '\r' || json[prev - 1] == '\n')) {
        --prev;
    }
    if (prev > 0 && json[prev - 1] == ',') {
        removeStart = prev - 1;
    } else {
        size_t next = valueEnd;
        while (next < json.size() && (json[next] == ' ' || json[next] == '\t' ||
                                      json[next] == '\r' || json[next] == '\n')) {
            ++next;
        }
        if (next < json.size() && json[next] == ',') {
            removeEnd = next + 1;
        }
    }
    *out = json.substr(0, removeStart) + json.substr(removeEnd);
    return true;
}

bool SetTopLevelStringField(const std::string& json, const char* key, const std::string& value,
                            std::string* out) {
    bool present = false;
    bool isString = false;
    size_t valueStart = 0;
    size_t valueEnd = 0;
    std::string oldValue;
    if (!FindTopLevelField(json, key, &valueStart, &valueEnd, &oldValue, &present, &isString)) return false;
    const std::string quoted = "\"" + JsonEscape(value) + "\"";
    if (present && isString) {
        *out = json.substr(0, valueStart) + quoted + json.substr(valueEnd);
        return true;
    }
    if (present) return false;
    size_t end = json.size();
    while (end > 0 && (json[end - 1] == ' ' || json[end - 1] == '\t' || json[end - 1] == '\r' ||
                       json[end - 1] == '\n')) {
        --end;
    }
    if (end == 0 || json[end - 1] != '}') return false;
    size_t content = end - 1;
    while (content > 0 && (json[content - 1] == ' ' || json[content - 1] == '\t' ||
                           json[content - 1] == '\r' || json[content - 1] == '\n')) {
        --content;
    }
    std::string field = std::string("\"") + key + "\":" + quoted;
    if (content > 0 && json[content - 1] == '{') {
        *out = json.substr(0, end - 1) + field + json.substr(end - 1);
    } else {
        *out = json.substr(0, end - 1) + "," + field + json.substr(end - 1);
    }
    return true;
}

// Copies a heap-allocated string returned by mesh_* up to maxBytes and always
// frees it when non-null. Sets *tooLarge if the string exceeds maxBytes.
bool TakeBoundedMeshString(char* raw, size_t maxBytes, std::string* out, bool* tooLarge) {
    *tooLarge = false;
    if (raw == nullptr) return false;
    size_t len = 0;
    while (len <= maxBytes && raw[len] != '\0') ++len;
    if (len > maxBytes) {
        mesh_free(raw);
        *tooLarge = true;
        return false;
    }
    out->assign(raw, len);
    mesh_free(raw);
    return true;
}

bool GoIsOk(const std::string& envelope) {
    size_t valueStart = 0;
    size_t valueEnd = 0;
    std::string value;
    bool present = false;
    bool isString = false;
    if (!FindTopLevelField(envelope, "ok", &valueStart, &valueEnd, &value, &present, &isString)) {
        return false;
    }
    return present && !isString && value == "true";
}

std::string GoCode(const std::string& envelope) {
    size_t valueStart = 0;
    size_t valueEnd = 0;
    std::string code;
    bool present = false;
    bool isString = false;
    if (FindTopLevelField(envelope, "code", &valueStart, &valueEnd, &code, &present, &isString) &&
        present && isString && !code.empty()) {
        return code;
    }
    return "internal_error";
}

bool ExtractGoResult(const std::string& envelope, std::string* resultJson) {
    size_t valueStart = 0;
    size_t valueEnd = 0;
    std::string value;
    bool present = false;
    bool isString = false;
    if (!FindTopLevelField(envelope, "result", &valueStart, &valueEnd, &value, &present, &isString)) {
        return false;
    }
    if (!present || isString || value.empty() || value[0] != '{') return false;
    *resultJson = std::move(value);
    return true;
}

bool ReadOpenResult(const std::string& envelope, int32_t* width, int32_t* height, std::string* title) {
    *width = 0;
    *height = 0;
    title->clear();
    GetI32(envelope, "width", width);
    GetI32(envelope, "height", height);
    GetString(envelope, "title", title);
    return *width > 0 && *height > 0;
}

struct EventPost {
    uint64_t session = 0;
    std::string json;
};

void CallJsState(napi_env env, napi_value jsCallback, void*, void* data) {
    std::unique_ptr<EventPost> post(static_cast<EventPost*>(data));
    if (!post || env == nullptr || jsCallback == nullptr) return;
    std::string kind;
    if (!GetString(post->json, "event", &kind) || kind.empty()) {
        if (!GetString(post->json, "kind", &kind)) kind = "event";
    }
    const std::string session = std::to_string(post->session);
    napi_value args[3] = {};
    napi_value undefined = nullptr;
    napi_get_undefined(env, &undefined);
    napi_create_string_utf8(env, session.c_str(), session.size(), &args[0]);
    napi_create_string_utf8(env, kind.c_str(), kind.size(), &args[1]);
    napi_create_string_utf8(env, post->json.c_str(), post->json.size(), &args[2]);
    napi_call_function(env, undefined, jsCallback, 3, args, nullptr);
}

void CallJsClipboard(napi_env env, napi_value jsCallback, void*, void* data) {
    std::unique_ptr<EventPost> post(static_cast<EventPost*>(data));
    if (!post || env == nullptr || jsCallback == nullptr) return;
    const std::string session = std::to_string(post->session);
    std::string text;
    if (!GetString(post->json, "text", &text)) text = post->json;
    napi_value args[2] = {};
    napi_value undefined = nullptr;
    napi_get_undefined(env, &undefined);
    napi_create_string_utf8(env, session.c_str(), session.size(), &args[0]);
    napi_create_string_utf8(env, text.c_str(), text.size(), &args[1]);
    napi_call_function(env, undefined, jsCallback, 2, args, nullptr);
}

void PostEvent(napi_threadsafe_function* slot, uint64_t session, const char* json, const char* name) {
    if (slot == nullptr || json == nullptr) return;
    napi_threadsafe_function tsfn = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_tsfn_mu);
        tsfn = *slot;
        if (tsfn != nullptr && napi_acquire_threadsafe_function(tsfn) != napi_ok) tsfn = nullptr;
    }
    if (tsfn == nullptr) return;
    auto* post = new (std::nothrow) EventPost();
    if (post == nullptr) {
        napi_release_threadsafe_function(tsfn, napi_tsfn_release);
        return;
    }
    post->session = session;
    post->json = json;
    const napi_status status = napi_call_threadsafe_function(tsfn, post, napi_tsfn_nonblocking);
    if (status != napi_ok) delete post;
    (void)name;
    napi_release_threadsafe_function(tsfn, napi_tsfn_release);
}

void EngineEventCallback(uint64_t session, const char* json, void*) {
    PostEvent(&g_state_tsfn, session, json, "state");
}

void CleanupHook(void*) {
    napi_threadsafe_function state = nullptr;
    napi_threadsafe_function clipboard = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_tsfn_mu);
        state = g_state_tsfn;
        clipboard = g_clipboard_tsfn;
        g_state_tsfn = nullptr;
        g_clipboard_tsfn = nullptr;
    }
    if (state != nullptr) napi_release_threadsafe_function(state, napi_tsfn_release);
    if (clipboard != nullptr) napi_release_threadsafe_function(clipboard, napi_tsfn_release);
}

struct AsyncRequest {
    napi_async_work work = nullptr;
    napi_deferred deferred = nullptr;
    std::string result;
    virtual ~AsyncRequest() = default;
    virtual std::string Run() = 0;
};

void Execute(napi_env, void* data) {
    auto* request = static_cast<AsyncRequest*>(data);
    request->result = request->Run();
}

void Complete(napi_env env, napi_status status, void* data) {
    std::unique_ptr<AsyncRequest> request(static_cast<AsyncRequest*>(data));
    std::string out = request->result;
    if (status != napi_ok || out.empty()) {
        out = "{\"ok\":false,\"code\":\"internal_error\",\"payload\":\"\"}";
    }
    if (env != nullptr && request->deferred != nullptr) {
        napi_value value = nullptr;
        if (napi_create_string_utf8(env, out.c_str(), out.size(), &value) != napi_ok) {
            const char* fallback = "{\"ok\":false,\"code\":\"internal_error\",\"payload\":\"\"}";
            napi_create_string_utf8(env, fallback, NAPI_AUTO_LENGTH, &value);
        }
        napi_resolve_deferred(env, request->deferred, value);
    }
    if (env != nullptr && request->work != nullptr) napi_delete_async_work(env, request->work);
}

napi_value StartAsync(napi_env env, AsyncRequest* request) {
    napi_value promise = nullptr;
    if (napi_create_promise(env, &request->deferred, &promise) != napi_ok) {
        delete request;
        return nullptr;
    }
    napi_value name = nullptr;
    napi_create_string_utf8(env, "ownmeshremote", NAPI_AUTO_LENGTH, &name);
    if (napi_create_async_work(env, nullptr, name, Execute, Complete, request, &request->work) != napi_ok ||
        napi_queue_async_work(env, request->work) != napi_ok) {
        if (request->work != nullptr) napi_delete_async_work(env, request->work);
        delete request;
        return nullptr;
    }
    return promise;
}

class OpenWork : public AsyncRequest {
public:
    std::string request;
    ~OpenWork() override { ClearString(&request); }
    std::string Run() override {
        if (request.empty() || request.size() > kMaxRequestJson) return BridgeFail("invalid_request");
        bool present = false;
        bool isString = false;
        size_t valueStart = 0;
        size_t valueEnd = 0;
        std::string password;
        if (!FindTopLevelField(request, "desktop_password", &valueStart, &valueEnd, &password, &present, &isString)) {
            ClearString(&request);
            return BridgeFail("invalid_request");
        }
        if (present && !isString) {
            ClearString(&password);
            ClearString(&request);
            return BridgeFail("invalid_request");
        }
        const bool hasPassword = present && !password.empty();
        std::string baseParams;
        if (!RemoveTopLevelStringField(request, "desktop_password", &baseParams)) {
            ClearString(&password);
            ClearString(&request);
            return BridgeFail("invalid_request");
        }
        ClearString(&request);
#ifdef OWNMESH_HUKS
        {
            bool transportPresent = false;
            bool transportIsString = false;
            size_t transportStart = 0;
            size_t transportEnd = 0;
            std::string transport;
            if (!FindTopLevelField(baseParams, "transport", &transportStart, &transportEnd,
                                   &transport, &transportPresent, &transportIsString)) {
                ClearString(&password);
                ClearString(&baseParams);
                return BridgeFail("invalid_request");
            }
            if (transportPresent) {
                if (!transportIsString) {
                    ClearString(&password);
                    ClearString(&baseParams);
                    return BridgeFail("invalid_request");
                }
                if (!transport.empty() && transport != "ssh") {
                    ClearString(&password);
                    ClearString(&baseParams);
                    return BridgeFail("unsupported");
                }
            }
        }
#endif
        const char* openRequest = "{\"v\":1,\"op\":\"open\",\"params\":{\"kind\":\"rfb\"}}";
        char* openResult = nullptr;
        const uint64_t handle = mesh_open(openRequest, -1, &openResult);
        if (handle == 0) {
            const std::string code = openResult != nullptr ? GoCode(openResult) : "internal_error";
            if (openResult != nullptr) mesh_free(openResult);
            ClearString(&password);
            ClearString(&baseParams);
            return BridgeFail(code);
        }
        if (openResult != nullptr) {
            if (!GoIsOk(openResult)) {
                const std::string code = GoCode(openResult);
                mesh_free(openResult);
                char* closed = mesh_close(handle);
                if (closed != nullptr) mesh_free(closed);
                ClearString(&password);
                ClearString(&baseParams);
                return BridgeFail(code);
            }
            mesh_free(openResult);
        }
        char* cbResult = mesh_set_callback(handle, EngineEventCallback, nullptr);
        if (cbResult != nullptr) mesh_free(cbResult);
        SessionRecord record;
        record.handle = handle;
        record.opened = false;
        record.opening = false;
        if (!hasPassword) {
            record.params = baseParams;
            ClearString(&baseParams);
            ClearString(&password);
            {
                std::lock_guard<std::mutex> lock(g_sessions_mu);
                g_sessions[handle] = record;
            }
            return BridgeFailPayload("password_required", PayloadJson(handle, 0, 0, ""));
        }
        record.opening = true;
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            g_sessions[handle] = record;
        }
        std::string paramsWithPassword;
        if (!SetTopLevelStringField(baseParams, "desktop_password", password, &paramsWithPassword)) {
            ClearString(&password);
            ClearString(&baseParams);
            bool shouldClose = false;
            {
                std::lock_guard<std::mutex> lock(g_sessions_mu);
                auto it = g_sessions.find(handle);
                if (it != g_sessions.end() && it->second.opening) {
                    g_sessions.erase(it);
                    shouldClose = true;
                }
            }
            if (shouldClose) {
                char* closed = mesh_close(handle);
                if (closed != nullptr) mesh_free(closed);
            }
            return BridgeFail("invalid_request");
        }
        ClearString(&password);
        ClearString(&baseParams);
        std::string call = "{\"v\":1,\"op\":\"rfb.open\",\"params\":" + paramsWithPassword + "}";
        ClearString(&paramsWithPassword);
        char* raw = mesh_call(handle, call.c_str(), -1);
        ClearString(&call);
        const std::string response = raw != nullptr ? raw : "";
        if (raw != nullptr) mesh_free(raw);
        if (!GoIsOk(response)) {
            const std::string code = GoCode(response);
            bool shouldClose = false;
            {
                std::lock_guard<std::mutex> lock(g_sessions_mu);
                auto it = g_sessions.find(handle);
                if (it != g_sessions.end() && it->second.opening) {
                    g_sessions.erase(it);
                    shouldClose = true;
                }
            }
            if (shouldClose) {
                char* closed = mesh_close(handle);
                if (closed != nullptr) mesh_free(closed);
            }
            return BridgeFail(code);
        }
        int32_t width = 0;
        int32_t height = 0;
        std::string title;
        ReadOpenResult(response, &width, &height, &title);
        bool adopted = false;
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            auto it = g_sessions.find(handle);
            if (it != g_sessions.end() && it->second.opening) {
                it->second.opened = true;
                it->second.opening = false;
                ClearString(&it->second.params);
                adopted = true;
            }
        }
        if (!adopted) return BridgeFail("session_not_found");
        return BridgeOk(PayloadJson(handle, width, height, title));
    }
};

class SubmitPasswordWork : public AsyncRequest {
public:
    std::string sessionText;
    std::string password;
    bool remember = false;
    bool prepare = false;
    ~SubmitPasswordWork() override { ClearString(&password); }
    std::string Run() override {
        uint64_t handle = 0;
        if (!ParseHandle(sessionText, &handle)) {
            ClearString(&password);
            return BridgeFail("invalid_request");
        }
        if (!prepare && password.empty()) {
            ClearString(&password);
            return BridgeFail("password_required");
        }
        std::string baseParams;
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            auto it = g_sessions.find(handle);
            if (it == g_sessions.end()) {
                ClearString(&password);
                return BridgeFail("session_not_found");
            }
            if (it->second.opened || it->second.opening) {
                // Another attempt owns the open; never close its handle here.
                ClearString(&password);
                return BridgeFail("invalid_request");
            }
            it->second.opening = true;
            baseParams = it->second.params;
        }
        // Prepare authenticates the pinned SSH connection without a password.
        // Keep this handle and the exact same sanitized params for rfb.open.
        std::string params;
        if (prepare) {
            params.swap(baseParams);
        } else if (!SetTopLevelStringField(baseParams, "desktop_password", password, &params)) {
            ClearString(&password);
            ClearString(&baseParams);
            ReleaseOpening(handle);
            return BridgeFail("invalid_request");
        }
        ClearString(&password);
        ClearString(&baseParams);
        std::string call = prepare ? "{\"v\":1,\"op\":\"rfb.prepare\",\"params\":" :
                                     "{\"v\":1,\"op\":\"rfb.open\",\"params\":";
        call += params;
        call += '}';
        ClearString(&params);
        char* raw = mesh_call(handle, call.c_str(), -1);
        ClearString(&call);
        const std::string response = raw != nullptr ? raw : "";
        if (raw != nullptr) mesh_free(raw);
        if (!GoIsOk(response)) {
            const std::string code = GoCode(response);
            bool shouldClose = false;
            {
                std::lock_guard<std::mutex> lock(g_sessions_mu);
                auto it = g_sessions.find(handle);
                if (it != g_sessions.end() && it->second.opening) {
                    // Only the request holding the opening claim closes on failure.
                    g_sessions.erase(it);
                    shouldClose = true;
                }
            }
            if (shouldClose) {
                char* closed = mesh_close(handle);
                if (closed != nullptr) mesh_free(closed);
            }
            return BridgeFail(code);
        }
        if (prepare) {
            ReleaseOpening(handle);
            return BridgeOk(PayloadJson(handle, 0, 0, ""));
        }
        int32_t width = 0;
        int32_t height = 0;
        std::string title;
        ReadOpenResult(response, &width, &height, &title);
        bool adopted = false;
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            auto it = g_sessions.find(handle);
            if (it != g_sessions.end() && it->second.opening) {
                it->second.opened = true;
                it->second.opening = false;
                ClearString(&it->second.params);
                adopted = true;
            }
        }
        if (!adopted) return BridgeFail("session_not_found");
        (void)remember;
        return BridgeOk(PayloadJson(handle, width, height, title));
    }

private:
    void ReleaseOpening(uint64_t handle) {
        std::lock_guard<std::mutex> lock(g_sessions_mu);
        auto it = g_sessions.find(handle);
        if (it != g_sessions.end() && it->second.opening) {
            it->second.opening = false;
        }
    }
};

class CloseWork : public AsyncRequest {
public:
    std::string sessionText;
    std::string Run() override {
        uint64_t handle = 0;
        if (!ParseHandle(sessionText, &handle)) return BridgeFail("invalid_request");
        bool found = false;
        bool directory = false;
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            const auto it = g_sessions.find(handle);
            if (it != g_sessions.end()) {
                directory = it->second.directory;
                ClearString(&it->second.params);
                g_sessions.erase(it);
                found = true;
            }
        }
        if (!directory) PresenterStopSession(handle);
        if (!found) return BridgeOk("{\"closed\":true}");
        // mesh_close signals cancellation before taking the per-handle call
        // lock. A queued rfb.close would wait behind the dial it must stop.
        // The engine close hook also releases a prepared or active stream.
        char* closed = mesh_close(handle);
        if (closed != nullptr) mesh_free(closed);
        return BridgeOk("{\"closed\":true}");
    }
};

class PixelFormatWork : public AsyncRequest {
public:
    std::string sessionText;
    std::string Run() override {
        uint64_t handle = 0;
        if (!ParseHandle(sessionText, &handle)) return BridgeFail("invalid_request");
        if (!SessionExists(handle)) return BridgeFail("session_not_found");
        static const uint8_t canonical[20] = {
            0x00, 0x00, 0x00, 0x00, 0x20, 0x18, 0x00, 0x01, 0x00, 0xff,
            0x00, 0xff, 0x00, 0xff, 0x10, 0x08, 0x00, 0x00, 0x00, 0x00,
        };
        const std::string hex = kCanonicalPixelFormatHex;
        if (hex.size() != 40) return BridgeFail("invalid_request");
        for (size_t i = 0; i < sizeof(canonical); ++i) {
            const auto hexNibble = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                return -1;
            };
            const int hi = hexNibble(hex[i * 2]);
            const int lo = hexNibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0 || canonical[i] != static_cast<uint8_t>((hi << 4) | lo)) {
                return BridgeFail("invalid_request");
            }
        }
        return BridgeOk("{\"pixel_format_hex\":\"" + hex + "\"}");
    }
};

class OfferEncodingsWork : public AsyncRequest {
public:
    std::string sessionText;
    std::vector<int32_t> encodings;
    std::string Run() override {
        uint64_t handle = 0;
        if (!ParseHandle(sessionText, &handle)) return BridgeFail("invalid_request");
        if (!SessionExists(handle)) return BridgeFail("session_not_found");
        if (encodings.size() != sizeof(kCanonicalEncodings) / sizeof(kCanonicalEncodings[0])) {
            return BridgeFail("invalid_request");
        }
        for (size_t i = 0; i < encodings.size(); ++i) {
            if (encodings[i] != kCanonicalEncodings[i]) return BridgeFail("invalid_request");
        }
        return BridgeOk("{\"encodings_hex\":\"" + std::string(kCanonicalEncodingsHex) +
                        "\",\"encodings\":[0,1,5,7,-223,-308,-312]}");
    }
};

class CadenceWork : public AsyncRequest {
public:
    std::string sessionText;
    int32_t updatesPerSecond = 0;
    std::string Run() override {
        uint64_t handle = 0;
        if (!ParseHandle(sessionText, &handle)) return BridgeFail("invalid_request");
        if (updatesPerSecond != 15 && updatesPerSecond != 30 && updatesPerSecond != 60) {
            return BridgeFail("invalid_request");
        }
        if (!SessionExists(handle)) return BridgeFail("session_not_found");
        const std::string call = "{\"v\":1,\"op\":\"rfb.quality\",\"params\":{\"requested_fps\":" +
                                 std::to_string(updatesPerSecond) + "}}";
        std::string response;
        bool tooLarge = false;
        if (!TakeBoundedMeshString(mesh_call(handle, call.c_str(), -1), kMaxResponseJson, &response, &tooLarge)) {
            return BridgeFail(tooLarge ? "response_too_large" : "internal_error");
        }
        if (!GoIsOk(response)) return BridgeFail(GoCode(response));
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            auto it = g_sessions.find(handle);
            if (it == g_sessions.end()) return BridgeFail("session_not_found");
            it->second.requested_fps = updatesPerSecond;
        }
        return BridgeOk("{\"updates_per_second\":" + std::to_string(updatesPerSecond) + "}");
    }
};

class RfbOpWork : public AsyncRequest {
public:
    uint64_t handle = 0;
    std::string op;
    std::string request;
    ~RfbOpWork() override { ClearString(&request); }
    std::string Run() override {
        if (!SessionExists(handle)) return BridgeFail("session_not_found");
        std::string response;
        bool tooLarge = false;
        if (!TakeBoundedMeshString(mesh_call(handle, request.c_str(), -1), kMaxResponseJson, &response, &tooLarge)) {
            return BridgeFail(tooLarge ? "response_too_large" : "internal_error");
        }
        if (!GoIsOk(response)) return BridgeFail(GoCode(response));
        std::string resultJson;
        if (!ExtractGoResult(response, &resultJson)) return BridgeFail("invalid_response");
        if (op == "rfb.clipboard.fetch") {
            size_t valueStart = 0;
            size_t valueEnd = 0;
            std::string text;
            bool present = false;
            bool isString = false;
            if (!FindTopLevelField(resultJson, "text", &valueStart, &valueEnd, &text, &present, &isString) ||
                !present || !isString) {
                return BridgeFail("invalid_response");
            }
            return BridgeOk(text);
        }
        return BridgeOk(resultJson);
    }
};

class VerifyBundleWork : public AsyncRequest {
public:
    std::string raw;
    std::string fingerprint;
    int64_t nowMs = 0;
    std::string Run() override {
        if (raw.empty() || raw.size() > 8192 || fingerprint.size() != 64) return BridgeFail("invalid_request");
        char* response = mesh_verify_bundle(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(),
                                            fingerprint.c_str(), fingerprint.size(), nowMs);
        const std::string result = response != nullptr ? response : "";
        if (response != nullptr) mesh_free(response);
        if (!GoIsOk(result)) return BridgeFail(GoCode(result));
        return BridgeOk(result);
    }
};

#ifdef OWNMESH_HUKS
class VerifyInventoryWork : public AsyncRequest {
public:
    std::string raw;
    std::string state;
    int64_t nowMs = 0;
    ~VerifyInventoryWork() override {
        ClearString(&raw);
        ClearString(&state);
    }
    std::string Run() override {
        if (raw.empty() || state.empty()) return BridgeFail("invalid_request");
        char* rawResponse = mesh_verify_inventory(
            reinterpret_cast<const uint8_t*>(raw.data()), raw.size(),
            reinterpret_cast<const uint8_t*>(state.data()), state.size(), nowMs);
        ClearString(&raw);
        ClearString(&state);
        std::string result;
        bool tooLarge = false;
        if (!TakeBoundedMeshString(rawResponse, kMaxResponseJson, &result, &tooLarge)) {
            return BridgeFail(tooLarge ? "response_too_large" : "internal_error");
        }
        size_t valueStart = 0;
        size_t valueEnd = 0;
        std::string okValue;
        bool present = false;
        bool isString = false;
        if (!FindTopLevelField(result, "ok", &valueStart, &valueEnd, &okValue, &present, &isString) ||
            !present || isString || (okValue != "true" && okValue != "false")) {
            return BridgeFail("invalid_response");
        }
        return result;
    }
};

// Only allocate the Go session here. Each list still supplies the signed
// endpoint and pin. CloseWork cancels a pending call before releasing it.
class FilesOpenDirectoryWork : public AsyncRequest {
public:
    std::string Run() override {
        const char* openRequest = "{\"v\":1,\"op\":\"open\",\"params\":{\"kind\":\"files\"}}";
        char* openResultRaw = nullptr;
        const uint64_t handle = mesh_open(openRequest, -1, &openResultRaw);
        std::string openResponse;
        bool openTooLarge = false;
        const bool gotOpen =
            openResultRaw != nullptr &&
            TakeBoundedMeshString(openResultRaw, kMaxResponseJson, &openResponse, &openTooLarge);
        if (handle == 0) {
            if (openTooLarge) return BridgeFail("response_too_large");
            return BridgeFail(gotOpen ? GoCode(openResponse) : "internal_error");
        }
        if (openResultRaw != nullptr && (!gotOpen || !GoIsOk(openResponse))) {
            char* closed = mesh_close(handle);
            if (closed != nullptr) mesh_free(closed);
            if (openTooLarge) return BridgeFail("response_too_large");
            return BridgeFail(gotOpen ? GoCode(openResponse) : "internal_error");
        }
        SessionRecord record;
        record.handle = handle;
        record.opened = true;
        record.directory = true;
        {
            std::lock_guard<std::mutex> lock(g_sessions_mu);
            g_sessions[handle] = record;
        }
        return BridgeOk(std::to_string(handle));
    }
};

class FilesListWork : public AsyncRequest {
public:
    uint64_t handle = 0;
    std::string request;
    ~FilesListWork() override { ClearString(&request); }
    std::string Run() override {
        if (!SessionExists(handle, true)) return BridgeFail("session_not_found");
        constexpr const char kCallPrefix[] = "{\"v\":1,\"op\":\"files.list\",\"params\":";
        constexpr const char kCallSuffix[] = "}";
        constexpr size_t kWrapperBytes = (sizeof(kCallPrefix) - 1) + (sizeof(kCallSuffix) - 1);
        if (request.empty() || request.size() > kMaxRequestJson - kWrapperBytes) {
            ClearString(&request);
            return BridgeFail("invalid_request");
        }
        size_t first = 0;
        while (first < request.size() &&
               (request[first] == ' ' || request[first] == '\t' ||
                request[first] == '\r' || request[first] == '\n')) {
            ++first;
        }
        size_t last = request.size();
        while (last > first &&
               (request[last - 1] == ' ' || request[last - 1] == '\t' ||
                request[last - 1] == '\r' || request[last - 1] == '\n')) {
            --last;
        }
        if (first >= last || request[first] != '{' || request[last - 1] != '}') {
            ClearString(&request);
            return BridgeFail("invalid_request");
        }
        std::string call;
        call.reserve(kWrapperBytes + request.size());
        call.append(kCallPrefix, sizeof(kCallPrefix) - 1);
        call.append(request);
        call.append(kCallSuffix, sizeof(kCallSuffix) - 1);
        ClearString(&request);

        std::string response;
        bool tooLarge = false;
        const bool gotResponse = TakeBoundedMeshString(
            mesh_call(handle, call.c_str(), -1), kMaxResponseJson, &response, &tooLarge);
        ClearString(&call);
        if (!gotResponse) return BridgeFail(tooLarge ? "response_too_large" : "internal_error");
        if (!GoIsOk(response)) return BridgeFail(GoCode(response));
        std::string resultJson;
        if (!ExtractGoResult(response, &resultJson)) return BridgeFail("invalid_response");
        return BridgeOk(resultJson);
    }
};

// The caller keeps its descriptor open until the Promise settles. Only a
// duplicate crosses the async boundary. Each registration lives for one job.
struct TransferGate {
    bool cancelled = false;
    bool finishing = false;
};
std::mutex g_transfer_mu;
std::map<int, TransferGate*> g_transfers;

int TransferCheckpoint(void* context, int finishing) {
    auto* gate = static_cast<TransferGate*>(context);
    std::lock_guard<std::mutex> lock(g_transfer_mu);
    if (gate->cancelled) return 0;
    if (finishing) gate->finishing = true;
    return 1;
}

class FileTransferWork : public AsyncRequest {
public:
    std::string request;
    std::string error;
    int original = -1;
    int fd = -1;
    bool upload = false;
    TransferGate gate;

    ~FileTransferWork() override {
        if (fd >= 0) close(fd);  // Work was never dispatched.
        ClearString(&request);
        Unregister();
    }

    void Register(int source) {
        fd = fcntl(source, F_DUPFD_CLOEXEC, 3);
        if (fd < 0) {
            error = "fd_unavailable";
            return;
        }
        std::lock_guard<std::mutex> lock(g_transfer_mu);
        if (!g_transfers.emplace(source, &gate).second) {
            error = "transfer_busy";
            return;
        }
        original = source;
    }

    void Unregister() {
        if (original < 0) return;
        std::lock_guard<std::mutex> lock(g_transfer_mu);
        g_transfers.erase(original);
        original = -1;
    }

    std::string Run() override {
        if (!error.empty()) return BridgeFail(error);
        char* raw = mesh_transfer_file(request.data(), request.size(), std::exchange(fd, -1),
                                       upload, TransferCheckpoint, &gate);
        Unregister();
        ClearString(&request);
        std::string out;
        bool tooLarge = false;
        if (!TakeBoundedMeshString(raw, kMaxResponseJson, &out, &tooLarge)) {
            return BridgeFail(tooLarge ? "response_too_large" : "internal_error");
        }
        return out;
    }
};
#endif  // OWNMESH_HUKS

class UnsupportedWork : public AsyncRequest {
public:
    std::string Run() override { return BridgeFail("unsupported"); }
};

int ParseArgCount(napi_env env, napi_callback_info info, napi_value* args, size_t expected) {
    size_t count = expected;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != expected) return -1;
    return static_cast<int>(count);
}

napi_value EngineInfo(napi_env env, napi_callback_info info) {
    napi_value ignored = nullptr;
    size_t count = 1;
    if (napi_get_cb_info(env, info, &count, &ignored, nullptr, nullptr) != napi_ok) {
        napi_value result = nullptr;
        napi_create_string_utf8(env, "{\"ok\":false,\"code\":\"invalid_request\",\"payload\":\"\"}",
                                NAPI_AUTO_LENGTH, &result);
        return result;
    }
    char* version = mesh_version();
    std::string payload;
    if (version != nullptr) {
        payload = "{\"linked\":true,\"engineVersion\":\"" + JsonEscape(version) +
                  "\",\"protocolVersion\":\"1\",\"detail\":\"ownmesh_remote_napi/1\"}";
        mesh_free(version);
    } else {
        payload = "{\"linked\":false,\"engineVersion\":\"\",\"protocolVersion\":\"\",\"detail\":\"mesh_version_failed\"}";
    }
    const std::string out = BridgeOk(payload);
    napi_value result = nullptr;
    napi_create_string_utf8(env, out.c_str(), out.size(), &result);
    return result;
}

napi_value TrustVerifyBundle(napi_env env, napi_callback_info info) {
    napi_value args[3] = {};
    if (ParseArgCount(env, info, args, 3) != 3) return nullptr;
    auto* work = new (std::nothrow) VerifyBundleWork();
    double now = 0;
    if (work == nullptr || !ReadString(env, args[0], &work->raw, 8192) ||
        !ReadString(env, args[1], &work->fingerprint, 64) ||
        napi_get_value_double(env, args[2], &now) != napi_ok || !(now >= 1.0 && now <= 253402300799999.0)) {
        delete work;
        return nullptr;
    }
    const int64_t whole = static_cast<int64_t>(now);
    if (static_cast<double>(whole) != now) {
        delete work;
        return nullptr;
    }
    work->nowMs = whole;
    return StartAsync(env, work);
}

#ifdef OWNMESH_HUKS
constexpr char kExpectedEngineVersion[] = "ownmesh-remote-go/1";

napi_value EngineVersion(napi_env env, napi_callback_info) {
    char* version = mesh_version();
    const bool match = version != nullptr && std::strcmp(version, kExpectedEngineVersion) == 0;
    mesh_free(version);
    napi_value result = nullptr;
    const napi_status status = match
        ? napi_create_string_utf8(env, kExpectedEngineVersion, sizeof(kExpectedEngineVersion) - 1, &result)
        : napi_get_null(env, &result);
    return status == napi_ok ? result : nullptr;
}

napi_value TrustVerifyBundleSync(napi_env env, napi_callback_info info) {
    napi_value failure = nullptr;
    if (napi_get_null(env, &failure) != napi_ok) return nullptr;
    napi_value args[4] = {};
    size_t count = 4;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 3) return failure;
    std::string input;
    std::string fingerprint;
    double now = 0;
    if (!ReadString(env, args[0], &input, 8192) || input.empty() ||
        !ReadString(env, args[1], &fingerprint, 64) || fingerprint.size() != 64 ||
        napi_get_value_double(env, args[2], &now) != napi_ok ||
        !(now >= 1.0 && now <= 253402300799999.0) ||
        static_cast<double>(static_cast<int64_t>(now)) != now) {
        ClearString(&input);
        ClearString(&fingerprint);
        return failure;
    }
    char* raw = mesh_verify_bundle(reinterpret_cast<const uint8_t*>(input.data()), input.size(),
                                   fingerprint.data(), fingerprint.size(), static_cast<int64_t>(now));
    ClearString(&input);
    ClearString(&fingerprint);
    if (raw == nullptr) return failure;
    size_t lengthOut = 0;
    while (lengthOut < 512 && raw[lengthOut] != '\0') ++lengthOut;
    napi_value result = nullptr;
    const napi_status status =
        lengthOut < 512 ? napi_create_string_utf8(env, raw, lengthOut, &result) : napi_invalid_arg;
    mesh_free(raw);
    return status == napi_ok ? result : failure;
}

napi_value TrustVerifyInventory(napi_env env, napi_callback_info info) {
    napi_value args[3] = {};
    if (ParseArgCount(env, info, args, 3) != 3) return nullptr;
    auto* work = new (std::nothrow) VerifyInventoryWork();
    double now = 0;
    if (work == nullptr || !ReadString(env, args[0], &work->raw, kMaxResponseJson) ||
        !ReadString(env, args[1], &work->state, kMaxResponseJson) ||
        napi_get_value_double(env, args[2], &now) != napi_ok ||
        !(now >= 1.0 && now <= 253402300799999.0)) {
        delete work;
        return nullptr;
    }
    const int64_t whole = static_cast<int64_t>(now);
    if (static_cast<double>(whole) != now) {
        delete work;
        return nullptr;
    }
    work->nowMs = whole;
    return StartAsync(env, work);
}

napi_value FilesOpenDirectory(napi_env env, napi_callback_info) {
    auto* work = new (std::nothrow) FilesOpenDirectoryWork();
    return work == nullptr ? nullptr : StartAsync(env, work);
}

napi_value FilesListRemote(napi_env env, napi_callback_info info) {
    napi_value args[2] = {};
    std::string sessionText;
    if (ParseArgCount(env, info, args, 2) != 2 || !ReadString(env, args[0], &sessionText, 32)) return nullptr;
    auto* work = new (std::nothrow) FilesListWork();
    if (work == nullptr || !ParseHandle(sessionText, &work->handle) ||
        !ReadString(env, args[1], &work->request, kMaxRequestJson)) {
        delete work;
        return nullptr;
    }
    return StartAsync(env, work);
}

int ReadTransferFd(napi_env env, napi_value arg) {
    double fd = 0;
    if (napi_get_value_double(env, arg, &fd) != napi_ok ||
        !(fd >= 0 && fd <= INT32_MAX) || fd != static_cast<int>(fd)) return -1;
    return static_cast<int>(fd);
}

napi_value StartFileTransfer(napi_env env, napi_callback_info info, bool upload) {
    auto* work = new (std::nothrow) FileTransferWork();
    if (work == nullptr) return nullptr;
    work->upload = upload;
    napi_value args[2] = {};
    if (ParseArgCount(env, info, args, 2) != 2 || !ReadString(env, args[0], &work->request)) {
        work->error = "invalid_request";
    } else {
        work->Register(ReadTransferFd(env, args[1]));
    }
    return StartAsync(env, work);
}

napi_value FilesUpload(napi_env env, napi_callback_info info) {
    return StartFileTransfer(env, info, true);
}

napi_value FilesDownload(napi_env env, napi_callback_info info) {
    return StartFileTransfer(env, info, false);
}
#endif  // OWNMESH_HUKS

napi_value FilesCancelTransfer(napi_env env, napi_callback_info info) {
    bool accepted = false;
#ifdef OWNMESH_HUKS
    napi_value args[1] = {};
    if (ParseArgCount(env, info, args, 1) == 1) {
        const int fd = ReadTransferFd(env, args[0]);
        std::lock_guard<std::mutex> lock(g_transfer_mu);
        auto it = g_transfers.find(fd);
        if (it != g_transfers.end() && !it->second->finishing && !it->second->cancelled) {
            it->second->cancelled = true;
            accepted = true;
        }
    }
#else
    (void)info;
#endif
    napi_value value = nullptr;
    napi_get_boolean(env, accepted, &value);
    return value;
}

napi_value TrustUnsupported(napi_env env, napi_callback_info info) {
    (void)info;
    return StartAsync(env, new (std::nothrow) UnsupportedWork());
}

napi_value RemoteOpen(napi_env env, napi_callback_info info) {
    napi_value args[1] = {};
    if (ParseArgCount(env, info, args, 1) != 1) return nullptr;
    auto* work = new (std::nothrow) OpenWork();
    if (work == nullptr || !ReadString(env, args[0], &work->request)) {
        delete work;
        return nullptr;
    }
    return StartAsync(env, work);
}

napi_value RemoteClose(napi_env env, napi_callback_info info) {
    napi_value args[1] = {};
    if (ParseArgCount(env, info, args, 1) != 1) return nullptr;
    auto* work = new (std::nothrow) CloseWork();
    if (work == nullptr || !ReadString(env, args[0], &work->sessionText, 32)) {
        delete work;
        return nullptr;
    }
    return StartAsync(env, work);
}

napi_value RemotePreparePassword(napi_env env, napi_callback_info info) {
    napi_value args[1] = {};
    if (ParseArgCount(env, info, args, 1) != 1) return nullptr;
    auto* work = new (std::nothrow) SubmitPasswordWork();
    if (work == nullptr || !ReadString(env, args[0], &work->sessionText, 32)) {
        delete work;
        return nullptr;
    }
    work->prepare = true;
    return StartAsync(env, work);
}

napi_value RemoteSubmitPassword(napi_env env, napi_callback_info info) {
    napi_value args[3] = {};
    if (ParseArgCount(env, info, args, 3) != 3) return nullptr;
    auto* work = new (std::nothrow) SubmitPasswordWork();
    if (work == nullptr || !ReadString(env, args[0], &work->sessionText, 32) ||
        !ReadString(env, args[1], &work->password, 4096) ||
        !ReadBoolOrUndefined(env, args[2], &work->remember)) {
        delete work;
        return nullptr;
    }
    return StartAsync(env, work);
}

napi_value RemoteSetPixelFormatCanonical(napi_env env, napi_callback_info info) {
    napi_value args[1] = {};
    if (ParseArgCount(env, info, args, 1) != 1) return nullptr;
    auto* work = new (std::nothrow) PixelFormatWork();
    if (work == nullptr || !ReadString(env, args[0], &work->sessionText, 32)) {
        delete work;
        return nullptr;
    }
    return StartAsync(env, work);
}

napi_value RemoteOfferEncodings(napi_env env, napi_callback_info info) {
    napi_value args[2] = {};
    if (ParseArgCount(env, info, args, 2) != 2) return nullptr;
    auto* work = new (std::nothrow) OfferEncodingsWork();
    if (work == nullptr || !ReadString(env, args[0], &work->sessionText, 32)) {
        delete work;
        return nullptr;
    }
    uint32_t length = 0;
    if (napi_get_array_length(env, args[1], &length) != napi_ok || length > kMaxEncodings) {
        delete work;
        return nullptr;
    }
    work->encodings.reserve(length);
    for (uint32_t i = 0; i < length; ++i) {
        napi_value item = nullptr;
        int32_t value = 0;
        if (napi_get_element(env, args[1], i, &item) != napi_ok ||
            napi_get_value_int32(env, item, &value) != napi_ok) {
            delete work;
            return nullptr;
        }
        work->encodings.push_back(value);
    }
    return StartAsync(env, work);
}

napi_value RemoteSetRequestedCadence(napi_env env, napi_callback_info info) {
    napi_value args[2] = {};
    if (ParseArgCount(env, info, args, 2) != 2) return nullptr;
    auto* work = new (std::nothrow) CadenceWork();
    if (work == nullptr || !ReadString(env, args[0], &work->sessionText, 32) ||
        napi_get_value_int32(env, args[1], &work->updatesPerSecond) != napi_ok) {
        delete work;
        return nullptr;
    }
    return StartAsync(env, work);
}

napi_value RemoteInputOp(napi_env env, napi_callback_info info, const char* op, const char* params) {
    napi_value args[4] = {};
    size_t expected = 1;
    if (std::strcmp(op, "rfb.pointer") == 0) {
        expected = 4;
    } else if (std::strcmp(op, "rfb.key") == 0) {
        expected = 3;
    } else if (std::strcmp(op, "rfb.clipboard.send") == 0) {
        expected = 2;
    } else if (std::strcmp(op, "rfb.display") == 0) {
        expected = 2;
    }
    if (ParseArgCount(env, info, args, expected) != static_cast<int>(expected)) return nullptr;
    uint64_t handle = 0;
    std::string sessionText;
    if (!ReadString(env, args[0], &sessionText, 32) || !ParseHandle(sessionText, &handle)) return nullptr;
    std::string paramsJson(params);
    if (std::strcmp(op, "rfb.pointer") == 0) {
        int32_t buttons = 0;
        int32_t x = 0;
        int32_t y = 0;
        if (napi_get_value_int32(env, args[1], &buttons) != napi_ok ||
            napi_get_value_int32(env, args[2], &x) != napi_ok ||
            napi_get_value_int32(env, args[3], &y) != napi_ok) {
            return nullptr;
        }
        // The ArkTS input queue supplies deltas. Zero movement preserves the
        // current pointer position during a tap or wheel press/release.
        paramsJson = "{\"relative\":true,\"buttons\":" + std::to_string(buttons) + ",\"dx\":" + std::to_string(x) +
                     ",\"dy\":" + std::to_string(y) + "}";
    } else if (std::strcmp(op, "rfb.key") == 0) {
        int32_t keysym = 0;
        bool down = false;
        if (napi_get_value_int32(env, args[1], &keysym) != napi_ok ||
            napi_get_value_bool(env, args[2], &down) != napi_ok) {
            return nullptr;
        }
        paramsJson = "{\"keysym\":" + std::to_string(keysym) + ",\"down\":" +
                     (down ? "true" : "false") + "}";
    } else if (std::strcmp(op, "rfb.clipboard.send") == 0) {
        std::string text;
        if (!ReadString(env, args[1], &text, 65536)) return nullptr;
        paramsJson = "{\"text\":\"" + JsonEscape(text) + "\"}";
    } else if (std::strcmp(op, "rfb.display") == 0) {
        int32_t display = 0;
        if (napi_get_value_int32(env, args[1], &display) != napi_ok) return nullptr;
        paramsJson = "{\"index\":" + std::to_string(display) + "}";
    }
    auto* work = new (std::nothrow) RfbOpWork();
    if (work == nullptr) return nullptr;
    work->handle = handle;
    work->op = op;
    work->request = std::string("{\"v\":1,\"op\":\"") + op + "\",\"params\":" + paramsJson + "}";
    return StartAsync(env, work);
}

napi_value RemotePointer(napi_env env, napi_callback_info info) {
    return RemoteInputOp(env, info, "rfb.pointer", "{}");
}

napi_value RemoteKey(napi_env env, napi_callback_info info) {
    return RemoteInputOp(env, info, "rfb.key", "{}");
}

napi_value RemoteClipboardSend(napi_env env, napi_callback_info info) {
    return RemoteInputOp(env, info, "rfb.clipboard.send", "{}");
}

napi_value RemoteClipboardReceive(napi_env env, napi_callback_info info) {
    return RemoteInputOp(env, info, "rfb.clipboard.fetch", "{}");
}

napi_value RemoteSelectDisplay(napi_env env, napi_callback_info info) {
    return RemoteInputOp(env, info, "rfb.display", "{}");
}

napi_value RemoteFrameStatsNapi(napi_env env, napi_callback_info info) {
    uint64_t handle = 0;
    std::string sessionText;
    napi_value args[1] = {};
    if (ParseArgCount(env, info, args, 1) != 1 || !ReadString(env, args[0], &sessionText, 32) ||
        !ParseHandle(sessionText, &handle) || !SessionExists(handle)) {
        const std::string out = BridgeFail("session_not_found");
        napi_value result = nullptr;
        napi_create_string_utf8(env, out.c_str(), out.size(), &result);
        return result;
    }
    // Delegate to the presenter helper which returns a complete bridge envelope.
    (void)handle;
    return ::RemoteFrameStats(env, info);
}

napi_value RegisterCallbacks(napi_env env, napi_callback_info info) {
    napi_value args[2] = {};
    size_t count = 2;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count < 1 || count > 2) {
        return nullptr;
    }
    napi_valuetype stateType = napi_undefined;
    if (napi_typeof(env, args[0], &stateType) != napi_ok || stateType != napi_function) return nullptr;
    napi_value nameState = nullptr;
    napi_create_string_utf8(env, "ownmeshremote.state", NAPI_AUTO_LENGTH, &nameState);
    napi_threadsafe_function state = nullptr;
    if (napi_create_threadsafe_function(env, args[0], nullptr, nameState, 0, 1, nullptr, nullptr, nullptr,
                                        CallJsState, &state) != napi_ok) {
        return nullptr;
    }
    napi_threadsafe_function clipboard = nullptr;
    if (count == 2) {
        napi_valuetype clipboardType = napi_undefined;
        if (napi_typeof(env, args[1], &clipboardType) == napi_ok && clipboardType == napi_function) {
            napi_value nameClipboard = nullptr;
            napi_create_string_utf8(env, "ownmeshremote.clipboard", NAPI_AUTO_LENGTH, &nameClipboard);
            if (napi_create_threadsafe_function(env, args[1], nullptr, nameClipboard, 0, 1, nullptr, nullptr,
                                                nullptr, CallJsClipboard, &clipboard) != napi_ok) {
                napi_release_threadsafe_function(state, napi_tsfn_release);
                return nullptr;
            }
        }
    }
    napi_threadsafe_function oldState = nullptr;
    napi_threadsafe_function oldClipboard = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_tsfn_mu);
        oldState = g_state_tsfn;
        oldClipboard = g_clipboard_tsfn;
        g_state_tsfn = state;
        g_clipboard_tsfn = clipboard;
    }
    if (oldState != nullptr) napi_release_threadsafe_function(oldState, napi_tsfn_release);
    if (oldClipboard != nullptr) napi_release_threadsafe_function(oldClipboard, napi_tsfn_release);
    if (!g_cleanup_hook_added && napi_add_env_cleanup_hook(env, CleanupHook, nullptr) == napi_ok) {
        g_cleanup_hook_added = true;
    }
    napi_value undefined = nullptr;
    napi_get_undefined(env, &undefined);
    return undefined;
}

napi_value FilesUnsupported(napi_env env, napi_callback_info info) {
    (void)info;
    return StartAsync(env, new (std::nothrow) UnsupportedWork());
}

napi_value Init(napi_env env, napi_value exports) {
    const napi_property_descriptor properties[] = {
        {"engineInfo", nullptr, EngineInfo, nullptr, nullptr, nullptr, napi_default, nullptr},
#ifdef OWNMESH_HUKS
        {"engineVersion", nullptr, EngineVersion, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"trustVerifyBundleSync", nullptr, TrustVerifyBundleSync, nullptr, nullptr, nullptr, napi_default, nullptr},
#endif
        {"trustVerifyBundle", nullptr, TrustVerifyBundle, nullptr, nullptr, nullptr, napi_default, nullptr},
#ifdef OWNMESH_HUKS
        {"trustVerifyInventory", nullptr, TrustVerifyInventory, nullptr, nullptr, nullptr, napi_default, nullptr},
#else
        {"trustVerifyInventory", nullptr, TrustUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
#endif
        {"trustSignPairingChallenge", nullptr, TrustUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteOpen", nullptr, RemoteOpen, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteClose", nullptr, RemoteClose, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteSetPixelFormatCanonical", nullptr, RemoteSetPixelFormatCanonical, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteOfferEncodings", nullptr, RemoteOfferEncodings, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteSetRequestedCadence", nullptr, RemoteSetRequestedCadence, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remotePointer", nullptr, RemotePointer, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteKey", nullptr, RemoteKey, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteClipboardSend", nullptr, RemoteClipboardSend, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteClipboardReceive", nullptr, RemoteClipboardReceive, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteSelectDisplay", nullptr, RemoteSelectDisplay, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remotePreparePassword", nullptr, RemotePreparePassword, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteSubmitPassword", nullptr, RemoteSubmitPassword, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"registerCallbacks", nullptr, RegisterCallbacks, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"remoteFrameStats", nullptr, RemoteFrameStatsNapi, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"attachSurface", nullptr, AttachSurface, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"surfaceStatus", nullptr, SurfaceStatus, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"detachSurface", nullptr, DetachSurface, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesBeginUpload", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesResumeUpload", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesCommitUpload", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesAbortUpload", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesTransferStatus", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesCancelTransfer", nullptr, FilesCancelTransfer, nullptr, nullptr, nullptr, napi_default, nullptr},
#ifdef OWNMESH_HUKS
        {"filesOpenDirectory", nullptr, FilesOpenDirectory, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesListRemote", nullptr, FilesListRemote, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesUpload", nullptr, FilesUpload, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesDownload", nullptr, FilesDownload, nullptr, nullptr, nullptr, napi_default, nullptr},
#else
        {"filesOpenDirectory", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesListRemote", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesUpload", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"filesDownload", nullptr, FilesUnsupported, nullptr, nullptr, nullptr, napi_default, nullptr},
#endif
    };
    if (napi_define_properties(env, exports, sizeof(properties) / sizeof(properties[0]), properties) != napi_ok) {
        return nullptr;
    }
    return exports;
}

napi_module module = {1, 0, nullptr, Init, "ownmeshremote", nullptr, {nullptr}};
}  // namespace

extern "C" __attribute__((constructor)) void RegisterOwnMeshRemote() {
    napi_module_register(&module);
}
