// SPDX-License-Identifier: GPL-3.0-or-later
// Async NAPI bridge for the isolated VPN process. Never logs configs or secrets.
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/if_tun.h>
#include <math.h>
#include <napi/native_api.h>
#include <net/if.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#include "libownmeshvpn.h"

namespace {
constexpr size_t kMaxConfigBytes = 262144;
constexpr size_t kMaxPathBytes = 4096;
constexpr size_t kMaxNameBytes = 32;

pthread_mutex_t g_call_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_state_mutex = PTHREAD_MUTEX_INITIALIZER;
bool g_start_inflight = false;

void WipeAndFree(char* buf, size_t cap) {
    if (!buf) return;
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(buf);
    for (size_t i = 0; i < cap; i++) p[i] = 0;
    free(buf);
}

bool HasParentSegment(const char* s, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && s[i] == '/') i++;
        size_t start = i;
        while (i < len && s[i] != '/') i++;
        if (i - start == 2 && s[start] == '.' && s[start + 1] == '.') return true;
    }
    return false;
}

bool IsSafeName(const char* s, size_t len) {
    if (len == 0 || len > kMaxNameBytes) return false;
    for (size_t i = 0; i < len; i++) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
        if (!ok) return false;
    }
    return true;
}

bool ReadStringAlloc(napi_env env, napi_value val, size_t max_len, char** out, size_t* out_len) {
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, nullptr, 0, &len) != napi_ok ||
        len == 0 || len > max_len) {
        return false;
    }
    auto* buf = static_cast<char*>(malloc(len + 1));
    if (!buf) return false;
    size_t copied = 0;
    const bool ok =
        napi_get_value_string_utf8(env, val, buf, len + 1, &copied) == napi_ok &&
        copied == len && memchr(buf, 0, len) == nullptr;
    if (!ok) {
        WipeAndFree(buf, len + 1);
        return false;
    }
    *out = buf;
    *out_len = len;
    return true;
}

bool ReadNonNegInt(napi_env env, napi_value val, int* out) {
    double d = 0;
    if (napi_get_value_double(env, val, &d) != napi_ok || !isfinite(d) ||
        floor(d) != d || d < 0.0 || d > static_cast<double>(INT_MAX)) {
        return false;
    }
    *out = static_cast<int>(d);
    return true;
}

napi_value RejectPromise(napi_env env, const char* code) {
    napi_deferred deferred = nullptr;
    napi_value promise = nullptr;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) return nullptr;
    napi_value msg = nullptr;
    napi_value err = nullptr;
    if (napi_create_string_utf8(env, code, NAPI_AUTO_LENGTH, &msg) == napi_ok &&
        napi_create_error(env, nullptr, msg, &err) == napi_ok) {
        napi_reject_deferred(env, deferred, err);
    }
    return promise;
}

struct StartWork {
    napi_async_work work = nullptr;
    napi_deferred deferred = nullptr;
    char* config = nullptr;
    size_t config_len = 0;
    char* work_dir = nullptr;
    size_t work_dir_len = 0;
    char* iface = nullptr;
    size_t iface_len = 0;
    char* tun_name = nullptr;
    size_t tun_name_len = 0;
    int tun_fd = -1;
    int net_id = 0;
    int rc = -1;
};

void FreeStartWork(StartWork* w) {
    if (!w) return;
    WipeAndFree(w->config, w->config_len ? w->config_len + 1 : 0);
    WipeAndFree(w->work_dir, w->work_dir_len ? w->work_dir_len + 1 : 0);
    WipeAndFree(w->iface, w->iface_len ? w->iface_len + 1 : 0);
    WipeAndFree(w->tun_name, w->tun_name_len ? w->tun_name_len + 1 : 0);
    free(w);
}

void ExecuteStart(napi_env, void* data) {
    auto* w = static_cast<StartWork*>(data);
    pthread_mutex_lock(&g_call_mutex);
    w->rc = ownmesh_vpn_start(w->config, w->tun_fd, w->work_dir, w->iface, w->tun_name, w->net_id);
    pthread_mutex_unlock(&g_call_mutex);
}

void CompleteStart(napi_env env, napi_status status, void* data) {
    auto* w = static_cast<StartWork*>(data);
    pthread_mutex_lock(&g_state_mutex);
    g_start_inflight = false;
    pthread_mutex_unlock(&g_state_mutex);

    napi_value result = nullptr;
    const bool ok = status == napi_ok && w->rc == 0;
    if (napi_get_boolean(env, ok, &result) == napi_ok) {
        napi_resolve_deferred(env, w->deferred, result);
    } else {
        napi_value msg = nullptr;
        napi_value err = nullptr;
        if (napi_create_string_utf8(env, "internal_error", NAPI_AUTO_LENGTH, &msg) == napi_ok &&
            napi_create_error(env, nullptr, msg, &err) == napi_ok) {
            napi_reject_deferred(env, w->deferred, err);
        }
    }
    napi_delete_async_work(env, w->work);
    FreeStartWork(w);
}

struct StopWork {
    napi_async_work work = nullptr;
    napi_deferred deferred = nullptr;
};

void ExecuteStop(napi_env, void*) {
    pthread_mutex_lock(&g_call_mutex);
    ownmesh_vpn_stop();
    pthread_mutex_unlock(&g_call_mutex);
}

void CompleteStop(napi_env env, napi_status, void* data) {
    auto* w = static_cast<StopWork*>(data);
    napi_value undef = nullptr;
    if (napi_get_undefined(env, &undef) == napi_ok) {
        napi_resolve_deferred(env, w->deferred, undef);
    }
    napi_delete_async_work(env, w->work);
    free(w);
}

napi_value Start(napi_env env, napi_callback_info info) {
    napi_value args[7] = {};
    size_t count = 7;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 6) {
        return RejectPromise(env, "invalid_arg");
    }
    auto* w = static_cast<StartWork*>(calloc(1, sizeof(StartWork)));
    if (!w) return RejectPromise(env, "out_of_memory");
    const bool valid =
        ReadStringAlloc(env, args[0], kMaxConfigBytes, &w->config, &w->config_len) &&
        ReadNonNegInt(env, args[1], &w->tun_fd) &&
        ReadStringAlloc(env, args[2], kMaxPathBytes, &w->work_dir, &w->work_dir_len) &&
        w->work_dir[0] == '/' &&
        memchr(w->work_dir, '\n', w->work_dir_len) == nullptr &&
        memchr(w->work_dir, '\r', w->work_dir_len) == nullptr &&
        !HasParentSegment(w->work_dir, w->work_dir_len) &&
        ReadStringAlloc(env, args[3], kMaxNameBytes, &w->iface, &w->iface_len) &&
        IsSafeName(w->iface, w->iface_len) &&
        ReadStringAlloc(env, args[4], kMaxNameBytes, &w->tun_name, &w->tun_name_len) &&
        IsSafeName(w->tun_name, w->tun_name_len) &&
        ReadNonNegInt(env, args[5], &w->net_id);
    if (!valid) {
        FreeStartWork(w);
        return RejectPromise(env, "invalid_arg");
    }

    pthread_mutex_lock(&g_state_mutex);
    if (g_start_inflight) {
        pthread_mutex_unlock(&g_state_mutex);
        FreeStartWork(w);
        return RejectPromise(env, "busy");
    }
    g_start_inflight = true;
    pthread_mutex_unlock(&g_state_mutex);

    napi_value promise = nullptr;
    napi_value name = nullptr;
    if (napi_create_promise(env, &w->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "ownmesh_vpn_start", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, ExecuteStart, CompleteStart, w, &w->work) != napi_ok ||
        napi_queue_async_work(env, w->work) != napi_ok) {
        if (w->work) napi_delete_async_work(env, w->work);
        pthread_mutex_lock(&g_state_mutex);
        g_start_inflight = false;
        pthread_mutex_unlock(&g_state_mutex);
        const bool has_deferred = w->deferred != nullptr;
        napi_deferred def = w->deferred;
        FreeStartWork(w);
        if (has_deferred) {
            napi_value msg = nullptr;
            napi_value err = nullptr;
            if (napi_create_string_utf8(env, "internal_error", NAPI_AUTO_LENGTH, &msg) == napi_ok &&
                napi_create_error(env, nullptr, msg, &err) == napi_ok) {
                napi_reject_deferred(env, def, err);
            }
            return promise;
        }
        return RejectPromise(env, "internal_error");
    }
    return promise;
}

napi_value Ready(napi_env env, napi_callback_info info) {
    size_t count = 1;
    napi_value arg = nullptr;
    bool ready = false;
    if (napi_get_cb_info(env, info, &count, &arg, nullptr, nullptr) == napi_ok && count == 0 &&
        pthread_mutex_trylock(&g_call_mutex) == 0) {
        ready = ownmesh_vpn_ready() == 1;
        pthread_mutex_unlock(&g_call_mutex);
    }
    napi_value result = nullptr;
    return napi_get_boolean(env, ready, &result) == napi_ok ? result : nullptr;
}

napi_value Stop(napi_env env, napi_callback_info info) {
    size_t count = 0;
    if (napi_get_cb_info(env, info, &count, nullptr, nullptr, nullptr) != napi_ok || count != 0) {
        return RejectPromise(env, "invalid_arg");
    }
    auto* w = static_cast<StopWork*>(calloc(1, sizeof(StopWork)));
    if (!w) return RejectPromise(env, "out_of_memory");
    napi_value promise = nullptr;
    napi_value name = nullptr;
    if (napi_create_promise(env, &w->deferred, &promise) != napi_ok ||
        napi_create_string_utf8(env, "ownmesh_vpn_stop", NAPI_AUTO_LENGTH, &name) != napi_ok ||
        napi_create_async_work(env, nullptr, name, ExecuteStop, CompleteStop, w, &w->work) != napi_ok ||
        napi_queue_async_work(env, w->work) != napi_ok) {
        if (w->work) napi_delete_async_work(env, w->work);
        const bool has_deferred = w->deferred != nullptr;
        napi_deferred def = w->deferred;
        free(w);
        if (has_deferred) {
            napi_value msg = nullptr;
            napi_value err = nullptr;
            if (napi_create_string_utf8(env, "internal_error", NAPI_AUTO_LENGTH, &msg) == napi_ok &&
                napi_create_error(env, nullptr, msg, &err) == napi_ok) {
                napi_reject_deferred(env, def, err);
            }
            return promise;
        }
        return RejectPromise(env, "internal_error");
    }
    return promise;
}

napi_value TunName(napi_env env, napi_callback_info info) {
    napi_value args[4] = {};
    size_t count = 4;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 3) {
        napi_throw_type_error(env, nullptr, "invalid_arg");
        return nullptr;
    }
    int fd = -1;
    char v4[INET_ADDRSTRLEN] = {};
    char v6[INET6_ADDRSTRLEN] = {};
    size_t v4_actual = 0, v6_actual = 0;
    size_t v4_len = 0, v6_len = 0;
    struct in_addr want4 = {};
    struct in6_addr want6 = {};
    if (!ReadNonNegInt(env, args[0], &fd) ||
        napi_get_value_string_utf8(env, args[1], nullptr, 0, &v4_actual) != napi_ok ||
        v4_actual == 0 || v4_actual >= sizeof(v4) ||
        napi_get_value_string_utf8(env, args[1], v4, sizeof(v4), &v4_len) != napi_ok ||
        v4_len != v4_actual || memchr(v4, 0, v4_len) != nullptr ||
        inet_pton(AF_INET, v4, &want4) != 1 ||
        napi_get_value_string_utf8(env, args[2], nullptr, 0, &v6_actual) != napi_ok ||
        v6_actual >= sizeof(v6) ||
        napi_get_value_string_utf8(env, args[2], v6, sizeof(v6), &v6_len) != napi_ok ||
        v6_len != v6_actual || memchr(v6, 0, v6_len) != nullptr ||
        (v6_len > 0 && inet_pton(AF_INET6, v6, &want6) != 1)) {
        napi_throw_type_error(env, nullptr, "invalid_arg");
        return nullptr;
    }
    struct ifreq req = {};
    if (ioctl(fd, TUNGETIFF, &req) == 0) {
        req.ifr_name[IFNAMSIZ - 1] = '\0';
        if (req.ifr_name[0] != '\0') {
            napi_value out = nullptr;
            return napi_create_string_utf8(env, req.ifr_name, NAPI_AUTO_LENGTH, &out) == napi_ok ? out : nullptr;
        }
    }
    struct ifaddrs* all = nullptr;
    if (getifaddrs(&all) != 0 || !all) {
        napi_throw_error(env, nullptr, "tun_not_found");
        return nullptr;
    }
    const bool need6 = v6_len > 0;
    const int want_mask = need6 ? 3 : 1;
    char names[64][IFNAMSIZ] = {};
    int masks[64] = {};
    size_t n_names = 0;
    for (struct ifaddrs* it = all; it != nullptr; it = it->ifa_next) {
        if (!it->ifa_addr || !it->ifa_name || it->ifa_name[0] == '\0') continue;
        int bit = 0;
        if (it->ifa_addr->sa_family == AF_INET) {
            const auto* sa = reinterpret_cast<const struct sockaddr_in*>(it->ifa_addr);
            if (memcmp(&sa->sin_addr, &want4, sizeof(want4)) == 0) bit = 1;
        } else if (need6 && it->ifa_addr->sa_family == AF_INET6) {
            const auto* sa6 = reinterpret_cast<const struct sockaddr_in6*>(it->ifa_addr);
            if (memcmp(&sa6->sin6_addr, &want6, sizeof(want6)) == 0) bit = 2;
        }
        if (bit == 0) continue;
        size_t idx = n_names;
        for (size_t i = 0; i < n_names; i++) {
            if (strncmp(names[i], it->ifa_name, IFNAMSIZ) == 0) {
                idx = i;
                break;
            }
        }
        if (idx == n_names) {
            if (n_names >= 64) continue;
            strncpy(names[idx], it->ifa_name, IFNAMSIZ - 1);
            names[idx][IFNAMSIZ - 1] = '\0';
            n_names++;
        }
        masks[idx] |= bit;
    }
    freeifaddrs(all);
    size_t matched = n_names;
    size_t match_count = 0;
    for (size_t i = 0; i < n_names; i++) {
        if ((masks[i] & want_mask) == want_mask) {
            matched = i;
            match_count++;
        }
    }
    if (match_count != 1) {
        napi_throw_error(env, nullptr, "tun_not_unique");
        return nullptr;
    }
    napi_value out = nullptr;
    return napi_create_string_utf8(env, names[matched], NAPI_AUTO_LENGTH, &out) == napi_ok ? out : nullptr;
}

napi_value Initialize(napi_env env, napi_value exports) {
    napi_property_descriptor props[] = {
        {"start", nullptr, Start, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"ready", nullptr, Ready, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"stop", nullptr, Stop, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"tunName", nullptr, TunName, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    return napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props) == napi_ok ? exports : nullptr;
}

napi_module module = {1, 0, nullptr, Initialize, "ownmeshvpn_napi", nullptr, {0}};
__attribute__((constructor)) void RegisterVpnNapi() {
    napi_module_register(&module);
}
}  // namespace
