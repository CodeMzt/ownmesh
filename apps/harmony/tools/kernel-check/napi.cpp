// SPDX-License-Identifier: GPL-3.0-or-later
// The check-only HAP has a single boolean NAPI method. No fd or service API.
#include <napi/native_api.h>
#include <stdlib.h>
#include <string.h>

#include "libownmeshcheck.h"

namespace {
constexpr size_t kMaxConfig = 262144;

napi_value CheckConfig(napi_env env, napi_callback_info info) {
    napi_value failure = nullptr;
    if (napi_get_boolean(env, false, &failure) != napi_ok) return nullptr;
    napi_value args[2] = {};
    size_t count = 2;
    size_t length = 0;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok ||
        count != 1 || napi_get_value_string_utf8(env, args[0], nullptr, 0, &length) != napi_ok ||
        length == 0 || length > kMaxConfig) {
        return failure;
    }
    auto* raw = static_cast<uint8_t*>(malloc(length + 1));
    if (!raw) return failure;
    size_t copied = 0;
    const bool ok =
        napi_get_value_string_utf8(env, args[0], reinterpret_cast<char*>(raw), length + 1, &copied) == napi_ok &&
        copied == length && memchr(raw, 0, length) == nullptr && ownmesh_check_config(raw, length) == 0;
    volatile uint8_t* wipe = raw;
    for (size_t i = 0; i <= length; i++) wipe[i] = 0;
    free(raw);
    if (!ok) return failure;
    napi_value success = nullptr;
    return napi_get_boolean(env, true, &success) == napi_ok ? success : failure;
}

napi_value Initialize(napi_env env, napi_value exports) {
    napi_property_descriptor property = {
        "checkConfig", nullptr, CheckConfig, nullptr, nullptr, nullptr, napi_default, nullptr
    };
    return napi_define_properties(env, exports, 1, &property) == napi_ok ? exports : nullptr;
}

napi_module module = {1, 0, nullptr, Initialize, "ownmeshcheck_napi", nullptr, {0}};
__attribute__((constructor)) void RegisterCheck() {
    napi_module_register(&module);
}
}  // namespace
