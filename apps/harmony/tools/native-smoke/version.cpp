// SPDX-License-Identifier: GPL-3.0-or-later
// Optional bootstrap verifier. No transport, files, VPN or key-signing entry points.
#include <napi/native_api.h>
#include <string.h>

#include "ownmesh.h"

static_assert(MESH_ABI_VERSION == 1, "review the NAPI bridge for the new ABI");
static_assert(sizeof(void *) == 8, "only the supported 64-bit ABIs are probed");

namespace {
constexpr char kExpected[] = "ownmesh-remote-go/1";

napi_value EngineVersion(napi_env env, napi_callback_info) {
    char *version = mesh_version();
    const bool match = version != nullptr && strcmp(version, kExpected) == 0;
    mesh_free(version);
    napi_value result = nullptr;
    const napi_status status = match
        ? napi_create_string_utf8(env, kExpected, sizeof(kExpected) - 1, &result)
        : napi_get_null(env, &result);
    return status == napi_ok ? result : nullptr;
}

template<size_t Max>
bool ReadString(napi_env env, napi_value input, char (&buffer)[Max], size_t &length) {
    size_t copied = 0;
    return napi_get_value_string_utf8(env, input, nullptr, 0, &length) == napi_ok &&
           length > 0 && length < Max &&
           napi_get_value_string_utf8(env, input, buffer, Max, &copied) == napi_ok &&
           copied == length && memchr(buffer, 0, copied) == nullptr;
}

napi_value VerifyBundle(napi_env env, napi_callback_info info) {
    napi_value failure = nullptr;
    if (napi_get_null(env, &failure) != napi_ok) return nullptr;
    napi_value args[4] = {};
    size_t count = 4;
    if (napi_get_cb_info(env, info, &count, args, nullptr, nullptr) != napi_ok || count != 3) return failure;
    char input[8193] = {};
    char fingerprint[65] = {};
    size_t length = 0, fpLength = 0;
    double now = 0;
    if (!ReadString(env, args[0], input, length) ||
        !ReadString(env, args[1], fingerprint, fpLength) || fpLength != 64 ||
        napi_get_value_double(env, args[2], &now) != napi_ok ||
        !(now >= 1 && now <= 253402300799999.0) || static_cast<int64_t>(now) != now) {
        return failure;
    }
    char *raw = mesh_verify_bundle(reinterpret_cast<const uint8_t *>(input), length,
                                   fingerprint, fpLength, static_cast<int64_t>(now));
    if (!raw) return failure;
    napi_value result = nullptr;
    size_t lengthOut = strnlen(raw, 512);
    auto status = lengthOut < 512 ? napi_create_string_utf8(env, raw, lengthOut, &result) : napi_invalid_arg;
    mesh_free(raw);
    return status == napi_ok ? result : failure;
}

napi_value Initialize(napi_env env, napi_value exports) {
    napi_property_descriptor properties[] = {
        {"engineVersion", nullptr, EngineVersion, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"trustVerifyBundle", nullptr, VerifyBundle, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    return napi_define_properties(env, exports, 2, properties) == napi_ok ? exports : nullptr;
}

napi_module module = {1, 0, nullptr, Initialize, "ownmeshremote", nullptr, {0}};

__attribute__((constructor)) void RegisterProbe() {
    napi_module_register(&module);
}
}  // namespace
