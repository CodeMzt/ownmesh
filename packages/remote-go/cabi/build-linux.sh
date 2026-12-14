#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the OwnMesh remote engine C ABI shared library on Linux (and documents
# the Android/HarmonyOS cross-compile invocation). Requires a C compiler:
#   Linux host:   CC=clang or CC=gcc
#   Android:      Android NDK r28 clang wrapper, GOOS=android GOARCH=arm64
#   HarmonyOS:    OHOS SDK clang wrapper, GOOS=linux GOARCH=arm64
# The cgo shared-library build has NOT been verified in this repository
# snapshot's Windows development environment (no C compiler available); the
# pure-Go engine and C ABI semantics are covered by `go test ./...`.
set -eu

MODULE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$MODULE_DIR"

GO=${GO:-go}
CC=${CC:-clang}
OUT=${OUT:-build/linux/libmeshremote.so}
mkdir -p "$(dirname -- "$OUT")"

CGO_ENABLED=1 GOOS=linux GOARCH=amd64 CC="$CC" \
	"$GO" build -trimpath -buildmode=c-shared -o "$OUT" ./cabi

# Android arm64 example (NDK r28):
#   CC="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang" \
#   GOOS=android GOARCH=arm64 CGO_ENABLED=1 GOARM=7 \
#   go build -trimpath -buildmode=c-shared -ldflags '-s -w -extldflags "-Wl,-z,max-page-size=16384"' \
#     -o build/android/arm64-v8a/libmeshremote.so ./cabi
#
# HarmonyOS arm64 example (OHOS SDK):
#   CC="$OHOS_SDK_HOME/native/llvm/bin/aarch64-linux-ohos-clang" \
#   GOOS=linux GOARCH=arm64 CGO_ENABLED=1 \
#   go build -trimpath -buildmode=c-shared -ldflags '-s -w -extldflags "-Wl,-z,max-page-size=16384"' \
#     -o build/openharmony/arm64-v8a/libmeshremote.so ./cabi
