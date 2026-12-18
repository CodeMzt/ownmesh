# SPDX-License-Identifier: GPL-3.0-or-later
# NAPI adapter for the shared Go remote engine (libmeshremote.so).
# The default HAP does not build or package this module; tools/build-native.ps1
# builds the prebuilt libraries and stages them only in isolated test copies.
cmake_minimum_required(VERSION 3.16)
project(ownmeshremote)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_SKIP_RPATH TRUE)

set(REMOTE_CORE "${CMAKE_CURRENT_SOURCE_DIR}/../../../libs/${OHOS_ARCH}/libmeshremote.so")
if(NOT EXISTS "${REMOTE_CORE}")
    message(FATAL_ERROR "Build libmeshremote.so first with tools/build-native.ps1")
endif()
add_library(meshremote_core SHARED IMPORTED)
set_target_properties(meshremote_core PROPERTIES
    IMPORTED_LOCATION "${REMOTE_CORE}"
    IMPORTED_NO_SONAME TRUE)

add_library(ownmeshremote SHARED ownmesh_napi.cpp presenter.cpp)
target_include_directories(ownmeshremote PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../../packages/remote-go/include")
target_link_libraries(ownmeshremote PRIVATE
    meshremote_core
    libace_napi.z.so
    libnative_window.so
    libnative_buffer.so)
