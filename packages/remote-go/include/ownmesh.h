/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * OwnMesh shared Go remote engine — C ABI v1 (03 §8.2, 09 §2.2).
 *
 * Build: see README.md (go build -buildmode=c-shared ./cabi). All returned
 * char* strings are heap-allocated JSON results and MUST be released with
 * mesh_free(); NULL is never returned for result strings.
 *
 * Result envelope (stable):
 *   success: {"code":"","ok":true,"result":{...},"v":1}
 *   failure: {"code":"<stable_code>","message":"...","ok":false,"v":1}
 * All results carry ok and a stable machine code; UI layers localize codes.
 * Requests are strict canonical-profile JSON (integers only, no duplicate
 * keys, no unknown fields). Maximum request JSON: 64 KiB (MESH_MAX_REQUEST_JSON).
 * Maximum 4 active sessions (MESH_MAX_SESSIONS).
 *
 * File descriptors (borrow + internal dup):
 *   Every fd parameter is BORROWED by the engine for the duration of the call
 *   only. The engine duplicates it internally (F_DUPFD_CLOEXEC on Unix/Linux,
 *   DuplicateHandle on Windows), validates fstat regular-file, uses the
 *   duplicate, and closes ONLY its duplicate on success, error, cancellation
 *   or panic. The caller ALWAYS owns its fd and MUST close it on every path
 *   (including errors). The engine never closes a caller fd. Android: the JNI
 *   shim / Kotlin facade detaches a ParcelFileDescriptor fd, passes it to the
 *   engine and closes the detached original in a finally block (see jni/).
 *   A negative fd means "no fd supplied".
 *
 * Handles: opaque uint64 values encoding slot and generation. Use-after-close
 * returns invalid_handle or handle_stale; after mesh_engine_destroy every call
 * returns engine_destroyed. Closing a handle and destroying the engine are
 * idempotent (second close reports invalid_handle).
 *
 * Callbacks: mesh_callback_t runs synchronously on engine threads, never while
 * engine locks are held (re-entrant mesh_call from the callback is allowed).
 * event_json is only valid for the duration of the callback: copy it if it must
 * be retained. Callback registration is rejected after close/destroy. Callback
 * panics are recovered by the engine.
 *
 * Thread safety: every entry point is thread-safe; per-session calls are
 * serialized and callbacks run outside locks. Go panics are recovered into
 * internal_error results.
 */

#ifndef OWNMESH_REMOTE_H
#define OWNMESH_REMOTE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_ABI_VERSION 1
#define MESH_MAX_REQUEST_JSON 65536u
#define MESH_MAX_SESSIONS 4u

/* Copy-frame return codes (0 is success; errors are negative). */
#define MESH_COPY_OK 0
#define MESH_COPY_ERROR (-1)
#define MESH_COPY_BUFFER_TOO_SMALL (-2)

typedef void (*mesh_callback_t)(uint64_t session_id,
                                const char *event_json,
                                void *userdata);

/* Returns the engine version string (free with mesh_free). */
char *mesh_version(void);

/* Frees any char* returned by this library (NULL is ignored). */
void mesh_free(char *ptr);

/*
 * Stateless bootstrap verification. Both input buffers are borrowed and need
 * no NUL terminator. bundle_len is 1..8192. fingerprint_len is exactly 64
 * lowercase hexadecimal bytes from the confirmed locator or an independent
 * channel, never computed from the untrusted response by the caller. now_ms
 * is an explicit Unix clock in milliseconds. Returns a heap JSON envelope
 * (free with mesh_free); success exposes only result.signer_kid.
 *
 * This check does not authorize replacing local trust, advance inventory
 * watermarks, or apply a VPN profile. The caller must also bind the locator
 * origin and bootstrap ID and obtain explicit user confirmation.
 */
char *mesh_verify_bundle(const uint8_t *bundle, size_t bundle_len,
                         const char *fingerprint, size_t fingerprint_len,
                         int64_t now_ms);

/*
 * HarmonyOS-only signed inventory verification (compiled only with build tag
 * ownmesh_huks and cgo). Both input buffers are borrowed and need no NUL
 * terminator. size is 1..1048576, state_size is 1..262144, and now_ms is an
 * explicit Unix clock in milliseconds (1..253402300799999).
 *
 * state is a strict Go TrustState JSON object with required fields
 * subject_device_id, content_digest (string or null), highest_revision,
 * highest_sequence, and keys (optional target_certs, last_payload_sha256).
 * Returns a heap JSON string (free with mesh_free), never NULL:
 *   success: {"ok":true,"code":"ok","payload":"<json>"}
 *     where <json> encodes {"state":{...},"targets":[...],"revision":N,
 *     "sequence":M,"expires_at":"YYYY-MM-DDTHH:MM:SSZ"}.
 *   failure: {"ok":false,"code":"<stable_code>"} (no untrusted plaintext).
 */
char *mesh_verify_inventory(const uint8_t *raw, size_t size,
                            const uint8_t *state, size_t state_size,
                            int64_t now_ms);

/*
 * Opens a session.
 * request_json: {"v":1,"op":"open","params":{...}} (max 64 KiB).
 * fd: borrowed caller fd or -1. When >= 0 the engine duplicates, validates
 *     regular-file and closes its duplicate before returning.
 * out_result_json: optional (may be NULL); receives a heap result string that
 *     the caller frees with mesh_free. On success result carries
 *     {"id":<handle>,"version":"ownmesh-remote-go/1"}; the handle is also the
 *     return value. Returns 0 on failure.
 */
uint64_t mesh_open(const char *request_json, int fd, char **out_result_json);

/*
 * Invokes an op on a session: {"v":1,"op":"<op>","params":{...}}.
 * fd is borrowed for this call only (see fd ownership above). Built-in ops:
 *   ping, version, fd.hash (borrowed fd SHA-256 up to 64 MiB), notify.
 * Additional ops are registered by platform adapters.
 * Returns a heap result string (free with mesh_free).
 */
char *mesh_call(uint64_t id, const char *request_json, int fd);

/*
 * Registers (or clears with cb == NULL) the session callback. Returns a result
 * envelope string (free with mesh_free). Rejected after close/destroy.
 */
char *mesh_set_callback(uint64_t id, mesh_callback_t cb, void *userdata);

/*
 * Polls the latest published frame snapshot newer than since_sequence.
 * Returns a JSON result: on pending frames result has
 * {"pending":true,"sequence":N,"width":W,"height":H,"size":bytes,
 *  "dirty":[{"x":..,"y":..,"w":..,"h":..}]}.
 * Copy the pixels with mesh_copy_frame using that exact sequence.
 */
char *mesh_poll_frame(uint64_t id, uint64_t since_sequence);

/*
 * Copies the RGBA8888 snapshot with the given sequence into buffer.
 * buffer_len must be at least the frame size (width*height*4).
 * Returns MESH_COPY_OK (0) and stores the copied byte count in *out_required
 * (optional); MESH_COPY_BUFFER_TOO_SMALL (-2) and stores the required size in
 * *out_required; or MESH_COPY_ERROR (-1) for stale sequences/invalid handles.
 */
int32_t mesh_copy_frame(uint64_t id, uint64_t sequence, void *buffer,
                        size_t buffer_len, size_t *out_required);

/* Closes one session (waits for in-flight calls, clears callback). */
char *mesh_close(uint64_t id);

/* Destroys the process-wide engine and all sessions (idempotent). */
void mesh_engine_destroy(void);

#ifdef __cplusplus
}
#endif

#endif /* OWNMESH_REMOTE_H */
