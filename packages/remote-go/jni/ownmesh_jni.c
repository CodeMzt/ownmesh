/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * OwnMesh remote engine — thin Android JNI facade over the C ABI
 * (include/ownmesh.h). Compiled by cabi/jni_android.c.
 *
 * File-descriptor ownership:
 *   - Kotlin obtains a ParcelFileDescriptor from ContentResolver.openFileDescriptor.
 *   - Kotlin detaches the fd with detachFd() (the PFD is then detached and must
 *     NOT be closed again) and passes the raw fd to the engine for one call.
 *   - The engine borrows the fd: it duplicates it internally (F_DUPFD_CLOEXEC),
 *     validates fstat regular-file, uses the duplicate, and closes only its
 *     duplicate. The engine NEVER closes the caller fd.
 *   - Kotlin closes the detached original fd in a finally block, on success,
 *     error and cancellation. The nativeCallPfd helper below performs the same
 *     detach -> engine call (engine duplicates) -> close(detached fd) sequence
 *     entirely in C, with a single cleanup path reached on every return.
 *
 * Callbacks:
 *   - Engine callbacks run on engine threads. jni_event_cb attaches the thread
 *     if needed, invokes the Kotlin listener onEvent(long, String), clears any
 *     pending Java exception, and detaches the thread if it attached it. No
 *     long work is done on the JNI thread by this shim; callers should hand
 *     events to their own dispatcher.
 *   - Registration is rejected after close/destroy; cached global refs are
 *     released on clear/close/JNI_OnUnload.
 */

#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <pthread.h>

#include "../include/ownmesh.h"

static JavaVM *g_vm = NULL;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
	(void)reserved;
	g_vm = vm;
	return JNI_VERSION_1_6;
}

/* Go may invoke a callback from a thread the JVM did not create. */
static JNIEnv *callback_env(JavaVM *vm, int *attached) {
	JNIEnv *env = NULL;
	*attached = 0;
	if (!vm) return NULL;
	jint state = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
	if (state == JNI_EDETACHED) {
#ifdef __ANDROID__
		if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return NULL;
#else
		if ((*vm)->AttachCurrentThread(vm, (void **)&env, NULL) != JNI_OK) return NULL;
#endif
		*attached = 1;
	} else if (state != JNI_OK) {
		return NULL;
	}
	return env;
}

#ifdef OWNMESH_ANDROID_SSH
/* One app-scoped, context-free callback. Never replace it mid-handshake, and
 * never take the session registry lock while signing on a Go worker thread. */
static pthread_mutex_t ssh_key_mu = PTHREAD_MUTEX_INITIALIZER;
static jobject ssh_key = NULL;
static jmethodID ssh_public = NULL, ssh_sign = NULL;

JNIEXPORT jboolean JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeBindSshKey(JNIEnv *env, jclass cls, jobject key) {
	(void)cls;
	if (key == NULL) return JNI_FALSE;
	jclass type = (*env)->GetObjectClass(env, key);
	if (type == NULL) return JNI_FALSE;
	jmethodID pub = (*env)->GetMethodID(env, type, "existingPublicKeySec1", "()[B");
	if (pub == NULL) return JNI_FALSE;
	jmethodID sign = (*env)->GetMethodID(env, type, "signSha256P1363", "([B)[B");
	if (sign == NULL) return JNI_FALSE;
	pthread_mutex_lock(&ssh_key_mu);
	if (!ssh_key) {
		ssh_key = (*env)->NewGlobalRef(env, key);
		ssh_public = pub;
		ssh_sign = sign;
	}
	jboolean ok = ssh_key && (*env)->IsSameObject(env, ssh_key, key);
	pthread_mutex_unlock(&ssh_key_mu);
	return ok;
}

static int call_ssh_key(const uint8_t *digest, uint8_t *out) {
	int attached, ok = 0;
	JavaVM *vm = g_vm;
	JNIEnv *env = callback_env(vm, &attached);
	if (env == NULL) return 0;
	if ((*env)->PushLocalFrame(env, 4) != JNI_OK) {
		(*env)->ExceptionClear(env);
		goto done;
	}
	pthread_mutex_lock(&ssh_key_mu);
	jobject key = ssh_key ? (*env)->NewLocalRef(env, ssh_key) : NULL;
	jmethodID method = digest ? ssh_sign : ssh_public;
	pthread_mutex_unlock(&ssh_key_mu);
	if (key == NULL) goto cleanup;
	jbyteArray result;
	if (digest) {
		jbyteArray input = (*env)->NewByteArray(env, 32);
		if (input == NULL) goto cleanup;
		(*env)->SetByteArrayRegion(env, input, 0, 32, (const jbyte *)digest);
		if ((*env)->ExceptionCheck(env)) goto cleanup;
		result = (*env)->CallObjectMethod(env, key, method, input);
	} else {
		result = (*env)->CallObjectMethod(env, key, method);
	}
	if ((*env)->ExceptionCheck(env) || result == NULL) goto cleanup;
	jsize size = digest ? 64 : 65;
	if ((*env)->GetArrayLength(env, result) != size) goto cleanup;
	(*env)->GetByteArrayRegion(env, result, 0, size, (jbyte *)out);
	ok = !(*env)->ExceptionCheck(env);
cleanup:
	/* Fail closed without exposing Java exception text to Go or the UI. */
	if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
	(*env)->PopLocalFrame(env, NULL);
done:
	if (attached) (*vm)->DetachCurrentThread(vm);
	return ok;
}

int ownmesh_android_ssh_public_key(uint8_t out[65]) {
	return call_ssh_key(NULL, out);
}

int ownmesh_android_ssh_sign_sha256(const uint8_t digest[32], uint8_t out[64]) {
	return call_ssh_key(digest, out);
}
#endif

/* Registry entries are keyed by the complete, generation-checked Go handle.
 * A callback snapshots a local JNI reference under the mutex. Replacing or
 * closing the session can release its global reference even during a callback.
 * Never retain a caller-supplied pointer or call Java under this lock. */
typedef struct {
	uint64_t id;
	jobject listener;
	jmethodID on_event;
} callback_slot;

static callback_slot slots[MESH_MAX_SESSIONS];
static pthread_mutex_t slots_mu = PTHREAD_MUTEX_INITIALIZER;

static callback_slot *lookup_slot(uint64_t id) {
	for (size_t i = 0; i < MESH_MAX_SESSIONS; ++i) {
		if (slots[i].id == id) return &slots[i];
	}
	return NULL;
}

static void clear_slot(JNIEnv *env, callback_slot *slot) {
	if (slot->listener != NULL) (*env)->DeleteGlobalRef(env, slot->listener);
	*slot = (callback_slot){0};
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
	(void)reserved;
	JNIEnv *env = NULL;
	if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) return;
#ifdef OWNMESH_ANDROID_SSH
	pthread_mutex_lock(&ssh_key_mu);
	if (ssh_key) (*env)->DeleteGlobalRef(env, ssh_key);
	ssh_key = NULL;
	pthread_mutex_unlock(&ssh_key_mu);
#endif
	pthread_mutex_lock(&slots_mu);
	for (size_t i = 0; i < MESH_MAX_SESSIONS; ++i) clear_slot(env, &slots[i]);
	pthread_mutex_unlock(&slots_mu);
}

static void throw_illegal_state(JNIEnv *env, const char *msg) {
	if ((*env)->ExceptionCheck(env)) return;
	jclass cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
	if (cls != NULL) (*env)->ThrowNew(env, cls, msg);
}

/* Wipe request buffers before returning them to the allocator. volatile
 * stores prevent the compiler from optimizing the zeroing loop away. */
static void secure_zero_free_len(char *p, size_t n) {
	if (p == NULL) return;
	volatile unsigned char *vp = (volatile unsigned char *)p;
	for (size_t i = 0; i < n; ++i) vp[i] = 0;
	free(p);
}

static void secure_zero_free(char *p) {
	if (p == NULL) return;
	secure_zero_free_len(p, strlen(p) + 1);
}

/* Java modified UTF-8 cannot represent supplementary characters as standard
 * UTF-8. Reject embedded NUL and unpaired surrogates before converting. */
static char *copy_jstring(JNIEnv *env, jstring s) {
	if (s == NULL) return NULL;
	jsize n = (*env)->GetStringLength(env, s);
	if (n > (jsize)MESH_MAX_REQUEST_JSON) return NULL;
	const jchar *chars = (*env)->GetStringChars(env, s, NULL);
	if (chars == NULL) return NULL;
	int valid = 1;
	for (jsize i = 0; i < n; ++i) {
		jchar u = chars[i];
		if (u == 0 || (u >= 0xdc00 && u <= 0xdfff)) { valid = 0; break; }
		if (u >= 0xd800 && u <= 0xdbff) {
			if (++i >= n || chars[i] < 0xdc00 || chars[i] > 0xdfff) { valid = 0; break; }
		}
	}
	(*env)->ReleaseStringChars(env, s, chars);
	if (!valid) return NULL;
	jclass cls = (*env)->GetObjectClass(env, s);
	if (cls == NULL) return NULL;
	jmethodID method = (*env)->GetMethodID(env, cls, "getBytes", "(Ljava/lang/String;)[B");
	if (method == NULL) return NULL;
	jstring utf8 = (*env)->NewStringUTF(env, "UTF-8");
	if (utf8 == NULL) return NULL;
	jbyteArray bytes = (*env)->CallObjectMethod(env, s, method, utf8);
	if ((*env)->ExceptionCheck(env) || bytes == NULL) return NULL;
	jsize len = (*env)->GetArrayLength(env, bytes);
	if (len > (jsize)MESH_MAX_REQUEST_JSON) return NULL;
	char *out = malloc((size_t)len + 1);
	if (out == NULL) return NULL;
	(*env)->GetByteArrayRegion(env, bytes, 0, len, (jbyte *)out);
	if ((*env)->ExceptionCheck(env)) { secure_zero_free_len(out, (size_t)len + 1); return NULL; }
	out[len] = '\0';
	return out;
}

static jstring new_jstring(JNIEnv *env, const char *s) {
	if (s == NULL) return NULL;
	size_t n = strlen(s);
	size_t i = 0;
	while (i < n && (unsigned char)s[i] < 0x80) ++i;
	if (i == n) return (*env)->NewStringUTF(env, s);
	jclass cls = (*env)->FindClass(env, "java/lang/String");
	if (cls == NULL) return NULL;
	jmethodID init = (*env)->GetMethodID(env, cls, "<init>", "([BLjava/lang/String;)V");
	if (init == NULL) return NULL;
	jbyteArray bytes = (*env)->NewByteArray(env, (jsize)n);
	if (bytes == NULL) return NULL;
	(*env)->SetByteArrayRegion(env, bytes, 0, (jsize)n, (const jbyte *)s);
	if ((*env)->ExceptionCheck(env)) return NULL;
	jstring utf8 = (*env)->NewStringUTF(env, "UTF-8");
	if (utf8 == NULL) return NULL;
	return (*env)->NewObject(env, cls, init, bytes, utf8);
}

/* Detaches the fd from an android.os.ParcelFileDescriptor (caller becomes fd owner). */
static int detach_pfd(JNIEnv *env, jobject pfd) {
	if (pfd == NULL) {
		return -1;
	}
	jclass cls = (*env)->GetObjectClass(env, pfd);
	if (cls == NULL) {
		return -1;
	}
	jmethodID mid = (*env)->GetMethodID(env, cls, "detachFd", "()I");
	if (mid == NULL) {
		(*env)->ExceptionClear(env);
		return -1;
	}
	jint fd = (*env)->CallIntMethod(env, pfd, mid);
	if ((*env)->ExceptionCheck(env)) {
		(*env)->ExceptionClear(env);
		return -1;
	}
	return (int)fd;
}

JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeVersion(JNIEnv *env, jclass cls) {
	(void)cls;
	char *v = mesh_version();
	jstring out = new_jstring(env, v);
	mesh_free(v);
	return out;
}

/* fd < 0 means no fd. */
JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeCall(JNIEnv *env, jclass cls,
                                                jlong handle, jstring request,
                                                jint fd) {
	(void)cls;
	char *req = copy_jstring(env, request);
	if (req == NULL) {
		throw_illegal_state(env, "invalid request string");
		return NULL;
	}
	char *res = mesh_call((uint64_t)handle, req, (int)fd);
	secure_zero_free(req);
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeClose(JNIEnv *env, jclass cls, jlong handle) {
	(void)cls;
	pthread_mutex_lock(&slots_mu);
	callback_slot *slot = lookup_slot((uint64_t)handle);
	char *res = mesh_close((uint64_t)handle);
	if (slot != NULL) clear_slot(env, slot);
	pthread_mutex_unlock(&slots_mu);
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

/*
 * Opens a session. Returns the handle (0 on failure). result_holder[0] receives
 * the result JSON string when non-null.
 */
JNIEXPORT jlong JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeOpen(JNIEnv *env, jclass cls,
                                                jstring request, jint fd,
                                                jobjectArray result_holder) {
	(void)cls;
	char *req = copy_jstring(env, request);
	if (req == NULL) {
		throw_illegal_state(env, "invalid request string");
		return 0;
	}
	if (result_holder != NULL && (*env)->GetArrayLength(env, result_holder) < 1) {
		secure_zero_free(req);
		throw_illegal_state(env, "empty result holder");
		return 0;
	}
	char *result = NULL;
	pthread_mutex_lock(&slots_mu);
	uint64_t handle = mesh_open(req, (int)fd, &result);
	if (handle != 0) {
		callback_slot *slot = lookup_slot(0);
		if (slot == NULL) {
			mesh_free(mesh_close(handle));
			mesh_free(result);
			pthread_mutex_unlock(&slots_mu);
			secure_zero_free(req);
			throw_illegal_state(env, "session registry full");
			return 0;
		}
		slot->id = handle;
	}
	pthread_mutex_unlock(&slots_mu);
	secure_zero_free(req);
	if (result_holder != NULL && result != NULL) {
		jstring jr = new_jstring(env, result);
		if (jr != NULL) {
			(*env)->SetObjectArrayElement(env, result_holder, 0, jr);
			(*env)->DeleteLocalRef(env, jr);
		}
	}
	mesh_free(result);
	if ((*env)->ExceptionCheck(env) && handle != 0) {
		pthread_mutex_lock(&slots_mu);
		callback_slot *slot = lookup_slot(handle);
		mesh_free(mesh_close(handle));
		if (slot != NULL) clear_slot(env, slot);
		pthread_mutex_unlock(&slots_mu);
		return 0;
	}
	return (jlong)handle;
}

/*
 * Same as nativeCall but takes a ParcelFileDescriptor. The fd is detached here,
 * borrowed by the engine for the call (engine duplicates it internally), and
 * the detached original is closed below on every path after the engine returns.
 * The PFD must not be closed by Kotlin afterwards (it is detached).
 */
JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeCallPfd(JNIEnv *env, jclass cls,
                                                   jlong handle, jstring request,
                                                   jobject pfd) {
	(void)cls;
	int fd = detach_pfd(env, pfd);
	if (fd < 0) {
		if ((*env)->ExceptionCheck(env)) return NULL;
		return new_jstring(env, "{\"code\":\"fd_unavailable\",\"message\":\"detachFd failed\",\"ok\":false,\"v\":1}");
	}
	char *req = copy_jstring(env, request);
	char *res = req == NULL ? NULL : mesh_call((uint64_t)handle, req, fd);
	close(fd);
	secure_zero_free(req);
	if (res == NULL) {
		throw_illegal_state(env, "invalid request string");
		return NULL;
	}
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

/* ---- callbacks ---- */

static void jni_event_cb(uint64_t id, const char *event_json, void *userdata) {
	(void)userdata;
	JavaVM *vm = g_vm;
	int attached;
	JNIEnv *env = callback_env(vm, &attached);
	if (env == NULL) return;
	if ((*env)->PushLocalFrame(env, 8) == JNI_OK) {
		pthread_mutex_lock(&slots_mu);
		callback_slot *slot = lookup_slot(id);
		jobject listener = NULL;
		jmethodID method = NULL;
		if (slot != NULL && slot->listener != NULL) {
			listener = (*env)->NewLocalRef(env, slot->listener);
			method = slot->on_event;
		}
		pthread_mutex_unlock(&slots_mu);
		if (listener != NULL) {
			jstring msg = new_jstring(env, event_json);
			if (msg != NULL) (*env)->CallVoidMethod(env, listener, method, (jlong)id, msg);
		}
		if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
		(*env)->PopLocalFrame(env, NULL);
	} else {
		(*env)->ExceptionClear(env);
	}
	if (attached) (*vm)->DetachCurrentThread(vm);
}

JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeSetCallback(JNIEnv *env, jclass cls,
                                                       jlong handle, jobject listener) {
	(void)cls;
	jobject ref = NULL;
	jmethodID method = NULL;
	if (listener != NULL) {
		jclass lcls = (*env)->GetObjectClass(env, listener);
		if (lcls == NULL) return NULL;
		method = (*env)->GetMethodID(env, lcls, "onEvent", "(JLjava/lang/String;)V");
		if (method == NULL) return NULL;
		ref = (*env)->NewGlobalRef(env, listener);
		if (ref == NULL) return NULL;
	}
	pthread_mutex_lock(&slots_mu);
	callback_slot *slot = handle == 0 ? NULL : lookup_slot((uint64_t)handle);
	if (slot == NULL) {
		pthread_mutex_unlock(&slots_mu);
		if (ref != NULL) (*env)->DeleteGlobalRef(env, ref);
		return new_jstring(env, "{\"code\":\"invalid_handle\",\"message\":\"unknown session\",\"ok\":false,\"v\":1}");
	}
	char *res = mesh_set_callback((uint64_t)handle, ref == NULL ? NULL : jni_event_cb, NULL);
	if (slot->listener != NULL) (*env)->DeleteGlobalRef(env, slot->listener);
	slot->listener = ref;
	slot->on_event = method;
	pthread_mutex_unlock(&slots_mu);
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

/* Returns the mesh_poll_frame JSON envelope (free with mesh_free). */
JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativePollFrame(JNIEnv *env, jclass cls,
                                                     jlong handle, jlong since) {
	(void)cls;
	char *res = mesh_poll_frame((uint64_t)handle, (uint64_t)since);
	if (res == NULL) {
		return new_jstring(env, "{\"code\":\"internal_error\",\"message\":\"poll frame failed\",\"ok\":false,\"v\":1}");
	}
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

/*
 * Copies the latest frame snapshot into a caller-owned direct ByteBuffer.
 * On success returns the copied byte count (>= 0). Failures return the
 * negative C ABI MESH_COPY_* codes (-1 error, -2 buffer too small).
 */
JNIEXPORT jint JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeCopyFrame(JNIEnv *env, jclass cls,
                                                     jlong handle, jlong sequence,
                                                     jobject dst) {
	(void)cls;
	if (dst == NULL) return (jint)MESH_COPY_ERROR;
	void *addr = (*env)->GetDirectBufferAddress(env, dst);
	jlong cap = (*env)->GetDirectBufferCapacity(env, dst);
	if (addr == NULL || cap < 0) return (jint)MESH_COPY_ERROR;
	size_t required = 0;
	int32_t rc = mesh_copy_frame((uint64_t)handle, (uint64_t)sequence, addr,
	                             (size_t)cap, &required);
	if (rc == MESH_COPY_OK) {
		if (required > (size_t)0x7fffffff) return (jint)MESH_COPY_ERROR;
		return (jint)required;
	}
	return (jint)rc;
}
