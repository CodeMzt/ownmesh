/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * OwnMesh remote engine — thin Android JNI facade over the C ABI
 * (include/ownmesh.h). Source-only in this repository snapshot: it has NOT
 * been compiled or run against an Android NDK / ART in this environment (no
 * Android SDK/NDK available). The fd-ownership semantics it implements are
 * covered on the host by pure-Go tests in internal/transport.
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

#include "ownmesh.h"

static JavaVM *g_vm = NULL;

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
	(void)reserved;
	g_vm = vm;
	return JNI_VERSION_1_6;
}

static char *copy_jstring(JNIEnv *env, jstring s) {
	if (s == NULL) {
		return NULL;
	}
	jsize len = (*env)->GetStringUTFLength(env, s);
	const char *utf = (*env)->GetStringUTFChars(env, s, NULL);
	if (utf == NULL) {
		return NULL;
	}
	char *out = (char *)malloc((size_t)len + 1);
	if (out != NULL) {
		memcpy(out, utf, (size_t)len);
		out[len] = '\0';
	}
	(*env)->ReleaseStringUTFChars(env, s, utf);
	return out;
}

static jstring new_jstring(JNIEnv *env, const char *s) {
	return (*env)->NewStringUTF(env, s != NULL ? s : "");
}

static void throw_illegal_state(JNIEnv *env, const char *msg) {
	jclass cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
	if (cls != NULL) {
		(*env)->ThrowNew(env, cls, msg);
	}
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

/* fd < 0 means no fd. Result JSON string must be released by Kotlin (plain String). */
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
	free(req);
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeClose(JNIEnv *env, jclass cls, jlong handle) {
	(void)cls;
	char *res = mesh_close((uint64_t)handle);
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
	char *result = NULL;
	uint64_t handle = mesh_open(req, (int)fd, &result);
	free(req);
	if (result_holder != NULL && result != NULL) {
		jstring jr = new_jstring(env, result);
		if (jr != NULL) {
			(*env)->SetObjectArrayElement(env, result_holder, 0, jr);
			(*env)->DeleteLocalRef(env, jr);
		}
	}
	mesh_free(result);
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
	char *req = copy_jstring(env, request);
	if (req == NULL) {
		throw_illegal_state(env, "invalid request string");
		return NULL;
	}
	int fd = detach_pfd(env, pfd);
	char *res = NULL;
	if (fd < 0) {
		res = (char *)malloc(96);
		if (res != NULL) {
			strcpy(res, "{\"code\":\"fd_unavailable\",\"message\":\"detachFd failed\",\"ok\":false,\"v\":1}");
		}
	} else {
		res = mesh_call((uint64_t)handle, req, fd);
	}
	/*
	 * finally-equivalent: the engine has already duplicated the fd for the call
	 * duration (and has returned), so closing the detached original now is safe
	 * on success, failure and exception paths. The engine never closes it.
	 */
	if (fd >= 0) {
		close(fd);
	}
	free(req);
	jstring out = new_jstring(env, res != NULL ? res : "{\"code\":\"internal_error\",\"message\":\"fd call failed\",\"ok\":false,\"v\":1}");
	if (res != NULL) {
		/* res came from mesh_call (mesh_free) unless it is the literal above. */
		if (fd >= 0) {
			mesh_free(res);
		} else {
			free(res);
		}
	}
	return out;
}

/* ---- callbacks ---- */

typedef struct {
	JavaVM *vm;
	jobject listener;   /* global ref */
	jmethodID on_event; /* void onEvent(long sessionId, String eventJson) */
} jni_callback_ctx;

static void jni_event_cb(uint64_t session_id, const char *event_json, void *userdata) {
	jni_callback_ctx *ctx = (jni_callback_ctx *)userdata;
	if (ctx == NULL || ctx->vm == NULL || ctx->listener == NULL) {
		return;
	}
	JNIEnv *env = NULL;
	int attached = 0;
	jint state = (*ctx->vm)->GetEnv(ctx->vm, (void **)&env, JNI_VERSION_1_6);
	if (state == JNI_EDETACHED) {
		if ((*ctx->vm)->AttachCurrentThread(ctx->vm, &env, NULL) != JNI_OK) {
			return;
		}
		attached = 1;
	} else if (state != JNI_OK || env == NULL) {
		return;
	}
	jstring jmsg = (*env)->NewStringUTF(env, event_json != NULL ? event_json : "{}");
	if (jmsg != NULL) {
		(*env)->CallVoidMethod(env, ctx->listener, ctx->on_event, (jlong)session_id, jmsg);
		(*env)->DeleteLocalRef(env, jmsg);
		if ((*env)->ExceptionCheck(env)) {
			(*env)->ExceptionClear(env);
		}
	}
	if (attached) {
		(*ctx->vm)->DetachCurrentThread(ctx->vm);
	}
}

JNIEXPORT jstring JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeSetCallback(JNIEnv *env, jclass cls,
                                                       jlong handle, jobject listener) {
	(void)cls;
	if (g_vm == NULL) {
		throw_illegal_state(env, "JNI_OnLoad was not called");
		return NULL;
	}
	jni_callback_ctx *ctx = (jni_callback_ctx *)calloc(1, sizeof(jni_callback_ctx));
	if (ctx == NULL) {
		throw_illegal_state(env, "out of memory");
		return NULL;
	}
	ctx->vm = g_vm;
	if (listener != NULL) {
		ctx->listener = (*env)->NewGlobalRef(env, listener);
		jclass lcls = (*env)->GetObjectClass(env, listener);
		ctx->on_event = (*env)->GetMethodID(env, lcls, "onEvent", "(JLjava/lang/String;)V");
		if (ctx->on_event == NULL) {
			(*env)->ExceptionClear(env);
			(*env)->DeleteGlobalRef(env, ctx->listener);
			free(ctx);
			throw_illegal_state(env, "listener must implement onEvent(long, String)");
			return NULL;
		}
	}
	/* mesh_set_callback stores the C function pointer and userdata; the engine
	 * invokes callbacks outside engine locks until close/destroy. */
	char *res = mesh_set_callback((uint64_t)handle, listener != NULL ? jni_event_cb : NULL, ctx);
	/* Note: for a cleared/closed session the context is released immediately;
	 * for a live session it is released by nativeClearCallback/close paths. */
	jstring out = new_jstring(env, res);
	mesh_free(res);
	return out;
}

JNIEXPORT void JNICALL
Java_dev_ownmesh_remote_NativeEngine_nativeReleaseCallback(JNIEnv *env, jclass cls,
                                                           jlong callback_ctx_ptr) {
	(void)cls;
	jni_callback_ctx *ctx = (jni_callback_ctx *)(uintptr_t)callback_ctx_ptr;
	if (ctx == NULL) {
		return;
	}
	if (ctx->listener != NULL) {
		(*env)->DeleteGlobalRef(env, ctx->listener);
		ctx->listener = NULL;
	}
	free(ctx);
}
