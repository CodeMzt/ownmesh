// SPDX-License-Identifier: GPL-3.0-or-later
// Keep the JNI symbols and the C ABI in a single Android shared object.
#include "../jni/ownmesh_jni.c"

extern int ownmesh_android_verify_ed25519(uint8_t *, size_t, uint8_t *, size_t, uint8_t *, size_t);

JNIEXPORT jint JNICALL Java_dev_ownmesh_remote_NativeEngine_nativeVerifyEd25519(
        JNIEnv *env, jclass cls, jbyteArray key, jbyteArray message, jbyteArray signature) {
    (void)cls;
    if (!key || !message || !signature || (*env)->GetArrayLength(env, key) != 32 ||
            (*env)->GetArrayLength(env, signature) != 64) return 0;
    jsize n = (*env)->GetArrayLength(env, message);
    if (n < 1 || n > (1 << 20)) return 0;
    uint8_t pub[32], sig[64];
    (*env)->GetByteArrayRegion(env, key, 0, 32, (jbyte *)pub);
    if ((*env)->ExceptionCheck(env)) return -1;
    (*env)->GetByteArrayRegion(env, signature, 0, 64, (jbyte *)sig);
    if ((*env)->ExceptionCheck(env)) return -1;
    uint8_t *data = malloc((size_t)n);
    if (!data) return -1;
    (*env)->GetByteArrayRegion(env, message, 0, n, (jbyte *)data);
    jint result = (*env)->ExceptionCheck(env) ? -1 :
        ownmesh_android_verify_ed25519(pub, sizeof(pub), data, (size_t)n, sig, sizeof(sig));
    // A signed bootstrap message may contain credentials.
    for (jsize i = 0; i < n; ++i) ((volatile uint8_t *)data)[i] = 0;
    free(data);
    return result;
}
