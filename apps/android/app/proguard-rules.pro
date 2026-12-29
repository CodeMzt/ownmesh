# SPDX-License-Identifier: GPL-3.0-or-later
# OwnMesh Android release R8 rules (docs/design/09 §4.1, §6.1).

# Keep the JNI facade class and its native method names (packages/remote-go/jni/ownmesh_jni.c
# registers Java_dev_ownmesh_remote_NativeEngine_* symbols by name).
-keep class dev.ownmesh.remote.NativeEngine { *; }
-keep class dev.ownmesh.remote.FrameListener { *; }
-keep interface dev.ownmesh.remote.SshKeyCallback { *; }
-keepclassmembers class * implements dev.ownmesh.remote.SshKeyCallback {
    byte[] existingPublicKeySec1();
    byte[] signSha256P1363(byte[]);
}
-keepclassmembers class * implements dev.ownmesh.remote.FrameListener {
    void onEvent(long, java.lang.String);
}
-keep class io.nekohasekai.libbox.** { *; }
-keep class go.** { *; }
-keepclasseswithmembernames class * { native <methods>; }

# kotlinx.serialization: keep generated serializers for DTOs and persisted snapshots.
-keepattributes *Annotation*, InnerClasses, Signature, Exceptions
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclassmembers @kotlinx.serialization.Serializable class ** {
    *** Companion;
    *** INSTANCE;
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class test.ownmesh.app.**$$serializer { *; }
-keep class test.ownmesh.app.data.api.** { *; }
-keep class test.ownmesh.app.data.store.** { *; }
-keep class test.ownmesh.app.vpn.VpnSnapshot { *; }

# OkHttp / Okio optional platform integrations that are not on Android.
-dontwarn okhttp3.internal.platform.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn org.codehaus.mojo.animal_sniffer.**

# Tink (transitive dependency of androidx.security:security-crypto) references compile-only
# errorprone annotations that are not present at runtime.
-dontwarn com.google.errorprone.annotations.**

# Keep line numbers for crash triage without retaining source file names.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
