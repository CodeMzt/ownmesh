// SPDX-License-Identifier: GPL-3.0-or-later
import groovy.json.JsonSlurper
import java.security.MessageDigest
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

// Explicit opt-in keeps stale local artifacts out of ordinary source-only builds.
val nativeMode = providers.gradleProperty("ownmeshNative").orElse("none").get()
require(nativeMode in setOf("none", "remote", "full")) { "Unknown ownmeshNative mode" }
val offlineTun = providers.gradleProperty("ownmeshOfflineTun").orNull == "true"
if (offlineTun) {
    require(nativeMode == "full" && providers.gradleProperty("ownmeshMobileFixtures").orNull != "true")
}
val nativeDir = rootProject.file("build/native")
val fixtureDir = rootProject.file("build/native-fixture")
val fixtureManifest = fixtureDir.resolve("remote.json")
val fixtureEnabled: Boolean = run {
    if (!fixtureManifest.isFile) false else {
        val record = runCatching { JsonSlurper().parse(fixtureManifest) as? Map<*, *> }.getOrNull()
        record?.get("tags")?.toString() == "rfbfixture"
    }
}

fun sha256Digest(file: File): String {
    val hash = MessageDigest.getInstance("SHA-256")
    file.inputStream().buffered().use { source ->
        val buffer = ByteArray(65536)
        while (true) {
            val count = source.read(buffer)
            if (count < 0) break
            hash.update(buffer, 0, count)
        }
    }
    return hash.digest().joinToString("") { "%02x".format(it) }
}

val expectedLibs = setOf("arm64-v8a", "x86_64").map { "jniLibs/$it/libmeshremote.so" }.toSet()

fun presentNativeLibs(dir: File): Set<String> =
    dir.resolve("jniLibs").walkTopDown().filter { it.isFile && it.extension == "so" }
        .map { it.relativeTo(dir).invariantSeparatorsPath }.toSet()

fun verifyNativeManifest(dir: File, name: String, paths: Set<String>, expectedTags: String?) {
    val manifest = dir.resolve("$name.json")
    check(manifest.isFile) { "Missing native build manifest for $name in ${dir.name}" }
    val record = JsonSlurper().parse(manifest) as Map<*, *>
    check(record["lock_sha256"] == sha256Digest(rootProject.file("tools/native.lock.json"))) { "Stale native lock" }
    if (expectedTags != null) {
        check(record.containsKey("tags") && record["tags"] == expectedTags) {
            "Unexpected native build tags for $name: expected '$expectedTags', got '${record["tags"]}'"
        }
    }
    val hashes = record["sha256"] as Map<*, *>
    check(hashes.keys == paths && paths.all { hashes[it] == sha256Digest(dir.resolve(it)) }) {
        "Mismatched native build for $name"
    }
}

val verifyNative by tasks.registering {
    doLast {
        check(presentNativeLibs(nativeDir) == expectedLibs) {
            "Expected exactly the two JNI libraries. Run python tools/native.py remote"
        }
        verifyNativeManifest(nativeDir, "remote", expectedLibs, "")
        if (nativeMode == "full") verifyNativeManifest(nativeDir, "libbox", setOf("libbox.aar"), null)
    }
}

val verifyNativeDebug by tasks.registering {
    doLast {
        if (nativeMode == "none") return@doLast
        verifyNativeManifest(nativeDir, "remote", expectedLibs, "")
        if (fixtureEnabled) {
            check(presentNativeLibs(fixtureDir) == expectedLibs) {
                "Expected exactly the two fixture JNI libraries in build/native-fixture"
            }
            verifyNativeManifest(fixtureDir, "remote", expectedLibs, "rfbfixture")
        }
    }
}

val verifyNativeRelease by tasks.registering {
    doLast {
        if (nativeMode == "none") return@doLast
        check(presentNativeLibs(nativeDir) == expectedLibs) {
            "Expected exactly the two production JNI libraries. Run python tools/native.py remote"
        }
        verifyNativeManifest(nativeDir, "remote", expectedLibs, "")
    }
}

android {
    namespace = "test.ownmesh.app"
    compileSdk = 36
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "test.ownmesh.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0.0"
        vectorDrawables { useSupportLibrary = true }
        buildConfigField("boolean", "BUNDLED_REMOTE", (nativeMode != "none").toString())
        buildConfigField("boolean", "BUNDLED_LIBBOX", (nativeMode == "full").toString())
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    sourceSets["main"].java.srcDir(if (nativeMode == "full") "src/libbox/java" else "src/noLibbox/java")
    if (nativeMode == "full") sourceSets["androidTest"].java.srcDir("src/libboxAndroidTest/java")
    sourceSets["androidTest"].assets.srcDir("src/test/resources/vectors")
    sourceSets["androidTest"].assets.srcDir(rootProject.file("../../packages/remote-go/internal/rfb/testdata/vectors"))
    if (offlineTun) {
        sourceSets["debug"].manifest.srcFile("src/tunProbe/AndroidManifest.xml")
        sourceSets["debug"].java.srcDir("src/tunProbe/java")
        sourceSets["androidTest"].java.srcDir("src/tunProbeTest/java")
    }
    // Test APK only. Explicit opt-in keeps ordinary builds independent of Python and the server.
    if (providers.gradleProperty("ownmeshMobileFixtures").orNull == "true") {
        require(nativeMode == "full")
        val python = providers.environmentVariable("OWNMESH_CONTROL_PYTHON").get()
        val generator = rootProject.file("../../tools/mobile_profile_fixture.py")
        val data = layout.buildDirectory.file("generated/testMobileProfiles/mobile.json")
        val generateProfiles = tasks.register("generateTestMobileProfiles") {
            outputs.file(data)
            outputs.upToDateWhen { false }
            doLast {
                val file = data.get().asFile
                file.parentFile.mkdirs()
                val child = ProcessBuilder(python, "-X", "utf8", generator.path)
                    .redirectOutput(file).redirectError(ProcessBuilder.Redirect.DISCARD).start()
                check(child.waitFor() == 0 && file.length() > 0) { "Failed to generate offline fixtures" }
            }
        }
        sourceSets["androidTest"].assets.srcDir(files(data.get().asFile.parentFile).builtBy(generateProfiles))
        tasks.matching { it.name == "mergeDebugAndroidTestAssets" }.configureEach { dependsOn(generateProfiles) }
    }

    if (nativeMode != "none") {
        sourceSets["main"].jniLibs.srcDir(nativeDir.resolve("jniLibs"))
        if (fixtureEnabled) sourceSets["debug"].jniLibs.srcDir(fixtureDir.resolve("jniLibs"))
        tasks.named("preBuild").configure { dependsOn(verifyNative) }
        tasks.matching { it.name == "mergeDebugJniLibFolders" }.configureEach { dependsOn(verifyNativeDebug) }
        tasks.matching { it.name == "mergeReleaseJniLibFolders" }.configureEach { dependsOn(verifyNativeRelease) }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            applicationIdSuffix = if (offlineTun) ".tunprobe" else ".debug"
            versionNameSuffix = "-debug"
            buildConfigField("boolean", "RFB_FIXTURE", fixtureEnabled.toString())
            // Debug builds add x86_64 for emulators (docs/design/09 §4.1).
            ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            buildConfigField("boolean", "RFB_FIXTURE", "false")
            // Filter the JNI engine, libbox and transitive AndroidX libraries.
            ndk { abiFilters += "arm64-v8a" }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        aidl = true
        buildConfig = true
    }

    // Keep dependency strings in the two supported locales (plus the default).
    androidResources { localeFilters += listOf("en", "zh-rCN") }

    packaging {
        jniLibs.useLegacyPackaging = false
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/androidx/**/LICENSE.txt",
                "/META-INF/com/android/build/gradle/app-metadata.properties",
                "/META-INF/version-control-info.textproto",
                "/META-INF/okhttp.kotlin_module",
                "/META-INF/*.version",
                "/DebugProbesKt.bin",
                "/kotlin-tooling-metadata.json",
                "/kotlin/**",
            )
        }
    }

    testOptions {
        unitTests {
            isReturnDefaultValues = true
            isIncludeAndroidResources = false
        }
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
        freeCompilerArgs.add("-Xconsistent-data-class-copy-visibility")
    }
}

tasks.withType<Test>().configureEach {
    val fixtureEnabled = providers.environmentVariable("OWNMESH_CONTROL_PYTHON").isPresent
    inputs.property("mobileContract", fixtureEnabled)
    if (fixtureEnabled) {
        inputs.files(rootProject.file("../../tools/mobile_profile_fixture.py"),
            rootProject.file("../../services/control-plane/app/services/mobile_profile.py"))
        outputs.upToDateWhen { false }
    }
}

dependencies {
    if (nativeMode == "full") implementation(files(nativeDir.resolve("libbox.aar")))
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.androidx.security.crypto)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    debugImplementation(libs.androidx.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
