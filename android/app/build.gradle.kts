plugins {
    id("com.android.application") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}

android {
    namespace = "app.routeproxy"
    compileSdk = 35
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "app.routeproxy"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters.addAll(listOf("arm64-v8a", "x86_64")) }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlin { jvmToolchain(17) }
    sourceSets.getByName("main").jniLibs.srcDir(layout.buildDirectory.dir("generated/routeproxy/jniLibs"))
    val existingDebugKey = providers.environmentVariable("ROUTEPROXY_DEBUG_KEYSTORE").orNull
    signingConfigs.getByName("debug") {
        // This is a pre-provisioned Android-standard disposable debug store. Never
        // fall back to AGP's auto-generated $HOME/.android/debug.keystore.
        storeFile = existingDebugKey?.let { file(it) }
    }
    buildTypes.getByName("debug") {
        signingConfig = if (existingDebugKey == null) null else signingConfigs.getByName("debug")
    }
}

dependencies {
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}

val checkNativeLibraries by tasks.registering {
    doLast {
        for (abi in listOf("arm64-v8a", "x86_64")) {
            check(layout.buildDirectory.file("generated/routeproxy/jniLibs/$abi/librouteproxy_android.so").get().asFile.isFile) {
                "Missing Rust library for $abi. Run bash android/build-apk.sh from the repository root."
            }
        }
    }
}
tasks.named("preBuild") { dependsOn(checkNativeLibraries) }
