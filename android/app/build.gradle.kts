plugins {
    id("com.android.application") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}

android {
    namespace = "app.routeproxy"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "app.routeproxy"
        minSdk = 30
        targetSdk = 35
        versionCode = 5
        versionName = "0.4.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "x86_64")
            isUniversalApk = true
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets.getByName("main").jniLibs.srcDir(layout.buildDirectory.dir("generated/routeproxy/jniLibs"))
    sourceSets.getByName("main").assets.srcDir(layout.buildDirectory.dir("generated/routeproxy/assets"))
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

kotlin { jvmToolchain(17) }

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
        check(layout.buildDirectory.file("generated/routeproxy/assets/third-party/ipstack-1.0.0/ATTRIBUTION.txt").get().asFile.isFile) {
            "Missing TUN adapter notices. Run bash android/build-apk.sh from the repository root."
        }
    }
}
tasks.named("preBuild") { dependsOn(checkNativeLibraries) }
