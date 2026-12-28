plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "org.shadow.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "org.piristu.app"
        minSdk = 28 // Android 9+ for StrongBox Hardware Keystore
        targetSdk = 36
        versionCode = 5
        versionName = "1.2.1-piristu"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    // Reproducible APK hygiene: strip Google dependency info block
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    signingConfigs {
        create("release") {
            enableV1Signing = false
            enableV2Signing = true
            enableV3Signing = true
            val ksPath = System.getenv("SHADOW_KEYSTORE_PATH")
            if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
                storeFile = file(ksPath)
                storePassword = System.getenv("SHADOW_KEYSTORE_PASS") ?: ""
                keyAlias = System.getenv("SHADOW_KEY_ALIAS") ?: "piristu_release"
                keyPassword = System.getenv("SHADOW_KEY_PASS") ?: ""
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            vcsInfo {
                include = false
            }
            val relSign = signingConfigs.findByName("release")
            if (relSign?.storeFile != null) {
                signingConfig = relSign
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    lint {
        abortOnError = true
        warningsAsErrors = true
        // Dependencies & targetSdk 36 are audited and pinned for reproducible Zero-GMS CI builds.
        disable += setOf("GradleDependency", "OldTargetApi")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    packaging {
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/DEPENDENCIES",
                "/META-INF/LICENSE*",
                "/META-INF/NOTICE*"
            )
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_21)
    }
}

dependencies {
    // STRICT SECURITY AUDIT RULE: ZERO com.google.android.gms.*, ZERO com.google.firebase.*
    // Pinned to 1.16.0 (latest API-36/AGP-8.13 compatible release; 1.17+/1.20 requires compileSdk 37 & AGP 9.1+)
    implementation("androidx.core:core-ktx:1.16.0")
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation(platform("androidx.compose:compose-bom:2025.02.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    // Zero-GMS Pure-Java ISO-18004 QR Code Encoding & Decoding (Contacts, Groups, Air-Gap Fountain-QR)
    implementation("com.google.zxing:core:3.6.0")

    // Zero-GMS AndroidX CameraX for RAM-only Camera Redaction & Live QR Scanning
    val cameraXVersion = "1.4.1"
    implementation("androidx.camera:camera-core:$cameraXVersion")
    implementation("androidx.camera:camera-camera2:$cameraXVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraXVersion")
    implementation("androidx.camera:camera-view:$cameraXVersion")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}

// Reproducible bit-for-bit archive ordering & stripped timestamps (FAZ 7)
tasks.withType<org.gradle.api.tasks.bundling.AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
