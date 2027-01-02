plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Polymorphic Chameleon Gradle property overrides (used by scripts/build-chameleon-apk.{ps1,sh})
val chameleonAppIdProp = (project.findProperty("chameleonAppId") as? String)?.trim().orEmpty()
val chameleonLabelProp = (project.findProperty("chameleonLabel") as? String)?.trim().orEmpty()
val chameleonLibNameProp = (project.findProperty("chameleonLibName") as? String)?.trim().orEmpty()
val chameleonVersionNameProp = (project.findProperty("chameleonVersionName") as? String)?.trim().orEmpty()
val chameleonSlabMibProp = (project.findProperty("chameleonSlabMib") as? String)?.trim()?.toIntOrNull()
val chameleonStorageDirProp = (project.findProperty("chameleonStorageDir") as? String)?.trim().orEmpty()
val chameleonContainerFileProp = (project.findProperty("chameleonContainerFile") as? String)?.trim().orEmpty()
val chameleonPepperFileProp = (project.findProperty("chameleonPepperFile") as? String)?.trim().orEmpty()
val chameleonPrefsPrefixProp = (project.findProperty("chameleonPrefsPrefix") as? String)?.trim().orEmpty()

fun quoteCfg(s: String): String = "\"${s.replace("\\", "\\\\").replace("\"", "\\\"")}\""

android {
    namespace = "org.shadow.app"
    compileSdk = 36

    defaultConfig {
        applicationId = "org.piristu.app"
        minSdk = 28 // Android 9+ universal (API 28-36)
        targetSdk = 36
        versionCode = 8
        versionName = "1.2.4-piristu"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    flavorDimensions += "stealth"
    productFlavors {
        create("standard") {
            dimension = "stealth"
            applicationId = "org.piristu.app"
            versionName = "1.2.4-piristu"
            buildConfigField("boolean", "IS_CHAMELEON", "false")
            buildConfigField("String", "CHAMELEON_MODE", quoteCfg("STANDARD"))
            buildConfigField("String", "NATIVE_LIB_NAME", quoteCfg("shadow_ffi"))
            buildConfigField("String", "STORAGE_SUBDIR", quoteCfg("shadow_forensic_vault"))
            buildConfigField("String", "CONTAINER_FILE", quoteCfg("blob_cache_0.bin"))
            buildConfigField("String", "PEPPER_FILE", quoteCfg("device_pepper.enc"))
            buildConfigField("String", "PREFS_PREFIX", quoteCfg("shadow_"))
            buildConfigField("int", "DEFAULT_SLAB_MIB", "256")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        create("chameleonCalc") {
            dimension = "stealth"
            applicationId = chameleonAppIdProp.ifEmpty { "com.localtools.numpad" }
            versionName = chameleonVersionNameProp.ifEmpty { "2.4.1" }
            if (chameleonLabelProp.isNotEmpty()) {
                resValue("string", "app_name", chameleonLabelProp)
            }
            val libName = chameleonLibNameProp.ifEmpty { "numpad_math" }
            val storageSubdir = chameleonStorageDirProp.ifEmpty { "numpad_cache" }
            val containerFile = chameleonContainerFileProp.ifEmpty { "idx_cache_0.dat" }
            val pepperFile = chameleonPepperFileProp.ifEmpty { "local_key_0.dat" }
            val prefsPrefix = chameleonPrefsPrefixProp.ifEmpty { "numpad_cfg_" }
            val slabMib = chameleonSlabMibProp ?: 16
            buildConfigField("boolean", "IS_CHAMELEON", "true")
            buildConfigField("String", "CHAMELEON_MODE", quoteCfg("CALCULATOR"))
            buildConfigField("String", "NATIVE_LIB_NAME", quoteCfg(libName))
            buildConfigField("String", "STORAGE_SUBDIR", quoteCfg(storageSubdir))
            buildConfigField("String", "CONTAINER_FILE", quoteCfg(containerFile))
            buildConfigField("String", "PEPPER_FILE", quoteCfg(pepperFile))
            buildConfigField("String", "PREFS_PREFIX", quoteCfg(prefsPrefix))
            buildConfigField("int", "DEFAULT_SLAB_MIB", slabMib.toString())
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-chameleon.pro"
            )
        }
        create("chameleonNotes") {
            dimension = "stealth"
            applicationId = chameleonAppIdProp.ifEmpty { "com.localtools.jotpad" }
            versionName = chameleonVersionNameProp.ifEmpty { "3.1.0" }
            if (chameleonLabelProp.isNotEmpty()) {
                resValue("string", "app_name", chameleonLabelProp)
            }
            val libName = chameleonLibNameProp.ifEmpty { "notes_idx" }
            val storageSubdir = chameleonStorageDirProp.ifEmpty { "jotpad_cache" }
            val containerFile = chameleonContainerFileProp.ifEmpty { "notes_idx_0.dat" }
            val pepperFile = chameleonPepperFileProp.ifEmpty { "local_key_1.dat" }
            val prefsPrefix = chameleonPrefsPrefixProp.ifEmpty { "jotpad_cfg_" }
            val slabMib = chameleonSlabMibProp ?: 16
            buildConfigField("boolean", "IS_CHAMELEON", "true")
            buildConfigField("String", "CHAMELEON_MODE", quoteCfg("NOTES"))
            buildConfigField("String", "NATIVE_LIB_NAME", quoteCfg(libName))
            buildConfigField("String", "STORAGE_SUBDIR", quoteCfg(storageSubdir))
            buildConfigField("String", "CONTAINER_FILE", quoteCfg(containerFile))
            buildConfigField("String", "PEPPER_FILE", quoteCfg(pepperFile))
            buildConfigField("String", "PREFS_PREFIX", quoteCfg(prefsPrefix))
            buildConfigField("int", "DEFAULT_SLAB_MIB", slabMib.toString())
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-chameleon.pro"
            )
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
