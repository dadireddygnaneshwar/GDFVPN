plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.netpulse.guard"
    compileSdk = 35
    ndkVersion = "27.2.12479018"

    defaultConfig {
        applicationId = "com.netpulse.guard"
        minSdk = 29
        targetSdk = 35
        versionCode = 3
        versionName = "2.0.0"

        externalNativeBuild {
            cmake {
                cppFlags += listOf("-std=c++20", "-O3", "-Wall", "-Wextra", "-fno-exceptions", "-fno-rtti")
                arguments += listOf(
                    "-DANDROID_STL=c++_static",
                    "-DCMAKE_JOB_POOLS=compile=2;link=1",
                    "-DCMAKE_JOB_POOL_COMPILE=compile",
                    "-DCMAKE_JOB_POOL_LINK=link"
                )
            }
        }
    }

    androidResources {
        noCompress += listOf("bin")
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            isShrinkResources = false
            ndk {
                abiFilters += listOf("arm64-v8a")
            }
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            ndk {
                abiFilters += listOf("arm64-v8a", "armeabi-v7a")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Signed with local debug key for immediate sideload testing via adb install.
            // Replace with your private release keystore for distribution.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/DEPENDENCIES",
                "/META-INF/LICENSE*",
                "/META-INF/NOTICE*",
                "/META-INF/*.kotlin_module",
                "/META-INF/version-control-info.textproto",
                "/kotlin/**",
                "/DebugProbesKt.bin"
            )
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")

    testImplementation("junit:junit:4.13.2")
}

// Deterministic offline brain compiler: builds pointer-free mmap .bin tables
// (rules_tiered.bin, entity_graph.bin, asn_ip.bin) from tools/brain_data + default_blocklist.gz.
tasks.register<Exec>("generateOfflineBrain") {
    group = "netpulse"
    description = "Compile curated offline datasets into flat mmap binary assets"
    val generator = rootProject.file("tools/BrainGenerator.java")
    val dataDir = rootProject.file("tools/brain_data")
    val blocklistGz = file("src/main/assets/default_blocklist.gz")
    val outDir = file("src/main/assets")

    inputs.file(generator)
    inputs.dir(dataDir)
    inputs.file(blocklistGz)
    outputs.files(
        File(outDir, "rules_tiered.bin"),
        File(outDir, "entity_graph.bin"),
        File(outDir, "asn_ip.bin")
    )

    commandLine(
        "java",
        generator.absolutePath,
        dataDir.absolutePath,
        blocklistGz.absolutePath,
        outDir.absolutePath
    )
}
