plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.natuvea.tacenta.chat"
    compileSdk = 35

    defaultConfig {
        // Change this to a name of your own before you give the app to others.
        applicationId = "com.natuvea.tacenta.chat"
        // Android 11: the account key needs strong biometrics bound to the
        // key (decision 0162).
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1"
        // The organisation's API key and server, given at build time:
        // -Ptacenta.apiKey=... -Ptacenta.server=localhost:4780
        // Without a key the app asks for the organisation's code.
        val apiKey = (project.findProperty("tacenta.apiKey") as String?) ?: ""
        val server = (project.findProperty("tacenta.server") as String?) ?: "tacenta.com"
        buildConfigField("String", "TACENTA_API_KEY", "\"$apiKey\"")
        buildConfigField("String", "TACENTA_SERVER", "\"$server\"")
        // Google's push, from your own Firebase project; without
        // them the app runs with new-message alerts unavailable:
        // -Ptacenta.fcmProject=... -Ptacenta.fcmAppId=... -Ptacenta.fcmApiKey=... -Ptacenta.fcmSender=...
        for ((name, prop) in listOf(
            "FCM_PROJECT" to "tacenta.fcmProject",
            "FCM_APP_ID" to "tacenta.fcmAppId",
            "FCM_API_KEY" to "tacenta.fcmApiKey",
            "FCM_SENDER" to "tacenta.fcmSender",
        )) {
            buildConfigField("String", name, "\"${project.findProperty(prop) ?: ""}\"")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { buildConfig = true }
    // AppModelTest runs the model on the computer: Android's own classes do
    // nothing there, and TestMain is the main thread.
    testOptions.unitTests {
        isReturnDefaultValues = true
        all {
            it.systemProperty("kotlinx.coroutines.fast.service.loader", "false")
            // `gradlew -q` too says which test failed, and why.
            it.testLogging.quiet {
                events("failed")
                exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
            }
        }
    }
}

dependencies {
    implementation(project(":lib"))
    implementation("net.java.dev.jna:jna:5.14.0@aar")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    // QR codes drawn on the phone; no network, no Play services.
    implementation("com.google.zxing:core:3.5.3")
    // Google's push: the wake that says a message waits. Analytics is
    // not included, and auto-init is off (AndroidManifest.xml).
    implementation("com.google.firebase:firebase-messaging:24.1.0")
    testImplementation("junit:junit:4.13.2")
    // Android's own org.json is only a stub in tests on the computer.
    testImplementation("org.json:json:20240303")
}
