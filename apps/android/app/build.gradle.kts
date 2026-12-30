plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.natuvea.tacenta.chat"
    compileSdk = 36

    defaultConfig {
        // Change this to a name of your own before you give the app to others.
        applicationId = "com.natuvea.tacenta.chat"
        // Android 11: the account key needs strong biometrics bound to the
        // key (decision 0162).
        minSdk = 30
        targetSdk = 36
        // Each upload to Google needs a higher one: apps/store-build.sh gives it.
        versionCode = (project.findProperty("tacenta.build") as String?)?.toInt() ?: 1
        versionName = "0.1"
        // The kinds of phone the SDK is built for; JNA brings older ones.
        ndk.abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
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

    // The upload key stays outside git. Without it a release build is unsigned.
    val keyFile = System.getenv("TACENTA_KEYSTORE")
    if (keyFile != null) {
        signingConfigs.create("upload") {
            storeFile = file(keyFile)
            storePassword = System.getenv("TACENTA_KEYSTORE_PASSWORD")
            keyAlias = "upload"
            keyPassword = System.getenv("TACENTA_KEYSTORE_PASSWORD")
        }
        buildTypes.getByName("release").signingConfig = signingConfigs.getByName("upload")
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

// The licences ask to be shown to whoever has the app (Licences.kt).
abstract class LicenceTexts : DefaultTask() {
    @get:InputFiles abstract val texts: ConfigurableFileCollection
    @get:OutputDirectory abstract val out: DirectoryProperty

    @TaskAction fun copy() = texts.forEach { it.copyTo(out.file("licences/${it.name}").get().asFile, overwrite = true) }
}
val licenceTexts = tasks.register<LicenceTexts>("licenceTexts") {
    val top = projectDir.resolve("../../..")
    texts.from(listOf("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES", "tooling/notices/MPL-SOURCE-OFFER.txt",
                      "apps/android/NOTICES").map(top::resolve))
}
androidComponents.onVariants { it.sources.assets?.addGeneratedSourceDirectory(licenceTexts, LicenceTexts::out) }

dependencies {
    implementation(project(":lib"))
    implementation("net.java.dev.jna:jna:5.17.0@aar")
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
