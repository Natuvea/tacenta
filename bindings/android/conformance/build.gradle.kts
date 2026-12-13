// The Kotlin head's conformance run (decision 0090, choice 6) as a plain JVM
// program: the same Kotlin UniFFI generates for the .aar, bound through JNA to
// the FFI library built for the host, so the head runs on the release runner
// without an emulator. What differs from the .aar is only the library the
// bindings load; the Kotlin an app calls is identical.
//
// Inputs, from the repository root, through the same recipe build-aar.sh uses:
//   bindings/android/generate-kotlin.sh debug target/kotlin
// then, from bindings/android:
//   TACENTA_API_KEY=tct_... ./gradlew -p conformance -q run
// TACENTA_KOTLIN_BINDINGS names the generated source (CI's android-package
// job compiles this program against the .aar's copy) and TACENTA_FFI_LIB_DIR
// the directory holding the host library (target/debug by default).
plugins {
    kotlin("jvm") version "2.0.20"
    application
}

repositories {
    mavenCentral()
}

dependencies {
    // UniFFI's generated Kotlin binds the native library through JNA.
    implementation("net.java.dev.jna:jna:5.14.0")
    // The generated Kotlin's suspend functions ride on coroutines.
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.1")
    // The harness driver's wire format (Driver.kt).
    implementation("org.json:json:20240303")
}

val repo = rootDir.resolve("../../..").normalize()
val bindings = System.getenv("TACENTA_KOTLIN_BINDINGS")?.let(::file) ?: repo.resolve("target/kotlin")
val libDir = System.getenv("TACENTA_FFI_LIB_DIR")?.let(::file) ?: repo.resolve("target/debug")

sourceSets["main"].kotlin.srcDir(bindings)
// The harness driver's one harness-only call (Driver.kt): TACENTA_HARNESS=1
// with bindings generated with the harness feature, the release stub otherwise.
val harness = System.getenv("TACENTA_HARNESS") == "1"
sourceSets["main"].kotlin.srcDir(if (harness) "src/harness/kotlin" else "src/release/kotlin")

application {
    mainClass = "com.tacenta.conformance.MainKt"
    // For installDist's script, which the harness runs as the driver.
    applicationDefaultJvmArgs = listOf("-Djna.library.path=${libDir.absolutePath}")
}

tasks.named<JavaExec>("run") {
    systemProperty("jna.library.path", libDir.absolutePath)
}
