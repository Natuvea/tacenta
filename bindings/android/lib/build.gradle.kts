plugins {
    id("com.android.library") version "8.7.0"
    id("org.jetbrains.kotlin.android") version "2.0.20"
    // Gradle's own: the package for Maven Central (at the end of this file).
    `maven-publish`
    signing
}

// The release this .aar belongs to; tooling/check-versions.sh keeps it in
// step with the workspace and the tag.
group = "com.tacenta"
version = "2.1.1"

android {
    namespace = "com.tacenta.sdk"
    compileSdk = 35

    defaultConfig {
        // 24 matches the API level build-aar.sh links the native libraries
        // against; raising one means raising the other.
        minSdk = 24
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Travels in the .aar: what an app's shrinker (R8) must leave alone.
        consumerProguardFiles("consumer-rules.pro")
    }

    // build-aar.sh writes the generated Kotlin (which now carries the one
    // hand-written source, the messages Flow, copied in by generate-kotlin.sh)
    // and the per-ABI .so files here before this module is assembled.
    sourceSets["main"].java.srcDirs("src/main/java")
    // The hand-written Android-only sources (KeystoreSecureStore,
    // KeystoreAccountSigner), kept out
    // of the generated tree and out of the JVM conformance program.
    sourceSets["main"].kotlin.srcDirs("src/android/kotlin")
    sourceSets["main"].jniLibs.srcDirs("src/main/jniLibs")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    // Maven Central asks for the sources and a documentation jar too.
    publishing {
        singleVariant("release") {
            withSourcesJar()
            withJavadocJar()
        }
    }
}

// The licence and notices travel inside the .aar: MPL-2.0 requires the notice
// and the offer of the source to reach whoever receives the built form.
tasks.withType<com.android.build.gradle.tasks.BundleAar>().configureEach {
    val top = projectDir.resolve("../../..")
    from(top.resolve("LICENSE"), top.resolve("NOTICE"), top.resolve("THIRD_PARTY_NOTICES"),
         top.resolve("tooling/notices/MPL-SOURCE-OFFER.txt"))
}

dependencies {
    // UniFFI's generated Kotlin binds the native library through JNA.
    // JNA is dual-licensed Apache-2.0 or LGPL-2.1; Tacenta uses it under
    // Apache-2.0 (recorded in THIRD_PARTY_NOTICES).
    implementation("net.java.dev.jna:jna:5.17.0@aar")
    // `api`: messages().asFlow() gives an app a Flow, so it compiles against
    // this library too.
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.8.1")

    // The account key's rules on a plain JVM (src/test); not shipped.
    testImplementation("junit:junit:4.13.2")

    // On-device tests of KeystoreSecureStore (src/androidTest); not shipped.
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test:core:1.6.1")
    androidTestImplementation("junit:junit:4.13.2")
}

// The package, com.tacenta:tacenta-android, written to a folder on this
// computer: `./gradlew :lib:publishReleasePublicationToFolderRepository`, after
// build-aar.sh. Nothing here can reach a server; tooling/publish-package.sh
// sends that folder to Maven Central, when a person asks it to.
publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "tacenta-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name = "Tacenta for Android"
                description = "End-to-end encrypted messaging for your app: the Tacenta client for Android."
                url = "https://tacenta.com/sdk/kotlin/"
                licenses {
                    license {
                        name = "Apache-2.0"
                        url = "https://www.apache.org/licenses/LICENSE-2.0.txt"
                    }
                }
                developers {
                    developer {
                        name = "Natuvea Ltd"
                        email = "info@natuvea.com"
                        organization = "Natuvea Ltd"
                        organizationUrl = "https://natuvea.com"
                    }
                }
                scm {
                    url = "https://github.com/Natuvea/tacenta"
                    connection = "scm:git:https://github.com/Natuvea/tacenta.git"
                    developerConnection = "scm:git:ssh://git@github.com/Natuvea/tacenta.git"
                }
            }
        }
    }
    repositories {
        maven {
            name = "folder"
            url = uri(layout.buildDirectory.dir("maven"))
        }
    }
}

// Signed only when the key is in the environment, never from a file here: the
// same two names tooling/sign-artifacts.sh reads.
System.getenv("TACENTA_SIGNING_KEY")?.takeIf { it.isNotBlank() }?.let { key ->
    signing {
        useInMemoryPgpKeys(key, System.getenv("TACENTA_SIGNING_PASSPHRASE").orEmpty())
        sign(publishing.publications)
    }
}
