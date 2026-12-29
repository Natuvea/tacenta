// The Tacenta app for Android (decision 0162). It builds the SDK library from source beside it, so the
// app always runs on this tree's SDK.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "tacenta-chat"
include(":app")
include(":lib")
project(":lib").projectDir = file("../../bindings/android/lib")
