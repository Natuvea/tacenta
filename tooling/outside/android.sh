#!/usr/bin/env bash
# Use the Android package the way an app outside this repository does: a new
# project names com.tacenta:tacenta-android and nothing else, and builds a
# release app shrunk by R8. Every native call must still be in the app under
# its own name, because that is how JNA finds it on a phone.
#
#   tooling/outside/android.sh <maven-folder> <version>
#
# The folder is what `:lib:publishReleasePublicationToFolderRepository` wrote.
# It needs the Android SDK (ANDROID_HOME) and a JDK. No phone is touched, so
# this does not show the app running on one.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
repo="$(cd "${1:?the Maven folder}" && pwd)"
version=${2:?the version}
sdk="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
dexdump=$(find "$sdk/build-tools" -name dexdump -type f | sort | tail -1)
[ -n "$dexdump" ] || { echo "outside android: no dexdump under $sdk/build-tools" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -qo "$repo/com/tacenta/tacenta-android/$version/tacenta-android-$version-sources.jar" -d "$work/sources"
[ -n "$(find "$work/sources" -name tacenta_ffi.kt)" ] || { echo "outside android: the package has no Kotlin source" >&2; exit 1; }
if grep -rnE 'softwareAccountSigner|WithoutPhone' "$work/sources"; then
  echo "outside android: the calls above are for tests only" >&2; exit 1
fi
mkdir -p "$work/app/src/main/kotlin/com/example/chat"
echo "sdk.dir=$sdk" > "$work/local.properties"
printf '%s\n' android.useAndroidX=true 'org.gradle.jvmargs=-Xmx2g -XX:MaxMetaspaceSize=1g' > "$work/gradle.properties"
cat > "$work/settings.gradle.kts" <<K
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositories {
        // Tacenta from the folder only, everything else from the public places.
        exclusiveContent {
            forRepository { maven { url = uri("$repo") } }
            filter { includeGroup("com.tacenta") }
        }
        google()
        mavenCentral()
    }
}
include(":app")
K
cat > "$work/app/build.gradle.kts" <<K
plugins {
    id("com.android.application") version "8.7.0"
    id("org.jetbrains.kotlin.android") version "2.0.20"
}
android {
    namespace = "com.example.chat"
    compileSdk = 35
    defaultConfig { applicationId = "com.example.chat"; minSdk = 24; targetSdk = 35 }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
dependencies { implementation("com.tacenta:tacenta-android:$version") }
K
cat > "$work/app/src/main/AndroidManifest.xml" <<'X'
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application><activity android:name=".MainActivity" android:exported="true" /></application>
</manifest>
X
cat > "$work/app/src/main/kotlin/com/example/chat/MainActivity.kt" <<'K'
package com.example.chat

import android.app.Activity
import android.os.Bundle
import android.util.Log
import com.tacenta.sdk.KeystoreSecureStore
import java.io.File
import kotlinx.coroutines.runBlocking
import uniffi.tacenta_ffi.*

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Thread { runBlocking { chat() } }.start()
    }

    private suspend fun chat() {
        try {
            val tenant = Tenant.connect("tct_" + "0".repeat(64))
            val keep = KeepState(fileStateSink(File(filesDir, "alice.state").path), KeystoreSecureStore(this, "alice"))
            val client = tenant.signIn("alice", keep)
            client.send("bob", Content.Text("hello"))
            client.messages().asFlow().collect { item ->
                if (item is Incoming.Message) Log.i("chat", item.from)
            }
        } catch (e: ClientException) {
            Log.i("chat", "${e.message}")
        }
    }
}
K
(cd "$root/bindings/android" && ./gradlew --quiet -p "$work" :app:assembleRelease)

apk=$(find "$work/app/build/outputs/apk/release" -name '*.apk')
[ -s "$work/app/build/outputs/mapping/release/mapping.txt" ] || { echo "outside android: R8 did not run" >&2; exit 1; }
unzip -qo "$apk" -d "$work/apk"
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  for so in libtacenta_ffi.so libjnidispatch.so; do
    [ -f "$work/apk/lib/$abi/$so" ] || { echo "outside android: the app has no $abi/$so" >&2; exit 1; }
  done
done

# Phones with 16 KB memory pages. JNA before 5.17 crashes there as it loads,
# and Google Play refuses a 64-bit library laid out for smaller pages.
jna=$(sed -n '/<artifactId>jna</,/<version>/s/.*<version>\(.*\)<.*/\1/p' "$repo/com/tacenta/tacenta-android/$version/tacenta-android-$version.pom")
[ "$(printf '%s\n' 5.17.0 "${jna:-0}" | sort -V | head -1)" = 5.17.0 ] \
  || { echo "outside android: the package brings JNA ${jna:-of no version}, and 16 KB pages need 5.17 or later" >&2; exit 1; }
python3 - "$work"/apk/lib/{arm64-v8a,x86_64}/*.so <<'P' || exit 1
import struct, sys
for path in sys.argv[1:]:
    elf = open(path, "rb").read()
    start, size, count = struct.unpack_from("<Q", elf, 32)[0], *struct.unpack_from("<HH", elf, 54)
    heads = [struct.unpack_from("<IIQQQQQQ", elf, start + i * size) for i in range(count)]
    loads = [h[7] for h in heads if h[0] == 1]
    if not loads or min(loads) < 16384:
        sys.exit(f"outside android: {'/'.join(path.split('/')[-2:])} is not laid out for 16 KB pages")
P

# The names of the native calls, in the package and in the shrunk app.
calls() { { grep -oE "'(ffi|uniffi)_tacenta_ffi_[a-z0-9_]+'" || true; } | sort -u; }
"$dexdump" "$work"/apk/*.dex > "$work/dex"
unzip -qo "$repo/com/tacenta/tacenta-android/$version/tacenta-android-$version.aar" classes.jar -d "$work/lib"
unzip -qo "$work/lib/classes.jar" 'uniffi/tacenta_ffi/*Lib.class' -d "$work/lib"
"${JAVA_HOME:+$JAVA_HOME/bin/}javap" -p -cp "$work/lib" uniffi.tacenta_ffi.UniffiLib uniffi.tacenta_ffi.IntegrityCheckingUniffiLib \
  | sed -nE "s/.* ((ffi|uniffi)_tacenta_ffi_[a-z0-9_]+)\(.*/'\1'/p" | sort -u > "$work/want"
calls < "$work/dex" > "$work/have"
[ -s "$work/want" ] || { echo "outside android: no native call was found in the package" >&2; exit 1; }
missing=$(comm -23 "$work/want" "$work/have")
[ -z "$missing" ] || { echo "outside android: R8 took these native calls away:" >&2; sed -n 1,5p <<<"$missing" >&2; exit 1; }
# JNA finds its own classes and a structure's fields by name too.
for name in Lcom/sun/jna/Native\; Lcom/sun/jna/Structure\$FieldOrder\; Luniffi/tacenta_ffi/RustBuffer\$ByValue\; Luniffi/tacenta_ffi/UniffiRustCallStatus\;; do
  grep -qF "Class descriptor  : '$name'" "$work/dex" \
    || { echo "outside android: R8 took $name away" >&2; exit 1; }
done
echo "outside android: a shrunk app builds and keeps all $(wc -l < "$work/want" | tr -d ' ') native calls ($(du -h "$apk" | cut -f1 | tr -d ' '))"
